//! The consent slot.
//!
//! One security decision at a time: an `associate`, a passkey ceremony, a
//! grant or a card or address fill waits on the user in the one slot, and a
//! second ask of any kind while
//! one is up is refused, not queued, so two connections cannot put two dialogs
//! on screen — a grant request or an `associate` is told to ask again
//! shortly. The connection thread parks on the receiving end; the frontend's
//! answer arrives through `respond` / `respond_passkey`, from the command its
//! dialog invokes. An ask is held under a tag — an id of its own, whichever
//! kind — and an answer names the tag it is for and the kind it answers: a
//! dialog left up past the ask it was drawn for (Rust gives up after a
//! minute, the webview does the same on its own clock) cannot answer the next
//! ask with a yes the user gave while looking at another, not even the same
//! extension's retry. The slot is the one record of what is up — an ask says
//! what it is for, so a change of the switches can refuse the grant ask up
//! through the slot and leave another kind alone (`refuse_grant_ask`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Mutex;
use std::time::Duration;

use tauri::AppHandle;

use super::actions::{Client, Hello, Refusal};
use super::protocol::Code;
use super::{GrantAnswer, Verdict};
use crate::passkey::{Ceremony, UserConsent};
use crate::{events, window};
use rowel_broker::agents::host::BUSY_RETRY_MS;

/// How long an `associate` or a passkey ceremony waits for the user's answer
/// before it is refused.
pub const CONSENT_TIMEOUT: Duration = Duration::from_secs(60);

/// What an ask is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AskKind {
    Associate,
    Passkey,
    /// A grant ask, and whether its yes takes a verified person first — the
    /// biometric prompt or the master password (`agent_grant_respond`).
    Grant {
        step_up: bool,
    },
    /// A card or an address for a page's form, and whether its yes takes a
    /// verified person first, as a card's does (`browser_fill_respond`).
    Fill {
        step_up: bool,
    },
}

/// An ask waiting on the user: its tag, its number — by which the asker tells
/// its own slot from a later ask's — what it is for, the way back to it, and
/// for a grant request that named its run, the client key and run id that
/// may withdraw it.
struct Ask<T> {
    serial: u64,
    tag: String,
    kind: AskKind,
    sender: SyncSender<T>,
    owner: Option<(String, String)>,
}

pub(super) struct Pending<T> {
    slot: Mutex<Option<Ask<T>>>,
    serial: AtomicU64,
}

/// Why an ask did not go up: another holds the slot, or its own `prepare`
/// refused it (a grant ask whose access moved since it was decided).
#[derive(Debug)]
pub(super) enum NotAsked<E> {
    Busy,
    Refused(E),
}

impl<T> Pending<T> {
    pub(super) const fn new() -> Self {
        Self {
            slot: Mutex::new(None),
            serial: AtomicU64::new(0),
        }
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Ask<T>>> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Put the question (`emit`) to the user under `tag` and block for the
    /// answer, up to [`CONSENT_TIMEOUT`]: `None` when nobody answered. A
    /// second question while one is up is refused rather than queued:
    /// [`Busy`], for the asker to ask again once the dialog up has closed.
    pub(super) fn ask(
        &self,
        tag: &str,
        kind: AskKind,
        emit: impl FnOnce(),
    ) -> std::result::Result<Option<T>, Busy> {
        self.try_ask_with(tag, kind, || {
            emit();
            Ok::<(), std::convert::Infallible>(())
        })
        .map_err(|not_asked| match not_asked {
            NotAsked::Busy => Busy,
            NotAsked::Refused(never) => match never {},
        })
    }

    /// [`Pending::ask`] with the question put up by `prepare`, under the slot
    /// lock, and refusable there: an `Err` from it gives the slot back with
    /// nothing on screen. What that buys a grant ask is atomicity with the
    /// switches: `prepare` checks the access epoch, and a change of the
    /// switches refuses the ask through this same lock (`refuse_grant`), so
    /// the change lands either before the check — no dialog — or after the
    /// ask is up — refused, and its dialog told to close after it was told
    /// to open. A slot another ask holds is `Busy`, told apart from an ask
    /// nobody answered: a grant request answers the first with "ask again
    /// shortly" and the second with `GrantUnanswered`. The wait is outside
    /// the lock, as ever.
    pub(super) fn try_ask_with<E>(
        &self,
        tag: &str,
        kind: AskKind,
        prepare: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<Option<T>, NotAsked<E>> {
        self.try_ask_for(tag, kind, None, prepare)
    }

    /// [`Pending::try_ask_with`] for an ask `owner` — a client key and the
    /// run id its request named — may withdraw ([`Pending::withdraw`]).
    pub(super) fn try_ask_for<E>(
        &self,
        tag: &str,
        kind: AskKind,
        owner: Option<(String, String)>,
        prepare: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<Option<T>, NotAsked<E>> {
        let (serial, receiver) = self.begin_for(tag, kind, owner, prepare)?;
        let answer = receiver.recv_timeout(CONSENT_TIMEOUT).ok();
        self.end(serial);
        Ok(answer)
    }

    /// Take the slot for an ask under `tag`, if `prepare` lets it go up: its
    /// number, and the end its answer arrives on. `prepare` runs under the
    /// slot lock (see [`Pending::try_ask_with`]).
    #[cfg(test)]
    pub(super) fn begin<E>(
        &self,
        tag: &str,
        kind: AskKind,
        prepare: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<(u64, Receiver<T>), NotAsked<E>> {
        self.begin_for(tag, kind, None, prepare)
    }

    /// [`Pending::begin`] for an ask `owner` may withdraw.
    pub(super) fn begin_for<E>(
        &self,
        tag: &str,
        kind: AskKind,
        owner: Option<(String, String)>,
        prepare: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<(u64, Receiver<T>), NotAsked<E>> {
        let mut slot = self.slot();
        if slot.is_some() {
            return Err(NotAsked::Busy);
        }
        prepare().map_err(NotAsked::Refused)?;
        let (sender, receiver) = sync_channel(1);
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        *slot = Some(Ask {
            serial,
            tag: tag.to_string(),
            kind,
            sender,
            owner,
        });
        Ok((serial, receiver))
    }

    /// Whether the ask up under `tag` is a grant or fill ask whose yes takes
    /// a verified person first.
    pub(super) fn needs_step_up(&self, tag: &str) -> bool {
        self.slot().as_ref().is_some_and(|ask| {
            ask.tag == tag
                && matches!(
                    ask.kind,
                    AskKind::Grant { step_up: true } | AskKind::Fill { step_up: true }
                )
        })
    }

    /// Give the slot back after ask `serial` — if it is still that ask's. An
    /// answer empties the slot itself, and the next ask may have taken it in
    /// the meantime; that one is waiting on its own answer and is not ours to
    /// clear.
    pub(super) fn end(&self, serial: u64) {
        let mut slot = self.slot();
        if slot.as_ref().is_some_and(|ask| ask.serial == serial) {
            slot.take();
        }
    }

    /// The answer to the question up under `tag`. Returns whether that one was
    /// waiting for it; an answer for another tag, or for no ask, does nothing.
    pub(super) fn answer(&self, tag: &str, value: T) -> bool {
        let mut slot = self.slot();
        if slot.as_ref().is_none_or(|ask| ask.tag != tag) {
            return false;
        }
        let ask = slot.take().expect("checked above");
        ask.sender.send(value).is_ok()
    }
}

impl Pending<Answer> {
    /// Refuse the grant ask up, if the ask up is one, as a "no" would: its
    /// tag, for its dialog to be told. An `associate` or a passkey ask is
    /// left alone — a change of the switches is nothing to them.
    pub(super) fn refuse_grant(&self) -> Option<String> {
        let mut slot = self.slot();
        if !matches!(slot.as_ref()?.kind, AskKind::Grant { .. }) {
            return None;
        }
        let ask = slot.take().expect("checked above");
        let _ = ask.sender.send(Answer::Grant(None));
        Some(ask.tag)
    }

    /// Take down the fill ask up, if the ask up is one: it is told
    /// [`Answer::Withdrawn`], nobody's answer. Whether one was.
    pub(super) fn end_fill(&self) -> bool {
        let mut slot = self.slot();
        if !matches!(
            slot.as_ref().map(|ask| ask.kind),
            Some(AskKind::Fill { .. })
        ) {
            return false;
        }
        let ask = slot.take().expect("checked above");
        let _ = ask.sender.send(Answer::Withdrawn);
        true
    }

    /// Take down the ask up for client key `client_key`'s run `run_id`, if
    /// it is the one up: it is told [`Answer::Withdrawn`], and its tag comes
    /// back for its dialog to be told it is over. Any other ask is left up.
    pub(super) fn withdraw(&self, client_key: &str, run_id: &str) -> Option<String> {
        let mut slot = self.slot();
        let ours = slot
            .as_ref()?
            .owner
            .as_ref()
            .is_some_and(|(key, run)| key == client_key && run == run_id);
        if !ours {
            return None;
        }
        let ask = slot.take().expect("checked above");
        let _ = ask.sender.send(Answer::Withdrawn);
        Some(ask.tag)
    }
}

/// What the user answered, in the terms of the ask it is for. An answer of
/// the other kind — a passkey dialog somehow answering an `associate` — is no
/// answer at all.
pub(super) enum Answer {
    /// The name given to a client and whether an agent drives its browser,
    /// or `None` for a refusal.
    Pairing(Option<Pairing>),
    /// The account picked for a passkey ceremony, or `None` for a refusal.
    Account(Option<usize>),
    /// The item an agent may use, and for how long, or `None` for a refusal.
    Grant(Option<GrantAnswer>),
    /// The card or address picked for a page's form, or `None` for a refusal.
    Fill(Option<String>),
    /// No answer: the client withdrew the grant request it asked with, or
    /// the session ended under a fill ask.
    Withdrawn,
}

pub(super) static CONSENT: Pending<Answer> = Pending::new();

/// What the user answered a client asking to connect with: the name to
/// remember it by, and — for an extension — whether an AI agent drives the
/// browser it is in ([`Client::driven_by_agent`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pairing {
    pub name: String,
    pub driven_by_agent: bool,
}

/// How a step-up ask proves the person before the answer counts: the OS
/// biometric prompt where the device gates a secure store with one, the
/// master password everywhere else (Linux, a Mac without Touch ID).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepUp {
    Biometric,
    Password,
}

impl StepUp {
    pub fn current() -> Self {
        if crate::secure_store::is_supported() && crate::biometrics::is_available() {
            Self::Biometric
        } else {
            Self::Password
        }
    }

    /// The word the ask carries to the dialog.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Biometric => "biometric",
            Self::Password => "password",
        }
    }
}

/// Whether the grant or fill ask up under `id` takes a verified person
/// before its yes counts, so the answering command (`agent_grant_respond`,
/// `browser_fill_respond`) runs the biometric prompt or checks the password
/// first: a dialog cannot say yes to a step-up ask with a bare click. Read
/// off the slot, the one record of what is up.
pub fn ask_needs_step_up(id: &str) -> bool {
    CONSENT.needs_step_up(id)
}

/// The user's answer to the grant ask up under `id`, or `None` for a
/// refusal. Returns whether that ask was waiting for it.
pub fn respond_grant(id: &str, answer: Option<GrantAnswer>) -> bool {
    CONSENT.answer(id, Answer::Grant(answer))
}

/// Refuse the grant ask up, if there is one — the switches changed
/// (`agents::change_access`), or the session ended (`agents::clear`) — and
/// name the id its dialog is up under, for the dialog to be told it is over.
pub fn refuse_grant_ask() -> Option<String> {
    CONSENT.refuse_grant()
}

/// Another decision is on screen: the ask did not go up, and the caller asks
/// again once that dialog has closed.
#[derive(Debug)]
pub struct Busy;

/// An `associate` whose ask found the dialog taken: `ActionCancelledOrDenied`,
/// which a client that does not read `retryAfterMs` takes as a no, with when
/// to ask again beside it for one that does.
pub(super) fn busy_refusal() -> Refusal {
    Refusal {
        code: Code::ActionCancelledOrDenied,
        retry_after_ms: Some(BUSY_RETRY_MS),
    }
}

/// A grant ask a Rowel Server routed to this member (`org::approvals`), put
/// to the person through the one consent slot as the app's own grant asks
/// are: `emit` puts the dialog up under `id` and the window comes forward,
/// and the answer arrives through `agent_grant_respond` like any other — a
/// step-up ask is verified there before its yes counts, since the slot
/// records `step_up`. Blocks the calling thread for the answer, up to the
/// slot's minute; an unanswered ask is told apart from a refusal, because
/// the server decides a timed-out ask for itself and must not be told "no".
pub fn ask_remote_grant(
    app: &AppHandle,
    id: &str,
    step_up: bool,
    emit: impl FnOnce(),
) -> std::result::Result<Verdict, Busy> {
    let asked = CONSENT.try_ask_with(id, AskKind::Grant { step_up }, || {
        emit();
        window::raise(app);
        Ok::<(), std::convert::Infallible>(())
    });
    match asked {
        Err(NotAsked::Busy) => Err(Busy),
        Err(NotAsked::Refused(never)) => match never {},
        Ok(Some(Answer::Grant(answer))) => Ok(Verdict::Answered(answer)),
        Ok(_) => Ok(Verdict::Unanswered),
    }
}

/// Ask the user whether the client holding `key`, which says it is `who`, may
/// connect: their answer, or `None`; [`Busy`] when another decision holds the
/// dialog and nothing was asked. Blocks the calling thread (see
/// [`Pending::ask`]). The ask is tagged with an id of its own rather than
/// with the key: the same client asks again after a timeout, under the same
/// key, and a dialog left up from the first ask must not be the yes to the
/// second.
pub fn ask(app: &AppHandle, key: &str, who: &Hello) -> std::result::Result<Option<Pairing>, Busy> {
    let id = crate::crypto::random_hex_id();
    let answer = CONSENT.ask(&id, AskKind::Associate, || {
        events::browser_associate(app, &id, key, who.kind, who.platform.as_deref());
        window::raise(app);
    })?;
    Ok(match answer {
        Some(Answer::Pairing(pairing)) => pairing,
        _ => None,
    })
}

/// The user's answer to the ask up under `id`, or `None` for a refusal.
/// Returns whether that ask was waiting.
pub fn respond(id: &str, pairing: Option<Pairing>) -> bool {
    CONSENT.answer(id, Answer::Pairing(pairing))
}

/// Ask the user whether the page at `origin`, through the client
/// `requested_by`, may have `ceremony`: the account they picked for a sign-in
/// (any `Some` for a registration), or `None` for a no — which no answer is.
/// Blocks the calling thread (see [`Pending::ask`]). The ask is tagged with
/// an id of its own, which the dialog's answer names.
pub fn ask_passkey(
    app: &AppHandle,
    origin: &str,
    ceremony: Ceremony<'_>,
    requested_by: &Client,
) -> Option<usize> {
    let id = crate::crypto::random_hex_id();
    let answer = CONSENT.ask(&id, AskKind::Passkey, || {
        events::browser_passkey(app, &id, origin, ceremony, requested_by);
        window::raise(app);
    });
    match answer {
        Ok(Some(Answer::Account(account))) => account,
        _ => None,
    }
}

/// The user's answer to the passkey ask up under `id`: which account, or
/// `None` for a refusal. Returns whether that ask was waiting for it.
pub fn respond_passkey(id: &str, account: Option<usize>) -> bool {
    CONSENT.answer(id, Answer::Account(account))
}

/// The prompt a ceremony from the extension asks through: the app's dialog,
/// told which page is asking and through which client.
pub(super) struct AskUser {
    pub(super) app: AppHandle,
    pub(super) origin: String,
    pub(super) client: Client,
}

impl UserConsent for AskUser {
    fn approve(&self, ceremony: Ceremony<'_>) -> Option<usize> {
        ask_passkey(&self.app, &self.origin, ceremony, &self.client)
    }
}
