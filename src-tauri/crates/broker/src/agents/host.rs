//! The engine as every host runs it: the locks taken in the one order, the
//! epoch read and checked again, and what follows a change handed back once
//! they are let go — written once, for the desktop app's `AppHost`, the
//! headless `rowel serve` and any host after them.
//!
//! What differs from host to host is [`AgentHost`]: how the open session is
//! reached and which one it is, where the agents' state is locked and when
//! the switches are read into it, whose rows these are, how a person is
//! asked, and what follows a change. Everything else is here, as plain
//! functions over it, each the body of one `Host` method or of one path the
//! host takes on its own (its timer, a change of the switches, a client
//! forgotten). What a host knows only before any lock — the open lockbox by
//! name, the rules it holds beside it — it reads first and passes in, and
//! what it does before every request (reading the switches from its files,
//! noting the request for its idle lock) it does before calling here.
//!
//! The locks, everywhere below: the session, then the agents' state under
//! it, never the other way round, both let go before the host is told what
//! changed. The one wait — a grant ask on a person — happens with neither
//! held: the decision is made under both, the ask checks the epoch under the
//! agents lock as it goes up and lets it go, and the answer is settled under
//! both again, only in the session that decided it.

use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use rowel_core::crypto::PayloadCipher;
use rowel_core::error::{Error, Result};
use rowel_core::models::Passkey;
use rowel_core::passkey::store::{PasskeyVault, SessionVault, Stored};
use rowel_core::passkey::UserConsent;
use rowel_core::store::SqliteStore;

use crate::actions::{Client, ClientKind, Hello, VisibleRef};
use crate::audit::Event;
use crate::grant::{Grant, GrantReply, GrantRequest, Mode, ResolveContext, State};
use crate::lockbox::{clients_in, write_clients};
use crate::passkeys::{self, Assertion, CeremonyLog, Registration};
use crate::policy::Rule;
use crate::protocol::Code;
use crate::reference::Reference;
use crate::signal::Signal;
use crate::token::{Exchange, Minted};

use super::{
    candidates_in, change_under_locks, client_covered, covered, decide, deny_unasked, draft,
    end_grant_in, expire_due, forget_client_in, kept, note, now_ms, refuse_unmintable, reply_for,
    report_exposure_in, resolved, settle, visible_access, visible_in, AccessState, AgentState,
    Asking, GrantEnd, Lockbox, Locked, Prepared, Resolution, Resolving, Verdict,
};

/// A host, as the shell needs it: the five things hosts do differently —
/// how the open session is reached and which one it is ([`with_session`],
/// [`with_vault`]), where the agents' state is locked and when the switches
/// are read into it ([`agents`], [`initialise`]), whose rows these are
/// ([`writer_id`]), how a person is asked ([`ask_grant`]), and what follows
/// a change ([`changed`]) — and, for a host that makes requests, the token
/// exchange a `token` grant is served with ([`mint`]).
///
/// [`with_session`]: AgentHost::with_session
/// [`with_vault`]: AgentHost::with_vault
/// [`agents`]: AgentHost::agents
/// [`initialise`]: AgentHost::initialise
/// [`writer_id`]: AgentHost::writer_id
/// [`ask_grant`]: AgentHost::ask_grant
/// [`changed`]: AgentHost::changed
/// [`mint`]: AgentHost::mint
pub trait AgentHost: Sync {
    /// Which session the lockbox is in, moved by every unlock and every
    /// seal: an ask settles, a client is let in and a ceremony writes only
    /// in the session it began in.
    type Epoch: Copy + PartialEq + Send + Sync;

    /// `op` under the session lock, over which session it is and its open
    /// store — `None` while sealed.
    fn with_session<T>(&self, op: impl FnOnce(Self::Epoch, Option<&SqliteStore>) -> T) -> T;

    /// `op` under the session lock, over the open store and the cipher its
    /// payloads are sealed with: of the session `at` names, when one is
    /// named, and the host's error when that session — or any — is no
    /// longer the one open.
    fn with_vault<T>(
        &self,
        at: Option<Self::Epoch>,
        op: impl FnOnce(Result<(&SqliteStore, &PayloadCipher)>) -> T,
    ) -> T;

    /// The agents' state, locked: under the session lock, or with no lock
    /// of the host's held but the one its asks are held under.
    fn agents(&self) -> MutexGuard<'_, AgentState>;

    /// The session's first look at the switches, under the agents lock, for
    /// a host that reads them there; a host that reads them before any lock
    /// is taken has nothing to do here.
    fn initialise(&self, held: &mut AgentState);

    /// The writer id the host's audit rows go under.
    fn writer_id(&self) -> String;

    /// Put the grant ask `asking` of `client` to a person and wait for the
    /// answer, with no lock held. `going_up` is the check the ask makes as
    /// it goes up — the epoch it was decided under, and the ask on the
    /// client's record — to be run under the agents lock, taken after
    /// whatever the host's asks are held under and let go before the wait,
    /// so a change of the switches either lands before it (no ask) or finds
    /// the ask up and takes it down. Its `Err` is [`Unasked::Refused`];
    /// another ask in the one place asks are put is [`Unasked::Busy`].
    fn ask_grant(
        &self,
        client: &Client,
        asking: &Asking,
        going_up: impl FnOnce(&mut AgentState) -> std::result::Result<(), &'static str>,
    ) -> std::result::Result<Verdict, Unasked>;

    /// What follows `change`, with the locks let go.
    fn changed(&self, change: Change);

    /// Make the refresh-token exchange `exchange` with no lock held, over
    /// the host's HTTP client and its guards on where that may connect, and
    /// say what the token endpoint issued; a failure is logged by the host,
    /// without token material, and is `TokenUnavailable`. A host that makes
    /// no requests mints nothing.
    fn mint(&self, exchange: &Exchange) -> std::result::Result<Minted, Code> {
        let _ = exchange;
        Err(Code::TokenUnsupported)
    }
}

/// What changed under the locks, for the host to follow up on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// The grants held: one issued, settled, ended or expired. With
    /// `wake_extensions`, the change queued signals the extensions are to be
    /// woken for.
    Grants { wake_extensions: bool },
    /// A switch moved (`change_under_locks`): a grant ask still up would
    /// settle as a no, so the host takes it down, and the grants may have
    /// been revoked with signals queued.
    Access,
    /// A client was let into the open lockbox.
    Clients,
    /// An item was written: the refresh token a token endpoint rotated.
    Items,
}

/// Why a grant ask did not go up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unasked {
    /// Another ask holds the one place asks are put: the client is told to
    /// ask again shortly.
    Busy,
    /// `going_up` refused it, for the reason the `denied` row names: the
    /// switches moved since it was decided.
    Refused(&'static str),
}

/// How long a client whose ask found the dialog taken is told to wait before
/// asking again.
pub const BUSY_RETRY_MS: u64 = 1500;

/// A grant request whose ask found the dialog taken: pending, with when to
/// ask again — and no grant id, since nothing was issued that could be
/// waited on or ended.
pub fn busy_reply() -> GrantReply {
    GrantReply {
        grant_id: String::new(),
        state: State::Pending,
        expires_at_ms: None,
        retry_after_ms: Some(BUSY_RETRY_MS),
        uses: 0,
        items: Vec::new(),
    }
}

// --- a grant request ----------------------------------------------------------------

/// `Host::request_grant`, in its three phases: policy under the session and
/// agents locks ([`decide`]); the ask with them let go, checked as it goes
/// up; and the settle under them again, only if it is still the session that
/// decided it — a lock or a lockbox switch in between makes the yes nobody's.
/// A `token` ask for an item that cannot mint is refused before it goes up
/// ([`refuse_unmintable`]), in the session that decided it. `lockbox` is the
/// open one's id and `extra` the rules the host holds beside it, both read
/// before any lock.
pub fn request_grant<H: AgentHost>(
    host: &H,
    lockbox: &str,
    extra: &[Rule],
    client: &Client,
    req: GrantRequest,
) -> std::result::Result<GrantReply, Code> {
    let writer = host.writer_id();
    let (prepared, epoch) = decide_grant(host, lockbox, &writer, extra, client, req)?;
    let asking = match prepared {
        Prepared::Answered(reply) => return Ok(reply),
        Prepared::Ask(asking) => *asking,
    };
    if asking.grant.modes.contains(&Mode::Token) {
        host.with_vault(Some(epoch), |vault| {
            let (store, cipher) = vault.map_err(|_| Code::GrantDenied)?;
            let mut held = host.agents();
            let ctx = Locked {
                store,
                held: &mut held,
                writer: &writer,
                now: now_ms(),
            };
            refuse_unmintable(ctx, cipher, client, &asking)
        })?;
    }
    // As the ask goes up: a switch that moved since the decision means no
    // ask, and one that moves from here on finds the ask up and refuses it
    // there. The ask goes on the client's record here and nowhere earlier,
    // because the limit is on asks that reach a person: a busy one never
    // gets this far, so asking again once the dialog has closed — which is
    // what "ask again shortly" invites — is not counted against the client.
    let asked = host.ask_grant(client, &asking, |held| {
        held.access_since_for(&client.key, asking.access_epoch)?;
        held.rate(&client.key).record_ask(now_ms());
        Ok(())
    });
    let verdict = match asked {
        Ok(verdict) => verdict,
        // Another decision is on screen. Not a refusal: the client asks
        // again once that dialog has closed.
        Err(Unasked::Busy) => return Ok(busy_reply()),
        Err(Unasked::Refused(reason)) => {
            return refuse_unasked(host, &writer, client, epoch, &asking, reason)
        }
    };
    settle_grant(host, &writer, client, epoch, asking, verdict)
}

// Everything a grant request decides before anyone is asked, under the
// session and agents locks (`decide`): the rate, a grant already held, the
// rules, policy — and the grant itself when policy allows without asking.
// Whatever was served, the host follows up, waking the extensions for a
// grant an agent now holds. The session it was decided in comes back beside
// it: the engine knows no sessions, and an ask settles only in the one that
// asked.
fn decide_grant<H: AgentHost>(
    host: &H,
    lockbox: &str,
    writer: &str,
    extra: &[Rule],
    client: &Client,
    req: GrantRequest,
) -> std::result::Result<(Prepared, H::Epoch), Code> {
    let now = now_ms();
    let (prepared, epoch) = host.with_session(|epoch, store| {
        let store = store.ok_or(Code::DatabaseNotOpened)?;
        let mut held = host.agents();
        host.initialise(&mut held);
        let prepared = decide(
            Locked {
                store,
                held: &mut held,
                writer,
                now,
            },
            lockbox,
            client,
            req,
            extra,
        )?;
        Ok((prepared, epoch))
    })?;
    if matches!(prepared, Prepared::Answered(_)) {
        host.changed(Change::Grants {
            wake_extensions: client.kind != ClientKind::Extension,
        });
    }
    Ok((prepared, epoch))
}

// A grant decided but never asked about: the switches moved between the
// decision and the ask. The refusal goes on record in the session that
// decided it (`deny_unasked`), and nowhere if that session is gone.
fn refuse_unasked<H: AgentHost>(
    host: &H,
    writer: &str,
    client: &Client,
    epoch: H::Epoch,
    asking: &Asking,
    reason: &str,
) -> std::result::Result<GrantReply, Code> {
    let now = now_ms();
    host.with_session(|current, store| {
        if let Some(store) = store.filter(|_| current == epoch) {
            deny_unasked(store, writer, client, asking, reason, now);
        }
    });
    Err(Code::GrantDenied)
}

// The person has answered (or not): under the session lock again, and only
// if it is still the session that asked, the grant is settled (`settle`) —
// active for the one item picked, or denied.
fn settle_grant<H: AgentHost>(
    host: &H,
    writer: &str,
    client: &Client,
    epoch: H::Epoch,
    asking: Asking,
    verdict: Verdict,
) -> std::result::Result<GrantReply, Code> {
    let now = now_ms();
    let reply = host.with_session(|current, store| {
        let store = store.filter(|_| current == epoch).ok_or_else(|| {
            log::warn!("browser host: the vault changed hands while the user decided on a grant");
            Code::GrantDenied
        })?;
        let mut held = host.agents();
        settle(
            Locked {
                store,
                held: &mut held,
                writer,
                now,
            },
            client,
            asking,
            verdict,
        )
    })?;
    host.changed(Change::Grants {
        wake_extensions: client.kind != ClientKind::Extension,
    });
    Ok(reply)
}

// --- the grants held ----------------------------------------------------------------

/// `Host::grant_status`: the state as the log says it. What is due to expire
/// does so first, with its row and its signal, so the reply never says
/// `active` of a grant the next use would find expired.
pub fn grant_status<H: AgentHost>(
    host: &H,
    client: &Client,
    id: &str,
) -> std::result::Result<GrantReply, Code> {
    let writer = host.writer_id();
    let now = now_ms();
    let (reply, flipped) = host.with_session(|_, store| {
        let store = store.ok_or(Code::DatabaseNotOpened)?;
        let mut held = host.agents();
        host.initialise(&mut held);
        let flipped = expire_due(Some(store), &mut held, &writer, now);
        let grant = held
            .grants
            .iter()
            .find(|g| g.id == id && g.client_key == client.key)
            .ok_or(Code::GrantDenied)?;
        let items = candidates_in(store, &grant.items)
            .into_iter()
            .map(|c| c.visible)
            .collect();
        Ok((reply_for(grant, items), flipped))
    })?;
    if flipped {
        host.changed(Change::Grants {
            wake_extensions: true,
        });
    }
    Ok(reply)
}

/// `Host::end_grant`: the client is done with grant `id`, its own or the one
/// its run `run_id` claimed (`Grant::claimed_by_run`), and no other
/// ([`end_grant_by`]).
pub fn end_grant<H: AgentHost>(
    host: &H,
    client: &Client,
    id: &str,
    run_id: Option<&str>,
) -> std::result::Result<(), Code> {
    let may_end = |grant: &Grant| grant.client_key == client.key || grant.claimed_by_run(run_id);
    match end_grant_by(host, id, may_end, r#"{"reason":"agent"}"#) {
        Some(GrantEnd::NotFound) => Err(Code::GrantDenied),
        Some(GrantEnd::Ended | GrantEnd::AlreadyOver) => Ok(()),
        None => Err(Code::DatabaseNotOpened),
    }
}

/// End grant `id` before its window closes, with `detail` on its `revoked`
/// row (`end_grant_in`), if `may_end` lets the caller, who hears of no
/// grant it does not. What it found, or `None` with no lockbox open; the
/// host follows up only an end that changed something.
pub fn end_grant_by<H: AgentHost>(
    host: &H,
    id: &str,
    may_end: impl Fn(&Grant) -> bool,
    detail: &str,
) -> Option<GrantEnd> {
    let writer = host.writer_id();
    let now = now_ms();
    let end = host.with_session(|_, store| {
        let store = store?;
        let mut held = host.agents();
        host.initialise(&mut held);
        Some(end_grant_in(
            Locked {
                store,
                held: &mut held,
                writer: &writer,
                now,
            },
            id,
            may_end,
            detail,
        ))
    })?;
    if end == GrantEnd::Ended {
        host.changed(Change::Grants {
            wake_extensions: true,
        });
    }
    Some(end)
}

/// `Host::visible_items`: what `client`'s own rules and active grants admit
/// in the open lockbox, `open`. A request naming another lockbox is
/// answered with nothing rather than with the open one's items under the
/// wrong name.
pub fn visible_items<H: AgentHost>(
    host: &H,
    open: &str,
    client: &Client,
    lockbox: Option<&str>,
) -> std::result::Result<Vec<VisibleRef>, Code> {
    let now = now_ms();
    host.with_session(|_, store| {
        let store = store.ok_or(Code::DatabaseNotOpened)?;
        let mut held = host.agents();
        host.initialise(&mut held);
        visible_access(&held)?;
        if lockbox.is_some_and(|named| named != open) {
            return Ok(Vec::new());
        }
        visible_in(store, &held, client, open, now)
    })
}

/// `Host::take_signals`: what is queued for `client`, handed over whole.
pub fn take_signals<H: AgentHost>(host: &H, client: &Client) -> Vec<Signal> {
    let mut held = host.agents();
    host.initialise(&mut held);
    held.signals.remove(&client.key).unwrap_or_default()
}

/// `Host::grant_covers`, under the session and agents locks (`covered`):
/// false while sealed.
pub fn grant_covers<H: AgentHost>(
    host: &H,
    client: &Client,
    grant_id: &str,
    item_id: &str,
    mode: Mode,
) -> std::result::Result<bool, Code> {
    with_locked(host, |ctx| {
        covered(ctx, &client.key, grant_id, item_id, mode)
    })
}

/// `Host::client_grant_covers`, under the session and agents locks
/// (`client_covered`): false while sealed.
pub fn client_grant_covers<H: AgentHost>(
    host: &H,
    client: &Client,
    item_id: &str,
    mode: Mode,
) -> std::result::Result<bool, Code> {
    with_locked(host, |ctx| client_covered(ctx, &client.key, item_id, mode))
}

// `check` under the session and agents locks, over the open store, once the
// session has read the switches; false while sealed.
fn with_locked<H: AgentHost>(
    host: &H,
    check: impl FnOnce(Locked<'_>) -> std::result::Result<bool, Code>,
) -> std::result::Result<bool, Code> {
    let writer = host.writer_id();
    let now = now_ms();
    host.with_session(|_, store| {
        let Some(store) = store else {
            return Ok(false);
        };
        let mut held = host.agents();
        host.initialise(&mut held);
        check(Locked {
            store,
            held: &mut held,
            writer: &writer,
            now,
        })
    })
}

/// `Host::report_exposure`: the grant ends now, the log says why, and every
/// extension signs out of the site — when the reporter is the grant's
/// client or the extension served under it, and once
/// (`report_exposure_in`). With the lockbox sealed there is no grant left
/// to end.
pub fn report_exposure<H: AgentHost>(host: &H, client: &Client, grant_id: &str) {
    let writer = host.writer_id();
    let now = now_ms();
    let end = host.with_session(|_, store| {
        let store = store?;
        let mut held = host.agents();
        Some(report_exposure_in(
            Locked {
                store,
                held: &mut held,
                writer: &writer,
                now,
            },
            grant_id,
            &client.key,
        ))
    });
    match end {
        Some(GrantEnd::Ended) => host.changed(Change::Grants {
            wake_extensions: true,
        }),
        Some(GrantEnd::AlreadyOver) | None => {}
        Some(GrantEnd::NotFound) => {
            log::debug!("browser host: exposure reported for {grant_id}, not the reporter's")
        }
    }
}

/// `Host::resolve`: the one reply that carries a value to something other
/// than an extension, made in the same critical section every other release
/// is made in — the switches, the grant, the item and the field checked and
/// the value unsealed under the session and agents locks (`resolved`), so a
/// switch going off cannot interleave with it. `lockbox` is the open one,
/// read before any lock, and `run_id` the run the sidecar says it is.
///
/// A `token` grant with no access token held for the item is served in
/// steps instead, all in the one session: the exchange read under the locks;
/// made by the host with them let go ([`AgentHost::mint`]); what it issued
/// kept under them again (`kept`) — the token held for the item, a rotated
/// refresh token written to it — and the host told of the write; and then
/// the placeholder resolved once more, as any request for a held token is.
/// Keeping comes before the release and does not depend on it: a grant that
/// ended while the exchange was under way is served nothing, and the item
/// still holds the refresh token its endpoint rotated to. One exchange is
/// made at a time: a token endpoint that rotates refresh tokens spends the
/// one it is sent, so two at once would leave one holding a spent one.
/// Whoever waited finds the token the first left held.
pub fn resolve<H: AgentHost>(
    host: &H,
    lockbox: &Lockbox,
    client: &Client,
    run_id: Option<&str>,
    grant_id: &str,
    reference: &Reference,
    ctx: &ResolveContext,
) -> std::result::Result<Zeroizing<String>, Code> {
    let writer = host.writer_id();
    let asked = Resolving {
        lockbox,
        client,
        run_id,
        grant_id,
        reference,
        rctx: ctx,
    };
    let step = |at: Option<H::Epoch>| {
        host.with_vault(at, |vault| {
            let (store, cipher) = vault.map_err(|_| Code::DatabaseNotOpened)?;
            let mut held = host.agents();
            host.initialise(&mut held);
            let locked = Locked {
                store,
                held: &mut held,
                writer: &writer,
                now: now_ms(),
            };
            resolved(locked, cipher, &asked)
        })
    };
    if let Resolution::Value(value) = step(None)? {
        return Ok(value);
    }

    static MINTING: Mutex<()> = Mutex::new(());
    let _minting = MINTING.lock().unwrap_or_else(PoisonError::into_inner);
    let epoch = host
        .with_session(|epoch, store| store.map(|_| epoch))
        .ok_or(Code::DatabaseNotOpened)?;
    let (item_id, exchange) = match step(Some(epoch))? {
        Resolution::Value(value) => return Ok(value),
        Resolution::Mint { item_id, exchange } => (item_id, exchange),
    };
    let issued = host.mint(&exchange)?;
    let written = host.with_vault(Some(epoch), |vault| {
        let (store, cipher) = vault.map_err(|_| Code::DatabaseNotOpened)?;
        let mut held = host.agents();
        let locked = Locked {
            store,
            held: &mut held,
            writer: &writer,
            now: now_ms(),
        };
        kept(locked, cipher, &asked, &item_id, &exchange, issued)
    })?;
    if written {
        host.changed(Change::Items);
    }
    match step(Some(epoch))? {
        Resolution::Value(value) => Ok(value),
        // What was just kept is not a token to hand out: it ends within the
        // margin a held token is kept clear of, or the item moved again.
        Resolution::Mint { .. } => Err(Code::TokenUnavailable),
    }
}

// --- what the host does on its own --------------------------------------------------

/// What the host's timer does at `now`: expire what is due by the wall
/// clock, with an `ended` row and a signal for each grant that flipped
/// (`expire_due`), and let the list forget what ended long enough ago.
/// Whether anything changed: the host follows up, and arms for the next.
pub fn tick<H: AgentHost>(host: &H, now: i64) -> bool {
    let writer = host.writer_id();
    host.with_session(|_, store| {
        let mut held = host.agents();
        let flipped = expire_due(store, &mut held, &writer, now);
        let pruned = held.prune(now);
        flipped || pruned
    })
}

/// The one path a change of either switch goes through, once the host's
/// file says it: under the session and agents locks, `persist` writes the
/// file and applies the change to the switches the session holds, and says
/// whether it changed at all; if it did, in that same section, the epoch
/// moves and, when the open lockbox is cut off by it, every active grant
/// ends with a `revoked` row naming `reason` (`change_under_locks`). Then,
/// with the locks let go, [`Change::Access`]. A `persist` that fails changes
/// nothing.
pub fn change_access<H: AgentHost, T>(
    host: &H,
    reason: &str,
    persist: impl FnOnce(&mut Option<AccessState>) -> Result<(T, bool)>,
) -> Result<T> {
    let writer = host.writer_id();
    let now = now_ms();
    let (value, changed) = host.with_session(|_, store| {
        let mut held = host.agents();
        change_under_locks(store, &mut held, &writer, reason, now, persist)
    })?;
    if changed {
        host.changed(Change::Access);
    }
    Ok(value)
}

/// Take the access of the client holding `key` back, and everything that
/// names it, on record (`forget_client_in`). Then, with the locks let go,
/// what follows any end of a grant — after a write that failed too, for
/// what ended before it. `Locked` with no lockbox open.
pub fn forget_client<H: AgentHost>(host: &H, key: &str) -> Result<()> {
    let writer = host.writer_id();
    let now = now_ms();
    let forgotten = host.with_session(|_, store| -> Result<Result<()>> {
        let store = store.ok_or(Error::Locked)?;
        let mut held = host.agents();
        Ok(forget_client_in(
            Locked {
                store,
                held: &mut held,
                writer: &writer,
                now,
            },
            key,
        ))
    })?;
    host.changed(Change::Grants {
        wake_extensions: true,
    });
    forgotten
}

// --- a client let in ----------------------------------------------------------------

/// Let the client holding `key`, which says it is `who`, into the open
/// lockbox under `name`, once a person said yes: written only if `epoch` is
/// still the session open — the person was asked with the session lock let
/// go, and a seal or a lockbox switch in between makes the yes nobody's —
/// and on the log. A key already in is the record it has. A yes that could
/// not be kept is `AssociationFailed`.
pub fn remember_client<H: AgentHost>(
    host: &H,
    epoch: H::Epoch,
    key: &str,
    possessed: bool,
    who: &Hello,
    name: String,
    driven_by_agent: bool,
) -> std::result::Result<Client, Code> {
    let writer = host.writer_id();
    let now = now_ms();
    let remembered = host.with_session(|current, store| {
        let store = store.filter(|_| current == epoch).ok_or_else(|| {
            log::warn!("browser host: the vault changed hands while the user was asked");
            Code::AssociationFailed
        })?;
        let mut clients = clients_in(store);
        // A key already in — the client lost its own record of the answer
        // and asked again — is the record it has, not a second one. A key
        // only presented where the record proves is refused: a second record
        // under it would inherit every rule that names the key.
        if let Some(known) = clients.iter().find(|c| c.goes_by(key)) {
            return known
                .answers_to(key, possessed)
                .then(|| (known.clone(), false))
                .ok_or(Code::AssociationFailed);
        }
        let client = Client {
            name,
            key: key.to_string(),
            auth_key: possessed.then(|| key.to_string()),
            kind: who.kind,
            platform: who.platform.clone(),
            created_at_ms: now,
            last_seen_at_ms: Some(now),
            agent_id: None,
            driven_by_agent,
            enrolled: false,
        };
        clients.push(client.clone());
        write_clients(store, &clients).map_err(|e| {
            log::warn!("browser host: could not remember the client: {e}");
            Code::AssociationFailed
        })?;
        note(store, &writer, draft(Event::Associated, key, &clients), now);
        Ok((client, true))
    });
    let (client, added) = remembered?;
    if added {
        host.changed(Change::Clients);
    }
    Ok(client)
}

/// `Host::bind_client`, read and written under the session lock so only
/// one of two concurrent asks binds.
pub fn bind_client<H: AgentHost>(
    host: &H,
    key: &str,
    auth_key: &str,
) -> std::result::Result<Client, Code> {
    let writer = host.writer_id();
    let now = now_ms();
    let bound = host.with_session(|_, store| {
        let store = store.ok_or(Code::DatabaseNotOpened)?;
        let mut clients = clients_in(store);
        if clients.iter().any(|c| c.key != key && c.goes_by(auth_key)) {
            return Err(Code::AssociationFailed);
        }
        // An enrolled record is bound to nothing but the key it is filed
        // under, which is the one its sidecar proved to be enrolled.
        let unbound = |c: &&mut Client| {
            c.key == key
                && c.auth_key.is_none()
                && c.kind != ClientKind::Extension
                && (!c.enrolled || c.key == auth_key)
        };
        let client = clients
            .iter_mut()
            .find(unbound)
            .ok_or(Code::AssociationFailed)?;
        client.auth_key = Some(auth_key.to_string());
        let client = client.clone();
        write_clients(store, &clients).map_err(|e| {
            log::warn!("browser host: could not bind the client to its key: {e}");
            Code::AssociationFailed
        })?;
        let mut row = draft(Event::Associated, key, &clients);
        row.detail = Some(json!({ "bound": super::audit::key_fingerprint(auth_key) }).to_string());
        note(store, &writer, row, now);
        Ok(client)
    })?;
    host.changed(Change::Clients);
    Ok(bound)
}

// --- passkeys -----------------------------------------------------------------------

/// `Host::passkey_register`, asking through `consent`: the credential, and
/// the session it was written in.
pub fn passkey_register<H: AgentHost>(
    host: &H,
    client: &Client,
    registration: Registration,
    consent: impl UserConsent + 'static,
) -> std::result::Result<(Value, H::Epoch), Code> {
    let vault = OpenVault::open(host, client, &registration.origin)?;
    let outcome = passkeys::register(&vault, consent, registration);
    Ok((vault.settle(outcome)?, vault.epoch))
}

/// `Host::passkey_get`, asking through `consent`.
pub fn passkey_get<H: AgentHost>(
    host: &H,
    client: &Client,
    assertion: Assertion,
    consent: impl UserConsent + 'static,
) -> std::result::Result<Value, Code> {
    let vault = OpenVault::open(host, client, &assertion.origin)?;
    let outcome = passkeys::assert(&vault, consent, assertion);
    vault.settle(outcome)
}

/// `Host::has_passkey`: whether the open lockbox holds a passkey for `rp_id`.
/// A read under the session lock, and not a use, so no row.
pub fn has_passkey<H: AgentHost>(host: &H, rp_id: &str) -> std::result::Result<bool, Code> {
    host.with_vault(None, |vault| {
        let (store, cipher) = vault.map_err(|_| Code::DatabaseNotOpened)?;
        let held = SessionVault::new(store, cipher).find(rp_id).map_err(|e| {
            log::warn!("browser host: could not read the lockbox's passkeys: {e}");
            Code::PasskeyUnknownError
        })?;
        Ok(!held.is_empty())
    })
}

/// The open lockbox's passkeys, reached one operation at a time. The session
/// lock is taken for each read or write and let go in between, so the person
/// is asked — in the middle of the ceremony — with it let go, as an
/// `associate` asks; and every operation is pinned to the session the
/// ceremony began in, so a seal or a lockbox switch while the person decides
/// fails the write rather than landing it in another vault. Every write
/// commits with the ceremony's `used` row ([`CeremonyLog`]).
struct OpenVault<'h, H: AgentHost> {
    host: &'h H,
    epoch: H::Epoch,
    log: CeremonyLog,
}

impl<'h, H: AgentHost> OpenVault<'h, H> {
    /// The open lockbox for a ceremony `client` runs for the page at
    /// `origin`.
    fn open(host: &'h H, client: &Client, origin: &str) -> std::result::Result<Self, Code> {
        let epoch = host
            .with_session(|epoch, store| store.map(|_| epoch))
            .ok_or(Code::DatabaseNotOpened)?;
        Ok(Self {
            host,
            epoch,
            log: CeremonyLog::new(&host.writer_id(), client, origin),
        })
    }

    fn with<T>(&self, op: impl FnOnce(&SessionVault<'_>) -> Result<T>) -> Result<T> {
        self.host.with_vault(Some(self.epoch), |vault| {
            let (store, cipher) = vault?;
            self.log.vault(store, cipher, op)
        })
    }

    /// The ceremony's `outcome` as it may go out, and what it leaves on the
    /// log, in the session it began in (`CeremonyLog::settle`).
    fn settle(
        &self,
        outcome: std::result::Result<Value, Code>,
    ) -> std::result::Result<Value, Code> {
        self.host.with_session(|current, store| {
            self.log
                .settle(store.filter(|_| current == self.epoch), outcome)
        })
    }
}

impl<H: AgentHost> PasskeyVault for OpenVault<'_, H> {
    fn find(&self, rp_id: &str) -> Result<Vec<Stored>> {
        self.with(|vault| vault.find(rp_id))
    }
    fn insert(&self, passkey: &Passkey) -> Result<()> {
        self.with(|vault| vault.insert(passkey))
    }
    fn update(&self, entry_id: &str, passkey: &Passkey) -> Result<()> {
        self.with(|vault| vault.update(entry_id, passkey))
    }
}
