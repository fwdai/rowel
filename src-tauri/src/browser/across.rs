//! A person's fill from the lockboxes that are not open.
//!
//! Which lockboxes answer is `aside::answering`: those the ring holds a key
//! for, that are not an org's, and whose switch is on. Each is opened beside
//! the session under the run claim (`crate::aside`), and decided on by the
//! same rule as the open one (`rowel_broker::lockbox::logins_in`), on its own
//! store with its own cipher. The broker says when a request reaches them
//! (`Reach::Answering`): never for an agent, an extension in agent mode or a
//! fill under a grant.
//!
//! A fill must not wait on a sync run: when one holds the claim for longer
//! than a moment, the page is answered from the open lockbox alone. A
//! lockbox that will not open is left out, as search leaves it out. A login
//! from one of them is labelled with its lockbox's name and addressed as
//! `<lockbox id>:<item id>` ([`address`]), which is how its code and an
//! update of it find their way back to that lockbox and no other.
//!
//! What the other lockboxes let in is read once per session and kept
//! ([`AnsweringClients`]): an association is checked on every request, and a
//! fill must not fail because a run holds the claim. It is read again once
//! the session, the ring's keys or the answering lockboxes change, and
//! dropped with every session. A client is let in or forgotten only in the
//! lockbox that is open, and leaving that lockbox ends the session.

use sha2::{Digest, Sha256};
use tauri::{AppHandle, Manager};

use super::actions::{Client, Login};
use super::protocol::Code;
use super::{clients_in, logins_in};
use crate::aside::{self, open_lockbox, Held};
use crate::commands::{self, setup, sync};
use crate::crypto::{PayloadCipher, VaultKey};
use crate::session::Epoch;
use crate::state::AppState;
use crate::store::SqliteStore;
use crate::{auth, locale, settings};
use rowel_broker::lockbox::{save_failed, save_login_in, totp_in};

/// The id a login in lockbox `lockbox` is handed to the extension under.
pub fn address(lockbox: &str, item: &str) -> String {
    format!("{lockbox}:{item}")
}

/// The lockbox and the item an [`address`] names. An id of the open
/// lockbox's never has a colon in it: ids are hex.
pub fn addressed(id: &str) -> Option<(&str, &str)> {
    id.split_once(':')
}

/// The digest an extension knows lockbox `id` by.
pub fn lockbox_hash(id: &str) -> String {
    hex::encode(Sha256::digest(id.as_bytes()))
}

/// The lockboxes that answer a person's fill beside the open one, as found in
/// one session under one set of keys.
pub struct Answering {
    pub epoch: Epoch,
    pub ring: u64,
    pub lockboxes: Vec<Held>,
}

impl Answering {
    /// Found now, while the vault is unlocked.
    fn find(app: &AppHandle) -> Option<Self> {
        let state = app.state::<AppState>();
        let epoch = commands::unlocked_epoch(&state).ok()?;
        let (ring, lockboxes) = aside::answering(app, epoch).ok()?;
        Some(Self {
            epoch,
            ring,
            lockboxes,
        })
    }

    /// `read` over each lockbox in turn, opened beside the session, with the
    /// run claim held (`claim`). Nothing when no claim was had — a run holds
    /// it — or when the session these were found in has ended meanwhile.
    fn read<C, T>(
        &self,
        state: &AppState,
        claim: Option<C>,
        lockbox: Option<&str>,
        mut read: impl FnMut(&Held, &SqliteStore, &PayloadCipher) -> T,
    ) -> Option<Vec<T>> {
        let Some(_claim) = claim else {
            log::info!("a sync run holds the lockboxes; the fill is answered from the open one");
            return None;
        };
        let mut out = Vec::new();
        for held in self
            .lockboxes
            .iter()
            .filter(|held| lockbox.is_none_or(|id| held.id == id))
        {
            match open_lockbox(&held.dir, held.material.clone()) {
                Ok((key, store)) => out.push(read(held, &store, &key.payload_cipher())),
                Err(e) => log::info!("lockbox {} is left out of a fill: {e}", held.id),
            }
        }
        commands::same_session(state, self.epoch).ok()?;
        Some(out)
    }

    /// Every login for the page in each lockbox, in registry order, labelled
    /// with its lockbox's name — `unnamed` for the main lockbox the user never
    /// named — and addressed in it.
    pub fn logins<C>(
        &self,
        state: &AppState,
        claim: Option<C>,
        page_url: &str,
        host: &str,
        unnamed: &str,
    ) -> Vec<Login> {
        let read = self.read(state, claim, None, |held, store, cipher| {
            let name = held.name.as_deref().unwrap_or(unnamed);
            logins_in(store, cipher, page_url, host)
                .into_iter()
                .map(|login| Login {
                    id: address(&held.id, &login.id),
                    lockbox: Some(name.to_string()),
                    ..login
                })
                .collect::<Vec<_>>()
        });
        read.into_iter().flatten().flatten().collect()
    }

    /// The current code of the login `item` in lockbox `lockbox`, when that
    /// is one of these.
    pub fn totp<C>(
        &self,
        state: &AppState,
        claim: Option<C>,
        lockbox: &str,
        item: &str,
    ) -> Option<String> {
        self.read(state, claim, Some(lockbox), |_, store, cipher| {
            totp_in(store, cipher, item)
        })?
        .into_iter()
        .next()
        .flatten()
    }

    /// Over the login `item` of lockbox `lockbox`, one of these, the
    /// username and password the page sent, with a fresh modification time:
    /// what a save over one of the open lockbox's logins writes
    /// (`save_login_in`). For a caller holding the setup step and the run
    /// claim, since a password change interrupted there is rolled back first,
    /// as every write to a lockbox runs it. The lockbox and the key it was
    /// written with, for its sync.
    #[allow(clippy::too_many_arguments)]
    pub fn save(
        self,
        state: &AppState,
        lockbox: &str,
        item: &str,
        url: &str,
        host: &str,
        username: &str,
        password: &str,
        now: &str,
    ) -> std::result::Result<(Held, VaultKey), Code> {
        let epoch = self.epoch;
        let held = self
            .lockboxes
            .into_iter()
            .find(|held| held.id == lockbox)
            .ok_or(Code::NoValidUuidProvided)?;
        auth::recover_interrupted_rekey_in(&held.dir).map_err(save_failed)?;
        let (key, store) = open_lockbox(&held.dir, held.material.clone()).map_err(save_failed)?;
        commands::same_session(state, epoch).map_err(save_failed)?;
        let cipher = key.payload_cipher();
        save_login_in(
            &store,
            &cipher,
            Some(item),
            url,
            host,
            username,
            password,
            now,
        )?;
        Ok((held, key))
    }

    /// The clients these lockboxes let in that fill for a person.
    pub fn clients<C>(&self, state: &AppState, claim: Option<C>) -> Option<Vec<Client>> {
        let read = self.read(state, claim, None, |_, store, _| clients_in(store))?;
        Some(
            read.into_iter()
                .flatten()
                .filter(Client::fills_for_a_person)
                .collect(),
        )
    }

    /// Of `held`, the first digest that is one of these lockboxes'.
    pub fn hash(&self, held: &[String]) -> Option<String> {
        self.lockboxes
            .iter()
            .map(|lockbox| lockbox_hash(&lockbox.id))
            .find(|hash| held.contains(hash))
    }

    fn read_under(&self) -> ReadUnder {
        ReadUnder {
            epoch: self.epoch,
            ring: self.ring,
            lockboxes: self.lockboxes.iter().map(|held| held.id.clone()).collect(),
        }
    }

    /// Keep `clients` as these lockboxes' for the session, unless it ended or
    /// the ring's keys changed since they were found. Under the session guard
    /// and then the ring's, so it lands before a lock drops what is kept or
    /// not at all.
    pub fn remember(&self, state: &AppState, clients: &[Client]) {
        let session = state.session.lock().unwrap();
        if session.epoch() != self.epoch {
            return;
        }
        let ring = state.keyring.lock().unwrap();
        if ring.generation() != self.ring {
            return;
        }
        state.answering_clients.lock().unwrap().read = Some((self.read_under(), clients.to_vec()));
    }
}

/// What the answering lockboxes' clients were read under.
#[derive(Clone, PartialEq, Debug)]
struct ReadUnder {
    epoch: Epoch,
    ring: u64,
    lockboxes: Vec<String>,
}

/// The clients the answering lockboxes let in, as last read in this session.
/// Taken after the keyring's lock, never before it.
#[derive(Default)]
pub struct AnsweringClients {
    read: Option<(ReadUnder, Vec<Client>)>,
}

impl AnsweringClients {
    fn get(&self, under: &ReadUnder) -> Option<Vec<Client>> {
        self.read
            .as_ref()
            .filter(|(read, _)| read == under)
            .map(|(_, clients)| clients.clone())
    }

    /// Drop what is kept: the session ended.
    pub fn clear(&mut self) {
        self.read = None;
    }
}

/// The logins for the page in the lockboxes that answer beside the open one.
/// The open lockbox's logins and then the others', unless the session they
/// were read in (`epoch`) has ended. Reading the others waits for a sync's
/// claim and opens their databases, and a lock can land in that time: the
/// open lockbox's logins were read before it and hold passwords of a session
/// that is over, so none of them is sent either.
pub fn unless_ended(
    state: &AppState,
    epoch: Epoch,
    mut open: Vec<Login>,
    beside: Vec<Login>,
) -> Vec<Login> {
    if commands::same_session(state, epoch).is_err() {
        return Vec::new();
    }
    open.extend(beside);
    open
}

pub fn logins(app: &AppHandle, page_url: &str, host: &str) -> Vec<Login> {
    let Some(answering) = Answering::find(app) else {
        return Vec::new();
    };
    if answering.lockboxes.is_empty() {
        return Vec::new();
    }
    let state = app.state::<AppState>();
    answering.logins(
        &state,
        sync::aside_for_fill(app),
        page_url,
        host,
        unnamed(app),
    )
}

/// The code of the login `item` in lockbox `lockbox`, when it answers.
pub fn totp(app: &AppHandle, lockbox: &str, item: &str) -> Option<String> {
    let answering = Answering::find(app)?;
    let state = app.state::<AppState>();
    answering.totp(&state, sync::aside_for_fill(app), lockbox, item)
}

/// Save over the login `item` in lockbox `lockbox`, when it answers, and sync
/// that lockbox as a move into it is synced. A save waits for a sync run the
/// way a move does, and is refused while a password change or another step
/// holds the setup step.
pub fn save(
    app: &AppHandle,
    (lockbox, item): (&str, &str),
    url: &str,
    host: &str,
    username: &str,
    password: &str,
) -> std::result::Result<(), Code> {
    let answering = Answering::find(app).ok_or(Code::NoValidUuidProvided)?;
    let state = app.state::<AppState>();
    let step = setup::begin_step(&state).map_err(save_failed)?;
    let claim = sync::wait_aside(app).map_err(save_failed)?;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let (held, key) = answering.save(&state, lockbox, item, url, host, username, password, &now)?;
    drop(step);
    aside::sync_after(app, held, key, claim);
    Ok(())
}

/// The clients the answering lockboxes let in, from what this session kept
/// or read now. None while a run holds the claim and nothing was kept.
pub fn clients(app: &AppHandle) -> Vec<Client> {
    let Some(answering) = Answering::find(app) else {
        return Vec::new();
    };
    if answering.lockboxes.is_empty() {
        return Vec::new();
    }
    let state = app.state::<AppState>();
    let kept = state
        .answering_clients
        .lock()
        .unwrap()
        .get(&answering.read_under());
    if let Some(kept) = kept {
        return kept;
    }
    match answering.clients(&state, sync::aside_for_fill(app)) {
        Some(clients) => {
            answering.remember(&state, &clients);
            clients
        }
        None => Vec::new(),
    }
}

/// Of the digests an extension holds, one of an answering lockbox's.
pub fn hash(app: &AppHandle, held: &[String]) -> Option<String> {
    Answering::find(app)?.hash(held)
}

/// Drop what the session kept of the answering lockboxes. Called as every
/// session ends, under its guard.
pub fn session_ended(app: &AppHandle) {
    app.state::<AppState>()
        .answering_clients
        .lock()
        .unwrap()
        .clear();
}

/// What the main lockbox is called while the user has not named it, in every
/// language the app ships: the "Personal" the webview shows for it
/// (`src/i18n/locales/*.json`), copied here as the tray copies its labels.
const UNNAMED: [(&str, &str); 10] = [
    ("en-US", "Personal"),
    ("de-DE", "Persönlich"),
    ("fr-FR", "Personnel"),
    ("pl-PL", "Osobista"),
    ("pt-BR", "Pessoal"),
    ("ru-RU", "Личное"),
    ("sv-SE", "Personlig"),
    ("tr-TR", "Kişisel"),
    ("uk-UA", "Особисте"),
    ("zh-CN", "个人"),
];

fn unnamed(app: &AppHandle) -> &'static str {
    unnamed_in(&locale::resolve_preferred(
        settings::current(app).locale.as_deref(),
    ))
}

fn unnamed_in(tag: &str) -> &'static str {
    UNNAMED
        .iter()
        .find(|(shipped, _)| *shipped == tag)
        .map_or(UNNAMED[0].1, |(_, label)| label)
}

#[cfg(test)]
mod tests;
