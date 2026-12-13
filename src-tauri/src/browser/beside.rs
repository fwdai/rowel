//! A person's fill from the lockboxes beside the open one.
//!
//! Which lockboxes fill beside the open one is `aside::filling`: those the
//! ring holds a key for, that are not an org's, and whose switch is on. Each
//! is opened beside the session (`crate::aside`) and decided on by the same
//! rule as the open one (`rowel_broker::lockbox::logins_in`), on its own
//! store with its own cipher. The broker says when a request reaches them
//! (`Reach::All`): never for an agent, an extension in agent mode or a fill
//! under a grant, and only under a pairing that roams.
//!
//! A pairing roams from a lockbox without agent access
//! (`Workspace::pairings_roam`): a browser the user paired there is theirs in
//! every lockbox that fills. One made in a lockbox that serves agents stays
//! in it.
//!
//! A fill reads those lockboxes without the run claim (`sync::read_beside`),
//! so the open lockbox's own sync run does not hold it up. Only something
//! that may have one of their databases open does — a move, a nearby step, a
//! password change — and when that lasts longer than a moment the page is
//! answered from the open lockbox alone. A lockbox that will not open is left
//! out, as search leaves it out. A login from one of them is labelled with
//! its lockbox's name and addressed as `<lockbox id>:<item id>`
//! ([`address`]), which is how its code and an update of it find their way
//! back to that lockbox and no other.
//!
//! The roaming pairings of the lockboxes beside the open one are read once
//! per session and kept ([`RoamingBeside`]), since an association is checked
//! on every request. They are read again once the session or those lockboxes
//! change, and dropped with every session. A client is let in or forgotten
//! only in the lockbox that is open, and leaving that lockbox ends the
//! session.

use sha2::{Digest, Sha256};
use tauri::{AppHandle, Manager};

use super::actions::{Client, Login};
use super::protocol::Code;
use super::{clients_in, logins_in};
use crate::aside::{self, open_lockbox, Held};
use crate::commands::sync::BesideRead;
use crate::commands::{self, setup, sync};
use crate::crypto::{PayloadCipher, VaultKey};
use crate::session::Epoch;
use crate::state::AppState;
use crate::store::SqliteStore;
use crate::workspace::Workspace;
use crate::{auth, tray};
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

/// What a person's fill is answered from beside the open lockbox, as found in
/// one session.
pub struct Beside {
    pub epoch: Epoch,
    /// Whether a pairing made in the open lockbox roams.
    pub open_roams: bool,
    /// The lockboxes that fill beside the open one, each with its registry
    /// record, in registry order.
    pub lockboxes: Vec<(Workspace, Held)>,
}

impl Beside {
    /// Found now, while the vault is unlocked.
    fn find(app: &AppHandle) -> Option<Self> {
        let state = app.state::<AppState>();
        let epoch = commands::unlocked_epoch(&state).ok()?;
        let filling = aside::filling(app, epoch).ok()?;
        Some(Self {
            epoch,
            open_roams: filling.open.pairings_roam(),
            lockboxes: filling.beside,
        })
    }

    /// `read` over each lockbox `of` picks, in turn, opened beside the
    /// session under the fill's hold on them (`sync::read_beside`). Nothing
    /// when the session these were found in has ended meanwhile.
    fn read<T>(
        &self,
        state: &AppState,
        _reading: &BesideRead<'_>,
        of: impl Fn(&Workspace) -> bool,
        mut read: impl FnMut(&Workspace, &SqliteStore, &PayloadCipher) -> T,
    ) -> Option<Vec<T>> {
        let mut out = Vec::new();
        for (workspace, held) in self.lockboxes.iter().filter(|(workspace, _)| of(workspace)) {
            match open_lockbox(&held.dir, held.material.clone()) {
                Ok((key, store)) => out.push(read(workspace, &store, &key.payload_cipher())),
                Err(e) => log::info!("lockbox {} is left out of a fill: {e}", held.id),
            }
        }
        commands::same_session(state, self.epoch).ok()?;
        Some(out)
    }

    /// Every login for the page in each lockbox, in registry order, labelled
    /// with its lockbox's name — `unnamed` for the main lockbox the user never
    /// named — and addressed in it.
    pub fn logins(
        &self,
        state: &AppState,
        reading: &BesideRead<'_>,
        page_url: &str,
        host: &str,
        unnamed: &str,
    ) -> Vec<Login> {
        let read = self.read(
            state,
            reading,
            |_| true,
            |workspace, store, cipher| {
                let name = workspace.name.as_deref().unwrap_or(unnamed);
                logins_in(store, cipher, page_url, host)
                    .into_iter()
                    .map(|login| Login {
                        id: address(&workspace.id, &login.id),
                        lockbox: Some(name.to_string()),
                        ..login
                    })
                    .collect::<Vec<_>>()
            },
        );
        read.into_iter().flatten().flatten().collect()
    }

    /// The current code of the login `item` in lockbox `lockbox`, when that
    /// is one of these.
    pub fn totp(
        &self,
        state: &AppState,
        reading: &BesideRead<'_>,
        lockbox: &str,
        item: &str,
    ) -> Option<String> {
        self.read(
            state,
            reading,
            |workspace| workspace.id == lockbox,
            |_, store, cipher| totp_in(store, cipher, item),
        )?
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
        let (_, held) = self
            .lockboxes
            .into_iter()
            .find(|(workspace, _)| workspace.id == lockbox)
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

    /// The ids of the lockboxes whose pairings roam.
    fn roaming(&self) -> Vec<String> {
        self.lockboxes
            .iter()
            .filter(|(workspace, _)| workspace.pairings_roam())
            .map(|(workspace, _)| workspace.id.clone())
            .collect()
    }

    /// The clients the lockboxes whose pairings roam let in, that fill for a
    /// person; and whether every one of those lockboxes was read.
    pub fn roaming_clients(
        &self,
        state: &AppState,
        reading: &BesideRead<'_>,
    ) -> Option<(Vec<Client>, bool)> {
        let read = self.read(state, reading, Workspace::pairings_roam, |_, store, _| {
            clients_in(store)
        })?;
        let whole = read.len() == self.roaming().len();
        let clients = read
            .into_iter()
            .flatten()
            .filter(Client::fills_for_a_person)
            .collect();
        Some((clients, whole))
    }

    /// Of `held`, the first digest that is one of the lockboxes' whose
    /// pairings roam.
    pub fn roaming_hash(&self, held: &[String]) -> Option<String> {
        self.roaming()
            .iter()
            .map(|id| lockbox_hash(id))
            .find(|hash| held.contains(hash))
    }

    /// Keep `clients` as the roaming pairings of these lockboxes for the
    /// session, unless it has ended. Under the session guard, so it lands
    /// before a lock drops what is kept or not at all.
    pub fn remember(&self, state: &AppState, clients: &[Client]) {
        let session = state.session.lock().unwrap();
        if session.epoch() != self.epoch {
            return;
        }
        state.roaming_beside.lock().unwrap().0 = Some(Kept {
            epoch: self.epoch,
            lockboxes: self.roaming(),
            clients: clients.to_vec(),
        });
    }
}

/// The roaming pairings of the lockboxes beside the open one, as last read in
/// this session. Taken after the session's lock, never before it.
#[derive(Default)]
pub struct RoamingBeside(Option<Kept>);

struct Kept {
    epoch: Epoch,
    lockboxes: Vec<String>,
    clients: Vec<Client>,
}

impl RoamingBeside {
    /// What was kept, when it was read in the session and from the lockboxes
    /// `beside` was found in.
    fn get(&self, beside: &Beside) -> Option<Vec<Client>> {
        self.0
            .as_ref()
            .filter(|kept| kept.epoch == beside.epoch && kept.lockboxes == beside.roaming())
            .map(|kept| kept.clients.clone())
    }
}

/// The logins for the page in the lockboxes that fill beside the open one.
/// The open lockbox's logins and then the others', unless the session they
/// were read in (`epoch`) has ended. Reading the others opens their
/// databases, and a lock can land in that time: the open lockbox's logins
/// were read before it and hold passwords of a session that is over, so none
/// of them is sent either.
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
    let Some(beside) = Beside::find(app).filter(|beside| !beside.lockboxes.is_empty()) else {
        return Vec::new();
    };
    let state = app.state::<AppState>();
    let Some(reading) = sync::read_beside(&state) else {
        return Vec::new();
    };
    beside.logins(&state, &reading, page_url, host, tray::unnamed_lockbox(app))
}

/// The code of the login `item` in lockbox `lockbox`, when it fills beside
/// the open one.
pub fn totp(app: &AppHandle, lockbox: &str, item: &str) -> Option<String> {
    let beside = Beside::find(app)?;
    let state = app.state::<AppState>();
    let reading = sync::read_beside(&state)?;
    beside.totp(&state, &reading, lockbox, item)
}

/// Save over the login `item` in lockbox `lockbox`, when it fills beside the
/// open one, and sync that lockbox as a move into it is synced. A save waits
/// for a sync run the way a move does, and is refused while a password change
/// or another step holds the setup step.
pub fn save(
    app: &AppHandle,
    (lockbox, item): (&str, &str),
    url: &str,
    host: &str,
    username: &str,
    password: &str,
) -> std::result::Result<(), Code> {
    let beside = Beside::find(app).ok_or(Code::NoValidUuidProvided)?;
    let state = app.state::<AppState>();
    let step = setup::begin_step(&state).map_err(save_failed)?;
    let claim = sync::wait_aside(app).map_err(save_failed)?;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let (held, key) = beside.save(&state, lockbox, item, url, host, username, password, &now)?;
    drop(step);
    aside::sync_after(app, held, key, claim);
    Ok(())
}

/// The clients whose pairing roams: those let in by a lockbox without agent
/// access, `open` being the open lockbox's own. The lockboxes beside it are
/// answered from what this session kept or read now, and not at all while
/// one of them is in use and nothing was kept. A read that left a lockbox out
/// is not kept, so the next request reads again.
pub fn roaming_clients(app: &AppHandle, open: impl FnOnce() -> Vec<Client>) -> Vec<Client> {
    let Some(beside) = Beside::find(app) else {
        return Vec::new();
    };
    let state = app.state::<AppState>();
    let mut roaming = if beside.open_roams {
        open()
    } else {
        Vec::new()
    };
    if beside.roaming().is_empty() {
        return roaming;
    }
    let kept = state.roaming_beside.lock().unwrap().get(&beside);
    let read = kept.or_else(|| {
        let (clients, whole) = {
            let reading = sync::read_beside(&state)?;
            beside.roaming_clients(&state, &reading)?
        };
        if whole {
            beside.remember(&state, &clients);
        }
        Some(clients)
    });
    roaming.extend(read.unwrap_or_default());
    roaming
}

/// Of the digests an extension holds, one of a lockbox beside the open one
/// whose pairings roam.
pub fn roaming_hash(app: &AppHandle, held: &[String]) -> Option<String> {
    Beside::find(app)?.roaming_hash(held)
}

/// Drop what the session kept of the lockboxes beside the open one. Called
/// as every session ends, under its guard.
pub fn session_ended(app: &AppHandle) {
    app.state::<AppState>().roaming_beside.lock().unwrap().0 = None;
}

#[cfg(test)]
mod tests;
