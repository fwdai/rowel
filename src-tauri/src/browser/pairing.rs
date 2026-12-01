//! The extensions let in.
//!
//! A `meta` row of the vault they were let into, sealed with the rest of it
//! (`rowel_broker::lockbox`, which says why there and not in `settings.json`).
//! Every read and write happens under the session lock, so two approvals
//! cannot each write a list that misses the other's.

use tauri::{AppHandle, Manager};

use super::actions::{Client, ClientKind};
use super::{clients_in, Locked};
use crate::error::Result;
use crate::state::AppState;
use crate::{agents, storage};
use rowel_broker::agents::forget_client_in;
use rowel_broker::lockbox::write_clients;

/// The clients let into the open vault; none while it is locked.
pub fn clients(app: &AppHandle) -> Vec<Client> {
    let state = app.state::<AppState>();
    let session = state.session.lock().unwrap();
    session.store().map(clients_in).unwrap_or_default()
}

/// Mark the extension holding `key` as one in a browser an AI agent drives,
/// or not: every fill it asks for is then a grant
/// ([`Client::driven_by_agent`]). Only an extension carries the mark; an
/// agent never receives a secret to begin with.
pub fn set_driven_by_agent(app: &AppHandle, key: &str, driven: bool) -> Result<()> {
    let state = app.state::<AppState>();
    let session = state.session.lock().unwrap();
    let store = session.store()?;
    let mut clients = clients_in(store);
    let client = clients
        .iter_mut()
        .find(|c| c.key == key && c.kind == ClientKind::Extension)
        .ok_or(crate::error::Error::NotFound)?;
    client.driven_by_agent = driven;
    write_clients(store, &clients)
}

/// Take a client's access to the open vault back, and with it everything
/// that names it — its grants, its standing rules — on record
/// (`forget_client_in`). Then, with the locks let go, what follows any end of
/// a grant: the lists, the timer, and the extensions woken for their
/// sign-outs — after a write that failed too, for what ended before it.
pub fn forget(app: &AppHandle, key: &str) -> Result<()> {
    let state = app.state::<AppState>();
    let writer = storage::install_id(app);
    let now = agents::now_ms();
    let forgotten = {
        let session = state.session.lock().unwrap();
        let store = session.store()?;
        let mut held = state.agents.lock().unwrap();
        forget_client_in(
            Locked {
                store,
                held: &mut held,
                writer: &writer,
                now,
            },
            key,
        )
    };
    agents::grants_changed(app);
    forgotten
}
