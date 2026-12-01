//! The passkey vault a ceremony from the extension runs over, and the prompt
//! it asks the user through.

use serde_json::Value;
use tauri::{AppHandle, Manager};

use super::actions::Client;
use super::consent::ask_passkey;
use super::passkeys::CeremonyLog;
use super::protocol::Code;
use crate::error::Result;
use crate::models::Passkey;
use crate::passkey::store::{PasskeyVault, SessionVault, Stored};
use crate::passkey::{Ceremony, UserConsent};
use crate::session::Epoch;
use crate::state::AppState;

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

/// The open vault's passkeys, reached one operation at a time. The session
/// lock is taken for each read or write and let go in between, so the user is
/// asked — in the middle of the ceremony — with it let go, as `associate`
/// asks; and every operation is pinned to the session the ceremony began in,
/// so a lock or a workspace switch while the user decides fails the write
/// rather than landing it in another vault. Every write commits with the
/// ceremony's `used` row ([`CeremonyLog`]).
pub(super) struct OpenVault {
    pub(super) app: AppHandle,
    pub(super) epoch: Epoch,
    pub(super) log: CeremonyLog,
}

impl OpenVault {
    fn with<T>(&self, op: impl FnOnce(&SessionVault<'_>) -> Result<T>) -> Result<T> {
        let state = self.app.state::<AppState>();
        let session = state.session.lock().unwrap();
        let store = session.store_at(self.epoch)?;
        let cipher = session.payload_cipher()?;
        self.log.vault(store, &cipher, op)
    }

    /// The ceremony's `outcome` as it may go out, and what it leaves on the
    /// log, in the session it began in (`CeremonyLog::settle`).
    pub(super) fn settle(
        &self,
        outcome: std::result::Result<Value, Code>,
    ) -> std::result::Result<Value, Code> {
        let state = self.app.state::<AppState>();
        let session = state.session.lock().unwrap();
        self.log.settle(session.store_at(self.epoch).ok(), outcome)
    }
}

impl PasskeyVault for OpenVault {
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
