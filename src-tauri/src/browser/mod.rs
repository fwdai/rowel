//! The browser extension host.
//!
//! Rowel speaks the KeePassXC-Browser protocol, so the stock KeePassXC-Browser
//! extension fills logins from a Rowel vault with no extension code of our
//! own. The browser launches this binary as the extension's native messaging
//! host (`proxy`), which relays stdio to the running app over a local socket
//! (`server`); the app answers each request from the open vault (`actions`)
//! inside the protocol's sealed envelope (`protocol`). Browsers find the host
//! through the manifests `manifest` writes when the user turns this on.
//!
//! What the extension can reach is what the user could copy: the logins for
//! the site it is on, a TOTP code, a generated password, and the lock — and
//! it can save the login the user just typed into a page. It can also ask for
//! a passkey to be created or used (`passkeys`), which the user answers one
//! ceremony at a time; the private key never leaves the app. An extension gets
//! in by the user naming it in a dialog; after that its identification key,
//! kept inside the lockbox it was let into, is what it proves itself with —
//! to that lockbox, and, filling for a person under a pairing that roams, to
//! every lockbox that fills beside it (`beside`).
//!
//! The app's side of it: the vault as the protocol's host (`host`), over the
//! broker's host shell (`rowel_broker::agents::host`); a person's fill from
//! the lockboxes beside the open one (`beside`); the one consent slot
//! every ask waits in, and the prompt a passkey ceremony asks through
//! (`consent`); the clients let in (`pairing`); where the Safari
//! extension's socket is (`safari`); and the refresh-token exchange a
//! `token` grant is served with (`token`).

pub(crate) mod beside;
mod consent;
mod host;
mod pairing;
mod safari;
pub mod server;
#[cfg(test)]
mod tests;
mod token;
mod unlock;

use std::path::Path;

// The protocol's half, the grant engine and the lockbox-side functions are
// the broker crate's, so the app, a headless broker and a server link the
// same code; they are reached here under the paths they had.
pub use rowel_broker::agents::{
    client_covered, covered, decide, outcome, resolved, settle, visible_in, Asking, Candidate,
    GrantAnswer, Lockbox, Locked, Prepared, Verdict,
};
pub use rowel_broker::lockbox::{clients_in, env_var, item_by_name, logins_in};
pub use rowel_broker::socket::{root_dir, socket_name, IDENTIFIER, SOCKET_FILE, SUN_PATH_MAX};
pub use rowel_broker::{actions, frame, manifest, passkeys, protocol};

pub use self::actions::Client;
pub use self::consent::{
    ask, ask_passkey, ask_remote_grant, grant_ask_needs_step_up, refuse_grant_ask, respond,
    respond_grant, respond_passkey, Busy, Pairing, StepUp, CONSENT_TIMEOUT,
};
pub use self::host::AppHost;
pub use self::pairing::{clients, forget, set_driven_by_agent};
pub use self::safari::{group_container, group_socket_dir, safari_socket_dir, SafariSocketError};
pub use self::unlock::{finished as unlock_finished, Outcome as UnlockOutcome};

// The consent slot's workings, the grant dialog's targets and the client
// kinds, for the tests.
#[cfg(test)]
use self::actions::ClientKind;
#[cfg(test)]
use self::consent::{busy_refusal, Answer, AskKind, NotAsked, Pending};
#[cfg(test)]
use self::host::ask_target;
#[cfg(test)]
use rowel_broker::agents::host::busy_reply;

// --- the browsers' manifests --------------------------------------------------------

/// Register the host with this machine's browsers (`manifest::install`) — but
/// not from an e2e run, a debug build over a throwaway data directory, whose
/// manifest would take the browsers' registration over from the Rowel
/// installed on the machine running the suite. Nor from a portable copy: the
/// registration is a registry key on Windows, naming an executable that is
/// gone with the drive it came on.
pub fn register_host(root: &Path, compat: bool) {
    if registers() {
        manifest::install(root, compat);
    }
}

/// Take the registration back (`manifest::remove`), with the same exceptions.
pub fn unregister_host(root: &Path) {
    if registers() {
        manifest::remove(root);
    }
}

fn registers() -> bool {
    !e2e_run() && crate::storage::portable_root().is_none()
}

// A debug build with `ROWEL_E2E=1`: `tauri dev` is a debug build too, so the
// variable is what tells the suite's run from a developer's.
fn e2e_run() -> bool {
    cfg!(debug_assertions) && std::env::var("ROWEL_E2E").as_deref() == Ok("1")
}
