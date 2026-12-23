//! The in-process harness the end-to-end tests share: the broker's own
//! `Connection<Mock>` as the transport, a key file in a temporary directory,
//! and an [`Agent`] of either role over it, so `mcp`, `run` and `hook` are
//! driven exactly as the binary drives them, against the scripted host.

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use rowel_broker::actions::Connection;
use rowel_broker::client::Transport;
use rowel_broker::testing::{Dialog, GrantAnswer, Mock};

use crate::agent::Agent;
use crate::keys::{ClientKey, Keys, Role};

/// The broker's own connection, shared with the test so the scripted host
/// can be read after the client has spoken to it. Behind a mutex rather than
/// a `RefCell` so the proxy's tests can drive it from the runtime's threads.
#[derive(Clone)]
pub struct Shared(pub Arc<Mutex<Connection<Mock>>>);

impl Transport for Shared {
    fn roundtrip(&mut self, request: &[u8]) -> io::Result<Vec<u8>> {
        self.0.lock().unwrap().roundtrip(request)
    }
}

/// The key the agent tests are known under, and the name.
pub const AGENT_KEY: &str = "agent-id-key";
pub const AGENT_NAME: &str = "Claude Code";
/// The key the sidecar tests are known under, and the name.
pub const SIDECAR_KEY: &str = "sidecar-id-key";
pub const SIDECAR_NAME: &str = "Rowel CLI";

pub struct Harness {
    pub _dir: tempfile::TempDir,
    pub key_path: PathBuf,
    pub role: Role,
    pub link: Shared,
    pub agent: Agent<Shared>,
}

impl Harness {
    /// The key file the client keeps, as a second handle on it. The file
    /// backend alone: a test never touches a developer's keychain.
    pub fn keys(&self) -> Keys {
        Keys::in_file(self.role, self.key_path.clone())
    }

    /// The client the next `rowel` process would be: the same key, over the
    /// same host, in a run of its own. Its callers run a shell as the child,
    /// so they and it are built only where there is one.
    #[cfg(unix)]
    pub fn another_process(&self) -> Agent<Shared> {
        let link = self.link.clone();
        Agent::sidecar(Box::new(move || Ok(link.clone())), self.keys())
    }

    /// The host, to read what it saw.
    pub fn host(&self) -> MutexGuard<'_, Connection<Mock>> {
        self.link.0.lock().unwrap()
    }
}

/// A client of `role` over `mock`. `known` writes the key file the way a
/// previous run would have left it, with the name the host knows the key
/// under; pair it with `Mock::known_agent` / `known_sidecar` for that key.
pub fn harness(mock: Mock, role: Role, known: bool) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join(role.file_name());
    let (key, name, platform) = match role {
        Role::Agent => (AGENT_KEY, AGENT_NAME, "claude-code"),
        Role::Sidecar => (SIDECAR_KEY, SIDECAR_NAME, "cli"),
    };
    if known {
        Keys::in_file(role, key_path.clone())
            .save(&ClientKey::new(key, name))
            .unwrap();
    }
    let link = Shared(Arc::new(Mutex::new(Connection::new(mock))));
    let connector = link.clone();
    let agent = Agent::new(
        Box::new(move || Ok(connector.clone())),
        Keys::in_file(role, key_path.clone()),
        platform.into(),
        name.into(),
    );
    Harness {
        _dir: dir,
        key_path,
        role,
        link,
        agent,
    }
}

/// A sidecar the host has enrolled, over `mock`: its record is filed under
/// [`SIDECAR_KEY`] and proves the pair in the key file, as an enrolled
/// sidecar's always does.
pub fn known_sidecar(mock: Mock) -> Harness {
    let key = ClientKey::mint(SIDECAR_NAME);
    let mock = mock.known_sidecar(SIDECAR_NAME, SIDECAR_KEY);
    let filed = |c: &&mut rowel_broker::actions::Client| c.key == SIDECAR_KEY;
    if let Some(sidecar) = mock.clients.borrow_mut().iter_mut().find(filed) {
        sidecar.auth_key = Some(key.key.clone());
    }
    let harness = harness(mock, Role::Sidecar, false);
    harness.keys().save(&key).unwrap();
    harness
}

/// A known agent whose grant requests wait on `dialog` until the test
/// answers it, then are answered `answer`. Its first connection is the
/// harness's; every later one — a withdrawal's, opened while the first is
/// blocked on the dialog — reaches a host of its own that knows the same
/// agent and shares the dialog, as a real app's connections share its slot.
pub fn waiting_agent(answer: GrantAnswer, dialog: &Arc<Dialog>) -> Harness {
    let known = || Mock::unlocked().known_agent(AGENT_NAME, AGENT_KEY, "claude-code");
    let mut harness = harness(
        Mock {
            grant_answer: answer,
            dialog: Some(dialog.clone()),
            ..known()
        },
        Role::Agent,
        true,
    );
    let side = Shared(Arc::new(Mutex::new(Connection::new(Mock {
        dialog: Some(dialog.clone()),
        ..known()
    }))));
    let main = harness.link.clone();
    let first = AtomicBool::new(true);
    harness.agent = Agent::new(
        Box::new(move || {
            Ok(if first.swap(false, Ordering::SeqCst) {
                main.clone()
            } else {
                side.clone()
            })
        }),
        harness.keys(),
        "claude-code".into(),
        AGENT_NAME.into(),
    );
    harness
}
