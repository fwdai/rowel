//! The SSH agent's listener: the broker's agent (`rowel_broker::ssh`) on
//! its own socket in the data directory, over the open vault, every
//! signature asked for through the consent slot as any grant is.
//!
//! Started once, the first time the switch is on — at launch, or when it is
//! turned on in Settings — and up for the rest of the process, as the
//! browser host's listener is: off, a connection is dropped as it arrives,
//! and one already up ends at its next message (`ssh::serve`).

use std::sync::atomic::{AtomicBool, Ordering};

use interprocess::local_socket::traits::ListenerExt;
use tauri::AppHandle;

use rowel_broker::server::bind_ssh_agent;
use rowel_broker::ssh::{self, peer, SshHost};

use crate::browser::AppHost;
use crate::{agents, settings, storage, workspace};

static STARTED: AtomicBool = AtomicBool::new(false);

/// Whether the SSH agent's switch is on.
pub fn enabled(app: &AppHandle) -> bool {
    settings::current(app).browser.ssh_agent.enabled
}

/// Start listening, once. A socket that will not bind is logged and leaves
/// the agent unreachable; the next time the switch is turned on tries again.
pub fn start(app: &AppHandle) {
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let app = app.clone();
    let spawned = std::thread::Builder::new()
        .name("ssh-agent".into())
        .spawn(move || {
            let listener = storage::root_dir(&app)
                .map_err(|e| std::io::Error::other(e.to_string()))
                .and_then(|root| bind_ssh_agent(&root));
            let listener = match listener {
                Ok(listener) => listener,
                Err(e) => {
                    log::warn!("ssh agent: could not listen: {e}");
                    STARTED.store(false, Ordering::SeqCst);
                    return;
                }
            };
            log::info!("ssh agent: listening");
            for incoming in listener.incoming() {
                let stream = match incoming {
                    Ok(stream) => stream,
                    Err(e) => {
                        log::warn!("ssh agent: a connection failed: {e}");
                        continue;
                    }
                };
                // Turned off since: the stream drops here, unanswered.
                if !enabled(&app) {
                    continue;
                }
                let app = app.clone();
                let served = std::thread::Builder::new()
                    .name("ssh-agent-connection".into())
                    .spawn(move || {
                        let client = ssh::client(peer::process(&stream).as_deref());
                        ssh::serve(&AppHost(app), stream, &client);
                    });
                if let Err(e) = served {
                    log::warn!("ssh agent: could not serve a connection: {e}");
                }
            }
        });
    if let Err(e) = spawned {
        log::warn!("ssh agent: could not start: {e}");
        STARTED.store(false, Ordering::SeqCst);
    }
}

// The open lockbox is read as every other request of the host's reads it:
// the switches into the session first (`agents::initialise`), under
// `workspace_lock`, before any lock the engine takes.
impl SshHost for AppHost {
    fn ssh_enabled(&self) -> bool {
        enabled(&self.0)
    }

    fn open_lockbox(&self) -> String {
        agents::initialise(&self.0);
        workspace::active_id(&self.0)
    }

    fn known_hosts(&self) -> String {
        ssh::user_known_hosts()
    }
}
