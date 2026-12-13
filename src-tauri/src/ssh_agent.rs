//! The SSH agent's listener: the broker's agent (`rowel_broker::ssh`) on
//! its own socket in the data directory, over the open vault, every
//! signature asked for through the consent slot as any grant is.
//!
//! Bound once, the first time the switch is on — at launch, or when it is
//! turned on in Settings — and up for the rest of the process, as the shared
//! broker's listener is and under the same one-broker lock
//! (`browser::server::reconcile`): off, a connection is dropped as it
//! arrives, and one already up ends at its next message (`ssh::serve`).

use std::io;
use std::path::Path;

use interprocess::local_socket::traits::ListenerExt;
use tauri::AppHandle;

use rowel_broker::server::bind_ssh_agent;
use rowel_broker::ssh::{self, peer, SshHost};

use crate::browser::AppHost;
use crate::{agents, settings, workspace};

/// Whether the SSH agent's switch is on.
pub fn enabled(app: &AppHandle) -> bool {
    settings::current(app).browser.ssh_agent.enabled
}

/// Bind the agent's socket in `root` and serve it from a thread of its own.
/// The caller holds the one-broker lock, so a socket file already there is a
/// dead process's.
pub fn listen(root: &Path, app: &AppHandle) -> io::Result<()> {
    let listener = bind_ssh_agent(root)?;
    let app = app.clone();
    std::thread::Builder::new()
        .name("ssh-agent".into())
        .spawn(move || {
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
        })?;
    Ok(())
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
