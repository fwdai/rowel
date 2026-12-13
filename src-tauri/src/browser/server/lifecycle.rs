//! The process-wide listener and browser registration change independently.

use std::io;

use rowel_broker::actions::ClientAccess;
use rowel_broker::server::Lock;

// A bound listener lives for the process, alongside the one-broker lock.
// When both features are off it refuses new streams and the broker ends
// existing connections at their next request. Re-enabling reuses it.
pub(super) struct Runtime {
    lock: Option<Lock>,
    // None until manifests have been requested, then the KeePassXC choice.
    registration: Option<bool>,
    #[cfg(target_os = "macos")]
    pub(super) safari_started: bool,
}

impl Runtime {
    pub(super) const fn new() -> Self {
        Self {
            lock: None,
            registration: None,
            #[cfg(target_os = "macos")]
            safari_started: false,
        }
    }

    pub(super) fn apply(
        &mut self,
        access: ClientAccess,
        compat: bool,
        register: impl FnOnce(Option<bool>),
        start: impl FnOnce() -> io::Result<Lock>,
    ) -> io::Result<()> {
        // Repair manifests on launch when enabled; never install them for an
        // agent, nor change them as a side effect of an agent preference.
        let registration = access.extensions.then_some(compat);
        if self.registration != registration {
            register(registration);
            self.registration = registration;
        }
        // Never take over a live `rowel serve`. The next settings change can
        // retry a failed bind or spawn, but never start a second listener.
        if access.listening() && self.lock.is_none() {
            self.lock = Some(start()?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{io, ClientAccess, Lock, Runtime};

    #[test]
    fn one_listener_across_switches_and_only_autofill_writes_manifests() {
        for first in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let mut runtime = Runtime::new();
            let mut registrations = Vec::new();
            let mut starts = 0;
            // Each client family can be the first to start the broker.
            // Neither enabling the second nor continuing alone rebinds it.
            for (extensions, agents, compat) in [
                (false, false, true),
                (first, !first, true),
                (true, true, true),
                (true, true, false),
                (false, true, false),
                (false, false, true),
                (false, true, true),
            ] {
                runtime
                    .apply(
                        ClientAccess { extensions, agents },
                        compat,
                        |registration| registrations.push(registration),
                        || {
                            starts += 1;
                            Lock::take(root.path()).map_err(io::Error::other)
                        },
                    )
                    .unwrap();
                assert_eq!(starts, usize::from(runtime.lock.is_some()));
                if extensions || agents {
                    assert!(runtime.lock.is_some());
                }
                assert_eq!(runtime.registration, extensions.then_some(compat));
            }
            assert_eq!(registrations, [Some(true), Some(false), None]);
        }
    }

    #[test]
    fn a_failed_start_can_be_retried() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = Runtime::new();
        let agents = ClientAccess {
            extensions: false,
            agents: true,
        };
        let no_registration = |_| panic!("agents alone must not touch the manifests");
        assert!(runtime
            .apply(agents, true, no_registration, || Err(io::Error::other(
                "busy"
            )))
            .is_err());
        assert!(runtime.lock.is_none());
        runtime
            .apply(agents, true, no_registration, || {
                Lock::take(root.path()).map_err(io::Error::other)
            })
            .unwrap();
        assert!(runtime.lock.is_some());
    }
}
