//! The process-wide listener and browser registration change independently.

use std::io;

use rowel_broker::actions::ClientAccess;
use rowel_broker::server::Lock;

/// One of the process's two sockets: the shared one the CLI, agents and
/// extension proxies connect to, or the SSH agent's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Socket {
    Shared,
    Ssh,
}

// A bound listener lives for the process, alongside the one-broker lock,
// which is taken before the first of them binds. With its switches off a
// listener refuses new streams and the broker ends existing connections at
// their next request. Re-enabling reuses it.
pub(super) struct Runtime {
    lock: Option<Lock>,
    shared: bool,
    ssh: bool,
    // None until manifests have been requested, then the KeePassXC choice.
    registration: Option<bool>,
    #[cfg(target_os = "macos")]
    pub(super) safari_started: bool,
}

impl Runtime {
    pub(super) const fn new() -> Self {
        Self {
            lock: None,
            shared: false,
            ssh: false,
            registration: None,
            #[cfg(target_os = "macos")]
            safari_started: false,
        }
    }

    pub(super) fn apply(
        &mut self,
        access: ClientAccess,
        ssh: bool,
        compat: bool,
        register: impl FnOnce(Option<bool>),
        lock: impl FnOnce() -> io::Result<Lock>,
        mut listen: impl FnMut(Socket) -> io::Result<()>,
    ) -> io::Result<()> {
        // Repair manifests on launch when enabled; never install them for an
        // agent, nor change them as a side effect of an agent preference.
        let registration = access.extensions.then_some(compat);
        if self.registration != registration {
            register(registration);
            self.registration = registration;
        }
        let shared = access.listening() && !self.shared;
        let ssh = ssh && !self.ssh;
        if !shared && !ssh {
            return Ok(());
        }
        // Never take over a live `rowel serve`. The next settings change can
        // retry a failed lock, bind or spawn, but never start a second
        // listener on a socket. One socket failing does not keep the other
        // from being tried.
        if self.lock.is_none() {
            self.lock = Some(lock()?);
        }
        let mut start = |socket, wanted: bool, started: &mut bool| {
            if wanted {
                listen(socket)?;
                *started = true;
            }
            Ok(())
        };
        let shared = start(Socket::Shared, shared, &mut self.shared);
        let ssh = start(Socket::Ssh, ssh, &mut self.ssh);
        shared.and(ssh)
    }
}

#[cfg(test)]
mod tests {
    use super::{io, ClientAccess, Lock, Runtime, Socket};

    #[test]
    fn one_listener_across_switches_and_only_autofill_writes_manifests() {
        for first in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let mut runtime = Runtime::new();
            let mut registrations = Vec::new();
            let mut locks = 0;
            let mut started = Vec::new();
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
                        false,
                        compat,
                        |registration| registrations.push(registration),
                        || {
                            locks += 1;
                            Lock::take(root.path()).map_err(io::Error::other)
                        },
                        |socket| {
                            started.push(socket);
                            Ok(())
                        },
                    )
                    .unwrap();
                assert_eq!(locks, usize::from(runtime.lock.is_some()));
                assert_eq!(started.len(), locks);
                if extensions || agents {
                    assert!(runtime.lock.is_some());
                }
                assert_eq!(runtime.registration, extensions.then_some(compat));
            }
            assert_eq!(started, [Socket::Shared]);
            assert_eq!(registrations, [Some(true), Some(false), None]);
        }
    }

    // The SSH agent's socket is its own: bound when its switch is first on,
    // whichever socket came first, under the one lock, and never twice.
    #[test]
    fn the_ssh_socket_starts_with_its_own_switch_under_the_one_lock() {
        let off = ClientAccess {
            extensions: false,
            agents: false,
        };
        let agents = ClientAccess {
            extensions: false,
            agents: true,
        };
        for order in [
            [(off, true), (agents, true)],
            [(agents, false), (agents, true)],
        ] {
            let root = tempfile::tempdir().unwrap();
            let mut runtime = Runtime::new();
            let mut locks = 0;
            let mut started = Vec::new();
            for (access, ssh) in order.into_iter().chain([(off, false), (agents, true)]) {
                runtime
                    .apply(
                        access,
                        ssh,
                        true,
                        |_| panic!("neither agents nor SSH touch the manifests"),
                        || {
                            locks += 1;
                            Lock::take(root.path()).map_err(io::Error::other)
                        },
                        |socket| {
                            started.push(socket);
                            Ok(())
                        },
                    )
                    .unwrap();
            }
            assert_eq!(locks, 1);
            started.sort_by_key(|socket| *socket == Socket::Ssh);
            assert_eq!(started, [Socket::Shared, Socket::Ssh]);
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
        let lock = || Lock::take(root.path()).map_err(io::Error::other);
        // A lock another broker holds, then a socket that will not bind:
        // neither counts as started, and the SSH socket is tried all the same.
        assert!(runtime
            .apply(
                agents,
                true,
                true,
                no_registration,
                || Err(io::Error::other("busy")),
                |_| panic!("nothing binds without the lock"),
            )
            .is_err());
        assert!(runtime.lock.is_none());
        let mut tried = Vec::new();
        assert!(runtime
            .apply(agents, true, true, no_registration, lock, |socket| {
                tried.push(socket);
                match socket {
                    Socket::Shared => Err(io::Error::other("in use")),
                    Socket::Ssh => Ok(()),
                }
            })
            .is_err());
        assert_eq!(tried, [Socket::Shared, Socket::Ssh]);
        assert!(runtime.lock.is_some() && !runtime.shared && runtime.ssh);
        let mut retried = Vec::new();
        runtime
            .apply(
                agents,
                true,
                true,
                no_registration,
                || panic!("the lock is held already"),
                |socket| {
                    retried.push(socket);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(retried, [Socket::Shared]);
    }
}
