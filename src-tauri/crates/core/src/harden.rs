//! Process hardening for a process that holds keys or secrets: the desktop
//! app and the command line. Each measure narrows what reaches this
//! process's memory from outside it — a crash written to disk, a debugger,
//! another program running as the same user — and none of them stops a
//! process running as root or an administrator, or the kernel. What each
//! one stops is set out in the threat model (`docs/threat-model.md`,
//! "Process hardening").
//!
//! Every measure is best effort: one the system refuses is logged and the
//! process carries on, since a password manager that will not start
//! protects nothing. The ones that also turn a debugger away are taken in
//! release builds only, so a dev build stays debuggable.
//!
//! macOS has no measure of its own here. The signed release build runs
//! under the hardened runtime without the `get-task-allow` entitlement, and
//! the system already refuses a debugger or any other program the task
//! port it would read memory through. `PT_DENY_ATTACH` would add a refusal
//! of `ptrace` attach alone, which reads no memory there.

/// Which program is taking the measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    /// The desktop app, whose window a browser process of its own draws.
    App,
    /// The `rowel` command line, which has no window.
    CommandLine,
}

/// Take every measure this platform and build have for `program`. Called
/// once, as early as the process has a logger, by the app and the command
/// line; a phone takes none.
pub fn process(program: Program) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Err(error) = no_core_dumps() {
        log::warn!("core dumps stay allowed: {error}");
    }
    if !cfg!(debug_assertions) {
        refuse_debuggers(program);
    }
}

/// The measures that also keep a debugger out.
fn refuse_debuggers(program: Program) {
    #[cfg(target_os = "linux")]
    if let Err(error) = not_dumpable() {
        log::warn!("the process stays open to ptrace: {error}");
    }
    // The command line alone. The app's window is drawn by WebView2, a
    // browser process of its own that works with handles into this one, and
    // a window it could not draw is not a failure the app can log and carry
    // on from. The app also has windows, through which Windows before 11
    // 24H2 hands out a handle to the process whatever its DACL says.
    #[cfg(windows)]
    if program == Program::CommandLine {
        if let Err(error) = restrict_access(current_process()) {
            log::warn!("the process stays open to memory reads: {error}");
        }
    }
    #[cfg(not(windows))]
    let _ = program;
}

/// No core file for a crash: the soft limit, which is the one a crash is
/// held to, goes to zero. The hard limit stays, so a command this process
/// starts (`rowel run`) may raise its own again.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn no_core_dumps() -> std::io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // Safety: `limit` is a valid `rlimit` for the call to fill.
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    limit.rlim_cur = 0;
    // Safety: `limit` is a valid `rlimit`, read and not kept by the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Not dumpable: no core file whatever the limit or the system's core
/// handler, and no `ptrace` attach or `/proc/<pid>/mem` read by another
/// process of the same user. A program this process starts is dumpable
/// again from its `exec`.
#[cfg(target_os = "linux")]
fn not_dumpable() -> std::io::Result<()> {
    // Safety: PR_SET_DUMPABLE takes one integer argument and touches no
    // memory of ours.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn current_process() -> windows::Win32::Foundation::HANDLE {
    // Safety: a pseudo-handle, valid for the life of the process and never
    // closed.
    unsafe { windows::Win32::System::Threading::GetCurrentProcess() }
}

/// What the current user may open the process for once it is restricted:
/// wait on it, query it and end it (`SYNCHRONIZE`,
/// `PROCESS_QUERY_INFORMATION`, `PROCESS_QUERY_LIMITED_INFORMATION`,
/// `PROCESS_TERMINATE`), so Task Manager and the updater keep working, and
/// so does the installer, which queries the running app's token to tell it
/// is the user's before it closes it. Reading or writing its memory,
/// injecting a thread and duplicating its handles are not among them. The owner, who
/// may otherwise always rewrite an object's DACL, is held to reading it
/// (`OW`, the Owner Rights SID), so a program running as the user cannot
/// grant itself the rest back. Nothing is granted to anyone else.
#[cfg(windows)]
fn process_sddl(user_sid: &str) -> String {
    format!("D:(A;;0x101401;;;{user_sid})(A;;RC;;;OW)")
}

/// Replace the DACL of the process `process` is a handle to with
/// [`process_sddl`]'s: the approach KeePassXC takes. `process` needs
/// `WRITE_DAC`, which the current process's pseudo-handle has.
#[cfg(windows)]
fn restrict_access(process: windows::Win32::Foundation::HANDLE) -> std::io::Result<()> {
    use windows::Win32::Security::Authorization::{SetSecurityInfo, SE_KERNEL_OBJECT};
    use windows::Win32::Security::DACL_SECURITY_INFORMATION;

    use crate::owner_only::{current_user_sid, win, Descriptor};

    let descriptor = Descriptor::from_sddl(&process_sddl(&current_user_sid()?))?;
    // Safety: `process` is a valid handle, and the DACL lives in
    // `descriptor`, which outlives the call.
    unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(descriptor.dacl()?),
            None,
        )
    }
    .ok()
    .map_err(win)
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn a_crash_writes_no_core_file() {
        process(Program::App);
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 0,
        };
        // Safety: `limit` is a valid `rlimit` for the call to fill.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!(limit.rlim_cur, 0);
    }

    // One test, so nothing else in this process sees the flag between the
    // two halves.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_dev_build_stays_attachable_and_a_release_build_does_not() {
        // Safety: PR_GET_DUMPABLE takes no argument and touches no memory.
        let dumpable = || unsafe { libc::prctl(libc::PR_GET_DUMPABLE) };
        process(Program::App);
        assert_eq!(dumpable(), if cfg!(debug_assertions) { 1 } else { 0 });
        not_dumpable().unwrap();
        assert_eq!(dumpable(), 0);
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::owner_only::dacl;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_QUERY_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    #[test]
    fn the_descriptor_lets_the_user_wait_query_and_end_and_nothing_more() {
        assert_eq!(
            process_sddl("S-1-5-21-1-2-3-1001"),
            "D:(A;;0x101401;;;S-1-5-21-1-2-3-1001)(A;;RC;;;OW)"
        );
        let granted = PROCESS_SYNCHRONIZE
            | PROCESS_QUERY_INFORMATION
            | PROCESS_QUERY_LIMITED_INFORMATION
            | PROCESS_TERMINATE;
        assert_eq!(granted.0, 0x101401);
    }

    // Whether the current user may open process `pid` for `access`.
    fn opens(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> bool {
        // Safety: plain values in; a handle that is closed here out.
        match unsafe { OpenProcess(access, false, pid) } {
            Ok(handle) => {
                // Safety: `handle` was opened above and is closed once.
                let _ = unsafe { CloseHandle(handle) };
                true
            }
            Err(_) => false,
        }
    }

    // On a child rather than on the test process, which the other tests
    // share. The handle `spawn` returns was opened before the DACL changed
    // and keeps its full access, so the child can still be ended. What is
    // refused is read off the DACL rather than tried: a token with
    // SeDebugPrivilege enabled, as a CI runner's may be, is let past any
    // DACL.
    #[test]
    fn a_restricted_process_opens_to_the_user_for_waiting_querying_and_ending_alone() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let handle = HANDLE(child.as_raw_handle());

        let restricted = restrict_access(handle);
        let set = dacl::of_handle(handle);
        let allowed = [
            PROCESS_SYNCHRONIZE,
            PROCESS_QUERY_INFORMATION,
            PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_TERMINATE,
        ]
        .map(|access| opens(child.id(), access));

        child.kill().unwrap();
        child.wait().unwrap();
        restricted.unwrap();
        let sid = crate::owner_only::current_user_sid().unwrap();
        let expected = dacl::parsed(&process_sddl(&sid));
        assert_eq!(dacl::aces(&set), dacl::aces(&expected));
        assert_eq!(allowed, [true; 4]);
    }

    // A dev build stays debuggable: `process` leaves this one open.
    #[cfg(debug_assertions)]
    #[test]
    fn a_dev_build_stays_open_to_a_debugger() {
        use windows::Win32::System::Threading::PROCESS_VM_READ;
        process(Program::CommandLine);
        assert!(opens(std::process::id(), PROCESS_VM_READ));
    }
}
