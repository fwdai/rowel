//! Which process is on the other end of the SSH agent's socket, by name, for
//! the dialog and the log to say: the peer's pid as the socket reports it,
//! its executable's name, and — on macOS and Linux, where it is one more
//! lookup — its parent's, so `git` running `ssh` reads as `ssh from git`.
//!
//! Attribution, never a boundary: any process the user runs may connect, and
//! a process can call itself anything. Nothing is decided on the name.

use interprocess::local_socket::Stream;

/// The process at the other end of `stream`, as the dialog names it, or
/// `None` when the platform will not say.
pub fn process(stream: &Stream) -> Option<String> {
    let pid = peer_pid(stream)?;
    let name = name_of(pid)?;
    let parent = parent_of(pid)
        .and_then(name_of)
        .filter(|parent| *parent != name);
    Some(match parent {
        Some(parent) => format!("{name} from {parent}"),
        None => name,
    })
}

// macOS reports no pid through `interprocess`'s credentials (`xucred` has
// none), so the socket is asked for it directly.
#[cfg(target_os = "macos")]
fn peer_pid(stream: &Stream) -> Option<u32> {
    use std::os::fd::{AsFd, AsRawFd};
    let Stream::UdSocket(socket) = stream;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `pid` and `len` outlive the call, and `len` is `pid`'s size.
    let status = unsafe {
        libc::getsockopt(
            socket.as_fd().as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        )
    };
    (status == 0 && pid > 0).then_some(pid as u32)
}

#[cfg(target_os = "linux")]
fn peer_pid(stream: &Stream) -> Option<u32> {
    use interprocess::local_socket::traits::StreamCommon;
    u32::try_from(stream.peer_creds().ok()?.pid()?).ok()
}

#[cfg(windows)]
fn peer_pid(stream: &Stream) -> Option<u32> {
    use interprocess::local_socket::traits::StreamCommon;
    stream.peer_creds().ok()?.pid()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn peer_pid(_stream: &Stream) -> Option<u32> {
    None
}

#[cfg(target_os = "macos")]
fn name_of(pid: u32) -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is as long as the length given.
    let len = unsafe {
        libc::proc_name(
            pid as libc::c_int,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
        )
    };
    let len = usize::try_from(len).ok().filter(|&len| len > 0)?;
    Some(String::from_utf8_lossy(&buf[..len.min(buf.len())]).into_owned())
}

#[cfg(target_os = "macos")]
fn parent_of(pid: u32) -> Option<u32> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` is a `proc_bsdinfo`'s size, which the flavour fills.
    let filled = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if filled != size {
        return None;
    }
    // SAFETY: the call filled all of it, and it was zeroed before.
    let info = unsafe { info.assume_init() };
    (info.pbi_ppid > 1).then_some(info.pbi_ppid)
}

#[cfg(target_os = "linux")]
fn name_of(pid: u32) -> Option<String> {
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    Some(comm.trim_end().to_string()).filter(|name| !name.is_empty())
}

// `/proc/<pid>/stat`: the parent's pid is the second field after the
// command's closing parenthesis (the command may hold spaces and
// parentheses of its own).
#[cfg(target_os = "linux")]
fn parent_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, after) = stat.rsplit_once(')')?;
    let ppid: u32 = after.split_whitespace().nth(1)?.parse().ok()?;
    (ppid > 1).then_some(ppid)
}

#[cfg(windows)]
fn name_of(pid: u32) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: the handle is closed below; the buffer is as long as `len`.
    let path = unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let queried = QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(process);
        queried.ok()?;
        String::from_utf16_lossy(&buf[..len as usize])
    };
    let path = std::path::Path::new(&path);
    Some(path.file_stem()?.to_string_lossy().into_owned())
}

// The parent is another snapshot of the process table away on Windows: the
// name alone.
#[cfg(windows)]
fn parent_of(_pid: u32) -> Option<u32> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn name_of(_pid: u32) -> Option<String> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn parent_of(_pid: u32) -> Option<u32> {
    None
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;

    // This test process is named after its binary, and its parent — cargo,
    // or whatever runs the tests — is somebody else.
    #[test]
    fn a_process_is_named_by_its_executable() {
        let me = std::process::id();
        let name = name_of(me).unwrap();
        assert!(name.starts_with("rowel_broker"), "{name}");
        assert!(parent_of(me).is_some_and(|parent| parent != me));
    }
}
