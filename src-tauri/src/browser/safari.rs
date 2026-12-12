//! Where the Safari extension's socket is: the App Group container, macOS
//! only, beside the data-directory socket Chrome and Firefox use.

use std::path::{Path, PathBuf};

use super::{SOCKET_FILE, SUN_PATH_MAX};

/// Why the Safari extension's socket cannot be had. None of it touches the
/// data-directory socket Chrome and Firefox use.
#[derive(Debug, PartialEq, Eq)]
pub enum SafariSocketError {
    /// A debug build pointed at another data directory (`ROWEL_DB_DIR`, for
    /// tests and throwaway vaults): the group container is the real user's,
    /// and a run like that has no business listening in it.
    Overridden,
    /// No home directory to find the group container under.
    NoHome,
    /// The socket's path does not fit a Unix socket address.
    TooLong { path: PathBuf, bytes: usize },
}

impl std::fmt::Display for SafariSocketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Overridden => write!(f, "ROWEL_DB_DIR is set"),
            Self::NoHome => write!(f, "no home directory"),
            Self::TooLong { path, bytes } => write!(
                f,
                "the socket path {} is {bytes} bytes, over the {SUN_PATH_MAX} a Unix socket allows",
                path.display()
            ),
        }
    }
}

/// The directory of the Safari extension's socket, macOS only: the App Group
/// container ([`group_socket_dir`]), the one place the sandboxed extension can
/// connect to. A second listener, beside the data-directory one
/// (`server::reconcile`), so that nothing about it can keep Chrome and Firefox
/// from connecting.
pub fn safari_socket_dir() -> std::result::Result<PathBuf, SafariSocketError> {
    if cfg!(debug_assertions) && std::env::var_os("ROWEL_DB_DIR").is_some() {
        return Err(SafariSocketError::Overridden);
    }
    let home = dirs::home_dir().ok_or(SafariSocketError::NoHome)?;
    group_socket_dir(&home, cfg!(debug_assertions))
}

/// The Safari socket's directory for `home`'s user, `debug` or not: the group
/// container, or its `dev` subdirectory for a debug build — where the
/// extension looks for it (`HostConnection.socketPath`). Refused when the
/// socket's path in it would not fit a Unix socket address: with the group
/// id this long, a short name over 29 characters (25 for debug) is enough.
pub fn group_socket_dir(
    home: &Path,
    debug: bool,
) -> std::result::Result<PathBuf, SafariSocketError> {
    let container = group_container(home);
    let dir = if debug {
        container.join("dev")
    } else {
        container
    };
    let path = dir.join(SOCKET_FILE);
    let bytes = path.as_os_str().len() + 1;
    if bytes > SUN_PATH_MAX {
        return Err(SafariSocketError::TooLong { path, bytes });
    }
    Ok(dir)
}

/// The macOS App Group container for `home`'s user,
/// `~/Library/Group Containers/<DESKTOP_APP_GROUP>`: where
/// `containerURL(forSecurityApplicationGroupIdentifier:)` points the Safari
/// extension. Spelled out rather than asked of Foundation because the app is
/// not sandboxed and may run unsigned (`tauri dev`): it does not hold the
/// entitlement the API would look up, and does not need it to make and use
/// the directory. The app creates it when it binds (`server::bind`).
pub fn group_container(home: &Path) -> PathBuf {
    home.join("Library")
        .join("Group Containers")
        .join(rowel_core::app::DESKTOP_APP_GROUP)
}
