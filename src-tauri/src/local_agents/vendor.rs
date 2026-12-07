//! An agent's own command line: finding it, and running it.

use std::env;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The file names a command goes by in a directory.
#[cfg(windows)]
const EXTENSIONS: &[&str] = &["exe", "cmd"];
#[cfg(not(windows))]
const EXTENSIONS: &[&str] = &[""];

/// Where a command is looked for: the app's own PATH, which lacks what a
/// shell profile adds when the app was started from the Dock or a launcher,
/// then the directories the agents' installers and the common package
/// managers put commands in.
fn search_dirs(home: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = env::var_os("PATH")
        .map(|path| env::split_paths(&path).collect())
        .unwrap_or_default();
    dirs.push(home.join(".local").join("bin"));
    #[cfg(unix)]
    dirs.extend(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
    dirs
}

/// The command `binary`, where it is installed.
pub fn find(home: &Path, binary: &str) -> Option<PathBuf> {
    search_dirs(home)
        .into_iter()
        .flat_map(|dir| {
            EXTENSIONS
                .iter()
                .map(move |extension| dir.join(binary).with_extension(extension))
        })
        .find(|path| path.is_file())
}

/// Run `binary` with `args` and wait for it. A run that fails is an error
/// carrying what the command said.
pub fn run(
    home: &Path,
    binary: &Path,
    args: impl IntoIterator<Item = impl AsRef<OsStr>>,
) -> io::Result<()> {
    let mut command = Command::new(binary);
    command.args(args).stdin(Stdio::null());
    // A command installed as a script finds its interpreter on the PATH it
    // was itself found on.
    if let Ok(path) = env::join_paths(search_dirs(home)) {
        command.env("PATH", path);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = command.output()?;
    if output.status.success() {
        return Ok(());
    }
    let said = [&output.stderr, &output.stdout]
        .into_iter()
        .map(|stream| String::from_utf8_lossy(stream).trim().to_string())
        .find(|text| !text.is_empty())
        .unwrap_or_else(|| format!("{} failed: {}", binary.display(), output.status));
    Err(io::Error::other(said))
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn script(home: &Path, name: &str, body: &str) -> PathBuf {
        let dir = home.join(".local/bin");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    // A command a shell profile would have put on the PATH is found where
    // its installer left it.
    #[test]
    fn a_command_is_found_in_the_home_bin_directory() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(find(home.path(), "rowel-test-agent"), None);
        let path = script(home.path(), "rowel-test-agent", "true");
        assert_eq!(find(home.path(), "rowel-test-agent"), Some(path));
    }

    #[test]
    fn a_failed_run_says_what_the_command_said() {
        let home = tempfile::tempdir().unwrap();
        let path = script(
            home.path(),
            "rowel-test-agent",
            "echo 'no such server' >&2; exit 1",
        );
        let error = run(home.path(), &path, ["mcp"]).unwrap_err();
        assert_eq!(error.to_string(), "no such server");
    }
}
