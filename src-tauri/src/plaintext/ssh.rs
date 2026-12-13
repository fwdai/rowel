//! The files a check reads for private keys: the ones at the top of `~/.ssh`.

use std::path::{Path, PathBuf};

/// The regular files at the top of `~/.ssh` — not a link, not a folder —
/// in name order. Which of them are keys is the caller's to read.
pub fn files(home: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(home.join(".ssh")) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .collect();
    files.sort();
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_regular_files_at_the_top_of_dot_ssh_are_listed() {
        let home = tempfile::tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        std::fs::create_dir_all(ssh.join("sub")).unwrap();
        std::fs::write(ssh.join("id_ed25519"), "key").unwrap();
        std::fs::write(ssh.join("config"), "Host *").unwrap();
        std::fs::write(ssh.join("sub/id_rsa"), "key").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(ssh.join("id_ed25519"), ssh.join("linked")).unwrap();

        let names: Vec<_> = files(home.path())
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["config", "id_ed25519"]);
        assert!(files(&home.path().join("nowhere")).is_empty());
    }
}
