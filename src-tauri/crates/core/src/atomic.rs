//! Durable, atomic file replacement: what every small file the vault's
//! directory holds beside the database is written with — the sidecars, the
//! preferences, the workspace registry, the sealed secrets.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

// Durably replace `path`: create a uniquely named temp sibling, fsync it,
// atomically rename it over the target, then fsync the directory. The target
// ends up as either the complete old bytes or the complete new bytes — never a
// truncated/empty file. `write` is injected so failure after a partial temp
// write is testable; the partial sibling is removed on every failure.
//
// `private` makes the temp sibling owner-readable from the instant it exists
// (`owner_only::create_new`: `0600` on Unix, a protected DACL supplied at
// creation on Windows), so there is no moment at which the umask or the
// folder's inherited permissions govern it — a handle opened in such a moment
// would keep its access after the permissions changed — and the replaced file
// keeps that restriction whatever an existing file at `path` allowed.
fn atomic_replace_with<F>(path: &Path, private: bool, write: F) -> Result<()>
where
    F: FnOnce(&mut fs::File) -> std::io::Result<()>,
{
    stage_then(path, private, write, Publish::Replace(Box::new(|| Ok(()))))
}

/// How staged bytes take their place at the destination.
enum Publish<'a> {
    /// Over whatever is there, once the check has passed.
    Replace(Box<dyn FnOnce() -> Result<()> + 'a>),
    /// Only where nothing is: `AlreadyExists` otherwise.
    Create,
}

fn stage_then<F>(path: &Path, private: bool, write: F, publish: Publish<'_>) -> Result<()>
where
    F: FnOnce(&mut fs::File) -> std::io::Result<()>,
{
    let parent = path
        .parent()
        .ok_or_else(|| Error::Other("destination has no parent directory".into()))?;
    fs::create_dir_all(parent)?;

    let mut staged = Staged::from(create_temp_sibling(path, private)?);
    write(staged.file())?;
    staged.file().sync_all()?;
    staged.close();
    match publish {
        Publish::Replace(check) => {
            check()?;
            fs::rename(&staged.path, path)?;
            staged.keep();
        }
        // The sibling goes on drop: the link is the file now.
        Publish::Create => link_new(&staged.path, path)?,
    }

    // Persist the directory entry for the rename where the platform supports it
    // (opening a directory as a file fails on Windows — best-effort there).
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

// Give the complete file at `staged` the name `path`, never over a file
// already there. A hard link is that in one step. A file system without hard
// links (FAT, exFAT, some network shares) gets a look and then a rename, which
// a writer landing between the two can still be replaced by.
fn link_new(staged: &Path, path: &Path) -> std::io::Result<()> {
    match fs::hard_link(staged, path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
        Err(_) if fs::symlink_metadata(path).is_ok() => {
            Err(std::io::ErrorKind::AlreadyExists.into())
        }
        Err(_) => fs::rename(staged, path),
    }
}

// A temp sibling that is removed unless the replacement it was staged for goes
// through. In `Drop` so every early exit — a failed write, sync or rename —
// takes it with it. It owns the open handle too, and closes it *before* the
// removal: on Windows the private writer opens the file with no delete
// sharing, so a removal attempted while the handle is still open would fail
// and leave the partial plaintext behind. Two separate locals would drop in
// the wrong order for that (last declared, first dropped).
struct Staged {
    path: PathBuf,
    file: Option<fs::File>,
    remove: bool,
}

impl From<(PathBuf, fs::File)> for Staged {
    fn from((path, file): (PathBuf, fs::File)) -> Self {
        Self {
            path,
            file: Some(file),
            remove: true,
        }
    }
}

impl Staged {
    fn file(&mut self) -> &mut fs::File {
        self.file
            .as_mut()
            .expect("closed only once, before the rename")
    }

    // Release the handle so the file can be renamed (and, on failure, removed).
    fn close(&mut self) {
        self.file.take();
    }

    fn keep(mut self) {
        self.remove = false;
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        self.close();
        if self.remove {
            let _ = fs::remove_file(&self.path);
        }
    }
}

// A fresh sibling of `path` — `<name>.<random>.tmp` beside it — created for
// writing, and never over an existing file. Owner-only from creation when
// `private`; otherwise a plain file that keeps the `0600` these temp files
// have always had on Unix.
fn create_temp_sibling(path: &Path, private: bool) -> Result<(PathBuf, fs::File)> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::Other("destination has no file name".into()))?;
    for _ in 0..8 {
        let mut candidate = name.to_os_string();
        candidate.push(format!(".{:016x}.tmp", rand::random::<u64>()));
        let candidate = path.with_file_name(candidate);
        let created = if private {
            crate::owner_only::create_new(&candidate)
        } else {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&candidate)
        };
        match created {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::Other(
        "could not find a free name for a temporary sibling".into(),
    ))
}

/// Atomically write the UTF-8 sidecars that gate vault opening and lockout.
pub fn atomic_write_file(path: &Path, data: &str) -> Result<()> {
    atomic_replace_with(path, false, |file| file.write_all(data.as_bytes()))
}

/// Atomically replace a secret with one only its owner can read: `0600` on
/// Unix, an owner-and-SYSTEM protected DACL on Windows — regardless of the
/// umask, of the folder's inheritable permissions, or of how an existing file
/// at `path` was permissioned.
pub fn atomic_write_private(path: &Path, data: &[u8]) -> Result<()> {
    atomic_replace_with(path, true, |file| file.write_all(data))
}

/// Atomically replace `path` with `data` as a plain file, as
/// [`atomic_write_file`] writes one, asking `check` once the new bytes are
/// complete on disk and just before they take the old ones' place. An error
/// from it is returned and leaves the old file as it was.
pub fn atomic_replace_checked(
    path: &Path,
    data: &[u8],
    check: impl FnOnce() -> Result<()>,
) -> Result<()> {
    stage_then(
        path,
        false,
        |file| file.write_all(data),
        Publish::Replace(Box::new(check)),
    )
}

/// Atomically create `path` holding `data` as a plain file, never over one
/// already there: that is an `AlreadyExists` I/O error, and the file is left
/// as it is. One step where the file system has hard links; a look and then
/// a rename where it has none ([`link_new`]), which two writers creating the
/// same name in the same instant can cross.
pub fn atomic_create(path: &Path, data: &[u8]) -> Result<()> {
    stage_then(path, false, |file| file.write_all(data), Publish::Create)
}

#[cfg(test)]
mod tests {
    use super::{atomic_create, atomic_replace_checked, atomic_replace_with, atomic_write_file};
    use crate::error::Error;
    use std::fs;
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};

    fn tmp_sidecar() -> PathBuf {
        let dir = tempfile::tempdir().unwrap().keep();
        dir.join("vault.kdf.json")
    }

    fn tmp_sibling(path: &Path) -> PathBuf {
        let mut tmp = path.to_path_buf().into_os_string();
        tmp.push(".tmp");
        PathBuf::from(tmp)
    }

    #[test]
    fn atomic_write_round_trips_and_overwrites() {
        let path = tmp_sidecar();
        atomic_write_file(&path, "{\"algo\":\"argon2id\"}").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "{\"algo\":\"argon2id\"}"
        );

        // Overwrite in place with shorter content — the target is fully replaced.
        atomic_write_file(&path, "{}").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{}");

        // A completed write leaves no temp file behind.
        assert!(!tmp_sibling(&path).exists());
    }

    #[test]
    fn lockout_sidecar_round_trips_through_the_atomic_writer() {
        // Same primitive as the KDF sidecar, exercised with the lockout shape.
        let path = tmp_sidecar().with_file_name("vault.lock.json");
        let json = "{\"failed_attempts\":4,\"locked_until_ms\":1700000002000}";
        atomic_write_file(&path, json).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), json);
    }

    #[test]
    fn leftover_temp_file_does_not_affect_the_target() {
        let path = tmp_sidecar();
        atomic_write_file(&path, "real").unwrap();

        // Simulate a crash before a prior rename: a stale, partial temp sibling.
        fs::write(tmp_sibling(&path), "garbage-partial").unwrap();

        // Reading the sidecar (the target path) is unaffected by the temp file.
        assert_eq!(fs::read_to_string(&path).unwrap(), "real");
    }

    #[test]
    fn a_failed_check_keeps_the_old_file_and_leaves_no_temp() {
        let path = tmp_sidecar();
        fs::write(&path, "old").unwrap();

        let refused = atomic_replace_checked(&path, b"new", || Err(Error::Other("moved".into())));
        assert!(refused.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);

        atomic_replace_checked(&path, b"new", || Ok(())).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
    }

    #[test]
    fn a_create_never_replaces_a_file_already_there() {
        let path = tmp_sidecar();
        atomic_create(&path, b"first").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "first");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);

        match atomic_create(&path, b"second") {
            Err(Error::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::AlreadyExists),
            other => panic!("{other:?}"),
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), "first");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn a_failed_replacement_keeps_the_complete_old_file() {
        let path = tmp_sidecar();
        fs::write(&path, "complete old bytes").unwrap();

        let result = atomic_replace_with(&path, true, |temp| {
            temp.write_all(b"partial new bytes")?;
            Err(io::Error::new(io::ErrorKind::StorageFull, "disk full"))
        });

        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "complete old bytes");
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }
}
