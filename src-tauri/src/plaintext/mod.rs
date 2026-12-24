//! Secrets kept in plain text on this computer, and moving them into the open
//! lockbox. Health's "On this computer".
//!
//! A check looks at two things and nothing else:
//! - `.env` files under the folders the user listed (`Settings::scan_folders`,
//!   which only the Rust-run folder picker adds to), walked to a depth cap past
//!   dependency and build folders and through no link ([`walk`]), the listed
//!   folder itself included ([`checkable`]);
//! - the private keys at the top of `~/.ssh` that open without a passphrase
//!   ([`ssh`]).
//!
//! The webview is told each file's path and kind and, for a `.env`, the names
//! of the variables that hold a value. Never a value, and never a comment,
//! which may hold one.
//!
//! What a check found is kept here, against the session it ran in
//! ([`Findings`]), and an action names a file by its path: one the last check
//! of this session did not find, as that kind, is refused, so the webview
//! cannot point an action at a file the user was never shown. A file that has
//! changed since the check is refused too. Of two checks running at once, the
//! one begun last is the one kept, as it is the one the webview shows.
//!
//! A `.env` moves in two steps, both under the session lock so nothing comes
//! between them ([`move_env`]): an env item is written, holding the file's
//! text whole, and then the file is replaced by one placeholder line for each
//! variable it set ([`env::placeholders`]), which `rowel run --env-file`
//! resolves. A placeholder names the lockbox by its vault id
//! ([`lockbox_segment`]) and the item by its id: a name can be changed, or
//! come to be shared, and the slot a lockbox is open in changes when it is
//! promoted to primary, and the file would stop resolving. The file written
//! is its owner's alone, whatever the file it replaces allowed. An item that
//! cannot be written leaves the file untouched, and a file that cannot be
//! replaced takes the item out again.
//!
//! An SSH key is reported and nothing more: nothing serves a key from Rowel
//! yet, so the file has to stay where SSH reads it, and what clears the
//! finding is a passphrase on the key.

mod env;
mod ssh;
mod walk;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::commands::env::{new_entry, propose_title, MAX_BYTES};
use crate::crypto::PayloadCipher;
use crate::error::{Error, Result};
use crate::session::{store_err, Epoch};
use crate::storage::read_regular_file_capped;
use crate::store::{identity, migrate, SqliteStore, VaultStore};

/// What a file found is.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Env,
    Ssh,
}

/// One file that keeps a secret in plain text, as the webview is told of it.
#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub path: String,
    pub kind: Kind,
    /// A `.env`'s variables that hold a value, in file order. Empty for a
    /// key.
    pub names: Vec<String>,
    /// Whether the file can be moved into the lockbox: a `.env` whose every
    /// line `rowel run` could be served (`env::Vars`).
    pub movable: bool,
    /// The title a `.env`'s item would take.
    pub title: Option<String>,
}

/// A check's answer: the home folder, which the webview shortens paths
/// under, and what was found.
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Scan {
    pub home: String,
    pub findings: Vec<Finding>,
}

/// What a check kept of one file for an action that may follow: its kind and
/// a digest of the bytes it read.
#[derive(Clone)]
pub struct Seen {
    kind: Kind,
    digest: [u8; 32],
}

/// The files of the check the webview shows, by path, and the session it ran
/// in.
#[derive(Default)]
pub struct Findings(Mutex<Kept>);

#[derive(Default)]
struct Kept {
    /// How many checks have begun.
    begun: u64,
    files: Option<(Epoch, HashMap<PathBuf, Seen>)>,
}

impl Findings {
    /// A check begins. Its number, for [`Findings::keep`].
    pub fn begin(&self) -> u64 {
        let mut kept = self.0.lock().unwrap();
        kept.begun += 1;
        kept.begun
    }

    /// Keep the files of check `check` as the ones an action of session
    /// `epoch` may name, in place of the last check's. Not when a check has
    /// begun since: the webview shows the answer to the one it asked last,
    /// whichever finishes first, so that is the one whose files are kept.
    pub fn keep(&self, check: u64, epoch: Epoch, files: HashMap<PathBuf, Seen>) {
        let mut kept = self.0.lock().unwrap();
        if kept.begun == check {
            kept.files = Some((epoch, files));
        }
    }

    /// What the kept check of session `epoch` holds of `path`, when it found
    /// it as a `kind`, or as anything when no kind is asked for.
    pub fn seen(&self, epoch: Epoch, path: &Path, kind: Option<Kind>) -> Result<Seen> {
        self.0
            .lock()
            .unwrap()
            .files
            .as_ref()
            .filter(|(held, _)| *held == epoch)
            .and_then(|(_, files)| files.get(path))
            .filter(|seen| kind.is_none_or(|kind| seen.kind == kind))
            .cloned()
            .ok_or_else(|| Error::Unsupported("this file was not found by the last check".into()))
    }

    /// A file acted on is no finding any more.
    pub fn forget(&self, path: &Path) {
        if let Some((_, files)) = self.0.lock().unwrap().files.as_mut() {
            files.remove(path);
        }
    }
}

/// How a placeholder names the lockbox `store` is the data of, open in the
/// slot `slot` (`workspace::active_id`): by its vault id, which stays with
/// the data through a rename, a promotion to primary and a restore on
/// another device (`agents::engine`, `Lockbox::is_named`). A vault from
/// before ids existed has none until it first syncs, and is named by its
/// slot.
pub fn lockbox_segment(store: &SqliteStore, slot: &str) -> Result<String> {
    Ok(identity::vault_id(store)
        .map_err(store_err)?
        .unwrap_or_else(|| slot.to_string()))
}

/// The file at `path` as text, with a digest of its bytes, when it is a
/// regular file within the cap that reads as UTF-8. A byte order mark at its
/// start is left off the text: the broker does not read past one, so an item
/// kept with it would lose its first variable.
fn read_text(path: &Path) -> Result<(Zeroizing<String>, [u8; 32])> {
    let bytes = Zeroizing::new(read_regular_file_capped(path, MAX_BYTES)?);
    let digest = Sha256::digest(&*bytes).into();
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::FileNotText)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    Ok((Zeroizing::new(text.to_string()), digest))
}

/// One check of the folders `folders` and of `home`'s `.ssh`: what the
/// webview is told, and what is kept of each file for the action that may
/// follow. A file that cannot be read is passed by.
pub fn check(home: &Path, folders: &[PathBuf]) -> (Vec<Finding>, HashMap<PathBuf, Seen>) {
    let mut findings = Vec::new();
    let mut files = HashMap::new();

    // Asked again of each folder, which may have become a link, or come to
    // hold the home folder, since it was listed.
    let mut envs: Vec<PathBuf> = folders
        .iter()
        .filter(|root| checkable(root, home).is_ok())
        .flat_map(|root| walk::env_files(root))
        .collect();
    envs.sort();
    envs.dedup();
    for path in envs {
        let Ok((text, digest)) = read_text(&path) else {
            continue;
        };
        let vars = env::read(&text);
        if vars.names.is_empty() {
            continue;
        }
        findings.push(Finding {
            path: path.to_string_lossy().into_owned(),
            kind: Kind::Env,
            names: vars.names,
            movable: vars.movable,
            title: Some(propose_title(&path)),
        });
        let kind = Kind::Env;
        files.insert(path, Seen { kind, digest });
    }

    for path in ssh::files(home) {
        let Ok((text, digest)) = read_text(&path) else {
            continue;
        };
        if !rowel_core::ssh::is_unprotected(&text) {
            continue;
        }
        findings.push(Finding {
            path: path.to_string_lossy().into_owned(),
            kind: Kind::Ssh,
            names: Vec::new(),
            movable: false,
            title: None,
        });
        let kind = Kind::Ssh;
        files.insert(path, Seen { kind, digest });
    }
    (findings, files)
}

/// The text of the file at `path`, provided it is still the regular file the
/// check saw, byte for byte.
fn read_unchanged(path: &Path, seen: &Seen) -> Result<Zeroizing<String>> {
    let changed =
        || Error::Unsupported("this file changed since it was checked; check again".into());
    if !std::fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(changed());
    }
    let (text, digest) = read_text(path)?;
    if digest != seen.digest {
        return Err(changed());
    }
    Ok(text)
}

/// Move the `.env` at `path`, as the check saw it, into `store`: an env item
/// holding its text, then the file replaced by one placeholder line for each
/// variable it set, in the lockbox open in `slot` ([`lockbox_segment`]). All
/// or nothing: if the item cannot be written the file is not touched, and if
/// the file cannot be replaced the item is taken out again. The new item's
/// id.
///
/// The file written is readable by its owner alone (`atomic_write_private`),
/// whoever could read the one it replaces: a rename cannot carry over what
/// let them — a group, an access list — so nothing is granted in its place.
pub fn move_env(
    path: &Path,
    seen: &Seen,
    slot: &str,
    store: &SqliteStore,
    cipher: &PayloadCipher,
) -> Result<String> {
    let text = read_unchanged(path, seen)?;
    if !env::read(&text).movable {
        return Err(Error::Unsupported(
            "this file has a line rowel run cannot read".into(),
        ));
    }
    let entry = new_entry(path, text.to_string());
    let written = env::placeholders(&text, &lockbox_segment(store, slot)?, &entry.id);
    store
        .upsert(&migrate::build_record(&entry, cipher.seal(&entry)?)?)
        .map_err(store_err)?;
    if let Err(error) = rowel_core::atomic::atomic_write_private(path, written.as_bytes()) {
        // Into the trash and emptied out of it, as any item is removed: what
        // is left is a tombstone with nothing in it.
        let _ = store.delete_for_good(&entry.id);
        return Err(error);
    }
    Ok(entry.id.clone())
}

/// Whether `folder` may be checked, and why not when it may not: any folder
/// but a link, the home folder, and the ones that hold it, each as the links
/// on the way to it resolve. A walk goes through no link, so one listed as a
/// folder would be a way around that; and walking all of the home folder
/// would go through Documents, Desktop and Downloads, which on macOS asks the
/// user for each, and through everything else the user keeps.
pub fn checkable(folder: &Path, home: &Path) -> Result<()> {
    if std::fs::symlink_metadata(folder)?.file_type().is_symlink() {
        return Err(Error::Unsupported(
            "this is a link to a folder; pick the folder it leads to".into(),
        ));
    }
    if home.canonicalize()?.starts_with(folder.canonicalize()?) {
        return Err(Error::Unsupported(
            "the home folder is too wide to check; pick a project folder in it".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
