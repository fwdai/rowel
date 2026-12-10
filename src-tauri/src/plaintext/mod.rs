//! Secrets kept in plain text on this computer, and moving them into the open
//! lockbox. Health's "On this computer".
//!
//! A check looks at three things and nothing else:
//! - `.env` files under the folders the user listed (`Settings::scan_folders`,
//!   which only the Rust-run folder picker adds to), walked to a depth cap past
//!   dependency and build folders and through no link ([`walk`]), the listed
//!   folder itself included ([`checkable`]);
//! - the private keys at the top of `~/.ssh` that open without a passphrase
//!   and are not in the open lockbox already ([`known_keys`]);
//! - `~/.aws/credentials`, `~/.npmrc` and `~/.netrc`, when one holds a
//!   credential ([`home`]).
//!
//! The webview is told each file's path and kind and, for a `.env`, the names
//! of the variables that hold a value and the placeholders the file would
//! hold instead. Never a value, and never a comment, which may hold one.
//!
//! What a check found is kept here, against the session it ran in
//! ([`Findings`]), and an action names a file by its path: one the last check
//! of this session did not find, as that kind, is refused, so the webview
//! cannot point an action at a file the user was never shown. A file that has
//! changed since the check is refused too. Of two checks running at once, the
//! one begun last is the one kept, as it is the one the webview shows.
//!
//! A `.env` moves in two steps, both under the session lock so nothing comes
//! between them ([`move_env`]): the env item is written, holding the file's
//! text, and then the file is rewritten so each value is its placeholder,
//! which `rowel run --env-file` resolves. A placeholder names the lockbox by
//! its vault id ([`lockbox_segment`]) and the item by its id: a name can be
//! changed, or come to be shared, and the slot a lockbox is open in changes
//! when it is promoted to primary, and the file would stop resolving. The rewritten file is its owner's alone,
//! whatever the file it replaces allowed. An item that cannot be written
//! leaves the file untouched, and a file that cannot be rewritten, or has
//! changed in the meantime, takes the item out again. An SSH key is only imported: nothing serves a
//! key from Rowel yet, so the file stays where SSH reads it ([`import_ssh`]).
//! The three credential files are reported and nothing more.

mod env;
mod home;
mod walk;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::commands::env::{new_entry, propose_title, MAX_BYTES};
use crate::crypto::PayloadCipher;
use crate::error::{Error, Result};
use crate::models::Entry;
use crate::session::{store_err, Epoch};
use crate::storage::read_regular_file_capped;
use crate::store::{identity, migrate, EntryMeta, SqliteStore, VaultStore};

/// What a file found is.
#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Env,
    Ssh,
    Aws,
    Npmrc,
    Netrc,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Env, Kind::Ssh, Kind::Aws, Kind::Npmrc, Kind::Netrc];
}

/// One file that keeps a secret in plain text, as the webview is told of it.
#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub path: String,
    pub kind: Kind,
    /// A `.env`'s variables that hold a value, in file order. Empty for
    /// every other kind.
    pub names: Vec<String>,
    /// Each of those as the file would hold it after a move:
    /// `NAME=rowel://<lockbox>/<item id>/body.NAME`, or `# NAME=` for one the
    /// file goes on to empty, which is left unset. Empty for every other kind,
    /// and for a `.env` with a line `rowel run` would not read, which is not
    /// moved.
    pub placeholders: Vec<String>,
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

/// What a check kept of one file for an action that may follow: its kind, a
/// digest of the bytes it read, and for a `.env` the id its item will take,
/// which its placeholders name.
#[derive(Clone)]
pub struct Seen {
    kind: Kind,
    digest: [u8; 32],
    item_id: String,
}

/// Where a check looks, and the lockbox its placeholders name.
pub struct Scope<'a> {
    pub home: &'a Path,
    pub folders: &'a [PathBuf],
    /// The open lockbox as a placeholder names it ([`lockbox_segment`]).
    pub lockbox: &'a str,
    /// The SSH keys already in it ([`known_keys`]).
    pub keys: &'a HashSet<String>,
}

/// What a check knows the SSH keys among `metas` by, read out of `store`:
/// each item's fingerprint, and its private key's text ([`text_mark`]), which
/// is all there is to know a key with no fingerprint by. An item that will
/// not open, or holds no key, is passed by.
pub fn known_keys(
    store: &SqliteStore,
    cipher: &PayloadCipher,
    metas: &[EntryMeta],
) -> HashSet<String> {
    metas
        .iter()
        .filter(|meta| meta.kind == "ssh")
        .filter_map(|meta| {
            let record = store.get(&meta.id).ok()??;
            let mut entry = cipher.unseal(&record.id, &record.payload).ok()?;
            entry.reconcile_ssh_public(None);
            let text = entry.private_key.as_deref().map(text_mark);
            Some(entry.fingerprint.clone().into_iter().chain(text))
        })
        .flatten()
        .collect()
}

/// The fingerprint of the private key `text`, when it has one to give.
fn fingerprint_of(text: &str) -> Option<String> {
    rowel_core::ssh::public_half(text).map(|key| rowel_core::ssh::fingerprint(&key))
}

/// A private key by its text: a digest of it, which no fingerprint is taken
/// for. The one way to know again a key whose public half cannot be derived
/// here, an RSA key in PKCS#8 (`rowel_core::ssh`).
fn text_mark(private_key: &str) -> String {
    format!("text:{}", hex::encode(Sha256::digest(private_key.trim())))
}

/// Whether the private key `key` is among `known` ([`known_keys`]): an item
/// has its fingerprint, or holds its very text.
fn is_known(key: &str, known: &HashSet<String>) -> bool {
    fingerprint_of(key).is_some_and(|print| known.contains(&print))
        || known.contains(&text_mark(key))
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

    /// What the kept check of session `epoch` holds of `path`, found as one
    /// of `kinds`.
    pub fn seen(&self, epoch: Epoch, path: &Path, kinds: &[Kind]) -> Result<Seen> {
        self.0
            .lock()
            .unwrap()
            .files
            .as_ref()
            .filter(|(held, _)| *held == epoch)
            .and_then(|(_, files)| files.get(path))
            .filter(|seen| kinds.contains(&seen.kind))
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
/// another device (`agents::engine`, `names_vault`). A vault from before ids
/// existed has none until it first syncs, and is named by its slot.
pub fn lockbox_segment(store: &SqliteStore, slot: &str) -> Result<String> {
    Ok(identity::vault_id(store)
        .map_err(store_err)?
        .unwrap_or_else(|| slot.to_string()))
}

/// The file at `path` as text, with a digest of its bytes, when it is a
/// regular file within the cap that reads as UTF-8. A byte order mark at its
/// start is left off the text: neither `rowel run` nor the broker reads past
/// one, so a `.env` kept or written back with it would lose its first
/// variable.
fn read_text(path: &Path) -> Result<(Zeroizing<String>, [u8; 32])> {
    let bytes = Zeroizing::new(read_regular_file_capped(path, MAX_BYTES)?);
    let digest = Sha256::digest(&*bytes).into();
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::FileNotText)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    Ok((Zeroizing::new(text.to_string()), digest))
}

/// One check of `scope`: what the webview is told, and what is kept of each
/// file for the action that may follow. A file that cannot be read is passed
/// by.
pub fn check(scope: &Scope) -> (Vec<Finding>, HashMap<PathBuf, Seen>) {
    let mut findings = Vec::new();
    let mut files = HashMap::new();
    let mut found = |path: PathBuf, finding: Finding, seen: Seen| {
        findings.push(finding);
        files.insert(path, seen);
    };

    // Asked again of each folder, which may have become a link, or come to
    // hold the home folder, since it was listed.
    let mut envs: Vec<PathBuf> = scope
        .folders
        .iter()
        .filter(|root| checkable(root, scope.home).is_ok())
        .flat_map(|root| walk::env_files(root))
        .collect();
    envs.sort();
    envs.dedup();
    for path in envs {
        let Ok((text, digest)) = read_text(&path) else {
            continue;
        };
        let names = env::held(&text);
        if names.is_empty() {
            continue;
        }
        let title = propose_title(&path);
        let item_id = migrate::new_entry_id();
        let emptied = env::emptied(&text);
        let placeholders = match env::rewrite(&text, scope.lockbox, &item_id) {
            Some(_) => names
                .iter()
                .map(|name| {
                    if emptied.contains(name.as_str()) {
                        return format!("# {name}=");
                    }
                    let placeholder = env::placeholder(scope.lockbox, &item_id, name);
                    format!("{name}={placeholder}")
                })
                .collect(),
            None => Vec::new(),
        };
        let finding = Finding {
            path: path.to_string_lossy().into_owned(),
            kind: Kind::Env,
            names,
            placeholders,
            title: Some(title),
        };
        found(
            path,
            finding,
            Seen {
                kind: Kind::Env,
                digest,
                item_id,
            },
        );
    }

    let ssh_keys = home::ssh_files(scope.home).into_iter().filter_map(|path| {
        let (text, digest) = read_text(&path).ok()?;
        let key = rowel_core::ssh::unprotected(&text)?;
        (!is_known(&key, scope.keys)).then_some((path, Kind::Ssh, digest))
    });
    let credentials = home::CREDENTIAL_FILES
        .iter()
        .filter_map(|(kind, at, holds)| {
            let path = scope.home.join(at);
            let (text, digest) = read_text(&path).ok()?;
            holds(&text).then_some((path, *kind, digest))
        });
    for (path, kind, digest) in ssh_keys.chain(credentials).collect::<Vec<_>>() {
        let finding = Finding {
            path: path.to_string_lossy().into_owned(),
            kind,
            names: Vec::new(),
            placeholders: Vec::new(),
            title: None,
        };
        let item_id = String::new();
        found(
            path,
            finding,
            Seen {
                kind,
                digest,
                item_id,
            },
        );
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

/// Seal `entry` and write it into `store` as a new row.
fn insert(store: &SqliteStore, cipher: &PayloadCipher, entry: &Entry) -> Result<()> {
    let payload = cipher.seal(entry)?;
    store
        .upsert(&migrate::build_record(entry, payload)?)
        .map_err(store_err)
}

/// Move the `.env` at `path`, as the check saw it, into `store`: an env item
/// holding its text, then the file rewritten with each value its placeholder
/// in the lockbox open in `slot` ([`lockbox_segment`]). All or nothing: if the item cannot be written the file is not
/// touched, and if the file cannot be rewritten the item is taken out again.
/// The new item's id.
///
/// The rewritten file is readable by its owner alone (`atomic_write_private`),
/// whoever could read the one it replaces. A rename cannot carry over what
/// let them — a group, an access list — and the comments that stay in the
/// file may hold a secret, so nothing is granted in its place.
///
/// A move that fails after the item was written has spent `seen`'s id: what
/// is left of the item is a tombstone no later write under that id outlasts a
/// sync. The caller drops the finding, so the next attempt follows a fresh
/// check and takes a fresh id.
pub fn move_env(
    path: &Path,
    seen: &Seen,
    slot: &str,
    store: &SqliteStore,
    cipher: &PayloadCipher,
) -> Result<String> {
    let lockbox = lockbox_segment(store, slot)?;
    let text = read_unchanged(path, seen)?;
    let entry = Entry {
        id: seen.item_id.clone(),
        ..new_entry(path, text.to_string())
    };
    let rewritten = env::rewrite(&text, &lockbox, &entry.id).ok_or_else(|| {
        Error::Unsupported(
            "a value in this file runs over several lines, which rowel run cannot read".into(),
        )
    })?;
    insert(store, cipher, &entry)?;
    // Read once more, at the last moment: an edit saved since the first read
    // is not written over.
    let replaced = read_unchanged(path, seen)
        .and_then(|_| rowel_core::atomic::atomic_write_private(path, rewritten.as_bytes()));
    if let Err(error) = replaced {
        // Into the trash and emptied out of it, as any item is removed: what
        // is left is a tombstone with nothing in it.
        let _ = store.delete_for_good(&entry.id);
        return Err(error);
    }
    Ok(entry.id)
}

/// Import the SSH key at `path`, as the check saw it, into `store` as an ssh
/// item named for its file, with its public line and fingerprint. The file
/// stays: SSH reads the key from there, and nothing serves it from Rowel yet.
/// The new item's id.
pub fn import_ssh(
    path: &Path,
    seen: &Seen,
    store: &SqliteStore,
    cipher: &PayloadCipher,
) -> Result<String> {
    let text = read_unchanged(path, seen)?;
    let private_key = rowel_core::ssh::unprotected(&text).ok_or_else(|| {
        Error::Unsupported("this key needs a passphrase or cannot be read".into())
    })?;
    let now = chrono::Utc::now().to_rfc3339();
    let mut entry = Entry {
        id: migrate::new_entry_id(),
        kind: "ssh".into(),
        title: path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
        private_key: Some(private_key),
        created_at: Some(now.clone()),
        updated_at: Some(now),
        ..Default::default()
    };
    entry.reconcile_ssh_public(None);
    insert(store, cipher, &entry)?;
    Ok(entry.id)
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
