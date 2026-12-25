//! A folder on this computer, as the account a lockbox syncs through.
//!
//! The user picks the folder; whatever carries it further — Syncthing, a
//! network share, a USB stick, a cloud drive's desktop client — is theirs. The
//! layout inside it is every provider's:
//!
//! ```text
//! <picked folder>/
//!   Rowel/                       made when the folder is picked
//!     Vaults/<vault-id>.rowel    the live pack (layout::vault_file_name)
//!     Vaults/<vault-id>.deleted  the deletion marker (layout::deleted_marker_name)
//! ```
//!
//! - **The handle** is the file's name in the packs folder, and nothing that
//!   could name a file anywhere else ([`file_name`]): it round-trips through
//!   the frontend.
//! - **The revision** is the SHA-256 of the file's bytes, read afresh by every
//!   `stat`. A write another device made through the folder changes it
//!   whatever the file's times say.
//! - **Writes are atomic** (a temp sibling, synced, then renamed into place).
//!   `create` never replaces a file already there, and `update` hashes the file
//!   again once the new bytes are staged and refuses if it is not the revision
//!   the run pulled. The check and the rename are two steps, not Dropbox's one
//!   compare-and-swap: two devices writing one shared folder in the same
//!   instant can both pass it, and the later rename replaces the earlier, as
//!   two Drive uploads can cross. The replaced device still holds what it
//!   wrote, and its next look sees a revision it did not leave and merges.
//! - **`Rowel/` and the packs folder are followed only as directories.** What
//!   is under the picked folder is a peer's to change, and a sync tool carries
//!   links as readily as files: a link standing where either folder should be
//!   would take every read, write and delete out of the folder the user chose,
//!   so one is refused ([`own_dir`]). The picked folder itself may be a link;
//!   that is the user's.
//! - **`Rowel/` has to be there.** Picking the folder makes it, so a folder
//!   without it later is not the folder it was — a share that is not mounted,
//!   a disk that is not plugged in, a mount point left empty — and every call
//!   fails with a sentence saying so. Reading it as an empty account would
//!   have the run upload the lockbox again there, or mint a second one.
//! - **A file-sync tool's conflict copies** (`*.sync-conflict-*`,
//!   `* (conflicted copy) *`, `* 2.rowel`) are left alone: no name but the
//!   core's exact ones is ever read as a pack (`layout::vault_id_of`) or
//!   deleted (`store::remove_all` goes by exact name). Nothing is lost by it:
//!   the device whose write became the copy still holds what it wrote, and its
//!   next run merges the folder's pack and pushes the union.
//!
//! Every call does its file I/O on the blocking pool: a probe or a restore
//! drives a store from an async command, and a share that stops answering
//! must not hold a runtime worker.

use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::storage;
use crate::sync::account::Auth;
#[cfg(desktop)]
use crate::sync::account::Tokens;
use crate::sync::store::{pick_packs_folder, Created, RemoteEntry, VaultStore};
use crate::sync::{layout, pack, Provider};

// Surfaced verbatim by the sync indicator, so they read as sentences.
const NOT_BOUND: &str =
    "this lockbox's folder connection does not say which folder; disconnect, then choose the \
     folder again";
const MOVED: &str =
    "the lockbox file changed in the sync folder during the upload; sync will retry";
const TAKEN: &str = "another device created the lockbox file in the sync folder while this one \
                     was writing it; sync will retry";
const GONE: &str = "the lockbox file is gone from the sync folder; sync will retry";

fn unavailable(root: &Path) -> Error {
    Error::Other(format!(
        "the sync folder {} is not available, or its {} folder is gone; connect the disk or \
         network share it is on, or disconnect and choose the folder again",
        root.display(),
        layout::ROOT_FOLDER
    ))
}

/// [`VaultStore`] over the folder the workspace's token file names
/// ([`crate::sync::account::Tokens::account`]).
pub struct Store {
    /// The account the store was built from, handed back after a run
    /// (`AnyStore::into_tokens`); `None` for a store built over a path alone.
    auth: Option<Auth>,
    root: Option<PathBuf>,
}

impl Store {
    pub fn new(auth: Auth) -> Self {
        Self {
            root: auth.bound_account().map(PathBuf::from),
            auth: Some(auth),
        }
    }

    /// A store over the folder `root` with no workspace behind it: the
    /// tests', which have no token file to build an [`Auth`] from.
    #[cfg(test)]
    pub(crate) fn at(root: &Path) -> Self {
        Self {
            auth: None,
            root: Some(root.to_path_buf()),
        }
    }

    pub fn into_auth(self) -> Option<Auth> {
        self.auth
    }

    fn root(&self) -> Result<PathBuf> {
        self.root
            .clone()
            .ok_or_else(|| Error::Other(NOT_BOUND.into()))
    }
}

/// Ask for the folder in the OS dialog and make it the account: `Rowel/` is
/// made in it there and then, which every later call requires, and which
/// fails at once on a folder this device cannot write. Opened from Rust, so
/// the path is one the user chose and never one the webview named. A dialog
/// closed without a choice is [`Error::Cancelled`], which the connect ends on
/// without a failure to show. Blocking: call it off the main thread, as every
/// connect is.
#[cfg(desktop)]
pub fn pick(app: &tauri::AppHandle) -> Result<Tokens> {
    use tauri_plugin_dialog::DialogExt;

    let picked = app
        .dialog()
        .file()
        .blocking_pick_folder()
        .ok_or(Error::Cancelled)?
        .into_path()
        .map_err(|e| Error::Other(e.to_string()))?;
    let root = account_root(&picked);
    claim(root)?;
    let account = root.to_str().ok_or_else(|| {
        Error::Other("this folder's path cannot be stored; choose another".into())
    })?;
    Ok(Tokens {
        provider: Provider::Folder,
        account: Some(account.to_string()),
        ..Tokens::default()
    })
}

/// The folder a pick stands for: the one picked, unless that is the `Rowel/`
/// of a sync folder already in use (it holds a packs folder) or the packs
/// folder inside one. Those are what a second computer's copy of the folder
/// shows, and taken at its word such a pick would make a second `Rowel/`
/// inside the first and read as an empty account. The folder that holds that
/// `Rowel/` is the one meant.
#[cfg(any(desktop, test))]
fn account_root(picked: &Path) -> &Path {
    let named = |path: &Path, name: &str| path.file_name().is_some_and(|n| n == name);
    let packs_folder = |path: &Path| layout::PACKS_FOLDERS.iter().any(|name| named(path, name));
    let rowel = match picked.parent() {
        Some(parent) if packs_folder(picked) && named(parent, layout::ROOT_FOLDER) => parent,
        _ => picked,
    };
    let in_use = layout::PACKS_FOLDERS
        .iter()
        .any(|name| is_dir(&rowel.join(name)));
    match rowel.parent() {
        Some(root) if named(rowel, layout::ROOT_FOLDER) && in_use => root,
        _ => picked,
    }
}

/// Make `<root>/Rowel`, unless it is already there as a folder of its own.
#[cfg(any(desktop, test))]
fn claim(root: &Path) -> Result<()> {
    if !is_dir(root) {
        return Err(unavailable(root));
    }
    match fs::create_dir(root.join(layout::ROOT_FOLDER)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => rowel(root).map(drop),
        Err(e) => Err(Error::Other(format!(
            "{} cannot write in {}: {e}",
            layout::ROOT_FOLDER,
            root.display()
        ))),
    }
}

fn is_dir(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_dir())
}

/// Whether a directory is at `path` itself, asked without following a link
/// there: `false` when nothing is, and an error for anything else. A link
/// above all, which would lead out of the picked folder.
fn own_dir(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(Error::Other(format!(
            "{} in the sync folder is a link or a file where a folder belongs; remove it, or \
             disconnect and choose the folder again",
            path.display()
        ))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// `<root>/Rowel`, when it is there; the folder is unavailable otherwise,
/// never empty.
fn rowel(root: &Path) -> Result<PathBuf> {
    let rowel = root.join(layout::ROOT_FOLDER);
    if is_dir(root) && own_dir(&rowel)? {
        Ok(rowel)
    } else {
        Err(unavailable(root))
    }
}

/// The packs folder under `<root>/Rowel`, by the core's rule, or `None` when
/// it has none yet.
fn packs(root: &Path) -> Result<Option<PathBuf>> {
    let rowel = rowel(root)?;
    let mut found = Vec::new();
    for name in layout::PACKS_FOLDERS {
        if own_dir(&rowel.join(name))? {
            found.push((name, name.to_string()));
        }
    }
    Ok(pick_packs_folder(Provider::Folder, found)?.map(|name| rowel.join(name)))
}

/// [`packs`], or `Vaults/` when there is none, as `store::ensure_packs_folder`
/// settles it. The write makes it.
fn packs_for_create(root: &Path) -> Result<PathBuf> {
    match packs(root)? {
        Some(path) => Ok(path),
        None => Ok(rowel(root)?.join(layout::VAULTS_FOLDER)),
    }
}

/// A handle as this adapter hands them out: a plain file name, which can only
/// ever name a file in the packs folder.
fn file_name(handle: &str) -> Result<&str> {
    let plain = !handle.is_empty()
        && handle != "."
        && handle != ".."
        && !handle.contains(['/', '\\', ':'])
        && Path::new(handle).file_name() == Some(std::ffi::OsStr::new(handle));
    if plain {
        Ok(handle)
    } else {
        Err(Error::Other(format!(
            "not a file in the sync folder: {handle:?}"
        )))
    }
}

/// The SHA-256 of what `file` holds, hex, read no further than a pack may be.
fn revision_of(file: fs::File) -> Result<String> {
    let mut reader = file.take(pack::MAX_PACK_BYTES as u64 + 1);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(&hasher.finalize()[..]))
}

fn revision_of_bytes(bytes: &[u8]) -> String {
    hex::encode(&Sha256::digest(bytes)[..])
}

/// The regular file `name` in `packs`, as a `stat` reports it; `None` when
/// there is none, or something that is not a file is there.
fn entry_at(packs: &Path, name: &str) -> Result<Option<RemoteEntry>> {
    let path = packs.join(name);
    let meta = match fs::metadata(&path) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let revision = revision_of(storage::open_regular_file(&path)?)?;
    Ok(Some(RemoteEntry {
        handle: name.to_string(),
        name: name.to_string(),
        size: Some(meta.len()),
        modified: modified(&meta),
        revision: Some(revision),
    }))
}

/// RFC 3339 UTC with milliseconds, like Drive's `modifiedTime`; empty when
/// the file system keeps no time.
fn modified(meta: &fs::Metadata) -> String {
    meta.modified()
        .map(|time| {
            chrono::DateTime::<chrono::Utc>::from(time)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        })
        .unwrap_or_default()
}

/// Every regular file directly in the packs folder. No revisions: a listing
/// is for names, and hashing every file in it would read them all.
fn list_in(packs: &Path) -> Result<Vec<RemoteEntry>> {
    let mut entries = Vec::new();
    for item in fs::read_dir(packs)? {
        let item = item?;
        let Ok(name) = item.file_name().into_string() else {
            continue;
        };
        let meta = item.metadata()?;
        if !meta.is_file() {
            continue;
        }
        entries.push(RemoteEntry {
            handle: name.clone(),
            name,
            size: Some(meta.len()),
            modified: modified(&meta),
            revision: None,
        });
    }
    Ok(entries)
}

/// Overwrite `name` in `packs` with `bytes`, if it still holds `expected` (or
/// whatever it holds, with `None`), checked once the new bytes are staged.
fn update_in(packs: &Path, name: &str, expected: Option<&str>, bytes: &[u8]) -> Result<String> {
    let path = packs.join(name);
    rowel_core::atomic::atomic_replace_checked(&path, bytes, || {
        let current = match storage::open_regular_file(&path) {
            Ok(file) => revision_of(file)?,
            Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => {
                return Err(Error::Other(GONE.into()))
            }
            Err(e) => return Err(e),
        };
        match expected {
            Some(expected) if expected != current => Err(Error::Other(MOVED.into())),
            _ => Ok(()),
        }
    })?;
    Ok(revision_of_bytes(bytes))
}

/// Write `name` into `packs`, never over a file already there.
fn create_in(packs: &Path, name: &str, bytes: &[u8]) -> Result<Created> {
    match rowel_core::atomic::atomic_create(&packs.join(name), bytes) {
        Ok(()) => Ok(Created {
            handle: name.to_string(),
            revision: Some(revision_of_bytes(bytes)),
        }),
        Err(Error::Io(e)) if e.kind() == ErrorKind::AlreadyExists => {
            Err(Error::Other(TAKEN.into()))
        }
        Err(e) => Err(e),
    }
}

/// `work` on the blocking pool.
async fn off_thread<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    crate::commands::blocking(work).await
}

impl VaultStore for Store {
    fn provider(&self) -> Provider {
        Provider::Folder
    }

    async fn list_vaults(&self) -> Result<Vec<RemoteEntry>> {
        let root = self.root()?;
        off_thread(move || match packs(&root)? {
            Some(packs) => list_in(&packs),
            None => Ok(Vec::new()),
        })
        .await
    }

    async fn stat(&self, name: &str) -> Result<Option<RemoteEntry>> {
        let root = self.root()?;
        let name = file_name(name)?.to_string();
        off_thread(move || match packs(&root)? {
            Some(packs) => entry_at(&packs, &name),
            None => Ok(None),
        })
        .await
    }

    async fn read(&self, handle: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let root = self.root()?;
        let name = file_name(handle)?.to_string();
        off_thread(move || {
            let packs = packs(&root)?.ok_or(Error::NotFound)?;
            match storage::read_regular_file_capped(&packs.join(&name), max_bytes as u64) {
                Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => Err(Error::NotFound),
                read => read,
            }
        })
        .await
    }

    async fn create(&self, name: &str, bytes: &[u8]) -> Result<Created> {
        let root = self.root()?;
        let name = file_name(name)?.to_string();
        let bytes = bytes.to_vec();
        off_thread(move || create_in(&packs_for_create(&root)?, &name, &bytes)).await
    }

    async fn update(&self, entry: &RemoteEntry, bytes: &[u8]) -> Result<Option<String>> {
        let root = self.root()?;
        let name = file_name(&entry.handle)?.to_string();
        let expected = entry.revision.clone();
        let bytes = bytes.to_vec();
        off_thread(move || {
            let packs = packs(&root)?.ok_or_else(|| Error::Other(GONE.into()))?;
            update_in(&packs, &name, expected.as_deref(), &bytes).map(Some)
        })
        .await
    }

    async fn delete(&self, handle: &str) -> Result<()> {
        let root = self.root()?;
        let name = file_name(handle)?.to_string();
        off_thread(move || {
            let Some(packs) = packs(&root)? else {
                return Ok(());
            };
            storage::remove_if_present(&packs.join(&name))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tauri::async_runtime::block_on;

    use crate::sync::engine::Remote;
    use crate::sync::{marker, PackRemote};

    const ID: &str = "a1b2c3";
    const KEY: [u8; crate::crypto::KEY_LEN] = [5; crate::crypto::KEY_LEN];

    /// A picked folder: the temp directory, with `Rowel/` made in it.
    fn picked() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        claim(dir.path()).unwrap();
        dir
    }

    fn remote(root: &Path) -> PackRemote<Store> {
        PackRemote::new(
            Store::at(root),
            ID.into(),
            vec![zeroize::Zeroizing::new(KEY)],
        )
    }

    fn vaults(root: &Path) -> PathBuf {
        root.join(layout::ROOT_FOLDER).join(layout::VAULTS_FOLDER)
    }

    fn pack_path(root: &Path) -> PathBuf {
        vaults(root).join(layout::vault_file_name(ID))
    }

    fn is_unavailable(err: &Error) -> bool {
        matches!(err, Error::Other(why) if why.contains("is not available"))
    }

    // A freshly picked folder is an empty account: nothing to pull, and the
    // first push lands in `Rowel/Vaults/` under the core's name.
    #[test]
    fn a_picked_folder_is_an_empty_account_and_takes_the_first_push() {
        let dir = picked();
        let remote = remote(dir.path());
        assert!(remote.fetch().unwrap().is_none());
        assert!(block_on(Store::at(dir.path()).list_vaults())
            .unwrap()
            .is_empty());

        let pushed = remote.upload(b"pack", None).unwrap();
        assert_eq!(fs::read(pack_path(dir.path())).unwrap(), b"pack");
        assert_eq!(pushed, revision_of_bytes(b"pack"));
        assert_eq!(remote.head_revision().unwrap(), Some(pushed.clone()));
        let fetched = remote.fetch().unwrap().unwrap();
        assert_eq!(fetched.bytes, b"pack");
        assert_eq!(fetched.revision, pushed);

        remote.upload(b"pack two", Some(&pushed)).unwrap();
        assert_eq!(fs::read(pack_path(dir.path())).unwrap(), b"pack two");
        // Nothing left beside it: the temp siblings are gone.
        assert_eq!(fs::read_dir(vaults(dir.path())).unwrap().count(), 1);
    }

    // The revision is the content's: another device's write through the folder
    // moves it, whatever the file's times say.
    #[test]
    fn another_devices_write_moves_the_revision() {
        let dir = picked();
        let remote = remote(dir.path());
        let first = remote.upload(b"ours", None).unwrap();
        fs::write(pack_path(dir.path()), b"theirs").unwrap();
        assert_ne!(remote.head_revision().unwrap().unwrap(), first);
    }

    // The stale write the Dropbox adapter refuses, refused here too: a pack
    // rewritten since the run pulled it is left as the other device wrote it,
    // and the run fails to pull again.
    #[test]
    fn an_update_over_a_pack_rewritten_since_the_pull_is_refused() {
        let dir = picked();
        let remote = remote(dir.path());
        remote.upload(b"old", None).unwrap();
        let pulled = remote.fetch().unwrap().unwrap().revision;

        fs::write(pack_path(dir.path()), b"theirs").unwrap();
        match remote.upload(b"mine", Some(&pulled)) {
            Err(Error::Other(why)) => assert!(why.contains("changed in the sync folder"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(fs::read(pack_path(dir.path())).unwrap(), b"theirs");
        assert_eq!(fs::read_dir(vaults(dir.path())).unwrap().count(), 1);
    }

    // The re-check runs after the new bytes are staged, immediately before
    // they replace the old ones: an entry carrying a revision the file no
    // longer has is refused at the store itself.
    #[test]
    fn the_store_refuses_a_stale_entry_and_a_vanished_one() {
        let dir = picked();
        let store = Store::at(dir.path());
        let name = layout::vault_file_name(ID);
        block_on(store.create(&name, b"one")).unwrap();
        let entry = block_on(store.stat(&name)).unwrap().unwrap();
        fs::write(pack_path(dir.path()), b"two").unwrap();
        assert!(block_on(store.update(&entry, b"three")).is_err());
        assert_eq!(fs::read(pack_path(dir.path())).unwrap(), b"two");

        fs::remove_file(pack_path(dir.path())).unwrap();
        let unconditional = RemoteEntry {
            revision: None,
            ..entry
        };
        assert!(block_on(store.update(&unconditional, b"three")).is_err());
        assert!(!pack_path(dir.path()).exists());
    }

    // A create over a pack another device wrote in the meantime fails rather
    // than replacing it.
    #[test]
    fn a_create_never_replaces_a_pack() {
        let dir = picked();
        let store = Store::at(dir.path());
        let name = layout::vault_file_name(ID);
        block_on(store.create(&name, b"theirs")).unwrap();
        match block_on(store.create(&name, b"mine")) {
            Err(Error::Other(why)) => assert!(why.contains("another device created"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(fs::read(pack_path(dir.path())).unwrap(), b"theirs");
    }

    // An unmounted share or an unplugged disk: the folder is gone, or only an
    // empty mount point is left where it was. Either is a sentence about the
    // folder, from every call, and never an empty account — which would have
    // the run upload the lockbox again, or mint a second one.
    #[test]
    fn a_missing_folder_is_an_error_never_an_empty_account() {
        let dir = picked();
        let gone = dir.path().join("unplugged");
        let remote_gone = remote(&gone);
        assert!(is_unavailable(&remote_gone.fetch().err().unwrap()));
        assert!(is_unavailable(&remote_gone.head_revision().unwrap_err()));
        assert!(is_unavailable(
            &remote_gone.upload(b"pack", None).unwrap_err()
        ));
        assert!(is_unavailable(
            &block_on(crate::sync::setup::find_packs(&Store::at(&gone))).unwrap_err()
        ));
        assert!(!gone.exists());

        // The mount point is there, empty: no `Rowel/` in it.
        let empty = tempfile::tempdir().unwrap();
        let remote_empty = remote(empty.path());
        assert!(is_unavailable(&remote_empty.fetch().err().unwrap()));
        assert!(is_unavailable(
            &remote_empty.upload(b"pack", None).unwrap_err()
        ));
        assert_eq!(fs::read_dir(empty.path()).unwrap().count(), 0);
    }

    // Picking a folder that is not there (a share that went away while the
    // dialog was open) fails the connect.
    #[test]
    fn a_folder_that_is_not_there_cannot_be_claimed() {
        let dir = tempfile::tempdir().unwrap();
        assert!(is_unavailable(
            &claim(&dir.path().join("gone")).unwrap_err()
        ));
        claim(dir.path()).unwrap();
        claim(dir.path()).unwrap();
        assert!(is_dir(&dir.path().join(layout::ROOT_FOLDER)));
    }

    // On a second computer the sync folder already holds `Rowel/Vaults/`, and
    // either is an easy thing to pick in its place. The folder that holds
    // them is the account, so the pack already there is found, and no second
    // `Rowel/` is made inside the first.
    #[test]
    fn picking_the_rowel_or_packs_folder_means_the_folder_that_holds_it() {
        let dir = picked();
        block_on(Store::at(dir.path()).create(&layout::vault_file_name(ID), b"pack")).unwrap();
        let rowel = dir.path().join(layout::ROOT_FOLDER);

        assert_eq!(account_root(dir.path()), dir.path());
        assert_eq!(account_root(&rowel), dir.path());
        assert_eq!(account_root(&vaults(dir.path())), dir.path());

        claim(account_root(&rowel)).unwrap();
        assert!(!rowel.join(layout::ROOT_FOLDER).exists());

        // A folder that only shares a name is the one picked: an empty
        // `Rowel`, and a `Vaults` that is not inside one.
        let fresh = tempfile::tempdir().unwrap();
        for name in [layout::ROOT_FOLDER, layout::VAULTS_FOLDER] {
            let own = fresh.path().join(name);
            fs::create_dir(&own).unwrap();
            assert_eq!(account_root(&own), own);
        }
    }

    // Conflict copies a file-sync tool leaves beside the pack are no pack to
    // the probe, and survive a delete everywhere and a cleared marker: only
    // the core's exact names are ever read or removed.
    #[test]
    fn conflict_copies_are_never_read_as_packs_nor_deleted() {
        let dir = picked();
        let store = Store::at(dir.path());
        block_on(store.create(&layout::vault_file_name(ID), b"pack")).unwrap();
        let copies = [
            format!("{ID}.sync-conflict-20261209-101500-ABCDEFG.rowel"),
            format!("{ID} (conflicted copy 2026-12-09).rowel"),
            format!("{ID} (Alex's conflicted copy).rowel"),
            format!("{ID} 2.rowel"),
            format!("{ID}-DESKTOP-1A2B.rowel"),
        ];
        for copy in &copies {
            fs::write(vaults(dir.path()).join(copy), b"theirs").unwrap();
        }

        let packs = block_on(crate::sync::setup::find_packs(&store)).unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].vault_id, ID);
        assert_eq!(packs[0].id, layout::vault_file_name(ID));

        block_on(crate::sync::delete_pack(&store, ID, &KEY)).unwrap();
        block_on(crate::sync::clear_delete_marker(&store, ID)).unwrap();
        assert!(!pack_path(dir.path()).exists());
        for copy in &copies {
            assert_eq!(fs::read(vaults(dir.path()).join(copy)).unwrap(), b"theirs");
        }
    }

    // "Delete everywhere" over a folder: the sealed marker goes in, the pack
    // goes, and a run that finds the marker stops rather than reading the
    // folder as empty.
    #[test]
    fn a_delete_everywhere_leaves_a_marker_every_run_honours() {
        let dir = picked();
        let remote = remote(dir.path());
        remote.upload(b"pack", None).unwrap();
        block_on(crate::sync::delete_pack(&Store::at(dir.path()), ID, &KEY)).unwrap();

        assert!(!pack_path(dir.path()).exists());
        let sealed = fs::read(vaults(dir.path()).join(layout::deleted_marker_name(ID))).unwrap();
        assert!(marker::opens(&KEY, ID, &sealed));
        assert!(matches!(remote.fetch(), Err(Error::VaultDeletedRemotely)));
        assert!(matches!(
            remote.upload(b"pack", None),
            Err(Error::VaultDeletedRemotely)
        ));
    }

    // A handle comes back from the frontend: it may name a file in the packs
    // folder and nothing else.
    #[test]
    fn a_handle_names_a_file_in_the_packs_folder_and_nowhere_else() {
        assert!(file_name("a1b2.rowel").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "../a1b2.rowel",
            "Vaults/a1b2.rowel",
            "/etc/passwd",
            "..\\a1b2.rowel",
            "C:a1b2.rowel",
        ] {
            assert!(file_name(bad).is_err(), "{bad}");
        }
        let dir = picked();
        fs::write(dir.path().join("secret"), b"no").unwrap();
        assert!(block_on(Store::at(dir.path()).read("../../secret", 64)).is_err());
    }

    mod two_devices {
        use super::*;
        use crate::commands::password_sync::two_devices::{params, Device, NOW, OLD};
        use crate::sync::engine::{self, SyncOutcome};

        fn device(id: &'static str) -> Device {
            Device::create(id, ID, OLD, &params(1, 0))
        }

        fn sync(device: &Device, folder: &Path) -> Result<SyncOutcome> {
            engine::sync(&device.remote(Store::at(folder)), device, NOW, || Ok(()))
        }

        /// What a file-sync tool does once it reaches `to`: every file `from`
        /// holds in the packs folder, put in place there.
        fn carry(from: &Path, to: &Path) {
            fs::create_dir_all(vaults(to)).unwrap();
            for item in fs::read_dir(vaults(from)).unwrap() {
                let item = item.unwrap();
                fs::copy(item.path(), vaults(to).join(item.file_name())).unwrap();
            }
        }

        // Each computer has its own copy of the folder, and a tool such as
        // Syncthing carries one to the other. Both devices push while it is
        // not looking; it keeps one of the two writes as the pack and the
        // other as a conflict copy beside it. The device whose write lost
        // still holds it: its next run merges the pack and pushes the union,
        // and once the tool carries that over, the other device's next run
        // brings it level. The conflict copy is never read and never removed.
        #[test]
        fn two_computers_writing_at_once_converge_on_their_following_runs() {
            let (dir_a, dir_b) = (picked(), picked());
            let (a, b) = (device("a"), device("b"));

            a.write("1", "first");
            assert!(sync(&a, dir_a.path()).unwrap().pushed);
            carry(dir_a.path(), dir_b.path());
            assert_eq!(sync(&b, dir_b.path()).unwrap().merged, 1);
            assert_eq!(a.digest(), b.digest());

            a.write("2", "from a");
            b.write("3", "from b");
            assert!(sync(&a, dir_a.path()).unwrap().pushed);
            assert!(sync(&b, dir_b.path()).unwrap().pushed);

            // A's write wins; B's becomes the copy, on both computers.
            let copy = format!("{ID}.sync-conflict-20261209-101500-BBBBBBB.rowel");
            fs::rename(pack_path(dir_b.path()), vaults(dir_b.path()).join(&copy)).unwrap();
            carry(dir_a.path(), dir_b.path());
            carry(dir_b.path(), dir_a.path());
            let kept = fs::read(vaults(dir_a.path()).join(&copy)).unwrap();

            let outcome = sync(&b, dir_b.path()).unwrap();
            assert!(outcome.merged >= 1 && outcome.pushed);
            carry(dir_b.path(), dir_a.path());
            assert!(sync(&a, dir_a.path()).unwrap().merged >= 1);

            assert_eq!(a.digest(), b.digest());
            for device in [&a, &b] {
                assert_eq!(device.title("2").as_deref(), Some("from a"));
                assert_eq!(device.title("3").as_deref(), Some("from b"));
            }
            for dir in [&dir_a, &dir_b] {
                assert_eq!(fs::read(vaults(dir.path()).join(&copy)).unwrap(), kept);
                let packs = block_on(crate::sync::setup::find_packs(&Store::at(dir.path())));
                assert_eq!(packs.unwrap().len(), 1);
            }
            // Level: neither has anything left to push.
            assert!(!sync(&a, dir_a.path()).unwrap().pushed);
            assert!(!sync(&b, dir_b.path()).unwrap().pushed);
        }

        // One folder both reach — a network share: B pushes while A is
        // between its pull and its push. A's pre-flight sees the revision
        // move and starts over from B's pack rather than writing over it.
        #[test]
        fn two_devices_on_one_shared_folder_never_overwrite_each_other() {
            let dir = picked();
            let (a, b) = (device("a"), device("b"));
            a.write("1", "first");
            sync(&a, dir.path()).unwrap();
            sync(&b, dir.path()).unwrap();

            a.write("2", "from a");
            let outcome = engine::sync(&a.remote(Store::at(dir.path())), &a, NOW, || {
                b.write("3", "from b");
                sync(&b, dir.path()).map(|_| ())
            })
            .unwrap();
            assert!(outcome.pushed);
            assert_eq!(a.title("3").as_deref(), Some("from b"));
            assert!(sync(&b, dir.path()).unwrap().merged >= 1);
            assert_eq!(a.digest(), b.digest());
        }

        // The crossing the overwrite's two steps leave open on one shared
        // folder: both devices hash the same old pack, both pass, and B's
        // rename lands after A's, replacing A's push with a pack that never
        // had A's change. No conflict copy is left, and nothing is lost: A
        // still holds what it wrote. Its next look finds a revision it did
        // not leave, and that run merges B's pack and pushes the union.
        #[test]
        fn a_push_replaced_on_a_shared_folder_is_put_back_by_its_devices_next_run() {
            let dir = picked();
            let (a, b) = (device("a"), device("b"));
            a.write("1", "first");
            sync(&a, dir.path()).unwrap();
            sync(&b, dir.path()).unwrap();

            // B's write is made from the pack as it stood before A's push…
            let before = picked();
            carry(dir.path(), before.path());
            a.write("2", "from a");
            let mut level = None;
            engine::sync_from(
                &a.remote(Store::at(dir.path())),
                &a,
                NOW,
                &mut level,
                || Ok(()),
            )
            .unwrap();
            let left = level.unwrap().revision().to_string();
            b.write("3", "from b");
            assert!(sync(&b, before.path()).unwrap().pushed);
            // …and lands over it.
            fs::copy(pack_path(before.path()), pack_path(dir.path())).unwrap();

            // What a check compares: the folder's revision is not the one A
            // left, so a whole run follows.
            let found = a.remote(Store::at(dir.path())).head_revision().unwrap();
            assert_ne!(found, Some(left));
            let outcome = sync(&a, dir.path()).unwrap();
            assert!(outcome.merged >= 1 && outcome.pushed);
            assert!(sync(&b, dir.path()).unwrap().merged >= 1);

            assert_eq!(a.digest(), b.digest());
            for device in [&a, &b] {
                assert_eq!(device.title("2").as_deref(), Some("from a"));
                assert_eq!(device.title("3").as_deref(), Some("from b"));
            }
            assert!(!sync(&a, dir.path()).unwrap().pushed);
            assert!(!sync(&b, dir.path()).unwrap().pushed);
        }
    }

    // A store with no folder recorded refuses every call with a sentence that
    // says how to fix it.
    #[test]
    fn a_connection_that_names_no_folder_says_so() {
        let store = Store {
            auth: None,
            root: None,
        };
        match block_on(store.list_vaults()) {
            Err(Error::Other(why)) => assert_eq!(why, NOT_BOUND),
            other => panic!("{other:?}"),
        }
    }

    // A peer that can write the folder can put a link where `Rowel/` or its
    // packs folder belongs, and a sync tool carries one over. Followed, every
    // call would act on the directory it leads to: here, one holding another
    // copy of this lockbox's pack under the same name. Each call refuses, and
    // that copy is as it was.
    #[cfg(unix)]
    #[test]
    fn a_link_where_a_folder_belongs_is_refused_not_followed() {
        use std::os::unix::fs::symlink;

        let is_link = |err: &Error| matches!(err, Error::Other(why) if why.contains("is a link"));
        let outside = tempfile::tempdir().unwrap();
        let kept = outside.path().join(layout::vault_file_name(ID));
        fs::write(&kept, b"another copy").unwrap();

        // The packs folder is the link.
        let dir = picked();
        symlink(outside.path(), vaults(dir.path())).unwrap();
        let remote_linked = remote(dir.path());
        let store = Store::at(dir.path());
        let name = layout::vault_file_name(ID);
        assert!(is_link(&remote_linked.fetch().err().unwrap()));
        assert!(is_link(&remote_linked.head_revision().unwrap_err()));
        assert!(is_link(&remote_linked.upload(b"pack", None).unwrap_err()));
        assert!(is_link(&block_on(store.list_vaults()).unwrap_err()));
        assert!(is_link(&block_on(store.delete(&name)).unwrap_err()));
        assert_eq!(fs::read(&kept).unwrap(), b"another copy");
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);

        // `Rowel/` itself is: the folder cannot be picked, nor used.
        let dir = tempfile::tempdir().unwrap();
        symlink(outside.path(), dir.path().join(layout::ROOT_FOLDER)).unwrap();
        assert!(is_link(&claim(dir.path()).unwrap_err()));
        assert!(is_link(&remote(dir.path()).fetch().err().unwrap()));
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);
    }

    // The folder the user picked may itself be a link (`~/Sync` onto a
    // mounted disk): that one is theirs, and is followed.
    #[cfg(unix)]
    #[test]
    fn a_picked_folder_that_is_a_link_is_followed() {
        let real = tempfile::tempdir().unwrap();
        let holder = tempfile::tempdir().unwrap();
        let link = holder.path().join("Sync");
        std::os::unix::fs::symlink(real.path(), &link).unwrap();

        claim(&link).unwrap();
        let pushed = remote(&link).upload(b"pack", None).unwrap();
        assert_eq!(fs::read(pack_path(real.path())).unwrap(), b"pack");
        assert_eq!(remote(&link).head_revision().unwrap(), Some(pushed));
    }
}
