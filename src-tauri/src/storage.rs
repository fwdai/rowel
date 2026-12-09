//! On-disk vault storage under the Tauri app-data dir (on iOS, the App Group
//! container): ensure-file, utf8 read, overwrite write, `.swftx` export copy.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Manager};

use crate::error::{Error, Result};
use crate::sync::Provider;
// The atomic writers, and the names another process has to agree on to open
// the same vault (the iOS AutoFill extension), are in the core.
pub use rowel_core::atomic::{atomic_write_file, atomic_write_private};
pub use rowel_core::layout::portable_root;
pub use rowel_core::layout::{
    BIOMETRIC_FILE, DB_FILE, DB_REKEY_BACKUP_FILE, KDF_SIDECAR_FILE, KDF_SIDECAR_REKEY_BACKUP_FILE,
    RETIRED_KEYS_FILE, RETIRED_KEYS_REKEY_BACKUP_FILE, WRAPPED_KEY_FILE,
};
// Plaintext failed-unlock backoff state (T-AUTH-3), stored next to the DB for the
// same reason as the KDF sidecar: a wrong password never opens the encrypted DB,
// so the attempt counter cannot live in the `meta` table. Public by design —
// it only ever holds a counter and a timestamp, nothing secret.
pub const LOCKOUT_SIDECAR_FILE: &str = "vault.lock.json";
// When a backup of the vault was last saved from this device, as one RFC 3339
// timestamp (`workspace::record_backup`). Beside the vault rather than in the
// registry for two reasons: an install with one lockbox has no registry file
// and does not get one for this, and the vault's file set is what a delete
// takes away and a promotion carries, so the stamp goes and moves with the
// lockbox it is about. Plaintext and readable while locked, like the backoff:
// a date, nothing about what the vault holds.
pub const LAST_BACKUP_FILE: &str = "vault.last-backup";
// How the lockbox's last automatic backup went (`crate::backup`): when one was
// last written and a digest of what it held, or why the last try failed. Beside
// the vault for the reasons the stamp above is, and as public: a time, a hash
// over the vault's sealed rows, and a reason.
pub const AUTO_BACKUP_FILE: &str = "vault.auto-backup.json";
// When the master password was last proved by typing it on this device, as
// epoch milliseconds (`auth::record_password_proof`): what biometric unlock's
// re-entry interval runs from. On the root, like the biometric marker it
// serves, since the master password is the install's rather than one
// lockbox's, so a delete or a promotion leaves it where it is. Plaintext and
// readable while locked, as the lock screen asks it: a time, nothing about
// the password. Rust's alone; the webview is told what follows from it.
pub const PASSWORD_PROVED_FILE: &str = "password.proved";
// The lockbox's recovery slot (`crate::recovery`): what lets a recovery code
// open the lockbox. Ciphertext that only verifies under the lockbox's key,
// written owner-only all the same. It is sealed under the key the KDF sidecar
// names, so a re-key ends it, and snapshots and rolls it back with the
// sidecar.
pub const RECOVERY_SIDECAR_FILE: &str = "vault.recovery.json";
pub const RECOVERY_SIDECAR_REKEY_BACKUP_FILE: &str = "vault.recovery.json.rekey-backup";
// User preferences (theme, locale, auto-lock, …). Plaintext and readable while
// locked by design: the shell has to know what to draw before the vault opens.
pub const SETTINGS_FILE: &str = "settings.json";
// This install's own id (see `install_id`): the audit log's writer id.
#[cfg(desktop)]
pub use rowel_core::layout::INSTALL_ID_FILE;
// The sealed account a workspace syncs through, one file per provider and at
// most one of them present (see `sync::Provider::token_file_name`). Google's
// keeps the name it had before there was a choice, so an existing install is
// still connected after an update, with nothing to migrate.
pub const GDRIVE_FILE: &str = "auth/gdrive.swftx";
pub const DROPBOX_FILE: &str = "auth/dropbox.swftx";
// Holds no token (the device's iCloud account is the credential), but it is
// the one record that the workspace syncs through iCloud.
pub const ICLOUD_FILE: &str = "auth/icloud.swftx";
// Names the Rowel Server an org lockbox syncs through and holds no token of
// its own, as iCloud's names an account: the member session is the install's,
// sealed under the app key in `SERVERS_FILE`, since one member signs in once
// for every org lockbox the server hands them.
pub const ROWEL_SERVER_FILE: &str = "auth/rowel-server.swftx";
// Holds no token either: the path of the folder on this computer the
// workspace syncs to, sealed like a token because it is the account.
pub const FOLDER_FILE: &str = "auth/folder.swftx";
// A WebDAV folder's URL, and the user name and password the server is signed
// in to with.
pub const WEBDAV_FILE: &str = "auth/webdav.swftx";
// This install's device enrollment key (`org::enrollment`), its X25519 half,
// sealed under the app key. In the root like the biometric marker: a device
// enrolls once, whichever lockbox is active, and every server wraps masters to
// the one key.
pub const ENROLLMENT_KEY_FILE: &str = "enrollment.key.sealed";
// Its ML-KEM-768 half, the 64-byte seed, sealed the same way. A file of its
// own, so a build from before it reads the one above unchanged.
pub const ENROLLMENT_PQ_KEY_FILE: &str = "enrollment-pq.key.sealed";
// The Rowel Servers this install is signed in to, with their member sessions
// (`org::connections`), sealed under the app key. One file for the install: a
// session belongs to the member, not to any one lockbox.
pub const SERVERS_FILE: &str = "servers.sealed";
// What a portable copy keeps in its data folder (`portable_root`) because the
// user's profile is where an installed one has them: the log files, and the
// webview's own profile.
pub const PORTABLE_LOGS_DIR: &str = "logs";
pub const PORTABLE_WEBVIEW_DIR: &str = "webview";

/// The identifier a portable copy runs under: the app's, and a digest of
/// where its data is. "Already running" is asked by identifier, and a
/// portable copy is neither the Rowel installed on the machine nor a copy in
/// another folder: launched while one of those runs, it has to open its own
/// vault rather than bring theirs to the front. The path is folded first,
/// Windows paths being case-insensitive.
pub fn portable_identifier(identifier: &str, root: &Path) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(root.to_string_lossy().to_lowercase().as_bytes());
    format!("{identifier}.portable-{}", hex::encode(&digest[..8]))
}
// Working space for the sync engine, inside the workspace's own directory (see
// `sync_scratch_dir`).
const SYNC_SCRATCH_DIR: &str = "sync-scratch";

// What one workspace's vault is made of, named in one place so the two flows
// that move a whole vault — the delete that parks it out of the way, and the
// promotion that carries a survivor into the root — can never disagree about
// what a vault is.
//
// The rekey pair is part of it. A password change interrupted by a crash leaves
// its snapshots beside the database, and they are half of the vault until the
// next unlock reconciles them (`auth::recover_interrupted_rekey`): a promotion
// that left them behind would hand that unlock a rekeyed database with no
// sidecar to roll it back to, and one left in the root would roll the *deleted*
// vault back over the promoted one.
//
// Split only by what it takes to name each: a database is its main file plus
// whatever `-wal`/`-shm` siblings it has (see `db_files`), a sidecar is the one
// file.
const VAULT_DB_FILES: [&str; 2] = [DB_FILE, DB_REKEY_BACKUP_FILE];
const VAULT_SIDECAR_FILES: [&str; 16] = [
    KDF_SIDECAR_FILE,
    KDF_SIDECAR_REKEY_BACKUP_FILE,
    RETIRED_KEYS_FILE,
    RETIRED_KEYS_REKEY_BACKUP_FILE,
    RECOVERY_SIDECAR_FILE,
    RECOVERY_SIDECAR_REKEY_BACKUP_FILE,
    LOCKOUT_SIDECAR_FILE,
    LAST_BACKUP_FILE,
    AUTO_BACKUP_FILE,
    GDRIVE_FILE,
    DROPBOX_FILE,
    ICLOUD_FILE,
    ROWEL_SERVER_FILE,
    FOLDER_FILE,
    WEBDAV_FILE,
    WRAPPED_KEY_FILE,
];

// What a workspace keeps beside its vault and never takes with it. The
// biometric marker names the one keychain item this install has, and deleting
// the primary — whose key that item holds — deletes the item with it
// (`workspace_delete`): a marker that travelled would claim an enrollment that
// no longer exists. The scratch directory is a sync run's working space, made
// again on demand.
//
// Both still belong to the workspace that holds them, so a delete moves them
// out of the way rather than removing them: what it moves it can put back.
const WORKSPACE_LOCAL_FILES: [&str; 1] = [BIOMETRIC_FILE];

// The data dir for the whole install: what every workspace hangs off, and where
// the workspace registry itself lives.
pub fn root_dir(app: &AppHandle) -> Result<PathBuf> {
    // E2E test isolation: point the whole data dir at a fresh temp dir per run.
    // Debug builds only, like the reset command that depends on it
    // (`commands::e2e`): a release binary must not let a variable in its
    // environment decide where the vault is written — or read from.
    if cfg!(debug_assertions) {
        if let Ok(dir) = std::env::var("ROWEL_DB_DIR") {
            return Ok(PathBuf::from(dir));
        }
    }

    let dir = app_data_root(app)?;
    // The log dir is inside the data dir on iOS, and the log plugin makes it
    // on every launch. It is not the vault's and stays behind
    // (`move_data_dir`). The relationship is Tauri's, not ours: on every
    // target but macOS its `app_log_dir` is `data_local_dir/<id>/logs` and
    // its `app_data_dir` is `data_dir/<id>` (`tauri/src/path/desktop.rs`),
    // and `dirs` answers both with `~/Library/Application Support` on iOS.
    // It cannot be exercised without an app, so the move does not depend on
    // its exact shape: the entry that holds the log dir stays, wherever
    // under the data dir it is, and a log dir outside it matches nothing.
    #[cfg(target_os = "ios")]
    let dir = ios::shared_root(dir, app.path().app_log_dir().ok());
    Ok(dir)
}

// Where the data dir has always been: the app's own data directory. A
// portable copy's is the folder it carries beside its executable instead.
fn app_data_root(app: &AppHandle) -> Result<PathBuf> {
    if let Some(dir) = portable_root() {
        return Ok(dir);
    }
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| Error::Other(e.to_string()))?;
    Ok(rowel_core::layout::dev_subdir(dir))
}

// On iOS the data dir is in the App Group container rather than the app's own
// sandbox, so the AutoFill extension — a separate process with a sandbox of its
// own — can open the same vault (`rowel_core::app::APP_GROUP`).
#[cfg(target_os = "ios")]
mod ios {
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use objc2_foundation::{NSFileManager, NSString};
    use rowel_core::app::APP_GROUP;

    // Resolved, and the old directory moved into it, once per process: every
    // path in the app goes through `root_dir`, and the move must have finished
    // before the first of them is read. `get_or_init` holds any other caller
    // until it has.
    //
    // A container iOS will not hand over — the App ID was never given the App
    // Group, or the entitlement is missing from the build — leaves the vault
    // where it was: the app keeps working, and only the extension cannot see
    // it. The next launch that does get a container moves it then.
    pub(super) fn shared_root(app_data: PathBuf, log_dir: Option<PathBuf>) -> PathBuf {
        static ROOT: OnceLock<PathBuf> = OnceLock::new();
        ROOT.get_or_init(|| {
            let Some(container) = container() else {
                log::warn!("no App Group container for {APP_GROUP}; the vault stays in the app's own data dir");
                return app_data;
            };
            let shared = rowel_core::layout::app_group_root(&container);
            super::settle_data_dir(app_data, shared, log_dir.as_slice())
        })
        .clone()
    }

    fn container() -> Option<PathBuf> {
        NSFileManager::defaultManager()
            .containerURLForSecurityApplicationGroupIdentifier(&NSString::from_str(APP_GROUP))?
            .to_file_path()
    }
}

/// The directory the app runs from: `shared` once the data dir is in it, and
/// `app_data` — where it has always been — when the move could not be made.
/// Never a half of either. `move_data_dir` undoes a move it cannot finish, so
/// the vault is whole in one of the two, and that one is answered: an app
/// opening a half would take a missing registry for a fresh install, or open
/// a registry whose workspaces are gone, and start a second vault beside the
/// first — which the next launch's move would then refuse, for good.
#[cfg(any(target_os = "ios", test))]
fn settle_data_dir(app_data: PathBuf, shared: PathBuf, leave: &[PathBuf]) -> PathBuf {
    match move_data_dir(&app_data, &shared, leave) {
        Ok(moved) if moved.is_empty() => shared,
        Ok(moved) => {
            log::info!(
                "moved the data dir into the App Group container: {}",
                moved.join(", ")
            );
            shared
        }
        Err(e) => {
            log::warn!(
                "could not move the data dir into the App Group container, staying in the app's own: {e}"
            );
            app_data
        }
    }
}

/// Move everything in the data directory `from` into `to`, one top-level entry
/// at a time — the workspace registry, the preferences, every workspace — then
/// remove `from`. Returns the names it moved.
///
/// Everything but the paths in `leave`, and any entry one of them is under:
/// what shares the directory without being the vault's. On iOS that is the
/// log dir, which Tauri puts inside the
/// app's data dir and the log plugin makes again on every launch, before this
/// runs. An entry the next launch finds there again is not a vault of the
/// app's own: moved once, it would meet its own copy in `to` on the launch
/// after and take the container's vault — the one the app was just running
/// from — aside for a directory of logs. So it stays, and `from` stays with
/// it; the move is finished all the same.
///
/// Each entry is one rename, so a crash leaves every entry wholly in one
/// directory or the other, never torn. The next run finds `from` still there
/// with what is left and finishes the move: an entry already in `to` is one it
/// moved itself, and the rest have nowhere else to be.
///
/// A rename that fails is undone: the entries moved before it go back, so an
/// error leaves `from` whole and the caller with somewhere to run from. (An
/// undo that fails too leaves that entry in `to`, logged, for the next run to
/// carry on from, as after a crash.) Removing the emptied `from` at the end is
/// not part of the move: with every entry in `to`, a removal that fails is
/// logged and the move has succeeded — the next run removes it — where an
/// error would send the caller back to a directory with nothing in it.
///
/// It never overwrites. An entry about to move that is already in `to` means
/// both directories hold a vault of their own — a half-finished move cannot
/// produce one, since an entry is in one place or the other. The app's is the
/// one it has been running from: every launch that had no container ran from
/// it, and so did every launch that found the container taken. So it is the
/// one that moves in, and the container's goes aside first ([`set_aside`]):
/// the whole directory, in one rename, so it stays a vault that could be
/// opened — pairing one's database with the other's sidecars would open
/// neither — and there is no moment at which it is half here and half there.
/// A move that then fails puts it back ([`put_back`]) once its own entries
/// are, so an error leaves both directories as they were. Nothing is deleted.
#[cfg(any(target_os = "ios", test))]
fn move_data_dir(from: &Path, to: &Path, leave: &[PathBuf]) -> Result<Vec<String>> {
    let entries = match fs::read_dir(from) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let (left, names): (Vec<_>, Vec<_>) = entries
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .partition(|name| {
            let entry = from.join(name);
            leave.iter().any(|left| left.starts_with(&entry))
        });
    let aside = if names.iter().any(|name| to.join(name).exists()) {
        let aside = set_aside(to)?;
        log::warn!(
            "{} held a vault of its own; it is set aside whole as {} and the app's moves in",
            to.display(),
            aside.display()
        );
        Some(aside)
    } else {
        None
    };
    let mut moved: Vec<&std::ffi::OsString> = Vec::with_capacity(names.len());
    for name in &names {
        if let Err(e) = move_one(&from.join(name), &to.join(name)) {
            for name in moved {
                if let Err(undo) = fs::rename(to.join(name), from.join(name)) {
                    log::error!(
                        "could not move {} back out of {}: {undo}",
                        name.to_string_lossy(),
                        to.display()
                    );
                }
            }
            if let Some(aside) = &aside {
                put_back(aside, to);
            }
            return Err(e);
        }
        moved.push(name);
    }
    if left.is_empty() {
        if let Err(e) = fs::remove_dir(from) {
            log::warn!(
                "could not remove the emptied data dir {}: {e}",
                from.display()
            );
        }
    }
    Ok(names
        .iter()
        .map(|name| name.to_string_lossy().into_owned())
        .collect())
}

/// What a file or directory the app will not read again is renamed to:
/// `<name>.stale-<time>`, beside where it was, where nothing reads it — it is
/// there for a recovery by hand, not for the app. A vault the iOS container
/// held of its own when the app's moved in is one; a file sealed under an app
/// key the device no longer has is another (`org::set_aside_stale`).
const STALE_SUFFIX: &str = ".stale-";

/// Rename `to` — a file, or a directory whole — to a fresh `<to>.stale-<time>`
/// beside it, and return where it went. One rename, so there is no moment at
/// which it is half in each place: an interruption leaves it either where it
/// was, to be set aside next time, or set aside. Never a delete: whatever
/// decided `to` is no longer the app's may be wrong, and a rename costs
/// nothing if it was.
pub(crate) fn set_aside(to: &Path) -> Result<PathBuf> {
    let (parent, name) = match (to.parent(), to.file_name()) {
        (Some(parent), Some(name)) => (parent, name.to_string_lossy()),
        _ => {
            return Err(Error::Other(format!(
                "{} cannot be set aside: it has no parent to go in",
                to.display()
            )))
        }
    };
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // A name no earlier set-aside took — two in one second is a retry.
    let aside = (0..)
        .map(|n| match n {
            0 => parent.join(format!("{name}{STALE_SUFFIX}{secs}")),
            n => parent.join(format!("{name}{STALE_SUFFIX}{secs}-{n}")),
        })
        .find(|dir| !dir.exists())
        .expect("an unbounded range has a free name");
    fs::rename(to, &aside)?;
    Ok(aside)
}

/// The reverse of [`set_aside`], for a move that failed after it: `to` was
/// made again for the entries that came in and have since gone back, so it is
/// empty and goes, and the vault set aside takes its place. Best effort, and
/// said when it cannot be done: the vault is still whole where it was put.
#[cfg(any(target_os = "ios", test))]
fn put_back(aside: &Path, to: &Path) {
    if to.exists() {
        if let Err(e) = fs::remove_dir(to) {
            log::error!(
                "could not put {} back as {}: the emptied directory did not go: {e}",
                aside.display(),
                to.display()
            );
            return;
        }
    }
    if let Err(e) = fs::rename(aside, to) {
        log::error!(
            "could not put {} back as {}: {e}",
            aside.display(),
            to.display()
        );
    }
}

// The active workspace's own directory — which, for the primary, IS the root
// (see `workspace::dir_of`). Everything belonging to one vault resolves through
// here, so switching workspaces moves the whole set of paths at once.
//
// Crate-visible for callers that need several of one workspace's files to be
// guaranteed to belong to the *same* workspace: resolving each path separately
// re-reads the active id each time, so a switch landing between two lookups
// hands back a mixed set (see `auth::recover_interrupted_rekey`).
pub(crate) fn workspace_dir(app: &AppHandle) -> Result<PathBuf> {
    Ok(crate::workspace::dir_of(
        &root_dir(app)?,
        &crate::workspace::active_id(app),
    ))
}

// The SQLCipher database that supersedes the JSON vault.
pub fn db_path(app: &AppHandle) -> Result<PathBuf> {
    Ok(workspace_dir(app)?.join(DB_FILE))
}

// Working space for the sync engine and a backup, in the workspace directory
// `dir`: the snapshot it packs and the database it opens a pulled snapshot in.
// Inside the (dev-isolated) data dir so a debug build never writes scratch
// beside the real vault, and so the files inherit the 0700 directory mode.
// Everything written here is SQLCipher ciphertext, and every writer removes its
// own files (see `pack::Scratch`).
pub(crate) fn sync_scratch_dir_in(dir: &Path) -> PathBuf {
    dir.join(SYNC_SCRATCH_DIR)
}

// Favicons used to be cached as loose `{host}.uri` / `{host}.miss` files here.
// The file *names* were the vault's host list in the clear — every site the
// user has an account at, including ones they had deleted — sitting beside the
// encrypted database for any file-level backup to pick up. The cache now lives
// in a `favicons` table inside the SQLCipher vault, so this directory is only
// ever leftovers: removed whole, once, at startup (`lib.rs`). At startup
// rather than at the first lookup, because the list is on disk whether or not
// this install ever looks an icon up again — an empty vault, a workspace whose
// rows have no hosts, every host rejected — and a cache that is never read is
// exactly the one that would keep it forever. Best effort: a directory we
// could not remove is logged, not fatal, and is tried again next launch.
pub fn remove_legacy_icons_dir(app: &AppHandle) {
    let Ok(dir) = root_dir(app).map(|root| root.join("icons")) else {
        return;
    };
    if dir.exists() {
        if let Err(e) = fs::remove_dir_all(&dir) {
            log::warn!("could not remove the legacy favicon directory: {e}");
        }
    }
}

// Whether the SQLite store has been created (non-empty file present).
pub fn db_exists(app: &AppHandle) -> bool {
    db_path(app)
        .ok()
        .filter(|p| p.exists())
        .and_then(|p| fs::metadata(p).ok())
        .is_some_and(|m| m.len() > 0)
}

// Which provider's token file the workspace at `dir` holds, present at all —
// empty included, since an empty file is a write that did not finish rather
// than no connection (`sync::read_tokens_in`). A name alone, no key needed.
pub(crate) fn token_file_in(dir: &Path) -> Option<Provider> {
    Provider::ALL
        .into_iter()
        .find(|provider| dir.join(provider.token_file_name()).exists())
}

// Public because the sync restore path addresses the sidecar by path (its core
// runs without an `AppHandle`) rather than duplicating the layout constants.
pub fn kdf_sidecar_path(app: &AppHandle) -> Result<PathBuf> {
    Ok(workspace_dir(app)?.join(KDF_SIDECAR_FILE))
}

// The KDF descriptor JSON, or `None` when absent (a sidecar-less legacy/dev DB).
pub fn read_kdf_sidecar(app: &AppHandle) -> Result<Option<String>> {
    let path = kdf_sidecar_path(app)?;
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(fs::read_to_string(path)?))
}

// Write (or overwrite) the KDF descriptor sidecar. The sidecar is the single
// source of truth for opening the vault, so the write is durable + atomic: a
// crash never leaves it truncated.
pub fn write_kdf_sidecar(app: &AppHandle, json: &str) -> Result<()> {
    atomic_write_file(&kdf_sidecar_path(app)?, json)
}

// Remove a SQLite database and its WAL/SHM siblings, ignoring whatever is
// already absent. The failed-restore rollback must leave no *half* a database
// behind: a stale `-wal` beside a missing or recreated main file is its own
// corruption, not a clean slate. (The sync scratch files have the same guard
// of their own in `rowel_core::sync`.)
pub fn remove_db_files(path: &Path) {
    for file in db_files(path) {
        let _ = fs::remove_file(file);
    }
}

// Every path one SQLite database occupies: the main file, then the WAL/SHM
// siblings written beside it. The main file alone is not the database — a
// `-wal` holds committed pages it does not have — so whatever moves or removes
// a database walks all three, main file first.
fn db_files(base: &Path) -> [PathBuf; 3] {
    let sibling = |suffix: &str| {
        let mut name = base.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    [base.to_path_buf(), sibling("-wal"), sibling("-shm")]
}

// Move a workspace's vault from one directory to another, whole: every file of
// the set that is there, each database with its WAL/SHM siblings. What is not
// there is skipped — a local vault has no token file, a cleanly closed database
// no WAL, and only an interrupted password change leaves a rekey pair.
//
// Every file is reconciled on its own: each is moved if it is at the source,
// never because some other file of the vault is. So a move a failure caught
// half way through — a database moved but its `-wal` not — is *finished* by
// running the same move again, and *undone* by running it the other way, which
// is what the delete's rollback and the recovery on the next launch (see
// `workspace::roll_back_delete`) do. Gating a database's siblings on its main
// file would strand a `-wal` holding committed pages at an address nothing
// looks at again, and the vault would reopen as the older one it was.
//
// Renames only, so the move is reversible until something removes the source:
// both callers (the promotion into the root, and the delete that stages a
// doomed workspace away) have to be able to put every file back.
pub fn move_vault_files(from: &Path, to: &Path) -> Result<()> {
    for file in VAULT_DB_FILES {
        let sources = db_files(&from.join(file));
        let targets = db_files(&to.join(file));
        for (source, target) in sources.iter().zip(&targets) {
            move_one(source, target)?;
        }
    }
    for file in VAULT_SIDECAR_FILES {
        move_one(&from.join(file), &to.join(file))?;
    }
    Ok(())
}

// A whole workspace directory's contents: its vault and what it keeps beside
// it. What a delete moves out of the way, so that a failure anywhere after it
// leaves the directory exactly as it was.
pub fn move_workspace_files(from: &Path, to: &Path) -> Result<()> {
    move_vault_files(from, to)?;
    for file in WORKSPACE_LOCAL_FILES {
        move_one(&from.join(file), &to.join(file))?;
    }
    // A directory, moved by the same rename as any file.
    move_one(&from.join(SYNC_SCRATCH_DIR), &to.join(SYNC_SCRATCH_DIR))
}

// One entry moved only if it is there, with the target's directory made first:
// the token file lives in a subdirectory of its own, which a root that never
// synced does not have, and a staging directory does not exist at all yet.
//
// An entry at *both* ends is refused rather than moved. A rename-based move
// cannot produce one — a file is at one address or the other, never both — so
// it means two vaults' files have met, and a rename would answer that by
// silently dropping the one at the target. Refusing keeps both on disk and
// leaves the delete journal for the next launch, which is recoverable; a
// discarded `-wal` is not.
fn move_one(source: &Path, target: &Path) -> Result<()> {
    if !source.exists() {
        return Ok(());
    }
    if target.exists() {
        return Err(Error::Other(format!(
            "cannot move {}: something is already at {}",
            source.display(),
            target.display()
        )));
    }
    if let Some(parent) = target.parent() {
        crate::store::create_private_dir(parent)?;
    }
    Ok(fs::rename(source, target)?)
}

// Preferences belong to the install, not to a vault, so they sit on the root
// and follow the user across workspaces.
pub fn settings_path(app: &AppHandle) -> Result<PathBuf> {
    Ok(root_dir(app)?.join(SETTINGS_FILE))
}

// Write (or overwrite) the preferences file. Atomic like the sidecars: a torn
// write here would boot the next launch on the defaults.
pub fn write_settings(app: &AppHandle, json: &str) -> Result<()> {
    atomic_write_file(&settings_path(app)?, json)
}

/// This install's id: 16 random bytes, hex, minted the first time it is asked
/// for and kept in `INSTALL_ID_FILE` on the root, owner-only like the files
/// beside it. The audit log chains rows per writer (`rowel_broker::audit`),
/// and two devices sharing a lockbox must not share a writer: the workspace
/// id would collide — every install's primary lockbox is `default` — the
/// moment a sync or a restore brings one device's rows to the other.
///
/// One id per process: the first call reads or mints it into the one cell on
/// `AppState` and every later call, on any thread, gets that one. So two
/// first calls cannot mint two ids, the file is touched once, and a root that
/// cannot be had or written still leaves the process with one id — logged
/// once — rather than every row its own writer.
#[cfg(desktop)]
pub fn install_id(app: &AppHandle) -> String {
    let state = app.state::<crate::state::AppState>();
    install_id_once(&state.install_id, || root_dir(app)).to_string()
}

/// [`install_id`] over `cell`, with the root looked up only on the first
/// call.
#[cfg(desktop)]
pub(crate) fn install_id_once(
    cell: &std::sync::OnceLock<String>,
    root: impl FnOnce() -> Result<PathBuf>,
) -> &str {
    cell.get_or_init(|| match root() {
        Ok(root) => install_id_in(&root),
        Err(e) => {
            log::warn!("storage: no data dir for the install id: {e}");
            crate::crypto::random_hex_id()
        }
    })
}

/// The id kept at `root`, or a fresh one written there — or, when the write
/// fails, just minted: the caller's cell is what makes it stick.
#[cfg(desktop)]
pub(crate) fn install_id_in(root: &Path) -> String {
    rowel_core::layout::kept_id(&root.join(INSTALL_ID_FILE))
}

// The failed-unlock backoff state JSON, or `None` when absent (no failed
// attempts recorded yet, or a fresh vault).
//
// On a directory rather than on the app, because the backoff belongs to the
// workspace whose password is being proved, which is not always the active one:
// `workspace_delete` proves a locked workspace's password against its own files.
pub fn read_lockout_sidecar_in(dir: &Path) -> Result<Option<String>> {
    let path = dir.join(LOCKOUT_SIDECAR_FILE);
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(fs::read_to_string(path)?))
}

// Write (or overwrite) the backoff state sidecar, atomically (same durability
// rationale as the KDF sidecar: never leave a torn/partial file behind).
pub fn write_lockout_sidecar_in(dir: &Path, json: &str) -> Result<()> {
    atomic_write_file(&dir.join(LOCKOUT_SIDECAR_FILE), json)
}

// The same pair for the workspace that is open, which is what an unlock asks.
pub fn read_lockout_sidecar(app: &AppHandle) -> Result<Option<String>> {
    read_lockout_sidecar_in(&workspace_dir(app)?)
}

pub fn write_lockout_sidecar(app: &AppHandle, json: &str) -> Result<()> {
    write_lockout_sidecar_in(&workspace_dir(app)?, json)
}

// Read a file as utf8, returning "" when it doesn't exist (legacy ensure-file).
pub(crate) fn read_file(path: &Path) -> Result<String> {
    if !path.exists() {
        return Ok(String::new());
    }
    Ok(fs::read_to_string(path)?)
}

/// Read a whole file the user pointed at, refusing anything past `cap`.
///
/// Every decision here is made on one open handle, and there is no `stat`
/// before it: a `stat` and the open that follows are two different files
/// whenever the path is swapped in between, so anything the first one settled
/// the second would have to settle again. The handle is the one thing that
/// cannot be exchanged under us. What it has to say is that this is a regular
/// file: a FIFO reports a length of zero and then serves bytes for as long as a
/// writer feels like it, and a device serves them without end.
///
/// `take(cap + 1)` is what bounds the read. The extra byte is how a file at
/// the cap is told from one past it without trusting any reported length — if
/// it arrives, the file is too large and nothing beyond it is ever read.
pub fn read_regular_file_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    read_capped(open_regular_file(path)?, cap)
}

/// The handle the above reads from, for a caller that wants to read a file
/// its own way (an archive it takes one member out of) on the same terms: one
/// open, settled on that handle to be a regular file.
pub fn open_regular_file(path: &Path) -> Result<fs::File> {
    let file = open_without_blocking(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(not_a_regular_file());
    }
    Ok(file)
}

/// The rest of a handle, refusing anything past `cap` (see above).
pub fn read_capped(file: fs::File, cap: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(Error::FileTooLarge);
    }
    Ok(bytes)
}

/// Open for reading without letting the open itself block: `O_NONBLOCK` is what
/// makes opening a writer-less FIFO return a handle instead of parking until
/// some writer turns up, which is what lets the check above be made on the
/// handle rather than guessed at from a `stat` beforehand. On a regular file the
/// flag means nothing — it governs the open and, afterwards, reads of the very
/// things this refuses.
#[cfg(unix)]
fn open_without_blocking(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    Ok(fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?)
}

/// No such flag off Unix, and no FIFO at a user-picked path to need it: a
/// Windows named pipe is addressed as `\\.\pipe\...`, not as a file in a folder.
#[cfg(not(unix))]
fn open_without_blocking(path: &Path) -> Result<fs::File> {
    Ok(fs::File::open(path)?)
}

fn not_a_regular_file() -> Error {
    Error::Other("that path is not a regular file".into())
}

// What the importer can afford to hold, not what the old app could write. The
// import decodes the file one layer at a time and frees each layer as the next
// is built from it, so the peak is the file plus the base64 output beside it
// for that one step — about 1.75x the file — and every step after that is
// smaller. The app ships on iOS, where a foreground process on a 3 GB device is
// killed around 1.3 GiB resident (an approximate, device-dependent figure), so
// 256 MiB peaks at well under half a gigabyte and stays far inside that with
// the app's own baseline on top.
//
// It turns away no real backup. A vault is text only — there are no
// attachments — and a typical entry is a few hundred bytes of fields, about a
// kilobyte once hex-encoded and wrapped in base64, so 256 MiB is on the order
// of a quarter of a million entries. (Nothing the legacy Electron app wrote
// came near even the old limit: the whole hex backup was one V8 string, and
// those stop just under 1 GiB.)
//
// The cap also has to exist at all so that a file which is not a backup of ours
// cannot be buffered and decoded before the AES-GCM tag — checked at the very
// end of all of it — gets to reject it.
pub(crate) const MAX_BACKUP_BYTES: u64 = 256 * 1024 * 1024;

// Read an arbitrary backup file chosen by the user (absolute path).
pub fn read_backup(path: &str) -> Result<String> {
    let bytes = read_regular_file_capped(Path::new(path), MAX_BACKUP_BYTES)?;
    String::from_utf8(bytes).map_err(|_| Error::FileNotText)
}

// The sealed account tokens, into a workspace directory named outright rather
// than the active one: for a workspace being made *beside* the open one, whose
// paths must stay where they are (`commands::autojoin`). The active
// workspace's own token file is read and written by `sync::account::TokenFile`,
// which holds its path.
//
// Atomic, so a crash mid-write leaves the previous grant rather than a
// truncated file that reads as "not connected" — and owner-only from creation,
// like every other secret the app writes: the seal is the real protection, the
// mode is the second line.
//
// Exclusive: a workspace syncs through one account, so every other provider's
// token file goes first ([`remove_other_token_files_in`]). The active
// workspace's own write does the same under the connection generation
// (`sync::account::TokenFile::connect`).
pub fn write_token_file_in(dir: &Path, provider: Provider, data: &str) -> Result<()> {
    remove_other_token_files_in(dir, provider)?;
    atomic_write_private(&dir.join(provider.token_file_name()), data.as_bytes())
}

// Remove every token file in the workspace at `dir` except `keep`'s, and say
// whether there was one to remove. Before the write that makes `keep` the
// connection, never after: a crash between the two then leaves no account
// rather than two, and "at most one" is what lets the file's name say which
// provider a locked workspace syncs through.
pub(crate) fn remove_other_token_files_in(dir: &Path, keep: Provider) -> Result<bool> {
    let mut removed = false;
    for provider in Provider::ALL.into_iter().filter(|p| *p != keep) {
        let path = dir.join(provider.token_file_name());
        if path.exists() {
            remove_if_present(&path)?;
            removed = true;
        }
    }
    Ok(removed)
}

// Remove the token file, whatever state a failed write left it in — every
// provider's, since it is "no account at all" the caller is after. "No file" is
// the goal, so an already-absent one is success — but every other failure is
// reported rather than swallowed: a token file that outlives a disconnect is a
// live refresh token, and a caller told the delete worked would never know.
pub fn remove_token_files(app: &AppHandle) -> Result<()> {
    let dir = workspace_dir(app)?;
    for provider in Provider::ALL {
        remove_if_present(&dir.join(provider.token_file_name()))?;
    }
    Ok(())
}

// The file-level half, on a plain path so it is testable without an `AppHandle`.
pub(crate) fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

// The recorded gate marker, or `None` when biometric unlock is not enabled.
// Enrollment decides the gate once; every later retrieval reads it back from
// here rather than re-probing what the platform would do today.
//
// In the root, whichever workspace is active: the enrolled key is the app key
// (the primary's), and it opens every workspace (`crate::appkey`), so the
// enrollment belongs to the install rather than to one workspace.
pub fn biometric_marker(app: &AppHandle) -> Option<String> {
    let path = root_dir(app).ok()?.join(BIOMETRIC_FILE);
    fs::read_to_string(path).ok()
}

// Whether the user opted into biometric unlock (marker file present).
pub fn biometric_enrolled(app: &AppHandle) -> bool {
    root_dir(app)
        .map(|d| d.join(BIOMETRIC_FILE).exists())
        .unwrap_or(false)
}

// Record the enrolled gate, or clear the marker entirely with `None`. Idempotent.
// Atomic like the sidecars: a torn marker would read as the legacy gate
// (`GateMode::from_marker`) and send the next unlock through the wrong one.
pub fn set_biometric_marker(app: &AppHandle, marker: Option<&str>) -> Result<()> {
    let path = root_dir(app)?.join(BIOMETRIC_FILE);
    match marker {
        Some(marker) => atomic_write_file(&path, marker),
        None if path.exists() => {
            fs::remove_file(&path)?;
            Ok(())
        }
        None => Ok(()),
    }
}

pub fn sync_configured(app: &AppHandle) -> bool {
    sync_provider(app).is_some()
}

/// [`sync_provider_in`] for the active workspace.
pub fn sync_provider(app: &AppHandle) -> Option<Provider> {
    workspace_dir(app)
        .ok()
        .and_then(|dir| sync_provider_in(&dir))
}

/// Which provider the workspace at `dir` syncs through: the one whose token
/// file is there and non-empty, read off the file's name alone. `None` is no
/// account connection.
///
/// The one fact about a *locked* workspace's sync that is readable from outside
/// it — no key needed. The registry's vault id says a pack exists in the
/// account, which outlives a disconnect, not that anything still syncs to it.
pub fn sync_provider_in(dir: &Path) -> Option<Provider> {
    // A single metadata call per file answers both "exists" and "non-empty".
    Provider::ALL.into_iter().find(|provider| {
        fs::metadata(dir.join(provider.token_file_name())).is_ok_and(|m| m.len() > 0)
    })
}

#[cfg(test)]
mod tests {
    use super::{
        move_data_dir, move_vault_files, move_workspace_files, read_backup,
        read_regular_file_capped, remove_if_present, settle_data_dir, Error, AUTO_BACKUP_FILE,
        BIOMETRIC_FILE, DB_FILE, DB_REKEY_BACKUP_FILE, DROPBOX_FILE, FOLDER_FILE, GDRIVE_FILE,
        ICLOUD_FILE,
        KDF_SIDECAR_FILE, KDF_SIDECAR_REKEY_BACKUP_FILE, LAST_BACKUP_FILE, LOCKOUT_SIDECAR_FILE,
        RECOVERY_SIDECAR_FILE, RECOVERY_SIDECAR_REKEY_BACKUP_FILE, RETIRED_KEYS_FILE,
        RETIRED_KEYS_REKEY_BACKUP_FILE, ROWEL_SERVER_FILE, STALE_SUFFIX, SYNC_SCRATCH_DIR,
        WEBDAV_FILE, WRAPPED_KEY_FILE,
    };
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    // What SQLite writes beside `DB_FILE`, as the tests have to name it.
    const WAL_FILE: &str = "vault.db-wal";

    fn tmp_sidecar() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rowel-storage-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join("vault.kdf.json")
    }

    #[test]
    fn a_file_past_the_cap_is_refused_without_being_read_whole() {
        let path = tmp_sidecar().with_file_name("huge.swftx");
        // Sized, not written: a sparse 64 MiB file against a 16-byte cap, so a
        // pass that buffered it whole would be doing something this one does not.
        let file = fs::File::create(&path).unwrap();
        file.set_len(64 * 1024 * 1024).unwrap();
        drop(file);

        let err = read_regular_file_capped(&path, 16).unwrap_err();
        assert!(matches!(err, Error::FileTooLarge), "{err}");
    }

    #[test]
    fn a_file_exactly_at_the_cap_is_accepted() {
        let path = tmp_sidecar().with_file_name("exact.swftx");
        fs::write(&path, "deadbeef").unwrap();
        assert_eq!(read_regular_file_capped(&path, 8).unwrap(), b"deadbeef");
    }

    #[test]
    fn a_directory_is_not_a_file_to_read() {
        let dir = tmp_sidecar().parent().unwrap().to_path_buf();
        let err = read_regular_file_capped(&dir, 1024).unwrap_err();
        assert!(matches!(err, Error::Other(_) | Error::Io(_)), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_rather_than_opened() {
        let path = tmp_sidecar().with_file_name("pipe.swftx");
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(made.success());

        // Nothing is writing to this pipe, so a blocking open would park here
        // until something did rather than fail — the test finishing is half of
        // what it asserts, and `O_NONBLOCK` is what makes it finish.
        let err = read_regular_file_capped(&path, 1024).unwrap_err();
        assert!(matches!(err, Error::Other(_)), "{err}");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_backup_under_the_cap_is_read_whole() {
        let path = tmp_sidecar().with_file_name("small.swftx");
        fs::write(&path, "deadbeef").unwrap();
        assert_eq!(read_backup(path.to_str().unwrap()).unwrap(), "deadbeef");
    }

    // Every file of the set, laid out as a workspace holds them.
    fn seed_vault(dir: &Path) -> [&'static str; 18] {
        let files = [
            DB_FILE,
            DB_REKEY_BACKUP_FILE,
            KDF_SIDECAR_FILE,
            KDF_SIDECAR_REKEY_BACKUP_FILE,
            RETIRED_KEYS_FILE,
            RETIRED_KEYS_REKEY_BACKUP_FILE,
            RECOVERY_SIDECAR_FILE,
            RECOVERY_SIDECAR_REKEY_BACKUP_FILE,
            LOCKOUT_SIDECAR_FILE,
            LAST_BACKUP_FILE,
            AUTO_BACKUP_FILE,
            GDRIVE_FILE,
            DROPBOX_FILE,
            ICLOUD_FILE,
            ROWEL_SERVER_FILE,
            FOLDER_FILE,
            WEBDAV_FILE,
            WRAPPED_KEY_FILE,
        ];
        fs::create_dir_all(dir.join("auth")).unwrap();
        for file in files {
            fs::write(dir.join(file), file).unwrap();
        }
        fs::write(dir.join(WAL_FILE), "wal").unwrap();
        files
    }

    // The set is this module's answer to "what a vault is", and a move has to
    // take all of it: the database with its WAL, the pair an interrupted
    // password change left behind, the backoff state, the last backup's
    // stamp, the sealed account and the key sealed under the app key.
    #[test]
    fn a_moved_vault_takes_every_file_it_is_made_of() {
        let from = tmp_sidecar().parent().unwrap().to_path_buf();
        let to = from.join("moved");
        let files = seed_vault(&from);
        fs::write(from.join(BIOMETRIC_FILE), "protected").unwrap();
        fs::create_dir_all(from.join(SYNC_SCRATCH_DIR)).unwrap();

        move_vault_files(&from, &to).unwrap();

        for file in files {
            assert_eq!(fs::read_to_string(to.join(file)).unwrap(), file);
            assert!(!from.join(file).exists(), "{file} was left behind");
        }
        assert_eq!(fs::read_to_string(to.join(WAL_FILE)).unwrap(), "wal");
        // What is not the vault stays where it is.
        assert!(from.join(BIOMETRIC_FILE).exists());
        assert!(from.join(SYNC_SCRATCH_DIR).exists());
    }

    // The whole directory's contents, which is what a delete has to be able to
    // put back — the marker and the scratch included.
    #[test]
    fn a_moved_workspace_takes_what_sits_beside_its_vault_too() {
        let from = tmp_sidecar().parent().unwrap().to_path_buf();
        let to = from.join("moved");
        seed_vault(&from);
        fs::write(from.join(BIOMETRIC_FILE), "protected").unwrap();
        fs::create_dir_all(from.join(SYNC_SCRATCH_DIR)).unwrap();

        move_workspace_files(&from, &to).unwrap();

        assert_eq!(
            fs::read_to_string(to.join(BIOMETRIC_FILE)).unwrap(),
            "protected"
        );
        assert!(to.join(SYNC_SCRATCH_DIR).is_dir());
        assert!(!from.join(BIOMETRIC_FILE).exists());
        assert!(!from.join(SYNC_SCRATCH_DIR).exists());
    }

    // A local vault has no token file and a cleanly closed one no WAL: a move
    // takes what is there and does not fail over what is not.
    #[test]
    fn moving_a_vault_skips_the_files_it_does_not_have() {
        let from = tmp_sidecar().parent().unwrap().to_path_buf();
        let to = from.join("moved");
        fs::write(from.join(DB_FILE), "db").unwrap();
        fs::write(from.join(KDF_SIDECAR_FILE), "kdf").unwrap();

        move_vault_files(&from, &to).unwrap();

        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "db");
        assert!(!to.join(WAL_FILE).exists());
        assert!(!to.join(GDRIVE_FILE).exists());
    }

    // The install id is minted once and read back after that, owner-only on
    // disk like everything beside it; a file emptied by a torn write mints
    // a fresh one rather than chaining audit rows under no writer.
    #[cfg(desktop)]
    #[test]
    fn the_install_id_is_minted_once_and_kept_owner_only() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let id = super::install_id_in(&root);
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(super::install_id_in(&root), id, "read back, not re-minted");
        assert_eq!(
            fs::read_to_string(root.join(super::INSTALL_ID_FILE)).unwrap(),
            id
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(root.join(super::INSTALL_ID_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        fs::write(root.join(super::INSTALL_ID_FILE), "").unwrap();
        let fresh = super::install_id_in(&root);
        assert_ne!(fresh, id);
        assert_eq!(super::install_id_in(&root), fresh);
    }

    // Several first calls at once — the first audit rows of a session can
    // come from more than one connection — see one id, the one the file
    // ends up holding.
    #[cfg(desktop)]
    #[test]
    fn concurrent_first_calls_see_one_install_id() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let cell = std::sync::OnceLock::new();
        let seen: Vec<String> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| super::install_id_once(&cell, || Ok(root.clone())).to_string())
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(seen.iter().all(|id| id == &seen[0]), "{seen:?}");
        assert_eq!(
            fs::read_to_string(root.join(super::INSTALL_ID_FILE)).unwrap(),
            seen[0]
        );
        assert_eq!(super::install_id_once(&cell, || Ok(root.clone())), seen[0]);
    }

    // A root that will not take the file — or no root at all — still leaves
    // the process with one id: minted once, kept in the cell. Without the
    // cell every call would mint afresh, and every row would be its own
    // one-row chain.
    #[cfg(all(desktop, unix))]
    #[test]
    fn a_root_that_cannot_be_written_still_yields_one_id_per_process() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp_sidecar().parent().unwrap().join("read-only");
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();

        let cell = std::sync::OnceLock::new();
        let id = super::install_id_once(&cell, || Ok(root.clone())).to_string();
        assert_eq!(id.len(), 32);
        assert_eq!(super::install_id_once(&cell, || Ok(root.clone())), id);
        assert!(!root.join(super::INSTALL_ID_FILE).exists());
        assert_ne!(
            super::install_id_in(&root),
            id,
            "the file alone keeps nothing"
        );

        let no_root = std::sync::OnceLock::new();
        let minted =
            super::install_id_once(&no_root, || Err(Error::Other("no root".into()))).to_string();
        assert_eq!(minted.len(), 32);
        assert_eq!(
            super::install_id_once(&no_root, || Ok(root.clone())),
            minted,
            "the root is looked up once"
        );
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // A move stopped between a database and its WAL is finished by running the
    // same move again: the main file is already at the target, and the retry
    // has to carry the `-wal` after it rather than skip a bundle whose main
    // file it cannot see at the source. Left behind, that `-wal` holds
    // committed pages the moved database does not, and the vault reopens as
    // the older one it was.
    #[test]
    fn a_move_interrupted_between_a_database_and_its_wal_is_finished_by_the_next_one() {
        let from = tmp_sidecar().parent().unwrap().to_path_buf();
        let to = from.join("moved");
        fs::create_dir_all(&to).unwrap();
        fs::write(to.join(DB_FILE), "db").unwrap();
        fs::write(from.join(WAL_FILE), "wal").unwrap();
        fs::write(from.join(KDF_SIDECAR_FILE), "kdf").unwrap();

        move_vault_files(&from, &to).unwrap();

        assert_eq!(fs::read_to_string(to.join(WAL_FILE)).unwrap(), "wal");
        assert_eq!(
            fs::read_to_string(to.join(KDF_SIDECAR_FILE)).unwrap(),
            "kdf"
        );
        assert!(!from.join(WAL_FILE).exists());
    }

    // The other direction of the same property: what the move put at the
    // target, the opposite move puts back — database and `-wal` together,
    // which is what the delete's rollback needs of it.
    #[test]
    fn the_opposite_move_puts_a_database_and_its_wal_back() {
        let from = tmp_sidecar().parent().unwrap().to_path_buf();
        let to = from.join("moved");
        fs::write(from.join(DB_FILE), "db").unwrap();
        fs::write(from.join(WAL_FILE), "wal").unwrap();

        move_vault_files(&from, &to).unwrap();
        move_vault_files(&to, &from).unwrap();

        assert_eq!(fs::read_to_string(from.join(DB_FILE)).unwrap(), "db");
        assert_eq!(fs::read_to_string(from.join(WAL_FILE)).unwrap(), "wal");
        assert!(!to.join(DB_FILE).exists());
        assert!(!to.join(WAL_FILE).exists());
    }

    // A rename-based move never leaves a file at both ends, so one that is at
    // both is two vaults' files meeting. Neither is ours to discard: the move
    // fails with both still on disk.
    #[test]
    fn a_file_at_both_ends_is_refused_rather_than_written_over() {
        let from = tmp_sidecar().parent().unwrap().to_path_buf();
        let to = from.join("moved");
        fs::create_dir_all(&to).unwrap();
        fs::write(from.join(DB_FILE), "ours").unwrap();
        fs::write(to.join(DB_FILE), "theirs").unwrap();

        let err = move_vault_files(&from, &to).unwrap_err();

        assert!(matches!(err, Error::Other(_)), "{err}");
        assert_eq!(fs::read_to_string(from.join(DB_FILE)).unwrap(), "ours");
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "theirs");
    }

    // The delete behind a Drive disconnect: gone is the goal, so already-gone is
    // success — but a delete that actually failed must not read as one, or a
    // caller would report a disconnect over a token file that is still there.
    // An install from before the App Group: the whole data dir, registry and
    // preferences and every workspace, lands in the container as it was laid
    // out, and the old directory is gone.
    #[test]
    fn the_data_dir_moves_whole_into_an_empty_container() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group/app.rowel.mobile"));
        fs::create_dir_all(from.join("workspaces/w1")).unwrap();
        fs::write(from.join(DB_FILE), "db").unwrap();
        fs::write(from.join("workspaces.json"), "{}").unwrap();
        fs::write(from.join("settings.json"), "{}").unwrap();
        fs::write(from.join("workspaces/w1").join(DB_FILE), "w1").unwrap();

        let mut moved = move_data_dir(&from, &to, &[]).unwrap();
        moved.sort();

        assert_eq!(
            moved,
            ["settings.json", DB_FILE, "workspaces", "workspaces.json"]
        );
        assert!(!from.exists());
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "db");
        assert_eq!(
            fs::read_to_string(to.join("workspaces/w1").join(DB_FILE)).unwrap(),
            "w1"
        );
    }

    // A crash between two renames: some entries are in the container already,
    // the rest still in the old directory. The next launch finishes the move
    // rather than taking the container for a vault of its own.
    #[test]
    fn a_half_moved_data_dir_is_finished_on_the_next_run() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group"));
        fs::create_dir_all(&from).unwrap();
        fs::create_dir_all(&to).unwrap();
        fs::write(to.join(DB_FILE), "db").unwrap();
        fs::write(from.join(KDF_SIDECAR_FILE), "kdf").unwrap();

        assert_eq!(move_data_dir(&from, &to, &[]).unwrap(), [KDF_SIDECAR_FILE]);
        assert!(!from.exists());
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "db");
        assert_eq!(
            fs::read_to_string(to.join(KDF_SIDECAR_FILE)).unwrap(),
            "kdf"
        );
    }

    // The crash after the last rename, before the old directory went: an empty
    // directory is all that is left, and it goes.
    #[test]
    fn an_emptied_data_dir_is_removed() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group"));
        fs::create_dir_all(&from).unwrap();

        assert!(move_data_dir(&from, &to, &[]).unwrap().is_empty());
        assert!(!from.exists());
    }

    // Already moved, or a fresh install: nothing to do.
    #[test]
    fn no_old_data_dir_moves_nothing() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group"));

        assert!(move_data_dir(&from, &to, &[]).unwrap().is_empty());
        assert!(!to.exists());
    }

    // The `<to>.stale-*` directories beside `to`, by name.
    fn set_aside_dirs(to: &Path) -> Vec<PathBuf> {
        let prefix = format!(
            "{}{STALE_SUFFIX}",
            to.file_name().unwrap().to_string_lossy()
        );
        let mut dirs: Vec<_> = fs::read_dir(to.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(&prefix)
            })
            .collect();
        dirs.sort();
        dirs
    }

    // Two vaults, one in each place. The app's — the one it has been running
    // from, and the one its biometric key opens — moves in, and the
    // container's goes aside whole first: its database and every entry beside
    // it, the ones that do not collide included, so nothing of it is paired
    // with the app's and nothing of it is written over. The app then runs
    // from the container, where the AutoFill extension looks.
    #[test]
    fn a_container_with_a_vault_of_its_own_has_it_set_aside_and_the_apps_moves_in() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group"));
        fs::create_dir_all(&from).unwrap();
        fs::create_dir_all(to.join("workspaces/old")).unwrap();
        fs::write(from.join(DB_FILE), "ours").unwrap();
        fs::write(from.join(KDF_SIDECAR_FILE), "our kdf").unwrap();
        fs::write(from.join(BIOMETRIC_FILE), "protected").unwrap();
        fs::write(to.join(DB_FILE), "theirs").unwrap();
        fs::write(to.join("workspaces.json"), "their registry").unwrap();
        fs::write(to.join("workspaces/old").join(DB_FILE), "their old").unwrap();

        assert_eq!(settle_data_dir(from.clone(), to.clone(), &[]), to);

        assert!(!from.exists());
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "ours");
        assert_eq!(
            fs::read_to_string(to.join(KDF_SIDECAR_FILE)).unwrap(),
            "our kdf"
        );
        assert_eq!(
            fs::read_to_string(to.join(BIOMETRIC_FILE)).unwrap(),
            "protected"
        );
        // Nothing of theirs is left beside ours — a registry naming their
        // workspaces would put them next to our vault.
        assert!(!to.join("workspaces.json").exists());
        assert!(!to.join("workspaces").exists());
        let aside = set_aside_dirs(&to);
        assert_eq!(aside.len(), 1, "{aside:?}");
        let aside = &aside[0];
        assert_eq!(fs::read_to_string(aside.join(DB_FILE)).unwrap(), "theirs");
        assert_eq!(
            fs::read_to_string(aside.join("workspaces.json")).unwrap(),
            "their registry"
        );
        assert_eq!(
            fs::read_to_string(aside.join("workspaces/old").join(DB_FILE)).unwrap(),
            "their old"
        );
        // And the next launch has nothing to move and nothing to set aside.
        assert_eq!(settle_data_dir(from, to.clone(), &[]), to);
        assert_eq!(set_aside_dirs(&to).len(), 1);
    }

    // A container taken a second time — a later build ran without the
    // container again, and made a vault of its own — is set aside into a
    // directory of its own: what an earlier launch put aside stays where it
    // is, and is not swept into the new one.
    #[test]
    fn a_second_vault_set_aside_leaves_the_first_where_it_was() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group"));
        fs::create_dir_all(&from).unwrap();
        fs::create_dir_all(&to).unwrap();
        fs::write(from.join(DB_FILE), "second").unwrap();
        fs::write(to.join(DB_FILE), "first").unwrap();
        assert_eq!(settle_data_dir(from.clone(), to.clone(), &[]), to);
        let first = set_aside_dirs(&to);
        assert_eq!(first.len(), 1);

        fs::create_dir_all(&from).unwrap();
        fs::write(from.join(DB_FILE), "third").unwrap();
        assert_eq!(settle_data_dir(from, to.clone(), &[]), to);

        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "third");
        let both = set_aside_dirs(&to);
        assert_eq!(both.len(), 2, "{both:?}");
        assert_eq!(fs::read_to_string(first[0].join(DB_FILE)).unwrap(), "first");
        let second = both.iter().find(|d| *d != &first[0]).unwrap();
        assert_eq!(fs::read_to_string(second.join(DB_FILE)).unwrap(), "second");
        assert!(!second.join(first[0].file_name().unwrap()).exists());
    }

    // Setting aside that cannot be done — here, a container the data dir
    // cannot be renamed in — leaves both vaults exactly as they were, and the
    // app runs from its own, as it did.
    #[cfg(unix)]
    #[test]
    fn a_vault_that_cannot_be_set_aside_leaves_both_and_the_app_stays_put() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let container = root.join("container");
        let (from, to) = (root.join("app-data"), container.join("group"));
        fs::create_dir_all(&from).unwrap();
        fs::create_dir_all(&to).unwrap();
        fs::write(from.join(DB_FILE), "ours").unwrap();
        fs::write(to.join(DB_FILE), "theirs").unwrap();
        // The rename writes the container, not the data dir.
        fs::set_permissions(&container, fs::Permissions::from_mode(0o555)).unwrap();
        // Unless the process is one directory modes do not bind (root).
        if fs::create_dir(container.join("probe")).is_ok() {
            fs::set_permissions(&container, fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }

        let chosen = settle_data_dir(from.clone(), to.clone(), &[]);

        fs::set_permissions(&container, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(chosen, from);
        assert_eq!(fs::read_to_string(from.join(DB_FILE)).unwrap(), "ours");
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "theirs");
        assert!(set_aside_dirs(&to).is_empty());
    }

    // Set aside, and then the app's own move fails: the container's vault is
    // put back where it was, so the extension finds what it found before and
    // the next launch starts over from the same two vaults — never from a
    // container with no vault at all.
    #[cfg(unix)]
    #[test]
    fn a_move_that_fails_after_the_set_aside_puts_the_containers_vault_back() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group"));
        fs::create_dir_all(&from).unwrap();
        fs::create_dir_all(&to).unwrap();
        fs::write(from.join(DB_FILE), "ours").unwrap();
        fs::write(from.join(KDF_SIDECAR_FILE), "our kdf").unwrap();
        fs::write(to.join(DB_FILE), "theirs").unwrap();
        fs::write(to.join(KDF_SIDECAR_FILE), "their kdf").unwrap();
        // Entries can be read but not renamed out: the move fails on its first.
        fs::set_permissions(&from, fs::Permissions::from_mode(0o555)).unwrap();
        if fs::create_dir(from.join("probe")).is_ok() {
            fs::set_permissions(&from, fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }

        let chosen = settle_data_dir(from.clone(), to.clone(), &[]);

        fs::set_permissions(&from, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(chosen, from);
        assert_eq!(fs::read_to_string(from.join(DB_FILE)).unwrap(), "ours");
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "theirs");
        assert_eq!(
            fs::read_to_string(to.join(KDF_SIDECAR_FILE)).unwrap(),
            "their kdf"
        );
        assert!(set_aside_dirs(&to).is_empty());
        // And once the move can be made, it is, from the same two vaults.
        assert_eq!(settle_data_dir(from.clone(), to.clone(), &[]), to);
        assert!(!from.exists());
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "ours");
        assert_eq!(set_aside_dirs(&to).len(), 1);
    }

    // Tauri puts the iOS log dir inside the app's data dir, and the log plugin
    // makes it again on every launch, before the move runs. It is not the
    // vault: it stays where it is, and a second launch that finds only it in
    // the old directory has nothing to move — not a vault of the app's own
    // that takes the container's aside. (Before this, `logs` collided with
    // its own copy from the launch before, and every cold start evicted the
    // vault the app had just been running from.)
    #[test]
    fn the_log_dir_stays_behind_and_is_no_collision_on_the_next_launch() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group"));
        let logs = from.join("logs");
        fs::create_dir_all(&logs).unwrap();
        fs::write(logs.join("app.log"), "first launch").unwrap();
        fs::write(from.join(DB_FILE), "db").unwrap();
        let leave = [logs.clone()];

        assert_eq!(settle_data_dir(from.clone(), to.clone(), &leave), to);
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "db");
        // The vault moved; the logs, and the directory holding them, did not.
        assert!(!to.join("logs").exists());
        assert_eq!(
            fs::read_to_string(logs.join("app.log")).unwrap(),
            "first launch"
        );

        // The next launch: the plugin has written the log dir again, and
        // nothing else is in the old directory.
        fs::write(logs.join("app.log"), "second launch").unwrap();

        assert_eq!(settle_data_dir(from.clone(), to.clone(), &leave), to);
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "db");
        assert!(set_aside_dirs(&to).is_empty(), "the vault was set aside");
        assert!(!to.join("logs").exists());
    }

    // The path Tauri answers for the log dir is not the move's to shape: a
    // log dir deeper in the data dir keeps the entry it is under, and one
    // outside it names no entry and leaves nothing behind.
    #[test]
    fn what_stays_is_the_entry_the_left_path_is_under() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group"));
        fs::create_dir_all(from.join("Logs/rowel")).unwrap();
        fs::write(from.join(DB_FILE), "db").unwrap();

        let moved = move_data_dir(&from, &to, &[from.join("Logs/rowel")]).unwrap();
        assert_eq!(moved, [DB_FILE]);
        assert!(from.join("Logs/rowel").is_dir());
        assert!(!to.join("Logs").exists());

        // A log dir beside the data dir (a debug build's `dev`, and its logs
        // beside it): the whole data dir moves and goes.
        let (from, to) = (root.join("dev"), root.join("group-2"));
        fs::create_dir_all(&from).unwrap();
        fs::write(from.join(DB_FILE), "db").unwrap();
        let moved = move_data_dir(&from, &to, &[root.join("logs")]).unwrap();
        assert_eq!(moved, [DB_FILE]);
        assert!(!from.exists());
    }

    // The app runs from the container once the data dir is in it — on the
    // launch that moved it, and on every launch after, with nothing to move.
    #[test]
    fn the_app_runs_from_the_container_once_the_data_dir_is_in_it() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group"));
        fs::create_dir_all(&from).unwrap();
        fs::write(from.join(DB_FILE), "db").unwrap();

        assert_eq!(settle_data_dir(from.clone(), to.clone(), &[]), to);
        assert!(!from.exists());
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "db");
        assert_eq!(settle_data_dir(from, to.clone(), &[]), to);
    }

    // A rename that fails partway — here on a target a directory cannot be
    // renamed onto — is undone: the old directory is whole again, nothing of
    // it is left in the container, and the app runs from the old directory.
    // A half in each place would read as a fresh install, or as a registry
    // whose workspaces are gone, whichever half the app opened.
    #[cfg(unix)]
    #[test]
    fn a_move_that_fails_partway_is_undone_and_the_app_stays_put() {
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let (from, to) = (root.join("app-data"), root.join("group"));
        fs::create_dir_all(from.join("workspaces/w1")).unwrap();
        fs::write(from.join("workspaces.json"), "{}").unwrap();
        fs::write(from.join("settings.json"), "{}").unwrap();
        fs::create_dir_all(&to).unwrap();
        // Dangling, so the check before the first rename does not see it; a
        // directory cannot be renamed onto a symlink, so `workspaces` fails.
        std::os::unix::fs::symlink(root.join("nowhere"), to.join("workspaces")).unwrap();

        assert_eq!(settle_data_dir(from.clone(), to.clone(), &[]), from);

        assert!(from.join("workspaces/w1").is_dir());
        assert_eq!(
            fs::read_to_string(from.join("workspaces.json")).unwrap(),
            "{}"
        );
        assert_eq!(
            fs::read_to_string(from.join("settings.json")).unwrap(),
            "{}"
        );
        assert!(!to.join("workspaces.json").exists());
        assert!(!to.join("settings.json").exists());
    }

    // The last step, removing the emptied old directory, failing is not the
    // move failing: every entry is in the container, and that is where the app
    // runs from. Answering the old directory would open an empty one, which
    // reads as a fresh install. The next launch removes it.
    #[cfg(unix)]
    #[test]
    fn an_emptied_dir_that_cannot_be_removed_still_puts_the_app_in_the_container() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp_sidecar().parent().unwrap().to_path_buf();
        let locked = root.join("locked");
        let (from, to) = (locked.join("app-data"), root.join("group"));
        fs::create_dir_all(&from).unwrap();
        fs::write(from.join(DB_FILE), "db").unwrap();
        fs::write(from.join("workspaces.json"), "{}").unwrap();
        // Entries can leave `from` (a rename writes `from` and `to`), but
        // `from` itself cannot go: that writes its parent.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        // Unless the process is one directory modes do not bind (root), in
        // which case the removal cannot be made to fail and there is nothing
        // here to test.
        if fs::create_dir(locked.join("probe")).is_ok() {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }

        let chosen = settle_data_dir(from.clone(), to.clone(), &[]);

        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(chosen, to);
        assert_eq!(fs::read_to_string(to.join(DB_FILE)).unwrap(), "db");
        assert!(fs::read_dir(&from).unwrap().next().is_none());
        assert_eq!(settle_data_dir(from.clone(), to.clone(), &[]), to);
        assert!(!from.exists());
    }

    #[test]
    fn removing_an_absent_file_succeeds_and_a_present_one_goes() {
        let path = tmp_sidecar().with_file_name("gdrive.swftx");
        remove_if_present(&path).unwrap();

        fs::write(&path, "sealed tokens").unwrap();
        remove_if_present(&path).unwrap();
        assert!(!path.exists());
    }

    // Two copies that are not the same app must not share a lock: the one
    // launched second would bring the first one's vault to the front.
    #[test]
    fn a_portable_copy_is_named_by_where_its_data_is() {
        use std::path::Path;

        let id = "app.rowel.desktop";
        let here = super::portable_identifier(id, Path::new(r"E:\Rowel\data"));
        assert!(here.starts_with("app.rowel.desktop.portable-"));
        assert_ne!(
            here,
            super::portable_identifier(id, Path::new(r"F:\Rowel\data"))
        );
        assert_eq!(
            here,
            super::portable_identifier(id, Path::new(r"e:\rowel\DATA"))
        );
    }
}
