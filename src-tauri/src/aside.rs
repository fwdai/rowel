//! A lockbox that is not open, reached beside the session.
//!
//! The session holds one lockbox. Another is opened with the key the ring
//! holds for it (`crate::appkey`), as a nearby step or a backup opens one: its
//! own SQLCipher file, under the run claim (`commands::sync::AsideClaim`) so
//! that no sync run or nearby step has the same database open meanwhile, and
//! closed again before the claim goes. Search and moves across lockboxes
//! reach the others this way (`commands::across`).

use std::path::{Path, PathBuf};

use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::commands::sync::AsideClaim;
use crate::crypto::VaultKey;
use crate::error::{Error, Result};
use crate::session::{store_err, Epoch};
use crate::state::AppState;
use crate::store::{SqliteStore, StoreError};
use crate::workspace::{self, Registry};
use crate::{storage, sync};

/// A lockbox that is not open, with the key the ring holds for it.
pub(crate) struct Held {
    pub id: String,
    pub dir: PathBuf,
    pub material: Zeroizing<Vec<u8>>,
}

/// Every lockbox the registry names but the open one, with its key, while
/// `epoch` is the session's. The ring is read under the session guard, as
/// everything that opens a lockbox from it reads it, so a lock lands wholly
/// before this or wholly after.
pub(crate) fn held_others(app: &AppHandle, epoch: Epoch) -> Result<Vec<Held>> {
    let state = app.state::<AppState>();
    let root = storage::root_dir(app)?;
    let _paths = state.workspace_lock.lock().unwrap();
    let active = workspace::active_id(app);
    let registry = Registry::load(&root);
    let session = state.session.lock().unwrap();
    session.store_at(epoch)?;
    let ring = state.keyring.lock().unwrap();
    Ok(registry
        .workspaces
        .into_iter()
        .filter(|w| w.id != active)
        .filter_map(|w| {
            Some(Held {
                material: ring.get(&w.id)?,
                dir: workspace::dir_of(&root, &w.id),
                id: w.id,
            })
        })
        .collect())
}

/// The database in `dir`, opened with `material` as an unlock of it would
/// read the key: an Argon2id master beside a descriptor, the legacy secret
/// without one. A directory with no database is refused, never given one.
pub(crate) fn open_lockbox(
    dir: &Path,
    material: Zeroizing<Vec<u8>>,
) -> Result<(VaultKey, SqliteStore)> {
    let db = dir.join(storage::DB_FILE);
    if !db.exists() {
        return Err(Error::NotFound);
    }
    let key = VaultKey::from_material(material, dir.join(storage::KDF_SIDECAR_FILE).exists());
    let store = SqliteStore::open(&db, &*key.sqlcipher_key()).map_err(|e| match e {
        StoreError::WrongKey => not_unlocked(),
        e => store_err(e),
    })?;
    Ok((key, store))
}

pub(crate) fn not_unlocked() -> Error {
    Error::Unsupported(
        "this lockbox is not unlocked on this device; switch to it once to unlock it".into(),
    )
}

/// `target` changed, written with `key`. If it syncs, it runs at once on that
/// key and under the claim still held (`sync::run_workspace`), as a lockbox
/// re-keyed beside the open one does; nearby devices are asked last, once the
/// claim is free for them.
pub(crate) fn sync_after(app: &AppHandle, target: Held, key: VaultKey, claim: AsideClaim) {
    let app = app.clone();
    crate::commands::detached(move || {
        if storage::token_file_in(&target.dir).is_some() {
            match sync::run_workspace(&app, &target.dir, &target.id, key) {
                Ok(outcome) => log::info!(
                    "lockbox {} synced after a write beside the open one (pushed: {})",
                    target.id,
                    outcome.pushed
                ),
                Err(e) => log::warn!(
                    "lockbox {} did not sync after a write beside the open one: {e}",
                    target.id
                ),
            }
        }
        drop(claim);
        #[cfg(desktop)]
        crate::nearby::request_run(&app);
    });
}
