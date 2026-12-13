//! A lockbox that is not open, reached beside the session.
//!
//! The session holds one lockbox. Another is opened with the key the ring
//! holds for it (`crate::appkey`), as a nearby step or a backup opens one: its
//! own SQLCipher file, under the run claim (`commands::sync::AsideClaim`) so
//! that no sync run or nearby step has the same database open meanwhile, and
//! closed again before the claim goes. Search and moves across lockboxes
//! reach the others this way (`commands::across`), and so does a person's
//! autofill: the browser extension's (`browser::beside`) and the suggestions
//! iOS is handed (`credential_identities`).

use std::path::{Path, PathBuf};

use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::appkey::Keyring;
use crate::commands::sync::AsideClaim;
use crate::crypto::VaultKey;
use crate::error::{Error, Result};
use crate::session::{store_err, Epoch};
use crate::state::AppState;
use crate::store::{SqliteStore, StoreError};
use crate::workspace::{self, Registry, Workspace};
use crate::{storage, sync};

/// A lockbox that is not open, with the key the ring holds for it.
pub(crate) struct Held {
    pub id: String,
    pub dir: PathBuf,
    pub material: Zeroizing<Vec<u8>>,
}

/// Every lockbox the registry names but the open one, with its key, while
/// `epoch` is the session's.
pub(crate) fn held_others(app: &AppHandle, epoch: Epoch) -> Result<Vec<Held>> {
    let root = storage::root_dir(app)?;
    let (_, others) = registry_at(app, &root, epoch)?;
    Ok(others
        .into_iter()
        .map(|(workspace, material)| held(&root, &workspace, material))
        .collect())
}

/// What a person's fill is answered from, as one session finds it.
#[cfg(any(desktop, target_os = "ios"))]
pub(crate) struct Filling {
    /// The open lockbox's registry record. Read where a pairing is weighed,
    /// which is the browser's.
    #[cfg_attr(not(desktop), allow(dead_code))]
    pub open: Workspace,
    /// Every lockbox that fills beside the open one, with its registry
    /// record, in registry order: the ring holds its key, its switch is on
    /// and it is not an org lockbox (`Workspace::fills_beside_open`).
    pub beside: Vec<(Workspace, Held)>,
}

/// The lockboxes a person's fill is answered from, while `epoch` is the
/// session's. For what fills: the browser extension's host on desktop, and
/// the identities iOS is given. Android has neither.
#[cfg(any(desktop, target_os = "ios"))]
pub(crate) fn filling(app: &AppHandle, epoch: Epoch) -> Result<Filling> {
    let root = storage::root_dir(app)?;
    let (open, others) = registry_at(app, &root, epoch)?;
    Ok(Filling {
        open: open.ok_or(Error::NotFound)?,
        beside: filling_among(&root, others),
    })
}

/// Of `others`, the lockboxes that fill beside the open one. Read off their
/// sidecars, so with no lock held.
#[cfg(any(desktop, target_os = "ios", test))]
fn filling_among(root: &Path, others: Keyed) -> Vec<(Workspace, Held)> {
    others
        .into_iter()
        .filter(|(workspace, _)| {
            workspace.fills_beside_open(&workspace::dir_of(root, &workspace.id))
        })
        .map(|(workspace, material)| {
            let held = held(root, &workspace, material);
            (workspace, held)
        })
        .collect()
}

type Keyed = Vec<(Workspace, Zeroizing<Vec<u8>>)>;

/// The registry as the session at `epoch` reads it: the open lockbox's
/// record, and every other lockbox with the key the ring holds for it. The
/// ring is read under the session guard, as everything that opens a lockbox
/// from it reads it, so a lock lands wholly before this or wholly after.
fn registry_at(app: &AppHandle, root: &Path, epoch: Epoch) -> Result<(Option<Workspace>, Keyed)> {
    let state = app.state::<AppState>();
    let _paths = state.workspace_lock.lock().unwrap();
    let active = workspace::active_id(app);
    let registry = Registry::load(root);
    let session = state.session.lock().unwrap();
    session.store_at(epoch)?;
    let ring = state.keyring.lock().unwrap();
    Ok(keyed_in(registry, &active, &ring))
}

/// `registry` split at `active`: its record, and every other lockbox with the
/// key `ring` holds for it. One the ring holds no key for is left out: the
/// vault is locked, or that lockbox is not on the vault password.
fn keyed_in(registry: Registry, active: &str, ring: &Keyring) -> (Option<Workspace>, Keyed) {
    let (open, others): (Vec<_>, Vec<_>) = registry
        .workspaces
        .into_iter()
        .partition(|workspace| workspace.id == active);
    let keyed = others
        .into_iter()
        .filter_map(|workspace| Some((ring.get(&workspace.id)?, workspace)))
        .map(|(material, workspace)| (workspace, material))
        .collect();
    (open.into_iter().next(), keyed)
}

fn held(root: &Path, workspace: &Workspace, material: Zeroizing<Vec<u8>>) -> Held {
    Held {
        id: workspace.id.clone(),
        dir: workspace::dir_of(root, &workspace.id),
        material,
    }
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

/// `target` changed, written with `key`, which the page is told: a move or
/// copy into it, or a login a browser saved in it. If it syncs, it runs at
/// once on that key and under the claim still held (`sync::run_workspace`), as
/// a lockbox re-keyed beside the open one does; nearby devices are asked last,
/// once the claim is free for them.
pub(crate) fn sync_after(app: &AppHandle, target: Held, key: VaultKey, claim: AsideClaim) {
    crate::events::workspace_items_changed(app);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;
    use crate::workspace::PRIMARY_ID;

    fn lockbox(id: &str, fill_when_not_open: bool) -> Workspace {
        Workspace {
            id: id.into(),
            name: Some(id.to_uppercase()),
            vault_id: None,
            item_count: None,
            color: None,
            agents: false,
            server: None,
            fill_when_not_open,
        }
    }

    // A lockbox fills beside the open one when the ring holds its key, it is
    // not an org lockbox and its switch is on; the open lockbox is never one
    // of them, whatever its switch says, and is told apart by its record.
    #[test]
    fn a_lockbox_fills_beside_the_open_one_by_key_switch_and_who_holds_it() {
        let root = tempfile::tempdir().unwrap();
        let org = workspace::dir_of(root.path(), "org");
        std::fs::create_dir_all(&org).unwrap();
        std::fs::write(
            org.join(storage::KDF_SIDECAR_FILE),
            KdfParams::external("kid", 1).to_json().unwrap(),
        )
        .unwrap();
        let registry = Registry {
            active: "open".into(),
            workspaces: vec![
                lockbox(PRIMARY_ID, true),
                lockbox("open", true),
                lockbox("off", false),
                lockbox("org", true),
                lockbox("unkeyed", true),
            ],
        };
        let mut ring = Keyring::default();
        for id in [PRIMARY_ID, "open", "off", "org"] {
            ring.insert(id, &[7; 32]);
        }

        let (open, others) = keyed_in(registry.clone(), "open", &ring);
        assert_eq!(open.unwrap().id, "open");
        let beside = filling_among(root.path(), others);
        let ids: Vec<&str> = beside.iter().map(|(_, held)| held.id.as_str()).collect();
        assert_eq!(ids, [PRIMARY_ID]);
        assert_eq!(beside[0].1.dir, root.path());
        assert_eq!(beside[0].0.name.as_deref(), Some("DEFAULT"));

        // Locked: the ring is empty, and nothing fills beside the open one.
        assert!(keyed_in(registry, "open", &Keyring::default()).1.is_empty());
    }
}
