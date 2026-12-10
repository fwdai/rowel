//! A lockbox that is not open, reached beside the session.
//!
//! The session holds one lockbox. Another is opened with the key the ring
//! holds for it (`crate::appkey`), as a nearby step or a backup opens one: its
//! own SQLCipher file, under the run claim (`commands::sync::AsideClaim`) so
//! that no sync run or nearby step has the same database open meanwhile, and
//! closed again before the claim goes. Search and moves across lockboxes
//! reach the others this way (`commands::across`), and so does a person's
//! autofill: the browser extension's (`browser::across`) and the suggestions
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
    /// Its registry name: `None` for the main lockbox the user never named.
    /// Read where a fill is labelled with it, which is the browser's.
    #[cfg_attr(not(desktop), allow(dead_code))]
    pub name: Option<String>,
    pub dir: PathBuf,
    pub material: Zeroizing<Vec<u8>>,
}

/// Every lockbox the registry names but the open one, with its key, while
/// `epoch` is the session's.
pub(crate) fn held_others(app: &AppHandle, epoch: Epoch) -> Result<Vec<Held>> {
    let root = storage::root_dir(app)?;
    let (_, keyed) = keyed_others(app, &root, epoch, |_| true)?;
    Ok(keyed
        .into_iter()
        .map(|(w, material)| held(&root, w, material))
        .collect())
}

/// The lockboxes that answer a person's fill beside the open one, while
/// `epoch` is the session's: every one but the open one that the ring holds a
/// key for and that fills beside it (`Workspace::fills_beside_open`: its
/// switch on, and not an org lockbox), in registry order. With the ring's
/// generation, which moves whenever the keys it holds change.
///
/// For what fills: the browser extension's host on desktop, and the
/// identities iOS is given. Android has neither.
#[cfg(any(desktop, target_os = "ios"))]
pub(crate) fn answering(app: &AppHandle, epoch: Epoch) -> Result<(u64, Vec<Held>)> {
    let root = storage::root_dir(app)?;
    let (generation, keyed) = keyed_others(app, &root, epoch, switched_on)?;
    Ok((generation, answering_among(&root, keyed)))
}

#[cfg(any(desktop, target_os = "ios", test))]
fn switched_on(workspace: &Workspace) -> bool {
    workspace.fill_when_not_open
}

/// Of `keyed`, the lockboxes that fill beside the open one. Read off their
/// sidecars, so with no lock held.
#[cfg(any(desktop, target_os = "ios", test))]
fn answering_among(root: &Path, keyed: Keyed) -> Vec<Held> {
    keyed
        .into_iter()
        .filter(|(w, _)| w.fills_beside_open(&workspace::dir_of(root, &w.id)))
        .map(|(w, material)| held(root, w, material))
        .collect()
}

type Keyed = Vec<(Workspace, Zeroizing<Vec<u8>>)>;

/// The lockboxes but the open one that `keep` keeps, with the keys the ring
/// holds for them, and the ring's generation. The ring is read under the
/// session guard, as everything that opens a lockbox from it reads it, so a
/// lock lands wholly before this or wholly after.
fn keyed_others(
    app: &AppHandle,
    root: &Path,
    epoch: Epoch,
    keep: impl Fn(&Workspace) -> bool,
) -> Result<(u64, Keyed)> {
    let state = app.state::<AppState>();
    let _paths = state.workspace_lock.lock().unwrap();
    let active = workspace::active_id(app);
    let registry = Registry::load(root);
    let session = state.session.lock().unwrap();
    session.store_at(epoch)?;
    let ring = state.keyring.lock().unwrap();
    Ok((ring.generation(), keyed_in(registry, &active, &ring, keep)))
}

/// The lockboxes in `registry` but `active` that `keep` keeps, with the key
/// `ring` holds for each. One it holds no key for is left out: the vault is
/// locked, or that lockbox is not on the vault password.
fn keyed_in(
    registry: Registry,
    active: &str,
    ring: &Keyring,
    keep: impl Fn(&Workspace) -> bool,
) -> Keyed {
    registry
        .workspaces
        .into_iter()
        .filter(|w| w.id != active && keep(w))
        .filter_map(|w| Some((ring.get(&w.id)?, w)))
        .map(|(material, w)| (w, material))
        .collect()
}

fn held(root: &Path, workspace: Workspace, material: Zeroizing<Vec<u8>>) -> Held {
    Held {
        dir: workspace::dir_of(root, &workspace.id),
        id: workspace.id,
        name: workspace.name,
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

    // A lockbox answers a person's fill beside the open one when the ring
    // holds its key, it is not an org lockbox and its switch is on; the open
    // lockbox is never one of them, whatever its switch says.
    #[test]
    fn a_lockbox_answers_beside_the_open_one_by_key_switch_and_who_holds_it() {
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

        let answering = answering_among(
            root.path(),
            keyed_in(registry.clone(), "open", &ring, switched_on),
        );
        let ids: Vec<&str> = answering.iter().map(|held| held.id.as_str()).collect();
        assert_eq!(ids, [PRIMARY_ID]);
        assert_eq!(answering[0].dir, root.path());
        assert_eq!(answering[0].name.as_deref(), Some("DEFAULT"));

        // Locked: the ring is empty, and nothing answers.
        assert!(keyed_in(registry, "open", &Keyring::default(), switched_on).is_empty());
    }
}
