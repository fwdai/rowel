//! Items across lockboxes: the list rows of the lockboxes that are not open,
//! which search shows under the open one's, and items moved or copied out of
//! the open lockbox into another.
//!
//! The session holds one lockbox. Another is opened here with the key the ring
//! holds for it (`crate::appkey`), as a nearby step or a backup opens one: its
//! own SQLCipher file, under the run claim ([`AsideClaim`]) so that no sync run
//! or nearby step has the same database open meanwhile, and closed again before
//! the claim goes. A read takes list metadata off the plaintext columns and
//! unseals nothing. Only a move or a copy unseals, one item at a time and in
//! Rust, so every reveal is still the open lockbox's.

use std::path::{Path, PathBuf};

use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use crate::crypto::{AttachmentCipher, PayloadCipher, VaultKey};
use crate::error::{Error, Result};
use crate::models::EntryMetaDto;
use crate::org::lockboxes::is_org_lockbox_dir;
use crate::session::{store_err, Epoch};
use crate::state::AppState;
use crate::store::{
    migrate, Attachment, AttachmentMeta, Record, SqliteStore, StoreError, VaultStore,
};
use crate::workspace::{self, Registry};
use crate::{auth, storage, sync};

use super::attachments::MAX_VAULT_ATTACHMENT_BYTES;
use super::sync::{wait_aside, AsideClaim};

// --- search ------------------------------------------------------------------

/// A row of another lockbox's list: what the open one's rows carry, and the
/// lockbox it is in.
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct LockboxEntry {
    pub workspace_id: String,
    #[serde(flatten)]
    pub entry: EntryMetaDto,
}

/// The live items of every lockbox but the open one that the ring holds a key
/// for, org lockboxes included. A lockbox that does not open with that key —
/// on a password of its own, left mid re-key, gone — is left out rather than
/// failing the rest. Nothing is handed over if the session ended meanwhile.
#[tauri::command]
pub async fn other_lockbox_entries(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<LockboxEntry>> {
    let epoch = super::unlocked_epoch(&state)?;
    let rows = {
        let app = app.clone();
        super::blocking(move || {
            let _claim = wait_aside(&app)?;
            let held = held_others(&app, epoch)?;
            Ok(held.iter().flat_map(rows_of).collect())
        })
        .await?
    };
    super::same_session(&state, epoch)?;
    Ok(rows)
}

/// A lockbox that is not open, with the key the ring holds for it.
struct Held {
    id: String,
    dir: PathBuf,
    material: Zeroizing<Vec<u8>>,
}

/// Every lockbox the registry names but the open one, with its key, while
/// `epoch` is the session's. The ring is read under the session guard, as
/// everything that opens a lockbox from it reads it, so a lock lands wholly
/// before this or wholly after.
fn held_others(app: &AppHandle, epoch: Epoch) -> Result<Vec<Held>> {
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

/// `held`'s live items, or none when it does not open with its key.
fn rows_of(held: &Held) -> Vec<LockboxEntry> {
    let listed = open_lockbox(&held.dir, held.material.clone())
        .and_then(|(_, store)| store.list().map_err(store_err));
    match listed {
        Ok(metas) => metas
            .iter()
            .map(|meta| LockboxEntry {
                workspace_id: held.id.clone(),
                entry: EntryMetaDto::from(meta),
            })
            .collect(),
        Err(e) => {
            log::info!("lockbox {} is left out of search: {e}", held.id);
            Vec::new()
        }
    }
}

/// The database in `dir`, opened with `material` as an unlock of it would
/// read the key: an Argon2id master beside a descriptor, the legacy secret
/// without one. A directory with no database is refused, never given one.
fn open_lockbox(dir: &Path, material: Zeroizing<Vec<u8>>) -> Result<(VaultKey, SqliteStore)> {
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

fn not_unlocked() -> Error {
    Error::Unsupported(
        "this lockbox is not unlocked on this device; switch to it once to unlock it".into(),
    )
}

// --- move and copy -------------------------------------------------------------

/// What a move or a copy came to, item by item.
#[derive(Serialize, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct TransferReport {
    /// The items now in the other lockbox, by their ids in the open one. A
    /// moved one is gone from the open one.
    pub done: Vec<String>,
    pub failed: Vec<TransferFailure>,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TransferFailure {
    pub id: String,
    /// Written to the other lockbox and still in the open one: a move whose
    /// removal failed. Otherwise nothing changed for this item.
    pub in_both: bool,
    pub error: Error,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Move,
    Copy,
}

/// Move items of the open lockbox into lockbox `workspace_id`.
#[tauri::command]
pub async fn entries_move(
    ids: Vec<String>,
    workspace_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<TransferReport> {
    transfer(app, &state, ids, workspace_id, Mode::Move).await
}

/// Copy items of the open lockbox into lockbox `workspace_id`.
#[tauri::command]
pub async fn entries_copy(
    ids: Vec<String>,
    workspace_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<TransferReport> {
    transfer(app, &state, ids, workspace_id, Mode::Copy).await
}

/// The whole of a move or a copy. The setup step is held from start to end,
/// so nothing switches away from the open lockbox and nothing re-keys,
/// creates or deletes a lockbox while items cross; the run claim besides, for
/// the other lockbox's database, and on into that lockbox's sync.
async fn transfer(
    app: AppHandle,
    state: &AppState,
    ids: Vec<String>,
    target_id: String,
    mode: Mode,
) -> Result<TransferReport> {
    let step = super::setup::begin_step(state)?;
    let epoch = super::unlocked_epoch(state)?;
    let (report, stopped, claim, target, key) = {
        let app = app.clone();
        super::blocking(move || {
            let claim = wait_aside(&app)?;
            let (target, from) = prepare(&app, &target_id, epoch)?;
            // The rollback every open of a lockbox runs first: a password change
            // that crashed part way can leave its items sealed under a key its
            // database does not name yet, and anything written now would be lost
            // with the rollback. Under the step, as every rollback runs.
            auth::recover_interrupted_rekey_in(&target.dir)?;
            let (key, store) = open_lockbox(&target.dir, target.material.clone())?;
            let mut to = Destination::new(&store, &key)?;
            let state = app.state::<AppState>();
            let (report, stopped) =
                transfer_all(&state, epoch, &ids, &from, &mut to, mode, |moved| {
                    remove_moved(&state, epoch, moved)
                });
            if let Ok(count) = store.count_live() {
                workspace::record_item_count(&app, &target.id, count);
            }
            Ok((report, stopped, claim, target, key))
        })
        .await?
    };
    drop(step);
    // Whatever stopped the batch, the items that crossed before it are in the
    // other lockbox, which is not the open one and has no unlock to sync it:
    // its sync starts here either way. The open one's waits for the session
    // that follows, whose unlock runs one.
    sync_after(&app, target, key, claim);
    if stopped {
        return Err(Error::Locked);
    }
    Ok(report)
}

/// The lockbox `target_id` names, with its key, and the open one's ciphers,
/// while `epoch` is the session's.
fn prepare(app: &AppHandle, target_id: &str, epoch: Epoch) -> Result<(Held, Ciphers)> {
    let state = app.state::<AppState>();
    let root = storage::root_dir(app)?;
    let _paths = state.workspace_lock.lock().unwrap();
    let active = workspace::active_id(app);
    let dir = target_of(&root, &Registry::load(&root), &active, target_id)?;
    let session = state.session.lock().unwrap();
    session.store_at(epoch)?;
    let from = Ciphers::of(session.key()?);
    let material = state
        .keyring
        .lock()
        .unwrap()
        .get(target_id)
        .ok_or_else(not_unlocked)?;
    Ok((
        Held {
            id: target_id.to_string(),
            dir,
            material,
        },
        from,
    ))
}

/// The directory of lockbox `id`, refused when items cannot go there from
/// `active`: one the registry does not name, the open one itself, and an org
/// lockbox on either side, whose items and key are its server's.
fn target_of(root: &Path, registry: &Registry, active: &str, id: &str) -> Result<PathBuf> {
    if !registry.contains(id) {
        return Err(Error::NotFound);
    }
    if id == active {
        return Err(Error::Unsupported(
            "the items are already in this lockbox".into(),
        ));
    }
    let dir = workspace::dir_of(root, id);
    if is_org_lockbox_dir(&workspace::dir_of(root, active)) || is_org_lockbox_dir(&dir) {
        return Err(Error::Unsupported(
            "an org lockbox is kept by its server; items cannot be moved or copied into or out of it"
                .into(),
        ));
    }
    Ok(dir)
}

/// A lockbox's two ciphers: its items' and their files'. A legacy key has no
/// cipher for files.
struct Ciphers {
    items: PayloadCipher,
    files: Option<AttachmentCipher>,
}

impl Ciphers {
    fn of(key: &VaultKey) -> Self {
        Self {
            items: key.payload_cipher(),
            files: key.attachment_cipher(),
        }
    }
}

/// The other lockbox as items go into it: its store, its ciphers, and what is
/// left of its budget for files.
struct Destination<'a> {
    store: &'a SqliteStore,
    ciphers: Ciphers,
    room: u64,
}

impl<'a> Destination<'a> {
    fn new(store: &'a SqliteStore, key: &VaultKey) -> Result<Self> {
        let used = store.attachment_bytes().map_err(store_err)?;
        Ok(Self {
            store,
            ciphers: Ciphers::of(key),
            room: MAX_VAULT_ATTACHMENT_BYTES.saturating_sub(used),
        })
    }
}

/// One item of the open lockbox as it is stored: its row and its files, both
/// sealed.
struct Stored {
    record: Record,
    files: Vec<Attachment>,
}

/// Each of `ids` into `to`, a moved one then taken out of the open lockbox by
/// `remove` ([`remove_moved`]). A refusal or a failure is that item's and the
/// rest go on; only the session ending stops it, since what is left was asked
/// for by a session that is gone. Returned with whether it was stopped: the
/// items before the stop crossed, and are in the report.
fn transfer_all(
    state: &AppState,
    epoch: Epoch,
    ids: &[String],
    from: &Ciphers,
    to: &mut Destination,
    mode: Mode,
    remove: impl Fn(&Stored) -> Result<()>,
) -> (TransferReport, bool) {
    let mut report = TransferReport::default();
    for id in ids {
        let failed = |error, in_both| TransferFailure {
            id: id.clone(),
            in_both,
            error,
        };
        let stored = match read_stored(state, epoch, id) {
            Ok(stored) => stored,
            Err(Error::Locked | Error::StaleSession) => return (report, true),
            Err(e) => {
                report.failed.push(failed(e, false));
                continue;
            }
        };
        if let Err(e) = place(&stored, from, to, mode) {
            report.failed.push(failed(e, false));
            continue;
        }
        if mode == Mode::Move {
            if let Err(e) = remove(&stored) {
                log::warn!("item {id} was moved but is still in the open lockbox: {e}");
                report.failed.push(failed(e, true));
                continue;
            }
        }
        report.done.push(id.clone());
    }
    (report, false)
}

fn read_stored(state: &AppState, epoch: Epoch, id: &str) -> Result<Stored> {
    let session = state.session.lock().unwrap();
    let store = session.store_at(epoch)?;
    let record = store.get(id).map_err(store_err)?.ok_or(Error::NotFound)?;
    let files = store
        .list_attachments(id)
        .map_err(store_err)?
        .iter()
        .map(|meta| {
            store
                .get_attachment(&meta.id)
                .map_err(store_err)?
                .ok_or(Error::NotFound)
        })
        .collect::<Result<_>>()?;
    Ok(Stored { record, files })
}

/// `stored`, unsealed with the open lockbox's ciphers, sealed with the other's
/// and written there with its files in one transaction. Refused, with nothing
/// written, when its files do not fit what is left of the other's budget.
///
/// A move keeps the item's id unless the other lockbox already has a row under
/// it — the shell a move out of it left, which every merge holds final, would
/// take the item's place at its next sync — and a copy always takes a new one.
/// The id is new to the other lockbox either way, so the merge writes the rows
/// as they are.
fn place(stored: &Stored, from: &Ciphers, to: &mut Destination, mode: Mode) -> Result<()> {
    let size: u64 = stored.files.iter().map(|f| f.meta.size.max(0) as u64).sum();
    if size > to.room {
        return Err(Error::VaultFull);
    }
    let kept = mode == Mode::Move
        && to
            .store
            .row_meta(&stored.record.id)
            .map_err(store_err)?
            .is_none();
    let id = if kept {
        stored.record.id.clone()
    } else {
        migrate::new_entry_id()
    };
    let (record, files) = resealed(stored, from, &to.ciphers, id, mode)?;
    to.store
        .merge(std::slice::from_ref(&record), &files, &[])
        .map_err(store_err)?;
    to.room -= size;
    Ok(())
}

/// The item under `id`, sealed with `to`, its modification time now. A copy is
/// a new item, made now; a moved one keeps when it was made. The star is the
/// row's rather than the payload's, so it is carried over by hand.
fn resealed(
    stored: &Stored,
    from: &Ciphers,
    to: &Ciphers,
    id: String,
    mode: Mode,
) -> Result<(Record, Vec<Attachment>)> {
    let mut entry = from
        .items
        .unseal(&stored.record.id, &stored.record.payload)?;
    let now = chrono::Utc::now();
    let stamp = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    entry.id = id;
    entry.updated_at = Some(stamp.clone());
    if mode == Mode::Copy {
        entry.created_at = Some(stamp);
    }
    let built = to
        .items
        .seal(&entry)
        .and_then(|payload| migrate::build_record(&entry, payload));
    // The passkeys' private keys are the part of an `Entry` that can be
    // scrubbed, and are, as a reveal scrubs them.
    drop(entry.redacted());
    let mut record = built?;
    record.favorite = stored.record.favorite;
    if mode == Mode::Move {
        record.created_at = stored.record.created_at;
    }
    let files = stored
        .files
        .iter()
        .map(|file| refiled(file, &record.id, from, to, record.updated_at))
        .collect::<Result<_>>()?;
    Ok((record, files))
}

/// One file of the item, unsealed with `from` and sealed with `to` under a new
/// id, which is what its seal is bound to.
fn refiled(
    file: &Attachment,
    entry_id: &str,
    from: &Ciphers,
    to: &Ciphers,
    at: i64,
) -> Result<Attachment> {
    let (Some(open), Some(seal)) = (&from.files, &to.files) else {
        return Err(Error::Unsupported(
            "this lockbox uses an older key scheme that cannot hold attachments".into(),
        ));
    };
    let bytes = open.unseal(&file.meta.id, &file.blob)?;
    let id = migrate::new_entry_id();
    let blob = seal.seal(&id, &bytes)?;
    Ok(Attachment {
        meta: AttachmentMeta {
            id,
            entry_id: entry_id.to_string(),
            created_at: at,
            updated_at: at,
            deleted_at: None,
            ..file.meta.clone()
        },
        blob,
    })
}

/// The moved item out of the open lockbox for good, as "Delete forever" takes
/// one: archived and emptied in the same breath, so it is not in the Archive to
/// restore, and the emptied row reaches the lockbox's other devices at its next
/// sync and is final there. Refused when the item or its files changed since
/// they were read, since the change would go with it.
fn remove_moved(state: &AppState, epoch: Epoch, moved: &Stored) -> Result<()> {
    let session = state.session.lock().unwrap();
    let store = session.store_at(epoch)?;
    let id = &moved.record.id;
    let row = store.row_meta(id).map_err(store_err)?;
    let files: Vec<String> = store
        .list_attachments(id)
        .map_err(store_err)?
        .into_iter()
        .map(|meta| meta.id)
        .collect();
    let unchanged = row.is_some_and(|row| row.updated_at == moved.record.updated_at)
        && files
            .iter()
            .eq(moved.files.iter().map(|file| &file.meta.id));
    if !unchanged {
        return Err(Error::Other(
            "the item changed while it was being moved".into(),
        ));
    }
    store.delete(id).map_err(store_err)?;
    // The archive is what takes the item out of the lockbox, and it is
    // written. An emptying that then fails leaves it in the Archive, to be
    // deleted there or reclaimed with the tombstone: the item has moved, and
    // is told as moved, so the list lets go of it and the lockbox syncs.
    if let Err(e) = store.purge(id) {
        log::warn!("item {id} was moved and archived here, but not emptied: {e}");
    }
    Ok(())
}

/// The other lockbox changed. If it syncs, it runs at once on the key it was
/// written with and under the claim still held (`sync::run_workspace`), as a
/// lockbox re-keyed beside the open one does; nearby devices are asked last,
/// once the claim is free for them. The open one, which a move changed too,
/// syncs as after any write: the webview schedules it, and a run asked for
/// while the claim is held starts when it is let go.
fn sync_after(app: &AppHandle, target: Held, key: VaultKey, claim: AsideClaim) {
    let app = app.clone();
    super::detached(move || {
        if storage::token_file_in(&target.dir).is_some() {
            match sync::run_workspace(&app, &target.dir, &target.id, key) {
                Ok(outcome) => log::info!(
                    "lockbox {} synced after items came in (pushed: {})",
                    target.id,
                    outcome.pushed
                ),
                Err(e) => log::warn!(
                    "lockbox {} did not sync after items came in: {e}",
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
mod tests;
