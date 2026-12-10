//! Health's "On this computer": a check for secrets kept in plain text, the
//! folders it walks, and the actions on what it found (`crate::plaintext`).
//! The webview names a file by path; an action takes only one the last check
//! of this session found ([`Findings`]), and a folder joins the list only from
//! the system's own folder dialog, run here.

use std::path::PathBuf;

use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

use super::local_agents::home;
use super::{blocking, same_session, unlocked_epoch};
use crate::crypto::PayloadCipher;
use crate::error::{Error, Result};
use crate::models::EntryMetaDto;
use crate::plaintext::{self, Findings, Kind, Scan, Scope};
use crate::session::{meta_dto_of, store_err, Epoch};
use crate::settings;
use crate::state::AppState;
use crate::store::{SqliteStore, VaultStore};
use crate::workspace;

/// The open lockbox as a placeholder names it. Reads the workspace registry
/// under its own lock, so it is asked before the session lock is taken.
fn lockbox(app: &AppHandle) -> String {
    plaintext::lockbox_segment(
        &workspace::active_id(app),
        workspace::active_name(app).as_deref(),
    )
}

/// Check the listed folders and the home folder's few known files, and keep
/// what was found for the actions that may follow.
#[tauri::command]
pub async fn plaintext_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    findings: State<'_, Findings>,
) -> Result<Scan> {
    let epoch = unlocked_epoch(&state)?;
    let check = findings.begin();
    let lockbox = lockbox(&app);
    let home = home(&app)?;
    let folders: Vec<PathBuf> = settings::current(&app)
        .scan_folders
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let walked = home.clone();
    let (found, files) = blocking(move || {
        // The lockbox's keys, read under the lock and let go of before the
        // walk.
        let keys = {
            let state = app.state::<AppState>();
            let session = state.session.lock().unwrap();
            let store = session.store_at(epoch)?;
            let metas = store.list().map_err(store_err)?;
            plaintext::known_keys(store, &session.payload_cipher()?, &metas)
        };
        Ok(plaintext::check(&Scope {
            home: &walked,
            folders: &folders,
            lockbox: &lockbox,
            keys: &keys,
        }))
    })
    .await?;
    same_session(&state, epoch)?;
    findings.keep(check, epoch, files);
    Ok(Scan {
        home: home.to_string_lossy().into_owned(),
        findings: found,
    })
}

/// Run `work` against the store and cipher of session `epoch`, under the
/// session lock and on the blocking pool, and hand back the row it wrote.
async fn write_in(
    app: AppHandle,
    epoch: Epoch,
    work: impl FnOnce(&SqliteStore, &PayloadCipher) -> Result<String> + Send + 'static,
) -> Result<EntryMetaDto> {
    blocking(move || {
        let state = app.state::<AppState>();
        let session = state.session.lock().unwrap();
        let store = session.store_at(epoch)?;
        let id = work(store, &session.payload_cipher()?)?;
        meta_dto_of(store, &id)
    })
    .await
}

/// Move the `.env` at `path` into the open lockbox and leave placeholders in
/// its place. The new item. Moved or not, the file is no finding any more: a
/// move that failed may have spent the id its item was to take
/// (`plaintext::move_env`), so the next one follows a fresh check.
#[tauri::command]
pub async fn plaintext_move_env(
    path: String,
    app: AppHandle,
    state: State<'_, AppState>,
    findings: State<'_, Findings>,
) -> Result<EntryMetaDto> {
    let epoch = unlocked_epoch(&state)?;
    let path = PathBuf::from(path);
    let seen = findings.seen(epoch, &path, &[Kind::Env])?;
    let lockbox = lockbox(&app);
    let file = path.clone();
    let moved = write_in(app, epoch, move |store, cipher| {
        plaintext::move_env(&file, &seen, &lockbox, store, cipher)
    })
    .await;
    findings.forget(&path);
    moved
}

/// Import the SSH key at `path` into the open lockbox. The file stays. The
/// new item.
#[tauri::command]
pub async fn plaintext_import_ssh(
    path: String,
    app: AppHandle,
    state: State<'_, AppState>,
    findings: State<'_, Findings>,
) -> Result<EntryMetaDto> {
    let epoch = unlocked_epoch(&state)?;
    let path = PathBuf::from(path);
    let seen = findings.seen(epoch, &path, &[Kind::Ssh])?;
    let file = path.clone();
    let meta = write_in(app, epoch, move |store, cipher| {
        plaintext::import_ssh(&file, &seen, store, cipher)
    })
    .await?;
    findings.forget(&path);
    Ok(meta)
}

/// Show the file at `path` in the system's file manager.
#[tauri::command]
pub async fn plaintext_reveal(
    path: String,
    app: AppHandle,
    state: State<'_, AppState>,
    findings: State<'_, Findings>,
) -> Result<()> {
    let epoch = unlocked_epoch(&state)?;
    let path = PathBuf::from(path);
    findings.seen(epoch, &path, &Kind::ALL)?;
    // On Linux this is a D-Bus round trip, waited for.
    blocking(move || {
        app.opener()
            .reveal_item_in_dir(&path)
            .map_err(|e| Error::Other(e.to_string()))
    })
    .await
}

/// Ask for a folder in the system's dialog and add it to the folders to
/// check. The list as it now stands, or `None` when the dialog was dismissed.
#[tauri::command]
pub async fn plaintext_add_folder(app: AppHandle) -> Result<Option<Vec<String>>> {
    let dialog = app.dialog().file();
    let home = home(&app)?;
    // The dialog blocks its caller until the user answers.
    blocking(move || {
        let Some(answer) = dialog.blocking_pick_folder() else {
            return Ok(None);
        };
        let folder = answer
            .into_path()
            .map_err(|_| Error::Unsupported("the picked folder has no local path".into()))?;
        if !plaintext::checkable(&folder, &home) {
            return Err(Error::Unsupported(
                "the home folder is too wide to check; pick a project folder in it".into(),
            ));
        }
        let folder = folder.to_string_lossy().into_owned();
        let mut folders = settings::current(&app).scan_folders;
        if !folders.contains(&folder) {
            folders.push(folder);
        }
        Ok(Some(
            settings::set_scan_folders(&app, folders)?.scan_folders,
        ))
    })
    .await
}

/// Take `path` off the folders to check. The list as it now stands.
#[tauri::command]
pub fn plaintext_remove_folder(path: String, app: AppHandle) -> Result<Vec<String>> {
    let folders = settings::current(&app)
        .scan_folders
        .into_iter()
        .filter(|folder| *folder != path)
        .collect();
    Ok(settings::set_scan_folders(&app, folders)?.scan_folders)
}
