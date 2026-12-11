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
use crate::error::{Error, Result};
use crate::models::EntryMetaDto;
use crate::plaintext::{self, Findings, Kind, Scan};
use crate::session::meta_dto_of;
use crate::settings;
use crate::state::AppState;
use crate::workspace;

/// Check the listed folders and the home folder's `.ssh`, and keep what was
/// found for the actions that may follow. Only while a lockbox is open: what
/// is found is kept against its session.
#[tauri::command]
pub async fn plaintext_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    findings: State<'_, Findings>,
) -> Result<Scan> {
    let epoch = unlocked_epoch(&state)?;
    let check = findings.begin();
    let home = home(&app)?;
    let folders: Vec<PathBuf> = settings::current(&app)
        .scan_folders
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let walked = home.clone();
    let (found, files) = blocking(move || Ok(plaintext::check(&walked, &folders))).await?;
    same_session(&state, epoch)?;
    findings.keep(check, epoch, files);
    Ok(Scan {
        home: home.to_string_lossy().into_owned(),
        findings: found,
    })
}

/// Move the `.env` at `path` into the open lockbox and leave placeholders in
/// its place. The new item.
#[tauri::command]
pub async fn plaintext_move_env(
    path: String,
    app: AppHandle,
    state: State<'_, AppState>,
    findings: State<'_, Findings>,
) -> Result<EntryMetaDto> {
    let epoch = unlocked_epoch(&state)?;
    let path = PathBuf::from(path);
    let seen = findings.seen(epoch, &path, Some(Kind::Env))?;
    let slot = workspace::active_id(&app);
    let file = path.clone();
    // Under the session lock, so nothing comes between the item and the file.
    let meta = blocking(move || {
        let state = app.state::<AppState>();
        let session = state.session.lock().unwrap();
        let store = session.store_at(epoch)?;
        let id = plaintext::move_env(&file, &seen, &slot, store, &session.payload_cipher()?)?;
        meta_dto_of(store, &id)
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
    findings.seen(epoch, &path, None)?;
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
        plaintext::checkable(&folder, &home)?;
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
