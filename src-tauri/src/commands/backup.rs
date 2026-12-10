//! Settings › Sync & backup › Back up automatically (`crate::backup`): the
//! switch, the folder, and how the open lockbox's last automatic backup went.
//! The folder is chosen with the OS dialog, opened from here: the webview
//! names no path.

use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt;

use crate::backup::{self, AutoBackupStatus};
use crate::error::{Error, Result};
use crate::settings;

// How automatic backups stand: the switch, where they go, and the open
// lockbox's last one.
#[tauri::command]
pub fn auto_backup_status(app: AppHandle) -> Result<AutoBackupStatus> {
    backup::status(&app)
}

// Turn automatic backups on or off. On, the open lockbox is looked at at
// once, rather than at the next hour.
#[tauri::command]
pub fn auto_backup_set_enabled(enabled: bool, app: AppHandle) -> Result<AutoBackupStatus> {
    settings::set_auto_backup(&app, |config| config.enabled = enabled)?;
    if enabled {
        backup::check_soon(&app);
    }
    backup::status(&app)
}

// Ask the OS for the folder backups go to, opened at the one they go to now.
// A dialog dismissed changes nothing. The folder chosen is where the next
// backup goes; those already written stay where they are.
#[tauri::command]
pub async fn auto_backup_choose_folder(app: AppHandle) -> Result<AutoBackupStatus> {
    let current = backup::status(&app)?.folder;
    let dialog = app.clone();
    let chosen = super::blocking(move || {
        Ok(dialog
            .dialog()
            .file()
            .set_directory(current)
            .blocking_pick_folder())
    })
    .await?;
    if let Some(chosen) = chosen {
        let folder = chosen
            .into_path()
            .map_err(|e| Error::Other(e.to_string()))?;
        settings::set_auto_backup(&app, |config| config.folder = Some(folder))?;
    }
    backup::status(&app)
}
