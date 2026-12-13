//! Settings › Sync & backup › Back up automatically (`crate::backup`): the
//! switch, the folder, and how the open lockbox's last automatic backup went.
//! The folder is chosen with the OS dialog, opened from here: the webview
//! names no path. Each command reads or writes a file, so each does it on the
//! blocking pool: a synchronous command runs on the main thread, and a slow
//! disk under a portable copy would hold the window with it.

use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt;

use crate::backup::{self, AutoBackupStatus};
use crate::error::{Error, Result};
use crate::settings;

// How automatic backups stand: the switch, where they go, and the open
// lockbox's last one.
#[tauri::command]
pub async fn auto_backup_status(app: AppHandle) -> Result<AutoBackupStatus> {
    super::blocking(move || backup::status(&app)).await
}

// Turn automatic backups on or off. On, the open lockbox is looked at at
// once, rather than at the next hour.
#[tauri::command]
pub async fn auto_backup_set_enabled(enabled: bool, app: AppHandle) -> Result<AutoBackupStatus> {
    super::blocking(move || {
        change(&app, |config| config.enabled = enabled)?;
        if enabled {
            backup::check_soon(&app);
        }
        backup::status(&app)
    })
    .await
}

// One change of the automatic backup settings, counted as a change to what
// the status says.
fn change(app: &AppHandle, change: impl FnOnce(&mut settings::AutoBackupSettings)) -> Result<()> {
    settings::set_auto_backup(app, change)?;
    backup::changed();
    Ok(())
}

// Ask the OS for the folder backups go to, opened at the one they go to now
// when there is one: with none chosen and no default on this system, the
// dialog opens wherever the OS puts it, and choosing a folder is the way out.
// A dialog dismissed changes nothing. The folder chosen is where the next
// backup goes; those already written stay where they are.
#[tauri::command]
pub async fn auto_backup_choose_folder(app: AppHandle) -> Result<AutoBackupStatus> {
    super::blocking(move || {
        let current = backup::status(&app)?.folder;
        let mut dialog = app.dialog().file();
        if !current.is_empty() {
            dialog = dialog.set_directory(current);
        }
        let chosen = dialog.blocking_pick_folder();
        if let Some(chosen) = chosen {
            let folder = chosen
                .into_path()
                .map_err(|e| Error::Other(e.to_string()))?;
            change(&app, |config| config.folder = Some(folder))?;
        }
        backup::status(&app)
    })
    .await
}
