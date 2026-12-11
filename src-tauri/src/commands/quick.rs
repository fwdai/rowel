//! What the quick window asks of the app around it (`crate::quick`), and what
//! Settings › Keyboard asks about its shortcut.

use tauri::AppHandle;

use crate::quick::{self, ShortcutStatus};

/// Esc, a copy that landed, or a click elsewhere: the window goes, and focus
/// goes back to where it was if it was still here.
#[tauri::command]
pub fn quick_hide(app: AppHandle) {
    quick::hide(&app);
}

/// "Open in Rowel" on the item `id`.
#[tauri::command]
pub fn quick_open_item(app: AppHandle, id: String) {
    quick::open_item(&app, &id);
}

/// Whether the shortcut the settings hold is the one the OS answers to.
/// Asked after a change, which `set_settings` has applied by the time it
/// answers.
#[tauri::command]
pub fn quick_shortcut_status(app: AppHandle) -> ShortcutStatus {
    quick::status(&app)
}
