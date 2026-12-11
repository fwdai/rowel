//! The quick window: a small search over the open lockbox, put up over
//! whatever app is in front by a global shortcut or the tray, and sent away by
//! Esc, a copy, or a click anywhere else.
//!
//! It is the main window's frontend bundle, routed by this label
//! (`src/main.tsx`), under the same capabilities and CSP. What its webview is
//! given is what the main one is given after an unlock: the open lockbox's
//! list metadata, read each time it is shown (`list_entries`), and one item's
//! secrets when the user copies from it (`reveal_entry`). A lock empties it
//! as it empties the main window (`vault:locked`), and its focus feeds the
//! idle clock as the main window's does.

use crate::settings::{self, QuickAccessSettings};
use crate::{autolock, commands, storage, window};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::{
    AppHandle, Manager, PhysicalPosition, WebviewUrl, WebviewWindow, WebviewWindowBuilder,
};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

pub const LABEL: &str = "quick";

const WIDTH: f64 = 640.0;
const HEIGHT: f64 = 420.0;

/// What became of the shortcut when it was last applied, for Settings ›
/// Keyboard to say.
#[derive(Serialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Registration {
    /// Turned off in Settings.
    #[default]
    Off,
    On,
    /// The OS would not take it (another app holds it), or the stored
    /// accelerator does not parse.
    Refused,
}

#[derive(Default)]
pub struct QuickState {
    registration: Mutex<Registration>,
    /// The main window was the one in front when the quick window came up, so
    /// going away hands focus back to it rather than to another app.
    over_main: AtomicBool,
}

/// What Settings › Keyboard shows under the shortcut. `wayland`: the session
/// is a Wayland one, where an app is not handed keys pressed in other apps'
/// windows, so a shortcut the system took may still never reach Rowel.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortcutStatus {
    registration: Registration,
    wayland: bool,
}

/// The plugin, with the one handler every press goes through.
pub fn plugin() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri_plugin_global_shortcut::Builder::new()
        .with_handler(|app, _shortcut, event| {
            if event.state == ShortcutState::Pressed {
                toggle(app);
            }
        })
        .build()
}

/// Build the window, hidden, so the first press puts up a page that has
/// already loaded.
pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let handle = app.clone();
    let allow_screenshots = settings::current(app).allow_screenshots;
    let mut builder = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::default())
        .title(crate::app::APP_NAME)
        .inner_size(WIDTH, HEIGHT)
        .resizable(false)
        .maximizable(false)
        .minimizable(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .visible_on_all_workspaces(true)
        .visible(false)
        .content_protected(window::content_protected(allow_screenshots))
        .on_navigation(move |url| window::navigate(&handle, url))
        .initialization_script(commands::app::boot_script(app));
    // A borderless window on macOS has square corners and no system shadow;
    // a titled one with its bar drawn over and its buttons hidden has both.
    #[cfg(target_os = "macos")]
    {
        builder = builder
            .title_bar_style(tauri::TitleBarStyle::Overlay)
            .hidden_title(true)
            .closable(false);
    }
    #[cfg(not(target_os = "macos"))]
    {
        builder = builder.decorations(false).shadow(true);
    }
    if let Some(root) = storage::portable_root() {
        builder = builder.data_directory(root.join(storage::PORTABLE_WEBVIEW_DIR));
    }

    let quick = builder.build()?;
    #[cfg(target_os = "macos")]
    hide_title_buttons(&quick);
    let handle = app.clone();
    quick.on_window_event(move |event| autolock::handle_event(&handle, event));
    Ok(())
}

#[cfg(target_os = "macos")]
fn hide_title_buttons(quick: &WebviewWindow) {
    use objc2_app_kit::{NSWindow, NSWindowButton};
    let Ok(ns_window) = quick.ns_window() else {
        return;
    };
    let ns_window: &NSWindow = unsafe { &*ns_window.cast::<NSWindow>() };
    for kind in [
        NSWindowButton::CloseButton,
        NSWindowButton::MiniaturizeButton,
        NSWindowButton::ZoomButton,
    ] {
        if let Some(button) = ns_window.standardWindowButton(kind) {
            button.setHidden(true);
        }
    }
}

/// The shortcut: up, or down again when it is up and in front.
pub fn toggle(app: &AppHandle) {
    let up = app.get_webview_window(LABEL).is_some_and(|quick| {
        quick.is_visible().unwrap_or(false) && quick.is_focused().unwrap_or(false)
    });
    if up {
        hide(app);
    } else {
        show(app);
    }
}

/// Put the window up on the monitor the pointer is on, in front and focused.
/// With no vault on disk there is nothing to search, and the main window
/// comes forward for the first run instead.
pub fn show(app: &AppHandle) {
    if !storage::db_exists(app) {
        window::raise(app);
        return;
    }
    let Some(quick) = app.get_webview_window(LABEL) else {
        return;
    };
    let over_main = app
        .get_webview_window(window::MAIN)
        .is_some_and(|main| main.is_focused().unwrap_or(false));
    app.state::<QuickState>()
        .over_main
        .store(over_main, Ordering::SeqCst);
    place(app, &quick);
    // Told first, so the page has started over by the time it is on screen
    // rather than showing the last search for a frame.
    crate::events::quick_shown(app);
    let _ = quick.show();
    let _ = quick.set_focus();
}

/// Take the window down and, when it still had focus (Esc, a copy), hand focus
/// back. On macOS that is hiding the app, which reactivates the one the user
/// came from (`window::hide`) — unless the main window was in front, which
/// then keeps it. Elsewhere the window going away hands focus to the one under
/// it. A window that has already lost focus (a click elsewhere, "Open in
/// Rowel") is only taken down: focus is where the user put it.
pub fn hide(app: &AppHandle) {
    let Some(quick) = app.get_webview_window(LABEL) else {
        return;
    };
    #[cfg(target_os = "macos")]
    let focused = quick.is_focused().unwrap_or(false);
    let _ = quick.hide();
    #[cfg(target_os = "macos")]
    if focused && !app.state::<QuickState>().over_main.load(Ordering::SeqCst) {
        let _ = app.hide();
    }
}

/// "Open in Rowel": the quick window goes, the main window comes forward and
/// is told which item to show.
pub fn open_item(app: &AppHandle, id: &str) {
    if let Some(quick) = app.get_webview_window(LABEL) {
        let _ = quick.hide();
    }
    window::show(app);
    crate::events::quick_open(app, id);
}

/// Centred across the work area of the monitor under the pointer, a third of
/// the way down, where a search field is looked for. Sized from the logical
/// size on that monitor's scale, since the window may be coming from another.
fn place(app: &AppHandle, quick: &WebviewWindow) {
    let monitor = app
        .cursor_position()
        .ok()
        .and_then(|at| app.monitor_from_point(at.x, at.y).ok().flatten())
        .or_else(|| app.primary_monitor().ok().flatten());
    let Some(monitor) = monitor else {
        return;
    };
    let scale = monitor.scale_factor();
    let area = monitor.work_area();
    let (width, height) = ((WIDTH * scale) as i32, (HEIGHT * scale) as i32);
    let x = area.position.x + (area.size.width as i32 - width) / 2;
    let y = area.position.y + (area.size.height as i32 - height) / 3;
    let _ = quick.set_position(PhysicalPosition::new(x, y));
}

/// Register the shortcut as the settings hold it now, in place of whatever
/// was registered before. Read here, one caller at a time, as the screenshot
/// setting is (`window::apply_screenshot_setting`). A refusal is recorded for
/// Settings and logged; it never stops anything else.
pub fn apply_shortcut(app: &AppHandle) {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let wanted = settings::current(app).quick_access;
    let shortcuts = app.global_shortcut();
    if let Err(e) = shortcuts.unregister_all() {
        log::warn!("the quick window's previous shortcut was not let go: {e}");
    }
    let registration = registration(&wanted, |shortcut| shortcuts.register(shortcut));
    if registration == Registration::Refused {
        log::warn!(
            "the quick window's shortcut {:?} was refused",
            wanted.shortcut
        );
    }
    *app.state::<QuickState>().registration.lock().unwrap() = registration;
}

pub fn status(app: &AppHandle) -> ShortcutStatus {
    ShortcutStatus {
        registration: *app.state::<QuickState>().registration.lock().unwrap(),
        wayland: wayland(),
    }
}

/// An accelerator as Settings writes it (`CmdOrCtrl+Shift+Space`).
fn parse(accelerator: &str) -> Option<Shortcut> {
    accelerator.parse().ok()
}

/// What applying `wanted` comes to, `register` being the OS's answer.
fn registration<E>(
    wanted: &QuickAccessSettings,
    register: impl FnOnce(Shortcut) -> Result<(), E>,
) -> Registration {
    if !wanted.enabled {
        return Registration::Off;
    }
    match parse(&wanted.shortcut) {
        Some(shortcut) if register(shortcut).is_ok() => Registration::On,
        _ => Registration::Refused,
    }
}

fn wayland() -> bool {
    cfg!(target_os = "linux")
        && (std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var("XDG_SESSION_TYPE").is_ok_and(|kind| kind == "wayland"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tauri_plugin_global_shortcut::{Code, Modifiers};

    fn wanted(enabled: bool, shortcut: &str) -> QuickAccessSettings {
        QuickAccessSettings {
            enabled,
            shortcut: shortcut.into(),
        }
    }

    #[test]
    fn the_default_shortcut_is_the_command_or_control_shift_space_chord() {
        let shortcut = parse(settings::DEFAULT_QUICK_SHORTCUT).expect("the default parses");
        let primary = if cfg!(target_os = "macos") {
            Modifiers::SUPER
        } else {
            Modifiers::CONTROL
        };
        assert_eq!(
            shortcut,
            Shortcut::new(Some(primary | Modifiers::SHIFT), Code::Space)
        );
    }

    // What the recorder in Settings writes: modifiers first, one key last.
    #[test]
    fn a_recorded_shortcut_parses_and_junk_does_not() {
        assert!(parse("Alt+Shift+KeyK").is_some());
        assert!(parse("Control+Alt+Digit1").is_some());
        assert!(parse("").is_none());
        assert!(parse("Shift+").is_none());
        assert!(parse("Ctrl+Nonsense").is_none());
    }

    #[test]
    fn a_shortcut_turned_off_is_never_offered_to_the_os() {
        let mut asked = false;
        let off = registration(&wanted(false, "CmdOrCtrl+Shift+Space"), |_| {
            asked = true;
            Ok::<_, ()>(())
        });
        assert_eq!(off, Registration::Off);
        assert!(!asked);
    }

    #[test]
    fn a_shortcut_the_os_takes_is_on() {
        let on = registration(&wanted(true, "CmdOrCtrl+Shift+Space"), |_| Ok::<_, ()>(()));
        assert_eq!(on, Registration::On);
    }

    // Another app holding the chord: the OS says no, and that is all it is.
    #[test]
    fn a_shortcut_the_os_refuses_is_reported_refused() {
        let refused = registration(&wanted(true, "CmdOrCtrl+Shift+Space"), |_| {
            Err("HotKey already registered")
        });
        assert_eq!(refused, Registration::Refused);
    }

    // A hand-edited file: nothing is registered, and the row says so.
    #[test]
    fn a_shortcut_that_does_not_parse_is_refused_without_asking_the_os() {
        let mut asked = false;
        let refused = registration(&wanted(true, "Ctrl+Nonsense"), |_| {
            asked = true;
            Ok::<_, ()>(())
        });
        assert_eq!(refused, Registration::Refused);
        assert!(!asked);
    }

    #[test]
    fn the_status_reads_camel_case() {
        let json = serde_json::to_string(&ShortcutStatus {
            registration: Registration::Refused,
            wayland: false,
        })
        .unwrap();
        assert_eq!(json, r#"{"registration":"refused","wayland":false}"#);
    }
}
