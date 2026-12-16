//! User preferences, owned here rather than in the webview.
//!
//! These used to be a handful of localStorage keys, which meant the backend and
//! the frontend disagreed about half of them: Rust enforced the auto-lock but
//! booted with its own default and waited for the frontend to push the stored
//! one. One file in the app data dir, one struct, one command to patch it.
//!
//! Nothing here is secret — it is what the UI looks like and how long a copied
//! value lingers — so it sits beside the KDF and lockout sidecars in plaintext
//! and is readable while the vault is locked.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Mutex;
use tauri::{AppHandle, Manager};

use crate::error::{Error, Result};
use crate::storage;

pub const DEFAULT_AUTOLOCK_SECS: u64 = 60;
/// A day. The row offers far less, but `set_settings` is reachable from the
/// frontend (and `settings.json` is a file on disk), and a timeout measured in
/// years is indistinguishable from "never" — which is not a setting a password
/// manager should be talked into.
pub const MAX_AUTOLOCK_SECS: u64 = 24 * 60 * 60;
/// An hour. Same reasoning as the auto-lock bound, plus a hard one: the value
/// becomes a `Duration` added to an `Instant` in the clipboard timer, and that
/// addition panics on overflow. Clamped here, at the one place the number
/// enters the app.
pub const MAX_CLIPBOARD_MS: u64 = 60 * 60 * 1000;
/// How often biometric unlock gives way to the master password, in days
/// (`auth::password_due`): the three the row offers, and the one a fresh
/// install starts on.
pub const REENTRY_DAYS: [u32; 3] = [7, 14, 30];
pub const DEFAULT_REENTRY_DAYS: u32 = 14;

/// The seed values for every new password, shared by Settings › Security and
/// the ⌘G dialog: the four character classes, the length, and the look-alike
/// filter. `exclude` has no control of its own yet; it is carried so a future
/// one inherits what is already stored. A file written before `lowercase`
/// existed reads it as on, which is what the generator always drew from.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct GeneratorDefaults {
    pub length: u32,
    pub numbers: bool,
    pub symbols: bool,
    pub uppercase: bool,
    pub lowercase: bool,
    pub exclude: String,
    pub exclude_similar_characters: bool,
}

impl Default for GeneratorDefaults {
    fn default() -> Self {
        Self {
            length: 20,
            numbers: true,
            symbols: true,
            uppercase: true,
            lowercase: true,
            exclude: String::new(),
            exclude_similar_characters: false,
        }
    }
}

/// The dialog's default for "allow for N days", and the most it accepts. The
/// broker's `policy::defaults` says the same numbers (`DEFAULT_STANDING_DAYS`,
/// `MAX_STANDING_DAYS`, which is what its `settle` clamps a standing answer
/// to); spelled out here because the broker crate is desktop-only and these
/// settings load on every platform. A test holds the two pairs together.
pub const DEFAULT_STANDING_DAYS: u32 = 7;
pub const MAX_STANDING_DAYS: u32 = 90;

/// Agent and sidecar connections, and grants for browser fills in agent
/// mode. Off by default, as is agent access on each lockbox.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct AgentsSettings {
    pub enabled: bool,
    /// What the grant dialog's "for N days" starts at.
    pub default_standing_days: u32,
}

impl Default for AgentsSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            default_standing_days: DEFAULT_STANDING_DAYS,
        }
    }
}

/// The SSH agent (`ssh_agent`): whether it listens, on its own socket in the
/// data directory. Off by default, and independent of the Agents switch and
/// of each lockbox's agent access: every signature is still a grant.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SshAgentSettings {
    pub enabled: bool,
}

/// The browser and agent switches share a settings group, not a permission.
/// `enabled` allows extensions and writes the native messaging manifests
/// a browser finds the app by. Which extensions may talk to it is
/// not a preference: that list lives inside each vault (`browser::clients`).
///
/// `keepassxc_compat` also registers under KeePassXC's host name, for the
/// stock KeePassXC-Browser extension (`browser::manifest::KEEPASSXC`). On by
/// default while the Rowel extension is not in the stores yet. The SSH
/// agent's switch is kept beside these, since Settings shows it in the same
/// section.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct BrowserSettings {
    pub enabled: bool,
    pub keepassxc_compat: bool,
    pub agents: AgentsSettings,
    pub ssh_agent: SshAgentSettings,
}

#[cfg(desktop)]
impl BrowserSettings {
    pub fn client_access(&self) -> rowel_broker::actions::ClientAccess {
        rowel_broker::actions::ClientAccess {
            extensions: self.enabled,
            agents: self.agents.enabled,
        }
    }
}

impl Default for BrowserSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            keepassxc_compat: true,
            agents: AgentsSettings::default(),
            ssh_agent: SshAgentSettings::default(),
        }
    }
}

/// Desktop: back the open lockbox up into a folder by itself (`crate::backup`).
/// Off by default. Written by Rust alone (`set_auto_backup`): a `set_settings`
/// patch that names it is refused ([`RUST_ONLY`]), so the folder is only ever
/// one the OS dialog answered with, never a path the webview made up.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct AutoBackupSettings {
    pub enabled: bool,
    /// The folder chosen for them; `None` is the default one
    /// (`backup::default_folder`).
    pub folder: Option<std::path::PathBuf>,
}

/// Every preference the app has, with the defaults a fresh install starts from.
///
/// The enum-ish fields are plain strings: the frontend's union types narrow
/// them, and a value from a hand-edited file that no branch matches falls
/// through to the same arm the default does. The two timeouts are the fields
/// normalised here (`normalize`): they are enforced by Rust, so the value the
/// file holds and the frontend shows has to be the one the timers run.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub autolock_secs: u64,
    /// "Follow the OS" instead of `autolock_secs`, which stays as the fallback.
    pub autolock_follows_os: bool,
    pub clipboard_timeout_ms: u64,
    pub date_format: String,
    pub sort: String,
    pub theme: String,
    /// The accent colour, by name (`theme/index.ts` on the frontend holds the
    /// list and narrows an unknown one back to the default).
    pub accent: String,
    /// An explicit language choice. `None` means "follow the OS", which is what
    /// a fresh install does — see `locale::resolve_preferred`.
    pub locale: Option<String>,
    pub breach_check: bool,
    /// Desktop: send the window away once a copy lands, so focus goes back to
    /// the app the value is for. Off by default; read by the frontend, which
    /// calls `hide_window` (see `services/copy.ts`).
    pub hide_on_copy: bool,
    /// Desktop: download and stage a new version as soon as a check finds
    /// one. On by default. Off, a check only reports the version and nothing
    /// is downloaded until the user asks for it. Read by the frontend, which
    /// drives the updater (`api/autoUpdate.ts`).
    pub auto_update: bool,
    /// macOS and Windows: let screenshots, recordings and screen sharing
    /// capture the window. Off by default, which asks the system to leave
    /// the window out of them (`window::content_protected`).
    pub allow_screenshots: bool,
    /// Fetch the images that come from outside the device: each saved
    /// website's icon from that site, and a passport's emblem from the app's
    /// website. On by default. Off, neither request is made and only what the
    /// lockbox already caches is shown (`favicon::may_fetch`, which every such
    /// request is asked against).
    pub fetch_icons: bool,
    pub generator: GeneratorDefaults,
    pub browser: BrowserSettings,
    /// Desktop: the keyboard shortcuts moved off their default key, by action,
    /// to a `KeyboardEvent.code` (`"KeyJ"`). Opaque here: the frontend owns the
    /// actions and their defaults (`lib/shortcuts.ts`) and drops what it does
    /// not recognise on the way in.
    pub shortcuts: BTreeMap<String, String>,
    /// Days after the master password was last typed that biometric unlock
    /// refuses and asks for it instead (`auth::password_due`). When it was
    /// last typed is not a preference and is not kept here
    /// (`storage::PASSWORD_PROVED_FILE`).
    pub password_reentry_days: u32,
    /// Desktop: the folders Health checks for `.env` files (`plaintext`), as
    /// absolute paths. Only ever written by Rust (`set_scan_folders`), after
    /// the user picked a folder in the system's own dialog: `set` refuses a
    /// patch that names them, so the webview cannot point a check anywhere.
    pub scan_folders: Vec<String>,
    pub auto_backup: AutoBackupSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            autolock_secs: DEFAULT_AUTOLOCK_SECS,
            autolock_follows_os: false,
            clipboard_timeout_ms: 30_000,
            date_format: "MM/DD/YYYY".into(),
            sort: "recent".into(),
            theme: "light".into(),
            accent: "ink".into(),
            locale: None,
            breach_check: false,
            hide_on_copy: false,
            auto_update: true,
            allow_screenshots: false,
            fetch_icons: true,
            generator: GeneratorDefaults::default(),
            browser: BrowserSettings::default(),
            shortcuts: BTreeMap::new(),
            password_reentry_days: DEFAULT_REENTRY_DAYS,
            scan_folders: Vec::new(),
            auto_backup: AutoBackupSettings::default(),
        }
    }
}

impl Settings {
    /// Put the durable value where the timer will run it: a zero — the one
    /// value the type allows that means nothing — goes back to the default,
    /// and anything past a day is a day. Applied on every read and write, so
    /// what the file holds, what the frontend shows and what `autolock` arms
    /// are the same number.
    fn normalize(mut self) -> Self {
        self.autolock_secs = match self.autolock_secs {
            0 => DEFAULT_AUTOLOCK_SECS,
            secs => secs.min(MAX_AUTOLOCK_SECS),
        };
        // A zero is the frontend's "never clear" (`services/copy.ts` sends no
        // delay at all for it), so it is left alone; every other value is
        // capped, because it is armed as a real timer.
        self.clipboard_timeout_ms = self.clipboard_timeout_ms.min(MAX_CLIPBOARD_MS);
        // A standing rule's length ends up as a rule's own expiry: a zero or
        // a decade from a hand-edited file is not a choice the dialog offers.
        self.browser.agents.default_standing_days = self
            .browser
            .agents
            .default_standing_days
            .clamp(1, MAX_STANDING_DAYS);
        // Enforced by Rust like the auto-lock. Only what the row offers: a
        // hand-edited zero would refuse every biometric unlock and a year
        // would be "never", and anything else is the default.
        if !REENTRY_DAYS.contains(&self.password_reentry_days) {
            self.password_reentry_days = DEFAULT_REENTRY_DAYS;
        }
        self
    }
}

/// The current settings, so a read is a lock rather than a file open. Written
/// through `set`, which holds the lock across the merge, the file write and the
/// swap — two writes landing together must each see the other's keys.
#[derive(Default)]
pub struct SettingsState(Mutex<Settings>);

/// Read `settings.json`, falling back to the defaults for a missing or unusable
/// file. Never fails: a preferences file is not worth refusing to start over.
pub fn load(app: &AppHandle) -> Settings {
    let Ok(path) = storage::settings_path(app) else {
        return Settings::default();
    };
    let Ok(json) = std::fs::read_to_string(path) else {
        return Settings::default();
    };
    serde_json::from_str::<Settings>(&json)
        .unwrap_or_else(|error| {
            log::warn!("settings.json is not readable, using defaults: {error}");
            Settings::default()
        })
        .normalize()
}

/// The settings as they stand, out of managed state.
pub fn current(app: &AppHandle) -> Settings {
    app.state::<SettingsState>().0.lock().unwrap().clone()
}

/// Seed managed state from disk. Called once at startup, before anything reads.
pub fn hydrate(app: &AppHandle, settings: Settings) {
    *app.state::<SettingsState>().0.lock().unwrap() = settings;
}

/// Read the file into managed state and put the stored auto-lock in force.
///
/// Runs at startup — the auto-lock is enforced here, so the timeout the user
/// picked has to be armed before a session can exist rather than waiting for
/// the frontend to push it — and again after an E2E reset has taken the file
/// away, which would otherwise leave the previous spec's preferences in memory.
pub fn boot(app: &AppHandle) {
    let stored = load(app);
    crate::autolock::set_timeout(app, stored.autolock_secs, stored.autolock_follows_os);
    hydrate(app, stored);
}

/// Apply `patch` over the current settings, persist the result and hand it back.
///
/// The patch is a partial object keyed the way the struct serializes, so the
/// merge is a top-level key overwrite on the JSON form. `generator` is replaced
/// whole — the frontend sends the group it edited, not a single knob.
///
/// One transaction under the lock: a slider drag lands several of these at
/// once, and merging each from its own stale snapshot would let the last write
/// drop the keys the others carried. A failed write leaves the state as it was.
///
/// The auto-lock's value is stored here too, still under the lock, so the
/// timer always runs the value the file ends up holding: two overlapping
/// changes persist in one order and would otherwise be allowed to arm in the
/// other. The re-arm itself comes after the lock is let go — it reads the
/// session, and nothing may take the session's lock under this one (see
/// `agents::change_access`). The tray menu — the one piece of UI i18next
/// cannot reach, so Rust has to be told the language changed — is relabelled
/// after the lock as well, because a menu item's text is set on the main
/// thread.
///
/// The Agents switch lives in the `browser` group, and `merge` overwrites
/// top-level keys whole, so a patch naming `browser` is the only kind that
/// can change it — whichever command sent it. Such a patch is written inside
/// `agents::change_access`'s section, under the session and agents locks,
/// where the switch the session holds follows the file in the same breath
/// and the change is acted on; every other patch is written as it always
/// was. The SSH agent's switch is in the same group and is acted on the same
/// way: a change of it moves the epoch, so the SSH agent's ask up on screen
/// settles as a no.
///
/// A patch naming a setting only Rust writes is refused ([`RUST_ONLY`]).
pub fn set(app: &AppHandle, patch: &Value) -> Result<Settings> {
    refuse_rust_only(patch)?;
    #[cfg(desktop)]
    let written = if patch.get("browser").is_some() {
        crate::agents::change_access(app, "switch", |access| {
            let written = write(app, patch)?;
            if let Some(access) = access {
                access.enabled = written.settings.browser.agents.enabled;
                access.ssh = written.settings.browser.ssh_agent.enabled;
            }
            let changed = written.agents_changed || written.ssh_agent_changed;
            Ok((written, changed))
        })?
    } else {
        write(app, patch)?
    };
    #[cfg(not(desktop))]
    let written = write(app, patch)?;
    // A group patch may change either switch, even when it did not come
    // through the dedicated commands. Never bind or register under the
    // session, agents or settings locks.
    #[cfg(desktop)]
    if patch.get("browser").is_some() {
        crate::browser::server::reconcile(app);
    }
    if written.autolock_changed {
        crate::autolock::touch(app);
    }
    // The tray is a menu, and setting a menu item's text reaches the main
    // thread. That must never happen under the session lock (a `browser`
    // patch is written under it, see above), so the relabel waits until every
    // lock is let go. The value it is handed is the one this write persisted;
    // two overlapping language changes may relabel in the other order, and
    // the next change or the next launch (`tray::create` reads the same
    // setting) puts the label right again.
    #[cfg(desktop)]
    if written.locale_changed {
        crate::tray::relabel(app, written.settings.locale.as_deref());
    }
    // The window's capture exclusion is also set on the main thread, so it
    // waits for the locks too. It is not handed this write's value: it reads
    // the setting as it stands when its turn comes, so the window ends on
    // what was stored last whichever of two changes gets there first.
    if written.screenshots_changed {
        crate::window::apply_screenshot_setting(app);
    }
    Ok(written.settings)
}

/// The settings only Rust writes, each through a writer of its own and only
/// with a folder the user picked in the system's dialog: the folders Health
/// checks (`set_scan_folders`) and the automatic backups
/// (`set_auto_backup`). A patch from the webview may name neither, so it can
/// point a check or a backup nowhere.
const RUST_ONLY: [&str; 2] = ["scanFolders", "autoBackup"];

fn refuse_rust_only(patch: &Value) -> Result<()> {
    match RUST_ONLY.iter().find(|key| patch.get(**key).is_some()) {
        Some(key) => Err(Error::Unsupported(format!(
            "{key} is not set by a patch: its folders are picked in the system's dialog"
        ))),
        None => Ok(()),
    }
}

/// Replace the folders Health checks for `.env` files with `folders`, and
/// hand back the settings as they now stand. The one writer of the list: its
/// callers add only a folder the user picked in the system's dialog.
#[cfg(desktop)]
pub fn set_scan_folders(app: &AppHandle, folders: Vec<String>) -> Result<Settings> {
    Ok(write(app, &serde_json::json!({ "scanFolders": folders }))?.settings)
}

/// What one write of the settings came to: the settings as they now stand,
/// and which of the values that are acted on changed.
struct Written {
    settings: Settings,
    autolock_changed: bool,
    #[cfg_attr(not(desktop), allow(dead_code))]
    locale_changed: bool,
    #[cfg_attr(not(desktop), allow(dead_code))]
    agents_changed: bool,
    #[cfg_attr(not(desktop), allow(dead_code))]
    ssh_agent_changed: bool,
    screenshots_changed: bool,
}

/// `set`'s transaction under the settings lock: merge, write, remember.
fn write(app: &AppHandle, patch: &Value) -> Result<Written> {
    let state = app.state::<SettingsState>();
    let mut guard = state.0.lock().unwrap();
    let merged = merge(&guard, patch)?;
    storage::write_settings(app, &serde_json::to_string_pretty(&merged)?)?;
    let autolock_changed = merged.autolock_secs != guard.autolock_secs
        || merged.autolock_follows_os != guard.autolock_follows_os;
    if autolock_changed {
        crate::autolock::store_timeout(app, merged.autolock_secs, merged.autolock_follows_os);
    }
    let locale_changed = merged.locale != guard.locale;
    let agents_changed = merged.browser.agents.enabled != guard.browser.agents.enabled;
    let ssh_agent_changed = merged.browser.ssh_agent.enabled != guard.browser.ssh_agent.enabled;
    let screenshots_changed = merged.allow_screenshots != guard.allow_screenshots;
    *guard = merged.clone();
    Ok(Written {
        settings: merged,
        autolock_changed,
        locale_changed,
        agents_changed,
        ssh_agent_changed,
        screenshots_changed,
    })
}

fn merge(base: &Settings, patch: &Value) -> Result<Settings> {
    let mut json = serde_json::to_value(base)?;
    if let (Some(target), Some(fields)) = (json.as_object_mut(), patch.as_object()) {
        for (key, value) in fields {
            target.insert(key.clone(), value.clone());
        }
    }
    Ok(serde_json::from_value::<Settings>(json)?.normalize())
}

/// Change the automatic backup settings, the one way they are written: under
/// the settings lock, as `set`'s writes are, and persisted before the swap.
/// Desktop only, as the backups and their commands are.
#[cfg(desktop)]
pub fn set_auto_backup(
    app: &AppHandle,
    change: impl FnOnce(&mut AutoBackupSettings),
) -> Result<AutoBackupSettings> {
    let state = app.state::<SettingsState>();
    let mut guard = state.0.lock().unwrap();
    let mut next = guard.clone();
    change(&mut next.auto_backup);
    storage::write_settings(app, &serde_json::to_string_pretty(&next)?)?;
    *guard = next;
    Ok(guard.auto_backup.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The standing-days bounds are spelled out above for the platforms that
    // do not link the broker; where it is linked, they are the broker's.
    #[cfg(desktop)]
    #[test]
    fn the_standing_days_bounds_are_the_brokers() {
        use rowel_broker::policy::defaults;
        assert_eq!(DEFAULT_STANDING_DAYS, defaults::DEFAULT_STANDING_DAYS);
        assert_eq!(MAX_STANDING_DAYS, defaults::MAX_STANDING_DAYS);
    }

    #[cfg(desktop)]
    #[test]
    fn persisted_switches_are_independent_on_launch() {
        for (extensions, agents) in [(false, false), (true, false), (false, true), (true, true)] {
            let stored: Settings = serde_json::from_value(serde_json::json!({
                "browser": { "enabled": extensions, "agents": { "enabled": agents } }
            }))
            .unwrap();
            let access = stored.browser.client_access();
            assert_eq!(access.extensions, extensions);
            assert_eq!(access.agents, agents);
            assert_eq!(access.listening(), extensions || agents);
        }
    }

    #[test]
    fn defaults_match_what_a_fresh_install_shows() {
        let settings = Settings::default();
        assert_eq!(settings.autolock_secs, 60);
        assert_eq!(settings.clipboard_timeout_ms, 30_000);
        assert_eq!(settings.date_format, "MM/DD/YYYY");
        assert_eq!(settings.sort, "recent");
        assert_eq!(settings.theme, "light");
        assert_eq!(settings.accent, "ink");
        assert_eq!(settings.locale, None);
        assert!(!settings.breach_check);
        assert!(!settings.hide_on_copy);
        assert!(settings.auto_update);
        assert!(!settings.allow_screenshots);
        assert_eq!(settings.generator, GeneratorDefaults::default());
        assert_eq!(settings.generator.length, 20);
        assert!(!settings.browser.enabled);
        assert!(settings.browser.keepassxc_compat);
        assert_eq!(settings.password_reentry_days, 14);
        assert!(settings.scan_folders.is_empty());
        assert_eq!(settings.auto_backup, AutoBackupSettings::default());
        assert!(!settings.auto_backup.enabled);
    }

    // The folders a check walks and the one backups go to are the user's
    // picks: a patch from the webview may name neither, and any other patch
    // leaves them as they are.
    #[test]
    fn what_only_rust_writes_is_not_patched() {
        for patch in [
            serde_json::json!({ "scanFolders": ["/"] }),
            serde_json::json!({ "autoBackup": { "enabled": true, "folder": "/tmp/elsewhere" } }),
            serde_json::json!({ "theme": "dark", "autoBackup": { "enabled": true } }),
        ] {
            assert!(matches!(
                refuse_rust_only(&patch),
                Err(Error::Unsupported(_))
            ));
        }
        assert!(refuse_rust_only(&serde_json::json!({ "theme": "dark" })).is_ok());

        let stored: Settings = serde_json::from_str(
            r#"{"scanFolders":["/code"],"autoBackup":{"enabled":true,"folder":"/backups"}}"#,
        )
        .unwrap();
        let later = merge(&stored, &serde_json::json!({ "theme": "dark" })).unwrap();
        assert_eq!(later.scan_folders, ["/code"]);
        assert_eq!(later.auto_backup, stored.auto_backup);
        assert!(later.auto_backup.enabled);
    }

    // A file from before the compatibility setting existed keeps the stock
    // extension working: the missing key reads as on.
    #[test]
    fn an_older_browser_group_reads_keepassxc_compat_as_on() {
        let stored: Settings = serde_json::from_str(r#"{"browser":{"enabled":true}}"#).unwrap();
        assert!(stored.browser.enabled);
        assert!(stored.browser.keepassxc_compat);

        let json = serde_json::to_string(&Settings::default()).unwrap();
        assert!(json.contains("\"keepassxcCompat\":true"));
    }

    // A file from before agents existed reads them as off, with the dialog's
    // default length — nothing an older install did changes on the wire.
    #[test]
    fn an_older_browser_group_reads_agents_as_off() {
        let stored: Settings = serde_json::from_str(r#"{"browser":{"enabled":true}}"#).unwrap();
        assert!(!stored.browser.agents.enabled);
        assert_eq!(
            stored.browser.agents.default_standing_days,
            DEFAULT_STANDING_DAYS
        );

        let merged = merge(
            &stored,
            &serde_json::json!({ "browser": { "enabled": true, "agents": { "enabled": true } } }),
        )
        .unwrap();
        assert!(merged.browser.agents.enabled);
        assert!(merged.browser.enabled);
        assert_eq!(merged.browser.agents.default_standing_days, 7);
    }

    // A file from before the SSH agent existed reads it as off, and turning
    // it on leaves the rest of the group as it was.
    #[test]
    fn an_older_browser_group_reads_the_ssh_agent_as_off() {
        let stored: Settings =
            serde_json::from_str(r#"{"browser":{"enabled":true,"agents":{"enabled":true}}}"#)
                .unwrap();
        assert!(!stored.browser.ssh_agent.enabled);

        let mut group = stored.browser.clone();
        group.ssh_agent.enabled = true;
        let merged = merge(&stored, &serde_json::json!({ "browser": group })).unwrap();
        assert!(merged.browser.ssh_agent.enabled);
        assert!(merged.browser.agents.enabled);
        assert!(serde_json::to_string(&merged)
            .unwrap()
            .contains(r#""sshAgent":{"enabled":true}"#));
    }

    // The dialog offers 1 to 90 days; a file saying otherwise is brought back
    // into that range rather than writing a rule that never ends.
    #[test]
    fn the_standing_days_are_normalised_on_the_way_in() {
        let zero: Settings =
            serde_json::from_str(r#"{"browser":{"agents":{"defaultStandingDays":0}}}"#).unwrap();
        assert_eq!(zero.normalize().browser.agents.default_standing_days, 1);
        let years = merge(
            &Settings::default(),
            &serde_json::json!({ "browser": { "agents": { "defaultStandingDays": 4000 } } }),
        )
        .unwrap();
        assert_eq!(
            years.browser.agents.default_standing_days,
            MAX_STANDING_DAYS
        );
    }

    // A file from before the setting existed keeps Rowel in front after a copy,
    // which is all it ever did.
    #[test]
    fn an_older_file_reads_hide_on_copy_as_off() {
        let stored: Settings = serde_json::from_str(r#"{"breachCheck":true}"#).unwrap();
        assert!(!stored.hide_on_copy);

        let merged = merge(&stored, &serde_json::json!({ "hideOnCopy": true })).unwrap();
        assert!(merged.hide_on_copy);
        assert!(merged.breach_check);
    }

    // A file from before the setting existed keeps the window out of
    // captures, the default; allowing them survives a later, unrelated patch.
    #[test]
    fn an_older_file_reads_allow_screenshots_as_off() {
        assert!(!Settings::default().allow_screenshots);
        let stored: Settings = serde_json::from_str(r#"{"breachCheck":true}"#).unwrap();
        assert!(!stored.allow_screenshots);

        let allowed = merge(&stored, &serde_json::json!({ "allowScreenshots": true })).unwrap();
        assert!(allowed.allow_screenshots);
        let later = merge(&allowed, &serde_json::json!({ "theme": "dark" })).unwrap();
        assert!(later.allow_screenshots);
        let json = serde_json::to_string(&later).unwrap();
        assert!(json.contains("\"allowScreenshots\":true"));
        assert_eq!(serde_json::from_str::<Settings>(&json).unwrap(), later);
    }

    // A file from before the setting existed keeps updating itself, which is
    // all it ever did; turning it off survives a later, unrelated patch.
    #[test]
    fn an_older_file_reads_auto_update_as_on() {
        let stored: Settings = serde_json::from_str(r#"{"breachCheck":true}"#).unwrap();
        assert!(stored.auto_update);

        let off = merge(&stored, &serde_json::json!({ "autoUpdate": false })).unwrap();
        assert!(!off.auto_update);
        let later = merge(&off, &serde_json::json!({ "theme": "dark" })).unwrap();
        assert!(!later.auto_update);
    }

    // A file from before the setting existed keeps fetching icons, which is
    // all it ever did; turning it off survives a later, unrelated patch.
    #[test]
    fn an_older_file_reads_fetch_icons_as_on() {
        let stored: Settings = serde_json::from_str(r#"{"breachCheck":true}"#).unwrap();
        assert!(stored.fetch_icons);

        let off = merge(&stored, &serde_json::json!({ "fetchIcons": false })).unwrap();
        assert!(!off.fetch_icons);
        let later = merge(&off, &serde_json::json!({ "theme": "dark" })).unwrap();
        assert!(!later.fetch_icons);
    }

    #[test]
    fn round_trips_through_camel_case_json() {
        let settings = Settings {
            locale: Some("de-DE".into()),
            breach_check: true,
            ..Settings::default()
        };
        let json = serde_json::to_string(&settings).unwrap();
        assert!(json.contains("\"clipboardTimeoutMs\""));
        assert!(json.contains("\"excludeSimilarCharacters\""));
        assert_eq!(serde_json::from_str::<Settings>(&json).unwrap(), settings);
    }

    #[test]
    fn a_partial_or_junk_file_degrades_to_the_defaults() {
        // `#[serde(default)]` on the struct: a file written by an older build
        // keeps whatever it does carry and fills the rest in.
        let partial: Settings = serde_json::from_str(r#"{"theme":"dark"}"#).unwrap();
        assert_eq!(partial.theme, "dark");
        assert_eq!(partial.autolock_secs, 60);

        assert!(serde_json::from_str::<Settings>("{").is_err());
    }

    #[test]
    fn a_patch_overwrites_only_the_keys_it_names() {
        let base = Settings::default();
        let merged = merge(
            &base,
            &serde_json::json!({ "autolockSecs": 900, "locale": "fr-FR" }),
        )
        .unwrap();

        assert_eq!(merged.autolock_secs, 900);
        assert_eq!(merged.locale, Some("fr-FR".into()));
        assert_eq!(merged.clipboard_timeout_ms, base.clipboard_timeout_ms);
        assert_eq!(merged.generator, base.generator);
    }

    #[test]
    fn a_generator_patch_replaces_the_group() {
        let merged = merge(
            &Settings::default(),
            &serde_json::json!({
                "generator": {
                    "length": 32,
                    "numbers": true,
                    "symbols": false,
                    "uppercase": true,
                    "exclude": "",
                    "excludeSimilarCharacters": true
                }
            }),
        )
        .unwrap();

        assert_eq!(merged.generator.length, 32);
        assert!(!merged.generator.symbols);
        assert!(merged.generator.exclude_similar_characters);
    }

    #[test]
    fn a_shortcuts_patch_replaces_the_map() {
        let moved = merge(
            &Settings::default(),
            &serde_json::json!({ "shortcuts": { "lock": "KeyJ" } }),
        )
        .unwrap();
        assert_eq!(
            moved.shortcuts.get("lock").map(String::as_str),
            Some("KeyJ")
        );

        let json = serde_json::to_string(&moved).unwrap();
        assert_eq!(serde_json::from_str::<Settings>(&json).unwrap(), moved);

        // The frontend sends the whole map, so restoring the defaults is an
        // empty one.
        let reset = merge(&moved, &serde_json::json!({ "shortcuts": {} })).unwrap();
        assert!(reset.shortcuts.is_empty());
    }

    #[test]
    fn clearing_the_locale_goes_back_to_following_the_os() {
        let pinned = Settings {
            locale: Some("uk-UA".into()),
            ..Settings::default()
        };
        let merged = merge(&pinned, &serde_json::json!({ "locale": null })).unwrap();
        assert_eq!(merged.locale, None);
    }

    // The value handed out is the value the timer runs, so a hand-edited file
    // cannot show one timeout and enforce another.
    #[test]
    fn the_auto_lock_is_normalised_on_the_way_in() {
        let zero = merge(
            &Settings::default(),
            &serde_json::json!({ "autolockSecs": 0 }),
        )
        .unwrap();
        assert_eq!(zero.autolock_secs, DEFAULT_AUTOLOCK_SECS);

        let week = merge(
            &Settings::default(),
            &serde_json::json!({ "autolockSecs": 7 * 24 * 60 * 60 }),
        )
        .unwrap();
        assert_eq!(week.autolock_secs, MAX_AUTOLOCK_SECS);

        let stored: Settings = serde_json::from_str(r#"{"autolockSecs":0}"#).unwrap();
        assert_eq!(stored.normalize().autolock_secs, DEFAULT_AUTOLOCK_SECS);
    }

    #[test]
    fn following_the_os_keeps_the_timeout_beside_it() {
        assert!(!Settings::default().autolock_follows_os);
        let older: Settings = serde_json::from_str(r#"{"autolockSecs":900}"#).unwrap();
        assert!(!older.autolock_follows_os);

        let following = merge(&older, &serde_json::json!({ "autolockFollowsOs": true })).unwrap();
        assert!(following.autolock_follows_os);
        assert_eq!(following.autolock_secs, 900);
    }

    // A file from before the rule existed asks every two weeks.
    #[test]
    fn an_older_file_reads_the_reentry_interval_as_two_weeks() {
        let stored: Settings = serde_json::from_str(r#"{"breachCheck":true}"#).unwrap();
        assert_eq!(stored.password_reentry_days, DEFAULT_REENTRY_DAYS);
    }

    // The interval is enforced by Rust, so a hand-edited file can neither
    // refuse every biometric unlock nor stretch the interval into "never":
    // what the row offers stands, and anything else is the default.
    #[test]
    fn the_reentry_interval_is_one_the_row_offers() {
        let days = |value: serde_json::Value| {
            merge(
                &Settings::default(),
                &serde_json::json!({ "passwordReentryDays": value }),
            )
            .unwrap()
            .password_reentry_days
        };
        for offered in REENTRY_DAYS {
            assert_eq!(days(offered.into()), offered);
        }
        for other in [0, 1, 21, 31, 365, u32::MAX] {
            assert_eq!(days(other.into()), DEFAULT_REENTRY_DAYS, "{other}");
        }
    }

    // When the master password was last typed is Rust's record, not a
    // setting: a patch from the webview that names it changes nothing, and
    // the settings handed out never carry it.
    #[test]
    fn the_proof_record_is_not_a_setting() {
        let merged = merge(
            &Settings::default(),
            &serde_json::json!({ "passwordProvedMs": 9_999_999_999_999_i64 }),
        )
        .unwrap();
        assert_eq!(merged, Settings::default());
        assert!(!serde_json::to_string(&merged)
            .unwrap()
            .contains("passwordProved"));
    }

    // The clipboard delay is armed as a `Duration` on an `Instant`, which
    // panics if it overflows; a hand-edited file must not be able to reach it.
    #[test]
    fn the_clipboard_timeout_is_normalised_on_the_way_in() {
        let huge = merge(
            &Settings::default(),
            &serde_json::json!({ "clipboardTimeoutMs": u64::MAX }),
        )
        .unwrap();
        assert_eq!(huge.clipboard_timeout_ms, MAX_CLIPBOARD_MS);

        // Zero is "never clear", not a timeout to cap or replace.
        let never: Settings = serde_json::from_str(r#"{"clipboardTimeoutMs":0}"#).unwrap();
        assert_eq!(never.normalize().clipboard_timeout_ms, 0);
    }
}
