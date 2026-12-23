// The vault core, in its own crate so the iOS AutoFill extension can link it
// without Tauri. Re-exported under the paths it had when it lived here.
use rowel_core::{app, cards, error, import, models, otp};
pub use rowel_core::{crypto, store};
// The browser extension host is the one caller, and it is desktop only.
#[cfg_attr(not(desktop), allow(unused_imports))]
use rowel_core::passkey;

// Agent grants through the browser extension host: in memory, cleared with
// every lock. Desktop only, like the host that issues them.
#[cfg(desktop)]
mod agents;
mod appkey;
// A lockbox that is not open, opened beside the session with the ring's key.
mod aside;
// The master-password domain: the failed-unlock backoff and the rekey saga.
mod auth;
mod autolock;
// Automatic backups of the open lockbox into a folder. Desktop only.
#[cfg(desktop)]
mod backup;
// iOS: the vault's connection is let go while the app is in the background,
// so the suspended process holds no lock in the App Group container.
#[cfg(target_os = "ios")]
mod background;
// Android: the calls into the Kotlin class that holds the biometric-bound
// Keystore key. Compiled for the tests too, for the half that needs no device.
#[cfg(any(target_os = "android", test))]
mod biometric_key;
mod biometrics;
// The browser extension host: the KeePassXC-Browser protocol over a local
// socket, and the proxy mode the browser launches this binary in. `pub` so the
// proxy integration test can reach the socket name and framing.
#[cfg(desktop)]
pub mod browser;
// The command line tool bundled beside the desktop app, and where its PATH
// link goes. Desktop only, like the sidecar.
#[cfg(desktop)]
mod cli;
// The agents on this machine, and the tool's MCP server registered with
// them. Desktop only, like the tool.
mod commands;
#[cfg(desktop)]
mod local_agents;
// What iOS suggests above the keyboard for the AutoFill extension. Empty on
// every other platform.
mod credential_identities;
mod emblem;
mod events;
mod favicon;
mod grants;
mod hibp;
// The locked memory the resident vault keys live in.
mod keyslots;
mod locale;
mod mutex;
// Nearby sync: two installs on one network, mutually authenticated over TLS,
// finding each other, proving the lockbox keys they share and syncing those.
// Desktop only for now; the commands answer `available: false` elsewhere.
#[cfg(desktop)]
mod nearby;
// Credentials another password manager hands over through the system.
mod exchange;
// Backups the OS asks the app to open (the `.rowel`/`.swftx` file associations).
mod opened;
// OS screen lock, sleep and user-switch listeners.
#[cfg(desktop)]
mod oslock;
// Org lockboxes: a company's Rowel Server as the member's app speaks to it —
// the sign-in, this device's enrollment key, the sealed record of both, the
// lockboxes it hands this device and the approvals it routes here.
mod org;
// Android: a picked document copied into the app's cache, to be read as a
// path, and the removal of that copy and of the camera's photos.
mod picked;
// Secrets kept in plain text in files on this computer, for Health.
#[cfg(desktop)]
mod plaintext;
mod recovery;
mod retired;
mod save;
// Local image scanning (card / identity document). `pub` so `examples/scan.rs`
// can drive the OCR backend without the app around it.
pub mod scan;
mod secure_store;
mod session;
mod settings;
mod share;
// The SSH agent's socket, desktop-only like the browser host it sits beside.
#[cfg(desktop)]
mod ssh_agent;
mod state;
mod storage;
mod sync;
mod timer;
// `tauri::tray` and `tauri::menu` are desktop-only.
#[cfg(desktop)]
mod tray;
mod window;
// The optional additional vaults, and which of them the app is addressing.
mod workspace;
// The macOS window zoom, re-done so the page follows it.
#[cfg(target_os = "macos")]
mod zoom;

use state::AppState;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // A browser launched this binary as its native messaging host: relay its
    // stdio to the running app and never build a window (`rowel_broker::relay`).
    #[cfg(desktop)]
    if rowel_broker::relay::launched_by_browser(std::env::args().skip(1)) {
        std::process::exit(rowel_broker::relay::run(browser::root_dir()));
    }

    // Before anything else: on mobile Tauri builds a reqwest client while
    // launching, and with `rustls-no-provider` that aborts the process unless
    // a provider is already installed (see `sync::install_crypto_provider`).
    sync::install_crypto_provider();

    // Only the desktop-gated blocks below reassign it.
    #[cfg_attr(mobile, allow(unused_mut))]
    let mut builder = tauri::Builder::default();

    // Desktop-only plugins.
    #[cfg(desktop)]
    {
        builder = builder
            .plugin(tauri_plugin_single_instance::init(|app, argv, cwd| {
                // Focus the existing window on a second launch.
                window::show(app);
                // On Windows and Linux a file association runs the executable
                // again with the document as its argument; the second instance
                // hands its command line here and exits. `argv[0]` is itself.
                opened::accept(
                    app,
                    opened::from_args(argv.into_iter().skip(1), std::path::Path::new(&cwd)),
                );
            }))
            .plugin(tauri_plugin_updater::Builder::new().build())
            .plugin(tauri_plugin_process::init());
    }

    // Mobile-only plugins.
    #[cfg(mobile)]
    {
        // The OAuth redirect for the public mobile client arrives on the app's
        // own URL scheme (`sync::providers::deep_link_scheme`), not on a
        // loopback port.
        builder = builder.plugin(tauri_plugin_deep_link::init());
    }

    // What `save` writes an export through and `picked` copies a picked file
    // from on Android, where both dialogs answer with a `content://` URI
    // rather than a path. Registered for those uses from Rust: nothing in
    // `capabilities/` names an `fs:` permission, and a plugin command no
    // capability grants is refused before it runs, so the webview gains no
    // reach into the file system by it.
    #[cfg(target_os = "android")]
    {
        builder = builder.plugin(tauri_plugin_fs::init());
    }

    // Android: the Kotlin class behind biometric unlock (see `biometric_key`).
    #[cfg(target_os = "android")]
    {
        builder = builder.plugin(biometric_key::init());
    }

    // The timer behind the delayed clipboard clear. Not on iOS, where the
    // pasteboard's own expiry does the clearing and no timer is armed (see
    // `commands::clipboard`).
    #[cfg(not(target_os = "ios"))]
    {
        builder = builder.manage(commands::clipboard::ClipboardClear::default());
    }

    // What Health's last check for plain-text secrets found, which its
    // actions are held to (see `plaintext`). Desktop only, like the check.
    #[cfg(desktop)]
    {
        builder = builder.manage(plaintext::Findings::default());
    }

    // Android: the clipboard is the app's own Kotlin plugin, which this
    // registers (see `commands::clipboard::AndroidClipboard`).
    #[cfg(target_os = "android")]
    {
        builder = builder.plugin(commands::clipboard::AndroidClipboard::plugin());
    }

    // In-app W3C WebDriver server (port 4445) for the E2E smoke suite. Never
    // compiled into a release binary, and desktop-only — the suite drives the
    // desktop app. Not on Windows for now: the plugin does not build against
    // tauri 2.12's webview2-com there (see the dependency note in Cargo.toml).
    #[cfg(all(debug_assertions, desktop, not(target_os = "windows")))]
    {
        builder = builder.plugin(tauri_plugin_webdriver::init());
    }

    // The single-instance plugin names its lock by the app's identifier, so a
    // portable copy runs under one of its own (`storage::portable_identifier`).
    // Everything else Tauri derives from the identifier is a directory in the
    // user's profile, which such a copy does not use.
    let mut context = tauri::generate_context!();
    if let Some(root) = storage::portable_root() {
        let identifier = storage::portable_identifier(&context.config().identifier, &root);
        context.config_mut().identifier = identifier;
    }

    builder
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(
            // The plugin defaults to Trace, which pulls in every dependency's
            // tracing -- tao logs entry and exit of each NSWindowDelegate
            // callback, so ordinary focus changes flood stderr and the log file.
            tauri_plugin_log::Builder::new()
                .level(log::LevelFilter::Info)
                .level_for("rowel_lib", log::LevelFilter::Debug)
                // `targets` replaces the plugin's defaults (stdout + log dir);
                // `target` would append to them, and every line would reach
                // the terminal and the file twice.
                .targets([
                    tauri_plugin_log::Target::new(tauri_plugin_log::TargetKind::Stderr),
                    tauri_plugin_log::Target::new(match storage::portable_root() {
                        Some(root) => tauri_plugin_log::TargetKind::Folder {
                            path: root.join(storage::PORTABLE_LOGS_DIR),
                            file_name: None,
                        },
                        None => tauri_plugin_log::TargetKind::LogDir { file_name: None },
                    }),
                ])
                .build(),
        )
        .manage(AppState::default())
        .manage(grants::PathGrants::default())
        .manage(autolock::AutoLock::default())
        .manage(settings::SettingsState::default())
        .setup(|app| {
            // Before anything holds a key, and once the log plugin is up to
            // record a measure the system refused (`rowel_core::harden`). The
            // relay above holds only sealed frames and is left as it is.
            rowel_core::harden::process(rowel_core::harden::Program::App);
            // Also before anything holds a key: the memory keys are kept in is
            // locked here, once, so an unlock never asks for a lock the system
            // could refuse (`keyslots`).
            keyslots::reserve();
            // Preferences first: the shell and the auto-lock both open on them.
            settings::boot(app.handle());
            // From here on a transfer from another app is announced as well as
            // parked (see `exchange`).
            exchange::init(app.handle());
            // On the main thread, which the macOS observers deliver on.
            #[cfg(desktop)]
            oslock::watch(app.handle());
            // iOS: park the vault's connection for the background, from the
            // first transition on (see `background`).
            #[cfg(target_os = "ios")]
            background::watch(app.handle());
            // The plaintext favicon directory the in-vault cache replaced: the
            // vault's host list in the clear, so it goes on the first launch
            // that can see it, whether or not this one looks an icon up.
            storage::remove_legacy_icons_dir(app.handle());
            // Android: the picked copies and camera photos a previous run left
            // behind (see `picked`).
            picked::wipe(app.handle());
            // A workspace delete a crash caught between its file moves and the
            // registry write: put back, or cleared away, before anything reads
            // either — the registry below is the first thing that does.
            let root = storage::root_dir(app.handle())?;
            workspace::recover_interrupted_delete(&root);
            // The command line tool's copies follow the app's own: an
            // AppImage's out of the mount, an update's onto the PATH. Off the
            // main thread, since a copy is the whole binary.
            #[cfg(desktop)]
            if let Ok(local_data) = commands::cli::local_data(app.handle()) {
                std::thread::spawn(move || cli::refresh(&local_data));
            }
            // Automatic backups look every hour from here on; a check finds
            // nothing to do while the switch is off or the vault is locked.
            #[cfg(desktop)]
            backup::start(app.handle());
            // The local broker answers even before unlock, e.g. `rowel status`.
            // Reconcile exactly as on a live change of either switch. Never
            // from a portable copy, whose settings may have come from an
            // installed one with a switch on: there the listener waits for
            // a switch to be changed in this copy, and the manifests are
            // never written (`browser::register_host`).
            #[cfg(desktop)]
            if storage::portable_root().is_none() {
                browser::server::reconcile(app.handle());
            }
            // The scanner's first recognition is its slow one; it is spent
            // here, behind the lock screen, rather than on the user's first
            // scan (see `scan::warm_up`).
            std::thread::spawn(scan::warm_up);
            // Which workspace was open last. Read before the window exists, so
            // the lock screen the user lands on is that workspace's.
            let registry = workspace::Registry::load(&root);
            *app.state::<AppState>().active_workspace.lock() = registry.active;

            window::create(app.handle())?;
            #[cfg(desktop)]
            tray::create(app.handle())?;
            // Launched *for* a document (Windows/Linux file associations put
            // it on the command line; macOS sends `RunEvent::Opened` instead,
            // see `run` below). Parked until the webview asks for it.
            #[cfg(desktop)]
            if let Ok(cwd) = std::env::current_dir() {
                opened::accept(
                    app.handle(),
                    opened::from_args(std::env::args().skip(1), &cwd),
                );
            }
            // The second half of the mobile OAuth flow: the OS reopens the app
            // with the provider's redirect once the user has approved.
            #[cfg(mobile)]
            {
                use tauri_plugin_deep_link::DeepLinkExt;
                let handle = app.handle().clone();
                app.deep_link().on_open_url(move |event| {
                    for url in event.urls() {
                        commands::sync::on_redirect(&handle, &url);
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::auth::unlock,
            commands::auth::lock,
            commands::auth::touch_activity,
            commands::auth::unlock_biometric,
            commands::auth::enable_biometric,
            commands::auth::disable_biometric,
            commands::auth::confirm_master_password,
            commands::auth::change_master_password,
            commands::recovery::recovery_kit_begin,
            commands::recovery::recovery_kit_confirm,
            commands::recovery::recovery_kit_cancel,
            commands::recovery::recovery_kit_replace,
            commands::recovery::recovery_kit_remove,
            commands::recovery::recovery_code_check,
            commands::recovery::recover_with_code,
            commands::app::app_status,
            commands::app::app_ready,
            // A phone has no window to send back.
            #[cfg(desktop)]
            commands::app::hide_window,
            commands::app::take_opened_file,
            commands::app::os_lock_status,
            commands::app::set_settings,
            commands::vault::reveal_entry,
            commands::vault::save_entry,
            commands::vault::delete_entry,
            commands::vault::list_deleted,
            commands::vault::restore_entry,
            commands::vault::purge_entry,
            commands::vault::set_favorite,
            commands::vault::clear_password_history,
            commands::vault::duplicate_entry,
            #[cfg(desktop)]
            commands::backup::auto_backup_status,
            #[cfg(desktop)]
            commands::backup::auto_backup_set_enabled,
            #[cfg(desktop)]
            commands::backup::auto_backup_choose_folder,
            commands::vault::import_swftx,
            commands::vault::export_vault,
            commands::across::other_lockbox_entries,
            commands::across::entries_move,
            commands::across::entries_copy,
            commands::vault::save_env_file,
            commands::attachments::attachment_add,
            commands::attachments::attachment_add_bytes,
            commands::attachments::attachment_list,
            commands::attachments::attachment_save,
            commands::attachments::attachment_read,
            commands::attachments::attachment_render,
            commands::attachments::attachment_thumbnail,
            commands::attachments::attachment_delete,
            commands::attachments::attachment_usage,
            commands::import::import_entries,
            commands::import::import_exchange,
            commands::import::import_qr_images,
            commands::import::exchange_held,
            commands::import::exchange_supported,
            commands::import::export_entries,
            commands::env::read_env_file,
            commands::generator::generate_password,
            commands::generator::generate_ssh_key,
            commands::generator::generate_otp,
            commands::audit::get_audit,
            commands::tools::pick_file,
            commands::tools::pick_files,
            commands::tools::scan_image,
            commands::tools::scan_image_bytes,
            commands::tools::scan_otp_qr,
            commands::tools::scan_otp_qr_bytes,
            commands::tools::scan_otp_qr_clipboard,
            commands::tools::fetch_favicon,
            commands::tools::fetch_emblem,
            commands::clipboard::copy_to_clipboard,
            commands::setup::setup_connect,
            commands::setup::setup_disconnect,
            commands::setup::setup_restore_from_account,
            commands::setup::setup_restore_from_file,
            commands::setup::setup_restore_from_account_with_code,
            commands::setup::setup_restore_from_file_with_code,
            commands::setup::setup_restore_from_legacy,
            commands::setup::setup_create,
            commands::sync::sync_connect,
            commands::sync::sync_disconnect,
            commands::sync::sync_now,
            commands::sync::sync_check,
            commands::sync::sync_adopt_pending,
            commands::sync::sync_reupload,
            commands::password_sync::sync_adopt_password,
            commands::password_sync::sync_replace_remote,
            // Nearby sync is desktop only, like its module; elsewhere the
            // status read fails and the frontend draws nothing of it.
            #[cfg(desktop)]
            nearby::commands::nearby_status,
            #[cfg(desktop)]
            nearby::commands::nearby_set_enabled,
            #[cfg(desktop)]
            nearby::commands::nearby_pause,
            #[cfg(desktop)]
            nearby::commands::nearby_remove,
            commands::share::share_create,
            commands::share::share_open,
            commands::share::share_revoke,
            commands::share::share_list,
            commands::workspace::workspace_select,
            commands::workspace::workspace_create,
            commands::workspace::workspace_create_destination,
            commands::workspace::workspace_connect,
            commands::workspace::workspace_restore_from_pending,
            commands::workspace::workspace_restore_from_account,
            commands::workspace::workspace_restore_from_file,
            commands::workspace::workspace_rename,
            commands::workspace::workspace_set_color,
            commands::workspace::workspace_set_agents,
            commands::workspace::workspace_set_fill,
            commands::workspace::workspace_delete,
            commands::vault_password::workspace_adopt_vault_password,
            // A company's Rowel Server: the sign-in, this device's standing
            // there, and the org lockboxes it hands the member.
            commands::org::org_enrollment_fingerprint,
            commands::org::org_connections,
            commands::org::org_connect,
            commands::org::org_cancel_connect,
            commands::org::org_disconnect,
            commands::org::org_devices,
            commands::org::org_approve_device,
            commands::org::org_lockboxes,
            commands::org::org_add_lockbox,
            commands::org::org_refresh_lockbox_key,
            // The browser extension host is desktop only, like its module.
            #[cfg(desktop)]
            commands::browser::browser_status,
            #[cfg(desktop)]
            commands::browser::browser_set_enabled,
            #[cfg(desktop)]
            commands::browser::browser_set_keepassxc_compat,
            #[cfg(desktop)]
            commands::browser::browser_respond,
            #[cfg(desktop)]
            commands::browser::browser_passkey_respond,
            #[cfg(desktop)]
            commands::browser::browser_unlock_finished,
            #[cfg(desktop)]
            commands::browser::browser_forget_client,
            #[cfg(desktop)]
            commands::browser::browser_set_driven_by_agent,
            // Agents through the extension host: the switch, the grant
            // dialog's answer, and the rules and grants Settings lists.
            #[cfg(desktop)]
            commands::browser::browser_set_agents_enabled,
            #[cfg(desktop)]
            commands::browser::browser_set_agents_standing_days,
            // The SSH agent's switch. Its asks are grant asks
            // (`agent_grant_respond`).
            #[cfg(desktop)]
            commands::browser::browser_set_ssh_agent_enabled,
            #[cfg(desktop)]
            commands::browser::agent_grant_respond,
            #[cfg(desktop)]
            commands::browser::agent_rules,
            #[cfg(desktop)]
            commands::browser::agent_grants,
            #[cfg(desktop)]
            commands::browser::agent_revoke_rule,
            #[cfg(desktop)]
            commands::browser::agent_end_grant,
            // Vault Health's agent half: the week's rows, what has gone
            // stale, and the log verified on demand.
            #[cfg(desktop)]
            commands::activity::audit_agent_activity,
            #[cfg(desktop)]
            commands::activity::audit_verify,
            // The command line tool beside the app, for Settings › General.
            #[cfg(desktop)]
            commands::cli::cli_status,
            #[cfg(desktop)]
            commands::cli::cli_install,
            #[cfg(desktop)]
            commands::cli::cli_uninstall,
            // The agents the tool's MCP server is registered with, for
            // Settings › Browser & agents.
            #[cfg(desktop)]
            commands::local_agents::local_agents_status,
            #[cfg(desktop)]
            commands::local_agents::local_agent_connect,
            #[cfg(desktop)]
            commands::local_agents::local_agent_disconnect,
            // Health's "On this computer": plain-text secrets in files.
            #[cfg(desktop)]
            commands::plaintext::plaintext_scan,
            #[cfg(desktop)]
            commands::plaintext::plaintext_move_env,
            #[cfg(desktop)]
            commands::plaintext::plaintext_reveal,
            #[cfg(desktop)]
            commands::plaintext::plaintext_add_folder,
            #[cfg(desktop)]
            commands::plaintext::plaintext_remove_folder,
            // E2E-only vault reset. `generate_handler!` honours per-command
            // attributes, so in a release build the match arm — and with it the
            // only reference to the (also cfg'd-out) module — simply is not
            // generated. See `commands/e2e.rs` for the runtime gates.
            #[cfg(all(debug_assertions, desktop))]
            commands::e2e::e2e_reset,
        ])
        .build(context)
        .expect("error while building tauri application")
        .run(|_app, _event| {
            // macOS hands a document over as an event rather than on the
            // command line — at launch, when Finder opened one with the app,
            // and again for every one opened while it runs.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Opened { urls } = &_event {
                opened::accept(_app, opened::from_urls(urls));
            }
        });
}
