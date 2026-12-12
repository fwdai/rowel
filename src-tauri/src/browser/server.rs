//! One local broker for the CLI, agents and extension proxies. The shared
//! listener is transport, not authority: every protected operation checks
//! the stored client kind against the current switches in the broker.

mod lifecycle;

use std::io;
use std::path::Path;
use std::sync::Mutex;

use interprocess::local_socket::{prelude::*, Listener};
use tauri::{AppHandle, Manager};

use rowel_broker::actions::ClientAccess;
use rowel_broker::hub::Hub;
use rowel_broker::server::{bind, serve_stream, Lock};

use self::lifecycle::Runtime;
use super::AppHost;
use crate::state::AppState;
use crate::{settings, storage};

/// The app's connections to the extensions and agents, for the lock signals
/// and the wake-ups the app raises (`AppState::hub`).
pub fn hub(app: &AppHandle) -> &Hub {
    &app.state::<AppState>().inner().hub
}

static RUNTIME: Mutex<Runtime> = Mutex::new(Runtime::new());

/// At launch and after a settings write. Read the latest settings *inside*
/// the lifecycle lock so two writes cannot apply in reverse. No session or
/// settings lock is held during registration or bind. Binding before the
/// command returns lets a CLI launched immediately afterwards connect.
pub fn reconcile(app: &AppHandle) {
    // A portable copy may have inherited the installed app's preferences.
    if storage::portable_root().is_some() {
        return;
    }
    let mut runtime = RUNTIME.lock().unwrap_or_else(|e| e.into_inner());
    let browser = settings::current(app).browser;
    let access = browser.client_access();
    let Ok(root) = storage::root_dir(app) else {
        log::warn!("local broker: no data directory");
        return;
    };

    let applied = runtime.apply(
        access,
        browser.keepassxc_compat,
        |registration| match registration {
            Some(compat) => super::register_host(&root, compat),
            None => super::unregister_host(&root),
        },
        || start_shared(&root, app),
    );
    // Safari is extension-only and best effort. The shared socket may have
    // been started long before the first time autofill is turned on.
    #[cfg(target_os = "macos")]
    if applied.is_ok() && access.extensions && !runtime.safari_started {
        let started = super::safari_socket_dir()
            .map_err(|e| io::Error::other(e.to_string()))
            .and_then(|dir| bind(&dir))
            .and_then(|listener| listen(listener, app, "browser-host-safari", |a| a.extensions));
        match started {
            Ok(()) => runtime.safari_started = true,
            Err(e) => log::warn!("browser host: Safari extension unavailable: {e}"),
        }
    }
    if let Err(e) = applied {
        log::warn!("local broker: could not listen: {e}");
    }
}

fn start_shared(root: &Path, app: &AppHandle) -> io::Result<Lock> {
    let lock = Lock::take(root).map_err(io::Error::other)?;
    listen(bind(root)?, app, "local-broker", ClientAccess::listening)?;
    Ok(lock)
}

fn listen(
    listener: Listener,
    app: &AppHandle,
    name: &'static str,
    accepts: fn(ClientAccess) -> bool,
) -> io::Result<()> {
    let app = app.clone();
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            log::info!("{name}: listening");
            for incoming in listener.incoming() {
                match incoming {
                    Ok(stream) => {
                        if accepts(settings::current(&app).browser.client_access()) {
                            serve_stream(stream, AppHost(app.clone()));
                        }
                    }
                    Err(e) => log::warn!("{name}: a connection failed: {e}"),
                }
            }
        })?;
    Ok(())
}
