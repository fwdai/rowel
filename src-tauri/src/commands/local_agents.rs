//! The agents on this machine, for Settings › Browser & agents: which are here,
//! which have the command line tool's MCP server, which of their servers keep
//! keys in plain text, and the three actions — giving the tool to one, taking
//! it away, and securing a server. The work is done on the blocking pool: an
//! agent's own command line may be what does it, and is waited for.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use rowel_broker::actions::ClientKind;
use rowel_broker::agents::{now_ms, stand_in};
use rowel_broker::command;
use rowel_broker::grant::{Mode, Target};
use rowel_broker::lockbox::{add_env_in, clients_in, env_line, titles_in};
use rowel_broker::policy::defaults;
use rowel_broker::reference;

use super::blocking;
use super::cli::local_data;
use crate::browser::AppHost;
use crate::cli;
use crate::error::{Error, Result};
use crate::local_agents::{self, AgentStatus, Destination};
use crate::state::AppState;
use crate::store::SqliteStore;
use crate::{events, session, settings, storage, workspace};

fn home(app: &AppHandle) -> Result<PathBuf> {
    app.path()
        .home_dir()
        .map_err(|e| Error::Other(e.to_string()))
}

fn other(error: io::Error) -> Error {
    Error::Other(error.to_string())
}

#[tauri::command]
pub async fn local_agents_status(app: AppHandle) -> Result<Vec<AgentStatus>> {
    let home = home(&app)?;
    let local_data = local_data(&app)?;
    blocking(move || Ok(statuses(&app, &home, &local_data))).await
}

/// Connect the agent `id` to the tool this app carries, and say how every
/// agent stands after.
#[tauri::command]
pub async fn local_agent_connect(app: AppHandle, id: String) -> Result<Vec<AgentStatus>> {
    let home = home(&app)?;
    let local_data = local_data(&app)?;
    blocking(move || {
        let tool = cli::tool(&local_data).map_err(other)?;
        local_agents::connect(&home, &id, &tool).map_err(other)?;
        Ok(statuses(&app, &home, &local_data))
    })
    .await
}

/// Disconnect the agent `id`, and say how every agent stands after.
#[tauri::command]
pub async fn local_agent_disconnect(app: AppHandle, id: String) -> Result<Vec<AgentStatus>> {
    let home = home(&app)?;
    let local_data = local_data(&app)?;
    blocking(move || {
        local_agents::disconnect(&home, &id).map_err(other)?;
        Ok(statuses(&app, &home, &local_data))
    })
    .await
}

/// Secure the server `server` of the agent `id`: the values of its variables
/// `vars` go into the open lockbox ([`keep`]), and then the server launches
/// through the tool this app carries, under `rowel run`. The webview names
/// the variables; their values are read here, from the agent's file. Says how
/// every agent stands after.
#[tauri::command]
pub async fn local_agent_secure(
    app: AppHandle,
    id: String,
    server: String,
    vars: Vec<String>,
) -> Result<Vec<AgentStatus>> {
    let home = home(&app)?;
    let local_data = local_data(&app)?;
    blocking(move || {
        let tool = cli::tool(&local_data).map_err(other)?;
        local_agents::secure(&home, &id, &server, &vars, &tool, |argv, values| {
            keep(&app, &server, argv, values).map_err(|e| io::Error::other(e.to_string()))
        })
        .map_err(other)?;
        Ok(statuses(&app, &home, &local_data))
    })
    .await
}

/// Every agent as it stands. A server with keys in plain text is offered
/// with its new launch through the tool this app carries — a bare `rowel` in
/// a build that carries none, where it cannot be secured anyway — its values
/// going to the open lockbox.
fn statuses(app: &AppHandle, home: &Path, local_data: &Path) -> Vec<AgentStatus> {
    let tool = cli::tool(local_data).unwrap_or_else(|_| PathBuf::from("rowel"));
    let lockbox = lockbox(app);
    let state = app.state::<AppState>();
    let taken = {
        let session = state.session.lock().unwrap();
        session.store().map(taken).unwrap_or_default()
    };
    local_agents::status(home, &tool, &Destination { lockbox, taken })
}

/// The open lockbox as a placeholder names it: the slug of its name, or its
/// id when it has none. Takes the workspace lock, so it comes before the
/// session's.
fn lockbox(app: &AppHandle) -> String {
    workspace::active_name(app)
        .map(|name| reference::slug(&name))
        .filter(|slug| !slug.is_empty())
        .unwrap_or_else(|| workspace::active_id(app))
}

/// The slugs of the titles in `store`, which a new item's must not repeat.
fn taken(store: &SqliteStore) -> HashSet<String> {
    titles_in(store)
        .values()
        .map(|title| reference::slug(title))
        .collect()
}

/// Put the values of server `server`, launched as `argv`, in the open
/// lockbox as one env item titled after it, and say each one's placeholder.
/// The item is written as the editor writes one. When the command line tool
/// is let in already, its launch is allowed for the default number of days as
/// well, by the rule the dialog's "for N days" writes; until then the first
/// launch asks.
fn keep(
    app: &AppHandle,
    server: &str,
    argv: &[String],
    values: Vec<(String, Zeroizing<String>)>,
) -> Result<Vec<(String, String)>> {
    // Read before the session lock, which comes after these.
    let lockbox = lockbox(app);
    let days = settings::current(app).browser.agents.default_standing_days;
    let writer_id = storage::install_id(app);
    let now = now_ms();
    let stamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let state = app.state::<AppState>();
    let (epoch, entries, refs) = {
        let session = state.session.lock().unwrap();
        let cipher = session.payload_cipher()?;
        let store = session.store()?;
        let destination = Destination {
            lockbox,
            taken: taken(store),
        };
        let title = destination.title(server);
        let mut body = Zeroizing::new(String::new());
        for (name, value) in &values {
            let line = Zeroizing::new(env_line(name, value).ok_or_else(|| {
                Error::Other(format!("{name}'s value cannot be kept in an env item"))
            })?);
            body.push_str(&line);
            body.push('\n');
        }
        let item_id = add_env_in(store, &cipher, &title, &body, &stamp)?;
        let refs: Vec<(String, String)> = values
            .iter()
            .map(|(name, _)| (name.clone(), destination.placeholder(&title, name)))
            .collect();

        // The command line tool the user let in last, which `rowel run` is.
        let sidecar = clients_in(store)
            .into_iter()
            .filter(|client| client.kind == ClientKind::Sidecar)
            .max_by_key(|client| client.last_seen_at_ms.unwrap_or(client.created_at_ms));
        if let Some(sidecar) = sidecar {
            let target = Target::Command(command::line(argv));
            let rule = defaults::standing_for(&sidecar.key, &item_id, target, Mode::Env, days, now);
            if let Err(code) = stand_in(store, &writer_id, rule, days, now) {
                log::warn!("local agents: the server's launch was not allowed ahead: {code:?}");
            }
        }
        let entries = session::list_metas(store)
            .map_err(|e| log::warn!("local agents: {e}"))
            .ok();
        (session.epoch(), entries, refs)
    };
    AppHost(app.clone()).written(epoch, entries);
    events::agents_changed(app);
    Ok(refs)
}
