//! The agents on this machine, for Settings › Browser & agents: which are here,
//! which have the command line tool's MCP server, and the two actions —
//! giving it to one and taking it away. Each runs off the main thread, since
//! an agent's own command line may be what does the work.

use std::path::PathBuf;

use tauri::{AppHandle, Manager};

use super::cli::local_data;
use crate::cli;
use crate::error::{Error, Result};
use crate::local_agents::{self, AgentStatus};

fn home(app: &AppHandle) -> Result<PathBuf> {
    app.path()
        .home_dir()
        .map_err(|e| Error::Other(e.to_string()))
}

fn other(error: std::io::Error) -> Error {
    Error::Other(error.to_string())
}

#[tauri::command(async)]
pub fn local_agents_status(app: AppHandle) -> Result<Vec<AgentStatus>> {
    Ok(local_agents::status(&home(&app)?))
}

/// Connect the agent `id` to the tool this app carries, and say how every
/// agent stands after.
#[tauri::command(async)]
pub fn local_agent_connect(app: AppHandle, id: String) -> Result<Vec<AgentStatus>> {
    let home = home(&app)?;
    let tool = cli::tool(&local_data(&app)?).map_err(other)?;
    local_agents::connect(&home, &id, &tool).map_err(other)?;
    Ok(local_agents::status(&home))
}

/// Disconnect the agent `id`, and say how every agent stands after.
#[tauri::command(async)]
pub fn local_agent_disconnect(app: AppHandle, id: String) -> Result<Vec<AgentStatus>> {
    let home = home(&app)?;
    local_agents::disconnect(&home, &id).map_err(other)?;
    Ok(local_agents::status(&home))
}
