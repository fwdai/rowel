//! The agents on this machine, and the app connecting them to the command
//! line tool's MCP server (`rowel mcp`), for Settings › Browser & agents.
//!
//! An agent lists its MCP servers in a file of its own, and that file is
//! where the app reads whether it is connected ([`servers`]). Writing goes
//! through the agent's own command line where it has one ([`Register::Cli`],
//! [`vendor`]): the file is the agent's, and it rewrites it itself. An agent
//! with no such command gets one entry merged into the file
//! ([`Register::File`]). Supporting another agent is another row in
//! [`AGENTS`].

use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::json;

mod servers;
mod vendor;

use servers::{Format, Servers};

/// The name the server is registered under, in every agent.
const SERVER: &str = "rowel";

struct Agent {
    /// Also what `rowel mcp --platform` is told, so the agent keeps one key
    /// whatever its MCP client calls itself.
    id: &'static str,
    /// Also what `rowel mcp --name` is told: what the agent introduces itself
    /// as in the app's dialog.
    label: &'static str,
    servers: Servers,
    register: Register,
}

/// How the server is added to an agent, and taken away again.
enum Register {
    /// By the agent's command line: `add` followed by the server's own
    /// command line, and `remove`.
    Cli {
        binary: &'static str,
        add: &'static [&'static str],
        remove: &'static [&'static str],
    },
    /// By an entry in the agent's file.
    File,
}

const AGENTS: &[Agent] = &[
    Agent {
        id: "claude-code",
        label: "Claude Code",
        servers: Servers {
            file: ".claude.json",
            format: Format::Json,
            key: "mcpServers",
        },
        register: Register::Cli {
            binary: "claude",
            add: &["mcp", "add", "--scope", "user", SERVER, "--"],
            remove: &["mcp", "remove", "--scope", "user", SERVER],
        },
    },
    Agent {
        id: "codex",
        label: "Codex",
        servers: Servers {
            file: ".codex/config.toml",
            format: Format::Toml,
            key: "mcp_servers",
        },
        register: Register::Cli {
            binary: "codex",
            add: &["mcp", "add", SERVER, "--"],
            remove: &["mcp", "remove", SERVER],
        },
    },
    Agent {
        id: "cursor",
        label: "Cursor",
        servers: Servers {
            file: ".cursor/mcp.json",
            format: Format::Json,
            key: "mcpServers",
        },
        register: Register::File,
    },
];

/// An agent as Settings shows it: whether it is on this machine, and whether
/// it has the server.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    pub id: &'static str,
    pub label: &'static str,
    pub detected: bool,
    pub connected: bool,
}

/// Every agent the app knows, as it stands under `home`.
pub fn status(home: &Path) -> Vec<AgentStatus> {
    AGENTS
        .iter()
        .map(|agent| AgentStatus {
            id: agent.id,
            label: agent.label,
            detected: agent.detected(home),
            connected: agent.servers.has(home, SERVER),
        })
        .collect()
}

/// Give the agent `id` the MCP server of the command line tool at `tool`.
pub fn connect(home: &Path, id: &str, tool: &Path) -> io::Result<()> {
    agent(id)?.connect(home, tool)
}

/// Take the server away from the agent `id` again.
pub fn disconnect(home: &Path, id: &str) -> io::Result<()> {
    agent(id)?.disconnect(home)
}

fn agent(id: &str) -> io::Result<&'static Agent> {
    AGENTS.iter().find(|agent| agent.id == id).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no agent named '{id}'"),
        )
    })
}

impl Agent {
    /// Whether the agent can be connected here: its command line is found,
    /// or the directory its file lives in is there.
    fn detected(&self, home: &Path) -> bool {
        match self.register {
            Register::Cli { binary, .. } => vendor::find(home, binary).is_some(),
            Register::File => self
                .servers
                .path(home)
                .parent()
                .is_some_and(|dir| dir.is_dir()),
        }
    }

    fn connect(&self, home: &Path, tool: &Path) -> io::Result<()> {
        let command = [
            tool.to_string_lossy().into_owned(),
            "mcp".to_string(),
            "--platform".to_string(),
            self.id.to_string(),
            "--name".to_string(),
            self.label.to_string(),
        ];
        match self.register {
            Register::Cli {
                binary,
                add,
                remove,
            } => {
                let binary = self.command_line(home, binary)?;
                // An entry already there is replaced: an agent may refuse to
                // add under a name that is taken.
                if self.servers.has(home, SERVER) {
                    vendor::run(home, &binary, remove)?;
                }
                let add = add
                    .iter()
                    .copied()
                    .chain(command.iter().map(String::as_str));
                vendor::run(home, &binary, add)
            }
            Register::File => self.servers.set(
                home,
                SERVER,
                json!({ "command": command[0], "args": command[1..] }),
            ),
        }
    }

    fn disconnect(&self, home: &Path) -> io::Result<()> {
        match self.register {
            Register::Cli { binary, remove, .. } => {
                vendor::run(home, &self.command_line(home, binary)?, remove)
            }
            Register::File => self.servers.remove(home, SERVER),
        }
    }

    fn command_line(&self, home: &Path, binary: &str) -> io::Result<PathBuf> {
        vendor::find(home, binary).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{}'s `{binary}` command was not found", self.label),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn write(home: &Path, file: &str, text: &str) {
        let path = home.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn connected(home: &Path) -> Vec<&'static str> {
        status(home)
            .into_iter()
            .filter(|agent| agent.connected)
            .map(|agent| agent.id)
            .collect()
    }

    // Each agent's own file says whether it has the server, in the format and
    // under the key that agent uses.
    #[test]
    fn an_agent_is_connected_when_its_file_lists_the_server() {
        let home = tempfile::tempdir().unwrap();
        assert!(connected(home.path()).is_empty());

        write(
            home.path(),
            ".claude.json",
            r#"{ "mcpServers": { "rowel": { "command": "/bin/rowel-cli" } } }"#,
        );
        write(
            home.path(),
            ".codex/config.toml",
            "model = \"gpt\"\n\n[mcp_servers.rowel]\ncommand = \"/bin/rowel-cli\"\n",
        );
        write(
            home.path(),
            ".cursor/mcp.json",
            r#"{ "mcpServers": { "other": { "url": "https://example.com/mcp" } } }"#,
        );
        assert_eq!(connected(home.path()), ["claude-code", "codex"]);
    }

    // The agent with no command of its own gets one entry in its file, and
    // loses only that entry again.
    #[test]
    fn a_file_agent_gains_and_loses_one_entry() {
        let home = tempfile::tempdir().unwrap();
        let file = ".cursor/mcp.json";
        write(
            home.path(),
            file,
            r#"{ "mcpServers": { "other": { "url": "https://example.com/mcp" } } }"#,
        );
        let read = || -> serde_json::Value {
            serde_json::from_str(&fs::read_to_string(home.path().join(file)).unwrap()).unwrap()
        };

        connect(home.path(), "cursor", Path::new("/bin/rowel-cli")).unwrap();
        assert_eq!(
            read()["mcpServers"],
            json!({
                "other": { "url": "https://example.com/mcp" },
                "rowel": { "command": "/bin/rowel-cli", "args": ["mcp", "--platform", "cursor", "--name", "Cursor"] },
            })
        );
        assert_eq!(connected(home.path()), ["cursor"]);

        disconnect(home.path(), "cursor").unwrap();
        assert_eq!(
            read()["mcpServers"],
            json!({ "other": { "url": "https://example.com/mcp" } })
        );
    }

    #[test]
    fn an_unknown_agent_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let error = connect(home.path(), "nobody", Path::new("/bin/rowel-cli")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    // The agent's own command line does the writing: `add` with the server's
    // command line after it, and `remove` first when the name is taken.
    #[cfg(unix)]
    #[test]
    fn a_cli_agent_is_connected_through_its_own_command() {
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let calls = home.path().join("calls");
        let binary = home.path().join(".local/bin/rowel-test-agent");
        write(
            home.path(),
            ".local/bin/rowel-test-agent",
            &format!("#!/bin/sh\necho \"$@\" >> '{}'\n", calls.display()),
        );
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let agent = Agent {
            id: "test",
            label: "Test",
            servers: Servers {
                file: ".test.json",
                format: Format::Json,
                key: "mcpServers",
            },
            register: Register::Cli {
                binary: "rowel-test-agent",
                add: &["mcp", "add", SERVER, "--"],
                remove: &["mcp", "remove", SERVER],
            },
        };
        assert!(agent.detected(home.path()));

        agent
            .connect(home.path(), Path::new("/bin/rowel-cli"))
            .unwrap();
        write(
            home.path(),
            ".test.json",
            r#"{ "mcpServers": { "rowel": {} } }"#,
        );
        agent
            .connect(home.path(), Path::new("/bin/rowel-cli"))
            .unwrap();
        agent.disconnect(home.path()).unwrap();

        let add = "mcp add rowel -- /bin/rowel-cli mcp --platform test --name Test";
        assert_eq!(
            fs::read_to_string(calls)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            [add, "mcp remove rowel", add, "mcp remove rowel"]
        );
    }
}
