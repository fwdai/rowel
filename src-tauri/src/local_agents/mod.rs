//! The agents on this machine, and the app connecting them to the command
//! line tool, for Settings › Browser & agents.
//!
//! An agent lists its MCP servers in a file of its own, and that file is
//! where the app reads whether it is connected and which of its servers keep
//! keys in plain text ([`servers`], [`plaintext`]). Connecting gives it the
//! tool's MCP server (`rowel mcp`) and its tool hooks (`rowel hook`,
//! [`hooks`]). The server goes in through the agent's own command line where
//! it has one ([`Register::Cli`], [`vendor`]): the file is the agent's, and
//! it rewrites it itself. An agent with no such command gets one entry merged
//! into the file ([`Register::File`]). A server secured is given its new
//! launch in the file itself when the file is JSON, so that nothing else in
//! its entry is lost, and through the agent's command line when it is not.
//! Supporting another agent is another row in [`AGENTS`].

use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

mod file;
mod hooks;
mod plaintext;
mod servers;
mod vendor;

use hooks::{Hooks, Shape};
use plaintext::Found;
use servers::{Format, Servers};

pub use plaintext::{Destination, PlaintextServer};

/// The name the server is registered under, in every agent.
const SERVER: &str = "rowel";

struct Agent {
    /// Also what `rowel mcp --platform` and `rowel hook --platform` are told,
    /// so the agent keeps one key whatever its MCP client calls itself.
    id: &'static str,
    /// Also what `rowel mcp --name` is told: what the agent introduces itself
    /// as in the app's dialog.
    label: &'static str,
    servers: Servers,
    register: Register,
    hooks: Hooks,
}

/// How a server is added to an agent, and taken away again.
enum Register {
    /// By the agent's command line: `add` followed by the server's name, its
    /// flags, `--` and its command line, and `remove` followed by its name.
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
            add: &["mcp", "add", "--scope", "user"],
            remove: &["mcp", "remove", "--scope", "user"],
        },
        hooks: Hooks {
            file: ".claude/settings.json",
            pre: "PreToolUse",
            post: "PostToolUse",
            matcher: "Bash",
            shape: Shape::Grouped,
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
            add: &["mcp", "add"],
            remove: &["mcp", "remove"],
        },
        hooks: Hooks {
            file: ".codex/hooks.json",
            pre: "PreToolUse",
            post: "PostToolUse",
            matcher: "Bash",
            shape: Shape::Grouped,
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
        hooks: Hooks {
            file: ".cursor/hooks.json",
            pre: "preToolUse",
            post: "postToolUse",
            matcher: "Shell",
            shape: Shape::Flat,
        },
    },
];

/// An agent as Settings shows it: whether it is on this machine, whether it
/// has the server, and which of its servers keep keys in plain text.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    pub id: &'static str,
    pub label: &'static str,
    pub detected: bool,
    pub connected: bool,
    pub plaintext: Vec<PlaintextServer>,
    /// How many of its servers launch through `rowel run`.
    pub secured: usize,
}

/// Every agent the app knows, as it stands under `home`; a server with keys
/// in plain text is offered with its new launch through the tool at `tool`,
/// its values going to `destination`.
pub fn status(home: &Path, tool: &Path, destination: &Destination) -> Vec<AgentStatus> {
    AGENTS
        .iter()
        .map(|agent| {
            let servers = agent.servers.entries(home);
            let (found, secured) = plaintext::scan(&servers);
            AgentStatus {
                id: agent.id,
                label: agent.label,
                detected: agent.detected(home),
                connected: servers.contains_key(SERVER),
                plaintext: found
                    .iter()
                    .map(|server| server.offer(tool, destination, agent.securable(server)))
                    .collect(),
                secured,
            }
        })
        .collect()
}

/// Give the agent `id` the MCP server and the hooks of the command line tool
/// at `tool`.
pub fn connect(home: &Path, id: &str, tool: &Path) -> io::Result<()> {
    let agent = agent(id)?;
    agent.connect(home, tool)?;
    agent.hooks.install(home, agent.id, tool)
}

/// Take the hooks and the server away from the agent `id` again.
pub fn disconnect(home: &Path, id: &str) -> io::Result<()> {
    let agent = agent(id)?;
    agent.hooks.remove(home, agent.id)?;
    agent.disconnect(home)
}

/// Secure the server `name` of the agent `id`. The values of its variables
/// `vars` are read from the agent's file and handed to `keep` with the
/// server's command line; `keep` puts them away and gives back each one's
/// placeholder, and only then is the entry given its new launch through the
/// tool at `tool`, those variables gone from its `env`. A `keep` that fails
/// leaves the file as it was.
pub fn secure(
    home: &Path,
    id: &str,
    name: &str,
    vars: &[String],
    tool: &Path,
    keep: impl FnOnce(&[String], Vec<(String, Zeroizing<String>)>) -> io::Result<Vec<(String, String)>>,
) -> io::Result<()> {
    let agent = agent(id)?;
    let entry = agent.servers.entries(home).remove(name).unwrap_or_default();
    let found = plaintext::found_in(name, &entry)
        .filter(|found| agent.securable(found))
        .ok_or_else(|| {
            refused(format!(
                "'{name}' is not a server {} can have secured",
                agent.label
            ))
        })?;
    if vars.is_empty() {
        return Err(refused("no variable was chosen".into()));
    }
    let refs = keep(&found.argv, plaintext::values(&entry, vars)?)?;
    agent.relaunch(home, &found, &entry, tool, &refs)
}

fn agent(id: &str) -> io::Result<&'static Agent> {
    AGENTS
        .iter()
        .find(|agent| agent.id == id)
        .ok_or_else(|| refused(format!("no agent named '{id}'")))
}

fn refused(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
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

    /// Whether `server` can be secured: `rowel run` can be granted its launch
    /// ([`Found::grantable`]), and the agent can be given the new launch with
    /// nothing else in the entry lost — always in a JSON file, which is
    /// changed in place; by a command line only when the entry holds nothing
    /// it would not write again, since adding under a name replaces the whole
    /// entry.
    fn securable(&self, server: &Found) -> bool {
        server.grantable()
            && match (&self.servers.format, &self.register) {
                (Format::Json, _) => true,
                (Format::Toml, Register::Cli { .. }) => server.bare,
                (Format::Toml, Register::File) => false,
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
                    vendor::run(home, &binary, remove.iter().chain(&[SERVER]))?;
                }
                let add = add
                    .iter()
                    .copied()
                    .chain([SERVER, "--"])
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
            Register::Cli { binary, remove, .. } => vendor::run(
                home,
                &self.command_line(home, binary)?,
                remove.iter().chain(&[SERVER]),
            ),
            Register::File => self.servers.remove(home, SERVER),
        }
    }

    /// Give `server`, listed as `entry`, its launch through the tool at
    /// `tool` with `refs`. A command line is given the variables left in its
    /// `env` as flags, since its `add` writes the entry anew; Codex's
    /// replaces the entry of that name where it stands.
    fn relaunch(
        &self,
        home: &Path,
        server: &Found,
        entry: &Value,
        tool: &Path,
        refs: &[(String, String)],
    ) -> io::Result<()> {
        match (&self.servers.format, &self.register) {
            (Format::Json, _) => {
                let entry = plaintext::rewritten(entry, tool, refs)
                    .ok_or_else(|| refused(format!("'{}' is not a stdio server", server.name)))?;
                self.servers.set(home, &server.name, entry)
            }
            (Format::Toml, Register::Cli { binary, add, .. }) => {
                let binary = self.command_line(home, binary)?;
                let kept = plaintext::kept_env(entry, refs);
                let launch = plaintext::through(tool, refs, &server.argv);
                let args = add
                    .iter()
                    .copied()
                    .chain([server.name.as_str()])
                    .chain(kept.iter().flat_map(|var| ["--env", var.as_str()]))
                    .chain(["--"])
                    .chain(launch.iter().map(String::as_str));
                vendor::run(home, &binary, args)
            }
            (Format::Toml, Register::File) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{} is not written by the app", self.servers.file),
            )),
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

    const TOOL: &str = "/bin/rowel-cli";

    fn write(home: &Path, file: &str, text: &str) {
        let path = home.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn read(home: &Path, file: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(home.join(file)).unwrap()).unwrap()
    }

    fn agents(home: &Path) -> Vec<AgentStatus> {
        status(home, Path::new(TOOL), &Destination::default())
    }

    fn connected(home: &Path) -> Vec<&'static str> {
        agents(home)
            .into_iter()
            .filter(|agent| agent.connected)
            .map(|agent| agent.id)
            .collect()
    }

    /// A `keep` that puts nothing away and names each variable's placeholder
    /// in lockbox `work`, item `item`.
    fn kept(
        _: &[String],
        values: Vec<(String, Zeroizing<String>)>,
    ) -> io::Result<Vec<(String, String)>> {
        Ok(values
            .into_iter()
            .map(|(name, _)| {
                let placeholder = format!("rowel://work/item/body.{name}");
                (name, placeholder)
            })
            .collect())
    }

    // A script standing in for an agent's command line, noting each call.
    #[cfg(unix)]
    fn test_agent(home: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let calls = home.join("calls");
        let binary = home.join(".local/bin/rowel-test-agent");
        write(
            home,
            ".local/bin/rowel-test-agent",
            &format!("#!/bin/sh\necho \"$@\" >> '{}'\n", calls.display()),
        );
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        calls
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

    // The agent with no command of its own gets one entry in its file and
    // its hooks beside, and loses only those again.
    #[test]
    fn a_file_agent_gains_and_loses_one_entry_and_its_hooks() {
        let home = tempfile::tempdir().unwrap();
        let file = ".cursor/mcp.json";
        write(
            home.path(),
            file,
            r#"{ "mcpServers": { "other": { "url": "https://example.com/mcp" } } }"#,
        );

        connect(home.path(), "cursor", Path::new(TOOL)).unwrap();
        assert_eq!(
            read(home.path(), file)["mcpServers"],
            json!({
                "other": { "url": "https://example.com/mcp" },
                "rowel": { "command": "/bin/rowel-cli", "args": ["mcp", "--platform", "cursor", "--name", "Cursor"] },
            })
        );
        assert_eq!(
            read(home.path(), ".cursor/hooks.json")["hooks"]["preToolUse"],
            json!([{ "command": "/bin/rowel-cli hook pre --platform cursor", "matcher": "Shell" }])
        );
        assert_eq!(connected(home.path()), ["cursor"]);

        disconnect(home.path(), "cursor").unwrap();
        assert_eq!(
            read(home.path(), file)["mcpServers"],
            json!({ "other": { "url": "https://example.com/mcp" } })
        );
        assert_eq!(
            read(home.path(), ".cursor/hooks.json"),
            json!({ "version": 1 })
        );
    }

    #[test]
    fn an_unknown_agent_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let error = connect(home.path(), "nobody", Path::new(TOOL)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    // The agent's own command line does the writing: `add` with the server's
    // command line after it, and `remove` first when the name is taken.
    #[cfg(unix)]
    #[test]
    fn a_cli_agent_is_connected_through_its_own_command() {
        let home = tempfile::tempdir().unwrap();
        let calls = test_agent(home.path());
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
                add: &["mcp", "add"],
                remove: &["mcp", "remove"],
            },
            hooks: Hooks {
                file: ".test/hooks.json",
                pre: "PreToolUse",
                post: "PostToolUse",
                matcher: "Bash",
                shape: Shape::Grouped,
            },
        };
        assert!(agent.detected(home.path()));

        agent.connect(home.path(), Path::new(TOOL)).unwrap();
        write(
            home.path(),
            ".test.json",
            r#"{ "mcpServers": { "rowel": {} } }"#,
        );
        agent.connect(home.path(), Path::new(TOOL)).unwrap();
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

    // A server with keys in plain text is listed under its agent by names
    // alone, and one that launches through `rowel run` is counted.
    #[test]
    fn an_agents_plaintext_servers_are_listed_by_name() {
        let home = tempfile::tempdir().unwrap();
        write(
            home.path(),
            ".cursor/mcp.json",
            r#"{ "mcpServers": {
                "github": { "command": "npx", "args": ["server-github"], "env": { "GITHUB_TOKEN": "mock-token" } },
                "linear": { "command": "/bin/rowel-cli", "args": ["run", "--env", "K=rowel://w/linear/body.K", "--", "npx", "linear"] }
            } }"#,
        );
        let cursor = agents(home.path()).pop().unwrap();
        assert_eq!(cursor.id, "cursor");
        assert_eq!(cursor.secured, 1);
        assert_eq!(cursor.plaintext.len(), 1);
        assert_eq!(cursor.plaintext[0].name, "github");
        assert!(cursor.plaintext[0].securable);
    }

    // The values are handed over before the file is touched, and the entry
    // then launches through `rowel run`, the rest of the file as it was.
    #[test]
    fn a_json_server_is_secured_in_its_file_after_its_values_are_kept() {
        let home = tempfile::tempdir().unwrap();
        let file = ".claude.json";
        write(
            home.path(),
            file,
            r#"{ "theme": "dark", "mcpServers": {
                "github": { "type": "stdio", "command": "npx", "args": ["server-github"], "env": { "GITHUB_TOKEN": "mock-token", "LOG_LEVEL": "debug" } }
            } }"#,
        );
        let before = fs::read_to_string(home.path().join(file)).unwrap();
        let vars = ["GITHUB_TOKEN".to_string()];

        let error = secure(
            home.path(),
            "claude-code",
            "github",
            &vars,
            Path::new(TOOL),
            |argv, values| {
                assert_eq!(argv, ["npx", "server-github"]);
                assert_eq!(values[0].1.as_str(), "mock-token");
                Err(io::Error::other("locked"))
            },
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "locked");
        assert_eq!(fs::read_to_string(home.path().join(file)).unwrap(), before);

        secure(
            home.path(),
            "claude-code",
            "github",
            &vars,
            Path::new(TOOL),
            kept,
        )
        .unwrap();
        assert_eq!(
            read(home.path(), file),
            json!({ "theme": "dark", "mcpServers": {
                "github": {
                    "type": "stdio",
                    "command": "/bin/rowel-cli",
                    "args": ["run", "--env", "GITHUB_TOKEN=rowel://work/item/body.GITHUB_TOKEN", "--", "npx", "server-github"],
                    "env": { "LOG_LEVEL": "debug" }
                }
            } })
        );

        let error = secure(
            home.path(),
            "claude-code",
            "github",
            &vars,
            Path::new(TOOL),
            kept,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "secured already");
    }

    // A server that is not there, a variable that is not in plain text, or
    // no variable at all is refused before anything is read out.
    #[test]
    fn securing_what_is_not_offered_is_refused() {
        let home = tempfile::tempdir().unwrap();
        write(
            home.path(),
            ".cursor/mcp.json",
            r#"{ "mcpServers": { "github": { "command": "npx", "env": { "GITHUB_TOKEN": "mock-token" } } } }"#,
        );
        let never =
            |_: &[String],
             _: Vec<(String, Zeroizing<String>)>|
             -> io::Result<Vec<(String, String)>> { panic!("nothing should be kept") };
        for (server, vars) in [
            ("missing", vec!["GITHUB_TOKEN".to_string()]),
            ("github", vec!["OTHER".to_string()]),
            ("github", vec![]),
        ] {
            let error =
                secure(home.path(), "cursor", server, &vars, Path::new(TOOL), never).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "{server} {vars:?}"
            );
        }
    }

    // An agent whose file is TOML is given the new launch by its command
    // line, the variables left in the `env` passed back as flags; an entry
    // holding anything its `add` would not write again is not offered.
    #[cfg(unix)]
    #[test]
    fn a_toml_server_is_secured_through_the_agents_command_line() {
        let home = tempfile::tempdir().unwrap();
        let calls = test_agent(home.path());
        let agent = Agent {
            id: "test",
            label: "Test",
            servers: Servers {
                file: ".test.toml",
                format: Format::Toml,
                key: "mcp_servers",
            },
            register: Register::Cli {
                binary: "rowel-test-agent",
                add: &["mcp", "add"],
                remove: &["mcp", "remove"],
            },
            hooks: Hooks {
                file: ".test/hooks.json",
                pre: "PreToolUse",
                post: "PostToolUse",
                matcher: "Bash",
                shape: Shape::Grouped,
            },
        };
        write(
            home.path(),
            ".test.toml",
            "[mcp_servers.github]\ncommand = \"npx\"\nargs = [\"server-github\"]\nenv = { GITHUB_TOKEN = \"mock-token\", LOG_LEVEL = \"debug\" }\n\n\
             [mcp_servers.slow]\ncommand = \"npx\"\nstartup_timeout_sec = 30\nenv = { API_KEY = \"mock-key\" }\n",
        );
        let servers = agent.servers.entries(home.path());
        let github = plaintext::found_in("github", &servers["github"]).unwrap();
        let slow = plaintext::found_in("slow", &servers["slow"]).unwrap();
        assert!(agent.securable(&github));
        assert!(!agent.securable(&slow));

        let refs = kept(
            &github.argv,
            vec![("GITHUB_TOKEN".into(), Zeroizing::default())],
        )
        .unwrap();
        agent
            .relaunch(
                home.path(),
                &github,
                &servers["github"],
                Path::new(TOOL),
                &refs,
            )
            .unwrap();
        assert_eq!(
            fs::read_to_string(calls).unwrap().trim_end(),
            "mcp add github --env LOG_LEVEL=debug -- /bin/rowel-cli run --env GITHUB_TOKEN=rowel://work/item/body.GITHUB_TOKEN -- npx server-github"
        );
    }
}
