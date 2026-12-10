//! The MCP servers an agent launches with keys in plain text, and the launch
//! that replaces each. A stdio server is found by the variables of its
//! `env` whose values are neither a placeholder nor the agent's own `${…}`
//! expansion; securing it puts those values in one env item of the open
//! lockbox and makes its command `rowel run`, a `--env NAME=rowel://…` flag
//! per variable, then `--` and the launch it had. An HTTP or SSE server,
//! whose secrets would be in `headers`, is not looked at.
//!
//! The webview is given names and command lines only ([`PlaintextServer`]);
//! a value is read from the file when the server is secured ([`values`]),
//! and goes from here into the lockbox and nowhere else.

use std::collections::HashSet;
use std::io;
use std::path::Path;

use serde::Serialize;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use rowel_broker::command::{line, quote};
use rowel_broker::grant::{Mode, Target};
use rowel_broker::lockbox::env_line;
use rowel_broker::reference::{self, Field, Reference, SCHEME};

/// A server with keys in plain text, as Settings offers to secure it.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlaintextServer {
    pub name: String,
    pub vars: Vec<PlaintextVar>,
    /// The new launch's start, the tool and `run`; the ticked variables'
    /// flags follow it, then `--` and [`line`](Self::line).
    pub launch: String,
    /// The launch it has now, written by the one rule a grant names a
    /// command line by.
    pub line: String,
    /// Whether the agent can take the new launch without losing anything
    /// else the entry holds.
    pub securable: bool,
}

/// A variable of a server's `env` whose value is in plain text.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PlaintextVar {
    pub name: String,
    /// Its name reads like a secret's, so Settings ticks it to begin with.
    pub secret: bool,
    /// Its `--env NAME=rowel://…` in the new launch.
    pub flag: String,
}

/// Where a secured server's values go, as its new launch names them: the
/// open lockbox as a placeholder names it, and the slugs of the titles
/// already in it, which a new item's must not repeat.
#[derive(Default)]
pub struct Destination {
    pub lockbox: String,
    pub taken: HashSet<String>,
}

impl Destination {
    /// The title of the item server `name`'s values go in: its name, or the
    /// name and a number when an item's title already has that slug, so that
    /// the placeholders pick out this item and no other.
    pub fn title(&self, name: &str) -> String {
        let base = if reference::slug(name).is_empty() {
            "MCP server"
        } else {
            name
        };
        let mut title = base.to_string();
        let mut n = 1;
        while self.taken.contains(&reference::slug(&title)) {
            n += 1;
            title = format!("{base} {n}");
        }
        title
    }

    /// Variable `name` of the item titled `title`, as a placeholder.
    pub fn placeholder(&self, title: &str, name: &str) -> String {
        Reference {
            lockbox: self.lockbox.clone(),
            item: reference::slug(title),
            field: Field::Body(name.to_string()),
        }
        .to_string()
    }
}

/// A stdio server with keys in plain text.
pub struct Found {
    pub name: String,
    /// The variables whose values are in plain text, in the file's order.
    pub vars: Vec<String>,
    /// The command and its arguments, as the agent launches them.
    pub argv: Vec<String>,
    /// The entry holds nothing but its launch: `command`, `args`, and an
    /// `env` of text values.
    pub bare: bool,
}

impl Found {
    /// Whether `rowel run` can be granted the server's launch: its command
    /// line is one a dialog shows whole and a rule names as it is written.
    pub fn grantable(&self) -> bool {
        Target::Command(line(&self.argv)).fits(Mode::Env)
    }

    /// The server as Settings offers it, its new launch through `tool` with
    /// its values going to `destination`.
    pub fn offer(
        &self,
        tool: &Path,
        destination: &Destination,
        securable: bool,
    ) -> PlaintextServer {
        let title = destination.title(&self.name);
        PlaintextServer {
            name: self.name.clone(),
            vars: self
                .vars
                .iter()
                .map(|name| PlaintextVar {
                    name: name.clone(),
                    secret: looks_secret(name),
                    flag: format!(
                        "--env {}",
                        quote(&format!("{name}={}", destination.placeholder(&title, name)))
                    ),
                })
                .collect(),
            launch: format!("{} run", quote(&tool.to_string_lossy())),
            line: line(&self.argv),
            securable,
        }
    }
}

/// The servers among `servers` that keep keys in plain text, and how many
/// launch through `rowel run` already. A server that does is counted as
/// secured whatever its `env` still holds, and is not offered again.
pub fn scan(servers: &Map<String, Value>) -> (Vec<Found>, usize) {
    let mut found = Vec::new();
    let mut secured = 0;
    for (name, entry) in servers {
        let Some(argv) = launch(entry) else {
            continue;
        };
        if through_rowel(&argv) {
            secured += 1;
        } else if let Some(server) = found_in(name, entry) {
            found.push(server);
        }
    }
    (found, secured)
}

/// Server `name`, `entry`, when it is a stdio server with keys in plain
/// text that does not launch through `rowel run` yet.
pub fn found_in(name: &str, entry: &Value) -> Option<Found> {
    let argv = launch(entry).filter(|argv| !through_rowel(argv))?;
    let vars: Vec<String> = plain_env(entry).map(|(name, _)| name.to_string()).collect();
    if vars.is_empty() {
        return None;
    }
    let bare = entry.as_object().is_some_and(|object| {
        object.iter().all(|(key, value)| match key.as_str() {
            "command" | "args" => true,
            "env" => value
                .as_object()
                .is_some_and(|env| env.values().all(Value::is_string)),
            _ => false,
        })
    });
    Some(Found {
        name: name.to_string(),
        vars,
        argv,
        bare,
    })
}

/// The values of `names` in `entry`'s `env`, each one of its variables in
/// plain text.
pub fn values(entry: &Value, names: &[String]) -> io::Result<Vec<(String, Zeroizing<String>)>> {
    names
        .iter()
        .map(|name| {
            plain_env(entry)
                .find(|(key, _)| key == name)
                .map(|(key, value)| (key.to_string(), Zeroizing::new(value.to_string())))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{name} is not a variable in plain text here"),
                    )
                })
        })
        .collect()
}

/// The command and arguments that launch `argv` through the tool at
/// `tool`, with each of `refs` — a variable and its placeholder — set by a
/// flag.
pub fn through(tool: &Path, refs: &[(String, String)], argv: &[String]) -> Vec<String> {
    let mut launch = vec![tool.to_string_lossy().into_owned(), "run".to_string()];
    for (name, placeholder) in refs {
        launch.push("--env".to_string());
        launch.push(format!("{name}={placeholder}"));
    }
    launch.push("--".to_string());
    launch.extend(argv.iter().cloned());
    launch
}

/// `entry` launching through the tool at `tool` with `refs`, the variables
/// they name gone from its `env` (and the `env` gone when nothing is left
/// in it), everything else in it as it was. `None` when it is not a stdio
/// server.
pub fn rewritten(entry: &Value, tool: &Path, refs: &[(String, String)]) -> Option<Value> {
    let argv = launch(entry)?;
    let mut entry = entry.clone();
    let object = entry.as_object_mut()?;
    let mut launch = through(tool, refs, &argv).into_iter().map(Value::from);
    object.insert("command".into(), launch.next()?);
    object.insert("args".into(), Value::Array(launch.collect()));
    if let Some(env) = object.get_mut("env").and_then(Value::as_object_mut) {
        env.retain(|key, _| !refs.iter().any(|(name, _)| name == key));
        if env.is_empty() {
            object.remove("env");
        }
    }
    Some(entry)
}

/// The variables of `entry`'s `env` that are left once `refs` are secured,
/// as `NAME=value`, for an agent's command line that takes them so.
pub fn kept_env(entry: &Value, refs: &[(String, String)]) -> Vec<String> {
    entry
        .get("env")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(key, _)| !refs.iter().any(|(name, _)| name == *key))
        .filter_map(|(key, value)| Some(format!("{key}={}", value.as_str()?)))
        .collect()
}

/// Whether `name` reads like a secret's: it holds KEY, TOKEN, SECRET,
/// PASSWORD, AUTH or CREDENTIAL, or PAT as a word of its own (so that PATH
/// does not).
pub fn looks_secret(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    ["KEY", "TOKEN", "SECRET", "PASSWORD", "AUTH", "CREDENTIAL"]
        .iter()
        .any(|word| name.contains(word))
        || name.split('_').any(|word| word == "PAT")
}

/// A stdio server's command and arguments: an entry with a `command` and no
/// `url`, whose arguments are all text.
fn launch(entry: &Value) -> Option<Vec<String>> {
    let object = entry.as_object()?;
    if object.contains_key("url") {
        return None;
    }
    let command = object.get("command")?.as_str().filter(|c| !c.is_empty())?;
    let mut argv = vec![command.to_string()];
    if let Some(args) = object.get("args") {
        for arg in args.as_array()? {
            argv.push(arg.as_str()?.to_string());
        }
    }
    Some(argv)
}

/// Whether `argv` is the tool's `run` already.
fn through_rowel(argv: &[String]) -> bool {
    let tool = Path::new(&argv[0])
        .file_stem()
        .and_then(|stem| stem.to_str());
    matches!(tool, Some("rowel" | "rowel-cli")) && argv.get(1).is_some_and(|arg| arg == "run")
}

/// The variables of `entry`'s `env` whose values are in plain text and can
/// be kept in an env item: a name a shell takes, a value that is text, not
/// empty, not a placeholder, not a `${…}` the agent expands itself, and one
/// that a line of an env file holds.
fn plain_env(entry: &Value) -> impl Iterator<Item = (&str, &str)> {
    entry
        .get("env")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some((key.as_str(), value.as_str()?)))
        .filter(|(key, value)| {
            is_name(key)
                && !value.is_empty()
                && !value.starts_with(SCHEME)
                && !(value.starts_with("${") && value.ends_with('}'))
                && env_line(key, value).is_some()
        })
}

/// `[A-Za-z_][A-Za-z0-9_]*`: a name a shell, `rowel run --env` and an env
/// file all take.
fn is_name(key: &str) -> bool {
    let mut chars = key.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn servers(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    // A stdio server is found by the names of its variables in plain text;
    // a placeholder, an expansion the agent does itself, an empty value and
    // an HTTP server's headers are not plain text it keeps, and a server
    // already launched through `rowel run` is counted, not offered.
    #[test]
    fn a_stdio_server_is_found_by_its_variables_in_plain_text() {
        let (found, secured) = scan(&servers(json!({
            "github": {
                "type": "stdio",
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {
                    "GITHUB_PERSONAL_ACCESS_TOKEN": "mock-token",
                    "LOG_LEVEL": "debug",
                    "FROM_SHELL": "${GITHUB_TOKEN}",
                    "SECURED": "rowel://work/github/body.SECURED",
                    "EMPTY": ""
                }
            },
            "remote": { "type": "http", "url": "https://example.com/mcp", "headers": { "Authorization": "Bearer mock" } },
            "plain": { "command": "uvx", "args": ["mcp-server-time"] },
            "done": { "command": "/Applications/Rowel.app/Contents/MacOS/rowel-cli", "args": ["run", "--env", "A=rowel://w/done/body.A", "--", "x"], "env": { "LEFT": "mock" } }
        })));
        assert_eq!(secured, 1);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "github");
        assert_eq!(found[0].vars, ["GITHUB_PERSONAL_ACCESS_TOKEN", "LOG_LEVEL"]);
        assert_eq!(
            found[0].argv,
            ["npx", "-y", "@modelcontextprotocol/server-github"]
        );
        assert!(!found[0].bare, "it carries a type");
    }

    // What the webview is shown: the names, which ones read like secrets,
    // and every piece of the command line the server will have — never a
    // value.
    #[test]
    fn a_server_is_offered_by_names_and_command_lines_alone() {
        let entry = json!({
            "command": "npx",
            "args": ["-y", "server-github", "--note", "a b"],
            "env": { "GITHUB_PAT": "mock-token", "PATH_EXTRA": "/opt/bin" }
        });
        let found = found_in("github", &entry).unwrap();
        assert!(found.bare);
        let destination = Destination {
            lockbox: "work".into(),
            taken: ["github".to_string()].into(),
        };
        let offer = found.offer(Path::new("/opt/Rowel App/rowel-cli"), &destination, true);
        assert_eq!(offer.launch, "'/opt/Rowel App/rowel-cli' run");
        assert_eq!(offer.line, "npx -y server-github --note 'a b'");
        assert_eq!(
            offer.vars,
            [
                PlaintextVar {
                    name: "GITHUB_PAT".into(),
                    secret: true,
                    flag: "--env GITHUB_PAT=rowel://work/github-2/body.GITHUB_PAT".into()
                },
                PlaintextVar {
                    name: "PATH_EXTRA".into(),
                    secret: false,
                    flag: "--env PATH_EXTRA=rowel://work/github-2/body.PATH_EXTRA".into()
                }
            ]
        );
        assert!(!serde_json::to_string(&offer)
            .unwrap()
            .contains("mock-token"));
    }

    #[test]
    fn a_name_reads_like_a_secret_by_its_words() {
        for name in [
            "OPENAI_API_KEY",
            "GITHUB_TOKEN",
            "CLIENT_SECRET",
            "DB_PASSWORD",
            "GH_PAT",
            "AUTH_HEADER",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "apikey",
        ] {
            assert!(looks_secret(name), "{name}");
        }
        for name in ["PATH", "LOG_LEVEL", "PATTERN", "NODE_ENV", "PORT"] {
            assert!(!looks_secret(name), "{name}");
        }
    }

    // An item's title is the server's name unless a title with that slug is
    // already in the lockbox, so the placeholders name one item.
    #[test]
    fn an_items_title_never_repeats_a_slug_in_the_lockbox() {
        let destination = Destination {
            lockbox: "work".into(),
            taken: ["github".to_string(), "github-2".to_string()].into(),
        };
        assert_eq!(destination.title("GitHub"), "GitHub 3");
        assert_eq!(destination.title("linear"), "linear");
        assert_eq!(destination.title("!!"), "MCP server");
    }

    // The new launch is the tool's `run` with a flag per secured variable,
    // then `--` and the launch the server had; the secured variables leave
    // its `env`, and everything else in the entry stays.
    #[test]
    fn the_entry_launches_through_rowel_run_without_the_secured_values() {
        let entry = json!({
            "type": "stdio",
            "command": "npx",
            "args": ["-y", "server-github"],
            "env": { "GITHUB_TOKEN": "mock-token", "LOG_LEVEL": "debug" },
            "cwd": "/srv"
        });
        let refs = [(
            "GITHUB_TOKEN".to_string(),
            "rowel://work/github/body.GITHUB_TOKEN".to_string(),
        )];
        let tool = Path::new("/bin/rowel-cli");
        assert_eq!(
            rewritten(&entry, tool, &refs),
            Some(json!({
                "type": "stdio",
                "command": "/bin/rowel-cli",
                "args": ["run", "--env", "GITHUB_TOKEN=rowel://work/github/body.GITHUB_TOKEN", "--", "npx", "-y", "server-github"],
                "env": { "LOG_LEVEL": "debug" },
                "cwd": "/srv"
            }))
        );
        assert_eq!(kept_env(&entry, &refs), ["LOG_LEVEL=debug"]);

        let all = json!({ "command": "x", "env": { "GITHUB_TOKEN": "mock-token" } });
        let rewritten = rewritten(&all, tool, &refs).unwrap();
        assert!(rewritten.get("env").is_none(), "an emptied env goes");
        assert!(found_in("x", &rewritten).is_none());
    }

    #[test]
    fn a_value_is_read_only_for_a_variable_in_plain_text() {
        let entry = json!({
            "command": "x",
            "env": { "KEY": "mock-key", "DONE": "rowel://w/x/body.DONE" }
        });
        let values = values(&entry, &["KEY".to_string()]).unwrap();
        assert_eq!(values[0].0, "KEY");
        assert_eq!(values[0].1.as_str(), "mock-key");
        for name in ["DONE", "MISSING"] {
            let error = super::values(&entry, &[name.to_string()]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}");
        }
    }
}
