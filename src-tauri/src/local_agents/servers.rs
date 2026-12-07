//! The file an agent lists its MCP servers in: read in whichever format the
//! agent writes, and, for an agent with no command line to do it, written.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

pub enum Format {
    Json,
    /// Read only: an agent that keeps TOML has a command line that writes it.
    Toml,
}

/// Where an agent's servers are: `file` under the home directory, and the
/// `key` in it that holds them by name.
pub struct Servers {
    pub file: &'static str,
    pub format: Format,
    pub key: &'static str,
}

impl Servers {
    pub fn path(&self, home: &Path) -> PathBuf {
        home.join(self.file)
    }

    /// Whether the file lists a server called `name`. A file that is missing
    /// or does not parse lists none.
    pub fn has(&self, home: &Path, name: &str) -> bool {
        let Ok(text) = fs::read_to_string(self.path(home)) else {
            return false;
        };
        let file: Option<Value> = match self.format {
            Format::Json => serde_json::from_str(&text).ok(),
            Format::Toml => toml::from_str(&text).ok(),
        };
        file.is_some_and(|file| file[self.key].get(name).is_some())
    }

    /// List `entry` under `name`, in place of whatever had the name.
    pub fn set(&self, home: &Path, name: &str, entry: Value) -> io::Result<()> {
        self.edit(home, |servers| {
            servers.insert(name.to_string(), entry);
        })
    }

    /// Take `name` off the list; the rest of the file stays.
    pub fn remove(&self, home: &Path, name: &str) -> io::Result<()> {
        self.edit(home, |servers| servers.retain(|key, _| key != name))
    }

    /// Change the servers of a JSON file and write it back whole. A file that
    /// is not there starts empty; one that does not parse is left as it is
    /// and the change refused, since writing it back would lose what it held.
    fn edit(&self, home: &Path, change: impl FnOnce(&mut Map<String, Value>)) -> io::Result<()> {
        if !matches!(self.format, Format::Json) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{} is not written by the app", self.file),
            ));
        }
        let path = self.path(home);
        let unreadable = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not the JSON it should be", path.display()),
            )
        };
        let mut file: Value = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).map_err(|_| unreadable())?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => json!({}),
            Err(e) => return Err(e),
        };
        let servers = file
            .as_object_mut()
            .map(|root| root.entry(self.key).or_insert_with(|| json!({})))
            .and_then(Value::as_object_mut)
            .ok_or_else(unreadable)?;
        change(servers);

        // Moved over the file whole, so the agent never reads half of one,
        // and readable by its owner only: the entries beside ours may carry
        // other servers' tokens, whatever the file allowed before.
        rowel_core::atomic::atomic_write_private(&path, format!("{file:#}\n").as_bytes())
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVERS: Servers = Servers {
        file: "mcp.json",
        format: Format::Json,
        key: "mcpServers",
    };

    // A first entry makes the file; nothing else in a file that was there is
    // touched.
    #[test]
    fn an_entry_is_written_into_a_new_file_or_beside_what_was_there() {
        let home = tempfile::tempdir().unwrap();
        SERVERS
            .set(home.path(), "rowel", json!({ "command": "a" }))
            .unwrap();
        assert!(SERVERS.has(home.path(), "rowel"));

        fs::write(
            SERVERS.path(home.path()),
            r#"{ "theme": "dark", "mcpServers": { "other": {} } }"#,
        )
        .unwrap();
        SERVERS
            .set(home.path(), "rowel", json!({ "command": "b" }))
            .unwrap();
        let file: Value =
            serde_json::from_str(&fs::read_to_string(SERVERS.path(home.path())).unwrap()).unwrap();
        assert_eq!(
            file,
            json!({ "theme": "dark", "mcpServers": { "other": {}, "rowel": { "command": "b" } } })
        );
    }

    // A file that does not parse is the user's to mend: it is neither read
    // as holding the server nor written over.
    #[test]
    fn a_file_that_does_not_parse_is_left_alone() {
        let home = tempfile::tempdir().unwrap();
        let path = SERVERS.path(home.path());
        fs::write(&path, "{ not json").unwrap();

        assert!(!SERVERS.has(home.path(), "rowel"));
        let error = SERVERS.set(home.path(), "rowel", json!({})).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ not json");
    }

    // The file may hold other servers' tokens: a new one is its owner's
    // alone, and one that was stays so through a change.
    #[cfg(unix)]
    #[test]
    fn the_file_is_written_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let home = tempfile::tempdir().unwrap();
        let path = SERVERS.path(home.path());
        let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;

        SERVERS.set(home.path(), "rowel", json!({})).unwrap();
        assert_eq!(mode(), 0o600, "a new file");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        SERVERS.remove(home.path(), "rowel").unwrap();
        assert_eq!(mode(), 0o600, "one that was readable by others");
    }

    #[test]
    fn a_toml_file_is_read_and_never_written() {
        let home = tempfile::tempdir().unwrap();
        let servers = Servers {
            file: "config.toml",
            format: Format::Toml,
            key: "mcp_servers",
        };
        fs::write(
            servers.path(home.path()),
            "[mcp_servers.rowel]\ncommand = \"a\"\n",
        )
        .unwrap();

        assert!(servers.has(home.path(), "rowel"));
        assert!(!servers.has(home.path(), "other"));
        let error = servers.remove(home.path(), "rowel").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}
