//! The tool hooks an agent runs `rowel hook pre` and `rowel hook post` from
//! (docs/cli.md#rowel-hook): put in the agent's hooks file when it is
//! connected and taken out when it is disconnected, the file changed in place
//! ([`file::edit`]) so every other hook in it stays.

use std::io;
use std::path::Path;

use serde_json::{json, Map, Value};

use rowel_broker::command::quote;

use super::file;

/// Where an agent keeps its hooks and how it lists them.
pub struct Hooks {
    /// Under the home directory.
    pub file: &'static str,
    /// The events before and after a tool runs.
    pub pre: &'static str,
    pub post: &'static str,
    /// The agent's name for its shell tool, the one the hooks are for.
    pub matcher: &'static str,
    pub shape: Shape,
}

/// How an event lists the commands it runs.
pub enum Shape {
    /// Claude Code's and Codex's: groups, each a matcher and the hooks it
    /// runs, `{ "matcher": "Bash", "hooks": [{ "type": "command", "command": … }] }`.
    Grouped,
    /// Cursor's: the commands themselves, each with its matcher, in a file
    /// that says its `version`.
    Flat,
}

const PHASES: [&str; 2] = ["pre", "post"];

impl Hooks {
    /// Hook the agent `platform` to the tool at `tool`, before and after its
    /// shell tool. Hooks of ours already there are replaced, so doing it
    /// twice leaves the file as doing it once.
    pub fn install(&self, home: &Path, platform: &str, tool: &Path) -> io::Result<()> {
        let path = home.join(self.file);
        file::edit(&path, |root| {
            self.strip(root, platform);
            if matches!(self.shape, Shape::Flat) {
                root.entry("version").or_insert(json!(1));
            }
            let hooks = root
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| file::unreadable(&path))?;
            for phase in PHASES {
                let command = format!(
                    "{} hook {phase} --platform {platform}",
                    quote(&tool.to_string_lossy())
                );
                hooks
                    .entry(self.event(phase))
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .ok_or_else(|| file::unreadable(&path))?
                    .push(self.listed(command));
            }
            Ok(())
        })
    }

    /// Take the agent `platform`'s hooks of ours out. A list or group left
    /// empty by that goes too; nothing else is touched, and a file with none
    /// of ours is not written.
    pub fn remove(&self, home: &Path, platform: &str) -> io::Result<()> {
        file::edit(&home.join(self.file), |root| {
            self.strip(root, platform);
            Ok(())
        })
    }

    fn event(&self, phase: &str) -> &'static str {
        if phase == "pre" {
            self.pre
        } else {
            self.post
        }
    }

    /// `command` as an event lists it.
    fn listed(&self, command: String) -> Value {
        match self.shape {
            Shape::Grouped => json!({
                "matcher": self.matcher,
                "hooks": [{ "type": "command", "command": command }],
            }),
            Shape::Flat => json!({ "command": command, "matcher": self.matcher }),
        }
    }

    /// Every hook of ours out of `root`, and whatever that leaves empty.
    fn strip(&self, root: &mut Map<String, Value>, platform: &str) {
        let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) else {
            return;
        };
        let before = hooks.len();
        for phase in PHASES {
            let event = self.event(phase);
            let Some(list) = hooks.get_mut(event).and_then(Value::as_array_mut) else {
                continue;
            };
            let ours = |hook: &Value| is_ours(hook, phase, platform);
            let had = list.len();
            match self.shape {
                Shape::Flat => list.retain(|hook| !ours(hook)),
                Shape::Grouped => list.retain_mut(|group| {
                    let Some(inner) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
                        return true;
                    };
                    let had = inner.len();
                    inner.retain(|hook| !ours(hook));
                    had == inner.len() || !inner.is_empty()
                }),
            }
            if list.is_empty() && had > 0 {
                hooks.remove(event);
            }
        }
        if hooks.is_empty() && before > 0 {
            root.remove("hooks");
        }
    }
}

/// Whether `hook` runs the tool's `hook {phase}` for `platform`, by whatever
/// path the tool had when it was written.
fn is_ours(hook: &Value, phase: &str, platform: &str) -> bool {
    hook.get("command")
        .and_then(Value::as_str)
        .is_some_and(|command| command.ends_with(&format!(" hook {phase} --platform {platform}")))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    const GROUPED: Hooks = Hooks {
        file: ".claude/settings.json",
        pre: "PreToolUse",
        post: "PostToolUse",
        matcher: "Bash",
        shape: Shape::Grouped,
    };

    const FLAT: Hooks = Hooks {
        file: ".cursor/hooks.json",
        pre: "preToolUse",
        post: "postToolUse",
        matcher: "Shell",
        shape: Shape::Flat,
    };

    fn read(home: &Path, hooks: &Hooks) -> Value {
        serde_json::from_str(&fs::read_to_string(home.join(hooks.file)).unwrap()).unwrap()
    }

    fn write(home: &Path, hooks: &Hooks, value: Value) {
        let path = home.join(hooks.file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, value.to_string()).unwrap();
    }

    // The hooks go in beside the user's own, in the shape the agent's
    // documentation gives, the tool by its full path; a second install
    // changes nothing, and removing them leaves the file as it was.
    #[test]
    fn grouped_hooks_go_in_beside_the_users_and_come_out_again() {
        let home = tempfile::tempdir().unwrap();
        let theirs = json!({
            "model": "opus",
            "hooks": {
                "PreToolUse": [
                    { "matcher": "Edit", "hooks": [{ "type": "command", "command": "lint" }] }
                ],
                "Stop": [{ "hooks": [{ "type": "command", "command": "notify" }] }]
            }
        });
        write(home.path(), &GROUPED, theirs.clone());
        let tool = Path::new("/Applications/Rowel.app/Contents/MacOS/rowel-cli");

        GROUPED.install(home.path(), "claude-code", tool).unwrap();
        let installed = read(home.path(), &GROUPED);
        assert_eq!(
            installed["hooks"]["PreToolUse"][1],
            json!({ "matcher": "Bash", "hooks": [{ "type": "command", "command": "/Applications/Rowel.app/Contents/MacOS/rowel-cli hook pre --platform claude-code" }] })
        );
        assert_eq!(
            installed["hooks"]["PostToolUse"],
            json!([{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "/Applications/Rowel.app/Contents/MacOS/rowel-cli hook post --platform claude-code" }] }])
        );
        assert_eq!(installed["hooks"]["Stop"], theirs["hooks"]["Stop"]);

        GROUPED.install(home.path(), "claude-code", tool).unwrap();
        assert_eq!(read(home.path(), &GROUPED), installed, "installed twice");

        GROUPED.remove(home.path(), "claude-code").unwrap();
        assert_eq!(read(home.path(), &GROUPED), theirs);
    }

    // A hook of ours the user moved into a group of their own leaves that
    // group, which stays for the rest; a tool that moved is still known as
    // ours, and a file that was not there is made with the hooks alone.
    #[test]
    fn only_our_hook_leaves_a_group_the_user_shares() {
        let home = tempfile::tempdir().unwrap();
        write(
            home.path(),
            &GROUPED,
            json!({ "hooks": { "PreToolUse": [{ "matcher": "Bash", "hooks": [
                { "type": "command", "command": "audit" },
                { "type": "command", "command": "/old/place/rowel-cli hook pre --platform claude-code" }
            ] }] } }),
        );
        GROUPED.remove(home.path(), "claude-code").unwrap();
        assert_eq!(
            read(home.path(), &GROUPED),
            json!({ "hooks": { "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "audit" }] }] } })
        );

        let fresh = tempfile::tempdir().unwrap();
        GROUPED
            .install(fresh.path(), "codex", Path::new("/opt/Rowel App/rowel-cli"))
            .unwrap();
        GROUPED.remove(fresh.path(), "codex").unwrap();
        assert_eq!(read(fresh.path(), &GROUPED), json!({}));
    }

    // Cursor's file lists the commands themselves and says its version; one
    // that says none is given 1, one that says another keeps it.
    #[test]
    fn flat_hooks_carry_the_files_version() {
        let home = tempfile::tempdir().unwrap();
        let tool = Path::new("/bin/rowel-cli");
        FLAT.install(home.path(), "cursor", tool).unwrap();
        assert_eq!(
            read(home.path(), &FLAT),
            json!({
                "version": 1,
                "hooks": {
                    "preToolUse": [{ "command": "/bin/rowel-cli hook pre --platform cursor", "matcher": "Shell" }],
                    "postToolUse": [{ "command": "/bin/rowel-cli hook post --platform cursor", "matcher": "Shell" }]
                }
            })
        );

        write(
            home.path(),
            &FLAT,
            json!({ "version": 2, "hooks": { "stop": [{ "command": "notify" }] } }),
        );
        FLAT.install(home.path(), "cursor", tool).unwrap();
        FLAT.remove(home.path(), "cursor").unwrap();
        assert_eq!(
            read(home.path(), &FLAT),
            json!({ "version": 2, "hooks": { "stop": [{ "command": "notify" }] } })
        );
    }

    // Nothing to take out writes nothing: no file is made, and one that
    // does not parse is not touched.
    #[test]
    fn a_file_without_our_hooks_is_not_written() {
        let home = tempfile::tempdir().unwrap();
        GROUPED.remove(home.path(), "claude-code").unwrap();
        assert!(!home.path().join(GROUPED.file).exists());

        let path = home.path().join(GROUPED.file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{ not json").unwrap();
        let error = GROUPED
            .install(home.path(), "claude-code", Path::new("/bin/rowel-cli"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ not json");
    }
}
