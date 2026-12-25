//! Reading a `.env` file off disk for the env kind. A dropped or picked path
//! comes in; its text goes back out to become the draft's body. The file is
//! never parsed here — the frontend owns the format — and never logged: the
//! contents are the secret.
//!
//! Where the app makes an env item of a file itself, rather than through the
//! editor, the item is built here too ([`new_entry`]), under the title a drop
//! of the same file is given for its draft ([`propose_title`]).

use std::path::Path;

use serde::Serialize;
use tauri::State;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};
use crate::grants::{PathGrants, Purpose};
use crate::models::Entry;
use crate::state::AppState;
use crate::storage::read_regular_file_capped;
use crate::store::migrate;

// A real .env is a few kilobytes. Anything past this is not one, and reading
// it whole into the webview would only ever be a mistake.
pub(crate) const MAX_BYTES: u64 = 1024 * 1024;

#[derive(Serialize, PartialEq, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct EnvFile {
    pub file_name: String,
    pub body: String,
    /// The title proposed for the item the file becomes ([`propose_title`]).
    pub title: String,
}

// What the file is called, never what is in it.
impl std::fmt::Debug for EnvFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvFile")
            .field("file_name", &self.file_name)
            .finish_non_exhaustive()
    }
}

/// `.env`, `.env.local`, `production.env` — what the env kind is named like.
/// Mirrors `isEnvFileName` in `src/kinds/env/ingest.ts`, which is what the
/// drop target and the editor decide by.
fn is_env_file_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == ".env"
        || name
            .strip_prefix(".env.")
            .is_some_and(|rest| !rest.is_empty())
        || name.ends_with(".env")
}

/// One `KEY=value` line — `[A-Za-z_][A-Za-z0-9_]*` up to the `=`, after an
/// optional `export`. The value is not read: whether the line *is* a variable
/// is all this decides.
fn is_var_line(line: &str) -> bool {
    let rest = match line.split_once(char::is_whitespace) {
        Some(("export", tail)) => tail.trim_start(),
        _ => line,
    };
    let Some((key, _)) = rest.split_once('=') else {
        return false;
    };
    is_name(key.trim_end())
}

/// `[A-Za-z_][A-Za-z0-9_]*`, what the env kind takes a variable's name to be.
pub(crate) fn is_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether text reads as a block of variables rather than as some other file —
/// the `looksLikeEnv` the frontend claims a drop by (`src/kinds/env/parse.ts`),
/// ported: more than one line, and at least one variable among them.
///
/// Stricter in one way, deliberately: every line that is not blank and not a
/// comment has to be a variable. The frontend asks only that *some* line is,
/// which a PEM key satisfies the moment its base64 ends in `=` padding, and
/// this is the check standing between the webview and a file it did not name.
/// The cost is a file whose values are quoted across several lines — and that
/// file is accepted by its name, like every other `.env`.
fn looks_like_env(text: &str) -> bool {
    let mut vars = 0;
    for line in text.lines() {
        let line = line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !is_var_line(line) {
            return false;
        }
        vars += 1;
    }
    vars > 0 && text.trim().contains('\n')
}

/// The title proposed for the env file at `path`: its folder, then which of
/// the project's environments it is, so `~/code/api/.env.production` is
/// `api · production`, a bare `.env` is `api` and `local.env` is `api ·
/// local`. The one place a title is proposed: a dropped or picked file's
/// draft takes it from [`EnvFile`].
pub fn propose_title(path: &Path) -> String {
    let name_of = |path: Option<&Path>| {
        path.and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let name = name_of(Some(path));
    let parent = name_of(path.parent());
    let env = match name.strip_prefix(".env") {
        Some(rest) => rest.strip_prefix('.').unwrap_or(rest),
        None => {
            let cut = name.len().saturating_sub(".env".len());
            match name.get(cut..) {
                Some(tail) if tail.eq_ignore_ascii_case(".env") => &name[..cut],
                _ => &name,
            }
        }
    };
    [parent.as_str(), env]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

/// A new env item holding `body`, the text of the file at `path` verbatim,
/// under a fresh id, titled as [`propose_title`] proposes and carrying the
/// file's name, stamped now as a save stamps an entry.
#[cfg_attr(not(desktop), allow(dead_code))]
pub fn new_entry(path: &Path, body: String) -> Entry {
    let now = super::vault::now();
    let mut entry = Entry::default();
    entry.id = migrate::new_entry_id();
    entry.kind = "env".into();
    entry.title = propose_title(path);
    entry.file_name = path.file_name().map(|n| n.to_string_lossy().into_owned());
    entry.body = Some(body);
    entry.created_at = Some(now.clone());
    entry.updated_at = Some(now);
    entry
}

// The command's body, split out so the refusals can be tested without a Tauri
// runtime around them.
pub fn read_env_text(path: &Path) -> Result<EnvFile> {
    let bytes = read_regular_file_capped(path, MAX_BYTES)?;
    // A file that is refused has still been read, and is scrubbed on its way out.
    let mut body = String::from_utf8(bytes).map_err(|refused| {
        refused.into_bytes().zeroize();
        Error::FileNotText
    })?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Whatever path arrives is read whole and handed back, so what leaves here
    // is held to being an env file: named like one, or — since the drop target
    // claims a file that merely reads like one — written like one. A key, a
    // password database, a shell history is neither, and stays on disk.
    if !is_env_file_name(&file_name) && !looks_like_env(&body) {
        body.zeroize();
        return Err(Error::Unsupported(format!(
            "{file_name} is not a .env file"
        )));
    }
    Ok(EnvFile {
        file_name,
        body,
        title: propose_title(path),
    })
}

// Small as `.env` files are, this is still a `stat` and a read of a path the
// user just pointed at — which may be a network mount. Off the IPC thread with
// everything else that touches the disk.
#[tauri::command]
pub async fn read_env_file(
    path: String,
    state: State<'_, AppState>,
    grants: State<'_, PathGrants>,
) -> Result<EnvFile> {
    // Whatever path comes in is read whole and handed to the webview, so this is
    // a read of the user's disk on the webview's say-so. Only an open vault may
    // ask for one — the drop target that calls this lives in the unlocked shell,
    // and a locked app has no business reading files for anybody — and only for
    // a path the user chose as an env file: dropped on the window or picked
    // through the env `pick_file`, either of which granted it for this read
    // (see `grants`). The name is gated too, in `read_env_text`. A lock while
    // the file is read discards the text: the session that asked for it is
    // gone.
    let epoch = super::unlocked_epoch(&state)?;
    if !grants.take(Path::new(&path), Purpose::Env) {
        return Err(crate::grants::not_chosen());
    }
    let file = super::blocking(move || read_env_text(Path::new(&path))).await?;
    super::same_session(&state, epoch)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    // The file keeps the name the test asked for — the name is what is being
    // tested — so the per-process part is the directory.
    fn scratch(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rowel-env-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn reads_a_small_utf8_file_with_its_name() {
        let path = scratch(".env.production", b"A=1\nB=two\n");
        let file = read_env_text(&path).unwrap();
        assert_eq!(file.body, "A=1\nB=two\n");
        assert_eq!(file.file_name, ".env.production");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn takes_every_shape_of_env_name() {
        for name in [
            ".env",
            ".env.local",
            ".env.production",
            "production.env",
            "LOCAL.ENV",
        ] {
            assert!(is_env_file_name(name), "{name}");
        }
    }

    #[test]
    fn refuses_a_file_that_is_not_named_like_an_env() {
        for name in [".envrc", "notes.txt", "id_ed25519", ".env.", "env"] {
            assert!(!is_env_file_name(name), "{name}");
        }
    }

    fn refusal(name: &str, bytes: &[u8]) {
        let path = scratch(name, bytes);
        let err = read_env_text(&path).unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{name}: {err}");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn refuses_a_private_key() {
        refusal(
            "id_ed25519",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\n\
              b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gt\n\
              ZWQyNTUxOQAAACDkQ8NRAAAAtHNzaC1lZDI1NTE5AAAAIORDw1E=\n\
              -----END OPENSSH PRIVATE KEY-----\n",
        );
    }

    #[test]
    fn refuses_prose_and_other_formats() {
        refusal("notes.txt", b"hello\nworld\n");
        refusal("config.json", b"{\n  \"token\": \"abc\"\n}\n");
        refusal(
            "passwd",
            b"root:*:0:0:System Administrator:/var/root:/bin/sh\n",
        );
    }

    // The drop target claims a file that reads like an env whatever it is
    // called, so the backend has to hand that same file back.
    #[test]
    fn takes_an_oddly_named_file_written_like_an_env() {
        let path = scratch("keys", b"# staging\nexport A=1\nDB_URL=postgres://x\n");
        let file = read_env_text(&path).unwrap();
        assert!(file.body.contains("DB_URL"));
        let _ = fs::remove_file(path);
    }

    // A name on the allowlist is enough by itself — an env file may hold
    // anything, including nothing.
    #[test]
    fn takes_an_env_name_whatever_is_in_it() {
        let path = scratch(".env.local", b"not a variable in sight\n");
        assert!(read_env_text(&path).is_ok());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn refuses_a_file_over_the_cap() {
        let path = scratch("big.env", &vec![b'x'; (MAX_BYTES + 1) as usize]);
        let err = read_env_text(&path).unwrap_err();
        assert!(matches!(err, Error::FileTooLarge), "{err}");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn proposes_the_title_a_drop_of_the_file_would() {
        for (path, title) in [
            ("/home/me/code/api/.env.production", "api · production"),
            ("/home/me/code/api/.env", "api"),
            ("/home/me/code/api/local.env", "api · local"),
            ("/home/me/code/api/LOCAL.ENV", "api · LOCAL"),
            (".env.staging", "staging"),
        ] {
            assert_eq!(propose_title(Path::new(path)), title, "{path}");
        }
    }

    #[test]
    fn a_new_entry_holds_the_file_verbatim_under_its_name() {
        let entry = new_entry(Path::new("/srv/api/.env.local"), "A=1\r\n# x\n".into());
        assert_eq!(entry.kind, "env");
        assert_eq!(entry.title, "api · local");
        assert_eq!(entry.file_name.as_deref(), Some(".env.local"));
        assert_eq!(entry.body.as_deref(), Some("A=1\r\n# x\n"));
        assert!(!entry.id.is_empty() && entry.created_at.is_some());
    }

    #[test]
    fn refuses_bytes_that_are_not_utf8() {
        let path = scratch("binary.env", &[0xff, 0xfe, b'A', b'=', b'1']);
        let err = read_env_text(&path).unwrap_err();
        assert!(matches!(err, Error::FileNotText), "{err}");
        let _ = fs::remove_file(path);
    }
}
