//! An agent's JSON file, changed in place: parsed whole, changed, and
//! written back whole, so whatever else the agent keeps in it stays — and
//! not written over a version the agent wrote meanwhile, since an open
//! session of the agent writes the same file.

use std::fs;
use std::io;
use std::path::Path;

use serde_json::{json, Map, Value};

/// How many times a change is made to the file as it stands before the
/// agent writing it in between each time is given up on.
const TRIES: usize = 2;

/// Change the top-level object of the JSON file at `path` and write it back
/// whole. A file that is not there starts empty; one that does not parse is
/// left as it is and the change refused, since writing it back would lose
/// what it held. A change that changes nothing writes nothing. Just before
/// the write the file is read again: one that changed since it was read is
/// read once more and `change` made to it anew, and one that changed again
/// is left to the agent, the change refused with a request to try again.
pub fn edit(
    path: &Path,
    mut change: impl FnMut(&mut Map<String, Value>) -> io::Result<()>,
) -> io::Result<()> {
    for _ in 0..TRIES {
        let read = bytes(path)?;
        let mut file: Value = match &read {
            Some(text) => serde_json::from_slice(text).map_err(|_| unreadable(path))?,
            None => json!({}),
        };
        let before = file.clone();
        change(file.as_object_mut().ok_or_else(|| unreadable(path))?)?;
        if file == before {
            return Ok(());
        }
        if bytes(path)? != read {
            continue;
        }
        // Moved over the file whole, so the agent never reads half of one,
        // and readable by its owner only: the entries beside ours may carry
        // other servers' tokens, whatever the file allowed before.
        return rowel_core::atomic::atomic_write_private(path, format!("{file:#}\n").as_bytes())
            .map_err(|e| io::Error::other(e.to_string()));
    }
    Err(io::Error::new(
        io::ErrorKind::ResourceBusy,
        format!(
            "{} kept changing while Rowel was writing it; try again",
            path.display()
        ),
    ))
}

/// The refusal for a file that is not the JSON it should be: one that does
/// not parse, or holds something other than an object where one belongs.
pub fn unreadable(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{} is not the JSON it should be", path.display()),
    )
}

/// The file's bytes, or `None` when it is not there.
fn bytes(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: &Path) -> Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    // The agent writing the file between the read and the write: the change
    // is made again to what the agent wrote, and both are kept.
    #[test]
    fn a_file_the_agent_wrote_meanwhile_gets_the_change_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        fs::write(&path, r#"{ "theme": "dark" }"#).unwrap();

        let mut made = 0;
        edit(&path, |root| {
            made += 1;
            if made == 1 {
                fs::write(&path, r#"{ "theme": "light", "tips": 3 }"#).unwrap();
            }
            root.insert("ours".into(), json!(true));
            Ok(())
        })
        .unwrap();
        assert_eq!(made, 2);
        assert_eq!(
            read(&path),
            json!({ "theme": "light", "tips": 3, "ours": true })
        );
    }

    // An agent that writes it every time wins: the file keeps its write and
    // the change is refused, to be tried again.
    #[test]
    fn a_file_that_keeps_changing_is_left_to_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        fs::write(&path, "{}").unwrap();

        let mut made = 0;
        let error = edit(&path, |root| {
            made += 1;
            fs::write(&path, format!(r#"{{ "write": {made} }}"#)).unwrap();
            root.insert("ours".into(), json!(true));
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
        assert!(error.to_string().contains("try again"));
        assert_eq!(read(&path), json!({ "write": TRIES }));
    }
}
