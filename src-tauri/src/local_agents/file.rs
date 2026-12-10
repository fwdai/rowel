//! An agent's JSON file, changed in place: parsed whole, changed, and
//! written back whole, so whatever else the agent keeps in it stays.

use std::fs;
use std::io;
use std::path::Path;

use serde_json::{json, Map, Value};

/// Change the top-level object of the JSON file at `path` and write it back
/// whole. A file that is not there starts empty; one that does not parse is
/// left as it is and the change refused, since writing it back would lose
/// what it held. A change that changes nothing writes nothing.
pub fn edit(
    path: &Path,
    change: impl FnOnce(&mut Map<String, Value>) -> io::Result<()>,
) -> io::Result<()> {
    let mut file: Value = match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|_| unreadable(path))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => json!({}),
        Err(e) => return Err(e),
    };
    let before = file.clone();
    change(file.as_object_mut().ok_or_else(|| unreadable(path))?)?;
    if file == before {
        return Ok(());
    }
    // Moved over the file whole, so the agent never reads half of one,
    // and readable by its owner only: the entries beside ours may carry
    // other servers' tokens, whatever the file allowed before.
    rowel_core::atomic::atomic_write_private(path, format!("{file:#}\n").as_bytes())
        .map_err(|e| io::Error::other(e.to_string()))
}

/// The refusal for a file that is not the JSON it should be: one that does
/// not parse, or holds something other than an object where one belongs.
pub fn unreadable(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{} is not the JSON it should be", path.display()),
    )
}
