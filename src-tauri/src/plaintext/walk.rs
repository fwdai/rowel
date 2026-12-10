//! The `.env` files under one of the folders the user listed: walked a few
//! levels deep, past the folders that hold dependencies, build output and
//! version control rather than a project's own files, and never through a
//! link.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

/// How many levels under the folder a file may sit: a projects folder, a
/// project, and a few folders inside it.
const MAX_DEPTH: usize = 6;

/// Folders never gone into. Every other folder whose name starts with a dot
/// is passed by too.
const SKIPPED: [&str; 7] = [
    "node_modules",
    "target",
    "dist",
    "build",
    "vendor",
    ".git",
    ".venv",
];

/// The suffixes a `.env.<suffix>` file has when it is a template to copy
/// from, not a file with values in it.
const TEMPLATES: [&str; 3] = ["example", "sample", "template"];

/// The `.env` files under `root`, in walk order. A folder that cannot be read
/// is passed by, and a `root` that is itself a link is not gone through, as
/// no link under it is.
pub fn env_files(root: &Path) -> Vec<PathBuf> {
    WalkDir::new(root)
        .follow_root_links(false)
        .max_depth(MAX_DEPTH)
        .into_iter()
        .filter_entry(|entry| {
            entry.depth() == 0 || !(entry.file_type().is_dir() && skipped(entry.file_name()))
        })
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_file() && is_env_file(entry.file_name()))
        .map(walkdir::DirEntry::into_path)
        .collect()
}

fn skipped(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    name.starts_with('.') || SKIPPED.contains(&name.as_ref())
}

/// `.env` and `.env.<suffix>`, except a template (`.env.example`,
/// `.env.local.sample`).
fn is_env_file(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    if name == ".env" {
        return true;
    }
    name.strip_prefix(".env.").is_some_and(|suffix| {
        !suffix.is_empty() && !suffix.split('.').any(|part| TEMPLATES.contains(&part))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn touch(root: &Path, path: &str) {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "A=1\n").unwrap();
    }

    fn found(root: &Path) -> Vec<String> {
        let mut found: Vec<String> = env_files(root)
            .iter()
            .map(|path| {
                path.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        found.sort();
        found
    }

    #[test]
    fn finds_env_files_and_not_their_templates() {
        let root = tempfile::tempdir().unwrap();
        for path in [
            "api/.env",
            "api/.env.production",
            "api/.env.local",
            "api/.env.example",
            "api/.env.local.sample",
            "api/.env.template",
            "api/.envrc",
            "api/production.env",
            "web/apps/site/.env",
        ] {
            touch(root.path(), path);
        }
        assert_eq!(
            found(root.path()),
            [
                "api/.env",
                "api/.env.local",
                "api/.env.production",
                "web/apps/site/.env"
            ]
        );
    }

    #[test]
    fn passes_by_dependencies_build_output_and_dot_folders() {
        let root = tempfile::tempdir().unwrap();
        for folder in SKIPPED.iter().chain(&[".cache", ".idea"]) {
            touch(root.path(), &format!("api/{folder}/.env"));
        }
        touch(root.path(), "api/.env");
        assert_eq!(found(root.path()), ["api/.env"]);
    }

    #[test]
    fn stops_at_the_depth_cap() {
        let root = tempfile::tempdir().unwrap();
        touch(root.path(), "1/2/3/4/5/.env");
        touch(root.path(), "1/2/3/4/5/6/.env");
        assert_eq!(found(root.path()), ["1/2/3/4/5/.env"]);
    }

    #[cfg(unix)]
    #[test]
    fn follows_no_link() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        touch(elsewhere.path(), "project/.env");
        std::os::unix::fs::symlink(elsewhere.path().join("project"), root.path().join("linked"))
            .unwrap();
        std::os::unix::fs::symlink(
            elsewhere.path().join("project/.env"),
            root.path().join(".env"),
        )
        .unwrap();
        assert!(found(root.path()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn goes_through_no_link_given_as_the_folder_itself() {
        let root = tempfile::tempdir().unwrap();
        touch(root.path(), "project/.env");
        let link = root.path().join("linked");
        std::os::unix::fs::symlink(root.path().join("project"), &link).unwrap();
        assert!(env_files(&link).is_empty());
        assert_eq!(env_files(&root.path().join("project")).len(), 1);
    }
}
