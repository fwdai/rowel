//! What a check looks at in the home folder: the private keys at the top of
//! `~/.ssh` that open without a passphrase, and three files tools keep a
//! credential in, each asked only whether it holds one.

use std::path::{Path, PathBuf};

use super::Kind;

/// Whether a file's text holds a credential.
pub type Holds = fn(&str) -> bool;

/// The three files that are reported and never moved, where each lives under
/// the home folder, and the question each is asked.
pub const CREDENTIAL_FILES: [(Kind, &str, Holds); 3] = [
    (Kind::Aws, ".aws/credentials", holds_aws_key),
    (Kind::Npmrc, ".npmrc", holds_npm_token),
    (Kind::Netrc, ".netrc", holds_netrc_password),
];

/// The regular files at the top of `~/.ssh` — not a link, not a folder —
/// in name order. Which of them are keys is the caller's to read.
pub fn ssh_files(home: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(home.join(".ssh")) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .collect();
    files.sort();
    files
}

/// `key = value` lines of an INI-like file, section headers and `#` or `;`
/// comments passed by.
fn pairs(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().filter_map(|line| {
        let line = line.trim();
        if line.starts_with(['#', ';', '[']) {
            return None;
        }
        let (key, value) = line.split_once('=')?;
        Some((key.trim(), value.trim()))
    })
}

/// `~/.aws/credentials` holds an access key: a profile has a secret key.
fn holds_aws_key(text: &str) -> bool {
    pairs(text)
        .any(|(key, value)| key.eq_ignore_ascii_case("aws_secret_access_key") && !value.is_empty())
}

/// `~/.npmrc` holds a registry token: an `_authToken` or `_auth`, written out
/// rather than read from the environment (`${NPM_TOKEN}`).
fn holds_npm_token(text: &str) -> bool {
    pairs(text).any(|(key, value)| {
        (key.ends_with("_authToken") || key.ends_with("_auth"))
            && !value.is_empty()
            && !value.starts_with("${")
    })
}

/// `~/.netrc` holds a password: a `password` token with one after it, on
/// lines that are not `#` comments.
fn holds_netrc_password(text: &str) -> bool {
    let mut tokens = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .flat_map(str::split_whitespace);
    while let Some(token) = tokens.next() {
        if token == "password" {
            return tokens.next().is_some();
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_aws_file_holds_a_key_when_a_profile_has_a_secret() {
        assert!(holds_aws_key(
            "[default]\naws_access_key_id = AKIAEXAMPLE\naws_secret_access_key = wJalrEXAMPLE\n"
        ));
        assert!(!holds_aws_key("[default]\nregion = eu-west-1\n"));
        assert!(!holds_aws_key(
            "[sso]\nsso_start_url = https://x\naws_secret_access_key =\n"
        ));
        assert!(!holds_aws_key("# aws_secret_access_key = old\n"));
    }

    #[test]
    fn an_npmrc_holds_a_token_written_out() {
        assert!(holds_npm_token(
            "//registry.npmjs.org/:_authToken=npm_abc123\n"
        ));
        assert!(holds_npm_token("_auth = dXNlcjpwYXNz\n"));
        assert!(!holds_npm_token(
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"
        ));
        assert!(!holds_npm_token(
            "registry=https://registry.npmjs.org/\n; _authToken=x\n"
        ));
    }

    #[test]
    fn a_netrc_holds_a_password_after_its_token() {
        assert!(holds_netrc_password(
            "machine api.example.com\n  login me\n  password s3cret\n"
        ));
        assert!(holds_netrc_password("machine h login me password s3cret"));
        assert!(!holds_netrc_password("machine h login me\n"));
        assert!(!holds_netrc_password("machine h login me password"));
        assert!(!holds_netrc_password(
            "# password removed\n# machine h login me password old\n"
        ));
        assert!(holds_netrc_password(
            "# password below\nmachine h login me\n  password s3cret\n"
        ));
    }

    #[test]
    fn only_the_regular_files_at_the_top_of_dot_ssh_are_listed() {
        let home = tempfile::tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        std::fs::create_dir_all(ssh.join("sub")).unwrap();
        std::fs::write(ssh.join("id_ed25519"), "key").unwrap();
        std::fs::write(ssh.join("config"), "Host *").unwrap();
        std::fs::write(ssh.join("sub/id_rsa"), "key").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(ssh.join("id_ed25519"), ssh.join("linked")).unwrap();

        let names: Vec<_> = ssh_files(home.path())
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["config", "id_ed25519"]);
        assert!(ssh_files(&home.path().join("nowhere")).is_empty());
    }
}
