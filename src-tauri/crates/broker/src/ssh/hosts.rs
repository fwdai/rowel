//! A host, named the way the user's `~/.ssh/known_hosts` names it, so the
//! dialog can say "github.com". The name is a label and nothing more: a
//! grant or a rule is for the host's key (`grant::SshUse`), since any
//! program of the user's can write a name into that file. The file is read,
//! never written.

use ssh_key::known_hosts::{HostPatterns, KnownHosts};
use ssh_key::{HashAlg, PublicKey};

/// The user's `~/.ssh/known_hosts`, as text: empty when there is none.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn user_known_hosts() -> String {
    dirs::home_dir()
        .and_then(|home| std::fs::read_to_string(home.join(".ssh").join("known_hosts")).ok())
        .unwrap_or_default()
}

/// What to call the host whose key is `host_key`, by `known_hosts`: the first
/// plain name an entry for that key lists — not a pattern, not a negation,
/// and `[host]:port` as `host:port` — or, where every entry for it is hashed
/// (`HashKnownHosts`), or there is none, the key's `SHA256:…` fingerprint. A
/// marked entry (`@cert-authority`, `@revoked`) names nothing, and a line
/// that does not read is passed over.
pub fn host_name(known_hosts: &str, host_key: &PublicKey) -> String {
    KnownHosts::new(known_hosts)
        .filter_map(Result::ok)
        .filter(|entry| entry.marker().is_none())
        .filter(|entry| entry.public_key().key_data() == host_key.key_data())
        .find_map(|entry| match entry.host_patterns() {
            HostPatterns::Patterns(patterns) => patterns.iter().find_map(|p| plain_name(p)),
            HostPatterns::HashedName { .. } => None,
        })
        .unwrap_or_else(|| host_key.fingerprint(HashAlg::Sha256).to_string())
}

/// `pattern` as a host's name, when it names one host: no `*` or `?`, not a
/// negation, and a `[host]:port` read as `host:port` (`host` alone for the
/// default port, which is how ssh writes one).
fn plain_name(pattern: &str) -> Option<String> {
    if pattern.is_empty() || pattern.contains(['*', '?', '!']) {
        return None;
    }
    let Some(bracketed) = pattern.strip_prefix('[') else {
        return Some(pattern.to_string());
    };
    let (host, port) = bracketed.split_once("]:")?;
    match port {
        "22" => Some(host.to_string()),
        _ => Some(format!("{host}:{port}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::fixtures::ed25519;

    fn public(seed: u8) -> PublicKey {
        ed25519(seed, "").public_key().clone()
    }

    fn line(hosts: &str, key: &PublicKey) -> String {
        format!("{hosts} {}\n", key.to_openssh().unwrap())
    }

    #[test]
    fn a_host_is_the_first_plain_name_its_key_is_listed_under() {
        let (github, other) = (public(1), public(2));
        let file = [
            "# a comment, then a line that does not read\nnot a key line\n".to_string(),
            line("@revoked github.com", &github),
            line("other.example", &other),
            line(
                "*.github.com,!gist.github.com,github.com,140.82.112.3",
                &github,
            ),
        ]
        .concat();
        assert_eq!(host_name(&file, &github), "github.com");
        assert_eq!(host_name(&file, &other), "other.example");
    }

    #[test]
    fn a_port_other_than_22_stays_with_the_host() {
        let key = public(1);
        assert_eq!(
            host_name(&line("[git.example]:2222", &key), &key),
            "git.example:2222"
        );
        assert_eq!(
            host_name(&line("[git.example]:22", &key), &key),
            "git.example"
        );
    }

    // A hashed entry hides the name from anyone reading the file, this app
    // included: the host is named by its key's fingerprint, as it is when
    // the file does not list the key at all.
    #[test]
    fn a_hashed_or_unlisted_host_is_named_by_its_fingerprint() {
        let key = public(1);
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let hashed = line(
            "|1|JfKTdBh7rNbXkVAQCRp4OQoPfmI=|USECr3SWf1JUPsms5AqfD5QfxkM=",
            &key,
        );
        assert_eq!(host_name(&hashed, &key), fingerprint);
        assert_eq!(host_name("", &key), fingerprint);
        assert!(fingerprint.starts_with("SHA256:"));
    }
}
