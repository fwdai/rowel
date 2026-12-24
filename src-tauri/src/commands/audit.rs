use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::{Error, Result};
use crate::hibp;
use crate::models::{Audit, AuditItem, Entry};
use crate::session::live_records;
use crate::state::AppState;
use ring::hmac;
use ring::rand::SystemRandom;
use tauri::State;
use url::{Host, Url};
use zeroize::Zeroizing;
use zxcvbn::zxcvbn;

// zxcvbn scores 0-4; below 3 ("safely unguessable") is treated as weak. This
// replaces NIST-discredited composition rules and already accounts for length,
// dictionary words, keyboard walks and l33t substitutions.
const WEAK_SCORE: u8 = 3;

// Audit every password in the unlocked vault: strength (zxcvbn), reuse, and —
// when the user opts in — breach exposure (HIBP k-anonymity). Payloads are
// encrypted, so unsealing and the network call run off the UI thread.
#[tauri::command]
pub async fn get_audit(state: State<'_, AppState>, check_breaches: bool) -> Result<Audit> {
    // Collect the sealed payloads under the lock, then unseal + score off the UI
    // thread with the session payload cipher.
    let (cipher, payloads) = {
        let s = state.session.lock();
        // The id rides along: a payload only unseals on the row it was sealed for.
        let payloads: Vec<(String, Vec<u8>)> = live_records(s.store()?)?
            .into_iter()
            .map(|r| (r.id, r.payload))
            .collect();
        (s.payload_cipher()?, payloads)
    };
    super::blocking(move || {
        let entries = payloads.iter().map(|(id, p)| cipher.unseal(id, p));
        audit(entries, check_breaches)
    })
    .await
}

// What is kept of an entry once its password has been looked at. The password
// is not among it: two are compared by `digest`, an HMAC under a key made for
// this one audit and gone with it, and looked up by `sha1`, which is what the
// breach service indexes by and is taken only when the check is on.
struct Examined {
    id: String,
    score: u8,
    unsecured: bool,
    digest: [u8; 32],
    sha1: Option<Zeroizing<String>>,
}

// Only the password in use counts: the password history is never read here.
fn examine(entry: &Entry, key: &hmac::Key, check_breaches: bool) -> Option<Examined> {
    let password = entry.password.as_deref().filter(|p| !p.is_empty())?;
    let mut digest = [0; 32];
    digest.copy_from_slice(hmac::sign(key, password.as_bytes()).as_ref());
    Some(Examined {
        id: entry.id.clone(),
        score: u8::from(zxcvbn(password, &[]).score()),
        unsecured: entry.all_websites().iter().any(|w| sent_in_clear(&w.url)),
        digest,
        sha1: check_breaches.then(|| hibp::sha1_hex(password)),
    })
}

// Flag each non-empty password as weak / reused / breached. `entries` unseals
// as it is walked, and each entry is dropped, which scrubs it, before the next
// is opened: the vault's passwords are never in memory together.
fn audit(entries: impl Iterator<Item = Result<Entry>>, check_breaches: bool) -> Result<Audit> {
    let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
        .map_err(|_| Error::Crypto("no randomness for the audit".into()))?;
    let mut examined = Vec::new();
    for entry in entries {
        examined.extend(examine(&entry?, &key, check_breaches));
    }

    let breaches = if check_breaches {
        hibp::check_all(
            examined
                .iter()
                .filter_map(|e| Some(e.sha1.as_ref()?.as_str())),
        )
    } else {
        HashMap::new()
    };

    // A password more than one entry holds gets a reuse group, numbered from 1
    // in order of first appearance so the same entries always number the same
    // way. Only the number leaves this function: nothing derived from the
    // password is used as the group's id.
    let mut holders: HashMap<[u8; 32], usize> = HashMap::new();
    for e in &examined {
        *holders.entry(e.digest).or_default() += 1;
    }
    let mut groups: HashMap<[u8; 32], u32> = HashMap::new();
    for e in &examined {
        if holders[&e.digest] > 1 {
            let next = groups.len() as u32 + 1;
            groups.entry(e.digest).or_insert(next);
        }
    }

    Ok(examined
        .iter()
        .map(|e| {
            let reuse_group = groups.get(&e.digest).copied();
            let breach_count = e
                .sha1
                .as_ref()
                .and_then(|hash| breaches.get(hash.as_str()).copied().flatten());
            (
                e.id.clone(),
                AuditItem {
                    score: e.score,
                    is_weak: e.score < WEAK_SCORE,
                    is_repeating: reuse_group.is_some(),
                    breached: breach_count.is_some_and(|n| n > 0),
                    reuse_group,
                    breach_count,
                    unsecured: e.unsecured,
                },
            )
        })
        .collect())
}

// Whether a login at this address sends its password unencrypted: plain http,
// to a host out on the public network. A router, a NAS or a dev server —
// localhost, a private or link-local address, a bare or local-only name — is
// left alone: it rarely has https to switch to, and the network it crosses is
// the user's own. An address with no scheme, or one that does not parse, says
// nothing either way.
fn sent_in_clear(website: &str) -> bool {
    let Ok(url) = Url::parse(website.trim()) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    match url.host() {
        Some(Host::Domain(name)) => {
            let name = name.trim_end_matches('.');
            name.contains('.') && !LOCAL_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
        }
        Some(Host::Ipv4(ip)) => !is_local_v4(ip),
        Some(Host::Ipv6(ip)) => !is_local_v6(ip),
        None => false,
    }
}

// An IPv4 address that is not out on the public network: this machine
// (loopback, or the unspecified address a dev server binds), a private or
// link-local network, or the shared range (100.64.0.0/10) that carrier NAT and
// mesh VPNs hand out.
fn is_local_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || (a == 100 && b & 0xc0 == 64)
}

// The same for IPv6: loopback, unspecified, unique local (fc00::/7) and
// link-local (fe80::/10). An IPv4 address written as IPv6 (`::ffff:a.b.c.d`)
// is judged as the IPv4 address it is.
fn is_local_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_local_v4(v4);
    }
    let head = ip.segments()[0];
    ip.is_loopback() || ip.is_unspecified() || head & 0xfe00 == 0xfc00 || head & 0xffc0 == 0xfe80
}

// Names that only resolve on the local network or this machine.
const LOCAL_SUFFIXES: [&str; 5] = [".localhost", ".local", ".lan", ".internal", ".home.arpa"];

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn audit(entries: &[Entry], check_breaches: bool) -> Result<Audit> {
        super::audit(entries.iter().cloned().map(Ok), check_breaches)
    }

    fn entry(v: serde_json::Value) -> Entry {
        serde_json::from_value(v).unwrap()
    }

    // A plaintext login (payloads unseal to plaintext before audit runs).
    fn login(id: &str, password: &str) -> Entry {
        entry(json!({ "id": id, "type": "login", "title": "t", "password": password }))
    }

    #[test]
    fn skips_entries_without_password() {
        let entries = vec![
            entry(json!({ "id": "n", "type": "note", "title": "t", "note": "x" })),
            login("empty", ""),
        ];
        assert!(audit(&entries, false).unwrap().is_empty());
    }

    #[test]
    fn flags_weak_by_score() {
        let a = audit(&[login("1", "abc")], false).unwrap();
        assert!(a["1"].is_weak);
        assert!(a["1"].score < WEAK_SCORE);
        assert!(!a["1"].is_repeating);
        assert!(!a["1"].breached);
    }

    #[test]
    fn strong_passphrase_is_not_weak() {
        let a = audit(&[login("1", "correct horse battery staple")], false).unwrap();
        assert!(!a["1"].is_weak);
        assert!(a["1"].score >= WEAK_SCORE);
    }

    #[test]
    fn detects_repeating_passwords() {
        let a = audit(
            &[
                login("1", "Repeated1!"),
                login("2", "Repeated1!"),
                login("3", "Unique2@ab"),
            ],
            false,
        )
        .unwrap();
        assert!(a["1"].is_repeating);
        assert!(a["2"].is_repeating);
        assert!(!a["3"].is_repeating);
    }

    // What outlives an entry holds nothing of its password: equal passwords
    // meet only within one audit, under its key, and the breach service's hash
    // is not taken unless it is to be looked up.
    #[test]
    fn keeps_a_keyed_digest_and_not_the_password() {
        let key = |byte| hmac::Key::new(hmac::HMAC_SHA256, &[byte; 32]);
        let kept = |id, byte, check| examine(&login(id, "Repeated1!"), &key(byte), check).unwrap();

        let Examined {
            id,
            score: _,
            unsecured: _,
            digest,
            sha1,
        } = kept("1", 1, false);
        assert_eq!(id, "1");
        assert!(sha1.is_none());
        assert_eq!(digest, kept("2", 1, false).digest);
        assert_ne!(digest, kept("1", 2, false).digest);
        assert_eq!(
            kept("1", 1, true).sha1.unwrap().as_str(),
            hibp::sha1_hex("Repeated1!").as_str()
        );
    }

    // A row that does not open fails the audit rather than going uncounted.
    #[test]
    fn a_row_that_does_not_unseal_fails_the_audit() {
        let rows = [Ok(login("1", "abc")), Err(Error::Locked)];
        assert!(super::audit(rows.into_iter(), false).is_err());
    }

    // Each shared password is its own group, numbered by where it first
    // appears; a password no other entry holds has none.
    #[test]
    fn groups_entries_by_shared_password() {
        let a = audit(
            &[
                login("1", "Shared-B!x9"),
                login("2", "Unique2@ab"),
                login("3", "Shared-A!x9"),
                login("4", "Shared-B!x9"),
                login("5", "Shared-A!x9"),
            ],
            false,
        )
        .unwrap();
        assert_eq!(a["1"].reuse_group, Some(1));
        assert_eq!(a["4"].reuse_group, Some(1));
        assert_eq!(a["3"].reuse_group, Some(2));
        assert_eq!(a["5"].reuse_group, Some(2));
        assert_eq!(a["2"].reuse_group, None);
        for item in a.values() {
            assert_eq!(item.is_repeating, item.reuse_group.is_some());
        }
    }

    // Only the password in use is audited: one login's previous password being
    // another's current one is not reuse — it was rotated away from.
    #[test]
    fn previous_passwords_are_not_counted_as_reuse() {
        let mut rotated = login("1", "Unique2@ab");
        rotated.password_history = Some(vec![crate::models::PasswordHistoryItem {
            password: "Repeated1!".into(),
            replaced_at: "2026-01-01T00:00:00Z".into(),
        }]);
        let a = audit(&[rotated, login("2", "Repeated1!")], false).unwrap();
        assert!(!a["1"].is_repeating);
        assert!(!a["2"].is_repeating);
        assert_eq!(a["1"].reuse_group, None);
        assert_eq!(a["2"].reuse_group, None);
    }

    // Opt-out (check_breaches = false) makes no network call: no count, so
    // nothing reads as breached — nor as checked and clean.
    #[test]
    fn breach_check_is_skipped_when_opted_out() {
        let a = audit(&[login("1", "password")], false).unwrap();
        assert!(!a["1"].breached);
        assert_eq!(a["1"].breach_count, None);
    }

    // Plain http to a public host sends the password in the clear; https, a
    // local address and an address with no scheme are left alone.
    #[test]
    fn flags_plain_http_on_public_hosts_only() {
        for (website, unsecured) in [
            ("http://example.com/login", true),
            ("HTTP://Example.com", true),
            ("http://93.184.216.34", true),
            ("https://example.com", false),
            ("example.com", false),
            ("http://localhost:3000", false),
            ("http://router", false),
            ("http://nas.local", false),
            ("http://192.168.1.1", false),
            ("http://10.0.0.2:8080", false),
            ("http://127.0.0.1", false),
            ("http://[::1]:8080", false),
            ("http://[fd12:3456::1]", false),
            ("http://[2001:4860:4860::8888]", true),
            ("http://0.0.0.0:3000", false),
            ("http://[::]:3000", false),
            ("http://[::ffff:192.168.1.1]", false),
            ("http://[::ffff:127.0.0.1]", false),
            ("http://[::ffff:93.184.216.34]", true),
            ("http://100.64.0.7", false),
            ("", false),
        ] {
            assert_eq!(sent_in_clear(website), unsecured, "{website:?}");
        }

        let entry = entry(json!({
            "id": "1", "type": "login", "title": "t",
            "password": "correct horse battery staple", "website": "http://example.com"
        }));
        assert!(audit(&[entry, login("2", "Unique2@ab")], false).unwrap()["1"].unsecured);
    }

    // Any of a login's websites sends the password where it is typed, so one
    // on plain http flags the login whichever place in the list it has.
    #[test]
    fn flags_plain_http_on_any_website_of_a_login() {
        let with = |second: &str| {
            entry(json!({
                "id": "1", "type": "login", "title": "t",
                "password": "correct horse battery staple",
                "website": "https://example.com",
                "websites": [
                    {"url": "https://example.com", "match": "site"},
                    {"url": second, "match": "exact"}
                ]
            }))
        };
        assert!(audit(&[with("http://legacy.example.com")], false).unwrap()["1"].unsecured);
        assert!(!audit(&[with("https://legacy.example.com")], false).unwrap()["1"].unsecured);
        assert!(!audit(&[with("http://192.168.1.1")], false).unwrap()["1"].unsecured);
    }

    // The webview reads these names; an absent group or count is left out
    // rather than sent as null.
    #[test]
    fn serializes_camel_case_and_omits_absent_fields() {
        let item = |reuse_group: Option<u32>, breach_count: Option<u64>| AuditItem {
            score: 4,
            is_weak: false,
            is_repeating: reuse_group.is_some(),
            breached: false,
            reuse_group,
            breach_count,
            unsecured: false,
        };
        assert_eq!(
            serde_json::to_value(item(None, None)).unwrap(),
            json!({
                "score": 4,
                "isWeak": false,
                "isRepeating": false,
                "breached": false,
                "unsecured": false
            })
        );
        let shared = serde_json::to_value(item(Some(1), Some(0))).unwrap();
        assert_eq!(shared["reuseGroup"], 1);
        assert_eq!(shared["breachCount"], 0);
    }
}
