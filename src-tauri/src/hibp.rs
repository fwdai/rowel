//! HaveIBeenPwned "Pwned Passwords" breach check via k-anonymity.
//!
//! We SHA-1 the password locally, then send **only the first 5 hex chars** of
//! that hash to the range API. The endpoint returns every suffix sharing that
//! prefix; we match our 35-char suffix locally. The full hash and the password
//! itself never leave the device. What crosses the IPC boundary is a count per
//! entry (how many times the password has been seen), or nothing when there
//! was no answer.

use std::collections::{HashMap, HashSet};

use futures_util::stream::{self, StreamExt};
use reqwest::Client;
use ring::digest;
use tauri::async_runtime::block_on;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";
const PREFIX_LEN: usize = 5;

// How many range requests are in flight at once. A vault can easily hold a few
// hundred distinct passwords, and one sequential round trip each is what made
// the breach check feel like it had hung; the bound is there so a large vault
// does not open a socket per password, nor hammer a public API.
const MAX_IN_FLIGHT: usize = 8;

// The most of a range response we will hold. A padded range is a few tens of
// KiB; a MiB is room to spare. The cap matters because `MAX_IN_FLIGHT` of these
// are buffered at once, and the endpoint is not ours: without it, an unbounded
// body (or eight) is buffered straight into memory.
const MAX_RANGE_BYTES: usize = 1024 * 1024;

// SHA-1 hex (uppercase, 40 chars) of the password. SHA-1 is required by the
// HIBP range API and is not used here for any security property.
pub fn sha1_hex(password: &str) -> Zeroizing<String> {
    Zeroizing::new(hex::encode_upper(digest::digest(
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        password.as_bytes(),
    )))
}

// k-anonymity split: the 5-char prefix is all that is ever sent.
fn split(hash: &str) -> (&str, &str) {
    hash.split_at(PREFIX_LEN)
}

fn range_url(prefix: &str) -> String {
    format!("{RANGE_URL}{prefix}")
}

// Range responses are `SUFFIX:count` lines. The count on our suffix's line, or
// 0 when the range does not list it. A line that names our suffix but carries
// no count that reads as a number (`SUFFIX:junk`, `SUFFIX:`, a bare `SUFFIX`)
// is an error: the range listed the password without saying how often, and
// that is no answer, not a clean one. Only our suffix's line is parsed, so a
// malformed line for any other suffix changes nothing.
fn breach_count(suffix: &str, body: &str) -> Result<u64> {
    for line in body.lines() {
        let (hash_suffix, count) = line.split_once(':').unwrap_or((line, ""));
        if hash_suffix.trim().eq_ignore_ascii_case(suffix) {
            return count
                .trim()
                .parse()
                .map_err(|_| Error::Other("HIBP range response has a malformed count".into()));
        }
    }
    Ok(0)
}

async fn fetch_range(client: &Client, prefix: &str) -> Result<String> {
    let mut resp = client
        .get(range_url(prefix))
        .header("User-Agent", "Rowel-Password-Manager")
        // Every range has a different number of suffixes, so the size of the
        // response alone tells someone watching the TLS stream which prefix
        // was asked for. With padding the API adds `SUFFIX:0` lines until each
        // response is within the same size band; `breach_count` reads a zero
        // count the same as an absent suffix, so the filler costs nothing.
        .header("Add-Padding", "true")
        .send()
        .await
        .map_err(|e| Error::Other(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(Error::Other(format!("HIBP {}", resp.status())));
    }
    // Capped while streaming, like every other download in the app — see
    // `sync::read_capped`. The body is ASCII `SUFFIX:count` lines, so a
    // lossy decode costs nothing and keeps the error cases to the two below.
    let body = crate::sync::read_capped(&mut resp, MAX_RANGE_BYTES)
        .await
        .map_err(|e| match e {
            Error::FileTooLarge => Error::Other("HIBP range response too large".into()),
            e => e,
        })?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

async fn times_pwned(client: &Client, hash: &str) -> Result<u64> {
    let (prefix, suffix) = split(hash);
    let body = fetch_range(client, prefix).await?;
    breach_count(suffix, &body)
}

// Check each unique password, given by its `sha1_hex`, once, `MAX_IN_FLIGHT` at a time, for how many
// times it has been seen. A network/API failure, or a range whose line for the
// password is malformed, maps to `None` (no answer), never to a clean 0, and
// the rest of the audit still works offline — which is also why the results
// are collected rather than short circuited: one prefix the CDN refuses must
// not cost the others their answer.
//
// Runs inside `block_on` on a blocking thread (see `commands::audit`), so the
// concurrency here is all on this one thread: nothing is spawned, the futures
// are simply polled together.
pub fn check_all<'a>(hashes: impl Iterator<Item = &'a str>) -> HashMap<&'a str, Option<u64>> {
    let client = crate::sync::http_client();
    let unique: HashSet<&str> = hashes.collect();
    block_on(
        stream::iter(unique)
            .map(|hash| {
                let client = &client;
                async move { (hash, times_pwned(client, hash).await.ok()) }
            })
            .buffer_unordered(MAX_IN_FLIGHT)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Known SHA-1 of "password".
    const PW_HASH: &str = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";

    #[test]
    fn hashes_uppercase_sha1() {
        assert_eq!(sha1_hex("password").as_str(), PW_HASH);
    }

    #[test]
    fn splits_into_5_char_prefix_and_35_char_suffix() {
        let (prefix, suffix) = split(PW_HASH);
        assert_eq!(prefix.len(), 5);
        assert_eq!(suffix.len(), 35);
        assert_eq!(format!("{prefix}{suffix}"), PW_HASH);
    }

    // The guarantee: the outbound URL carries only the 5-char prefix — never the
    // suffix, the full hash, or the password.
    #[test]
    fn request_url_leaks_only_the_prefix() {
        let (prefix, suffix) = split(PW_HASH);
        let url = range_url(prefix);
        assert_eq!(url, "https://api.pwnedpasswords.com/range/5BAA6");
        assert!(url.contains(prefix));
        assert!(!url.contains(suffix));
        assert!(!url.contains(PW_HASH));
    }

    #[test]
    fn reads_the_count_on_our_suffix() {
        let (_, suffix) = split(PW_HASH);
        let body = format!("00000A:1\r\n{suffix}:9999\r\n00000B:0\r\n");
        assert_eq!(breach_count(suffix, &body).unwrap(), 9999);
    }

    #[test]
    fn matches_suffix_case_insensitively() {
        let (_, suffix) = split(PW_HASH);
        let body = format!("00000A:1\r\n{}:42\r\n", suffix.to_lowercase());
        assert_eq!(breach_count(suffix, &body).unwrap(), 42);
    }

    #[test]
    fn absent_suffix_counts_zero() {
        let (_, suffix) = split(PW_HASH);
        assert_eq!(breach_count(suffix, "00000A:5").unwrap(), 0);
        assert_eq!(breach_count(suffix, "").unwrap(), 0);
    }

    // `Add-Padding` lines carry a zero count; one on our suffix is no sighting.
    #[test]
    fn zero_padded_suffix_counts_zero() {
        let (_, suffix) = split(PW_HASH);
        let body = format!("00000A:5\r\n{suffix}:0");
        assert_eq!(breach_count(suffix, &body).unwrap(), 0);
    }

    // Our suffix listed without a usable count is no answer, never a clean 0.
    #[test]
    fn malformed_count_on_our_suffix_is_an_error() {
        let (_, suffix) = split(PW_HASH);
        for line in [
            format!("{suffix}:not-a-number"),
            format!("{suffix}:-3"),
            format!("{suffix}:"),
            suffix.to_string(),
        ] {
            let body = format!("00000A:1\r\n{line}\r\n00000B:0\r\n");
            assert!(breach_count(suffix, &body).is_err(), "{line:?}");
        }
    }

    #[test]
    fn malformed_line_for_another_suffix_leaves_ours_alone() {
        let (_, suffix) = split(PW_HASH);
        let body = format!("00000A:not-a-number\r\n00000B\r\n{suffix}:7\r\n");
        assert_eq!(breach_count(suffix, &body).unwrap(), 7);
        assert_eq!(
            breach_count(suffix, "00000A:not-a-number\r\n00000B").unwrap(),
            0
        );
    }
}
