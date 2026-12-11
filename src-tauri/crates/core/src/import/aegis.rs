//! Aegis Authenticator's export, the plain JSON one (`aegis-export-*.json`,
//! written with encryption off): `{"version":1,"header":{…},"db":{"entries":[…]}}`.
//! Each entry is a code type, the account (`name`), the `issuer`, a note and
//! the generator's `info`. An encrypted export keeps `db` as a base64 string
//! sealed under the Aegis password; it is not opened here — the result is
//! marked encrypted, so the user is asked for an export without encryption.

use serde::Deserialize;

use super::authenticator::{account_entry, HOTP_REFUSED};
use super::{non_empty, ImportResult, ImportedEntry, Importer};
use crate::otp::{OtpAlgorithm, OtpParams, DEFAULT_DIGITS, DEFAULT_PERIOD};

pub struct Aegis;

#[derive(Deserialize)]
struct Export {
    #[serde(default)]
    db: serde_json::Value,
}

#[derive(Deserialize)]
struct Db {
    #[serde(default, deserialize_with = "super::null_to_default")]
    entries: Vec<Entry>,
}

// Read leniently, as every adapter is: one odd member must not cost the file.
#[derive(Deserialize)]
struct Entry {
    #[serde(default, rename = "type", deserialize_with = "super::lenient_string")]
    kind: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_string")]
    issuer: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_string")]
    note: Option<String>,
    #[serde(default, deserialize_with = "super::null_to_default")]
    info: Info,
}

#[derive(Deserialize, Default)]
struct Info {
    #[serde(default, deserialize_with = "super::lenient_string")]
    secret: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_string")]
    algo: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_u64")]
    digits: Option<u64>,
    #[serde(default, deserialize_with = "super::lenient_u64")]
    period: Option<u64>,
}

impl Importer for Aegis {
    fn parse(&self, bytes: &[u8]) -> ImportResult {
        let mut result = ImportResult::default();
        let export: Export = match serde_json::from_slice(bytes) {
            Ok(e) => e,
            Err(e) => {
                result.push_err(0, format!("invalid Aegis JSON: {e}"));
                return result;
            }
        };
        if export.db.is_string() {
            result.encrypted = true;
            return result;
        }
        let db: Db = match serde_json::from_value(export.db) {
            Ok(db) => db,
            Err(e) => {
                result.push_err(0, format!("invalid Aegis JSON: {e}"));
                return result;
            }
        };
        for (i, entry) in db.entries.into_iter().enumerate() {
            match entry_of(entry) {
                Ok(entry) => result.entries.push(entry),
                Err(message) => result.push_err(i + 1, message),
            }
        }
        result
    }
}

fn entry_of(entry: Entry) -> Result<ImportedEntry, String> {
    // Aegis also keeps Steam, Yandex and mOTP codes, each generated its own
    // way; only the RFC 6238 one is generated here.
    match entry
        .kind
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("totp") => {}
        Some("hotp") => return Err(HOTP_REFUSED.into()),
        Some(other) => return Err(format!("{other} codes are not supported")),
    }
    let info = entry.info;
    let params = OtpParams {
        secret: info.secret.unwrap_or_default(),
        digits: match info.digits {
            Some(d) => u32::try_from(d).map_err(|_| format!("unsupported otp digits: {d}"))?,
            None => DEFAULT_DIGITS,
        },
        period: info.period.unwrap_or(DEFAULT_PERIOD),
        algorithm: match info.algo {
            Some(algo) => OtpAlgorithm::parse(&algo).map_err(|e| e.to_string())?,
            None => OtpAlgorithm::default(),
        },
    };
    let mut imported = account_entry(entry.issuer, entry.name, params)?;
    imported.notes = non_empty(entry.note);
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otp;

    // An export as Aegis 3 writes it with encryption off, trimmed to what
    // varies: icons and group uuids are not read.
    const PLAIN: &str = r#"{
      "version": 1,
      "header": { "slots": null, "params": null },
      "db": {
        "version": 3,
        "entries": [
          { "type": "totp", "uuid": "01e5ab4f-6cb0-4b4f-9f60-5b2b14c8c7e1",
            "name": "octocat", "issuer": "GitHub", "note": "", "favorite": true,
            "icon": null,
            "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "period": 30 },
            "groups": [] },
          { "type": "totp", "uuid": "8d2c6a43-1f7a-4d47-a0e5-0c0c5c3f0b1a",
            "name": "alice@acme.io", "issuer": "Acme", "note": "the work one",
            "icon": null,
            "info": { "secret": "gezd gnbv gy3t qojq", "algo": "SHA256", "digits": 8, "period": 60 },
            "groups": [] },
          { "type": "hotp", "uuid": "a1",
            "name": "bob", "issuer": "Bank",
            "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "counter": 3 } },
          { "type": "steam", "uuid": "a2",
            "name": "gamer", "issuer": "Steam",
            "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 5, "period": 30 } },
          { "type": "totp", "uuid": "a3", "name": "broken", "issuer": "Nowhere",
            "info": { "secret": "not base32!", "algo": "SHA1", "digits": 6, "period": 30 } }
        ],
        "groups": []
      }
    }"#;

    // What an encrypted export looks like: the same header with its key slots
    // filled in, and `db` a base64 string.
    const ENCRYPTED: &str = r#"{
      "version": 1,
      "header": {
        "slots": [{ "type": 1, "uuid": "x", "key": "00", "key_params": { "nonce": "00", "tag": "00" },
                    "n": 32768, "r": 8, "p": 1, "salt": "00", "repaired": true }],
        "params": { "nonce": "000000000000000000000000", "tag": "00000000000000000000000000000000" }
      },
      "db": "dGhpcyBpcyBub3QgcmVhbGx5IGNpcGhlcnRleHQ="
    }"#;

    #[test]
    fn reads_every_time_based_account_with_its_parameters() {
        let r = Aegis.parse(PLAIN.as_bytes());
        assert!(!r.encrypted);
        assert_eq!(r.entries.len(), 2);
        let github = &r.entries[0];
        assert_eq!(github.title, "GitHub");
        assert_eq!(github.username.as_deref(), Some("octocat"));
        assert_eq!(github.otp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(github.notes, None);

        let acme = &r.entries[1];
        assert_eq!(acme.notes.as_deref(), Some("the work one"));
        let params = otp::parse(acme.otp.as_deref().unwrap()).unwrap();
        assert_eq!(params.secret, "GEZDGNBVGY3TQOJQ");
        assert_eq!(
            (params.digits, params.period, params.algorithm),
            (8, 60, OtpAlgorithm::Sha256)
        );

        let refused: Vec<_> = r
            .errors
            .iter()
            .map(|e| (e.row, e.message.as_str()))
            .collect();
        assert_eq!(refused[0], (3, HOTP_REFUSED));
        assert_eq!(refused[1], (4, "steam codes are not supported"));
        assert_eq!(refused[2].0, 5);
        assert_eq!(refused.len(), 3);
    }

    #[test]
    fn an_encrypted_export_is_marked_and_nothing_read() {
        let r = Aegis.parse(ENCRYPTED.as_bytes());
        assert!(r.encrypted);
        assert!(r.entries.is_empty());
        assert!(r.errors.is_empty());
    }

    #[test]
    fn a_file_that_is_not_an_export_is_one_error() {
        let r = Aegis.parse(b"not json");
        assert_eq!(r.errors.len(), 1);
        let r = Aegis.parse(br#"{"db":{"entries":"nope"}}"#);
        assert_eq!(r.errors.len(), 1);
        assert!(!r.encrypted);
    }
}
