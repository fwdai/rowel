//! 2FAS Authenticator's backup, `.2fas`: JSON with a `services` list, each a
//! service `name`, its `secret` and the generator's `otp` settings (account,
//! issuer, digits, period, algorithm, token type). A backup made with a
//! password keeps the list as `servicesEncrypted` instead and `services`
//! empty; that is not opened here — the result is marked encrypted, so the
//! user is asked for a backup without a password.

use serde::Deserialize;

use super::authenticator::{account_entry, HOTP_REFUSED};
use super::{non_empty, ImportResult, ImportedEntry, Importer};
use crate::otp::{OtpAlgorithm, OtpParams, DEFAULT_DIGITS, DEFAULT_PERIOD};

pub struct TwoFas;

#[derive(Deserialize)]
struct Backup {
    #[serde(default, deserialize_with = "super::null_to_default")]
    services: Vec<Service>,
    #[serde(
        default,
        rename = "servicesEncrypted",
        deserialize_with = "super::lenient_string"
    )]
    services_encrypted: Option<String>,
}

// Read leniently, as every adapter is: one odd member must not cost the file.
#[derive(Deserialize)]
struct Service {
    #[serde(default, deserialize_with = "super::lenient_string")]
    name: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_string")]
    secret: Option<String>,
    #[serde(default, deserialize_with = "super::null_to_default")]
    otp: Otp,
}

#[derive(Deserialize, Default)]
struct Otp {
    #[serde(default, deserialize_with = "super::lenient_string")]
    account: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_string")]
    issuer: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_u64")]
    digits: Option<u64>,
    #[serde(default, deserialize_with = "super::lenient_u64")]
    period: Option<u64>,
    #[serde(default, deserialize_with = "super::lenient_string")]
    algorithm: Option<String>,
    #[serde(
        default,
        rename = "tokenType",
        deserialize_with = "super::lenient_string"
    )]
    token_type: Option<String>,
}

impl Importer for TwoFas {
    fn parse(&self, bytes: &[u8]) -> ImportResult {
        let mut result = ImportResult::default();
        let backup: Backup = match serde_json::from_slice(bytes) {
            Ok(b) => b,
            Err(e) => {
                result.push_err(0, format!("invalid 2FAS backup: {e}"));
                return result;
            }
        };
        if non_empty(backup.services_encrypted).is_some() {
            result.encrypted = true;
            return result;
        }
        for (i, service) in backup.services.into_iter().enumerate() {
            match entry_of(service) {
                Ok(entry) => result.entries.push(entry),
                Err(message) => result.push_err(i + 1, message),
            }
        }
        result
    }
}

fn entry_of(service: Service) -> Result<ImportedEntry, String> {
    let otp = service.otp;
    match otp
        .token_type
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("totp") => {}
        Some("hotp") => return Err(HOTP_REFUSED.into()),
        Some(other) => return Err(format!("{other} codes are not supported")),
    }
    let params = OtpParams {
        secret: service.secret.unwrap_or_default(),
        digits: match otp.digits {
            Some(d) => u32::try_from(d).map_err(|_| format!("unsupported otp digits: {d}"))?,
            None => DEFAULT_DIGITS,
        },
        period: otp.period.unwrap_or(DEFAULT_PERIOD),
        algorithm: match otp.algorithm {
            Some(algo) => OtpAlgorithm::parse(&algo).map_err(|e| e.to_string())?,
            None => OtpAlgorithm::default(),
        },
    };
    // The issuer the code was enrolled with, or the name the service goes by
    // in 2FAS when it had none.
    let issuer = non_empty(otp.issuer.map(|s| s.trim().to_string())).or(service.name);
    account_entry(issuer, otp.account, params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otp;

    // A backup as 2FAS 5 writes it without a password, trimmed to what
    // varies: icons, badges and ordering are not read.
    const PLAIN: &str = r#"{
      "services": [
        { "name": "GitHub", "secret": "JBSWY3DPEHPK3PXP", "updatedAt": 1700000000000,
          "otp": { "label": "GitHub:octocat", "account": "octocat", "issuer": "GitHub",
                   "digits": 6, "period": 30, "algorithm": "SHA1", "tokenType": "TOTP",
                   "source": "Link" },
          "order": { "position": 0 }, "icon": { "selected": "Label" } },
        { "name": "Work mail", "secret": "GEZDGNBVGY3TQOJQ",
          "otp": { "account": "alice@acme.io", "digits": 8, "period": 60,
                   "algorithm": "SHA512", "tokenType": "TOTP" } },
        { "name": "Bank", "secret": "JBSWY3DPEHPK3PXP",
          "otp": { "account": "bob", "tokenType": "HOTP", "counter": 4 } },
        { "name": "Steam", "secret": "JBSWY3DPEHPK3PXP",
          "otp": { "account": "gamer", "tokenType": "STEAM", "digits": 5 } }
      ],
      "groups": [],
      "updatedAt": 1700000000000,
      "schemaVersion": 4,
      "appVersionCode": 5000012,
      "appVersionName": "5.4.1",
      "appOrigin": "android"
    }"#;

    // A backup made with a password: the list is sealed, `services` empty.
    const ENCRYPTED: &str = r#"{
      "services": [],
      "groups": [],
      "updatedAt": 1700000000000,
      "schemaVersion": 4,
      "appVersionCode": 5000012,
      "appVersionName": "5.4.1",
      "appOrigin": "ios",
      "servicesEncrypted": "AAAA:BBBB:CCCC",
      "reference": "DDDD:EEEE:FFFF"
    }"#;

    #[test]
    fn reads_every_time_based_service_with_its_parameters() {
        let r = TwoFas.parse(PLAIN.as_bytes());
        assert!(!r.encrypted);
        assert_eq!(r.entries.len(), 2);
        let github = &r.entries[0];
        assert_eq!(github.title, "GitHub");
        assert_eq!(github.username.as_deref(), Some("octocat"));
        assert_eq!(github.otp.as_deref(), Some("JBSWY3DPEHPK3PXP"));

        // No issuer: the service's name in 2FAS titles it.
        let mail = &r.entries[1];
        assert_eq!(mail.title, "Work mail");
        assert_eq!(mail.username.as_deref(), Some("alice@acme.io"));
        let params = otp::parse(mail.otp.as_deref().unwrap()).unwrap();
        assert_eq!(
            (params.digits, params.period, params.algorithm),
            (8, 60, OtpAlgorithm::Sha512)
        );

        let refused: Vec<_> = r
            .errors
            .iter()
            .map(|e| (e.row, e.message.as_str()))
            .collect();
        assert_eq!(
            refused,
            [(3, HOTP_REFUSED), (4, "steam codes are not supported")]
        );
    }

    #[test]
    fn a_backup_made_with_a_password_is_marked_and_nothing_read() {
        let r = TwoFas.parse(ENCRYPTED.as_bytes());
        assert!(r.encrypted);
        assert!(r.entries.is_empty());
        assert!(r.errors.is_empty());
    }

    #[test]
    fn a_file_that_is_not_a_backup_is_one_error() {
        assert_eq!(TwoFas.parse(b"[1,2]").errors.len(), 1);
        let r = TwoFas.parse(br#"{"services":[{"name":"x","otp":null}]}"#);
        assert_eq!(r.errors.len(), 1, "no seed: {:?}", r.errors);
        assert_eq!(r.errors[0].row, 1);
    }
}
