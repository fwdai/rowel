//! Google Authenticator's "Transfer accounts" export: one QR code or several,
//! each an `otpauth-migration://offline?data=…` link whose `data` is a base64
//! protobuf (`MigrationPayload`) listing accounts. This reads the links as
//! text, one to a line; the command layer reads them off the pictures. A plain
//! `otpauth://` link in the same batch — the picture of one site's own QR code
//! — is read as the one account it is.
//!
//! The message is small and has not changed since Google published it, so it
//! is decoded by hand rather than through a protobuf code generator:
//!
//! ```text
//! MigrationPayload { repeated OtpParameters otp_parameters = 1; int32 version = 2;
//!                    int32 batch_size = 3; int32 batch_index = 4; int32 batch_id = 5; }
//! OtpParameters    { bytes secret = 1; string name = 2; string issuer = 3;
//!                    Algorithm algorithm = 4; DigitCount digits = 5; OtpType type = 6;
//!                    int64 counter = 7; }
//! ```

use std::collections::HashSet;

use base64::{engine::general_purpose::STANDARD_PAD_INDIFFERENT, Engine};
use url::Url;
use zeroize::Zeroizing;

use super::authenticator::{account_entry, HOTP_REFUSED};
use super::{non_empty, ImportResult, ImportedEntry, Importer};
use crate::otp::{self, OtpAlgorithm, OtpParams};

pub struct Google;

const MIGRATION: &str = "otpauth-migration:";

/// Whether `bytes` is what this reads, rather than a JSON or CSV file: the
/// first thing in it is an `otpauth` link (a migration link or a site's own).
pub fn is_otpauth(bytes: &[u8]) -> bool {
    let start = bytes.iter().position(|b| !b.is_ascii_whitespace());
    let rest = start.map_or(&[][..], |at| &bytes[at..]);
    [&b"otpauth://"[..], MIGRATION.as_bytes()]
        .iter()
        .any(|prefix| {
            rest.get(..prefix.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
        })
}

impl Importer for Google {
    fn parse(&self, bytes: &[u8]) -> ImportResult {
        let mut result = ImportResult::default();
        let Ok(text) = std::str::from_utf8(bytes) else {
            result.push_err(0, "not a Google Authenticator export");
            return result;
        };
        let mut row = 0;
        // The same picture picked twice is the same accounts, not twice as many.
        let mut seen = HashSet::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if !seen.insert(line) {
                continue;
            }
            let accounts = match is_migration(line) {
                true => migration(line),
                false => Ok(vec![link(line)]),
            };
            match accounts {
                Ok(accounts) => {
                    for account in accounts {
                        row += 1;
                        match account {
                            Ok(entry) => result.entries.push(entry),
                            Err(message) => result.push_err(row, message),
                        }
                    }
                }
                Err(message) => result.push_err(0, message),
            }
        }
        if seen.is_empty() {
            result.push_err(0, "not a Google Authenticator export");
        }
        result
    }
}

fn is_migration(line: &str) -> bool {
    line.get(..MIGRATION.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(MIGRATION))
}

/// One site's own enrolment link.
fn link(line: &str) -> Result<ImportedEntry, String> {
    let starts = |prefix: &str| {
        line.get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
    };
    if !starts("otpauth://") {
        return Err("not a one-time code link".into());
    }
    if starts("otpauth://hotp") {
        return Err(HOTP_REFUSED.into());
    }
    let params = otp::parse(line).map_err(|e| e.to_string())?;
    let (issuer, account) = otp::issuer_and_account(line);
    account_entry(issuer, account, params)
}

type Accounts = Vec<Result<ImportedEntry, String>>;

/// The accounts in one migration link, each read or refused on its own. Which
/// of the export's codes this is (`batch_index` of `batch_size`) is not read.
fn migration(line: &str) -> Result<Accounts, String> {
    const MALFORMED: &str = "not a Google Authenticator export";
    let uri = Url::parse(line).map_err(|_| MALFORMED.to_string())?;
    // A query value is form-decoded, which reads a literal `+` — a base64
    // digit some readers leave unescaped — as a space.
    let data = uri
        .query_pairs()
        .find(|(key, _)| key == "data")
        .map(|(_, value)| Zeroizing::new(value.replace(' ', "+")))
        .ok_or_else(|| MALFORMED.to_string())?;
    let payload = Zeroizing::new(
        STANDARD_PAD_INDIFFERENT
            .decode(data.as_bytes())
            .map_err(|_| MALFORMED.to_string())?,
    );
    let accounts = fields(&payload).ok_or_else(|| MALFORMED.to_string())?;
    Ok(accounts
        .into_iter()
        .filter_map(|(number, value)| match (number, value) {
            (1, Value::Bytes(message)) => Some(account(message)),
            _ => None,
        })
        .collect())
}

fn account(message: &[u8]) -> Result<ImportedEntry, String> {
    let fields = fields(message).ok_or("this account could not be read")?;
    let mut secret: &[u8] = &[];
    let (mut name, mut issuer) = (String::new(), String::new());
    let (mut algorithm, mut digits, mut kind) = (0, 0, 0);
    for (number, value) in fields {
        match (number, value) {
            (1, Value::Bytes(bytes)) => secret = bytes,
            (2, Value::Bytes(bytes)) => name = String::from_utf8_lossy(bytes).into_owned(),
            (3, Value::Bytes(bytes)) => issuer = String::from_utf8_lossy(bytes).into_owned(),
            (4, Value::Int(n)) => algorithm = n,
            (5, Value::Int(n)) => digits = n,
            (6, Value::Int(n)) => kind = n,
            _ => {}
        }
    }
    if kind == 1 {
        return Err(HOTP_REFUSED.into());
    }
    let algorithm = match algorithm {
        0 | 1 => OtpAlgorithm::Sha1,
        2 => OtpAlgorithm::Sha256,
        3 => OtpAlgorithm::Sha512,
        _ => return Err("unsupported otp algorithm: MD5".into()),
    };
    let digits = match digits {
        0 | 1 => 6,
        2 => 8,
        n => return Err(format!("unsupported otp digits: {n}")),
    };
    // Google writes the label the link was enrolled with, `Issuer:account`,
    // and the issuer beside it when the link named one.
    let (prefix, account) = otp::split_label(&name);
    let issuer = non_empty(Some(issuer.trim().to_string())).or(prefix);
    let params = OtpParams {
        secret: totp_rs::Secret::from(secret).to_base32(),
        digits,
        // Not in the payload: Google generates 30-second codes only.
        period: otp::DEFAULT_PERIOD,
        algorithm,
    };
    account_entry(issuer, account, params)
}

/// A field's value, for the two wire types the payload uses.
enum Value<'a> {
    Int(u64),
    Bytes(&'a [u8]),
}

fn varint(buf: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = buf.split_first()?;
        *buf = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// The fields of one protobuf message, by number, in order. Fixed-width
/// values are stepped over; `None` for a message that ends mid-field or uses
/// a wire type that has been gone from protobuf for years.
fn fields(mut buf: &[u8]) -> Option<Vec<(u64, Value<'_>)>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let key = varint(&mut buf)?;
        let value = match key & 7 {
            0 => Value::Int(varint(&mut buf)?),
            2 => {
                let len = usize::try_from(varint(&mut buf)?).ok()?;
                let bytes = buf.get(..len)?;
                buf = &buf[len..];
                Value::Bytes(bytes)
            }
            1 => {
                buf = buf.get(8..)?;
                continue;
            }
            5 => {
                buf = buf.get(4..)?;
                continue;
            }
            _ => return None,
        };
        out.push((key >> 3, value));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The protobuf writer the tests build payloads with: just the two wire
    // types the reader keeps.
    fn varint_bytes(mut n: u64, out: &mut Vec<u8>) {
        while n >= 0x80 {
            out.push((n as u8) | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
    }

    fn int(number: u64, n: u64, out: &mut Vec<u8>) {
        varint_bytes(number << 3, out);
        varint_bytes(n, out);
    }

    fn bytes(number: u64, value: &[u8], out: &mut Vec<u8>) {
        varint_bytes(number << 3 | 2, out);
        varint_bytes(value.len() as u64, out);
        out.extend_from_slice(value);
    }

    struct Account<'a> {
        secret: &'a [u8],
        name: &'a str,
        issuer: &'a str,
        algorithm: u64,
        digits: u64,
        kind: u64,
    }

    const TOTP: Account<'static> = Account {
        secret: b"Hello!\xde\xad\xbe\xef",
        name: "alice@example.com",
        issuer: "Example",
        algorithm: 1,
        digits: 1,
        kind: 2,
    };

    fn link_of(accounts: &[Account<'_>], batch: Option<(u64, u64, u64)>) -> String {
        let mut payload = Vec::new();
        for a in accounts {
            let mut message = Vec::new();
            bytes(1, a.secret, &mut message);
            bytes(2, a.name.as_bytes(), &mut message);
            bytes(3, a.issuer.as_bytes(), &mut message);
            int(4, a.algorithm, &mut message);
            int(5, a.digits, &mut message);
            int(6, a.kind, &mut message);
            bytes(1, &message, &mut payload);
        }
        int(2, 1, &mut payload);
        if let Some((size, index, id)) = batch {
            int(3, size, &mut payload);
            int(4, index, &mut payload);
            int(5, id, &mut payload);
        }
        let data = base64::engine::general_purpose::STANDARD.encode(payload);
        let data: String = url::form_urlencoded::byte_serialize(data.as_bytes()).collect();
        format!("otpauth-migration://offline?data={data}")
    }

    fn parse(text: &str) -> ImportResult {
        Google.parse(text.as_bytes())
    }

    // The link Google's own documentation of the format is usually shown
    // with: one account, its label naming the issuer as well.
    #[test]
    fn reads_the_one_account_of_a_single_code() {
        let r = parse(
            "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC\n",
        );
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(r.entries.len(), 1);
        let entry = &r.entries[0];
        assert_eq!(entry.title, "Example");
        assert_eq!(entry.username.as_deref(), Some("alice@google.com"));
        assert_eq!(entry.otp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn reads_every_account_over_several_codes_with_their_parameters() {
        let first = link_of(
            &[
                TOTP,
                Account {
                    secret: b"0123456789abcdef0123",
                    name: "GitHub:octocat",
                    issuer: "",
                    algorithm: 2,
                    digits: 2,
                    ..TOTP
                },
            ],
            Some((2, 0, 7)),
        );
        let second = link_of(
            &[Account {
                name: "bob",
                issuer: "Acme",
                ..TOTP
            }],
            Some((2, 1, 7)),
        );
        let r = parse(&format!("{first}\n\n{second}\n{first}\n"));
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let names: Vec<_> = r
            .entries
            .iter()
            .map(|e| (e.title.as_str(), e.username.as_deref().unwrap()))
            .collect();
        assert_eq!(
            names,
            [
                ("Example", "alice@example.com"),
                ("GitHub", "octocat"),
                ("Acme", "bob")
            ]
        );
        let github = otp::parse(r.entries[1].otp.as_deref().unwrap()).unwrap();
        assert_eq!(github.digits, 8);
        assert_eq!(github.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(github.period, 30);
    }

    #[test]
    fn a_counter_based_account_is_skipped_and_counted() {
        let r = parse(&link_of(
            &[
                Account { kind: 1, ..TOTP },
                Account {
                    name: "bob",
                    ..TOTP
                },
            ],
            None,
        ));
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].username.as_deref(), Some("bob"));
        assert_eq!(r.errors.len(), 1);
        assert_eq!(r.errors[0].row, 1);
        assert_eq!(r.errors[0].message, HOTP_REFUSED);
    }

    #[test]
    fn a_malformed_code_is_refused_and_the_rest_read() {
        let good = link_of(&[TOTP], None);
        let truncated = {
            let full = base64::engine::general_purpose::STANDARD
                .decode("CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC")
                .unwrap();
            let cut = base64::engine::general_purpose::STANDARD.encode(&full[..20]);
            format!("otpauth-migration://offline?data={cut}")
        };
        for bad in [
            truncated.as_str(),
            "otpauth-migration://offline?data=%%%",
            "otpauth-migration://offline",
            "otpauth-migration://offline?data=AAAA",
        ] {
            let r = parse(&format!("{bad}\n{good}"));
            assert_eq!(r.entries.len(), 1, "{bad}");
            assert_eq!(r.errors.len(), 1, "{bad}: {:?}", r.errors);
        }
        // An account with an algorithm the generator does not have, or no
        // seed, is refused on its own row.
        let r = parse(&link_of(
            &[
                Account {
                    algorithm: 4,
                    ..TOTP
                },
                Account {
                    secret: b"",
                    ..TOTP
                },
            ],
            None,
        ));
        assert!(r.entries.is_empty());
        assert_eq!(r.errors.iter().map(|e| e.row).collect::<Vec<_>>(), [1, 2]);
        assert!(parse("").errors.len() == 1);
        assert!(Google.parse(&[0xff, 0xfe]).errors.len() == 1);
    }

    #[test]
    fn a_site_s_own_link_in_the_batch_is_its_one_account() {
        let r = parse(
            "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\n\
             otpauth://hotp/Acme:bob?secret=JBSWY3DPEHPK3PXP&counter=1\n",
        );
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].title, "GitHub");
        assert_eq!(r.entries[0].username.as_deref(), Some("octocat"));
        assert_eq!(r.errors.len(), 1);
        assert_eq!(r.errors[0].message, HOTP_REFUSED);
        assert!(is_otpauth(b"  otpauth-migration://offline?data=x"));
        assert!(!is_otpauth(b"{\"db\":{}}"));
    }
}
