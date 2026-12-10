//! Third-party import/export. Turns a foreign export file into a list of
//! normalized [`ImportedEntry`] values plus per-row errors — and the reverse for
//! export. This module is **pure**: it only parses/serializes bytes. It never
//! encrypts, never touches the store, and knows nothing about the app's crypto or
//! Tauri. The command layer (`commands::import`) owns the seal + upsert.
//!
//! Adding a format = adding one [`Importer`] adapter and one [`Format`] variant.
//! The trait is byte-in / result-out, which is how a zipped format (1Password's
//! `.1pux`) reads through the same contract as the JSON and CSV ones.

mod aegis;
pub mod authenticator;
mod bitwarden;
mod csv;
mod cxf;
mod enpass;
pub mod export;
mod google;
mod onepassword;
mod twofas;
pub use google::is_otpauth;
pub use onepassword::{is_zip, unpack as unpack_1pux};

#[cfg(test)]
mod tests;

use serde::{Deserialize, Deserializer};

use crate::models::{
    ExtraField, Website, FIELD_DATE, FIELD_EMAIL, FIELD_PHONE, FIELD_SECRET, FIELD_TEXT, FIELD_URL,
    MATCH_SITE,
};

/// Read a number a foreign exporter may have written as anything: an integer, a
/// string holding one, a float, or a member it simply left out. Never an error.
///
/// A strict `u64` member makes one odd value fail `from_slice` for the whole
/// document, which costs every entry in the file — the opposite of the contract
/// [`ImportResult`] states, where a bad row is recorded and the batch goes on.
/// So anything unreadable becomes `None` here and the caller decides what an
/// absent value means for its row.
pub(crate) fn lenient_u64<'de, D>(d: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::Number(n) => n.as_u64().or_else(|| {
            // `1.5e9` is a whole number in exponent form — a timestamp written
            // by a JavaScript exporter, not a fraction, so it is read too.
            n.as_f64()
                .filter(|f| f.fract() == 0.0 && *f >= 0.0 && *f <= u64::MAX as f64)
                .map(|f| f as u64)
        }),
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    })
}

/// [`lenient_u64`] narrowed to a byte. A number too large to be one of the
/// small enumerations a format defines says no more than a non-numeric value
/// does, so it reads as absent as well.
pub(crate) fn lenient_u8<'de, D>(d: D) -> Result<Option<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(lenient_u64(d)?.and_then(|n| u8::try_from(n).ok()))
}

/// A field value is a string, but a numeric field may be written as a number;
/// anything else reads as absent rather than failing the document.
pub(crate) fn lenient_string<'de, D>(d: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    })
}

/// A flag, however the producer wrote it; anything that is not a yes is a no.
pub(crate) fn lenient_bool<'de, D>(d: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::Bool(b) => b,
        serde_json::Value::String(s) => s.trim().eq_ignore_ascii_case("true"),
        _ => false,
    })
}

/// A member a producer writes as `null` where a list belongs: read as empty.
/// `#[serde(default)]` covers an absent member only; an explicit `null` would
/// otherwise fail `from_slice` for the whole document.
pub(crate) fn null_to_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// An epoch second, as CXF and Enpass date things, to the RFC 3339 string the
/// app stores. `None` for a second no calendar has.
pub(crate) fn rfc3339(secs: u64) -> Option<String> {
    let secs = i64::try_from(secs).ok()?;
    chrono::DateTime::from_timestamp(secs, 0).map(|t| t.to_rfc3339())
}

/// The kind of a normalized entry; maps 1:1 onto `models::Entry.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryKind {
    #[default]
    Login,
    Note,
    Card,
    Identity,
    Ssh,
    Env,
    ApiKey,
    Custom,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::Login => "login",
            EntryKind::Note => "note",
            EntryKind::Card => "card",
            EntryKind::Identity => "identity",
            EntryKind::Ssh => "ssh",
            EntryKind::Env => "env",
            EntryKind::ApiKey => "apikey",
            EntryKind::Custom => "custom",
        }
    }

    /// The inverse of [`EntryKind::as_str`]. The `type` column of our own CSV
    /// and `models::Entry.kind` both name a kind this way, so both read it back
    /// through here rather than each keeping its own match to drift.
    pub fn parse(name: &str) -> Option<EntryKind> {
        [
            EntryKind::Login,
            EntryKind::Note,
            EntryKind::Card,
            EntryKind::Identity,
            EntryKind::Ssh,
            EntryKind::Env,
            EntryKind::ApiKey,
            EntryKind::Custom,
        ]
        .into_iter()
        .find(|k| k.as_str() == name)
    }
}

/// A normalized, plaintext entry — the shared intermediate for both import and
/// export. Maps cleanly onto `models::Entry` (the mapping lives at the command
/// boundary so this stays crypto/store-free).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ImportedEntry {
    pub kind: EntryKind,
    pub title: String,
    pub username: Option<String>,
    pub password: Option<String>,
    // A login's first website, or the one an API key is sent to.
    pub url: Option<String>,
    // Every website of a login, `url` first, each with its match rule (only
    // meaningful when kind == Login) — or empty when `url` says it all: one
    // website under the `site` rule, or none. Written through
    // [`ImportedEntry::set_websites`], which keeps that one form, so an entry
    // parsed from a file and one rebuilt from the vault compare equal.
    pub websites: Vec<Website>,
    pub notes: Option<String>,
    pub otp: Option<String>,
    pub tags: Vec<String>,
    // The address a login signs in with when it is not the username (only
    // meaningful when kind == Login). No format has a member for it, so it
    // travels as a labelled field (see `export::labelled_fields`).
    pub email: Option<String>,
    // Card fields (only meaningful when kind == Card). The PIN has no member in
    // Bitwarden or CXF either and travels the same labelled way.
    pub card_number: Option<String>,
    pub card_month: Option<String>,
    pub card_year: Option<String>,
    pub card_cvc: Option<String>,
    pub cardholder: Option<String>,
    pub card_pin: Option<String>,
    // ID-document fields (only meaningful when kind == Identity). The first four
    // are the ones a foreign format has a member for; the rest of the document
    // rides as labelled fields, so the whole document survives a round-trip
    // through any of the three formats we write.
    pub doc_type: Option<String>,
    pub doc_number: Option<String>,
    pub doc_country: Option<String>,
    pub holder_name: Option<String>,
    pub doc_nationality: Option<String>,
    pub doc_birth_date: Option<String>,
    pub doc_sex: Option<String>,
    pub doc_issue_date: Option<String>,
    pub doc_expiry_date: Option<String>,
    pub doc_authority: Option<String>,
    pub doc_personal_number: Option<String>,
    pub doc_categories: Option<String>,
    // How the card is drawn, not what it says: it crosses our own CSV and
    // nothing else, since no other format has anywhere to put it.
    pub doc_color: Option<String>,
    // SSH key fields (only meaningful when kind == Ssh). The private key is the
    // credential; the public line and fingerprint are derivable from it but are
    // carried where a format has room, so a round-trip needs no key parsing.
    pub ssh_private_key: Option<String>,
    pub ssh_public_key: Option<String>,
    pub ssh_fingerprint: Option<String>,
    pub ssh_passphrase: Option<String>,
    // `.env` file fields (only meaningful when kind == Env). The body is the
    // file, verbatim — it is the secret and the canonical form, so it must
    // cross a format byte for byte or not at all. The file name is not secret
    // and only rides along so the file can come back under its own name.
    pub env_body: Option<String>,
    pub env_file_name: Option<String>,
    // API key fields (only meaningful when kind == ApiKey). The token is the
    // credential; the base URL it is sent to travels in `url`, the slot every
    // format already has for a site. Environment, scopes and expiry are plain
    // text and ride wherever a format has room for a labelled field.
    pub api_key: Option<String>,
    pub api_environment: Option<String>,
    pub api_scopes: Option<String>,
    pub api_expires: Option<String>,
    // WebAuthn passkeys (only meaningful when kind == Login). Empty when the
    // source format carries none, which is the case for every CSV dialect.
    pub passkeys: Vec<ImportedPasskey>,
    // A login's previous passwords, newest first (only meaningful when kind ==
    // Login). Only Bitwarden has a member for them; CSV and CXF leave this
    // empty.
    pub password_history: Vec<crate::models::PasswordHistoryItem>,
    // Free-form label/value pairs, in source order — meaningful on every kind.
    // Empty when the source carries none; Bitwarden keeps them in its custom
    // `fields` and CXF in `custom-fields` credentials, and CSV has nowhere to
    // put them, so it always leaves this empty.
    pub extra: Vec<ExtraField>,
    // Which template a custom item was made from (only meaningful when kind ==
    // Custom). No format has a member for it, so it never leaves the vault.
    pub template: Option<String>,
    // Entry state that belongs to no kind. The star and the three timestamps
    // are carried so an export is a faithful copy and a re-import is not
    // mistaken for a fresh edit — an entry stamped "now" on the way in wins
    // every last-writer-wins sync race against the copy it came from.
    pub favorite: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub password_updated_at: Option<String>,
}

/// The two environments the app's switch has; anything else has no segment.
pub const ENVIRONMENTS: [&str; 2] = ["test", "production"];

impl ImportedEntry {
    /// A login's websites, in order: blank URLs are dropped, `url` becomes the
    /// first, and `websites` keeps the list only when it says more than `url`
    /// alone — more than one website, or a rule other than `site`.
    pub fn set_websites(&mut self, list: impl IntoIterator<Item = Website>) {
        let list: Vec<Website> = list
            .into_iter()
            .filter(|w| !w.url.trim().is_empty())
            .collect();
        self.url = list.first().map(|w| w.url.clone());
        let plain = list.len() <= 1 && list.iter().all(|w| w.rule == MATCH_SITE);
        self.websites = if plain { Vec::new() } else { list };
    }

    /// Every website of a login, first one first: `websites` when there are
    /// any, else `url` under the `site` rule, else none. What an exporter
    /// writes from, an API key's base URL included.
    pub fn all_websites(&self) -> Vec<Website> {
        if !self.websites.is_empty() {
            return self.websites.clone();
        }
        self.url
            .iter()
            .map(|u| Website::new(u.as_str(), MATCH_SITE))
            .collect()
    }

    /// Where an imported environment goes: onto the switch when it is one of
    /// the two the app knows (in any case), and otherwise into the extras under
    /// the same label — so a `staging` stays in sight as a custom field rather
    /// than in a slot no view shows and the next flick of the switch overwrites.
    pub fn set_environment(&mut self, value: Option<String>) {
        let Some(value) = value else { return };
        let known = value.trim().to_lowercase();
        if ENVIRONMENTS.contains(&known.as_str()) {
            self.api_environment = Some(known);
        } else {
            self.extra.push(ExtraField {
                label: export::ENVIRONMENT_LABEL.to_owned(),
                value,
                secret: false,
                ..Default::default()
            });
        }
    }
}

/// Remove the custom field labelled `label` (case-insensitively) and hand back
/// its value: a field of ours is not the user's, so it leaves the extras when it
/// is claimed. The first one wins, which is why an exporter writes ours first.
pub(crate) fn take_labelled(extra: &mut Vec<ExtraField>, label: &str) -> Option<String> {
    let at = extra
        .iter()
        .position(|f| f.label.eq_ignore_ascii_case(label))?;
    non_empty(Some(extra.remove(at).value))
}

/// One of the frontend's templates, as an import fills it: the id a custom
/// item takes, and each field's key, type and English label in the template's
/// order. An importer says which of its source's fields fills which key.
pub(crate) struct Template {
    pub id: &'static str,
    pub fields: &'static [(&'static str, &'static str, &'static str)],
}

/// Which of a source's fields fills which of a template's keys: the source's
/// own name for the field, then the key.
pub(crate) type TemplateKeys = &'static [(&'static str, &'static str)];

pub(crate) const BANK_ACCOUNT: Template = Template {
    id: "bank_account",
    fields: &[
        ("bank_name", FIELD_TEXT, "Bank name"),
        ("account_holder", FIELD_TEXT, "Account holder"),
        ("account_number", FIELD_SECRET, "Account number"),
        ("iban", FIELD_TEXT, "IBAN"),
        ("swift", FIELD_TEXT, "SWIFT/BIC"),
        ("routing_number", FIELD_TEXT, "Routing number"),
        ("pin", FIELD_SECRET, "PIN"),
        ("phone", FIELD_PHONE, "Phone"),
        ("website", FIELD_URL, "Website"),
    ],
};

pub(crate) const WIFI: Template = Template {
    id: "wifi",
    fields: &[
        ("ssid", FIELD_TEXT, "Network name"),
        ("password", FIELD_SECRET, "Password"),
        ("security", FIELD_TEXT, "Security"),
    ],
};

pub(crate) const SOFTWARE_LICENSE: Template = Template {
    id: "software_license",
    fields: &[
        ("product", FIELD_TEXT, "Product"),
        ("license_key", FIELD_SECRET, "License key"),
        ("licensed_to", FIELD_TEXT, "Licensed to"),
        ("email", FIELD_EMAIL, "Email"),
        ("purchase_date", FIELD_DATE, "Purchase date"),
        ("version", FIELD_TEXT, "Version"),
        ("website", FIELD_URL, "Website"),
    ],
};

pub(crate) const CRYPTO_WALLET: Template = Template {
    id: "crypto_wallet",
    fields: &[
        ("wallet_name", FIELD_TEXT, "Wallet name"),
        ("recovery_phrase", FIELD_SECRET, "Recovery phrase"),
        ("address", FIELD_TEXT, "Address"),
        ("pin", FIELD_SECRET, "PIN or passphrase"),
    ],
};

pub(crate) const MEMBERSHIP: Template = Template {
    id: "membership",
    fields: &[
        ("organization", FIELD_TEXT, "Organization"),
        ("member_number", FIELD_TEXT, "Member number"),
        ("member_name", FIELD_TEXT, "Member name"),
        ("expiry_date", FIELD_DATE, "Expires"),
        ("phone", FIELD_PHONE, "Phone"),
        ("website", FIELD_URL, "Website"),
    ],
};

pub(crate) const SERVER: Template = Template {
    id: "server",
    fields: &[
        ("host", FIELD_TEXT, "Host"),
        ("username", FIELD_TEXT, "Username"),
        ("password", FIELD_SECRET, "Password"),
        ("admin_url", FIELD_URL, "Admin console"),
    ],
};

pub(crate) const DATABASE: Template = Template {
    id: "database",
    fields: &[
        ("db_type", FIELD_TEXT, "Type"),
        ("host", FIELD_TEXT, "Host"),
        ("port", FIELD_TEXT, "Port"),
        ("database", FIELD_TEXT, "Database name"),
        ("username", FIELD_TEXT, "Username"),
        ("password", FIELD_SECRET, "Password"),
    ],
};

impl Template {
    /// `entry` as an item of this template. `fields` are the source's, each
    /// an extra as the importer keeps one, with the key it fills if any. The
    /// first field for a key takes it, of the key's type; those come first,
    /// in the template's order, and every other field after them as it came.
    /// A keyed field the source left unlabelled wears the template's label. A
    /// field the source concealed stays concealed, and a date is one only as
    /// a day (`YYYY-MM-DD`): any other value stays text.
    pub(crate) fn fill(
        &self,
        mut entry: ImportedEntry,
        fields: impl IntoIterator<Item = (Option<&'static str>, ExtraField)>,
    ) -> ImportedEntry {
        entry.kind = EntryKind::Custom;
        entry.template = Some(self.id.to_owned());
        let mut slots: Vec<Option<ExtraField>> = vec![None; self.fields.len()];
        let mut rest = Vec::new();
        for (key, mut field) in fields {
            let Some(at) = key.and_then(|k| self.fields.iter().position(|f| f.0 == k)) else {
                rest.push(field);
                continue;
            };
            let (key, field_type, label) = self.fields[at];
            if field.label.trim().is_empty() {
                field.label = label.to_owned();
            }
            if slots[at].is_some() {
                rest.push(field);
                continue;
            }
            let day = chrono::NaiveDate::parse_from_str(&field.value, "%Y-%m-%d").is_ok();
            let field_type = match field_type {
                _ if field.secret => FIELD_SECRET,
                FIELD_DATE if !day => FIELD_TEXT,
                other => other,
            };
            slots[at] = Some(ExtraField {
                key: Some(key.to_owned()),
                ..ExtraField::typed(field.label, field.value, field_type)
            });
        }
        entry.extra.extend(slots.into_iter().flatten().chain(rest));
        entry
    }
}

/// A passkey as an import parses it. It is the app's own [`crate::models::Passkey`]:
/// the fields are identical and base64url values cross unchanged, so nothing
/// is gained by a second struct and a pair of copy functions between them.
pub type ImportedPasskey = crate::models::Passkey;

/// Treat empty strings as absent so blank export fields never become `""`
/// secrets. Shared by every parser that reads optional text.
pub(crate) fn non_empty(s: Option<String>) -> Option<String> {
    s.filter(|v| !v.is_empty())
}

/// A per-row parse failure. `row` is 1-based in the source file so it points a
/// user at the offending line. A bad row is recorded here, never thrown.
#[derive(Debug, Clone, PartialEq)]
pub struct RowError {
    pub row: usize,
    pub message: String,
}

/// The outcome of parsing a file: the entries that parsed, the rows that
/// didn't, and the rows that did but left something behind (an unusable
/// passkey, an attachment). One malformed row never aborts the batch. A
/// warning's row is in `entries`; an error's row is not — the report counts
/// the two apart, so a note never makes an imported item look skipped.
/// `encrypted` is a file sealed under a password of the app that wrote it,
/// which nothing here opens: there is nothing else in the result.
#[derive(Debug, Default, PartialEq)]
pub struct ImportResult {
    pub entries: Vec<ImportedEntry>,
    pub errors: Vec<RowError>,
    pub warnings: Vec<RowError>,
    pub encrypted: bool,
}

impl ImportResult {
    fn push_err(&mut self, row: usize, message: impl Into<String>) {
        self.errors.push(RowError {
            row,
            message: message.into(),
        });
    }

    fn push_warn(&mut self, row: usize, message: impl Into<String>) {
        self.warnings.push(RowError {
            row,
            message: message.into(),
        });
    }
}

/// Byte-in / result-out. The whole contract for a format adapter.
pub trait Importer {
    fn parse(&self, bytes: &[u8]) -> ImportResult;
}

/// The formats we can import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Bitwarden,
    Cxf,    // FIDO Credential Exchange Format — the second JSON shape we read
    Enpass, // Enpass 6 JSON — the third
    Onepux, // 1Password's own export: a zip around a JSON document
    GenericCsv,
    BrowserCsv,     // Chrome / Safari share a header-aliased shape
    OnepasswordCsv, // 1Password's CSV fits the same aliases
    // Whichever of its two files 1Password wrote, told apart by content: the
    // one "1Password" choice in the UI takes either.
    Onepassword,
    LastpassCsv,
    KeepassCsv,
    // The authenticator apps: each account a one-time code and who it is for.
    GoogleAuthenticator, // its transfer QR codes' links, one to a line
    Aegis,
    TwoFas,
}

impl Format {
    /// Resolve an explicit format name from the frontend.
    pub fn from_name(name: &str) -> Option<Format> {
        match name.trim().to_lowercase().as_str() {
            "bitwarden" => Some(Format::Bitwarden),
            "cxf" | "fido" => Some(Format::Cxf),
            "enpass" | "enpass_json" => Some(Format::Enpass),
            "1pux" | "onepux" => Some(Format::Onepux),
            "csv" | "generic" | "generic_csv" => Some(Format::GenericCsv),
            "chrome" | "safari" | "apple" | "browser" | "browser_csv" => Some(Format::BrowserCsv),
            "onepassword_csv" => Some(Format::OnepasswordCsv),
            "1password" | "onepassword" => Some(Format::Onepassword),
            "lastpass" | "lastpass_csv" => Some(Format::LastpassCsv),
            "keepass" | "keepass_csv" => Some(Format::KeepassCsv),
            "google" | "google_authenticator" => Some(Format::GoogleAuthenticator),
            "aegis" => Some(Format::Aegis),
            "2fas" | "twofas" => Some(Format::TwoFas),
            _ => None,
        }
    }

    /// The adapter for this format.
    pub fn importer(self) -> Box<dyn Importer> {
        match self {
            Format::Bitwarden => Box::new(bitwarden::Bitwarden),
            Format::Cxf => Box::new(cxf::Cxf),
            Format::Enpass => Box::new(enpass::Enpass),
            Format::Onepux => Box::new(onepassword::Onepux),
            Format::GenericCsv => Box::new(csv::GenericCsv),
            Format::BrowserCsv => Box::new(csv::BrowserCsv),
            Format::OnepasswordCsv => Box::new(csv::OnepasswordCsv),
            Format::Onepassword => Box::new(onepassword::Onepassword),
            Format::LastpassCsv => Box::new(csv::LastpassCsv),
            Format::KeepassCsv => Box::new(csv::KeepassCsv),
            Format::GoogleAuthenticator => Box::new(google::Google),
            Format::Aegis => Box::new(aegis::Aegis),
            Format::TwoFas => Box::new(twofas::TwoFas),
        }
    }

    /// Whether what this format holds is one-time codes, each of which may
    /// belong on a login the lockbox already has (see [`authenticator::places`]).
    pub fn attaches_codes(self) -> bool {
        matches!(
            self,
            Format::GoogleAuthenticator | Format::Aegis | Format::TwoFas
        )
    }
}

/// Best-effort format detection by file name then content — a convenience so the
/// UI can offer "auto". Explicit selection always wins upstream.
pub fn detect(name: &str, bytes: &[u8]) -> Option<Format> {
    let lower = name.to_lowercase();
    // The one archive we read; a zip of anything else fails in its adapter
    // with a message that says so.
    if lower.ends_with(".1pux") || onepassword::is_zip(bytes) {
        return Some(Format::Onepux);
    }
    if lower.ends_with(".2fas") {
        return Some(Format::TwoFas);
    }
    if google::is_otpauth(bytes) {
        return Some(Format::GoogleAuthenticator);
    }
    if lower.ends_with(".json") {
        return Some(detect_json(bytes));
    }
    if lower.ends_with(".csv") {
        return Some(detect_csv(bytes));
    }
    // Fall back to content sniffing when the extension is unhelpful.
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        return Some(detect_json(bytes));
    }
    if !bytes.is_empty() {
        return Some(detect_csv(bytes));
    }
    None
}

// All the JSON formats we read are top-level objects. CXF is the one that
// declares a `version` object and an `accounts` array. Enpass and Bitwarden
// both have `items` and `folders`; an Enpass item names its `category` (or
// `template_type`) where a Bitwarden one has a numeric `type`. Aegis keeps
// its entries under `db` beside a `header`; 2FAS lists `services` (or seals
// them as `servicesEncrypted`). Parsed once, then thrown away — an explicit
// choice from the UI skips this entirely.
fn detect_json(bytes: &[u8]) -> Format {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Format::Bitwarden;
    };
    if doc.get("db").is_some() && doc.get("header").is_some() {
        return Format::Aegis;
    }
    if doc.get("services").is_some_and(serde_json::Value::is_array)
        || doc.get("servicesEncrypted").is_some()
    {
        return Format::TwoFas;
    }
    let cxf = doc.get("accounts").is_some_and(serde_json::Value::is_array)
        && doc.get("version").is_some_and(serde_json::Value::is_object);
    if cxf {
        return Format::Cxf;
    }
    let enpass = doc
        .get("items")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| {
            items
                .iter()
                .any(|item| item.get("category").is_some() || item.get("template_type").is_some())
        });
    if enpass {
        Format::Enpass
    } else {
        Format::Bitwarden
    }
}

// Pick a CSV dialect from the header row's column names.
fn detect_csv(bytes: &[u8]) -> Format {
    let header = String::from_utf8_lossy(bytes);
    let first = header.lines().next().unwrap_or("").to_lowercase();
    let has = |c: &str| first.split(',').any(|h| h.trim().trim_matches('"') == c);
    if has("grouping") || (has("extra") && has("name") && has("url")) {
        Format::LastpassCsv
    } else if has("group") && has("title") {
        Format::KeepassCsv
    } else if ["title", "url", "username", "password", "otpauth"]
        .iter()
        .all(|c| has(c))
    {
        // The columns as 1Password names them, all five: its tags and star are
        // read too. The 1Password reader looks up these exact names, so a sheet
        // that has `title` and `otpauth` but spells the rest `website`, `login`
        // or `pass` keeps the generic mapper, whose aliases read them — routed
        // here it would import every row with its credentials silently
        // missing.
        Format::OnepasswordCsv
    } else {
        Format::GenericCsv
    }
}
