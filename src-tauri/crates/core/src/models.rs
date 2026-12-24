use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fmt;
use std::ops::{Deref, DerefMut};
use zeroize::{Zeroize, ZeroizeOnDrop};

// A vault entry. Kept as a single flat struct (rather than an enum) so it
// round-trips the untyped legacy object shape; `kind` discriminates
// login/note/card/identity.
//
// `Debug` is written by hand (below), not derived: the fields are the secrets
// the vault exists to keep, and a derived impl would print every one of them.
//
// `ZeroizeOnDrop` overwrites every field, secret or not, when an entry is
// dropped. The derive asks `Zeroize` of each field's type, so a field added
// with a type that cannot be scrubbed does not compile. It covers an entry
// that is dropped, not a value assigned over: whoever replaces a secret field
// scrubs the old value first. `Drop` also rules out `..base` literals.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// A login's first website: always the first URL of `websites` when there
    /// is a list (see [`Entry::settle_websites`]), and the one website, under
    /// the `site` rule, when there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// Every website a login is used on, in order, each with its match rule.
    /// `None` for a login with one website under the `site` rule, which
    /// `website` says alone, so a login saved before the list existed
    /// serializes byte-identically. Read through [`Entry::all_websites`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub websites: Option<Vec<Website>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub year: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// ID-document fields (`identity` entries). `doc_type` is one of `passport`,
    /// `id_card`, `driver_license`, `residence_permit`, `other`; the three dates
    /// are ISO `YYYY-MM-DD`. The document number and full name reuse `number` and
    /// `name`. All `None` on every other kind, so a pre-identity vault JSON,
    /// `.swftx` backup and fixture serializes byte-identically to before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nationality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal_number: Option<String>,
    /// What a driving licence entitles its holder to drive, as the card prints
    /// it under field 9: `AM, B1, B`, or a class letter. Free text — the codes
    /// are each country's own — and only a licence has the row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub categories: Option<String>,
    /// The colour a card is drawn in, when the user picked one to match the
    /// card in their hand: a palette key (`green`), never a colour value.
    /// Absent, the card wears its document type's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// The holder's photograph off an `identity` document, as a
    /// `data:image/jpeg;base64,…` URI: the small crop a scan cuts out around
    /// the face, which the document's face shows where the photo is printed.
    /// It rides in the payload, where a file never does, because it is drawn
    /// whenever the entry is, and it is small by construction — a save from
    /// the webview is held to [`PORTRAIT_MAX_LEN`] (see
    /// [`Entry::has_valid_portrait`]). `None` on every other kind and on a
    /// document without one, so existing vault JSON, `.swftx` backups and
    /// fixtures serialize byte-identically to before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portrait: Option<String>,
    /// SSH key fields (`ssh` entries). ed25519 only for now: `private_key` is an
    /// OpenSSH PEM block, `public_key` the single `ssh-ed25519 AAAA… comment`
    /// line and `fingerprint` its `SHA256:…` digest, derived once at save time so
    /// the detail view needs no key parsing. `passphrase` is what the user
    /// protected the key with elsewhere — we never encrypt the key ourselves.
    /// camelCase on the wire, matching the draft keys the editor writes.
    #[serde(
        rename = "privateKey",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub private_key: Option<String>,
    #[serde(rename = "publicKey", default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    /// `.env` file fields (`env` entries). `body` is the file text, verbatim —
    /// the entry's one secret, stored whole rather than as parsed rows so that
    /// comments, blank lines, `export` prefixes, quoting style and `${VAR}`
    /// references round-trip byte-exact; the variables table is a view over it,
    /// never the source of truth. `file_name` is what the dropped file was
    /// called (`.env.production`), not a secret. camelCase on the wire like
    /// `privateKey`. Both `None` on every other kind, so existing vault JSON,
    /// `.swftx` backups and fixtures serialize byte-identically to before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(rename = "fileName", default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// API key fields (`apikey` entries). `api_key` is the token itself — the
    /// entry's one secret. `environment` is `test` or `production`, `base_url`
    /// the API's root, and `scopes` whatever the issuer granted, kept as the
    /// text it was typed as (space- or comma-separated); none of the three is
    /// secret. An expiry reuses `expiry_date`, the way an identity reuses
    /// `number`. A key that mints short-lived tokens holds a refresh token in
    /// `api_key` and says where to exchange it: `token_url`, the OAuth token
    /// endpoint, `client_id`, and `client_secret` when the client has one —
    /// the second secret. camelCase on the wire like `privateKey`. All `None`
    /// on every other kind, so existing vault JSON, `.swftx` backups and
    /// fixtures serialize byte-identically to before.
    #[serde(rename = "apiKey", default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(rename = "baseUrl", default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<String>,
    #[serde(rename = "tokenUrl", default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(
        rename = "clientSecret",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// WebAuthn passkeys stored on a login entry. `None` when the entry has
    /// none, so every pre-passkey vault JSON, `.swftx` backup and fixture
    /// serializes byte-identically to before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkeys: Option<Vec<Passkey>>,
    /// Free-form label/value pairs, in the order the user put them in — what a
    /// document carries that the fixed rows have no room for ("Categories: B,
    /// BE"). Kind-agnostic: any entry may hold them. `None` when there are none,
    /// so every pre-extras vault JSON, `.swftx` backup and fixture serializes
    /// byte-identically to before. Not obscured per field: the payload is sealed
    /// as a whole, so a field marked `secret` is no more encrypted at rest than
    /// any other — the flag says how it is shown (masked) and exported (hidden).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<Vec<ExtraField>>,
    /// Which template a `custom` item was made from (`bank_account`, `wifi`):
    /// free text, an id the frontend's template list knows or does not. The
    /// item's data is its title, its `extra` fields and its note. `None` on
    /// every other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// The user's star. Stored as a column rather than in the payload, so it
    /// rides along here only to survive a `.swftx` export/import round-trip —
    /// the editor never sends it, which is what keeps an ordinary save from
    /// clearing one (see `store::migrate::build_record`). Omitted when unset, so
    /// a backup of an unstarred vault stays byte-identical to the legacy format.
    #[serde(default, skip_serializing_if = "is_unset")]
    pub favorite: bool,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(
        rename = "password_updated_at",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub password_updated_at: Option<String>,
    /// The passwords this login had before its current one, newest first and
    /// at most [`PASSWORD_HISTORY_CAP`] of them. Written only by the core (see
    /// [`Entry::record_password_change`]): whatever a caller sends here is
    /// replaced by the stored row's list. Sealed with the rest of the payload,
    /// and `None` when there is none, so an entry without history serializes
    /// byte-identically to before the field existed.
    #[serde(
        rename = "passwordHistory",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub password_history: Option<Vec<PasswordHistoryItem>>,
    /// Every payload key this build does not know, with its value as it was:
    /// what a newer build wrote. Read and written back with the rest of the
    /// payload, so an edit in Rust keeps it; never sent to the webview (see
    /// [`Entry::redacted`]), and put back from the stored row by a save that
    /// comes from there (see [`Entry::keep_unknown`]).
    #[serde(flatten)]
    pub unknown: Unknown,
}

/// The payload keys this build does not know, with their values: a newer
/// build's, so any of them may be a secret. `serde_json`'s types cannot be
/// scrubbed, so this one walks them.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Unknown(Map<String, Value>);

impl Deref for Unknown {
    type Target = Map<String, Value>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Unknown {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Zeroize for Unknown {
    fn zeroize(&mut self) {
        zeroize_map(&mut self.0);
    }
}

impl Drop for Unknown {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Unknown {}

// How many there are, and nothing of what they hold.
impl fmt::Debug for Unknown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Unknown({} keys)", self.0.len())
    }
}

/// Scrub every key and string in a JSON object, leaving it empty.
pub fn zeroize_map(map: &mut Map<String, Value>) {
    for (mut key, mut value) in std::mem::take(map) {
        key.zeroize();
        zeroize_json(&mut value);
    }
}

/// Scrub every string in a JSON value, leaving it `null`.
pub fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_json),
        Value::Object(map) => zeroize_map(map),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    *value = Value::Null;
}

/// One website of a login, and the rule a page has to meet to be offered it.
/// `match` is [`MATCH_SITE`] when absent. Keys this build does not know are
/// kept in `unknown` and written back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Website {
    pub url: String,
    /// One of [`MATCH_SITE`], [`MATCH_EXACT`], [`MATCH_NEVER`]; any other
    /// value is a newer build's and is kept as written.
    #[serde(rename = "match", default = "site_rule")]
    pub rule: String,
    #[serde(flatten)]
    pub unknown: Unknown,
}

/// The website's host and its subdomains, as `host::host_matches` has it.
pub const MATCH_SITE: &str = "site";
/// The website's host and no other.
pub const MATCH_EXACT: &str = "exact";
/// Never offered for autofill.
pub const MATCH_NEVER: &str = "never";

fn site_rule() -> String {
    MATCH_SITE.to_string()
}

/// Every website of a login, first one first: `list` when it holds any, else
/// `primary` under the `site` rule, else none. The one reading of the two
/// members a login's websites are kept in, here and in an import's rows.
pub fn websites_or(list: &[Website], primary: Option<&str>) -> Vec<Website> {
    if !list.is_empty() {
        return list.to_vec();
    }
    primary
        .filter(|url| !url.trim().is_empty())
        .map(|url| Website::new(url, MATCH_SITE))
        .into_iter()
        .collect()
}

impl Website {
    pub fn new(url: impl Into<String>, rule: &str) -> Self {
        Self {
            url: url.into(),
            rule: rule.to_string(),
            unknown: Unknown::default(),
        }
    }
}

/// How many replaced passwords a login keeps.
pub const PASSWORD_HISTORY_CAP: usize = 10;

/// What a portrait is: a JPEG, inline. The scanner writes this prefix and the
/// face draws nothing that lacks it.
pub const PORTRAIT_PREFIX: &str = "data:image/jpeg;base64,";

/// The longest a portrait's URI may be. The scanner's 300×400 crop comes to a
/// fraction of this; the cap is what keeps the payload — unsealed whole on
/// every reveal — from carrying a file.
pub const PORTRAIT_MAX_LEN: usize = 128 * 1024;

/// One password a login no longer uses, and when it stopped (RFC3339).
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryItem {
    pub password: String,
    #[serde(rename = "replacedAt")]
    pub replaced_at: String,
}

// When it was replaced, and never what it was.
impl fmt::Debug for PasswordHistoryItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHistoryItem")
            .field("replaced_at", &self.replaced_at)
            .finish_non_exhaustive()
    }
}

fn is_unset(flag: &bool) -> bool {
    !*flag
}

// Only what the list already shows. Everything else on an entry is, or may
// be, a secret, and `Debug` output ends up in panic messages, `assert_eq!`
// failures and `{:?}` log lines — none of which should ever carry a password.
// `finish_non_exhaustive` marks the withheld rest as `..`.
impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("title", &self.title)
            .finish_non_exhaustive()
    }
}

impl Entry {
    /// Whether the portrait, if there is one, is what a portrait may be: an
    /// inline JPEG no longer than [`PORTRAIT_MAX_LEN`]. Blank counts as none —
    /// it is how the editor says the photo was removed.
    pub fn has_valid_portrait(&self) -> bool {
        match self.portrait.as_deref() {
            None | Some("") => true,
            Some(uri) => uri.starts_with(PORTRAIT_PREFIX) && uri.len() <= PORTRAIT_MAX_LEN,
        }
    }

    /// The entry as the webview may see it: the same row with every passkey's
    /// private key blanked, and without the payload keys this build does not
    /// know.
    ///
    /// A passkey's private key is the one secret on an entry that nothing in
    /// the UI renders, edits or needs — it is used only by the authenticator,
    /// which lives in the core. So it never crosses the IPC boundary: a reveal
    /// hands out the credential's identity (who it is for, when it was made)
    /// and nothing that could sign with it. [`Entry::restore_passkey_keys`] is
    /// the other half — how a save puts back what was never sent. The unknown
    /// keys are the same case: nothing in this build's UI can show them, and
    /// [`Entry::keep_unknown`] puts them back.
    ///
    /// It consumes the entry, so the keys are scrubbed where they lie rather
    /// than left behind in an original the caller still holds.
    pub fn redacted(mut self) -> Entry {
        for passkey in self.passkeys.iter_mut().flatten() {
            passkey.private_key.zeroize();
        }
        self.unknown.zeroize();
        self
    }

    /// The entry as a new one: `id` and `title`, made and changed `now`, and
    /// holding everything it held — fields, extra fields, tags, note, template
    /// and the payload keys this build does not know. What belongs to the
    /// original alone stays behind: its passkeys, since a credential lives on
    /// one item and two holding it would sign as the same authenticator; its
    /// password history and rotation stamp, which are the original's past and
    /// not the copy's; and its star.
    ///
    /// It consumes the entry, as [`Entry::redacted`] does; what is left behind
    /// is scrubbed as it drops.
    pub fn duplicate(mut self, id: String, title: String, now: &str) -> Entry {
        self.passkeys = None;
        self.password_history = None;
        self.password_updated_at = None;
        self.favorite = false;
        self.id = id;
        self.title = title;
        self.created_at = Some(now.to_string());
        self.updated_at = Some(now.to_string());
        self
    }

    /// Take the payload keys this build does not know from `stored`, the row
    /// this save replaces, in place of whatever came in: they are a newer
    /// build's, and only the stored row can say what they were. A new entry
    /// has none.
    pub fn keep_unknown(&mut self, stored: Option<&mut Entry>) {
        self.unknown = stored
            .map(|s| std::mem::take(&mut s.unknown))
            .unwrap_or_default();
    }

    /// Hold `website` and `websites` to each other on a save, whichever of the
    /// two the caller edited. `stored` is the row the save replaces, if any.
    ///
    /// A save changes what its caller edited and nothing else, and a website
    /// is its whole row: the URL, the rule and the keys a newer build wrote.
    /// So a `website` left as the stored one means the list is the caller's
    /// word: it is kept row for row as it came, and its first URL becomes
    /// `website`. A `website` that is not the stored one was edited on its
    /// own, by an editor that knows nothing of the list, and only the first
    /// row follows it: it takes the new URL, or is taken off when the website
    /// was cleared, leaving the next one first. Should that edit make the
    /// first row one the list already holds, whole row alike, the repeat it
    /// made is dropped; rows that share a URL and differ in the rest each say
    /// something, and stay. An empty list is no list.
    pub fn settle_websites(&mut self, stored: Option<&Entry>) {
        let Some(mut list) = self.websites.take() else {
            return;
        };
        let primary = self.website.clone().unwrap_or_default();
        let edited = primary
            != stored
                .and_then(|s| s.website.as_deref())
                .unwrap_or_default();
        if edited && !list.is_empty() {
            let mut first = list.remove(0);
            if !primary.trim().is_empty() {
                first.url = primary;
                list.retain(|site| *site != first);
                list.insert(0, first);
            }
        }
        match list.first() {
            Some(first) => self.website = Some(first.url.clone()),
            None if !edited => self.website = None,
            None => {}
        }
        self.websites = (!list.is_empty()).then_some(list);
    }

    /// Every website of a login, first one first (see [`websites_or`]).
    pub fn all_websites(&self) -> Vec<Website> {
        websites_or(
            self.websites.as_deref().unwrap_or_default(),
            self.website.as_deref(),
        )
    }

    /// Fill an `ssh` entry's fingerprint, and its public line when it has
    /// none, from the key it holds, and never let either describe another key.
    ///
    /// The generator and some importers hand both over with the key; a key
    /// pasted into the editor arrives with neither, and the detail view draws
    /// its randomart from the fingerprint. The editor also leaves both alone
    /// when the private key is replaced, so an edit can come back holding a
    /// new key beside the old key's public line, which installed on a server
    /// would let in a key nobody holds.
    ///
    /// When the private key can be read ([`crate::ssh::public_half`]) it is
    /// the authority: the fingerprint is its own, and a public line is kept
    /// only if it is the same key, which preserves the comment the user gave
    /// it; any other line is replaced with the key's own. When it cannot be
    /// read, nothing can be checked against it. If it replaced the stored key
    /// (`stored` is the row this edit replaces), a public line still as the
    /// stored row had it, and any fingerprint not printed from a line, are the
    /// old key's and are dropped. A key left as it was keeps what it came
    /// with.
    pub fn reconcile_ssh_public(&mut self, stored: Option<&Entry>) {
        if self.kind != "ssh" {
            return;
        }
        let private_key = self.private_key.as_deref().unwrap_or_default();
        if let Some(key) = crate::ssh::public_half(private_key) {
            let same_key = self
                .public_key
                .as_deref()
                .and_then(crate::ssh::parse_public)
                .is_some_and(|line| line.key_data() == key.key_data());
            if !same_key {
                self.public_key = key.to_openssh().ok();
            }
            self.fingerprint = Some(crate::ssh::fingerprint(&key));
            return;
        }

        let replaced = stored.is_some_and(|s| s.private_key != self.private_key);
        if replaced && stored.is_some_and(|s| s.public_key == self.public_key) {
            self.public_key = None;
        }
        match self
            .public_key
            .as_deref()
            .and_then(crate::ssh::parse_public)
        {
            Some(line) => self.fingerprint = Some(crate::ssh::fingerprint(&line)),
            None if replaced => self.fingerprint = None,
            None => {}
        }
    }

    /// The name a login signs in with: its username, or its email when the
    /// username is blank — plenty of sites take the address, and an imported
    /// login often carries only that. What the browser extension fills and
    /// what iOS suggests, so the two name an account alike.
    pub fn login_name(&self) -> Option<&str> {
        self.username
            .as_deref()
            .filter(|u| !u.is_empty())
            .or(self.email.as_deref())
    }

    /// Whether this login has a password to fill. The passkey-only kind an
    /// import brings has none, and a suggestion that fills an empty password
    /// is not one: neither the app's QuickType identities nor the AutoFill
    /// extension's list offer it as a password.
    pub fn has_password(&self) -> bool {
        self.password.as_deref().is_some_and(|p| !p.is_empty())
    }

    /// Whether this entry carries any passkey at all, and so needs the stored
    /// row to complete it. Every passkey that comes in from the webview is
    /// blank — a save that carries a private key is refused before the merge
    /// (see `commands::vault::save_entry`), so there is nothing else a passkey
    /// here could be.
    pub fn has_passkeys(&self) -> bool {
        self.passkeys.iter().flatten().next().is_some()
    }

    /// Whether any passkey on this entry arrived with a private key of its own.
    /// Only the core ever holds one, so on the way in this is always a caller
    /// trying to put key material into the vault, and the save is refused.
    pub fn has_supplied_passkey_key(&self) -> bool {
        self.passkeys
            .iter()
            .flatten()
            .any(|p| !p.private_key.is_empty())
    }

    /// Settle this entry's password bookkeeping against `stored`, the row it is
    /// about to replace (`None` for a new one). The one place a password
    /// change is recorded, so the editor's save and the browser extension's
    /// agree on what a change is.
    ///
    /// The history and the rotation stamp are the stored row's, whatever came
    /// in with `self`: a caller cannot add to, reorder or backdate either.
    /// Then, if the password moved, the old one (when there was one) goes to
    /// the front of the history, capped at [`PASSWORD_HISTORY_CAP`], and the
    /// stamp becomes `now`. Only a login has a password, so on every other
    /// kind this only carries the (empty) stored values forward.
    ///
    /// Everything this reads off `stored` is *taken* out of it, never copied:
    /// the history and the stamp move to `self`, and the old password either
    /// goes into the history or — unchanged, or blank — is scrubbed here,
    /// since a string taken out of an entry is no longer covered by its drop.
    pub fn record_password_change(&mut self, stored: Option<&mut Entry>, now: &str) {
        let (history, stamp, mut old) = match stored {
            Some(s) => (
                s.password_history.take(),
                s.password_updated_at.take(),
                s.password.take(),
            ),
            None => (None, None, None),
        };
        // The webview's list, if it sent one, drops here and is scrubbed.
        self.password_history = history;
        self.password_updated_at = stamp;

        let changed =
            old.as_deref().unwrap_or_default() != self.password.as_deref().unwrap_or_default();
        if changed {
            if let Some(password) = old.take().filter(|p| !p.is_empty()) {
                let history = self.password_history.get_or_insert_with(Vec::new);
                history.insert(
                    0,
                    PasswordHistoryItem {
                        password,
                        replaced_at: now.to_string(),
                    },
                );
                history.truncate(PASSWORD_HISTORY_CAP);
            }
            self.password_updated_at = Some(now.to_string());
        }
        if let Some(mut old) = old {
            old.zeroize();
        }
    }

    /// Put back the passkey private keys the webview was never given, taking
    /// each from the entry being replaced, matched on `credential_id`.
    ///
    /// Only the passkeys still on `self` are completed, in the order `self`
    /// lists them — so an edit that drops one drops it, and one that reorders
    /// them reorders them. A passkey whose credential id is not in the stored
    /// row cannot be completed by anyone: rather than save a passkey that can
    /// never sign, the save is refused ([`Error::NotFound`], since what is
    /// missing is the stored credential this one claims to be).
    ///
    /// Every incoming passkey is checked against the stored row before any key
    /// moves, so a refusal leaves `self` exactly as it arrived.
    ///
    /// The stored entry is consumed: each key is moved across rather than
    /// copied, and whatever is left of it is scrubbed as it drops here.
    pub fn restore_passkey_keys(&mut self, mut stored: Option<Entry>) -> Result<()> {
        self.take_passkey_keys(stored.as_mut())
    }

    fn take_passkey_keys(&mut self, stored: Option<&mut Entry>) -> Result<()> {
        let Some(mine) = self.passkeys.as_deref_mut() else {
            return Ok(());
        };
        let held: &mut [Passkey] = stored
            .and_then(|e| e.passkeys.as_deref_mut())
            .unwrap_or_default();

        // First pass: the stored passkey each incoming one is to be completed
        // from. A stored key is claimed by at most one incoming passkey, so two
        // passkeys naming the same credential cannot both walk away with it —
        // the second is as unaccounted for as an unknown id, and refused.
        let mut claimed: Vec<usize> = Vec::with_capacity(mine.len());
        for passkey in mine.iter() {
            let found = held
                .iter()
                .enumerate()
                .find(|(i, p)| {
                    p.credential_id == passkey.credential_id
                        && !p.private_key.is_empty()
                        && !claimed.contains(i)
                })
                .ok_or(Error::NotFound)?;
            claimed.push(found.0);
        }

        // Second pass: nothing can fail from here, so every key moves or none
        // does. Anything the incoming passkey held is scrubbed as it is
        // replaced rather than dropped as it lies.
        for (passkey, index) in mine.iter_mut().zip(claimed) {
            passkey.private_key.zeroize();
            passkey.private_key = std::mem::take(&mut held[index].private_key);
        }
        Ok(())
    }
}

/// A single WebAuthn credential held by a login entry. Only P-256 ECDSA is
/// supported, so there is no algorithm field. `credential_id`, `user_handle` and
/// `private_key` are base64url and are stored exactly as the source gave them —
/// never re-encoded, so a round-trip through import/export is byte-exact.
/// `private_key` is a secret and only ever lives inside the sealed payload —
/// which is why `Debug` is hand-written below and leaves it out.
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct Passkey {
    pub credential_id: String,
    pub rp_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_name: Option<String>,
    pub user_handle: String,
    pub user_name: String,
    pub user_display_name: String,
    /// PKCS#8 DER, base64url. Blank on its way out to the webview (see
    /// [`Entry::redacted`]) and blank on its way back in (see
    /// [`Entry::restore_passkey_keys`]), so it is omitted rather than sent as
    /// an empty string — and a payload that carries one is always a real key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    #[serde(default)]
    pub counter: u32,
    /// RFC3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

// The credential's identity — what names it to a relying party — and nothing
// that could sign for it.
impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkey")
            .field("credential_id", &self.credential_id)
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

/// One free-form field on an entry: a label the user wrote and its value.
///
/// Its type is the `secret` flag and the optional `type` together. A
/// concealed field is [`FIELD_SECRET`] whatever `type` says beside the flag —
/// a field can carry both, concealed after it was typed — and
/// [`ExtraField::is_secret`] is the one reader of that. Otherwise `type` names
/// the type, and no `type` is [`FIELD_TEXT`], which is how every field
/// written before types existed reads. See [`ExtraField::field_type`].
#[derive(Clone, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExtraField {
    pub label: String,
    pub value: String,
    /// Concealed: masked until revealed, and a hidden field in an export.
    /// Omitted when unset, so extras written before the flag existed serialize
    /// byte-identically.
    #[serde(default, skip_serializing_if = "is_unset")]
    pub secret: bool,
    /// What the value is, past text or a secret: `multiline`, `date` (ISO
    /// `YYYY-MM-DD`), `url`, `email` or `phone`. Absent for text and for a
    /// secret, which `secret` says; a name this build does not know is kept
    /// as written.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub field_type: Option<String>,
    /// A stable machine name a template gives the field (`street`), so it can
    /// be found whatever its label says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(flatten)]
    pub unknown: Unknown,
}

// What the field is called and what type it is, never its value.
impl fmt::Debug for ExtraField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtraField")
            .field("label", &self.label)
            .field("type", &self.field_type())
            .finish_non_exhaustive()
    }
}

pub const FIELD_TEXT: &str = "text";
pub const FIELD_SECRET: &str = "secret";
pub const FIELD_MULTILINE: &str = "multiline";
pub const FIELD_DATE: &str = "date";
pub const FIELD_URL: &str = "url";
pub const FIELD_EMAIL: &str = "email";
pub const FIELD_PHONE: &str = "phone";

impl ExtraField {
    /// A field of type `field_type`, written the way the type is stored: a
    /// secret as the flag, text as nothing, any other as `type`.
    pub fn typed(label: impl Into<String>, value: impl Into<String>, field_type: &str) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            secret: field_type == FIELD_SECRET,
            field_type: (field_type != FIELD_TEXT && field_type != FIELD_SECRET)
                .then(|| field_type.to_string()),
            key: None,
            unknown: Unknown::default(),
        }
    }

    /// Whether the field is concealed: the flag, or `type` naming a secret,
    /// as a writer that knows only `type` would put it. Everything that
    /// masks, counts, exports or types a field asks here, so a concealed
    /// field is never drawn or written out as the type it also carries.
    pub fn is_secret(&self) -> bool {
        self.secret || self.field_type.as_deref() == Some(FIELD_SECRET)
    }

    /// The field's type: [`FIELD_SECRET`] when it is concealed
    /// ([`ExtraField::is_secret`]), else `type` when it is set, else
    /// [`FIELD_TEXT`].
    pub fn field_type(&self) -> &str {
        if self.is_secret() {
            return FIELD_SECRET;
        }
        match self.field_type.as_deref() {
            Some(t) if !t.is_empty() => t,
            _ => FIELD_TEXT,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultData {
    pub entries: Vec<Entry>,
}

// Non-secret entry metadata sent to the frontend for the list. Never carries a
// secret field; secrets stay in the encrypted payload, revealed one at a time.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryMetaDto {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub title: String,
    pub tags: Vec<String>,
    pub url_host: String,
    // The hosts of every website of a login with more than one, first first
    // (the `url_hosts` column), so the list's search finds it by any of them;
    // absent for a login with one, which `url_host` says alone, and on every
    // other kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_hosts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card_brand: Option<String>,
    pub favorite: bool,
    // Whether the entry holds a passkey. Derived metadata, so the list can mark
    // the row without revealing anything; the passkeys themselves stay sealed.
    pub has_passkey: bool,
    // An env file's name and variable count, derived at save time like
    // `card_brand`; absent on every other kind and on rows not yet stamped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub var_count: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    // An identity's document type and ISO alpha-3 issuing country, derived at
    // save time like `card_brand` so the list can draw a passport's cover.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_country: Option<String>,
    // A custom item's template id, derived at save time like `card_brand` so
    // the list can draw the template's icon; absent on every other kind and
    // on a custom item made from no template.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    // Set only on the tombstones the Trash lists; absent for live entries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<String>,
}

// The one projection of a stored metadata row onto the frontend DTO (timestamps
// are ms → RFC3339). Every command reads its row as an `EntryMeta` (`list`,
// `list_deleted`, `row_meta`), so save and list cannot drift apart on which
// columns reach the UI.
impl From<&crate::store::EntryMeta> for EntryMetaDto {
    fn from(m: &crate::store::EntryMeta) -> Self {
        Self {
            id: m.id.clone(),
            kind: m.kind.clone(),
            title: m.title.clone(),
            tags: serde_json::from_str(&m.tags).unwrap_or_default(),
            url_host: m.url_host.clone(),
            url_hosts: m
                .url_hosts
                .as_deref()
                .and_then(|json| serde_json::from_str::<Vec<String>>(json).ok())
                .filter(|hosts| hosts.len() > 1),
            // "none" marks a completed derivation with no match — internal only.
            card_brand: m.card_brand.clone().filter(|b| b != "none"),
            favorite: m.favorite,
            has_passkey: m.has_passkey,
            file_name: m.file_name.clone(),
            var_count: m.var_count,
            username: m.username.clone().filter(|u| !u.is_empty()),
            doc_type: m.doc_type.clone().filter(|t| !t.is_empty()),
            doc_country: m.doc_country.clone(),
            template: m.template.clone().filter(|t| !t.is_empty()),
            created_at: iso(m.created_at),
            updated_at: iso(m.updated_at),
            deleted_at: m.deleted_at.and_then(iso),
        }
    }
}

fn iso(ms: i64) -> Option<String> {
    chrono::DateTime::from_timestamp_millis(ms).map(|d| d.to_rfc3339())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockResult {
    pub entries: Vec<EntryMetaDto>,
    pub sync_configured: bool,
    /// The session epoch this opened; a later `vault:locked` epoch makes it stale.
    pub session: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratorOptions {
    pub length: u32,
    #[serde(default)]
    pub numbers: bool,
    #[serde(default)]
    pub symbols: bool,
    #[serde(default)]
    pub uppercase: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowercase: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_similar_characters: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
}

/// A freshly generated ed25519 keypair, in the forms an entry stores them in:
/// the OpenSSH PEM private block, the single-line public key, and the
/// `SHA256:…` fingerprint. Keyed like the `ssh` draft, so the generator's
/// output can be handed straight to a new entry.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyPair {
    pub private_key: String,
    pub public_key: String,
    pub fingerprint: String,
}

// Which key it is, never the private half.
impl fmt::Debug for SshKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKeyPair")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtpResult {
    pub code: String,
    /// Seconds left in the current window.
    pub time: u32,
    /// How long that window is — 30s unless the seed said otherwise.
    pub period: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditItem {
    pub score: u8,
    pub is_weak: bool,
    pub is_repeating: bool,
    pub breached: bool,
    /// Shared by every entry whose current password is the same string, and
    /// `None` for a password no other entry holds. An opaque ordinal that
    /// means something only within one audit: it is never derived from the
    /// password. `is_repeating` is `reuse_group.is_some()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse_group: Option<u32>,
    /// How many times Have I Been Pwned has seen the password: `Some(0)` when
    /// it was looked up and not found, `None` when there is no answer (the
    /// breach check is off, or the lookup failed). `breached` is a count above
    /// zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breach_count: Option<u64>,
    /// One of the entry's websites, whichever its place or rule, is plain
    /// `http://` on a public host, so the password crosses the network
    /// unencrypted where it is typed there. Never set for an address on
    /// the local network or this machine, where there is often no https to
    /// switch to.
    #[serde(default)]
    pub unsecured: bool,
}

// Audit results keyed by entry id.
pub type Audit = HashMap<String, AuditItem>;

#[cfg(test)]
mod tests {
    use super::*;

    fn passkey(credential_id: &str, private_key: &str) -> Passkey {
        Passkey {
            credential_id: credential_id.into(),
            rp_id: "acme.test".into(),
            rp_name: None,
            user_handle: "dWgx".into(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            private_key: private_key.into(),
            counter: 0,
            created_at: None,
        }
    }

    fn login(passkeys: Vec<Passkey>) -> Entry {
        let mut entry = Entry::default();
        entry.id = "l1".into();
        entry.kind = "login".into();
        entry.title = "Site".into();
        entry.passkeys = Some(passkeys);
        entry
    }

    // Fails to build when one of these stops scrubbing itself as it drops.
    #[test]
    fn every_type_that_holds_a_secret_scrubs_itself_on_drop() {
        fn scrubs<T: ZeroizeOnDrop>() {}
        scrubs::<Entry>();
        scrubs::<Website>();
        scrubs::<Passkey>();
        scrubs::<ExtraField>();
        scrubs::<PasswordHistoryItem>();
        scrubs::<Unknown>();
        scrubs::<SshKeyPair>();
    }

    // Every member is named, so one added to `Entry` and not here fails to
    // build. Scrubbed, the entry serializes as an empty one does.
    #[test]
    fn scrubbing_an_entry_clears_every_field() {
        let mut entry = Entry {
            id: "s".into(),
            kind: "s".into(),
            title: "s".into(),
            username: Some("s".into()),
            password: Some("s".into()),
            website: Some("s".into()),
            websites: Some(vec![Website::new("s", "s")]),
            email: Some("s".into()),
            otp: Some("s".into()),
            note: Some("s".into()),
            number: Some("s".into()),
            month: Some("s".into()),
            year: Some("s".into()),
            cvc: Some("s".into()),
            pin: Some("s".into()),
            name: Some("s".into()),
            doc_type: Some("s".into()),
            country: Some("s".into()),
            nationality: Some("s".into()),
            birth_date: Some("s".into()),
            sex: Some("s".into()),
            issue_date: Some("s".into()),
            expiry_date: Some("s".into()),
            authority: Some("s".into()),
            personal_number: Some("s".into()),
            categories: Some("s".into()),
            color: Some("s".into()),
            portrait: Some("s".into()),
            private_key: Some("s".into()),
            public_key: Some("s".into()),
            fingerprint: Some("s".into()),
            passphrase: Some("s".into()),
            body: Some("s".into()),
            file_name: Some("s".into()),
            api_key: Some("s".into()),
            environment: Some("s".into()),
            base_url: Some("s".into()),
            scopes: Some("s".into()),
            token_url: Some("s".into()),
            client_id: Some("s".into()),
            client_secret: Some("s".into()),
            tags: Some(vec!["s".into()]),
            passkeys: Some(vec![passkey("s", "s")]),
            extra: Some(vec![ExtraField::typed("s", "s", FIELD_SECRET)]),
            template: Some("s".into()),
            favorite: true,
            created_at: Some("s".into()),
            updated_at: Some("s".into()),
            password_updated_at: Some("s".into()),
            password_history: Some(vec![PasswordHistoryItem {
                password: "s".into(),
                replaced_at: "s".into(),
            }]),
            unknown: Unknown(Map::from_iter([("s".to_string(), "s".into())])),
        };
        entry.zeroize();
        assert_eq!(
            serde_json::to_value(&entry).unwrap(),
            serde_json::to_value(Entry::default()).unwrap()
        );
    }

    #[test]
    fn scrubbing_clears_the_nested_types() {
        let mut key = passkey("c1", "k1");
        key.zeroize();
        assert!(key.private_key.is_empty() && key.credential_id.is_empty());

        let mut field = ExtraField::typed("PIN", "1234", FIELD_SECRET);
        field.unknown.insert("hint".into(), "h".into());
        field.zeroize();
        assert!(field.value.is_empty() && field.unknown.is_empty());

        let mut previous = PasswordHistoryItem {
            password: "old".into(),
            replaced_at: "then".into(),
        };
        previous.zeroize();
        assert!(previous.password.is_empty());
    }

    // `serde_json`'s types cannot scrub themselves, so the walk is ours: every
    // string at every depth.
    #[test]
    fn scrubbing_json_reaches_every_depth() {
        let mut value = serde_json::json!({"a": ["s", {"b": "s"}], "c": 1});
        zeroize_json(&mut value);
        assert_eq!(value, Value::Null);

        let mut unknown = Unknown(Map::from_iter([("k".to_string(), "v".into())]));
        unknown.zeroize();
        assert!(unknown.is_empty());
    }

    #[test]
    fn debug_output_holds_no_value() {
        let mut field = ExtraField::typed("PIN", "hunter2", FIELD_SECRET);
        field.unknown.insert("hint".into(), "hunter2".into());
        assert!(!format!("{field:?} {:?}", field.unknown).contains("hunter2"));
    }

    // The username when there is one, the email when the username is blank.
    #[test]
    fn a_login_signs_in_with_its_username_or_else_its_email() {
        let mut entry = {
            let mut entry = Entry::default();
            entry.username = Some("alice".into());
            entry.email = Some("alice@acme.test".into());
            entry
        };
        assert_eq!(entry.login_name(), Some("alice"));
        entry.username = Some(String::new());
        assert_eq!(entry.login_name(), Some("alice@acme.test"));
        entry.email = None;
        assert_eq!(entry.login_name(), None);
    }

    // What a reveal hands the webview: the credential, without the one part of
    // it that can sign. Blank rather than absent in memory, so the save that
    // comes back is recognizable as one that needs its keys put back.
    #[test]
    fn redacting_blanks_every_passkey_private_key() {
        let entry = login(vec![passkey("c1", "k1"), passkey("c2", "k2")]);
        let out = entry.redacted();

        assert!(out.has_passkeys());
        assert!(!out.has_supplied_passkey_key());
        assert!(out
            .passkeys
            .as_ref()
            .unwrap()
            .iter()
            .all(|p| p.private_key.is_empty()));
        // The credential is otherwise intact.
        assert_eq!(out.passkeys.as_ref().unwrap()[1].credential_id, "c2");

        // Blank means omitted on the wire: the field never reaches the webview.
        let json = serde_json::to_value(&out).unwrap();
        assert!(json["passkeys"][0].get("privateKey").is_none());
    }

    // A copy holds what the original holds, a newer build's keys included,
    // under its own id, title and stamps — and none of what is the original's
    // alone: no passkey, no password history or rotation stamp, no star.
    #[test]
    fn a_duplicate_holds_the_data_and_not_what_is_the_originals_alone() {
        let source: Entry = serde_json::from_value(serde_json::json!({
            "id": "l1", "type": "login", "title": "Site", "username": "alice",
            "password": "pw", "website": "https://a.test", "note": "n",
            "tags": ["work"], "extra": [{"label": "PIN", "value": "1", "secret": true}],
            "favorite": true, "createdAt": "2026-01-01T00:00:00.000Z",
            "updatedAt": "2026-02-01T00:00:00.000Z",
            "password_updated_at": "2026-02-01T00:00:00.000Z",
            "passwordHistory": [{"password": "old", "replacedAt": "2026-02-01T00:00:00.000Z"}],
            "risk": {"score": 3}
        }))
        .unwrap();
        let source = {
            let mut entry = source;
            entry.passkeys = Some(vec![passkey("c1", "k1")]);
            entry
        };
        const NOW: &str = "2026-09-26T12:00:00.000Z";

        let copy = source
            .clone()
            .duplicate("d1".into(), "Site copy".into(), NOW);

        assert_eq!((copy.id.as_str(), copy.title.as_str()), ("d1", "Site copy"));
        assert_eq!(copy.created_at.as_deref(), Some(NOW));
        assert_eq!(copy.updated_at.as_deref(), Some(NOW));
        assert!(copy.passkeys.is_none());
        assert!(copy.password_history.is_none());
        assert!(copy.password_updated_at.is_none());
        assert!(!copy.favorite);

        // Everything else is the original's, as it serializes.
        let without = |entry: &Entry, keys: &[&str]| {
            let mut json = serde_json::to_value(entry).unwrap();
            for key in keys {
                json.as_object_mut().unwrap().remove(*key);
            }
            json
        };
        let own = ["id", "title", "createdAt", "updatedAt"];
        let left_behind = [
            "passkeys",
            "passwordHistory",
            "password_updated_at",
            "favorite",
        ];
        assert_eq!(
            without(&copy, &own),
            without(&source, &[&own[..], &left_behind[..]].concat())
        );
        assert_eq!(copy.unknown["risk"], serde_json::json!({"score": 3}));
    }

    // An entry with no passkeys needs nothing from the stored row; one with a
    // passkey always does, since the key it needs never leaves the core.
    #[test]
    fn only_an_entry_with_passkeys_needs_a_merge() {
        assert!(!login(vec![]).has_passkeys());
        assert!(!Entry::default().has_passkeys());
        assert!(login(vec![passkey("c1", "")]).has_passkeys());
    }

    // A key on the way in is never one the webview was given, so it is one it
    // made up: the save is refused rather than merged.
    #[test]
    fn a_supplied_private_key_is_recognized() {
        assert!(login(vec![passkey("c1", "k1")]).has_supplied_passkey_key());
        assert!(!login(vec![passkey("c1", "")]).has_supplied_passkey_key());
        assert!(!login(vec![]).has_supplied_passkey_key());
    }

    // The save's half of the redaction: keys come back off the stored row,
    // matched by credential id — and the edit's own order is what is kept.
    #[test]
    fn saving_merges_blank_keys_back_from_the_stored_entry() {
        let stored = login(vec![passkey("c1", "k1"), passkey("c2", "k2")]);
        let mut incoming = stored.clone().redacted();
        incoming.passkeys.as_mut().unwrap().reverse();
        incoming.title = "Renamed".into();

        incoming.restore_passkey_keys(Some(stored)).unwrap();

        let passkeys = incoming.passkeys.take().unwrap();
        assert_eq!(passkeys[0].credential_id, "c2");
        assert_eq!(passkeys[0].private_key, "k2");
        assert_eq!(passkeys[1].private_key, "k1");
    }

    // Dropping a passkey in the editor drops it: only what came back is filled.
    #[test]
    fn a_removed_passkey_is_not_put_back() {
        let stored = login(vec![passkey("c1", "k1"), passkey("c2", "k2")]);
        let mut incoming = login(vec![passkey("c2", "")]);

        incoming.restore_passkey_keys(Some(stored)).unwrap();

        let passkeys = incoming.passkeys.take().unwrap();
        assert_eq!(passkeys.len(), 1);
        assert_eq!(passkeys[0].credential_id, "c2");
        assert_eq!(passkeys[0].private_key, "k2");
    }

    // A keyless passkey nobody can complete — a credential id the stored row
    // does not hold, or no stored row at all — is refused rather than saved as
    // a credential that could never sign.
    #[test]
    fn a_blank_key_with_no_stored_match_is_refused() {
        let stored = login(vec![passkey("c1", "k1")]);
        let mut unknown = login(vec![passkey("c9", "")]);
        assert!(matches!(
            unknown.restore_passkey_keys(Some(stored)),
            Err(Error::NotFound)
        ));

        let mut fresh = login(vec![passkey("c1", "")]);
        assert!(matches!(
            fresh.restore_passkey_keys(None),
            Err(Error::NotFound)
        ));
    }

    // The refusal comes before anything moves: an unknown credential listed
    // after a known one leaves the known one's key where it was, so the entry
    // that is about to be dropped carries no key the scrub would miss.
    #[test]
    fn a_refused_merge_moves_no_key_at_all() {
        let mut stored = login(vec![passkey("c1", "k1"), passkey("c2", "k2")]);
        let mut incoming = login(vec![passkey("c1", ""), passkey("c9", "")]);

        assert!(matches!(
            incoming.take_passkey_keys(Some(&mut stored)),
            Err(Error::NotFound)
        ));
        assert!(incoming
            .passkeys
            .as_ref()
            .unwrap()
            .iter()
            .all(|p| p.private_key.is_empty()));
        // c1's key never left the stored row.
        assert_eq!(stored.passkeys.as_ref().unwrap()[0].private_key, "k1");

        // And the same through the entry point that scrubs the stored row.
        assert!(matches!(
            incoming.restore_passkey_keys(Some(stored)),
            Err(Error::NotFound)
        ));
        assert!(incoming
            .passkeys
            .as_ref()
            .unwrap()
            .iter()
            .all(|p| p.private_key.is_empty()));
    }

    // One stored key completes one passkey: a second claim on the same
    // credential is as unaccounted for as an id the row never held.
    #[test]
    fn a_duplicated_credential_id_is_refused() {
        let stored = login(vec![passkey("c1", "k1")]);
        let mut incoming = login(vec![passkey("c1", ""), passkey("c1", "")]);

        assert!(matches!(
            incoming.restore_passkey_keys(Some(stored)),
            Err(Error::NotFound)
        ));
    }

    // Pre-passkey JSON stays readable, and an entry without passkeys serializes
    // exactly as it did before the field existed.
    #[test]
    fn entry_without_passkeys_round_trips_without_the_key() {
        let json = r#"{"id":"1","type":"login","title":"Site","password":"pw"}"#;
        let entry: Entry = serde_json::from_str(json).unwrap();
        assert!(entry.passkeys.is_none());
        let out = serde_json::to_string(&entry).unwrap();
        assert!(!out.contains("passkeys"), "{out}");
    }

    #[test]
    fn passkey_serializes_camel_case_and_skips_absent_optionals() {
        let entry: Entry = serde_json::from_str(
            r#"{"id":"1","type":"login","title":"Site","passkeys":[
                 {"credentialId":"Y3JlZDE","rpId":"acme.test","userHandle":"dWgx",
                  "userName":"alice","userDisplayName":"Alice","privateKey":"cGsx"}]}"#,
        )
        .unwrap();
        let passkeys = entry.passkeys.clone().unwrap();
        assert_eq!(passkeys[0].credential_id, "Y3JlZDE");
        assert_eq!(passkeys[0].private_key, "cGsx");
        assert_eq!(passkeys[0].counter, 0);
        assert_eq!(passkeys[0].rp_name, None);

        let out = serde_json::to_value(&entry).unwrap();
        let p = &out["passkeys"][0];
        assert_eq!(p["userDisplayName"], "Alice");
        assert_eq!(p["counter"], 0);
        assert!(p.get("rpName").is_none());
        assert!(p.get("createdAt").is_none());
    }

    // The identity fields are snake_case on the wire (the scanner and the
    // frontend draft both key off these exact names), and absent when unset.
    #[test]
    fn identity_fields_round_trip_snake_case_and_stay_absent_when_unset() {
        let entry: Entry = serde_json::from_str(
            r#"{"id":"1","type":"identity","title":"Passport","name":"ADA LOVELACE",
                 "number":"X1234567","doc_type":"passport","country":"GBR",
                 "birth_date":"1815-12-10","personal_number":"99-1815"}"#,
        )
        .unwrap();
        assert_eq!(entry.doc_type.as_deref(), Some("passport"));
        assert_eq!(entry.birth_date.as_deref(), Some("1815-12-10"));
        assert_eq!(entry.personal_number.as_deref(), Some("99-1815"));

        let out = serde_json::to_value(&entry).unwrap();
        assert_eq!(out["doc_type"], "passport");
        assert_eq!(out["birth_date"], "1815-12-10");
        assert!(out.get("issue_date").is_none());
        assert!(out.get("nationality").is_none());
    }

    #[test]
    fn a_portrait_is_a_small_inline_jpeg_or_nothing() {
        let with = |portrait: Option<String>| {
            let mut entry = Entry::default();
            entry.portrait = portrait;
            entry
        };
        assert!(with(None).has_valid_portrait());
        assert!(with(Some(String::new())).has_valid_portrait());
        assert!(with(Some(format!("{PORTRAIT_PREFIX}/9j/4AAQ"))).has_valid_portrait());
        // Anything else an `<img>` would load is not a portrait.
        assert!(!with(Some("data:image/svg+xml;base64,PHN2Zz4=".into())).has_valid_portrait());
        assert!(!with(Some("https://example.test/me.jpg".into())).has_valid_portrait());
        let long = "A".repeat(PORTRAIT_MAX_LEN);
        assert!(!with(Some(format!("{PORTRAIT_PREFIX}{long}"))).has_valid_portrait());
    }

    // A login has no identity fields, so its JSON is exactly what it always was.
    #[test]
    fn non_identity_entry_serializes_without_the_identity_keys() {
        let entry: Entry =
            serde_json::from_str(r#"{"id":"1","type":"login","title":"Site","password":"pw"}"#)
                .unwrap();
        let out = serde_json::to_string(&entry).unwrap();
        assert_eq!(
            out,
            r#"{"id":"1","type":"login","title":"Site","password":"pw"}"#
        );
    }

    // The file rides through untouched — every byte of it, including the
    // comment and the blank line — and its name is camelCase on the wire, the
    // key the editor's draft writes. A legacy login carries neither key.
    #[test]
    fn env_fields_round_trip_camel_case_and_stay_absent_on_other_kinds() {
        let body = "# api\nexport API_KEY='abc' # inline\n\nURL=${HOST}/v1\n";
        let entry: Entry = serde_json::from_value(serde_json::json!({
            "id": "1", "type": "env", "title": "api · production",
            "fileName": ".env.production", "body": body
        }))
        .unwrap();
        assert_eq!(entry.body.as_deref(), Some(body));
        assert_eq!(entry.file_name.as_deref(), Some(".env.production"));

        let out = serde_json::to_value(&entry).unwrap();
        assert_eq!(out["fileName"], ".env.production");
        assert_eq!(out["body"], body);
        assert!(out.get("file_name").is_none());

        let legacy: Entry =
            serde_json::from_str(r#"{"id":"1","type":"login","title":"Site","password":"pw"}"#)
                .unwrap();
        assert!(legacy.body.is_none());
        assert!(legacy.file_name.is_none());
        let out = serde_json::to_string(&legacy).unwrap();
        assert!(!out.contains("body") && !out.contains("fileName"), "{out}");
    }

    // The token and its base URL are camelCase on the wire — the keys the
    // editor's draft writes — and an expiry rides in the identity's date slot.
    // A legacy login carries none of the keys.
    #[test]
    fn apikey_fields_round_trip_camel_case_and_stay_absent_on_other_kinds() {
        let entry: Entry = serde_json::from_value(serde_json::json!({
            "id": "1", "type": "apikey", "title": "Coupler.io",
            "apiKey": "cpl_live_abc", "environment": "production",
            "baseUrl": "https://api.coupler.io/v1", "scopes": "read write",
            "expiry_date": "2027-01-01", "tokenUrl": "https://auth.coupler.io/token",
            "clientId": "rowel", "clientSecret": "cs_abc"
        }))
        .unwrap();
        assert_eq!(entry.api_key.as_deref(), Some("cpl_live_abc"));
        assert_eq!(entry.base_url.as_deref(), Some("https://api.coupler.io/v1"));
        assert_eq!(entry.expiry_date.as_deref(), Some("2027-01-01"));
        assert_eq!(entry.client_secret.as_deref(), Some("cs_abc"));

        let out = serde_json::to_value(&entry).unwrap();
        assert_eq!(out["apiKey"], "cpl_live_abc");
        assert_eq!(out["baseUrl"], "https://api.coupler.io/v1");
        assert_eq!(out["environment"], "production");
        assert_eq!(out["scopes"], "read write");
        assert_eq!(out["tokenUrl"], "https://auth.coupler.io/token");
        assert_eq!(out["clientId"], "rowel");
        assert!(out.get("api_key").is_none());
        assert!(out.get("base_url").is_none());

        let legacy: Entry =
            serde_json::from_str(r#"{"id":"1","type":"login","title":"Site","password":"pw"}"#)
                .unwrap();
        assert!(legacy.api_key.is_none());
        let out = serde_json::to_string(&legacy).unwrap();
        assert!(!out.contains("apiKey") && !out.contains("scopes"), "{out}");
        assert!(
            !out.contains("tokenUrl") && !out.contains("client"),
            "{out}"
        );
    }

    // Extras are ordered and kind-agnostic, and an entry without them carries
    // no `extra` key at all — the whole point of the `Option`.
    #[test]
    fn extra_fields_round_trip_in_order_and_stay_absent_when_unset() {
        let entry: Entry = serde_json::from_str(
            r#"{"id":"1","type":"identity","title":"Licence","extra":[
                 {"label":"Categories","value":"B, BE"},
                 {"label":"Blood type","value":"O+"}]}"#,
        )
        .unwrap();
        let extra = entry.extra.clone().unwrap();
        assert_eq!(extra[0].label, "Categories");
        assert_eq!(extra[1].value, "O+");

        let out = serde_json::to_value(&entry).unwrap();
        assert_eq!(out["extra"][0]["label"], "Categories");
        assert_eq!(out["extra"][1]["label"], "Blood type");

        let bare: Entry =
            serde_json::from_str(r#"{"id":"1","type":"note","title":"Wifi"}"#).unwrap();
        assert!(bare.extra.is_none());
        let out = serde_json::to_string(&bare).unwrap();
        assert!(!out.contains("extra"), "{out}");
    }

    // A concealed field says so; a plain one carries no `secret` key at all, so
    // extras written before the flag existed serialize byte-identically.
    #[test]
    fn extra_field_secret_round_trips_and_is_omitted_when_unset() {
        let plain = r#"{"label":"Blood type","value":"O+"}"#;
        let field: ExtraField = serde_json::from_str(plain).unwrap();
        assert!(!field.secret);
        assert_eq!(serde_json::to_string(&field).unwrap(), plain);

        let concealed = r#"{"label":"PIN","value":"1234","secret":true}"#;
        let field: ExtraField = serde_json::from_str(concealed).unwrap();
        assert!(field.secret);
        assert_eq!(serde_json::to_string(&field).unwrap(), concealed);
    }

    // A field stored before types existed is text, or a secret by its flag;
    // a typed one says its type, and one a newer build named is kept as it
    // was written.
    #[test]
    fn a_field_type_is_its_flag_or_its_type() {
        let read = |json: &str| serde_json::from_str::<ExtraField>(json).unwrap();
        assert_eq!(
            read(r#"{"label":"a","value":"b"}"#).field_type(),
            FIELD_TEXT
        );
        assert_eq!(
            read(r#"{"label":"a","value":"b","secret":true}"#).field_type(),
            FIELD_SECRET
        );
        assert_eq!(
            read(r#"{"label":"a","value":"2030-01-31","type":"date"}"#).field_type(),
            FIELD_DATE
        );
        let future = r#"{"label":"a","value":"b","type":"colour"}"#;
        assert_eq!(read(future).field_type(), "colour");
        assert_eq!(serde_json::to_string(&read(future)).unwrap(), future);
    }

    // A field can carry the flag and a type at once: an older build's conceal
    // button set the flag and left the type an import gave the field. It is
    // a secret, whatever the type beside the flag says, and is stored back
    // as it came.
    #[test]
    fn a_concealed_field_is_a_secret_whatever_type_it_also_carries() {
        let read = |json: &str| serde_json::from_str::<ExtraField>(json).unwrap();
        let concealed = r#"{"label":"a","value":"https://x.example","secret":true,"type":"url"}"#;
        assert!(read(concealed).is_secret());
        assert_eq!(read(concealed).field_type(), FIELD_SECRET);
        assert_eq!(serde_json::to_string(&read(concealed)).unwrap(), concealed);

        let named = read(r#"{"label":"a","value":"b","type":"secret"}"#);
        assert!(named.is_secret());
        assert_eq!(named.field_type(), FIELD_SECRET);
        assert!(!read(r#"{"label":"a","value":"b","type":"url"}"#).is_secret());
    }

    // Written in the one form each type is stored in: text as nothing, a
    // secret as the flag an older build masks by, every other as `type`.
    #[test]
    fn a_typed_field_is_written_the_way_its_type_is_stored() {
        let json = |t: &str| serde_json::to_value(ExtraField::typed("L", "v", t)).unwrap();
        assert_eq!(
            json(FIELD_TEXT),
            serde_json::json!({"label":"L","value":"v"})
        );
        assert_eq!(
            json(FIELD_SECRET),
            serde_json::json!({"label":"L","value":"v","secret":true})
        );
        for t in [
            FIELD_MULTILINE,
            FIELD_DATE,
            FIELD_URL,
            FIELD_EMAIL,
            FIELD_PHONE,
        ] {
            assert_eq!(
                json(t),
                serde_json::json!({"label":"L","value":"v","type":t})
            );
            assert_eq!(ExtraField::typed("L", "v", t).field_type(), t);
        }
    }

    // A template's machine name rides with the field, and so does a key no
    // build this one knows wrote.
    #[test]
    fn a_fields_key_and_its_unknown_keys_round_trip() {
        let json = serde_json::json!({
            "label": "Street", "value": "1 Main St", "key": "street",
            "future": {"nested": [1, 2]}
        });
        let field: ExtraField = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(field.key.as_deref(), Some("street"));
        assert_eq!(
            field.unknown["future"],
            serde_json::json!({"nested": [1, 2]})
        );
        assert_eq!(serde_json::to_value(&field).unwrap(), json);
    }

    fn two_sites() -> Entry {
        serde_json::from_value(serde_json::json!({
            "id": "l1", "type": "login", "title": "Site",
            "website": "https://a.test/login",
            "websites": [
                {"url": "https://a.test/login", "match": "site"},
                {"url": "https://b.test", "match": "exact", "since": 3}
            ]
        }))
        .unwrap()
    }

    // The shape of a login with several websites on the wire, the rule of
    // one written without it being `site`, and a login with none carries no
    // `websites` key at all.
    #[test]
    fn websites_round_trip_and_stay_absent_when_unset() {
        let entry = two_sites();
        let list = entry.websites.clone().unwrap();
        assert_eq!(list[1].rule, MATCH_EXACT);
        assert_eq!(list[1].unknown["since"], 3);
        assert_eq!(
            serde_json::to_value(&entry).unwrap()["websites"][1],
            serde_json::json!({"url": "https://b.test", "match": "exact", "since": 3})
        );

        let bare: Website = serde_json::from_str(r#"{"url":"https://c.test"}"#).unwrap();
        assert_eq!(bare.rule, MATCH_SITE);

        let legacy: Entry = serde_json::from_str(
            r#"{"id":"1","type":"login","title":"Site","website":"https://a.test"}"#,
        )
        .unwrap();
        assert!(legacy.websites.is_none());
        assert!(!serde_json::to_string(&legacy).unwrap().contains("websites"));
    }

    // Every website a login is used on: the list, or its one website under
    // the site rule, or none.
    #[test]
    fn all_websites_is_the_list_or_the_one_website() {
        let urls = |e: &Entry| -> Vec<(String, String)> {
            e.all_websites()
                .into_iter()
                .map(|w| (w.url.clone(), w.rule.clone()))
                .collect()
        };
        assert_eq!(
            urls(&two_sites()),
            [
                ("https://a.test/login".to_string(), "site".to_string()),
                ("https://b.test".to_string(), "exact".to_string())
            ]
        );
        let one = {
            let mut entry = Entry::default();
            entry.website = Some("https://a.test".into());
            entry
        };
        assert_eq!(urls(&one), [("https://a.test".into(), "site".into())]);
        let blank = {
            let mut entry = Entry::default();
            entry.website = Some("  ".into());
            entry.websites = Some(vec![]);
            entry
        };
        assert!(urls(&blank).is_empty());
    }

    // What today's editor sends: `website` edited, the list as revealed. A
    // title edit leaves every website as it was; an edit of the website
    // moves the first one and keeps the rest, rule and unknown keys alike.
    #[test]
    fn settling_keeps_the_other_websites_and_follows_the_first() {
        let stored = two_sites();
        let mut renamed = {
            let mut entry = two_sites();
            entry.title = "Renamed".into();
            entry
        };
        renamed.settle_websites(Some(&stored));
        assert_eq!(renamed.websites, two_sites().websites);
        assert_eq!(renamed.website.as_deref(), Some("https://a.test/login"));

        let mut moved = {
            let mut entry = two_sites();
            entry.website = Some("https://a2.test".into());
            entry
        };
        moved.settle_websites(Some(&stored));
        let list = moved.websites.clone().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].url, "https://a2.test");
        assert_eq!(list[0].rule, MATCH_SITE);
        assert_eq!(list[1], two_sites().websites.as_ref().unwrap()[1]);
    }

    // Clearing the website takes the first one off and the next one becomes
    // the login's website; the last one gone, there is no list.
    #[test]
    fn a_cleared_website_gives_way_to_the_next() {
        let mut cleared = {
            let mut entry = two_sites();
            entry.website = Some(String::new());
            entry
        };
        cleared.settle_websites(Some(&two_sites()));
        assert_eq!(cleared.website.as_deref(), Some("https://b.test"));
        let list = cleared.websites.clone().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].rule, MATCH_EXACT);

        let stored = cleared.clone();
        cleared.website = Some(String::new());
        cleared.settle_websites(Some(&stored));
        assert_eq!(cleared.websites, None);
        assert_eq!(cleared.website.as_deref(), Some(""));

        let mut empty = {
            let mut entry = Entry::default();
            entry.website = Some("https://a.test".into());
            entry.websites = Some(vec![]);
            entry
        };
        empty.settle_websites(None);
        assert_eq!(empty.websites, None);
        assert_eq!(empty.website.as_deref(), Some("https://a.test"));
    }

    // What an editor of the list sends: `website` as revealed, the list
    // changed. The list's first URL becomes the website — reordered, emptied,
    // or on a new login that names only the list.
    #[test]
    fn an_edited_list_decides_the_website() {
        let stored = two_sites();
        let mut swapped = two_sites();
        swapped.websites.as_mut().unwrap().reverse();
        swapped.settle_websites(Some(&stored));
        assert_eq!(swapped.website.as_deref(), Some("https://b.test"));
        let list = swapped.websites.clone().unwrap();
        assert_eq!(list[0].rule, MATCH_EXACT);
        assert_eq!(list[1].url, "https://a.test/login");

        let mut emptied = {
            let mut entry = two_sites();
            entry.websites = Some(vec![]);
            entry
        };
        emptied.settle_websites(Some(&stored));
        assert_eq!(emptied.website, None);
        assert_eq!(emptied.websites, None);

        let mut fresh = {
            let mut entry = two_sites();
            entry.website = None;
            entry
        };
        fresh.settle_websites(None);
        assert_eq!(fresh.website.as_deref(), Some("https://a.test/login"));
        assert_eq!(fresh.websites, two_sites().websites);
    }

    // A save that edits neither the website nor the list hands the list back
    // row for row, whatever it holds: a URL under two rules, the same row
    // twice, a rule and keys a newer build wrote. Nothing here tidies what
    // the caller did not touch.
    #[test]
    fn a_save_that_edits_no_website_keeps_the_list_row_for_row() {
        let stored: Entry = serde_json::from_value(serde_json::json!({
            "id": "l1", "type": "login", "title": "Site",
            "website": "https://a.test",
            "websites": [
                {"url": "https://a.test", "match": "never"},
                {"url": "https://a.test", "match": "site"},
                {"url": "https://b.test", "match": "pattern", "since": 3},
                {"url": "https://b.test", "match": "pattern", "since": 3},
                {"url": "https://c.test"}
            ]
        }))
        .unwrap();
        let mut renamed = {
            let mut entry = stored.clone();
            entry.title = "Renamed".into();
            entry
        };
        renamed.settle_websites(Some(&stored));
        assert_eq!(renamed.websites, stored.websites);
        assert_eq!(renamed.website, stored.website);
    }

    // An edit of the website alone changes the first row and no other. Typed
    // over with a URL the list already holds, the first row is dropped where
    // the edit made it a repeat of another, whole row alike; a row under
    // another rule, or with keys a newer build wrote, is not the same website
    // and stays.
    #[test]
    fn a_website_typed_over_the_first_repeats_no_row_and_drops_none_that_differs() {
        let plain: Entry = serde_json::from_value(serde_json::json!({
            "id": "l1", "type": "login", "title": "Site",
            "website": "https://a.test",
            "websites": [
                {"url": "https://a.test"},
                {"url": "https://b.test"},
                {"url": "https://c.test"},
                {"url": "https://c.test"}
            ]
        }))
        .unwrap();
        let mut same = {
            let mut entry = plain.clone();
            entry.website = Some("https://b.test".into());
            entry
        };
        same.settle_websites(Some(&plain));
        let urls: Vec<&str> = same
            .websites
            .iter()
            .flatten()
            .map(|w| w.url.as_str())
            .collect();
        assert_eq!(urls, ["https://b.test", "https://c.test", "https://c.test"]);
        assert_eq!(same.website.as_deref(), Some("https://b.test"));

        let mut differing = {
            let mut entry = two_sites();
            entry.website = Some("https://b.test".into());
            entry
        };
        differing.settle_websites(Some(&two_sites()));
        let list = differing.websites.clone().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], Website::new("https://b.test", MATCH_SITE));
        assert_eq!(list[1], two_sites().websites.as_ref().unwrap()[1]);
    }

    // A custom item is its title, fields and note, and names its template.
    #[test]
    fn a_custom_item_round_trips_with_its_template() {
        let json = serde_json::json!({
            "id": "c1", "type": "custom", "title": "Main account",
            "template": "bank_account",
            "extra": [
                {"label": "IBAN", "value": "DE89 3704", "key": "iban"},
                {"label": "PIN", "value": "1234", "secret": true, "key": "pin"}
            ],
            "note": "Joint"
        });
        let entry: Entry = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(entry.template.as_deref(), Some("bank_account"));
        assert_eq!(serde_json::to_value(&entry).unwrap(), json);
    }

    // A payload key this build does not know is kept and written back as it
    // was, nested values and all — and never handed to the webview.
    #[test]
    fn unknown_payload_keys_round_trip_and_are_redacted() {
        let json = serde_json::json!({
            "id": "1", "type": "login", "title": "Site", "password": "pw",
            "recoveryCodes": ["a", "b"], "risk": {"score": 3}
        });
        let entry: Entry = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(entry.unknown.len(), 2);
        assert_eq!(serde_json::to_value(&entry).unwrap(), json);

        let out = serde_json::to_value(entry.redacted()).unwrap();
        assert!(out.get("recoveryCodes").is_none());
        assert!(out.get("risk").is_none());
        assert_eq!(out["password"], "pw");
    }

    // A save takes the unknown keys from the row it replaces, whatever came
    // in with it; a new entry has none to take.
    #[test]
    fn a_save_keeps_the_stored_rows_unknown_keys() {
        let mut stored: Entry = serde_json::from_value(serde_json::json!({
            "id": "1", "type": "login", "title": "Site", "risk": 3
        }))
        .unwrap();
        let mut incoming: Entry = serde_json::from_value(serde_json::json!({
            "id": "1", "type": "login", "title": "Renamed", "planted": true
        }))
        .unwrap();
        incoming.keep_unknown(Some(&mut stored));
        assert_eq!(
            serde_json::to_value(&incoming).unwrap(),
            serde_json::json!({"id": "1", "type": "login", "title": "Renamed", "risk": 3})
        );

        let mut fresh: Entry = serde_json::from_value(serde_json::json!({
            "id": "2", "type": "login", "title": "New", "planted": true
        }))
        .unwrap();
        fresh.keep_unknown(None);
        assert!(fresh.unknown.is_empty());
    }

    const THEN: &str = "2026-01-01T00:00:00.000Z";
    const NOW: &str = "2026-09-26T12:00:00.000Z";

    fn with_password(password: &str) -> Entry {
        let mut entry = Entry::default();
        entry.id = "l1".into();
        entry.kind = "login".into();
        entry.title = "Site".into();
        entry.password = Some(password.into());
        entry
    }

    fn previous(password: &str, at: &str) -> PasswordHistoryItem {
        PasswordHistoryItem {
            password: password.into(),
            replaced_at: at.into(),
        }
    }

    // The first change: the old password goes into a history that did not
    // exist yet, and the stamp moves.
    #[test]
    fn a_changed_password_is_kept_as_the_first_previous_one() {
        let mut stored = with_password("old");
        let mut incoming = with_password("new");

        incoming.record_password_change(Some(&mut stored), NOW);

        assert_eq!(incoming.password_history, Some(vec![previous("old", NOW)]));
        assert_eq!(incoming.password_updated_at.as_deref(), Some(NOW));
    }

    // Saving anything else about a login is not a rotation: nothing is added
    // and the stamp stays the stored one.
    #[test]
    fn an_unchanged_password_records_nothing() {
        let mut stored = {
            let mut entry = with_password("same");
            entry.password_updated_at = Some(THEN.into());
            entry.password_history = Some(vec![previous("older", THEN)]);
            entry
        };
        let mut incoming = {
            let mut entry = with_password("same");
            entry.title = "Renamed".into();
            entry
        };

        incoming.record_password_change(Some(&mut stored), NOW);

        assert_eq!(
            incoming.password_history,
            Some(vec![previous("older", THEN)])
        );
        assert_eq!(incoming.password_updated_at.as_deref(), Some(THEN));
    }

    // A first password, on a new login or a blank one, replaces nothing: it is
    // stamped, but there is no previous one to keep.
    #[test]
    fn a_first_password_is_stamped_but_has_no_history() {
        let mut fresh = with_password("first");
        fresh.record_password_change(None, NOW);
        assert_eq!(fresh.password_history, None);
        assert_eq!(fresh.password_updated_at.as_deref(), Some(NOW));

        let mut blank = with_password("");
        blank.record_password_change(None, NOW);
        assert_eq!(blank.password_updated_at, None);
    }

    // Clearing a password is a change too: the one taken away is still a
    // previous password the user may need, whether the field comes back empty
    // or missing.
    #[test]
    fn a_cleared_password_is_kept_as_a_previous_one() {
        for mut cleared in [with_password(""), {
            let mut entry = with_password("");
            entry.password = None;
            entry
        }] {
            // Fresh each time: the old password is moved out by the first call.
            let mut stored = with_password("old");
            cleared.record_password_change(Some(&mut stored), NOW);
            assert_eq!(cleared.password_history, Some(vec![previous("old", NOW)]));
            assert_eq!(cleared.password_updated_at.as_deref(), Some(NOW));
        }
    }

    // Taken, never copied: the stored row is left without its password, its
    // history and its stamp, whether the password went into the history or —
    // unchanged — was scrubbed, so nothing of it is left for the row's drop.
    #[test]
    fn the_old_password_is_taken_out_of_the_stored_row_either_way() {
        let mut stored = with_password("old");
        let mut incoming = with_password("new");
        incoming.record_password_change(Some(&mut stored), NOW);
        assert_eq!(stored.password, None);
        assert_eq!(stored.password_history, None);
        assert_eq!(stored.password_updated_at, None);

        let mut stored = {
            let mut entry = with_password("same");
            entry.password_history = Some(vec![previous("older", THEN)]);
            entry
        };
        let mut incoming = with_password("same");
        incoming.record_password_change(Some(&mut stored), NOW);
        assert_eq!(stored.password, None);
        assert_eq!(stored.password_history, None);
        assert_eq!(
            incoming.password_history,
            Some(vec![previous("older", THEN)])
        );
    }

    // Newest first, and never more than the cap: the oldest falls off the end.
    #[test]
    fn the_history_is_newest_first_and_capped() {
        let mut stored = with_password("p0");
        for i in 1..=PASSWORD_HISTORY_CAP + 2 {
            let mut next = with_password(&format!("p{i}"));
            next.record_password_change(Some(&mut stored), &format!("t{i}"));
            stored = next;
        }

        let history = stored.password_history.clone().unwrap();
        assert_eq!(history.len(), PASSWORD_HISTORY_CAP);
        assert_eq!(
            history[0].password,
            format!("p{}", PASSWORD_HISTORY_CAP + 1)
        );
        assert_eq!(
            history[0].replaced_at,
            format!("t{}", PASSWORD_HISTORY_CAP + 2)
        );
        assert_eq!(history.last().unwrap().password, "p2");
    }

    // The caller's list and stamp count for nothing: the stored row's are kept,
    // so a webview cannot plant a "previous" password or backdate a rotation.
    #[test]
    fn a_supplied_history_and_stamp_are_ignored() {
        let mut stored = {
            let mut entry = with_password("same");
            entry.password_updated_at = Some(THEN.into());
            entry
        };
        let mut forged = {
            let mut entry = with_password("same");
            entry.password_updated_at = Some("1999-01-01T00:00:00Z".into());
            entry.password_history = Some(vec![previous("planted", THEN)]);
            entry
        };

        forged.record_password_change(Some(&mut stored), NOW);

        assert_eq!(forged.password_history, None);
        assert_eq!(forged.password_updated_at.as_deref(), Some(THEN));
    }

    // A cleared history is the stored state, so later saves keep it cleared —
    // until the password changes again and starts a new one.
    #[test]
    fn a_cleared_history_stays_cleared_until_the_password_changes() {
        let mut cleared = with_password("current");

        let mut edit = {
            let mut entry = with_password("current");
            entry.password_history = Some(vec![previous("stale", THEN)]);
            entry
        };
        edit.record_password_change(Some(&mut cleared), NOW);
        assert_eq!(edit.password_history, None);

        let mut rotation = with_password("next");
        rotation.record_password_change(Some(&mut edit), NOW);
        assert_eq!(
            rotation.password_history,
            Some(vec![previous("current", NOW)])
        );
    }

    // Wire names are camelCase, absent when unset, and `Debug` never prints a
    // previous password.
    #[test]
    fn the_history_serializes_camel_case_and_debug_hides_it() {
        let entry = {
            let mut entry = with_password("now");
            entry.password_history = Some(vec![previous("hunter2", THEN)]);
            entry
        };
        let out = serde_json::to_value(&entry).unwrap();
        assert_eq!(out["passwordHistory"][0]["password"], "hunter2");
        assert_eq!(out["passwordHistory"][0]["replacedAt"], THEN);

        assert!(!format!("{entry:?}").contains("hunter2"));
        assert!(!format!("{:?}", previous("hunter2", THEN)).contains("hunter2"));

        let bare = serde_json::to_string(&with_password("pw")).unwrap();
        assert!(!bare.contains("passwordHistory"), "{bare}");
    }

    fn meta(has_passkey: bool) -> crate::store::EntryMeta {
        crate::store::EntryMeta {
            id: "1".into(),
            kind: "login".into(),
            title: "Site".into(),
            tags: "[]".into(),
            url_host: "acme.test".into(),
            created_at: 0,
            updated_at: 0,
            deleted_at: None,
            card_brand: None,
            favorite: false,
            has_passkey,
            file_name: None,
            var_count: None,
            username: None,
            doc_type: None,
            doc_country: None,
            url_hosts: None,
            template: None,
        }
    }

    // The list needs to know a row has a passkey without revealing one, so the
    // flag has to reach the UI as `hasPasskey` — and never the passkeys.
    #[test]
    fn meta_dto_carries_the_passkey_flag() {
        let flagged = serde_json::to_value(EntryMetaDto::from(&meta(true))).unwrap();
        assert_eq!(flagged["hasPasskey"], true);
        assert!(flagged.get("passkeys").is_none());

        let plain = serde_json::to_value(EntryMetaDto::from(&meta(false))).unwrap();
        assert_eq!(plain["hasPasskey"], false);
    }

    // The env subtitle is drawn from these two alone, so they reach the UI in
    // camelCase when stamped and are left out — not nulled — when they are not,
    // matching `cardBrand` and the optional TS fields the frontend declares.
    #[test]
    fn meta_dto_carries_the_env_file_name_and_var_count_only_when_stamped() {
        let stamped = crate::store::EntryMeta {
            kind: "env".into(),
            file_name: Some(".env.production".into()),
            var_count: Some(14),
            ..meta(false)
        };
        let out = serde_json::to_value(EntryMetaDto::from(&stamped)).unwrap();
        assert_eq!(out["fileName"], ".env.production");
        assert_eq!(out["varCount"], 14);
        assert!(out.get("body").is_none());

        let bare = serde_json::to_value(EntryMetaDto::from(&meta(false))).unwrap();
        assert!(bare.get("fileName").is_none());
        assert!(bare.get("varCount").is_none());
    }

    #[test]
    fn meta_dto_carries_the_username_only_when_stamped_and_present() {
        let stamped = crate::store::EntryMeta {
            username: Some("alex@example.com".into()),
            ..meta(false)
        };
        let out = serde_json::to_value(EntryMetaDto::from(&stamped)).unwrap();
        assert_eq!(out["username"], "alex@example.com");
        assert!(out.get("password").is_none());

        let empty = crate::store::EntryMeta {
            username: Some("".into()),
            ..meta(false)
        };
        assert!(serde_json::to_value(EntryMetaDto::from(&empty))
            .unwrap()
            .get("username")
            .is_none());

        let bare = serde_json::to_value(EntryMetaDto::from(&meta(false))).unwrap();
        assert!(bare.get("username").is_none());
    }

    #[test]
    fn meta_dto_carries_the_document_type_and_country_only_when_stamped() {
        let passport = crate::store::EntryMeta {
            kind: "identity".into(),
            doc_type: Some("passport".into()),
            doc_country: Some("UKR".into()),
            ..meta(false)
        };
        let out = serde_json::to_value(EntryMetaDto::from(&passport)).unwrap();
        assert_eq!(out["docType"], "passport");
        assert_eq!(out["docCountry"], "UKR");

        let untyped = crate::store::EntryMeta {
            kind: "identity".into(),
            doc_type: Some("".into()),
            ..meta(false)
        };
        let out = serde_json::to_value(EntryMetaDto::from(&untyped)).unwrap();
        assert!(out.get("docType").is_none());
        assert!(out.get("docCountry").is_none());
    }

    // The list draws a custom item by its template, so the id reaches it;
    // a custom item made from none, and every other kind, carry no key. One
    // host is `urlHost` alone.
    #[test]
    fn meta_dto_carries_the_template_only_when_there_is_one() {
        let wifi = crate::store::EntryMeta {
            kind: "custom".into(),
            template: Some("wifi".into()),
            url_hosts: Some(r#"["a.test"]"#.into()),
            ..meta(false)
        };
        let out = serde_json::to_value(EntryMetaDto::from(&wifi)).unwrap();
        assert_eq!(out["template"], "wifi");
        assert!(out.get("urlHosts").is_none());

        let blank = crate::store::EntryMeta {
            kind: "custom".into(),
            template: Some(String::new()),
            ..meta(false)
        };
        let out = serde_json::to_value(EntryMetaDto::from(&blank)).unwrap();
        assert!(out.get("template").is_none());
    }

    // The list finds a login by any of its websites' hosts, so a login with
    // more than one sends them all; with one, or not yet stamped, it sends
    // none beside `urlHost`.
    #[test]
    fn meta_dto_carries_the_hosts_of_a_login_with_several_websites() {
        let several = crate::store::EntryMeta {
            url_hosts: Some(r#"["acme.test","acme-sso.test"]"#.into()),
            ..meta(false)
        };
        let out = serde_json::to_value(EntryMetaDto::from(&several)).unwrap();
        assert_eq!(
            out["urlHosts"],
            serde_json::json!(["acme.test", "acme-sso.test"])
        );

        for hosts in [Some(r#"["acme.test"]"#), Some("[]"), None] {
            let one = crate::store::EntryMeta {
                url_hosts: hosts.map(Into::into),
                ..meta(false)
            };
            let out = serde_json::to_value(EntryMetaDto::from(&one)).unwrap();
            assert!(out.get("urlHosts").is_none(), "{hosts:?}");
        }
    }
}
