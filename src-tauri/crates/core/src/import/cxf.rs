//! FIDO Alliance Credential Exchange Format 1.0 — the unencrypted document
//! (`{"version":{…},"accounts":[{"items":[…]}]}`). CXP's HPKE transport is out
//! of scope; this reads and writes the payload only.
//!
//! Spec: <https://fidoalliance.org/specs/cx/cxf-v1.0-ps-20250814.html>
//!
//! One CXF item carries a *list* of credentials, so the unit of mapping is the
//! item, not the credential: `basic-auth` + `passkey` + `totp` + `note` on the
//! same item is one login. Unknown credential types are ignored rather than
//! reported — the format is meant to grow. A row is the 1-based item index
//! counted across every account, which is the order they appear in the file.

use super::export::{
    ENVIRONMENT_LABEL, EXPORTER_RP_ID, EXTRA_LABEL, FINGERPRINT_LABEL, PASSPHRASE_LABEL,
    PUBLIC_KEY_LABEL, SCOPES_LABEL,
};
use super::{
    non_empty, rfc3339, take_labelled, EntryKind, ImportResult, ImportedEntry, ImportedPasskey,
    Importer,
};
use crate::models::{
    ExtraField, Website, FIELD_DATE, FIELD_EMAIL, FIELD_SECRET, FIELD_TEXT, MATCH_SITE,
};
use crate::otp::{self, OtpAlgorithm, OtpParams};
use serde::Deserialize;
use serde_json::Value;

pub struct Cxf;

#[derive(Deserialize)]
struct Document {
    /// Who wrote the file. Only one of ours has fields of ours in it.
    #[serde(default, rename = "exporterRpId")]
    exporter_rp_id: Option<String>,
    #[serde(default)]
    accounts: Vec<Account>,
}

#[derive(Deserialize)]
struct Account {
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    #[serde(default)]
    title: Option<String>,
    // Lenient: exporters write this epoch second as a float or a string often
    // enough, and a date nobody reads is no reason to fail the whole document.
    #[serde(
        default,
        rename = "creationAt",
        deserialize_with = "super::lenient_u64"
    )]
    creation_at: Option<u64>,
    #[serde(
        default,
        rename = "modifiedAt",
        deserialize_with = "super::lenient_u64"
    )]
    modified_at: Option<u64>,
    #[serde(default)]
    scope: Option<Scope>,
    /// Pre-1.0 drafts put the urls straight on the item instead of in `scope`.
    #[serde(default)]
    urls: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    favorite: bool,
    #[serde(default)]
    credentials: Vec<Credential>,
}

#[derive(Deserialize)]
struct Scope {
    #[serde(default)]
    urls: Vec<String>,
}

/// Every credential type flattened into one shape, discriminated by `type`.
/// One struct rather than an enum because the types share member names
/// (`username`, `number`) and because a malformed member of one credential
/// must not fail the whole document — everything is optional and validated
/// where it is used.
#[derive(Deserialize)]
struct Credential {
    #[serde(rename = "type")]
    kind: String,
    // `basic-auth`, `passkey` and `totp` all spell the account name
    // `username`; only `basic-auth` wraps it in an EditableField.
    #[serde(default)]
    username: Option<Value>,
    #[serde(default)]
    password: Option<Value>,
    // passkey
    #[serde(default, rename = "credentialId")]
    credential_id: Option<String>,
    #[serde(default, rename = "rpId")]
    rp_id: Option<String>,
    #[serde(default, rename = "userDisplayName")]
    user_display_name: Option<String>,
    #[serde(default, rename = "userHandle")]
    user_handle: Option<String>,
    // A passkey's `key` is a bare base64url string; an `api-key`'s is an
    // EditableField. One member, read through `text`, which takes either.
    #[serde(default)]
    key: Option<Value>,
    // api-key
    #[serde(default)]
    url: Option<Value>,
    // totp. The three parameters are `Value` because exporters write them as
    // either a number or a string, and one we cannot read must cost the item
    // its totp, not the whole document — see `totp_params`.
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    period: Option<Value>,
    #[serde(default)]
    digits: Option<Value>,
    #[serde(default)]
    algorithm: Option<Value>,
    // credit-card
    #[serde(default)]
    number: Option<Value>,
    #[serde(default, rename = "fullName")]
    full_name: Option<Value>,
    #[serde(default, rename = "verificationNumber")]
    verification_number: Option<Value>,
    #[serde(default, rename = "expiryDate")]
    expiry_date: Option<Value>,
    // note
    #[serde(default)]
    content: Option<Value>,
    // ssh-key
    #[serde(default, rename = "privateKey")]
    private_key: Option<Value>,
    // custom-fields: a list of EditableFields with a `label` each, under a
    // label of the credential's own
    #[serde(default)]
    fields: Vec<Value>,
    #[serde(default)]
    label: Option<String>,
}

impl Importer for Cxf {
    fn parse(&self, bytes: &[u8]) -> ImportResult {
        let mut result = ImportResult::default();
        let doc: Document = match serde_json::from_slice(bytes) {
            Ok(d) => d,
            Err(e) => {
                result.push_err(0, format!("invalid CXF JSON: {e}"));
                return result;
            }
        };
        let rowel = doc.exporter_rp_id.as_deref() == Some(EXPORTER_RP_ID);
        for (i, item) in doc.accounts.into_iter().flat_map(|a| a.items).enumerate() {
            map_item(item, i + 1, rowel, &mut result);
        }
        result
    }
}

/// `rowel` says the document is one of ours, and so may hold fields of ours.
fn map_item(item: Item, row: usize, rowel: bool, result: &mut ImportResult) {
    // A warning says "this row imported, minus something"; if the item is
    // turned down below, its warnings go with it, or the row would be listed
    // as both lost and imported.
    let kept = result.warnings.len();
    let Item {
        title,
        creation_at,
        modified_at,
        scope,
        urls,
        tags,
        favorite,
        credentials,
    } = item;
    // `scope.urls` is where 1.0 keeps them; the loose `urls` is the old draft.
    let urls: Vec<String> = scope
        .into_iter()
        .flat_map(|s| s.urls)
        .chain(urls)
        .filter(|u| !u.is_empty())
        .collect();
    let url = urls.first().cloned();
    // CXF dates the item, not the credential, so every passkey on it shares one.
    let created_at = creation_at.and_then(rfc3339);
    let title = title.unwrap_or_default();

    let mut basic: Option<Credential> = None;
    let mut card: Option<Credential> = None;
    let mut ssh: Option<Credential> = None;
    let mut api: Option<Credential> = None;
    let mut ours: Vec<ExtraField> = Vec::new();
    let mut theirs: Vec<ExtraField> = Vec::new();
    let mut passkeys: Vec<ImportedPasskey> = Vec::new();
    let mut otp: Option<String> = None;
    let mut note: Option<String> = None;
    for cred in credentials {
        match cred.kind.as_str() {
            "basic-auth" => basic = basic.or(Some(cred)),
            "credit-card" => card = card.or(Some(cred)),
            // The private key *is* the credential: an `ssh-key` without one has
            // nothing to restore and is left unmapped like any unknown type.
            "ssh-key" if text(&cred.private_key).is_some() => ssh = ssh.or(Some(cred)),
            // Likewise the token: an `api-key` without one is nothing to keep.
            "api-key" if text(&cred.key).is_some() => api = api.or(Some(cred)),
            // What CXF has no member for, our exporter writes under labels of
            // ours, which are taken back out below. Only it does, and never in
            // the credential the user's own fields travel in: anywhere else a
            // label of ours is the user's choice, and so is the field.
            "custom-fields" => {
                let fields = cred.fields.iter().filter_map(custom_field);
                if rowel && cred.label.as_deref() != Some(EXTRA_LABEL) {
                    ours.extend(fields);
                } else {
                    theirs.extend(fields);
                }
            }
            "passkey" => match passkey(&cred, created_at.clone()) {
                Some(p) => passkeys.push(p),
                None => result.push_warn(row, "incomplete passkey"),
            },
            // The app keeps a single seed per entry, so the first usable one
            // wins. The parameters beside it are part of that seed — dropping
            // them used to turn an 8-digit enrolment into codes nobody accepts
            // — so they are folded into the stored value, and a seed whose
            // parameters we cannot honour is skipped rather than stored with
            // ones we made up.
            "totp" if otp.is_none() => match totp_params(&cred) {
                Ok(Some(p)) => otp = Some(otp::to_stored(&p)),
                Ok(None) => {}
                Err(e) => result.push_warn(row, format!("totp credential skipped: {e}")),
            },
            "note" => note = note.or_else(|| Some(text(&cred.content).unwrap_or_default())),
            _ => {}
        }
    }
    let notes = note.clone().filter(|n| !n.is_empty());

    // A login is anything you can sign in with: a password, a passkey, or both.
    let mut entry = if basic.is_some() || !passkeys.is_empty() {
        let (username, password) = match &basic {
            Some(c) => (text(&c.username), text(&c.password)),
            None => (None, None),
        };
        let mut entry = ImportedEntry {
            kind: EntryKind::Login,
            title,
            // A passkey-only item has no basic-auth to name it; the
            // credential's own `username` is the closest thing to one.
            username: username.or_else(|| {
                passkeys
                    .first()
                    .and_then(|p| non_empty(Some(p.user_name.clone())))
            }),
            password,
            notes,
            otp,
            tags,
            passkeys,
            ..Default::default()
        };
        // Every URL is one of the login's websites. CXF has no member for
        // how a page is matched to one, so each is the `site` rule.
        entry.set_websites(urls.into_iter().map(|u| Website::new(u, MATCH_SITE)));
        entry
    } else if let Some(c) = ssh {
        ImportedEntry {
            kind: EntryKind::Ssh,
            title,
            notes,
            tags,
            ssh_private_key: text(&c.private_key),
            ssh_public_key: take_labelled(&mut ours, PUBLIC_KEY_LABEL),
            ssh_fingerprint: take_labelled(&mut ours, FINGERPRINT_LABEL),
            ssh_passphrase: take_labelled(&mut ours, PASSPHRASE_LABEL),
            ..Default::default()
        }
    } else if let Some(c) = api {
        let mut entry = ImportedEntry {
            kind: EntryKind::ApiKey,
            title,
            notes,
            tags,
            api_key: text(&c.key),
            // The credential names the API it is sent to; an item scoped to a
            // site without one says the same thing one level up.
            url: text(&c.url).or(url),
            api_expires: text(&c.expiry_date),
            api_scopes: take_labelled(&mut ours, SCOPES_LABEL),
            ..Default::default()
        };
        entry.set_environment(take_labelled(&mut ours, ENVIRONMENT_LABEL));
        entry
    } else if let Some(c) = card {
        let (month, year) = expiry(&c.expiry_date);
        ImportedEntry {
            kind: EntryKind::Card,
            title,
            notes,
            tags,
            card_number: text(&c.number),
            card_month: month,
            card_year: year,
            card_cvc: text(&c.verification_number),
            cardholder: text(&c.full_name),
            ..Default::default()
        }
    } else if note.is_some() || !ours.is_empty() || !theirs.is_empty() {
        // A note, or fields with nothing else beside them — a custom item of
        // ours among them — which a note keeps as its extras.
        ImportedEntry {
            kind: EntryKind::Note,
            title,
            notes,
            tags,
            ..Default::default()
        }
    } else {
        result.warnings.truncate(kept);
        result.push_err(row, "item has no supported credential");
        return;
    };
    // What belongs to no kind: the item's own dates, and everything CXF has no
    // member for, which the exporter put in the custom-fields credential the
    // ssh-key's extras already travel in. What no label claims is kept, ahead
    // of the user's own.
    entry.created_at = created_at;
    entry.updated_at = modified_at.and_then(rfc3339);
    // The format's own member for the star; a document of ours also says it
    // under a label, read just below, and the two agree.
    entry.favorite = favorite;
    super::export::set_labelled(&mut entry, |label| take_labelled(&mut ours, label));
    entry.extra.extend(ours.into_iter().chain(theirs));
    result.entries.push(entry);
}

/// `credentialId`, `rpId` and `key` *are* the credential — without any one of
/// them there is nothing to sign with, so the passkey is skipped (its item
/// still imports). CXF carries no signature counter, so it starts at zero.
fn passkey(c: &Credential, created_at: Option<String>) -> Option<ImportedPasskey> {
    Some(ImportedPasskey {
        credential_id: non_empty(c.credential_id.clone())?,
        rp_id: non_empty(c.rp_id.clone())?,
        // CXF has no relying-party display name.
        rp_name: None,
        user_handle: c.user_handle.clone().unwrap_or_default(),
        user_name: text(&c.username).unwrap_or_default(),
        user_display_name: c.user_display_name.clone().unwrap_or_default(),
        private_key: text(&c.key)?,
        counter: 0,
        created_at,
    })
}

/// One field of a `custom-fields` credential as an extra: a `concealed-string`
/// is a secret, an `email` and a `date` are those types, and any other type is
/// shown as the text it holds. A field with neither a label nor a value says
/// nothing, so it is not carried.
fn custom_field(f: &Value) -> Option<ExtraField> {
    let text = |key| {
        f.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let field_type = match f.get("fieldType").and_then(Value::as_str) {
        Some("concealed-string") => FIELD_SECRET,
        Some("email") => FIELD_EMAIL,
        Some("date") => FIELD_DATE,
        _ => FIELD_TEXT,
    };
    let field = ExtraField::typed(text("label"), text("value"), field_type);
    (!field.label.is_empty() || !field.value.is_empty()).then_some(field)
}

/// A CXF value is an `EditableField` (`{"fieldType":…,"value":…}`); older
/// drafts wrote a bare string. Accept both, and treat anything else as absent
/// rather than failing the file.
fn text(v: &Option<Value>) -> Option<String> {
    match v.as_ref()? {
        Value::String(s) => non_empty(Some(s.clone())),
        Value::Object(o) => non_empty(o.get("value")?.as_str().map(str::to_owned)),
        _ => None,
    }
}

/// `expiryDate` is a `year-month` field: RFC 3339 `YYYY-MM`. Returns
/// (month, year), the order the app stores them in.
fn expiry(v: &Option<Value>) -> (Option<String>, Option<String>) {
    match text(v).and_then(|s| s.split_once('-').map(|(y, m)| (y.to_owned(), m.to_owned()))) {
        Some((year, month)) => (Some(month), Some(year)),
        None => (None, None),
    }
}

/// The parameters of a `totp` credential, as the generator will read them.
/// `Ok(None)` when there is no secret, and so nothing to keep.
///
/// An absent `period`, `digits` or `algorithm` means the RFC 6238 default —
/// that is what the spec says absence means. A present one we cannot read or
/// generate for is an error, not a default: the spec has an importer ignore a
/// TOTP whose algorithm it does not know, and a `period` of 301 or `digits`
/// of "eight" are no different in kind. Filling any of them in would store a
/// seed that generates plausible codes the site refuses — the exact failure
/// `crate::otp` exists to rule out. The item still imports without its totp.
fn totp_params(c: &Credential) -> Result<Option<OtpParams>, String> {
    let Some(secret) = non_empty(c.secret.clone()) else {
        return Ok(None);
    };
    let digits = match &c.digits {
        None => otp::DEFAULT_DIGITS,
        Some(v) => totp_number(v)
            .and_then(|d| u32::try_from(d).ok())
            .filter(|d| otp::DIGITS.contains(d))
            .ok_or_else(|| format!("unsupported digits: {v}"))?,
    };
    let period = match &c.period {
        None => otp::DEFAULT_PERIOD,
        Some(v) => totp_number(v)
            .filter(|p| otp::PERIOD.contains(p))
            .ok_or_else(|| format!("unsupported period: {v}"))?,
    };
    let algorithm = match &c.algorithm {
        None => OtpAlgorithm::default(),
        Some(v) => v
            .as_str()
            .ok_or_else(|| format!("unsupported algorithm: {v}"))
            .and_then(|a| OtpAlgorithm::parse(a).map_err(|e| e.to_string()))?,
    };
    Ok(Some(OtpParams {
        secret,
        digits,
        period,
        algorithm,
    }))
}

/// A totp parameter, written as a JSON number by the spec and as a string by
/// about half the exporters. `None` for anything else.
fn totp_number(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}
