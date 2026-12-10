//! `request-autofill`: a payment card or an address for the form in front of
//! a person, released only for the item they pick in the host's own window.
//!
//! The extension names the page's origin, what it wants (`card` or
//! `address`) and the fields the form has, by their `autocomplete` tokens.
//! It is never shown a list and never told whether the lockbox holds any:
//! the host puts the open lockbox's items of that kind to the person, who
//! picks one or none, and the reply carries the picked item's values for
//! the fields the form has and no others. A host with no window to ask in
//! refuses (`Host::request_autofill`'s default).
//!
//! A client whose ask was refused or went unanswered waits
//! [`COOL_DOWN`] before it may ask again ([`serve`]), so a page or an
//! extension asking in a loop cannot keep the dialog in front of the person.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use rowel_core::crypto::PayloadCipher;
use rowel_core::host::is_loopback_host;
use rowel_core::models::Entry;
use rowel_core::store::{SqliteStore, VaultStore};

use crate::actions::{Client, Refusal};
use crate::protocol::{str_of, Code};

/// What a form wants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Card,
    Address,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Card => "card",
            Kind::Address => "address",
        }
    }
}

/// The template a custom item is an address by.
pub const ADDRESS_TEMPLATE: &str = "address";

/// The most fields one request may name: more than any checkout has.
const MAX_FIELDS: usize = 64;

/// The values a form field asks for, by its `autocomplete` token: a card's
/// own fields under the names the reply gives them, an address's under its
/// template's stable keys. `name` takes both halves of a name and
/// `street-address` both street lines, which the extension joins.
fn keys_for(kind: Kind, token: &str) -> Option<&'static [&'static str]> {
    let keys: &'static [&'static str] = match (kind, token) {
        (Kind::Card, "cc-name") => &["cardholder"],
        (Kind::Card, "cc-number") => &["number"],
        (Kind::Card, "cc-exp") => &["expMonth", "expYear"],
        (Kind::Card, "cc-exp-month") => &["expMonth"],
        (Kind::Card, "cc-exp-year") => &["expYear"],
        (Kind::Card, "cc-csc") => &["code"],
        (Kind::Address, "given-name") => &["given_name"],
        (Kind::Address, "family-name") => &["family_name"],
        (Kind::Address, "name") => &["given_name", "family_name"],
        (Kind::Address, "organization") => &["company"],
        (Kind::Address, "street-address") => &["street", "street2"],
        (Kind::Address, "address-line1") => &["street"],
        (Kind::Address, "address-line2") => &["street2"],
        (Kind::Address, "address-level2") => &["city"],
        (Kind::Address, "address-level1") => &["region"],
        (Kind::Address, "postal-code") => &["postal_code"],
        (Kind::Address, "country" | "country-name") => &["country"],
        (Kind::Address, "tel") => &["phone"],
        (Kind::Address, "email") => &["email"],
        _ => return None,
    };
    Some(keys)
}

/// A fill as the extension asked for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The page's origin, scheme, host and port, as the dialog names it.
    pub origin: String,
    pub kind: Kind,
    /// The values the form's fields ask for, each once.
    pub wanted: Vec<&'static str>,
}

impl Request {
    /// The request in `message`, read strictly: an `https` origin (plain
    /// `http` on this machine), a kind, and fields that are all of that
    /// kind. A page that is not one a card may be sent to is
    /// [`Code::NoUrlProvided`]; anything else that does not read is
    /// [`Code::EmptyMessageReceived`].
    pub fn read(message: &Map<String, Value>) -> Result<Self, Code> {
        let origin = page_origin(str_of(message, "origin")).ok_or(Code::NoUrlProvided)?;
        let kind = match str_of(message, "kind") {
            "card" => Kind::Card,
            "address" => Kind::Address,
            _ => return Err(Code::EmptyMessageReceived),
        };
        let tokens = message
            .get("fields")
            .and_then(Value::as_array)
            .filter(|tokens| !tokens.is_empty() && tokens.len() <= MAX_FIELDS)
            .ok_or(Code::EmptyMessageReceived)?;
        let mut wanted = Vec::new();
        for token in tokens {
            let keys = token
                .as_str()
                .and_then(|token| keys_for(kind, token))
                .ok_or(Code::EmptyMessageReceived)?;
            for key in keys {
                if !wanted.contains(key) {
                    wanted.push(*key);
                }
            }
        }
        Ok(Self {
            origin,
            kind,
            wanted,
        })
    }

    pub fn wants(&self, key: &str) -> bool {
        self.wanted.contains(&key)
    }
}

/// The origin of `page` when it is one a card may be sent to: `https`, or
/// plain `http` on this machine, where nobody sits between the two ends.
fn page_origin(page: &str) -> Option<String> {
    let url = url::Url::parse(page).ok()?;
    let secure = match url.scheme() {
        "https" => true,
        "http" => url.host_str().is_some_and(is_loopback_host),
        _ => false,
    };
    match url.origin() {
        origin @ url::Origin::Tuple(..) if secure => Some(origin.ascii_serialization()),
        _ => None,
    }
}

/// The values one fill releases, by the key the reply names each with: only
/// those the request wanted, each wiped when the fill is dropped.
#[derive(Default)]
pub struct Fill(Vec<(&'static str, Zeroizing<String>)>);

impl std::fmt::Debug for Fill {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<&str> = self.0.iter().map(|(key, _)| *key).collect();
        f.debug_tuple("Fill").field(&keys).finish()
    }
}

impl Fill {
    /// What `entry` holds for `request`, or `None` when it is not an item of
    /// the kind asked for. The sealed payload decides, not the plaintext
    /// columns that listed it. A value not asked for is never copied out.
    pub fn from_entry(entry: &Entry, request: &Request) -> Option<Self> {
        if !is_of(entry, request.kind) {
            return None;
        }
        let mut fill = Fill::default();
        for &key in &request.wanted {
            let value = match request.kind {
                Kind::Card => card_value(entry, key),
                Kind::Address => address_value(entry, key),
            };
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                fill.0.push((key, value));
            }
        }
        Some(fill)
    }

    /// The keys this fill carries a value for.
    pub fn keys(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.iter().map(|(key, _)| *key)
    }
}

fn is_of(entry: &Entry, kind: Kind) -> bool {
    match kind {
        Kind::Card => entry.kind == "card",
        Kind::Address => {
            entry.kind == "custom" && entry.template.as_deref() == Some(ADDRESS_TEMPLATE)
        }
    }
}

// A card's value under the reply's name for it: the number as its digits
// alone, the month as two digits, the year as four.
fn card_value(entry: &Entry, key: &str) -> Option<Zeroizing<String>> {
    let text = |field: &Option<String>| field.as_deref().map(str::trim).map(str::to_string);
    let value = match key {
        "cardholder" => text(&entry.name),
        "number" => entry.number.as_deref().map(digits),
        "expMonth" => entry
            .month
            .as_deref()
            .and_then(|month| digits(month).parse::<u8>().ok())
            .filter(|month| (1..=12).contains(month))
            .map(|month| format!("{month:02}")),
        "expYear" => entry
            .year
            .as_deref()
            .map(digits)
            .and_then(|year| match year.len() {
                2 => Some(format!("20{year}")),
                4 => Some(year),
                _ => None,
            }),
        "code" => text(&entry.cvc),
        _ => None,
    };
    value.map(Zeroizing::new)
}

// An address's value under its template key: the first of the item's fields
// that carries the key.
fn address_value(entry: &Entry, key: &str) -> Option<Zeroizing<String>> {
    entry
        .extra
        .as_deref()?
        .iter()
        .find(|field| field.key.as_deref() == Some(key))
        .map(|field| Zeroizing::new(field.value.trim().to_string()))
}

fn digits(text: &str) -> String {
    text.chars().filter(char::is_ascii_digit).collect()
}

/// The sealed reply's parameters: the kind, and the values of `fill` the
/// request wanted — checked here again, so a host that read out more
/// releases no more.
pub fn reply(request: &Request, fill: &Fill) -> Map<String, Value> {
    let values: Map<String, Value> = fill
        .0
        .iter()
        .filter(|(key, value)| request.wants(key) && !value.is_empty())
        .map(|(key, value)| ((*key).to_string(), Value::from(value.as_str())))
        .collect();
    let mut params = Map::new();
    params.insert("kind".into(), json!(request.kind.as_str()));
    params.insert("values".into(), Value::Object(values));
    params
}

// --- the open lockbox ------------------------------------------------------------

/// An item the person may pick, as the dialog lists it: never a value. A
/// card shows its network and its last four digits, which is how a person
/// tells two cards apart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card_brand: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last4: Option<String>,
}

/// The open lockbox's items of `kind`, by title. The plaintext columns pick
/// the candidates; each is opened and kept only if its sealed payload is of
/// that kind too, as a release checks it.
pub fn candidates_in(store: &SqliteStore, cipher: &PayloadCipher, kind: Kind) -> Vec<Candidate> {
    let metas = match store.list() {
        Ok(metas) => metas,
        Err(e) => {
            log::warn!("browser host: could not list the vault: {e}");
            return Vec::new();
        }
    };
    let mut candidates: Vec<Candidate> = metas
        .iter()
        .filter(|meta| match kind {
            Kind::Card => meta.kind == "card",
            Kind::Address => {
                meta.kind == "custom" && meta.template.as_deref() == Some(ADDRESS_TEMPLATE)
            }
        })
        .filter_map(|meta| {
            let entry = opened(store, cipher, &meta.id)?;
            is_of(&entry, kind).then(|| Candidate {
                id: entry.id.clone(),
                title: entry.title.clone(),
                card_brand: meta.card_brand.clone().filter(|brand| brand != "none"),
                last4: (kind == Kind::Card)
                    .then(|| entry.number.as_deref().map(|n| Zeroizing::new(digits(n))))
                    .flatten()
                    .filter(|number| number.len() >= 4)
                    .map(|number| number[number.len() - 4..].to_string()),
            })
        })
        .collect();
    candidates.sort_by_key(|candidate| candidate.title.to_lowercase());
    candidates
}

/// The values the item `id` holds for `request`, read from its sealed
/// payload: `None` when there is no such item, it does not open, or it is
/// not of the kind asked for.
pub fn release_in(
    store: &SqliteStore,
    cipher: &PayloadCipher,
    request: &Request,
    id: &str,
) -> Option<Fill> {
    Fill::from_entry(&opened(store, cipher, id)?, request)
}

fn opened(store: &SqliteStore, cipher: &PayloadCipher, id: &str) -> Option<Entry> {
    let record = store.get(id).ok()??;
    match cipher.unseal(&record.id, &record.payload) {
        Ok(entry) => Some(entry),
        Err(_) => {
            log::warn!("browser host: entry {id} does not open");
            None
        }
    }
}

// --- one ask at a time, and a pause after a no ----------------------------------

/// How long a client whose ask was refused or went unanswered waits before
/// it may ask again.
pub const COOL_DOWN: Duration = Duration::from_secs(10);

/// When each client may ask again, by its key.
#[derive(Debug, Default)]
pub struct CoolDowns(HashMap<String, Instant>);

impl CoolDowns {
    /// Whether the client holding `key` may ask at `now`: refused with
    /// [`Code::RateLimited`], and how long it has left, while it cools down.
    pub fn check(&mut self, key: &str, now: Instant) -> Result<(), Refusal> {
        self.0.retain(|_, until| *until > now);
        match self.0.get(key) {
            Some(until) => Err(Refusal {
                code: Code::RateLimited,
                retry_after_ms: Some(
                    u64::try_from(until.duration_since(now).as_millis()).unwrap_or(u64::MAX),
                ),
            }),
            None => Ok(()),
        }
    }

    /// The client holding `key` had an ask refused or unanswered at `now`.
    pub fn start(&mut self, key: &str, now: Instant) {
        self.0.insert(key.to_string(), now + COOL_DOWN);
    }
}

/// How an ask ended, as the host tells [`serve`].
#[derive(Debug)]
pub enum Asked<T> {
    /// The person picked an item and allowed it: what the host needs to read
    /// it out.
    Picked(T),
    /// The person said no, or nobody answered before the ask came down.
    Declined,
    /// The ask never reached the person or came down for a reason that is
    /// not the client's doing — another ask held the dialog, the session
    /// ended under it. Nothing is released, and the client does not cool
    /// down.
    Refused(Refusal),
}

/// `Host::request_autofill` as every host runs it: the client's cool-down
/// first, before anything is read; then `ask`, which puts the open
/// lockbox's items to the person and blocks for the answer; then `release`,
/// which reads the item picked out for the request. A no or no answer starts
/// the client's cool-down, and anything but a pick releases nothing.
pub fn serve<T>(
    cool_downs: &Mutex<CoolDowns>,
    client: &Client,
    ask: impl FnOnce() -> Asked<T>,
    release: impl FnOnce(T) -> Result<Fill, Code>,
) -> Result<Fill, Refusal> {
    let lock = || cool_downs.lock().unwrap_or_else(|e| e.into_inner());
    lock().check(&client.key, Instant::now())?;
    match ask() {
        Asked::Picked(picked) => release(picked).map_err(Refusal::from),
        Asked::Declined => {
            lock().start(&client.key, Instant::now());
            Err(Code::ActionCancelledOrDenied.into())
        }
        Asked::Refused(refusal) => Err(refusal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rowel_core::models::ExtraField;

    fn message(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            _ => unreachable!(),
        }
    }

    fn read(origin: &str, kind: &str, fields: Value) -> Result<Request, Code> {
        Request::read(&message(
            json!({ "origin": origin, "kind": kind, "fields": fields }),
        ))
    }

    #[test]
    fn a_request_names_an_https_or_loopback_origin_and_fields_of_its_kind() {
        let request = read(
            "https://Shop.example:8443/checkout?step=2",
            "card",
            json!(["cc-number", "cc-exp", "cc-exp-month", "cc-number"]),
        )
        .unwrap();
        assert_eq!(request.origin, "https://shop.example:8443");
        assert_eq!(request.kind, Kind::Card);
        assert_eq!(request.wanted, ["number", "expMonth", "expYear"]);

        for origin in [
            "http://localhost:3000",
            "http://127.0.0.1",
            "http://[::1]:8080",
        ] {
            assert!(read(origin, "address", json!(["name"])).is_ok(), "{origin}");
        }
        for origin in [
            "http://shop.example",
            "http://192.168.1.10",
            "file:///tmp/form.html",
            "chrome-extension://abc/popup.html",
            "data:text/html,<form>",
            "",
            "not a url",
        ] {
            assert_eq!(
                read(origin, "card", json!(["cc-number"])),
                Err(Code::NoUrlProvided),
                "{origin}"
            );
        }
    }

    #[test]
    fn a_request_whose_kind_or_fields_do_not_read_is_refused() {
        let refused = |kind: &str, fields: Value| {
            assert_eq!(
                read("https://shop.example", kind, fields.clone()),
                Err(Code::EmptyMessageReceived),
                "{kind} {fields}"
            );
        };
        refused("identity", json!(["name"]));
        refused("", json!(["cc-number"]));
        refused("card", json!([]));
        refused("card", json!("cc-number"));
        refused("card", json!(["cc-number", "email"]));
        refused("address", json!(["cc-csc"]));
        refused("address", json!(["street-address", 7]));
        refused("address", json!(vec!["email"; MAX_FIELDS + 1]));
    }

    fn card() -> Entry {
        Entry {
            id: "visa".into(),
            kind: "card".into(),
            title: "Visa".into(),
            name: Some(" Ada Lovelace ".into()),
            number: Some("4242 4242 4242 4242".into()),
            month: Some("4".into()),
            year: Some("27".into()),
            cvc: Some("123".into()),
            pin: Some("9999".into()),
            ..Default::default()
        }
    }

    fn address() -> Entry {
        let field = |key: &str, value: &str| ExtraField {
            label: key.into(),
            value: value.into(),
            key: Some(key.into()),
            ..Default::default()
        };
        Entry {
            id: "home".into(),
            kind: "custom".into(),
            title: "Home".into(),
            template: Some(ADDRESS_TEMPLATE.into()),
            extra: Some(vec![
                field("given_name", "Ada"),
                field("family_name", "Lovelace"),
                field("street", "12 St James's Square"),
                field("street2", ""),
                field("city", "London"),
                field("postal_code", "SW1Y 4JH"),
                field("country", "GB"),
                field("email", "ada@example.com"),
                ExtraField {
                    label: "Door code".into(),
                    value: "4711".into(),
                    secret: true,
                    ..Default::default()
                },
            ]),
            ..Default::default()
        }
    }

    fn values(request: &Request, entry: &Entry) -> Value {
        Value::Object(reply(request, &Fill::from_entry(entry, request).unwrap()))["values"].clone()
    }

    #[test]
    fn a_card_releases_the_fields_asked_for_in_the_shape_a_form_takes() {
        let request = read(
            "https://shop.example",
            "card",
            json!(["cc-name", "cc-number", "cc-exp"]),
        )
        .unwrap();
        assert_eq!(
            values(&request, &card()),
            json!({ "cardholder": "Ada Lovelace", "number": "4242424242424242", "expMonth": "04", "expYear": "2027" })
        );
        let request = read(
            "https://shop.example",
            "card",
            json!(["cc-number", "cc-csc"]),
        )
        .unwrap();
        assert_eq!(
            values(&request, &card()),
            json!({ "number": "4242424242424242", "code": "123" })
        );
    }

    #[test]
    fn an_address_releases_its_template_keys_and_nothing_unkeyed() {
        let request = read(
            "https://shop.example",
            "address",
            json!(["name", "street-address", "postal-code", "tel"]),
        )
        .unwrap();
        assert_eq!(
            values(&request, &address()),
            json!({ "given_name": "Ada", "family_name": "Lovelace", "street": "12 St James's Square", "postal_code": "SW1Y 4JH" })
        );
    }

    #[test]
    fn an_item_of_another_kind_releases_nothing() {
        let card_request = read("https://shop.example", "card", json!(["cc-number"])).unwrap();
        let address_request = read("https://shop.example", "address", json!(["email"])).unwrap();
        assert!(Fill::from_entry(&address(), &card_request).is_none());
        assert!(Fill::from_entry(&card(), &address_request).is_none());
        let not_an_address = Entry {
            template: Some("bank_account".into()),
            ..address()
        };
        assert!(Fill::from_entry(&not_an_address, &address_request).is_none());
    }

    #[test]
    fn the_reply_holds_only_what_was_asked_for_whatever_the_fill_carries() {
        let everything = read(
            "https://shop.example",
            "card",
            json!(["cc-name", "cc-number", "cc-exp", "cc-csc"]),
        )
        .unwrap();
        let fill = Fill::from_entry(&card(), &everything).unwrap();
        let number_only = read("https://shop.example", "card", json!(["cc-number"])).unwrap();
        let params = reply(&number_only, &fill);
        assert_eq!(
            Value::Object(params),
            json!({ "kind": "card", "values": { "number": "4242424242424242" } })
        );
        assert_eq!(
            format!("{fill:?}"),
            r#"Fill(["cardholder", "number", "expMonth", "expYear", "code"])"#
        );
    }

    #[test]
    fn a_client_cools_down_after_a_no_and_only_that_client() {
        let mut cool = CoolDowns::default();
        let now = Instant::now();
        assert!(cool.check("a", now).is_ok());
        cool.start("a", now);
        let refusal = cool.check("a", now + Duration::from_secs(1)).unwrap_err();
        assert_eq!(refusal.code, Code::RateLimited);
        assert_eq!(refusal.retry_after_ms, Some(9_000));
        assert!(cool.check("b", now).is_ok(), "another client");
        assert!(cool.check("a", now + COOL_DOWN).is_ok(), "over");
        assert!(cool.0.is_empty(), "forgotten once over");
    }
}
