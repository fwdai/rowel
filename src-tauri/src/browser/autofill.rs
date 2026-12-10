//! The extension's card and address fills (`request-autofill`), put to the
//! person in the consent dialog: the open lockbox's items of the kind the
//! form wants, one picked and allowed — a card only once the person is
//! verified, as for a step-up grant (`commands::browser::browser_fill_respond`)
//! — and that one read out for the form's fields, in the session that asked.
//!
//! An ask is a value with a lifecycle, held in the one consent slot:
//!
//! - **Up.** `browser:fill`, under an id of its own, which the dialog's
//!   answer has to name. Another ask in the slot is `Busy`: nothing goes up,
//!   and the extension is told to ask again shortly.
//! - **Picked.** The item, if it was one of those listed, is read out of the
//!   store of the session that listed it. A lock or a lockbox switch since
//!   moved the session, and nothing is read.
//! - **Refused, or unanswered for the slot's minute.** Nothing is read, and
//!   the client cools down (`rowel_broker::autofill::serve`).
//! - **Session ended.** Every seal takes the ask down through the slot
//!   ([`end_ask`]): nothing is read, and the client does not cool down.

use std::sync::{LazyLock, Mutex};

use tauri::{AppHandle, Manager};

use super::actions::{Client, Refusal};
use super::consent::{busy_refusal, Answer, AskKind, Busy, StepUp, CONSENT};
use super::protocol::Code;
use crate::session::{Epoch, Session};
use crate::state::AppState;
use crate::{events, window};
use rowel_broker::autofill::{self, Asked, Candidate, CoolDowns, Fill, Kind, Request};

static COOL_DOWNS: LazyLock<Mutex<CoolDowns>> = LazyLock::new(Mutex::default);

/// `Host::request_autofill`: the candidates listed under the session lock,
/// the person asked with it let go, and the item picked read under it again.
pub(super) fn request(
    app: &AppHandle,
    client: &Client,
    request: &Request,
) -> Result<Fill, Refusal> {
    let state = app.state::<AppState>();
    let session = || state.session.lock().unwrap();
    autofill::serve(
        &COOL_DOWNS,
        client,
        || {
            let (epoch, candidates) = match listed(&session(), request.kind) {
                Ok(listed) => listed,
                Err(code) => return Asked::Refused(code.into()),
            };
            let id = crate::crypto::random_hex_id();
            let kind = ask_kind(request.kind);
            let verify = matches!(kind, AskKind::Fill { step_up: true }).then(StepUp::current);
            let answer = CONSENT.ask(&id, kind, || {
                events::browser_fill(
                    app,
                    &id,
                    request,
                    client,
                    &candidates,
                    verify.map(StepUp::as_str),
                );
                window::raise(app);
            });
            match picked(answer, &candidates) {
                Asked::Picked(item) => Asked::Picked((epoch, item)),
                Asked::Declined => Asked::Declined,
                Asked::Refused(refusal) => Asked::Refused(refusal),
            }
        },
        |(epoch, item)| release(&session(), epoch, request, &item),
    )
}

/// The person's answer to the fill ask up under `id`: the item picked, or
/// `None` for a refusal. Returns whether that ask was waiting for it.
pub fn respond(id: &str, item: Option<String>) -> bool {
    CONSENT.answer(id, Answer::Fill(item))
}

/// The session ended: the fill ask up, if one is, comes down as nobody's
/// answer, and the request waiting on it releases nothing. The frontend
/// drops its dialog on the same lock.
pub fn end_ask() {
    CONSENT.end_fill();
}

/// What an ask for `kind` is in the slot: a card's yes takes the step-up.
fn ask_kind(kind: Kind) -> AskKind {
    AskKind::Fill {
        step_up: kind == Kind::Card,
    }
}

/// The open lockbox's items of `kind`, and the session they were listed in.
fn listed(session: &Session, kind: Kind) -> Result<(Epoch, Vec<Candidate>), Code> {
    let store = session.store().map_err(|_| Code::DatabaseNotOpened)?;
    let cipher = session
        .payload_cipher()
        .map_err(|_| Code::DatabaseNotOpened)?;
    Ok((
        session.epoch(),
        autofill::candidates_in(store, &cipher, kind),
    ))
}

/// How the slot's answer ends the ask: one of the items listed, picked; a
/// no or the slot's minute running out, declined; another ask in the slot,
/// an item that was not listed, or the session ending under it, refused.
fn picked(answer: Result<Option<Answer>, Busy>, candidates: &[Candidate]) -> Asked<String> {
    match answer {
        Err(Busy) => Asked::Refused(busy_refusal()),
        Ok(Some(Answer::Fill(Some(item)))) => {
            if candidates.iter().any(|candidate| candidate.id == item) {
                Asked::Picked(item)
            } else {
                Asked::Refused(Code::ActionCancelledOrDenied.into())
            }
        }
        Ok(Some(Answer::Withdrawn)) => Asked::Refused(Code::ActionCancelledOrDenied.into()),
        _ => Asked::Declined,
    }
}

/// The item `id` read out for `request`, from the store of the session
/// `epoch` names and no other.
fn release(session: &Session, epoch: Epoch, request: &Request, id: &str) -> Result<Fill, Code> {
    let store = session.store_at(epoch).map_err(|_| {
        log::warn!("browser host: the vault changed hands while the user picked a fill");
        Code::ActionCancelledOrDenied
    })?;
    let cipher = session
        .payload_cipher()
        .map_err(|_| Code::ActionCancelledOrDenied)?;
    autofill::release_in(store, &cipher, request, id).ok_or(Code::ActionCancelledOrDenied)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::super::consent::Pending;
    use super::*;
    use crate::crypto::VaultKey;
    use crate::models::{Entry, ExtraField};
    use crate::store::SqliteStore;
    use rowel_broker::testing::seed;

    fn open(dir: &tempfile::TempDir) -> Session {
        let mut session = Session::default();
        unlock(&mut session, dir);
        session
    }

    fn unlock(session: &mut Session, dir: &tempfile::TempDir) {
        let key = VaultKey::legacy_from_password("pw");
        let store = SqliteStore::open(&dir.path().join("vault.db"), &*key.sqlcipher_key()).unwrap();
        session.set(key, store, false);
    }

    fn put(session: &Session, entry: Entry) {
        seed(
            session.store().unwrap(),
            &session.payload_cipher().unwrap(),
            &entry,
        );
    }

    fn request(kind: &str, fields: &[&str]) -> Request {
        let message = json!({ "origin": "https://shop.example", "kind": kind, "fields": fields });
        Request::read(message.as_object().unwrap()).unwrap()
    }

    fn values(request: &Request, fill: &Fill) -> Value {
        Value::Object(autofill::reply(request, fill))["values"].clone()
    }

    fn card(id: &str, title: &str, number: &str) -> Entry {
        Entry {
            id: id.into(),
            kind: "card".into(),
            title: title.into(),
            name: Some("Ada Lovelace".into()),
            number: Some(number.into()),
            month: Some("4".into()),
            year: Some("2027".into()),
            cvc: Some("123".into()),
            ..Default::default()
        }
    }

    fn custom(id: &str, title: &str, template: &str, fields: &[(&str, &str)]) -> Entry {
        Entry {
            id: id.into(),
            kind: "custom".into(),
            title: title.into(),
            template: Some(template.into()),
            extra: Some(
                fields
                    .iter()
                    .map(|(key, value)| ExtraField {
                        label: (*key).into(),
                        value: (*value).into(),
                        key: Some((*key).into()),
                        ..Default::default()
                    })
                    .collect(),
            ),
            ..Default::default()
        }
    }

    fn lockbox(session: &Session) {
        put(session, card("visa", "Visa", "4111 1111 1111 1234"));
        put(session, card("amex", "amex", "378282246310005"));
        put(
            session,
            custom(
                "home",
                "Home",
                "address",
                &[
                    ("given_name", "Ada"),
                    ("family_name", "Lovelace"),
                    ("street", "12 St James's Square"),
                    ("street2", "Flat 2"),
                    ("city", "London"),
                    ("region", "Greater London"),
                    ("postal_code", "SW1Y 4JH"),
                    ("country", "United Kingdom"),
                    ("phone", "+44 20 7946 0000"),
                    ("email", "ada@example.com"),
                    ("company", "Analytical Engines"),
                ],
            ),
        );
        put(
            session,
            custom("bank", "Bank", "bank_account", &[("account_number", "1")]),
        );
        put(
            session,
            Entry {
                id: "gh".into(),
                kind: "login".into(),
                title: "GitHub".into(),
                password: Some("hunter2".into()),
                ..Default::default()
            },
        );
    }

    // The dialog lists the open lockbox's cards by title with their last
    // four digits, and nothing else of them; a card picked is read out of
    // that lockbox for the form's fields alone.
    #[test]
    fn a_card_picked_from_the_open_lockbox_is_read_out_for_the_fields_asked_for() {
        let dir = tempfile::tempdir().unwrap();
        let session = open(&dir);
        lockbox(&session);

        let (epoch, cards) = listed(&session, Kind::Card).unwrap();
        let shown: Vec<(&str, &str, Option<&str>)> = cards
            .iter()
            .map(|c| (c.id.as_str(), c.title.as_str(), c.last4.as_deref()))
            .collect();
        assert_eq!(
            shown,
            [
                ("amex", "amex", Some("0005")),
                ("visa", "Visa", Some("1234"))
            ]
        );
        let listed_json = serde_json::to_string(&cards).unwrap();
        for secret in ["4111", "123\"", "Ada"] {
            assert!(!listed_json.contains(secret), "{secret} in {listed_json}");
        }

        let form = request("card", &["cc-name", "cc-number", "cc-exp"]);
        let fill = release(&session, epoch, &form, "visa").unwrap();
        assert_eq!(
            values(&form, &fill),
            json!({ "cardholder": "Ada Lovelace", "number": "4111111111111234", "expMonth": "04", "expYear": "2027" })
        );
        let with_code = request("card", &["cc-csc"]);
        assert_eq!(
            values(
                &with_code,
                &release(&session, epoch, &with_code, "visa").unwrap()
            ),
            json!({ "code": "123" })
        );

        for other in ["home", "gh", "bank", "missing"] {
            assert!(release(&session, epoch, &form, other).is_err(), "{other}");
        }
    }

    // Addresses are the custom items made from the address template, read
    // out by its keys: `name` brings both halves, `street-address` both
    // lines, and a field the form lacks stays behind.
    #[test]
    fn an_address_item_is_read_out_by_its_template_keys() {
        let dir = tempfile::tempdir().unwrap();
        let session = open(&dir);
        lockbox(&session);

        let (epoch, addresses) = listed(&session, Kind::Address).unwrap();
        assert_eq!(
            addresses,
            [Candidate {
                id: "home".into(),
                title: "Home".into(),
                card_brand: None,
                last4: None,
            }]
        );
        let form = request(
            "address",
            &[
                "name",
                "organization",
                "street-address",
                "address-level2",
                "address-level1",
                "postal-code",
                "country-name",
                "email",
            ],
        );
        let fill = release(&session, epoch, &form, "home").unwrap();
        assert_eq!(
            values(&form, &fill),
            json!({
                "given_name": "Ada",
                "family_name": "Lovelace",
                "company": "Analytical Engines",
                "street": "12 St James's Square",
                "street2": "Flat 2",
                "city": "London",
                "region": "Greater London",
                "postal_code": "SW1Y 4JH",
                "country": "United Kingdom",
                "email": "ada@example.com",
            })
        );
        assert!(!fill.keys().any(|key| key == "phone"));
        assert!(release(&session, epoch, &form, "visa").is_err());
    }

    // Listed in one session, read in that one only: a lock, or a lockbox
    // opened in its place, between the ask and the answer reads nothing.
    #[test]
    fn nothing_is_read_out_across_a_lock_or_a_lockbox_switch() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = open(&dir);
        lockbox(&session);
        let form = request("card", &["cc-number"]);
        let (epoch, _) = listed(&session, Kind::Card).unwrap();

        session.clear_for_test();
        assert_eq!(
            release(&session, epoch, &form, "visa").err(),
            Some(Code::ActionCancelledOrDenied)
        );
        assert_eq!(
            listed(&session, Kind::Card).err(),
            Some(Code::DatabaseNotOpened)
        );

        unlock(&mut session, &dir);
        assert!(release(&session, epoch, &form, "visa").is_err());
        let (now, _) = listed(&session, Kind::Card).unwrap();
        assert!(release(&session, now, &form, "visa").is_ok());
    }

    // A card's yes takes a verified person first; an address's is the
    // person's click.
    #[test]
    fn a_card_ask_takes_the_step_up_and_an_address_ask_does_not() {
        let pending: Pending<Answer> = Pending::new();
        let up = || Ok::<(), ()>(());
        let (serial, _answer) = pending.begin("c", ask_kind(Kind::Card), up).unwrap();
        assert!(pending.needs_step_up("c"));
        pending.end(serial);
        let (serial, _answer) = pending.begin("a", ask_kind(Kind::Address), up).unwrap();
        assert!(!pending.needs_step_up("a"));
        pending.end(serial);
    }

    // Only an item the dialog listed is a pick; anything else releases
    // nothing, and only a no or no answer holds the client off.
    #[test]
    fn the_answer_is_a_listed_item_or_nothing() {
        let listed = [Candidate {
            id: "visa".into(),
            title: "Visa".into(),
            card_brand: None,
            last4: None,
        }];
        let fill = |item: &str| Ok(Some(Answer::Fill(Some(item.into()))));
        assert!(matches!(picked(fill("visa"), &listed), Asked::Picked(item) if item == "visa"));
        assert!(matches!(
            picked(fill("amex"), &listed),
            Asked::Refused(Refusal {
                code: Code::ActionCancelledOrDenied,
                retry_after_ms: None
            })
        ));
        assert!(matches!(
            picked(Ok(Some(Answer::Fill(None))), &listed),
            Asked::Declined
        ));
        assert!(matches!(picked(Ok(None), &listed), Asked::Declined));
        assert!(matches!(
            picked(Ok(Some(Answer::Grant(None))), &listed),
            Asked::Declined
        ));
        assert!(matches!(
            picked(Ok(Some(Answer::Withdrawn)), &listed),
            Asked::Refused(Refusal {
                retry_after_ms: None,
                ..
            })
        ));
        assert!(matches!(
            picked(Err(Busy), &listed),
            Asked::Refused(Refusal {
                retry_after_ms: Some(_),
                ..
            })
        ));
    }

    // A seal takes the fill ask down as nobody's answer, and leaves an ask
    // of any other kind up.
    #[test]
    fn a_seal_takes_the_fill_ask_down_and_no_other() {
        let pending: Pending<Answer> = Pending::new();
        let up = || Ok::<(), ()>(());
        assert!(!pending.end_fill(), "nothing up");
        let (_, answer) = pending.begin("f", ask_kind(Kind::Card), up).unwrap();
        assert!(pending.end_fill());
        assert!(matches!(answer.try_recv(), Ok(Answer::Withdrawn)));

        let (_, passkey) = pending.begin("p", AskKind::Passkey, up).unwrap();
        assert!(!pending.end_fill());
        assert!(pending.answer("p", Answer::Account(None)), "still up");
        assert!(matches!(passkey.try_recv(), Ok(Answer::Account(None))));
    }
}
