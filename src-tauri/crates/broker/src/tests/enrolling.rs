//! A sidecar is the host's to let in (`Host::enrol`): no dialog makes one,
//! and only one the host enrolled resolves.

use serde_json::{json, Value};

use super::{
    error_code, http_context, stripe_ref, stripe_target, uses_of, Client, ClientKind, Code,
    Connection, Extension, Mock, Mode,
};
use crate::proof::Identity;

const NAME: &str = "rowel";

/// A connection to `mock` holding an active header grant for Stripe's key,
/// which is an agent's and names no sidecar.
fn granting(mock: Mock) -> Connection<Mock> {
    Connection::new(mock.granting_at("g1", "stripe", Mode::Header, stripe_target()))
}

fn on(connection: &mut Connection<Mock>) -> Extension {
    let mut client = Extension::new();
    client.exchange(connection);
    client
}

fn resolve() -> Value {
    json!({ "grantId": "g1", "ref": stripe_ref(), "context": http_context("GET") })
}

fn associate_as(
    client: &Extension,
    connection: &mut Connection<Mock>,
    identity: &Identity,
    hello: Value,
) -> Value {
    client.send(
        connection,
        "associate",
        json!({
            "key": client.public_key(),
            "idKey": identity.public_key(),
            "keyProof": client.channel().key_proof(identity).unwrap(),
            "hello": hello,
        }),
    )
}

fn as_sidecar(client: &Extension, connection: &mut Connection<Mock>, identity: &Identity) -> Value {
    // What an agent would say of itself to read as one in a dialog.
    let hello = json!({ "kind": "sidecar", "platform": "claude-code" });
    associate_as(client, connection, identity, hello)
}

fn test_associate(
    client: &Extension,
    connection: &mut Connection<Mock>,
    identity: &Identity,
) -> Value {
    client.send(
        connection,
        "test-associate",
        json!({
            "id": NAME,
            "key": identity.public_key(),
            "keyProof": client.channel().key_proof(identity).unwrap(),
        }),
    )
}

fn clients(connection: &Connection<Mock>) -> Vec<Client> {
    connection.host().clients.borrow().clone()
}

// H-3: a program that pairs a key of its own as a sidecar. The person would
// say yes to it — `consent` is a yes — and is never asked.
#[test]
fn a_sidecar_is_never_let_in_at_the_dialog() {
    let mut connection = granting(Mock {
        consent: Some("Claude Code".into()),
        ..Mock::unlocked()
    });
    let (rogue, identity) = (on(&mut connection), Identity::generate());

    let reply = as_sidecar(&rogue, &mut connection, &identity);
    assert_eq!(error_code(&reply), Code::AssociationFailed as u8, "{reply}");
    assert!(clients(&connection).is_empty(), "nobody was asked");
    assert_eq!(
        *connection.host().enrol_asks.borrow(),
        [identity.public_key()],
        "the host was, and enrols none"
    );

    let reply = rogue.send(&mut connection, "resolve", resolve());
    assert_eq!(error_code(&reply), Code::AssociationFailed as u8, "{reply}");
    assert_eq!(uses_of(&connection, "g1"), 0);
}

// The same key let in as what the dialog does make: an agent, which the
// grant it holds releases nothing to.
#[test]
fn what_the_dialog_lets_in_resolves_nothing() {
    let mut connection = granting(Mock {
        consent: Some("Claude Code".into()),
        ..Mock::unlocked()
    });
    let (agent, identity) = (on(&mut connection), Identity::generate());
    let hello = json!({ "kind": "agent", "platform": "claude-code" });
    let reply = associate_as(&agent, &mut connection, &identity, hello);
    assert_eq!(reply["id"], "Claude Code", "{reply}");

    let reply = agent.send(&mut connection, "resolve", resolve());
    assert_eq!(
        error_code(&reply),
        Code::NotPermittedForKind as u8,
        "{reply}"
    );
    // Asking again as a sidecar does not make its record one.
    let reply = as_sidecar(&agent, &mut connection, &identity);
    assert_eq!(error_code(&reply), Code::AssociationFailed as u8, "{reply}");
    assert_eq!(clients(&connection)[0].kind, ClientKind::Agent);
    assert_eq!(uses_of(&connection, "g1"), 0);
}

#[test]
fn a_sidecar_the_host_enrols_is_let_in_and_resolves() {
    let mut connection = granting(Mock {
        enrols: Some(NAME.into()),
        ..Mock::unlocked()
    });
    let (sidecar, identity) = (on(&mut connection), Identity::generate());

    let reply = as_sidecar(&sidecar, &mut connection, &identity);
    assert_eq!(reply["id"], NAME, "{reply}");
    let stored = clients(&connection);
    assert!(stored[0].resolves(), "{stored:?}");
    assert_eq!(stored[0].auth_key, Some(identity.public_key()));

    let reply = sidecar.send(&mut connection, "resolve", resolve());
    assert_eq!(reply["value"], "sk_test_mock", "{reply}");

    // Known from then on: the host is not asked a second time.
    let again = on(&mut connection);
    let reply = test_associate(&again, &mut connection, &identity);
    assert_eq!(reply["id"], NAME, "{reply}");
    assert_eq!(connection.host().enrol_asks.borrow().len(), 1);
}

// It must prove the key it asks under: one it only presents could be the
// command line tool's own public key, read off anywhere.
#[test]
fn a_key_only_presented_is_not_put_to_the_host() {
    let mut connection = granting(Mock {
        enrols: Some(NAME.into()),
        ..Mock::unlocked()
    });
    let client = on(&mut connection);
    let reply = client.send(
        &mut connection,
        "associate",
        json!({ "key": client.public_key(), "idKey": "bare-key", "hello": { "kind": "sidecar" } }),
    );
    assert_eq!(error_code(&reply), Code::AssociationFailed as u8, "{reply}");
    assert!(connection.host().enrol_asks.borrow().is_empty());
    assert!(clients(&connection).is_empty());
}

// A sidecar a person let in before hosts enrolled them — the command line
// tool's, or one a program paired for itself: it is let in as nothing until
// the host enrols it, and resolves nothing however it is admitted.
#[test]
fn a_sidecar_from_the_dialog_resolves_nothing_until_the_host_enrols_it() {
    let identity = Identity::generate();
    let key = identity.public_key();
    let mut connection = granting(Mock::unlocked().legacy_sidecar(NAME, &key));
    let sidecar = on(&mut connection);

    let reply = test_associate(&sidecar, &mut connection, &identity);
    assert_eq!(error_code(&reply), Code::AssociationFailed as u8, "{reply}");
    let reply = as_sidecar(&sidecar, &mut connection, &identity);
    assert_eq!(error_code(&reply), Code::AssociationFailed as u8, "{reply}");
    assert!(!clients(&connection)[0].resolves());

    // Its key beside the request, which no association step checks.
    let mut request = resolve();
    request["keys"] = json!([{ "id": NAME, "key": key }]);
    let reply = sidecar.send(&mut connection, "resolve", request);
    assert_ne!(reply["value"], "sk_test_mock", "{reply}");
    assert_eq!(uses_of(&connection, "g1"), 0);
}

#[test]
fn the_host_enrols_the_record_a_sidecar_already_has() {
    let identity = Identity::generate();
    let key = identity.public_key();
    let mut connection = granting(Mock {
        enrols: Some("another name".into()),
        ..Mock::unlocked().legacy_sidecar(NAME, &key)
    });
    let sidecar = on(&mut connection);

    let reply = as_sidecar(&sidecar, &mut connection, &identity);
    assert_eq!(
        reply["id"], NAME,
        "the record it had, under its name: {reply}"
    );
    let stored = clients(&connection);
    assert_eq!(stored.len(), 1);
    assert!(stored[0].resolves());
    let reply = sidecar.send(&mut connection, "resolve", resolve());
    assert_eq!(reply["value"], "sk_test_mock", "{reply}");
}

// A browser paired under the key is not made a sidecar by asking as one.
#[test]
fn an_extensions_record_is_never_enrolled() {
    let identity = Identity::generate();
    let mut connection = granting(Mock {
        consent: Some("Chrome".into()),
        enrols: Some(NAME.into()),
        ..Mock::unlocked()
    });
    let browser = on(&mut connection);
    let paired = browser.send(
        &mut connection,
        "associate",
        json!({ "key": browser.public_key(), "idKey": identity.public_key() }),
    );
    assert_eq!(paired["id"], "Chrome", "{paired}");

    let reply = as_sidecar(&browser, &mut connection, &identity);
    assert_eq!(error_code(&reply), Code::AssociationFailed as u8, "{reply}");
    assert_eq!(clients(&connection)[0].kind, ClientKind::Extension);
    let reply = browser.send(&mut connection, "resolve", resolve());
    assert_eq!(
        error_code(&reply),
        Code::NotPermittedForKind as u8,
        "{reply}"
    );
}

// The host may enrol a key other than the one that asked — the app enrols
// its own tool's — and the asker is let in only when that key is its own.
#[test]
fn an_asker_is_not_let_in_under_a_key_the_host_enrolled_for_another() {
    let tool = Identity::generate();
    let mut connection = granting(Mock::unlocked().known_sidecar(NAME, "bearer"));
    connection.host().clients.borrow_mut()[0].auth_key = Some(tool.public_key());
    let (rogue, identity) = (on(&mut connection), Identity::generate());

    let reply = as_sidecar(&rogue, &mut connection, &identity);
    assert_eq!(error_code(&reply), Code::AssociationFailed as u8, "{reply}");
    let reply = rogue.send(&mut connection, "resolve", resolve());
    assert_eq!(error_code(&reply), Code::AssociationFailed as u8, "{reply}");
    assert_eq!(uses_of(&connection, "g1"), 0);
}

// An enrolled record that lost the key it proves resolves nothing
// (`Client::resolves`), and stays that way for whoever shows it knows the
// record's public key: that key is no secret, so knowing it binds nothing.
// Only its holder, proving it, gets the record back.
#[test]
fn an_enrolled_record_is_not_bound_on_knowledge_of_its_public_key() {
    let tool = Identity::generate();
    let mut connection = granting(Mock::unlocked().known_sidecar(NAME, &tool.public_key()));
    assert!(!clients(&connection)[0].resolves());

    let (other, identity) = (on(&mut connection), Identity::generate());
    for action in ["associate", "test-associate"] {
        let channel = other.channel();
        let reply = other.send(
            &mut connection,
            action,
            json!({
                "id": NAME,
                "key": if action == "associate" { other.public_key() } else { identity.public_key() },
                "idKey": identity.public_key(),
                "keyProof": channel.key_proof(&identity).unwrap(),
                "legacyProof": channel.legacy_proof(&tool.public_key(), &identity).unwrap(),
                "hello": { "kind": "sidecar", "platform": "cli" },
            }),
        );
        assert_eq!(error_code(&reply), Code::AssociationFailed as u8, "{reply}");
        assert_eq!(clients(&connection)[0].auth_key, None, "{action}");
    }
    let reply = other.send(&mut connection, "resolve", resolve());
    assert_ne!(reply["value"], "sk_test_mock", "{reply}");
    assert_eq!(uses_of(&connection, "g1"), 0);

    let holder = on(&mut connection);
    let reply = test_associate(&holder, &mut connection, &tool);
    assert_eq!(reply["id"], NAME, "{reply}");
    let reply = holder.send(&mut connection, "resolve", resolve());
    assert_eq!(reply["value"], "sk_test_mock", "{reply}");
}
