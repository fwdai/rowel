//! Command line clients prove their key (`proof`); nothing repeatable lets them in.

use serde_json::{json, Value};

use super::{
    error_code, http_context, stripe_ref, stripe_target, Client, ClientKind, Code, Connection,
    Extension, Mock, Mode, SIDECAR_KEY,
};
use crate::proof::Identity;
use crate::protocol::KEY_PROOFS;

const NAME: &str = "rowel";

fn granting(mock: Mock) -> Connection<Mock> {
    Connection::new(mock.granting_at("g1", "stripe", Mode::Header, stripe_target()))
}

fn resolve() -> Value {
    json!({ "grantId": "g1", "ref": stripe_ref(), "context": http_context("GET") })
}

fn on(connection: &mut Connection<Mock>) -> Extension {
    let mut client = Extension::new();
    client.exchange(connection);
    client
}

fn key_proof(client: &Extension, identity: &Identity) -> String {
    client.channel().key_proof(identity).unwrap()
}

fn associate(client: &Extension, connection: &mut Connection<Mock>, identity: &Identity) -> Value {
    client.send(
        connection,
        "associate",
        json!({
            "key": client.public_key(),
            "idKey": identity.public_key(),
            "keyProof": key_proof(client, identity),
            "hello": { "kind": "sidecar", "platform": "cli" },
        }),
    )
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
            "keyProof": key_proof(client, identity),
        }),
    )
}

fn test_associate_from(
    client: &Extension,
    connection: &mut Connection<Mock>,
    identity: &Identity,
    legacy: &str,
) -> Value {
    let legacy_proof = client.channel().legacy_proof(legacy, identity).unwrap();
    client.send(
        connection,
        "test-associate",
        json!({
            "id": NAME,
            "key": identity.public_key(),
            "keyProof": key_proof(client, identity),
            "legacyProof": legacy_proof,
        }),
    )
}

fn refused(reply: &Value) {
    assert_eq!(error_code(reply), Code::AssociationFailed as u8, "{reply}");
}

fn clients(connection: &Connection<Mock>) -> Vec<Client> {
    connection.host().clients.borrow().clone()
}

fn let_in(identity: &Identity) -> Connection<Mock> {
    let mut connection = granting(Mock {
        enrols: Some(NAME.into()),
        ..Mock::unlocked()
    });
    let sidecar = on(&mut connection);
    let reply = associate(&sidecar, &mut connection, identity);
    assert_eq!(reply["id"], NAME, "{reply}");
    connection
}

// Inside the sealed channel, where a relay in front of an older host cannot
// add it; the clear exchange says nothing.
#[test]
fn the_host_says_it_checks_proofs_inside_the_sealed_channel_only() {
    let mut connection = Connection::new(Mock::unlocked());
    let mut client = Extension::new();
    assert!(client.exchange(&mut connection).get(KEY_PROOFS).is_none());
    let reply = client.send(&mut connection, "get-databasehash", json!({}));
    assert_eq!(reply[KEY_PROOFS], "true");
}

#[test]
fn an_agent_or_sidecar_is_never_let_in_on_a_key_it_only_presents() {
    let mut connection = Connection::new(Mock::unlocked());
    let client = on(&mut connection);
    for kind in ["sidecar", "agent"] {
        refused(&client.send(
            &mut connection,
            "associate",
            json!({ "key": client.public_key(), "idKey": "bare-key", "hello": { "kind": kind } }),
        ));
    }
    assert!(clients(&connection).is_empty(), "and nobody was asked");
    let browser = client.send(
        &mut connection,
        "associate",
        json!({ "key": client.public_key(), "idKey": "bare-key" }),
    );
    assert_eq!(browser["id"], "Chrome", "an extension still presents");
}

// A record under the client's own public key with no `auth_key`, as an
// older build's rewrite of the list leaves it.
#[test]
fn an_unbound_record_under_the_proved_key_is_bound_when_its_client_proves() {
    let identity = Identity::generate();
    let key = identity.public_key();
    let mut connection = granting(Mock::unlocked().known_sidecar(NAME, &key));
    let stranger = on(&mut connection);
    let mut request = resolve();
    request["keys"] = json!([{ "id": NAME, "key": key }]);
    assert_eq!(
        error_code(&stranger.send(&mut connection, "resolve", request.clone())),
        Code::NotPermittedForKind as u8,
        "let in on the key presented until its client is seen, and given no value on that"
    );

    let sidecar = on(&mut connection);
    let reply = test_associate(&sidecar, &mut connection, &identity);
    assert_eq!(reply["id"], NAME, "{reply}");
    assert_eq!(clients(&connection)[0].auth_key, Some(key));

    let stranger = on(&mut connection);
    refused(&stranger.send(&mut connection, "resolve", request));
}

#[test]
fn nothing_is_bound_while_agents_are_switched_off() {
    let mut connection = Connection::new(Mock::unlocked().legacy_sidecar(NAME, SIDECAR_KEY));
    connection.host().agents_enabled.set(false);
    let identity = Identity::generate();
    let client = on(&mut connection);
    let reply = test_associate_from(&client, &mut connection, &identity, SIDECAR_KEY);
    assert_eq!(error_code(&reply), Code::AgentsDisabled as u8);
    assert_eq!(clients(&connection)[0].auth_key, None);
}

#[test]
fn a_client_that_proves_its_key_is_stored_as_proving_and_let_in_by_its_proof() {
    let identity = Identity::generate();
    let mut connection = let_in(&identity);
    let stored = clients(&connection);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].key, identity.public_key());
    assert_eq!(stored[0].auth_key, Some(identity.public_key()));
    assert_eq!(stored[0].kind, ClientKind::Sidecar);

    let sidecar = on(&mut connection);
    let reply = test_associate(&sidecar, &mut connection, &identity);
    assert_eq!(reply["id"], NAME, "{reply}");
    assert_eq!(
        sidecar.send(&mut connection, "resolve", resolve())["value"],
        "sk_test_mock"
    );
}

#[test]
fn a_proving_clients_key_presented_lets_nobody_in() {
    let identity = Identity::generate();
    let key = identity.public_key();
    let mut connection = let_in(&identity);
    let stranger = on(&mut connection);

    refused(&stranger.send(
        &mut connection,
        "test-associate",
        json!({ "id": NAME, "key": key }),
    ));
    let mut request = resolve();
    request["keys"] = json!([{ "id": NAME, "key": key }]);
    refused(&stranger.send(&mut connection, "resolve", request));
    for kind in ["sidecar", "agent", "extension"] {
        refused(&stranger.send(
            &mut connection,
            "associate",
            json!({ "key": stranger.public_key(), "idKey": key, "hello": { "kind": kind } }),
        ));
    }
    assert_eq!(clients(&connection).len(), 1, "and nobody was asked");
}

#[test]
fn a_proof_made_for_another_session_lets_nobody_in() {
    let identity = Identity::generate();
    let mut connection = let_in(&identity);

    let mut elsewhere = Connection::new(Mock::unlocked());
    let victim = on(&mut elsewhere);
    let lifted = key_proof(&victim, &identity);

    let stranger = on(&mut connection);
    refused(&stranger.send(
        &mut connection,
        "test-associate",
        json!({ "id": NAME, "key": identity.public_key(), "keyProof": lifted }),
    ));
    for session_key in [stranger.public_key(), victim.public_key()] {
        refused(&stranger.send(
            &mut connection,
            "associate",
            json!({
                "key": session_key,
                "idKey": identity.public_key(),
                "keyProof": lifted,
                "hello": { "kind": "sidecar" },
            }),
        ));
    }
    refused(&stranger.send(&mut connection, "resolve", resolve()));

    // A relay: the victim's proof names this very host, and the victim's
    // session key rather than the relay's.
    let victim = on(&mut connection);
    let relayed = key_proof(&victim, &identity);
    let relay = on(&mut connection);
    refused(&relay.send(
        &mut connection,
        "test-associate",
        json!({ "id": NAME, "key": identity.public_key(), "keyProof": relayed }),
    ));
}

#[test]
fn a_proof_that_does_not_hold_is_refused_even_where_presenting_would_do() {
    let mut connection = granting(Mock::unlocked().known_agent(NAME, SIDECAR_KEY, "codex"));
    let client = on(&mut connection);
    for proof in [json!("not a proof"), json!(""), json!(7), Value::Null] {
        refused(&client.send(
            &mut connection,
            "test-associate",
            json!({ "id": NAME, "key": SIDECAR_KEY, "keyProof": proof }),
        ));
    }
    let reply = client.send(
        &mut connection,
        "test-associate",
        json!({ "id": NAME, "key": SIDECAR_KEY }),
    );
    assert_eq!(reply["id"], NAME, "a client from before still presents");
}

#[test]
fn a_new_key_exchange_ends_what_the_session_before_it_proved() {
    let identity = Identity::generate();
    let mut connection = let_in(&identity);
    let sidecar = on(&mut connection);
    test_associate(&sidecar, &mut connection, &identity);
    assert_eq!(
        sidecar.send(&mut connection, "resolve", resolve())["value"],
        "sk_test_mock"
    );

    // A relay cannot read the client's frames, but it holds the connection.
    let carrier = on(&mut connection);
    refused(&carrier.send(&mut connection, "resolve", resolve()));
    refused(&carrier.send(&mut connection, "list-visible", json!({})));
}

#[test]
fn a_client_from_before_is_bound_to_the_pair_it_proves_and_keeps_its_record() {
    // A sidecar from before is one a person let in at the dialog: bound to
    // the pair it proves, and enrolled by the host where it stands.
    let mut connection = granting(Mock {
        enrols: Some("another name".into()),
        ..Mock::unlocked().legacy_sidecar(NAME, SIDECAR_KEY)
    });
    let identity = Identity::generate();
    let sidecar = on(&mut connection);
    let legacy_proof = sidecar
        .channel()
        .legacy_proof(SIDECAR_KEY, &identity)
        .unwrap();
    let reply = sidecar.send(
        &mut connection,
        "associate",
        json!({
            "key": sidecar.public_key(),
            "idKey": identity.public_key(),
            "keyProof": key_proof(&sidecar, &identity),
            "legacyProof": legacy_proof,
            "hello": { "kind": "sidecar", "platform": "cli" },
        }),
    );
    assert_eq!(reply["id"], NAME, "{reply}");
    assert_eq!(reply["clientId"], SIDECAR_KEY, "the id the rules name");

    let stored = clients(&connection);
    assert_eq!(stored.len(), 1, "nobody was asked, nothing was added");
    assert_eq!(stored[0].key, SIDECAR_KEY);
    assert_eq!(stored[0].auth_key, Some(identity.public_key()));
    let again = test_associate(&sidecar, &mut connection, &identity);
    assert_eq!(again["id"], NAME, "{again}");
    assert_eq!(connection.host().seen.borrow().as_slice(), [SIDECAR_KEY]);
    assert_eq!(
        sidecar.send(&mut connection, "resolve", resolve())["value"],
        "sk_test_mock"
    );

    let stranger = on(&mut connection);
    refused(&stranger.send(
        &mut connection,
        "test-associate",
        json!({ "id": NAME, "key": SIDECAR_KEY }),
    ));
    let mut request = resolve();
    request["keys"] = json!([{ "id": NAME, "key": SIDECAR_KEY }]);
    refused(&stranger.send(&mut connection, "resolve", request));
    refused(&stranger.send(
        &mut connection,
        "associate",
        json!({
            "key": stranger.public_key(),
            "idKey": SIDECAR_KEY,
            "hello": { "kind": "sidecar" },
        }),
    ));

    let another = Identity::generate();
    refused(&test_associate_from(
        &stranger,
        &mut connection,
        &another,
        SIDECAR_KEY,
    ));
    assert_eq!(
        clients(&connection)[0].auth_key,
        Some(identity.public_key())
    );

    let later = on(&mut connection);
    let reply = test_associate_from(&later, &mut connection, &identity, SIDECAR_KEY);
    assert_eq!(reply["id"], NAME, "{reply}");
}

#[test]
fn a_client_from_before_is_bound_at_associate_under_the_name_this_lockbox_gave_it() {
    let mut connection = Connection::new(Mock {
        consent: None,
        enrols: Some("another name".into()),
        ..Mock::unlocked().legacy_sidecar("Rowel at work", SIDECAR_KEY)
    });
    let identity = Identity::generate();
    let sidecar = on(&mut connection);
    refused(&test_associate_from(
        &sidecar,
        &mut connection,
        &identity,
        SIDECAR_KEY,
    ));
    let legacy_proof = sidecar
        .channel()
        .legacy_proof(SIDECAR_KEY, &identity)
        .unwrap();
    let reply = sidecar.send(
        &mut connection,
        "associate",
        json!({
            "key": sidecar.public_key(),
            "idKey": identity.public_key(),
            "keyProof": key_proof(&sidecar, &identity),
            "legacyProof": legacy_proof,
            "hello": { "kind": "sidecar", "platform": "cli" },
        }),
    );
    assert_eq!(reply["id"], "Rowel at work", "{reply}");
    assert_eq!(
        clients(&connection)[0].auth_key,
        Some(identity.public_key())
    );
}

#[test]
fn a_legacy_proof_binds_only_for_its_own_session_pair_and_key() {
    let mut connection = Connection::new(Mock {
        consent: None,
        ..Mock::unlocked().known_sidecar(NAME, SIDECAR_KEY)
    });
    let identity = Identity::generate();

    let mut elsewhere = Connection::new(Mock::unlocked());
    let victim = on(&mut elsewhere);
    let lifted = victim
        .channel()
        .legacy_proof(SIDECAR_KEY, &identity)
        .unwrap();

    let stranger = on(&mut connection);
    let own = Identity::generate();
    let wrong_key = stranger
        .channel()
        .legacy_proof("another-key", &own)
        .unwrap();
    let wrong_pair = stranger
        .channel()
        .legacy_proof(SIDECAR_KEY, &identity)
        .unwrap();
    for legacy_proof in [lifted, wrong_key, wrong_pair] {
        refused(&stranger.send(
            &mut connection,
            "test-associate",
            json!({
                "id": NAME,
                "key": own.public_key(),
                "keyProof": key_proof(&stranger, &own),
                "legacyProof": legacy_proof,
            }),
        ));
    }
    let legacy_proof = stranger.channel().legacy_proof(SIDECAR_KEY, &own).unwrap();
    refused(&stranger.send(
        &mut connection,
        "test-associate",
        json!({ "id": NAME, "key": own.public_key(), "legacyProof": legacy_proof }),
    ));
    assert_eq!(clients(&connection)[0].auth_key, None);
}

#[test]
fn a_connection_that_only_presented_the_key_is_out_once_the_record_is_bound() {
    let mut early = granting(Mock::unlocked().known_agent(NAME, SIDECAR_KEY, "codex"));
    let lifter = on(&mut early);
    let reply = lifter.send(
        &mut early,
        "test-associate",
        json!({ "id": NAME, "key": SIDECAR_KEY }),
    );
    assert_eq!(reply["id"], NAME, "{reply}");
    let listed = lifter.send(&mut early, "list-visible", json!({}));
    assert!(listed["items"].is_array(), "{listed}");

    // Stands in for the client binding the record on another connection.
    let identity = Identity::generate();
    early.host().clients.borrow_mut()[0].auth_key = Some(identity.public_key());

    refused(&lifter.send(&mut early, "list-visible", json!({})));
    refused(&lifter.send(
        &mut early,
        "test-associate",
        json!({ "id": NAME, "key": SIDECAR_KEY }),
    ));
}

#[test]
fn an_extensions_record_is_never_bound() {
    let mut connection = Connection::new(Mock {
        consent: None,
        ..Mock::unlocked().known("Chrome", "id-key")
    });
    let identity = Identity::generate();
    let stranger = on(&mut connection);
    let legacy_proof = stranger
        .channel()
        .legacy_proof("id-key", &identity)
        .unwrap();
    refused(&stranger.send(
        &mut connection,
        "test-associate",
        json!({
            "id": "Chrome",
            "key": identity.public_key(),
            "keyProof": key_proof(&stranger, &identity),
            "legacyProof": legacy_proof,
        }),
    ));
    assert_eq!(clients(&connection)[0].auth_key, None);
    let reply = stranger.send(
        &mut connection,
        "test-associate",
        json!({ "id": "Chrome", "key": "id-key" }),
    );
    assert_eq!(reply["id"], "Chrome", "the browser still presents its key");
}

#[test]
fn a_binding_that_does_not_keep_lets_nobody_in() {
    let mut connection = Connection::new(Mock {
        consent: None,
        ..Mock::unlocked().known_sidecar(NAME, SIDECAR_KEY)
    });
    connection.host().remember_fails.set(true);
    let identity = Identity::generate();
    let sidecar = on(&mut connection);
    refused(&test_associate_from(
        &sidecar,
        &mut connection,
        &identity,
        SIDECAR_KEY,
    ));
    refused(&sidecar.send(&mut connection, "list-visible", json!({})));
    assert_eq!(clients(&connection)[0].auth_key, None);
}

// Two lockboxes let the same client in before keys were proved. The switch
// from one to the other happens under a connection that stays up. An agent,
// not a sidecar: a sidecar's record is the host's to enrol, and is bound to
// nothing but the key it was enrolled under.
#[test]
fn a_switch_to_another_lockbox_that_knows_the_old_key_binds_it_there_too() {
    let mut connection = granting(Mock::unlocked().known_agent(NAME, SIDECAR_KEY, "codex"));
    let identity = Identity::generate();
    let other_lockbox = clients(&connection);
    let agent = on(&mut connection);
    test_associate_from(&agent, &mut connection, &identity, SIDECAR_KEY);

    *connection.host().clients.borrow_mut() = other_lockbox;
    connection.host().session.set(1);
    assert_eq!(clients(&connection)[0].auth_key, None);

    let listed = agent.send(&mut connection, "list-visible", json!({}));
    assert!(listed["items"].is_array(), "{listed}");
    assert_eq!(
        clients(&connection)[0].auth_key,
        Some(identity.public_key())
    );
    let stranger = on(&mut connection);
    let request = json!({ "keys": [{ "id": NAME, "key": SIDECAR_KEY }] });
    refused(&stranger.send(&mut connection, "list-visible", request));
}
