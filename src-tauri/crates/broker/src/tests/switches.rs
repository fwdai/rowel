//! The desktop broker shares a transport, not access. Exercise the sealed
//! protocol rather than trusting a connection's self-reported role.

use serde_json::json;

use crate::proof::Identity;

use super::{
    agent_actions, agent_associated, associated, error_code, http_context, prove_sidecar,
    refused_at_the_door, secret_carrying_actions, sidecar_associated, stripe_ref, stripe_target,
    uses_of, ClientKind, Code, Connection, Extension, GrantAnswer, Hello, Host, Mock, Mode,
    GH_LOGIN,
};

#[test]
fn either_switch_keeps_the_broker_up_and_only_its_clients_can_pair() {
    for (extensions, agents) in [(false, false), (false, true), (true, false), (true, true)] {
        for kind in [
            ClientKind::Extension,
            ClientKind::Agent,
            ClientKind::Sidecar,
        ] {
            let host = Mock {
                enrols: Some("rowel".into()),
                ..Mock::unlocked()
            };
            host.extensions_enabled.set(extensions);
            host.agents_enabled.set(agents);
            assert_eq!(host.enabled(), extensions || agents);
            if !host.enabled() {
                continue;
            }

            let mut connection = Connection::new(host);
            let mut peer = Extension::new();
            peer.exchange(&mut connection);
            // `rowel status` asks before there is a pairing.
            let status = peer.send(&mut connection, "get-databasehash", json!({}));
            assert_eq!(status["hash"], "abc123");
            let mut request = json!({ "key": peer.public_key(), "idKey": "new" });
            if kind != ClientKind::Extension {
                let identity = Identity::generate();
                request["hello"] = json!({ "kind": kind });
                request["idKey"] = identity.public_key().into();
                request["keyProof"] = peer.channel().key_proof(&identity).unwrap().into();
            }
            let reply = peer.send(&mut connection, "associate", request);
            let allowed = if kind == ClientKind::Extension {
                extensions
            } else {
                agents
            };
            if allowed {
                assert_eq!(reply["success"], "true");
                assert_eq!(connection.host().clients.borrow()[0].kind, kind);
            } else {
                let code = if agents {
                    Code::ActionCancelledOrDenied
                } else {
                    Code::AgentsDisabled
                };
                assert_eq!(error_code(&reply), code as u8);
                assert!(connection.host().clients.borrow().is_empty());
            }
        }
    }
}

#[test]
fn agents_only_refuses_existing_extensions_including_inline_and_roaming_keys() {
    let (peer, mut connection) = associated();
    connection.host().extensions_enabled.set(false);
    assert!(connection.host().enabled());
    // An already-connected browser no longer reaches a protected action.
    for (action, message) in secret_carrying_actions()
        .into_iter()
        .chain([("lock-database", json!({}))])
    {
        let reply = peer.send(&mut connection, action, message);
        assert_eq!(
            error_code(&reply),
            Code::ActionCancelledOrDenied as u8,
            "{action}"
        );
    }
    assert!(!connection.host().locked.get());

    let host = Mock::unlocked()
        .known("Chrome", "id-key")
        .known_beside(crate::testing::client(
            "Firefox",
            "beside",
            &Hello::default(),
        ));
    host.extensions_enabled.set(false);
    let mut connection = Connection::new(host);
    let mut peer = Extension::new();
    peer.exchange(&mut connection);
    for (action, message) in [
        (
            "associate",
            json!({ "key": peer.public_key(), "idKey": "id-key", "hello": { "kind": "agent" } }),
        ),
        (
            "test-associate",
            json!({ "key": "id-key", "id": "Chrome", "hello": { "kind": "sidecar" } }),
        ),
        (
            "get-logins",
            json!({ "url": GH_LOGIN, "keys": [{ "key": "id-key" }] }),
        ),
    ] {
        let reply = peer.send(&mut connection, action, message);
        assert_eq!(
            error_code(&reply),
            Code::ActionCancelledOrDenied as u8,
            "{action}"
        );
    }
    let beside = peer.send(
        &mut connection,
        "get-logins",
        json!({
            "url": GH_LOGIN, "keys": [{ "key": "beside" }]
        }),
    );
    assert_eq!(error_code(&beside), Code::AssociationFailed as u8);
    assert!(connection.host().seen.borrow().is_empty());

    // A denied proof was not cached for when the switch comes back.
    connection.host().extensions_enabled.set(true);
    let unpaired = peer.send(&mut connection, "get-logins", json!({ "url": GH_LOGIN }));
    assert_eq!(error_code(&unpaired), Code::AssociationFailed as u8);
    let paired = peer.send(
        &mut connection,
        "test-associate",
        json!({ "id": "Chrome", "key": "id-key" }),
    );
    assert_eq!(paired["id"], "Chrome");
}

#[test]
fn autofill_can_change_without_interrupting_a_sidecar_or_conferring_a_grant() {
    let (peer, mut connection) = sidecar_associated(
        Mock::unlocked().granting_at("g1", "stripe", Mode::Header, stripe_target()),
        GrantAnswer::Denied,
    );
    let resolve = |grant: &str| json!({ "grantId": grant, "ref": stripe_ref(), "context": http_context("GET") });
    for extensions in [false, true, false] {
        connection.host().extensions_enabled.set(extensions);
        let refused = peer.send(&mut connection, "resolve", resolve("missing"));
        assert_eq!(error_code(&refused), Code::GrantDenied as u8);
        let answer = peer.send(&mut connection, "resolve", resolve("g1"));
        assert_eq!(answer["value"], "sk_test_mock");
    }
    connection.host().extensions_enabled.set(true);
    connection.host().agents_enabled.set(false);
    let refused = peer.send(&mut connection, "resolve", resolve("g1"));
    assert_eq!(error_code(&refused), Code::AgentsDisabled as u8);
    assert_eq!(uses_of(&connection, "g1"), 3);
    let retry = prove_sidecar(&peer, &mut connection);
    assert_eq!(error_code(&retry), Code::AgentsDisabled as u8);
}

#[test]
fn an_agent_stays_an_agent_when_autofill_is_off() {
    let (peer, mut connection) = agent_associated(GrantAnswer::Active("gh2".into()));
    connection.host().extensions_enabled.set(false);
    let visible = peer.send(&mut connection, "list-visible", json!({}));
    assert!(visible["items"].is_array());
    refused_at_the_door(&peer, &mut connection, secret_carrying_actions());

    connection.host().extensions_enabled.set(true);
    connection.host().agents_enabled.set(false);
    for (action, message) in agent_actions() {
        let denied = peer.send(&mut connection, action, message);
        assert_eq!(error_code(&denied), Code::AgentsDisabled as u8);
    }
    assert!(connection.host().grant_requests.borrow().is_empty());
}

#[test]
fn turning_autofill_off_ends_an_extension_connection_and_no_other() {
    // As when autofill was the host's one switch, locked or not.
    let (_, connection) = associated();
    assert!(!connection.ended());
    connection.host().extensions_enabled.set(false);
    assert!(connection.ended());
    connection.host().locked.set(true);
    assert!(connection.ended());
    connection.host().locked.set(false);
    connection.host().extensions_enabled.set(true);
    assert!(!connection.ended());

    // The command line's connections go on, and so does one no key was
    // proved on, which is all `rowel status` needs.
    let (_, agent) = agent_associated(GrantAnswer::Denied);
    let (_, sidecar) = sidecar_associated(Mock::unlocked(), GrantAnswer::Denied);
    let unproved = Connection::new(Mock::unlocked());
    for connection in [&agent, &sidecar, &unproved] {
        connection.host().extensions_enabled.set(false);
        assert!(!connection.ended());
        connection.host().agents_enabled.set(false);
        assert!(connection.ended());
    }
}
