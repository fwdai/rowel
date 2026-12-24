//! The crate's tests: the host driven as the broker's connection drives it,
//! over a vault in a temporary data directory, with the asks answered
//! through the approvals API, the control socket, and the WebSocket.

use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::CryptoProvider;
use rustls::NamedGroup;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use rowel_broker::actions::{ClientKind, Connection};
use rowel_broker::client::{Channel, Peer, PeerError};
use rowel_broker::grant::{Approval, ItemSelector, Mode, Target};
use rowel_broker::policy::{AgentSelector, Rule};
use rowel_broker::proof::Identity;
use rowel_broker::protocol::Code;
use rowel_broker::testing::Extension;
use rowel_core::store::VaultStore;
use rowel_core::workspace;

use crate::approvals::{Answer, AskKind};
use crate::config::{self, Config};
use crate::host::{AnswerRequest, HeadlessHost, Overrides, Seal};
use crate::testing::{self, DataDir, Notices, PASSWORD};
use crate::unlock::{self, Unlock};
use crate::{control, listen};

const AGENT_KEY: &str = "agent-key";
const SIDECAR_KEY: &str = "sidecar-key";
const STRIPE: &str = "stripe-item";
const CARD: &str = "card-item";

/// The pair the sidecar of [`seeded`] proves, the same one every time.
fn sidecar_pair() -> Identity {
    static PAIR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let secret = PAIR.get_or_init(|| Identity::generate().secret().to_string());
    Identity::from_secret(secret).unwrap()
}

/// A data directory with an API key, a card and a login in the vault, the
/// agent let in and the sidecar enrolled under the pair it proves
/// ([`sidecar_pair`]), and the lockbox's agent access on.
fn seeded() -> DataDir {
    let data = seeded_before_proofs();
    let opened = data.open();
    let mut clients = rowel_broker::lockbox::clients_in(&opened.store);
    for client in clients.iter_mut().filter(|c| c.key == SIDECAR_KEY) {
        client.auth_key = Some(sidecar_pair().public_key());
        client.enrolled = true;
    }
    rowel_broker::lockbox::write_clients(&opened.store, &clients).unwrap();
    data
}

/// [`seeded`], with the sidecar as a release before keys were proved left
/// it: let in at an ask, by whoever presents its key, and enrolled by nobody.
fn seeded_before_proofs() -> DataDir {
    let data = DataDir::new();
    let opened = data.open();
    testing::seed_api_key(&opened, STRIPE, "Stripe (live)", "sk_live_123456789");
    testing::seed_card(&opened, CARD, "Visa", "4111111111111111");
    testing::seed_login(
        &opened,
        "gh",
        "GitHub",
        "https://github.com",
        "octocat",
        "hunter2",
    );
    testing::let_in(
        &opened,
        &[
            testing::client("Claude Code", AGENT_KEY, ClientKind::Agent, "claude-code"),
            rowel_broker::actions::Client {
                enrolled: false,
                ..testing::client("Rowel CLI", SIDECAR_KEY, ClientKind::Sidecar, "cli")
            },
        ],
    );
    data.set_agents(true);
    data
}

fn config_with(data: &DataDir, rules: Vec<Rule>) {
    Config {
        rules,
        ..Config::default()
    }
    .save(&config::path_in(&data.root))
    .unwrap();
}

fn stripe_rule(agent: &str, approval: Approval) -> Rule {
    Rule {
        id: "cfg-stripe".into(),
        agents: AgentSelector::Ids(vec![agent.into()]),
        items: ItemSelector::Ids(vec![STRIPE.into()]),
        targets: vec![Target::Http {
            host: "api.stripe.com".into(),
            path: "/v1/*".into(),
            methods: vec![],
        }],
        pin: None,
        modes: vec![Mode::Header],
        approval,
        ttl_ms: 15 * 60 * 1000,
        max_uses: None,
        reason_required: false,
        approvers: None,
        sidecar_for: None,
        created_at_ms: 0,
        created_by: rowel_broker::grant::CreatedBy::User,
        expires_at_ms: None,
    }
}

/// A connection let in under `key`, as the CLI lets itself in: the exchange,
/// then `test-associate`.
fn peer(host: &HeadlessHost, key: &str) -> Peer<Connection<HeadlessHost>> {
    let name = if key == AGENT_KEY {
        "Claude Code"
    } else {
        "Rowel CLI"
    };
    let mut peer = Peer::connect(Connection::new(host.clone()), "rowel-mcp").unwrap();
    let mut message = json!({ "id": name, "key": key });
    if key == SIDECAR_KEY {
        // A sidecar is let in, and given values, only on a key it proves.
        message = proving(&mut peer, &sidecar_pair(), None, message, "key");
    }
    peer.call("test-associate", message).unwrap();
    peer
}

fn header_request(reason: &str) -> Value {
    json!({
        "runId": "run-1",
        "reason": reason,
        "items": { "ids": [STRIPE] },
        "targets": [{ "http": { "host": "api.stripe.com", "path": "/v1/balance", "methods": ["GET"] } }],
        "modes": ["header"],
    })
}

fn env_request(items: &[&str], line: &str) -> Value {
    json!({
        "runId": "run-2",
        "items": { "ids": items },
        "targets": [{ "command": line }],
        "pin": { "cwd": "/work/shop", "program": "/usr/bin/node", "digest": "0".repeat(64) },
        "modes": ["env"],
    })
}

/// Wait for one ask to be queued, and hand its id back.
fn pending_id(host: &HeadlessHost) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(ask) = host.pending().first() {
            return ask.id.clone();
        }
        assert!(Instant::now() < deadline, "no ask was queued");
        thread::sleep(Duration::from_millis(10));
    }
}

fn refused(error: PeerError) -> Code {
    match error {
        PeerError::Refused(refused) => refused.code.expect("a known code"),
        other => panic!("not a refusal: {other:?}"),
    }
}

fn row(event: &str, detail: &str) -> (String, Option<String>) {
    (event.into(), Some(detail.into()))
}

fn events(rows: &[(String, Option<String>)]) -> Vec<&str> {
    rows.iter().map(|(event, _)| event.as_str()).collect()
}

// --- unlock -------------------------------------------------------------------------

#[test]
fn the_lockbox_opens_with_the_password_and_refuses_the_wrong_one() {
    let data = DataDir::new();
    data.open();
    let wrong = unlock::open(
        &data.root,
        workspace::PRIMARY_ID,
        &Unlock::Password("nope".to_string().into()),
    );
    assert!(matches!(wrong, Err(unlock::UnlockError::WrongKey)));
    let missing = unlock::open(
        &data.root,
        "other",
        &Unlock::Password(PASSWORD.to_string().into()),
    );
    assert!(matches!(missing, Err(unlock::UnlockError::NoVault(_))));
}

#[test]
fn a_key_file_round_trips_and_is_owner_only() {
    let data = DataDir::new();
    let opened = data.open();
    let path = data.root.join("vault.key");
    unlock::write_key_file(&path, &opened.key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let again = unlock::open(
        &data.root,
        workspace::PRIMARY_ID,
        &Unlock::KeyFile(path.clone()),
    )
    .unwrap();
    assert_eq!(
        &*again.key.sqlcipher_key(),
        &*opened.key.sqlcipher_key(),
        "the same key"
    );
    let material = unlock::read_key_file(&path).unwrap();
    let from_fd = unlock::open(
        &data.root,
        workspace::PRIMARY_ID,
        &Unlock::Material(material),
    )
    .unwrap();
    assert_eq!(&*from_fd.key.sqlcipher_key(), &*opened.key.sqlcipher_key());
}

#[test]
fn a_missing_kdf_sidecar_is_not_a_wrong_password() {
    let data = DataDir::new();
    std::fs::remove_file(data.root.join(rowel_core::layout::KDF_SIDECAR_FILE)).unwrap();
    let outcome = unlock::open(
        &data.root,
        workspace::PRIMARY_ID,
        &Unlock::Password(PASSWORD.to_string().into()),
    );
    assert!(matches!(outcome, Err(unlock::UnlockError::NoKdfSidecar(_))));
}

#[test]
fn an_interrupted_password_change_refuses_to_open() {
    let data = DataDir::new();
    std::fs::write(
        data.root.join(rowel_core::layout::DB_REKEY_BACKUP_FILE),
        b"snapshot",
    )
    .unwrap();
    let outcome = unlock::open(
        &data.root,
        workspace::PRIMARY_ID,
        &Unlock::Password(PASSWORD.to_string().into()),
    );
    assert!(matches!(
        outcome,
        Err(unlock::UnlockError::RekeyInterrupted(_))
    ));
}

// The broker writes under an id of its own, minted once and kept
// owner-only, never the device's `install_id` that came with the copied data
// directory — which it leaves as it found it.
#[test]
fn the_brokers_writer_id_is_its_own_minted_once_and_owner_only() {
    use rowel_core::layout::{INSTALL_ID_FILE, SERVE_WRITER_ID_FILE};
    let data = seeded();
    let device = "0123456789abcdef0123456789abcdef";
    std::fs::write(data.root.join(INSTALL_ID_FILE), device).unwrap();

    let id = crate::writer_id_in(&data.root);
    assert_eq!(id.len(), 32);
    assert_ne!(id, device);
    assert_eq!(crate::writer_id_in(&data.root), id, "read back");
    assert_eq!(
        std::fs::read_to_string(data.root.join(SERVE_WRITER_ID_FILE)).unwrap(),
        id
    );
    assert_eq!(
        std::fs::read_to_string(data.root.join(INSTALL_ID_FILE)).unwrap(),
        device
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(data.root.join(SERVE_WRITER_ID_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // And it is what the broker's rows are written under.
    config_with(&data, vec![stripe_rule(AGENT_KEY, Approval::Auto)]);
    let host = data.host(&Notices::default());
    peer(&host, AGENT_KEY)
        .call("request-grant", header_request("deploy"))
        .unwrap();
    let store = data.open().store;
    assert_eq!(store.audit_rows(&id).unwrap().len(), 2);
    assert!(store.audit_rows(device).unwrap().is_empty());
}

// --- association ------------------------------------------------------------------

#[test]
fn an_association_waits_for_the_answer_and_is_then_stored_and_on_the_log() {
    let data = seeded();
    let notices = Notices::default();
    let host = data.host(&notices);
    let pair = Identity::generate();
    let new_key = pair.public_key();
    let asked = {
        let host = host.clone();
        thread::spawn(move || {
            let mut peer = Peer::connect(Connection::new(host), "rowel-mcp").unwrap();
            let hello = json!({ "kind": "agent", "platform": "codex", "version": "1", "capabilities": ["grants"] });
            let message = json!({ "key": peer.public_key(), "hello": hello });
            let message = proving(&mut peer, &pair, None, message, "idKey");
            peer.call("associate", message)
        })
    };
    let id = pending_id(&host);
    assert!(matches!(host.pending()[0].kind, AskKind::Associate { .. }));
    let line = notices.lines().last().unwrap().clone();
    assert!(
        line.contains(&id) && line.contains("agent") && line.contains("codex"),
        "{line}"
    );
    assert!(
        !line.contains(&new_key),
        "the key is shown by its ends: {line}"
    );
    host.answer(AnswerRequest {
        id,
        ..AnswerRequest::default()
    })
    .unwrap();
    let reply = asked.join().unwrap().unwrap();
    assert_eq!(
        reply["id"], "Codex",
        "the platform's label when no name is given"
    );
    assert_eq!(reply["clientId"], new_key.as_str());

    let clients = data.open().store;
    let clients = rowel_broker::lockbox::clients_in(&clients);
    let stored = clients.iter().find(|c| c.key == new_key).unwrap();
    assert_eq!(stored.name, "Codex");
    assert_eq!(stored.kind, ClientKind::Agent);
    assert_eq!(stored.auth_key.as_deref(), Some(new_key.as_str()));
    assert_eq!(data.rows(), vec![("associated".to_string(), None)]);
}

#[test]
fn a_denied_association_is_refused() {
    let data = seeded();
    let host = data.host(&Notices::default());
    let asked = {
        let host = host.clone();
        thread::spawn(move || {
            let mut peer = Peer::connect(Connection::new(host), "rowel-mcp").unwrap();
            let message = json!({ "key": peer.public_key(), "hello": { "kind": "agent" } });
            let message = proving(&mut peer, &Identity::generate(), None, message, "idKey");
            peer.call("associate", message)
        })
    };
    let id = pending_id(&host);
    host.answer(AnswerRequest {
        id,
        deny: true,
        ..AnswerRequest::default()
    })
    .unwrap();
    assert_eq!(
        refused(asked.join().unwrap().unwrap_err()),
        Code::ActionCancelledOrDenied
    );
    assert!(data.rows().is_empty());
}

// --- grants -----------------------------------------------------------------------

#[test]
fn a_config_auto_rule_issues_a_header_grant_without_an_ask() {
    let data = seeded();
    config_with(&data, vec![stripe_rule(AGENT_KEY, Approval::Auto)]);
    let host = data.host(&Notices::default());
    let mut agent = peer(&host, AGENT_KEY);
    let reply = agent
        .call("request-grant", header_request("check the balance"))
        .unwrap();
    assert_eq!(reply["state"], "active");
    assert_eq!(reply["items"][0]["id"], STRIPE);
    assert!(host.pending().is_empty());
    assert_eq!(events(&data.rows()), ["requested", "granted"]);

    // The sidecar resolves under it, at the place the rule names, and that
    // is the use.
    let mut sidecar = peer(&host, SIDECAR_KEY);
    let value = sidecar
        .call(
            "resolve",
            json!({
                "grantId": reply["grantId"],
                "ref": format!("rowel://default/{STRIPE}/apiKey"),
                "context": { "target": { "http": { "host": "api.stripe.com", "path": "/v1/balance", "method": "GET" } } },
            }),
        )
        .unwrap();
    assert_eq!(value["value"], "sk_live_123456789");
    let rows = data.rows();
    assert_eq!(events(&rows), ["requested", "granted", "used"]);
    assert_eq!(
        rows[2].1.as_deref(),
        Some(r#"{"via":"resolve","field":"apiKey"}"#)
    );
}

// The headless broker mints no token: a `token` request is refused with the
// code that says so, whatever the rules, and nobody is asked.
#[test]
fn a_token_request_is_refused_as_one_this_broker_does_not_serve() {
    let data = seeded();
    let mut rule = stripe_rule(AGENT_KEY, Approval::Auto);
    rule.modes = vec![Mode::Token];
    config_with(&data, vec![rule]);
    let host = data.host(&Notices::default());
    let mut agent = peer(&host, AGENT_KEY);
    let mut request = header_request("call the API");
    request["modes"] = json!(["token"]);
    let outcome = agent.call("request-grant", request);
    assert_eq!(refused(outcome.unwrap_err()), Code::TokenUnsupported);
    assert!(host.pending().is_empty());
    assert!(data.rows().is_empty());
}

// A grant whose window closed is ended by the first read of it, through the
// engine's one expiry path, with its `ended` row; the tick after it finds
// nothing left to write.
#[test]
fn an_expired_grant_has_one_ended_row_whoever_sees_it_first() {
    let data = seeded();
    config_with(
        &data,
        vec![Rule {
            ttl_ms: 200,
            ..stripe_rule(AGENT_KEY, Approval::Auto)
        }],
    );
    let host = data.host(&Notices::default());
    let mut agent = peer(&host, AGENT_KEY);
    let reply = agent
        .call("request-grant", header_request("check the balance"))
        .unwrap();
    assert_eq!(reply["state"], "active");
    thread::sleep(Duration::from_millis(300));

    let status = agent
        .call("grant-status", json!({ "grantId": reply["grantId"] }))
        .unwrap();
    assert_eq!(status["state"], "expired");
    let rows = data.rows();
    assert_eq!(events(&rows), ["requested", "granted", "ended"]);
    assert_eq!(rows[2].1.as_deref(), Some(r#"{"reason":"expired"}"#));

    host.tick();
    assert_eq!(data.rows().len(), 3, "the tick has nothing left to end");
}

// The log fails closed: with the vault's log refusing rows, a value is not
// resolved and a grant is not issued, each refused as `AuditUnavailable`,
// while the agent's end of its grant still takes.
#[test]
fn a_log_that_will_not_write_releases_nothing_and_still_ends_a_grant() {
    let data = seeded();
    config_with(&data, vec![stripe_rule(AGENT_KEY, Approval::Auto)]);
    let host = data.host(&Notices::default());
    let mut agent = peer(&host, AGENT_KEY);
    let mut sidecar = peer(&host, SIDECAR_KEY);
    let reply = agent
        .call("request-grant", header_request("check the balance"))
        .unwrap();
    data.open().store.refuse_audit_writes().unwrap();

    let resolved = sidecar.call(
        "resolve",
        json!({
            "grantId": reply["grantId"],
            "ref": format!("rowel://default/{STRIPE}/apiKey"),
            "context": { "target": { "http": { "host": "api.stripe.com", "path": "/v1/balance", "method": "GET" } } },
        }),
    );
    assert_eq!(refused(resolved.unwrap_err()), Code::AuditUnavailable);

    agent
        .call("end-grant", json!({ "grantId": reply["grantId"] }))
        .unwrap();
    let status = agent
        .call("grant-status", json!({ "grantId": reply["grantId"] }))
        .unwrap();
    assert_eq!(status["state"], "revoked");
    let again = agent.call("request-grant", header_request("once more"));
    assert_eq!(refused(again.unwrap_err()), Code::AuditUnavailable);
    assert_eq!(events(&data.rows()), ["requested", "granted"]);
}

#[test]
fn a_request_no_rule_covers_asks_and_approve_activates_it() {
    let data = seeded();
    let notices = Notices::default();
    let host = data.host(&notices);
    let asked = {
        let host = host.clone();
        thread::spawn(move || {
            let mut agent = peer(&host, AGENT_KEY);
            agent.call("request-grant", header_request("deploy"))
        })
    };
    let id = pending_id(&host);
    let ask = host.pending().remove(0);
    let AskKind::Grant {
        client_name,
        mode,
        targets,
        reason,
        candidates,
        step_up,
        ..
    } = ask.kind
    else {
        panic!("a grant ask")
    };
    assert_eq!(client_name, "Claude Code");
    assert_eq!(mode, Mode::Header);
    assert_eq!(targets, ["GET api.stripe.com/v1/balance"]);
    assert_eq!(reason.as_deref(), Some("deploy"));
    assert_eq!(candidates[0].title, "Stripe (live)");
    assert!(!step_up);
    let line = notices.lines().last().unwrap().clone();
    assert!(
        line.contains("Claude Code (agent) asks to use \"Stripe (live)\" in header mode at GET api.stripe.com/v1/balance — reason: deploy"),
        "{line}"
    );
    assert!(
        line.contains(&format!("rowel approve {id} --deny")),
        "{line}"
    );
    assert!(!line.contains("sk_live"), "{line}");

    host.answer(AnswerRequest {
        id,
        ..AnswerRequest::default()
    })
    .unwrap();
    let reply = asked.join().unwrap().unwrap();
    assert_eq!(reply["state"], "active");
    assert_eq!(events(&data.rows()), ["requested", "granted"]);

    let mut sidecar = peer(&host, SIDECAR_KEY);
    let value = sidecar
        .call(
            "resolve",
            json!({
                "grantId": reply["grantId"],
                "ref": format!("rowel://default/{STRIPE}/apiKey"),
                "context": { "target": { "http": { "host": "api.stripe.com", "path": "/v1/balance", "method": "GET" } } },
            }),
        )
        .unwrap();
    assert_eq!(value["value"], "sk_live_123456789");
    assert_eq!(events(&data.rows()), ["requested", "granted", "used"]);
}

// Where in the request a value goes is the grant's to say. A sidecar asking
// to put a header grant's value in the request's body is refused, at the
// very place the grant names; a grant for the body is asked for by name, is
// announced as data the API may keep, is never kept as a rule, and is
// resolved for the body alone.
#[test]
fn a_body_is_asked_for_by_name_and_a_header_grant_never_fills_one() {
    let data = seeded();
    let notices = Notices::default();
    let host = data.host(&notices);
    let ask = |request: Value| {
        let host = host.clone();
        thread::spawn(move || peer(&host, AGENT_KEY).call("request-grant", request))
    };
    let resolve = |grant: &Value, kind: &str, path: &str, method: &str| {
        peer(&host, SIDECAR_KEY).call(
            "resolve",
            json!({
                "grantId": grant,
                "ref": format!("rowel://default/{STRIPE}/apiKey"),
                "context": { "target": { kind: { "host": "api.stripe.com", "path": path, "method": method } } },
            }),
        )
    };

    let header = ask(header_request("balance"));
    let id = pending_id(&host);
    host.answer(AnswerRequest {
        id,
        ..AnswerRequest::default()
    })
    .unwrap();
    let header = header.join().unwrap().unwrap();
    let into_body = resolve(&header["grantId"], "body", "/v1/balance", "GET");
    assert_eq!(refused(into_body.unwrap_err()), Code::GrantDenied);
    let into_header = resolve(&header["grantId"], "http", "/v1/balance", "GET").unwrap();
    assert_eq!(into_header["value"], "sk_live_123456789");

    let mut body_request = header_request("exchange a token");
    body_request["targets"] = json!([{ "http": { "host": "api.stripe.com", "path": "/v1/tokens", "methods": ["POST"] } }]);
    body_request["modes"] = json!(["body"]);
    let body = ask(body_request);
    let id = pending_id(&host);
    let line = notices.lines().last().unwrap().clone();
    assert!(
        line.contains("in body mode at POST api.stripe.com/v1/tokens (in the request body: the API takes the value as data"),
        "{line}"
    );
    assert!(
        line.contains("[--run]") && !line.contains("--days"),
        "{line}"
    );
    assert!(host
        .answer(AnswerRequest {
            id: id.clone(),
            days: Some(7),
            ..AnswerRequest::default()
        })
        .unwrap_err()
        .contains("never kept as a rule"));
    host.answer(AnswerRequest {
        id,
        ..AnswerRequest::default()
    })
    .unwrap();
    let body = body.join().unwrap().unwrap();
    assert_eq!(body["state"], "active");
    let into_body = resolve(&body["grantId"], "body", "/v1/tokens", "POST").unwrap();
    assert_eq!(into_body["value"], "sk_live_123456789");
    let into_header = resolve(&body["grantId"], "http", "/v1/tokens", "POST");
    assert_eq!(refused(into_header.unwrap_err()), Code::GrantDenied);
    assert!(
        !data.rows().iter().any(|(event, _)| event == "rule_added"),
        "no rule was written"
    );
}

// `rowel approve --run` answers for the run the request named: the next
// request of that run is served under the same grant without an ask, and
// one of another run is asked again. An ask whose request named no run is
// not answered for one, and `--run` beside `--days` is no answer at all.
#[test]
fn approve_for_the_run_serves_that_run_and_asks_any_other() {
    let data = seeded();
    let notices = Notices::default();
    let host = data.host(&notices);
    let ask = |request: Value| {
        let host = host.clone();
        thread::spawn(move || peer(&host, AGENT_KEY).call("request-grant", request))
    };
    let asked = ask(header_request("deploy"));
    let id = pending_id(&host);
    assert!(matches!(
        host.pending()[0].kind,
        AskKind::Grant { run: true, .. }
    ));
    let line = notices.lines().last().unwrap().clone();
    assert!(line.contains("[--days N | --run]"), "{line}");
    assert_eq!(
        host.answer(AnswerRequest {
            id: id.clone(),
            run: true,
            days: Some(7),
            ..AnswerRequest::default()
        }),
        Err("--run or --days, not both".into())
    );
    host.answer(AnswerRequest {
        id,
        run: true,
        ..AnswerRequest::default()
    })
    .unwrap();
    let reply = asked.join().unwrap().unwrap();
    assert_eq!(reply["state"], "active");

    let mut agent = peer(&host, AGENT_KEY);
    let again = agent
        .call("request-grant", header_request("deploy again"))
        .unwrap();
    assert_eq!(again["grantId"], reply["grantId"], "the same run");
    assert!(host.pending().is_empty());

    let mut other_run = header_request("another run");
    other_run["runId"] = "run-9".into();
    let elsewhere = ask(other_run);
    let id = pending_id(&host);
    host.answer(AnswerRequest {
        id,
        deny: true,
        ..AnswerRequest::default()
    })
    .unwrap();
    assert_eq!(
        refused(elsewhere.join().unwrap().unwrap_err()),
        Code::GrantDenied
    );

    let mut no_run = header_request("no run");
    no_run.as_object_mut().unwrap().remove("runId");
    let nameless = ask(no_run);
    let id = pending_id(&host);
    assert!(matches!(
        host.pending()[0].kind,
        AskKind::Grant { run: false, .. }
    ));
    assert!(host
        .answer(AnswerRequest {
            id: id.clone(),
            run: true,
            ..AnswerRequest::default()
        })
        .unwrap_err()
        .contains("named no run"));
    host.answer(AnswerRequest {
        id,
        deny: true,
        ..AnswerRequest::default()
    })
    .unwrap();
    assert!(nameless.join().unwrap().is_err());
}

// A no is a refusal; an ask nobody answered is not, and the agent is told
// which it was.
#[test]
fn a_deny_is_refused_and_a_timed_out_ask_is_unanswered_each_with_its_reason() {
    let data = seeded();
    let host = data.host_with(
        &Notices::default(),
        Overrides {
            ask_timeout_ms: Some(300),
            idle_lock_ms: None,
        },
        None,
    );
    let asked = {
        let host = host.clone();
        thread::spawn(move || {
            let mut agent = peer(&host, AGENT_KEY);
            agent.call("request-grant", header_request("one"))
        })
    };
    let id = pending_id(&host);
    host.answer(AnswerRequest {
        id,
        deny: true,
        ..AnswerRequest::default()
    })
    .unwrap();
    assert_eq!(
        refused(asked.join().unwrap().unwrap_err()),
        Code::GrantDenied
    );
    assert_eq!(
        data.rows(),
        vec![
            ("requested".to_string(), None),
            row("denied", r#"{"reason":"user"}"#)
        ]
    );

    let mut agent = peer(&host, AGENT_KEY);
    let started = Instant::now();
    let outcome = agent.call("request-grant", header_request("two"));
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert_eq!(refused(outcome.unwrap_err()), Code::GrantUnanswered);
    assert_eq!(data.rows()[3], row("denied", r#"{"reason":"timeout"}"#));
    assert!(host.pending().is_empty(), "the slot is taken back");
}

#[test]
fn the_lockbox_flag_off_refuses_on_record_and_cuts_a_running_broker_off() {
    let data = seeded();
    data.set_agents(false);
    config_with(&data, vec![stripe_rule(AGENT_KEY, Approval::Auto)]);
    let host = data.host(&Notices::default());
    let mut agent = peer(&host, AGENT_KEY);
    let outcome = agent.call("request-grant", header_request("x"));
    assert_eq!(refused(outcome.unwrap_err()), Code::GrantDenied);
    assert_eq!(data.rows(), vec![row("denied", r#"{"reason":"lockbox"}"#)]);
    assert_eq!(
        refused(agent.call("list-visible", json!({})).unwrap_err()),
        Code::GrantDenied
    );

    // The registry's watcher looks at most once a second.
    thread::sleep(Duration::from_millis(1100));
    data.set_agents(true);
    host.refresh();
    let reply = agent.call("request-grant", header_request("y")).unwrap();
    assert_eq!(reply["state"], "active");

    thread::sleep(Duration::from_millis(1100));
    data.set_agents(false);
    host.refresh();
    let rows = data.rows();
    assert_eq!(
        rows.last().unwrap(),
        &row("revoked", r#"{"reason":"lockbox"}"#)
    );
    let status = agent
        .call("grant-status", json!({ "grantId": reply["grantId"] }))
        .unwrap();
    assert_eq!(status["state"], "revoked");
}

#[test]
fn an_env_request_for_a_card_is_a_step_up_and_a_wrong_password_leaves_it_waiting() {
    let data = seeded();
    let host = data.host(&Notices::default());
    let line = "stripe charge --card 'rowel://default/card-item/number'";
    let ask_for = |host: &HeadlessHost| {
        let host = host.clone();
        thread::spawn(move || {
            let mut sidecar = peer(&host, SIDECAR_KEY);
            sidecar.call("request-grant", env_request(&[CARD], line))
        })
    };
    let asked = ask_for(&host);
    let id = pending_id(&host);
    let AskKind::Grant { step_up, .. } = host.pending()[0].kind.clone() else {
        panic!("a grant ask")
    };
    assert!(step_up, "a card is stepped up whatever the rule says");

    // No password at all leaves the ask waiting.
    let error = host
        .answer(AnswerRequest {
            id: id.clone(),
            ..AnswerRequest::default()
        })
        .unwrap_err();
    assert!(error.contains("master password"), "{error}");
    assert_eq!(host.pending().len(), 1);

    // A wrong one refuses the yes, not the ask: the next try answers it.
    let error = host
        .answer(AnswerRequest {
            id: id.clone(),
            password: Some(Zeroizing::new("not it".into())),
            ..AnswerRequest::default()
        })
        .unwrap_err();
    assert!(error.contains("did not match"), "{error}");
    assert_eq!(host.pending().len(), 1);
    assert!(data.rows().is_empty(), "nothing was answered");

    host.answer(AnswerRequest {
        id,
        password: Some(Zeroizing::new(PASSWORD.into())),
        ..AnswerRequest::default()
    })
    .unwrap();
    let reply = asked.join().unwrap().unwrap();
    assert_eq!(reply["state"], "active");
    assert_eq!(reply["items"][0]["id"], CARD);
}

#[test]
fn a_seal_clears_the_grants_and_refuses_the_ask_up() {
    let data = seeded();
    config_with(&data, vec![stripe_rule(AGENT_KEY, Approval::Auto)]);
    let host = data.host(&Notices::default());
    let mut agent = peer(&host, AGENT_KEY);
    let granted = agent.call("request-grant", header_request("a")).unwrap();
    assert_eq!(granted["state"], "active");

    let asked = {
        let host = host.clone();
        thread::spawn(move || {
            let mut sidecar = peer(&host, SIDECAR_KEY);
            sidecar.call("request-grant", env_request(&[STRIPE], "stripe balance"))
        })
    };
    pending_id(&host);
    assert!(host.seal(Seal::Lock));
    assert_eq!(
        refused(asked.join().unwrap().unwrap_err()),
        Code::GrantDenied
    );
    assert!(host.pending().is_empty());
    assert!(!host.is_unlocked());
    assert!(!host.seal(Seal::Lock), "nothing left to seal");

    // Sealed, the broker serves nothing — and after the next unlock the
    // grant from before is gone.
    assert_eq!(
        refused(
            agent
                .call("grant-status", json!({ "grantId": granted["grantId"] }))
                .unwrap_err()
        ),
        Code::DatabaseNotOpened
    );
    host.unlock(data.open());
    assert_eq!(
        refused(
            agent
                .call("grant-status", json!({ "grantId": granted["grantId"] }))
                .unwrap_err()
        ),
        Code::GrantDenied
    );
}

#[test]
fn an_idle_lock_in_key_file_mode_is_lifted_by_the_next_request() {
    let data = seeded();
    config_with(&data, vec![stripe_rule(AGENT_KEY, Approval::Auto)]);
    let key_file = data.root.join("vault.key");
    unlock::write_key_file(&key_file, &data.open().key).unwrap();
    let host = data.host_with(
        &Notices::default(),
        Overrides {
            ask_timeout_ms: None,
            idle_lock_ms: Some(1),
        },
        Some(key_file),
    );
    thread::sleep(Duration::from_millis(5));
    assert!(host.tick(), "idle: sealed");
    assert!(!host.is_unlocked());
    let mut agent = peer(&host, AGENT_KEY);
    let reply = agent.call("request-grant", header_request("a")).unwrap();
    assert_eq!(reply["state"], "active");
    assert!(host.is_unlocked());
}

// Only the idle lock is lifted with no operator. In key-file mode a lock
// someone asked for — `rowel admin lock`, a client's `lock-database` —
// stays sealed whatever comes in next, and so does an idle seal such a lock
// landed on, before or after it; an operator's unlock opens it again.
#[test]
fn a_lock_someone_asked_for_is_not_lifted_by_the_next_request() {
    let data = seeded();
    config_with(&data, vec![stripe_rule(AGENT_KEY, Approval::Auto)]);
    let key_file = data.root.join("vault.key");
    unlock::write_key_file(&key_file, &data.open().key).unwrap();
    let host = data.host_with(&Notices::default(), Overrides::default(), Some(key_file));
    let listener = control::bind(&data.root).unwrap();
    let served = host.clone();
    thread::spawn(move || control::serve(listener, served));
    let mut agent = peer(&host, AGENT_KEY);
    let still_sealed = |agent: &mut Peer<Connection<HeadlessHost>>| {
        let refusal = agent
            .call("request-grant", header_request("a"))
            .unwrap_err();
        assert_eq!(refused(refusal), Code::DatabaseNotOpened);
        assert!(!host.is_unlocked());
    };

    control::Client::connect(&data.root)
        .unwrap()
        .lock()
        .unwrap();
    still_sealed(&mut agent);

    host.unlock(data.open());
    agent.call("lock-database", json!({})).unwrap();
    still_sealed(&mut agent);

    host.unlock(data.open());
    host.seal(Seal::Idle);
    host.seal(Seal::Lock);
    still_sealed(&mut agent);

    host.unlock(data.open());
    host.seal(Seal::Lock);
    host.seal(Seal::Idle);
    still_sealed(&mut agent);

    host.unlock(data.open());
    let reply = agent.call("request-grant", header_request("a")).unwrap();
    assert_eq!(reply["state"], "active", "the operator's unlock serves");
}

// In password mode the person at the terminal opens the lockbox after every
// seal, as at start: a `rowel admin lock` has the terminal asked for the
// password again, as the idle lock does, rather than leaving a broker that
// stays up sealed with no way back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_password_mode_the_terminal_is_asked_again_after_a_lock() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let data = seeded();
    let host = data.host(&Notices::default());
    let asked = Arc::new(AtomicUsize::new(0));
    let prompt: crate::PasswordPrompt = {
        let asked = asked.clone();
        Box::new(move || {
            asked.fetch_add(1, Ordering::SeqCst);
            Ok(Zeroizing::new(PASSWORD.to_string()))
        })
    };
    let waiting = {
        let (host, root) = (host.clone(), data.root.clone());
        tokio::spawn(async move {
            crate::run::until_stopped(&host, &root, workspace::PRIMARY_ID, Some(prompt)).await;
        })
    };

    assert!(host.seal(Seal::Lock));
    let deadline = Instant::now() + Duration::from_secs(20);
    while !host.is_unlocked() {
        assert!(Instant::now() < deadline, "the terminal was not asked");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    waiting.abort();
}

// --- the extension's side ------------------------------------------------------------

#[test]
fn the_extensions_fill_and_the_refusals_it_handles() {
    let data = seeded();
    let opened = data.open();
    testing::let_in(
        &opened,
        &[testing::client(
            "Chrome",
            "ext-key",
            ClientKind::Extension,
            "browser",
        )],
    );
    drop(opened);
    let host = data.host(&Notices::default());
    let mut extension = Extension::new();
    let mut connection = Connection::new(host.clone());
    extension.exchange(&mut connection);
    extension.send(
        &mut connection,
        "test-associate",
        json!({ "id": "Chrome", "key": "ext-key" }),
    );
    let logins = extension.send(
        &mut connection,
        "get-logins",
        json!({ "url": "https://github.com/login", "keys": [{ "id": "Chrome", "key": "ext-key" }] }),
    );
    assert_eq!(logins["entries"][0]["login"], "octocat");
    assert_eq!(logins["entries"][0]["password"], "hunter2");
    let generated = extension.send(&mut connection, "generate-password", json!({}));
    assert_eq!(
        rowel_broker::testing::error_code(&generated),
        Code::ActionCancelledOrDenied as u8
    );
    let hash = extension.send(&mut connection, "get-databasehash", json!({}));
    assert_eq!(hash["hash"].as_str().unwrap().len(), 64);
}

// A passkey registration stands on its `used` row: with the log refusing
// rows, the site is told `AuditUnavailable` and the login it would have gone
// on keeps no credential the site never received.
#[test]
fn a_passkey_whose_row_will_not_write_is_not_kept() {
    let data = seeded();
    let opened = data.open();
    testing::seed_login(
        &opened,
        "site",
        "Example",
        "https://example.com",
        "alice",
        "pw",
    );
    testing::let_in(
        &opened,
        &[testing::client(
            "Chrome",
            "ext-key",
            ClientKind::Extension,
            "browser",
        )],
    );
    let before = opened.store.get("site").unwrap().unwrap().payload;
    let entries = opened.store.list().unwrap().len();
    opened.store.refuse_audit_writes().unwrap();
    drop(opened);
    let host = data.host(&Notices::default());
    let registered = {
        let host = host.clone();
        thread::spawn(move || {
            let mut extension = Extension::new();
            let mut connection = Connection::new(host);
            extension.exchange(&mut connection);
            extension.send(
                &mut connection,
                "test-associate",
                json!({ "id": "Chrome", "key": "ext-key" }),
            );
            let options = json!({
                "challenge": "c2l4dGVlbi1ieXRlcy1jaGFsbGVuZ2U",
                "rp": { "id": "example.com", "name": "Example" },
                "user": { "id": "dXNlci1hbGljZQ", "name": "alice", "displayName": "Alice" },
                "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            });
            extension.send(
                &mut connection,
                "passkeys-register",
                json!({
                    "publicKey": options,
                    "origin": "https://example.com",
                    "keys": [{ "id": "Chrome", "key": "ext-key" }],
                }),
            )
        })
    };
    let id = pending_id(&host);
    assert!(matches!(host.pending()[0].kind, AskKind::Passkey { .. }));
    host.answer(AnswerRequest {
        id,
        ..AnswerRequest::default()
    })
    .unwrap();
    let reply = registered.join().unwrap();
    assert_eq!(reply["response"]["errorCode"], Code::AuditUnavailable as u8);
    let store = data.open().store;
    assert_eq!(store.get("site").unwrap().unwrap().payload, before);
    assert_eq!(
        store.list().unwrap().len(),
        entries,
        "nor on a login of its own"
    );
    assert!(data.rows().is_empty());
}

// Whether to offer a site's passkey, read off the lockbox itself: yes where a
// login holds one for the rpId, no elsewhere, and nothing on the log, since
// nothing was used.
#[test]
fn has_passkey_reads_the_lockbox_and_leaves_no_row() {
    let data = seeded();
    let opened = data.open();
    rowel_broker::testing::seed(
        &opened.store,
        &opened.cipher,
        &rowel_core::models::Entry {
            id: "site".into(),
            kind: "login".into(),
            title: "Example".into(),
            website: Some("https://example.com".into()),
            passkeys: Some(vec![rowel_core::models::Passkey {
                credential_id: "Y3JlZC0x".into(),
                rp_id: "example.com".into(),
                rp_name: None,
                user_handle: "YWxpY2U".into(),
                user_name: "alice".into(),
                user_display_name: String::new(),
                private_key: String::new(),
                counter: 0,
                created_at: None,
            }]),
            ..Default::default()
        },
    );
    testing::let_in(
        &opened,
        &[testing::client(
            "Chrome",
            "ext-key",
            ClientKind::Extension,
            "browser",
        )],
    );
    drop(opened);
    let host = data.host(&Notices::default());
    let mut extension = Extension::new();
    let mut connection = Connection::new(host);
    extension.exchange(&mut connection);
    let mut ask = |origin: &str, rp_id: &str| {
        extension.send(
            &mut connection,
            "has-passkey",
            json!({ "origin": origin, "rpId": rp_id, "keys": [{ "id": "Chrome", "key": "ext-key" }] }),
        )["hasPasskey"]
            .clone()
    };
    assert_eq!(ask("https://login.example.com", "example.com"), true);
    assert_eq!(ask("https://github.com", "github.com"), false);
    assert!(data.rows().is_empty());
}

// --- the control socket -----------------------------------------------------------------

#[test]
fn the_control_socket_lists_and_answers_asks_and_seals() {
    let data = seeded();
    let host = data.host(&Notices::default());
    let listener = control::bind(&data.root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(data.root.join(control::SOCKET_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let served = host.clone();
    thread::spawn(move || control::serve(listener, served));

    let mut client = control::Client::connect(&data.root).unwrap();
    assert!(client.pending().unwrap().is_empty());
    let status = client.status().unwrap();
    assert!(status.unlocked);
    assert_eq!(status.lockbox, "default");

    let asked = {
        let host = host.clone();
        thread::spawn(move || {
            let mut agent = peer(&host, AGENT_KEY);
            agent.call("request-grant", header_request("via control"))
        })
    };
    let id = pending_id(&host);
    let pending = client.pending().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, id);
    client
        .answer(AnswerRequest {
            id: id.clone(),
            days: Some(7),
            ..AnswerRequest::default()
        })
        .unwrap();
    let reply = asked.join().unwrap().unwrap();
    assert_eq!(reply["state"], "active");
    assert_eq!(
        events(&data.rows()),
        ["requested", "rule_added", "granted"],
        "for 7 days wrote a standing rule"
    );
    let error = client
        .answer(AnswerRequest {
            id,
            ..AnswerRequest::default()
        })
        .unwrap_err();
    assert!(error.to_string().contains("no ask"), "{error}");

    client.lock().unwrap();
    assert!(!host.is_unlocked());
    assert!(!client.status().unwrap().unlocked);
}

// --- the WebSocket ------------------------------------------------------------------

/// One frame out over the WebSocket, and the next binary message in.
fn roundtrip<S: std::io::Read + std::io::Write>(
    socket: &mut tungstenite::WebSocket<S>,
    request: &Value,
) -> Value {
    socket
        .send(tungstenite::Message::binary(
            serde_json::to_vec(request).unwrap(),
        ))
        .unwrap();
    loop {
        if let tungstenite::Message::Binary(body) = socket.read().unwrap() {
            return serde_json::from_slice(&body).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_websocket_carries_frames_and_pushed_signals() {
    let data = seeded();
    let host = data.host(&Notices::default());
    let listener = listen::bind_ws("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(listen::serve_ws(listener, None, host.clone()));

    let sealed = host.clone();
    tokio::task::spawn_blocking(move || {
        let (mut socket, _) = tungstenite::connect(format!("ws://{address}/")).unwrap();
        let mut channel = Channel::new();
        let (request, nonce) = channel.exchange_request("rowel-mcp");
        let reply = roundtrip(&mut socket, &request);
        channel.accept_exchange(&nonce, &reply).unwrap();
        let (request, nonce) = channel
            .seal("rowel-mcp", "get-databasehash", json!({}))
            .unwrap();
        let reply = roundtrip(&mut socket, &request);
        let opened = channel.open("get-databasehash", &nonce, &reply).unwrap();
        assert_eq!(opened["hash"].as_str().unwrap().len(), 64);
        // A text message is not a frame of ours and is ignored, not answered.
        socket.send(tungstenite::Message::text("hello")).unwrap();
        // A clear, unsolicited signal reaches the connection as a binary
        // message of its own.
        sealed.seal(Seal::Lock);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < deadline, "no signal arrived");
            if let tungstenite::Message::Binary(body) = socket.read().unwrap() {
                assert_eq!(&body[..], rowel_broker::hub::LOCKED);
                break;
            }
        }
        let _ = socket.close(None);
    })
    .await
    .unwrap();
}

/// A self-signed certificate for `localhost` and its Ed25519 key, for
/// `listen.tls`.
const LOCALHOST_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBHTCB0KADAgECAhQJQhg8jmdfB+50bGc8l80ed77PEjAFBgMrZXAwITEfMB0G
A1UEAwwWcmNnZW4gc2VsZiBzaWduZWQgY2VydDAgFw03NTAxMDEwMDAwMDBaGA80
MDk2MDEwMTAwMDAwMFowITEfMB0GA1UEAwwWcmNnZW4gc2VsZiBzaWduZWQgY2Vy
dDAqMAUGAytlcAMhAK7Nqnve7SE2bw3+1qf9uWgua2uKn5JM8S8+ZymynV+6oxgw
FjAUBgNVHREEDTALgglsb2NhbGhvc3QwBQYDK2VwA0EASO4ai6LBZX24Actm3n2n
Ep9fhGRLymRfL8r4wJVMTrMOv6EttUPAtn4ygjVxVaMCOC8dlcnnin+TGPYwBiJK
Cg==
-----END CERTIFICATE-----
";
const LOCALHOST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MFECAQEwBQYDK2VwBCIEIEnr/4mcc/g+8r8QUwegvqACc0m+qXloCbOSarkmPQrl
gSEArs2qe97tITZvDf7Wp/25aC5ra4qfkkzxLz5nKbKdX7o=
-----END PRIVATE KEY-----
";

/// Over `wss://` the key exchange is the hybrid X25519MLKEM768 for a client
/// on the same provider, as the CLI's is, and X25519 for one that offers
/// nothing else (an older CLI); frames cross either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_websocket_over_tls_prefers_the_hybrid_key_exchange() {
    let data = seeded();
    let host = data.host(&Notices::default());
    let tls = config::Tls {
        cert: data.root.join("cert.pem"),
        key: data.root.join("key.pem"),
    };
    std::fs::write(&tls.cert, LOCALHOST_CERT).unwrap();
    std::fs::write(&tls.key, LOCALHOST_KEY).unwrap();
    let acceptor = listen::tls_acceptor(&tls).unwrap();
    let listener = listen::bind_ws("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(listen::serve_ws(listener, Some(acceptor), host.clone()));

    tokio::task::spawn_blocking(move || {
        let default = CryptoProvider::get_default().unwrap().clone();
        let classical = Arc::new(CryptoProvider {
            kx_groups: vec![kx_group::X25519],
            ..(*default).clone()
        });
        for (provider, group) in [
            (default, NamedGroup::X25519MLKEM768),
            (classical, NamedGroup::X25519),
        ] {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(CertificateDer::from_pem_slice(LOCALHOST_CERT.as_bytes()).unwrap())
                .unwrap();
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let name = ServerName::try_from("localhost").unwrap();
            let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
            let stream = rustls::StreamOwned::new(conn, TcpStream::connect(address).unwrap());
            let url = format!("wss://localhost:{}/", address.port());
            let (mut socket, _) = tungstenite::client(url, stream).unwrap();
            let mut channel = Channel::new();
            let (request, nonce) = channel.exchange_request("rowel-mcp");
            let reply = roundtrip(&mut socket, &request);
            channel.accept_exchange(&nonce, &reply).unwrap();
            let negotiated = socket.get_ref().conn.negotiated_key_exchange_group();
            assert_eq!(negotiated.unwrap().name(), group);
            let _ = socket.close(None);
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_websocket_turns_connections_past_the_ceiling_away() {
    let data = seeded();
    let host = data.host(&Notices::default());
    let listener = listen::bind_ws("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(listen::serve_ws_limited(listener, None, host.clone(), 1));

    tokio::task::spawn_blocking(move || {
        let url = format!("ws://{address}/");
        let (mut first, _) = tungstenite::connect(&url).unwrap();
        // The one slot is taken: the next handshake is closed before it
        // completes, and the broker is otherwise unaffected.
        assert!(
            tungstenite::connect(&url).is_err(),
            "a connection past the ceiling was accepted"
        );
        let mut channel = Channel::new();
        let (request, nonce) = channel.exchange_request("rowel-mcp");
        let reply = roundtrip(&mut first, &request);
        channel.accept_exchange(&nonce, &reply).unwrap();
        // Closing the first frees its slot; the release follows the close by
        // the time the connection task notices it.
        let _ = first.close(None);
        drop(first);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match tungstenite::connect(&url) {
                Ok((mut third, _)) => {
                    let _ = third.close(None);
                    break;
                }
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                Err(e) => panic!("the slot was not released: {e}"),
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_up_connection_keeps_its_slot_until_its_ask_is_answered() {
    let data = seeded();
    let host = data.host(&Notices::default());
    let listener = listen::bind_ws("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(listen::serve_ws_limited(listener, None, host.clone(), 1));

    let asked = host.clone();
    tokio::task::spawn_blocking(move || {
        let url = format!("ws://{address}/");
        // The agent is let in, asks for a grant no rule covers, and hangs up
        // while the ask waits.
        let (mut socket, _) = tungstenite::connect(&url).unwrap();
        let mut channel = Channel::new();
        let (request, nonce) = channel.exchange_request("rowel-mcp");
        let reply = roundtrip(&mut socket, &request);
        channel.accept_exchange(&nonce, &reply).unwrap();
        let (request, nonce) = channel
            .seal(
                "rowel-mcp",
                "test-associate",
                json!({ "id": "Claude Code", "key": AGENT_KEY }),
            )
            .unwrap();
        let reply = roundtrip(&mut socket, &request);
        channel.open("test-associate", &nonce, &reply).unwrap();
        let (request, _) = channel
            .seal("rowel-mcp", "request-grant", header_request("then hang up"))
            .unwrap();
        socket
            .send(tungstenite::Message::binary(
                serde_json::to_vec(&request).unwrap(),
            ))
            .unwrap();
        let id = pending_id(&asked);
        drop(socket);

        // The socket is gone, the thread is not: the one slot stays taken
        // for as long as the ask does, so hanging up buys nothing.
        thread::sleep(Duration::from_millis(200));
        assert!(
            tungstenite::connect(&url).is_err(),
            "a hung-up connection released its slot while its ask waited"
        );
        asked
            .answer(AnswerRequest {
                id,
                deny: true,
                ..AnswerRequest::default()
            })
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match tungstenite::connect(&url) {
                Ok((mut next, _)) => {
                    let _ = next.close(None);
                    break;
                }
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                Err(e) => panic!("the slot was not released once the ask was answered: {e}"),
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_websocket_message_over_the_frame_cap_ends_the_connection() {
    let data = seeded();
    let host = data.host(&Notices::default());
    let listener = listen::bind_ws("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(listen::serve_ws(listener, None, host.clone()));

    tokio::task::spawn_blocking(move || {
        let (mut socket, _) = tungstenite::connect(format!("ws://{address}/")).unwrap();
        let too_big = vec![b'x'; rowel_broker::frame::MAX_FRAME + 1];
        // The broker refuses the message on its header, never buffering it
        // whole, and closes; the client's send breaks on the closed socket,
        // or its next read sees the close. Neither way is there a reply.
        if socket.send(tungstenite::Message::binary(too_big)).is_err() {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < deadline, "the connection stayed open");
            match socket.read() {
                Ok(tungstenite::Message::Close(_)) | Err(_) => break,
                Ok(tungstenite::Message::Binary(_)) => panic!("an oversized message was answered"),
                Ok(_) => {}
            }
        }
    })
    .await
    .unwrap();
}

#[test]
fn a_config_file_is_read_strictly_and_reloaded_on_change() {
    let data = DataDir::new();
    let path = config::path_in(&data.root);
    assert_eq!(Config::load(&path).unwrap(), Config::default());
    std::fs::write(
        &path,
        r#"{ "rules": [], "askTimeoutMs": 5000, "bogus": 1 }"#,
    )
    .unwrap();
    assert!(Config::load(&path).is_err(), "an unknown key is a mistake");
    std::fs::write(
        &path,
        r#"{ "rules": [], "askTimeoutMs": 5000, "idleLockMs": 60000, "listen": { "socket": false, "ws": "127.0.0.1:7401", "tls": null } }"#,
    )
    .unwrap();
    let loaded = Config::load(&path).unwrap();
    assert_eq!(loaded.ask_timeout_ms, 5000);
    assert_eq!(loaded.idle_lock_ms, Some(60_000));
    assert!(!loaded.listen.socket);
    assert_eq!(loaded.listen.ws.as_deref(), Some("127.0.0.1:7401"));

    let config = Config {
        rules: vec![stripe_rule("someone", Approval::Ask)],
        ..Config::default()
    };
    config.save(&path).unwrap();
    let rules = Config::load(&path).unwrap().rules;
    assert_eq!(
        rules[0].created_by,
        rowel_broker::grant::CreatedBy::Admin("config".into()),
        "the operator's, whatever the file said"
    );
}

#[test]
fn an_answer_of_the_wrong_kind_does_not_land() {
    let approvals = crate::approvals::Approvals::new(std::sync::Arc::new(|_| {}));
    let ticket = approvals.enqueue(
        AskKind::Passkey {
            origin: "https://example.test".into(),
            client_name: "Chrome".into(),
            ceremony: "sign in".into(),
            accounts: vec!["alice".into()],
        },
        Duration::from_secs(5),
    );
    let id = ticket.id().to_string();
    assert_eq!(
        approvals.answer(&id, Answer::Grant(None)),
        Err(crate::approvals::AnswerError::WrongKind)
    );
    approvals.answer(&id, Answer::Account(Some(0))).unwrap();
    assert_eq!(ticket.wait(), Some(Answer::Account(Some(0))));
    assert_eq!(
        approvals.answer(&id, Answer::Account(None)),
        Err(crate::approvals::AnswerError::NotFound)
    );
}

// --- a key already let in, and a request withdrawn ----------------------------------

// A client that holds a key the lockbox already lets in — under a name its
// record no longer has, say another lockbox's — is let in with nobody asked
// and told the name this lockbox knows it by.
#[test]
fn a_key_the_lockbox_lets_in_is_let_in_again_without_an_ask() {
    let data = seeded();
    let notices = Notices::default();
    let host = data.host(&notices);
    let mut peer = Peer::connect(Connection::new(host.clone()), "rowel-mcp").unwrap();
    let stale = peer.call(
        "test-associate",
        json!({ "id": "Claude (work)", "key": AGENT_KEY }),
    );
    assert_eq!(refused(stale.unwrap_err()), Code::AssociationFailed);
    let hello = json!({ "kind": "agent", "platform": "claude-code" });
    let reply = peer
        .call(
            "associate",
            json!({ "key": peer.public_key(), "idKey": AGENT_KEY, "hello": hello }),
        )
        .unwrap();
    assert_eq!(reply["id"], "Claude Code");
    assert!(
        host.pending().is_empty() && notices.lines().is_empty(),
        "nobody was asked"
    );
    assert!(data.rows().is_empty(), "nothing new to record");
    peer.call("list-visible", json!({})).unwrap();
}

// --- a key that is proved ------------------------------------------------------------

/// `message` with `identity` under `field`, its proof for `peer`'s session,
/// and the proof that the sender knows the pre-proof key `legacy`.
fn proving(
    peer: &mut Peer<Connection<HeadlessHost>>,
    identity: &Identity,
    legacy: Option<&str>,
    mut message: Value,
    field: &str,
) -> Value {
    message[field] = identity.public_key().into();
    message["keyProof"] = peer.key_proof(identity).unwrap().into();
    if let Some(legacy) = legacy {
        message["legacyProof"] = peer.legacy_proof(legacy, identity).unwrap().into();
    }
    message
}

/// A connection let in as the client the lockbox knows by the pre-proof
/// `key`, as the command line's first run after the upgrade does.
fn bound(
    host: &HeadlessHost,
    name: &str,
    key: &str,
    identity: &Identity,
) -> Peer<Connection<HeadlessHost>> {
    let mut peer = Peer::connect(Connection::new(host.clone()), "rowel-mcp").unwrap();
    let message = proving(&mut peer, identity, Some(key), json!({ "id": name }), "key");
    peer.call("test-associate", message).unwrap();
    peer
}

#[test]
fn clients_from_before_are_bound_in_the_lockbox_and_keep_their_rules() {
    let data = seeded_before_proofs();
    let (agent_pair, sidecar_pair) = (Identity::generate(), Identity::generate());
    // The sidecar's new key is the operator's to list: binding its record
    // to the pair does not make it one that is given values.
    Config {
        rules: vec![stripe_rule(AGENT_KEY, Approval::Auto)],
        sidecars: vec![sidecar_pair.public_key()],
        ..Config::default()
    }
    .save(&config::path_in(&data.root))
    .unwrap();
    let notices = Notices::default();
    let host = data.host(&notices);

    let mut agent = bound(&host, "Claude Code", AGENT_KEY, &agent_pair);
    let reply = agent
        .call("request-grant", header_request("check the balance"))
        .unwrap();
    assert_eq!(reply["state"], "active", "the rule names the key it had");
    let (mut sidecar, let_in) = asked_as_sidecar(&host, &sidecar_pair, Some(SIDECAR_KEY));
    assert_eq!(let_in.unwrap()["clientId"], SIDECAR_KEY);
    let resolve = json!({
        "grantId": reply["grantId"],
        "ref": format!("rowel://default/{STRIPE}/apiKey"),
        "context": { "target": { "http": { "host": "api.stripe.com", "path": "/v1/balance", "method": "GET" } } },
    });
    let value = sidecar.call("resolve", resolve.clone()).unwrap();
    assert_eq!(value["value"], "sk_live_123456789");
    assert!(
        host.pending().is_empty() && notices.lines().is_empty(),
        "nobody was asked"
    );

    let logged: Vec<_> = data
        .rows()
        .into_iter()
        .filter(|(event, _)| event == "associated")
        .collect();
    let saying = |word: &str| {
        let says = |(_, detail): &&(String, Option<String>)| {
            detail.as_deref().is_some_and(|d| d.contains(word))
        };
        logged.iter().filter(says).count()
    };
    assert_eq!(saying("bound"), 2, "each binding is on the log");
    assert_eq!(saying("enrolled"), 1, "and the sidecar's enrolment");
    assert_eq!(logged.len(), 3);

    let stored = rowel_broker::lockbox::clients_in(&data.open().store);
    assert_eq!(stored.len(), 2, "no record was added");
    for (key, pair) in [(AGENT_KEY, &agent_pair), (SIDECAR_KEY, &sidecar_pair)] {
        let client = stored.iter().find(|c| c.key == key).unwrap();
        assert_eq!(client.auth_key, Some(pair.public_key()));
    }

    let mut stranger = Peer::connect(Connection::new(host.clone()), "rowel-mcp").unwrap();
    for key in [SIDECAR_KEY.to_string(), sidecar_pair.public_key()] {
        let presented = stranger.call("test-associate", json!({ "id": "Rowel CLI", "key": key }));
        assert_eq!(refused(presented.unwrap_err()), Code::AssociationFailed);
        let mut beside = resolve.clone();
        beside["keys"] = json!([{ "id": "Rowel CLI", "key": key }]);
        let resolved = stranger.call("resolve", beside);
        assert_eq!(refused(resolved.unwrap_err()), Code::AssociationFailed);
        let asked = stranger.call(
            "associate",
            json!({
                "key": stranger.public_key(),
                "idKey": key,
                "hello": { "kind": "sidecar", "platform": "cli" },
            }),
        );
        assert_eq!(refused(asked.unwrap_err()), Code::AssociationFailed);
    }
    assert!(host.pending().is_empty(), "nobody was asked");

    // It binds once.
    let another = Identity::generate();
    let message = proving(
        &mut stranger,
        &another,
        Some(SIDECAR_KEY),
        json!({ "id": "Rowel CLI" }),
        "key",
    );
    let again = stranger.call("test-associate", message);
    assert_eq!(refused(again.unwrap_err()), Code::AssociationFailed);

    let mut later = Peer::connect(Connection::new(host.clone()), "rowel-mcp").unwrap();
    let message = proving(
        &mut later,
        &sidecar_pair,
        None,
        json!({ "id": "Rowel CLI" }),
        "key",
    );
    later.call("test-associate", message).unwrap();
    later.call("resolve", resolve).unwrap();
}

#[test]
fn an_association_that_proves_its_key_is_stored_as_proving() {
    let data = seeded();
    let notices = Notices::default();
    let host = data.host(&notices);
    let pair = Identity::generate();
    let key = pair.public_key();
    let asked = {
        let (host, pair) = (host.clone(), Identity::from_secret(&pair.secret()).unwrap());
        thread::spawn(move || {
            let mut peer = Peer::connect(Connection::new(host), "rowel-mcp").unwrap();
            let hello = json!({ "kind": "agent", "platform": "codex" });
            let message = json!({ "key": peer.public_key(), "hello": hello });
            let message = proving(&mut peer, &pair, None, message, "idKey");
            peer.call("associate", message)
        })
    };
    let id = pending_id(&host);
    host.answer(AnswerRequest {
        id,
        ..AnswerRequest::default()
    })
    .unwrap();
    let reply = asked.join().unwrap().unwrap();
    assert_eq!(reply["clientId"], key.as_str());

    let stored = rowel_broker::lockbox::clients_in(&data.open().store);
    let client = stored.iter().find(|c| c.key == key).unwrap();
    assert_eq!(client.auth_key.as_deref(), Some(key.as_str()));
    assert_eq!(client.kind, ClientKind::Agent);

    let mut stranger = Peer::connect(Connection::new(host.clone()), "rowel-mcp").unwrap();
    let presented = stranger.call("test-associate", json!({ "id": reply["id"], "key": key }));
    assert_eq!(refused(presented.unwrap_err()), Code::AssociationFailed);
    let mut later = Peer::connect(Connection::new(host), "rowel-mcp").unwrap();
    let proved = proving(&mut later, &pair, None, json!({ "id": reply["id"] }), "key");
    later.call("test-associate", proved).unwrap();
    later.call("list-visible", json!({})).unwrap();
}

fn sidecars_listed(data: &DataDir, keys: &[&str]) {
    Config {
        sidecars: keys.iter().map(|key| key.to_string()).collect(),
        ..Config::default()
    }
    .save(&config::path_in(&data.root))
    .unwrap();
}

type Reply = Result<serde_json::Map<String, Value>, PeerError>;

/// `associate` as a sidecar proving `pair`, and what came of it.
fn asked_as_sidecar(
    host: &HeadlessHost,
    pair: &Identity,
    legacy: Option<&str>,
) -> (Peer<Connection<HeadlessHost>>, Reply) {
    let mut peer = Peer::connect(Connection::new(host.clone()), "rowel-mcp").unwrap();
    let hello = json!({ "kind": "sidecar", "platform": "cli" });
    let message = json!({ "key": peer.public_key(), "hello": hello });
    let message = proving(&mut peer, pair, legacy, message, "idKey");
    let reply = peer.call("associate", message);
    (peer, reply)
}

fn stripe_resolve(grant_id: &str) -> Value {
    json!({
        "grantId": grant_id,
        "ref": format!("rowel://{}/{STRIPE}/apiKey", workspace::PRIMARY_ID),
        "context": { "target": { "http": {
            "host": "api.stripe.com", "path": "/v1/balance", "method": "GET"
        } } },
    })
}

// H-3: a sidecar is handed values, so no answer to an ask makes one. The
// operator names the keys that are sidecars, and one of those is let in with
// nobody asked.
#[test]
fn a_sidecar_is_let_in_by_the_operators_list_and_never_by_an_ask() {
    let data = seeded();
    let (listed, unlisted) = (Identity::generate(), Identity::generate());
    sidecars_listed(&data, &[&listed.public_key()]);
    let host = data.host(&Notices::default());

    let (mut stranger, refusal) = asked_as_sidecar(&host, &unlisted, None);
    assert_eq!(refused(refusal.unwrap_err()), Code::AssociationFailed);
    assert!(host.pending().is_empty(), "nobody is asked to let it in");
    let reply = stranger.call("list-visible", json!({}));
    assert_eq!(refused(reply.unwrap_err()), Code::AssociationFailed);

    let (mut sidecar, reply) = asked_as_sidecar(&host, &listed, None);
    assert_eq!(reply.unwrap()["id"], "Rowel CLI");
    assert!(host.pending().is_empty());
    let stored = rowel_broker::lockbox::clients_in(&data.open().store);
    let client = stored.iter().find(|c| c.key == listed.public_key());
    assert!(client.is_some_and(|c| c.resolves()), "{stored:?}");
    sidecar.call("list-visible", json!({})).unwrap();
    assert!(
        data.rows()
            .iter()
            .any(|(event, detail)| event == "associated"
                && detail.as_deref().is_some_and(|d| d.contains("enrolled"))),
        "the enrolment is on the log"
    );
}

// A sidecar somebody let in at an ask, before the list: it resolves nothing
// under a grant it holds, and asking again does not change that. Once the
// operator lists the key it proves it is the record it was, with the rule
// that names it.
#[test]
fn a_sidecar_from_an_ask_resolves_nothing_until_its_key_is_listed() {
    let data = seeded_before_proofs();
    let rule = stripe_rule(SIDECAR_KEY, Approval::Auto);
    config_with(&data, vec![rule.clone()]);
    let pair = Identity::generate();
    {
        let host = data.host(&Notices::default());
        // As it was let in: its key beside the request is all it shows.
        let shown = json!([{ "id": "Rowel CLI", "key": SIDECAR_KEY }]);
        let mut bearer = Peer::connect(Connection::new(host.clone()), "rowel-mcp").unwrap();
        let mut request = header_request("balance");
        request["keys"] = shown.clone();
        let grant = bearer.call("request-grant", request).unwrap();
        let mut resolve = stripe_resolve(grant["grantId"].as_str().unwrap());
        resolve["keys"] = shown;
        let reply = bearer.call("resolve", resolve);
        assert_eq!(refused(reply.unwrap_err()), Code::NotPermittedForKind);

        let (_, refusal) = asked_as_sidecar(&host, &pair, Some(SIDECAR_KEY));
        assert_eq!(refused(refusal.unwrap_err()), Code::AssociationFailed);
        assert!(host.pending().is_empty());
        host.seal(Seal::Lock);
    }

    Config {
        rules: vec![rule],
        sidecars: vec![pair.public_key()],
        ..Config::default()
    }
    .save(&config::path_in(&data.root))
    .unwrap();
    let host = data.host(&Notices::default());
    let (mut sidecar, reply) = asked_as_sidecar(&host, &pair, Some(SIDECAR_KEY));
    assert_eq!(reply.unwrap()["clientId"], SIDECAR_KEY, "the record it had");
    let grant = sidecar
        .call("request-grant", header_request("balance"))
        .unwrap();
    assert_eq!(grant["state"], "active", "its rule still names it");
    let resolve = stripe_resolve(grant["grantId"].as_str().unwrap());
    let value = sidecar.call("resolve", resolve).unwrap();
    assert_eq!(value["value"], "sk_live_123456789");
}

// The agent stops waiting and withdraws its run's request from a second
// connection: the ask leaves the queue, the request waiting on it hears
// nobody answered — on record as withdrawn — and another run's withdrawal
// takes down nothing.
#[test]
fn a_withdrawn_request_leaves_the_queue_and_is_unanswered() {
    let data = seeded();
    let host = data.host(&Notices::default());
    let asked = {
        let host = host.clone();
        thread::spawn(move || {
            let mut agent = peer(&host, AGENT_KEY);
            agent.call("request-grant", header_request("balance"))
        })
    };
    pending_id(&host);
    let mut other = peer(&host, AGENT_KEY);
    other
        .call("withdraw-request", json!({ "runId": "run-2" }))
        .unwrap();
    assert_eq!(host.pending().len(), 1, "another run's withdrawal");
    other
        .call("withdraw-request", json!({ "runId": "run-1" }))
        .unwrap();
    assert_eq!(
        refused(asked.join().unwrap().unwrap_err()),
        Code::GrantUnanswered
    );
    assert!(host.pending().is_empty());
    assert_eq!(
        data.rows(),
        vec![
            ("requested".to_string(), None),
            row("denied", r#"{"reason":"withdrawn"}"#)
        ]
    );
}
