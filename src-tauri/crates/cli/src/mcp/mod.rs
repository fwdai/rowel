//! The MCP server over stdio: JSON-RPC 2.0, one message per line, the way
//! Claude Code, Codex and Cursor launch a local tool server. It knows the
//! handshake, `ping`, the tool list, `tools/call` and the cancellation of a
//! call; everything a tool does goes through [`Broker`], so `serve` runs the
//! same against the app's socket and against the broker's scripted host in
//! a test. The server is an agent under the key of the platform that
//! launched it, so by construction nothing it serves can resolve a value.
//! Nothing is written to stdout but replies, one whole line at a time: a
//! word of logging there would corrupt the stream.
//!
//! A tool call can wait a long while on a person — the app's dialog — so
//! the calls run one after another on a thread of their own, and the reading
//! thread answers everything else at once: the handshake, `ping` and the
//! tool list are never queued behind a dialog. A cancelled call is answered
//! with nothing, as the protocol asks; if it is waiting on the app, the app
//! is asked to withdraw its ask from a connection of the server's own
//! (`agent::Withdraw`), so no dialog stays up for nobody. Each call has
//! [`CALL_BUDGET`] from the moment it is read: past it a busy slot is asked
//! no more, a dialog still up is withdrawn the same way, and the agent is
//! told how things stand rather than hearing its client's timeout. A call
//! still waiting its turn then is answered by a third thread ([`lapse`]), so
//! the server runs on three threads and one more while a call is made,
//! however many calls are queued.

pub mod rpc;
pub mod tools;

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use self::rpc::{Request, METHOD_NOT_FOUND};
use crate::agent::{self, Agent, Broker, Budget, Withdraw};
use crate::keys::{self, Keys, Role};
use crate::transport;

/// The protocol revisions this server speaks; a client's is echoed when it is
/// one of them, else the newest is offered.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// How long a tool call may keep the agent waiting before it is answered
/// with how things stand. Under the shortest default the documented clients
/// give a call — Codex's `tool_timeout_sec` and Cursor's command-line agent,
/// sixty seconds; Claude Code's is hours — with room for the call's own
/// round trips, so the agent hears an answer rather than its client giving
/// up. The association an agent's first call may start is the app's to time
/// and is not cut short (the tool descriptions say so).
pub const CALL_BUDGET: Duration = Duration::from_secs(50);

/// How often a call that nobody waits on any more is withdrawn again while
/// it goes on: a request still on its way may put an ask up after the first
/// withdrawal found none.
const WITHDRAW_AGAIN: Duration = Duration::from_secs(1);

/// Serve stdin to stdout as an agent from `platform`, named `name` until the
/// app's dialog names it, until stdin closes. Without `--platform` the
/// platform is `$ROWEL_PLATFORM`, else what the client calls itself in
/// `initialize`, else the environment's markers (`agent::mcp_platform`);
/// the agent, and its key, are made at the first tool call, once that is
/// known.
pub fn run(platform: Option<String>, name: Option<String>) -> i32 {
    if keys::path_for(Role::Agent).is_none() {
        eprintln!("rowel-cli: no config directory for this user");
        return 1;
    }
    let agent_for = move |client: Option<&str>| {
        let platform = platform.unwrap_or_else(|| agent::mcp_platform(client));
        let name = name.unwrap_or_else(|| agent::label(&platform).to_string());
        let keys = Keys::for_agent(&platform).expect("the config directory was there at start");
        Agent::new(Box::new(transport::connect), keys, platform, name)
    };
    match serve(io::stdin().lock(), io::stdout(), agent_for) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("rowel-cli: {error}");
            1
        }
    }
}

/// Answer every line of `reader` on `writer` until it ends, as the agent
/// `agent_for` makes from the client's name for itself (`clientInfo.name`,
/// when it gave one) at the first tool call. Only an I/O failure on either
/// side ends it early; a line that is not a request is answered with the
/// protocol's error and the next one read. Once `reader` ends, the calls
/// already read are finished before this returns.
pub fn serve<B: Broker + Send>(
    reader: impl BufRead,
    writer: impl Write + Send,
    agent_for: impl FnOnce(Option<&str>) -> B + Send,
) -> io::Result<()> {
    serve_within(reader, writer, agent_for, CALL_BUDGET)
}

/// A tool call read and not yet answered.
struct Queued {
    id: Value,
    params: Value,
    budget: Arc<Budget>,
}

/// A queued call as the thread that times the queue knows it.
type Waiting = (Value, Arc<Budget>);

/// [`serve`], with `budget` for each call.
fn serve_within<B: Broker + Send>(
    reader: impl BufRead,
    writer: impl Write + Send,
    agent_for: impl FnOnce(Option<&str>) -> B + Send,
    budget: Duration,
) -> io::Result<()> {
    let out = Output::new(writer);
    // The calls read and not yet answered, by id, for a cancellation to find.
    let calls: Mutex<HashMap<String, Arc<Budget>>> = Mutex::new(HashMap::new());
    let client: Mutex<Option<String>> = Mutex::new(None);
    let (queue, queued) = mpsc::channel::<Queued>();
    let (wait, waiting) = mpsc::channel::<Waiting>();
    // The senders go when `read` returns: the worker finishes what was read
    // and stops, the queue's timer sees the last call begun or out of time,
    // and the scope waits for both.
    let reading = {
        let (out, calls, client) = (&out, &calls, &client);
        thread::scope(|scope| {
            scope.spawn(move || work(queued, out, calls, client, agent_for));
            scope.spawn(move || lapse(waiting, out));
            read(reader, out, calls, client, (queue, wait), budget)
        })
    };
    reading.and(out.result())
}

/// The reading side: every line, answered at once or queued for the worker.
/// A queued call is also handed to the queue's timer, which answers it
/// should its time run out before the worker takes it up ([`lapse`]): a call
/// is answered within its budget whatever the calls before it are doing.
fn read(
    reader: impl BufRead,
    out: &Output<impl Write>,
    calls: &Mutex<HashMap<String, Arc<Budget>>>,
    client: &Mutex<Option<String>>,
    (queue, wait): (mpsc::Sender<Queued>, mpsc::Sender<Waiting>),
    budget: Duration,
) -> io::Result<()> {
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Request { id, method, params } = match rpc::parse(&line) {
            Ok(request) => request,
            Err(error) => {
                out.send(&error);
                continue;
            }
        };
        match (id, method.as_str()) {
            (None, "notifications/cancelled") => cancel(&params, calls),
            // Any other notification is never acted on: a tool call without
            // an id has nobody to answer to.
            (None, _) => {}
            (Some(id), "tools/call") => {
                let budget = Arc::new(Budget::new(budget));
                lock(calls).insert(id.to_string(), budget.clone());
                let _ = wait.send((id.clone(), budget.clone()));
                let _ = queue.send(Queued { id, params, budget });
            }
            (Some(id), "initialize") => {
                *lock(client) = params["clientInfo"]["name"].as_str().map(String::from);
                out.send(&rpc::result(id, initialize(&params)));
            }
            (Some(id), "ping") => out.send(&rpc::result(id, json!({}))),
            (Some(id), "tools/list") => {
                out.send(&rpc::result(id, json!({ "tools": tools::list() })))
            }
            (Some(id), _) => out.send(&rpc::error(
                id,
                METHOD_NOT_FOUND,
                &format!("method not found: {method}"),
            )),
        }
        if out.failed() {
            break;
        }
    }
    Ok(())
}

/// `notifications/cancelled`: the call `requestId` names is called off, if
/// it is still to be answered — dropped from the queue, or, if it is
/// running, given up on and its ask withdrawn by its watcher.
fn cancel(params: &Value, calls: &Mutex<HashMap<String, Arc<Budget>>>) {
    let Some(id) = params.get("requestId").filter(|id| !id.is_null()) else {
        return;
    };
    if let Some(budget) = lock(calls).get(&id.to_string()) {
        budget.call_off();
    }
}

/// The queue's timer: each call's wait for its turn, in the order read. One
/// whose time runs out first is answered here — nobody was asked — and the
/// worker passes it by. One thread does for every call because the calls
/// have one budget and are begun in the order read: no call's time runs out
/// before that of a call read before it, so waiting on the oldest call not
/// yet begun is waiting on the next deadline there is.
fn lapse(waiting: mpsc::Receiver<Waiting>, out: &Output<impl Write>) {
    for (id, budget) in waiting {
        if budget.lapses() {
            out.send(&rpc::result(id, tools::out_of_time()));
        }
    }
}

/// The worker: the calls one after another, under the agent made at the
/// first, each answered unless it was called off. A call whose time ran out
/// while it waited its turn is not begun: its answer has gone out, and a
/// request made now would be for nobody.
fn work<B: Broker + Send>(
    queued: mpsc::Receiver<Queued>,
    out: &Output<impl Write>,
    calls: &Mutex<HashMap<String, Arc<Budget>>>,
    client: &Mutex<Option<String>>,
    agent_for: impl FnOnce(Option<&str>) -> B,
) {
    let mut agent_for = Some(agent_for);
    let mut broker: Option<B> = None;
    for Queued { id, params, budget } in queued {
        if budget.begin() {
            let broker = broker.get_or_insert_with(|| {
                let make = agent_for.take().expect("made once");
                make(lock(client).as_deref())
            });
            let outcome = watched(&params, broker, &budget);
            if !budget.is_called_off() {
                out.send(&match outcome {
                    Ok(result) => rpc::result(id.clone(), result),
                    Err((code, message)) => rpc::error(id.clone(), code, &message),
                });
            }
        }
        budget.end();
        lock(calls).remove(&id.to_string());
    }
}

/// One call, with a watcher beside it that withdraws its ask once nobody
/// waits on it any more — called off, or out of time.
fn watched<B: Broker>(
    params: &Value,
    broker: &mut B,
    budget: &Budget,
) -> Result<Value, (i64, String)> {
    let withdrawal = broker.withdrawal();
    thread::scope(|scope| {
        if let Some(withdrawal) = withdrawal {
            scope.spawn(move || watch(budget, withdrawal));
        }
        let outcome = tools::call(params, broker, budget);
        budget.end();
        outcome
    })
}

/// Until the call ends, or nobody waits on it: then withdraw its ask, and
/// again while the call goes on, until it ends or the host says it cannot.
fn watch(budget: &Budget, mut withdrawal: Box<dyn Withdraw + Send>) {
    if !budget.watch() {
        return;
    }
    while withdrawal.withdraw() && !budget.wait_ended(WITHDRAW_AGAIN) {}
}

fn initialize(params: &Value) -> Value {
    let asked = params["protocolVersion"].as_str().unwrap_or_default();
    let version = PROTOCOL_VERSIONS
        .iter()
        .find(|known| **known == asked)
        .unwrap_or(&PROTOCOL_VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "rowel", "version": env!("CARGO_PKG_VERSION") },
    })
}

/// stdout, shared by the two threads that answer: one message is one line,
/// written and flushed under the lock, so two replies never interleave. The
/// first failure to write is kept, and nothing is written after it.
struct Output<W> {
    inner: Mutex<(W, Option<io::Error>)>,
}

impl<W: Write> Output<W> {
    fn new(writer: W) -> Self {
        Self {
            inner: Mutex::new((writer, None)),
        }
    }

    fn send(&self, message: &Value) {
        let mut inner = lock(&self.inner);
        let (writer, failed) = &mut *inner;
        if failed.is_some() {
            return;
        }
        let mut line = serde_json::to_vec(message).unwrap_or_default();
        line.push(b'\n');
        if let Err(error) = writer.write_all(&line).and_then(|()| writer.flush()) {
            *failed = Some(error);
        }
    }

    fn failed(&self) -> bool {
        lock(&self.inner).1.is_some()
    }

    fn result(self) -> io::Result<()> {
        let (_, failed) = self.inner.into_inner().unwrap_or_else(|e| e.into_inner());
        failed.map_or(Ok(()), Err)
    }
}

fn lock<V>(mutex: &Mutex<V>) -> MutexGuard<'_, V> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Cursor, PipeWriter};
    use std::time::Instant;

    use rowel_broker::actions::ClientKind;
    use rowel_broker::grant::{ItemSelector, Mode, Target};
    use rowel_broker::testing::{Dialog, GrantAnswer, Mock, GRANT_ID};

    use super::*;
    use crate::agent::{AGENTS_DISABLED, PENDING_BUDGET_MS, UNANSWERED};
    use crate::keys::Role;
    use crate::testing::{harness, waiting_agent, Harness, AGENT_KEY, AGENT_NAME};

    fn known_agent(answer: GrantAnswer) -> Harness {
        harness(
            Mock {
                grant_answer: answer,
                ..Mock::unlocked().known_agent(AGENT_NAME, AGENT_KEY, "claude-code")
            },
            Role::Agent,
            true,
        )
    }

    fn served(harness: &mut Harness, lines: &[Value]) -> Vec<Value> {
        let input: String = lines.iter().map(|line| format!("{line}\n")).collect();
        let mut output = Vec::new();
        let agent = &mut harness.agent;
        serve(Cursor::new(input), &mut output, move |_: Option<&str>| {
            agent
        })
        .unwrap();
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn request(id: u64, method: &str, params: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
    }

    fn call(name: &str, arguments: Value) -> Value {
        request(
            1,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
    }

    /// The one reply under `id`.
    fn by_id(replies: &[Value], id: Value) -> &Value {
        let mut matching = replies.iter().filter(|reply| reply["id"] == id);
        let reply = matching
            .next()
            .unwrap_or_else(|| panic!("no reply {id}: {replies:?}"));
        assert!(matching.next().is_none(), "two replies {id}: {replies:?}");
        reply
    }

    /// The tool's text, as JSON, and whether it was an error.
    fn tool_result(reply: &Value) -> (Value, bool) {
        let result = &reply["result"];
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(result["content"][0]["type"], "text");
        (
            serde_json::from_str(text).unwrap(),
            result["isError"].as_bool().unwrap(),
        )
    }

    #[test]
    fn the_handshake_echoes_a_known_version_and_lists_five_tools() {
        let mut harness = known_agent(GrantAnswer::Denied);
        let replies = served(
            &mut harness,
            &[
                request(
                    1,
                    "initialize",
                    json!({ "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "t", "version": "0" } }),
                ),
                json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
                request(2, "tools/list", json!({})),
                request(3, "initialize", json!({ "protocolVersion": "1999-01-01" })),
                request(4, "ping", Value::Null),
            ],
        );
        assert_eq!(replies.len(), 4, "{replies:?}");
        assert_eq!(replies[0]["id"], 1);
        assert_eq!(replies[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(replies[0]["result"]["capabilities"], json!({ "tools": {} }));
        assert_eq!(replies[0]["result"]["serverInfo"]["name"], "rowel");

        let tools = replies[1]["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            [
                tools::REQUEST_LOGIN,
                tools::REQUEST_SECRET,
                tools::WAIT,
                tools::LIST_VISIBLE,
                tools::END
            ]
        );
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
            assert!(tool["inputSchema"]["required"].is_array(), "{tool}");
            assert!(tool["description"].as_str().unwrap().len() > 20);
        }

        assert_eq!(replies[2]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(replies[3]["result"], json!({}));
    }

    #[test]
    fn a_login_is_requested_end_to_end_and_the_answer_carries_no_secret() {
        let mut harness = known_agent(GrantAnswer::Active("gh".into()));
        let replies = served(
            &mut harness,
            &[call(
                tools::REQUEST_LOGIN,
                json!({ "site": "https://github.com/login?next=/settings", "reason": "open a PR" }),
            )],
        );
        let (result, is_error) = tool_result(&replies[0]);
        assert!(!is_error, "{result}");
        assert_eq!(result["grantId"], GRANT_ID);
        assert_eq!(result["state"], "active");
        assert_eq!(result["items"][0]["title"], "GitHub");
        assert_eq!(result["items"][0]["username"], "octocat");
        assert!(result.get("action").is_none() && result.get("nonce").is_none());

        let text = replies[0]["result"]["content"][0]["text"].as_str().unwrap();
        for secret in ["password", "totp", "hunter2", "123456", "next="] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }

        let connection = harness.host();
        let requests = connection.host().grant_requests.borrow();
        let (client_key, request) = &requests[0];
        assert_eq!(client_key, AGENT_KEY);
        assert_eq!(request.items, ItemSelector::Lockbox);
        assert_eq!(
            request.targets,
            vec![Target::Origin("https://github.com".into())]
        );
        assert_eq!(request.modes, vec![Mode::Fill]);
        assert_eq!(request.reason.as_deref(), Some("open a PR"));
        assert_eq!(request.run_id.as_deref(), Some(harness.agent.run_id()));
        assert_eq!(connection.host().seen.borrow().as_slice(), [AGENT_KEY]);
    }

    #[test]
    fn a_header_secret_is_requested_as_a_typed_http_target_and_the_answer_carries_no_value() {
        let mut harness = known_agent(GrantAnswer::Active("stripe".into()));
        let replies = served(
            &mut harness,
            &[call(
                tools::REQUEST_SECRET,
                json!({
                    "ref": "rowel://lb/stripe/apiKey",
                    "mode": "header",
                    "target": "GET,POST https://api.stripe.com/v1/*",
                    "reason": "check the balance",
                }),
            )],
        );
        let (result, is_error) = tool_result(&replies[0]);
        assert!(!is_error, "{result}");
        assert_eq!(result["grantId"], GRANT_ID);
        assert_eq!(result["state"], "active");
        assert!(result.get("value").is_none());
        let hint = result["use"].as_str().unwrap();
        assert!(hint.contains("X-Rowel-Grant: grant-1") && hint.contains("rowel proxy"));
        assert!(hint.contains("http://127.0.0.1:7400/https/api.stripe.com/"));
        assert!(hint.contains("rowel://lb/stripe/apiKey"));
        assert!(
            hint.contains("in a request header") && !hint.contains("JSON"),
            "a header grant is never told to use the body: {hint}"
        );
        assert!(hint.contains("a placeholder in the body is refused"));
        let text = replies[0]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!text.contains("sk_test_mock"), "{text}");

        let connection = harness.host();
        let requests = connection.host().grant_requests.borrow();
        let (_, request) = &requests[0];
        assert_eq!(request.items, ItemSelector::Ids(vec!["stripe".into()]));
        assert_eq!(
            request.targets,
            vec![Target::Http {
                host: "api.stripe.com".into(),
                path: "/v1/*".into(),
                methods: vec!["GET".into(), "POST".into()],
            }]
        );
        assert_eq!(request.modes, vec![Mode::Header]);
        assert_eq!(request.reason.as_deref(), Some("check the balance"));
    }

    // The body is asked for by name, at the one endpoint that takes the
    // secret as data, and the hint says the body and nothing else.
    #[test]
    fn a_body_secret_is_requested_in_its_own_mode_at_one_endpoint() {
        let mut harness = known_agent(GrantAnswer::Active("stripe".into()));
        let replies = served(
            &mut harness,
            &[call(
                tools::REQUEST_SECRET,
                json!({
                    "ref": "rowel://lb/stripe/apiKey",
                    "mode": "body",
                    "target": "POST https://oauth2.googleapis.com/token",
                }),
            )],
        );
        let (result, is_error) = tool_result(&replies[0]);
        assert!(!is_error, "{result}");
        let hint = result["use"].as_str().unwrap();
        assert!(hint.contains("JSON body") && hint.contains("form body"));
        assert!(hint.contains("a placeholder in a header is refused"));
        let connection = harness.host();
        let requests = connection.host().grant_requests.borrow();
        let (_, request) = &requests[0];
        assert_eq!(
            request.targets,
            vec![Target::Http {
                host: "oauth2.googleapis.com".into(),
                path: "/token".into(),
                methods: vec!["POST".into()],
            }]
        );
        assert_eq!(request.modes, vec![Mode::Body]);
    }

    // A token is asked for at a header's target, and the hint says the proxy
    // puts a minted token in the header, never the key, and nothing in the
    // body.
    #[test]
    fn a_token_is_requested_at_a_header_target_and_the_hint_says_a_minted_token() {
        let mut harness = known_agent(GrantAnswer::Active("stripe".into()));
        let replies = served(
            &mut harness,
            &[call(
                tools::REQUEST_SECRET,
                json!({
                    "ref": "rowel://lb/stripe/apiKey",
                    "mode": "token",
                    "target": "GET https://graph.example.com/v1/*",
                }),
            )],
        );
        let (result, is_error) = tool_result(&replies[0]);
        assert!(!is_error, "{result}");
        let hint = result["use"].as_str().unwrap();
        assert!(hint.contains("Authorization: Bearer rowel://lb/stripe/apiKey"));
        assert!(hint.contains("short-lived access token"));
        assert!(hint.contains("a placeholder in the body is refused"));
        let connection = harness.host();
        let requests = connection.host().grant_requests.borrow();
        let (_, request) = &requests[0];
        assert_eq!(
            request.targets,
            vec![Target::Http {
                host: "graph.example.com".into(),
                path: "/v1/*".into(),
                methods: vec!["GET".into()],
            }]
        );
        assert_eq!(request.modes, vec![Mode::Token]);
    }

    /// A program every machine the tests run on has, as a command line names
    /// it: this one.
    fn this_program() -> String {
        crate::command::quote(std::env::current_exe().unwrap().to_str().unwrap())
    }

    #[test]
    fn an_env_secret_is_requested_at_the_command_line_and_the_hint_is_the_run_command() {
        let mut harness = known_agent(GrantAnswer::Active("stripe".into()));
        let program = this_program();
        let replies = served(
            &mut harness,
            &[call(
                tools::REQUEST_SECRET,
                json!({
                    "ref": "rowel://lb/stripe/apiKey",
                    "mode": "env",
                    "target": format!("{program} balance retrieve --live --memo \"a b\""),
                }),
            )],
        );
        let (result, is_error) = tool_result(&replies[0]);
        assert!(!is_error, "{result}");
        assert_eq!(result["state"], "active");
        assert!(result["use"].as_str().unwrap().starts_with(&format!(
            "rowel run --grant grant-1 --env NAME=rowel://lb/stripe/apiKey -- {program} balance retrieve --live --memo 'a b'"
        )));
        let connection = harness.host();
        let requests = connection.host().grant_requests.borrow();
        let (_, request) = &requests[0];
        assert_eq!(request.items, ItemSelector::Ids(vec!["stripe".into()]));
        assert_eq!(
            request.targets,
            vec![Target::Command(format!(
                "{program} balance retrieve --live --memo 'a b'"
            ))],
            "written as `rowel run` will name the line"
        );
        assert_eq!(request.modes, vec![Mode::Env]);
    }

    // The ask carries what the command is in the folder the agent named, and
    // the hint says so; a program that is not found, or a folder that is not
    // there, is the agent's to put right, and nobody is asked.
    #[test]
    fn an_env_secret_is_asked_for_with_the_folder_and_the_program() {
        let mut harness = known_agent(GrantAnswer::Active("stripe".into()));
        let dir = tempfile::tempdir().unwrap();
        let ask = |target: &str, cwd: &std::path::Path| {
            call(
                tools::REQUEST_SECRET,
                json!({ "ref": "rowel://lb/stripe/apiKey", "mode": "env", "target": target, "cwd": cwd }),
            )
        };
        let program = this_program();
        let replies = served(
            &mut harness,
            &[
                ask(&program, dir.path()),
                ask("no-such-program-here", dir.path()),
                ask(&program, &dir.path().join("gone")),
            ],
        );
        let (result, is_error) = tool_result(&replies[0]);
        assert!(!is_error, "{result}");
        {
            let connection = harness.host();
            let requests = connection.host().grant_requests.borrow();
            assert_eq!(requests.len(), 1);
            let pin = requests[0].1.pin.as_ref().expect("a pin");
            let hint = result["use"].as_str().unwrap();
            assert!(hint.contains(&format!("Run it in {}", pin.cwd)), "{hint}");
            assert_eq!(
                std::path::Path::new(&pin.cwd).canonicalize().unwrap(),
                dir.path().canonicalize().unwrap()
            );
        }
        for (reply, why) in replies[1..]
            .iter()
            .zip(["name it by its full path", "could not be opened"])
        {
            let (result, is_error) = tool_result(reply);
            assert!(is_error);
            assert_eq!(result["error"], "invalid_arguments");
            assert!(result["message"].as_str().unwrap().contains(why));
        }
    }

    #[test]
    fn a_secret_request_with_a_bad_ref_mode_or_target_is_invalid_arguments() {
        let mut harness = known_agent(GrantAnswer::Active("stripe".into()));
        let good =
            json!({ "ref": "rowel://lb/stripe/apiKey", "mode": "env", "target": "stripe balance" });
        let mut calls = Vec::new();
        for (key, value) in [
            ("ref", json!("rowel://lb/stripe")),
            ("ref", json!("stripe")),
            ("mode", json!("fill")),
            ("mode", json!("passkey")),
            ("target", json!("")),
            ("target", json!("stripe balance | cat")),
            ("target", json!("echo $STRIPE_KEY")),
        ] {
            let mut args = good.clone();
            args[key] = value;
            calls.push(call(tools::REQUEST_SECRET, args));
        }
        calls.push(call(
            tools::REQUEST_SECRET,
            json!({ "ref": "rowel://lb/stripe/apiKey", "mode": "header", "target": "https://api.stripe.com/v1?key=1" }),
        ));
        calls.push(call(
            tools::REQUEST_SECRET,
            json!({ "ref": "rowel://lb/stripe/apiKey", "mode": "header", "target": "api.stripe.com" }),
        ));
        // A host pattern over a suffix anyone can register under, and a body
        // target that is a pattern rather than one endpoint.
        for (mode, target) in [
            ("header", "https://*.github.io/x"),
            ("token", "GET https://*.com/v1/*"),
            ("body", "POST https://api.sendgrid.com/v3/*"),
            ("body", "POST https://*.stripe.com/v1/tokens"),
        ] {
            calls.push(call(
                tools::REQUEST_SECRET,
                json!({ "ref": "rowel://lb/stripe/apiKey", "mode": mode, "target": target }),
            ));
        }
        let replies = served(&mut harness, &calls);
        assert_eq!(replies.len(), 13);
        for reply in &replies {
            let (result, is_error) = tool_result(reply);
            assert!(is_error, "{result}");
            assert_eq!(result["error"], "invalid_arguments");
        }
        assert!(harness.host().host().grant_requests.borrow().is_empty());
    }

    // A place the dialog could not show whole and as it is — a multi-line
    // or invisible-character command line, one too long to read through, a
    // path or a site with a bidirectional override, a path that leads
    // elsewhere than it reads — the app would refuse to
    // ask about; the agent hears so as invalid arguments, with why and what
    // to do, and the app is not asked.
    #[test]
    fn a_target_the_dialog_could_not_show_whole_is_invalid_arguments_that_say_why() {
        let mut harness = known_agent(GrantAnswer::Active("stripe".into()));
        let max = rowel_broker::grant::MAX_TARGET_CHARS;
        let secret = |mode: &str, target: String| {
            call(
                tools::REQUEST_SECRET,
                json!({ "ref": "rowel://lb/stripe/apiKey", "mode": mode, "target": target }),
            )
        };
        let cases = [
            (
                secret("env", "sh -c 'echo ok\necho two'".into()),
                "the command line holds U+000A",
            ),
            (
                secret("env", "str\u{200B}ipe balance retrieve".into()),
                "the command line holds U+200B",
            ),
            (
                secret(
                    "env",
                    format!("stripe balance retrieve --memo {}", "x".repeat(max)),
                ),
                "the command line is longer than the 2000 characters",
            ),
            (
                secret("header", "GET https://api.stripe.com/v1/\u{202E}x".into()),
                "target holds U+202E",
            ),
            (
                secret(
                    "header",
                    format!("https://api.stripe.com/{}", "x".repeat(max)),
                ),
                "target is longer than the 2000 characters",
            ),
            (
                secret(
                    "header",
                    "GET https://api.stripe.com/v1/public/..%2Fadmin".into(),
                ),
                "target has a `.` or `..` segment in its path",
            ),
            (
                secret(
                    "body",
                    "POST https://api.stripe.com/v1/public/..;/admin".into(),
                ),
                "target has a `.` or `..` segment in its path",
            ),
            (
                call(
                    tools::REQUEST_LOGIN,
                    json!({ "site": "https://github.com\u{2066}.evil.example" }),
                ),
                "site holds U+2066",
            ),
        ];
        let count = cases.len();
        let (calls, whys): (Vec<Value>, Vec<&str>) = cases.into_iter().unzip();
        let replies = served(&mut harness, &calls);
        assert_eq!(replies.len(), count);
        for (reply, why) in replies.iter().zip(whys) {
            let (result, is_error) = tool_result(reply);
            assert!(is_error, "{result}");
            assert_eq!(result["error"], "invalid_arguments");
            let message = result["message"].as_str().unwrap();
            assert!(message.starts_with(why), "{message}");
        }
        assert!(harness.host().host().grant_requests.borrow().is_empty());
    }

    // A `pending` whose wait is past the budget is the agent's to act on: it
    // comes back as it is, with when to ask again and no grant id, since the
    // busy slot issued none — nothing for `rowel_wait` or `rowel_end` to be
    // handed. (A wait that fits the budget is retried by `decided`;
    // `agent::tests` covers that.)
    #[test]
    fn a_pending_past_the_budget_comes_back_with_no_grant_to_wait_on() {
        let mut harness = known_agent(GrantAnswer::Pending(Some(PENDING_BUDGET_MS + 1)));
        let replies = served(
            &mut harness,
            &[call(tools::REQUEST_LOGIN, json!({ "site": "github.com" }))],
        );
        let (pending, is_error) = tool_result(&replies[0]);
        assert!(!is_error);
        assert_eq!(pending["state"], "pending");
        assert_eq!(pending["retryAfterMs"], PENDING_BUDGET_MS + 1);
        assert!(pending.get("grantId").is_none(), "{pending}");
        assert_eq!(harness.host().host().grant_requests.borrow().len(), 1);
    }

    #[test]
    fn a_first_use_is_let_in_at_the_dialog_and_keeps_the_name_given() {
        let mut harness = harness(
            Mock {
                consent: Some("Claude at work".into()),
                ..Mock::unlocked()
            },
            Role::Agent,
            false,
        );
        let replies = served(&mut harness, &[call(tools::LIST_VISIBLE, json!({}))]);
        let (result, is_error) = tool_result(&replies[0]);
        assert!(!is_error, "{result}");
        assert_eq!(result, json!({ "items": [] }));

        let stored = harness.keys().load().unwrap().unwrap();
        assert_eq!(stored.name, "Claude at work");
        let connection = harness.host();
        let clients = connection.host().clients.borrow();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].key, stored.key);
        assert_eq!(clients[0].kind, ClientKind::Agent);
        assert_eq!(clients[0].platform.as_deref(), Some("claude-code"));
    }

    #[test]
    fn agents_off_is_a_tool_error_that_says_where_the_switch_is() {
        let mut harness = harness(Mock::unlocked(), Role::Agent, false);
        harness.host().host().agents_enabled.set(false);
        let replies = served(
            &mut harness,
            &[
                call(tools::REQUEST_LOGIN, json!({ "site": "github.com" })),
                call(tools::LIST_VISIBLE, json!({})),
            ],
        );
        for reply in &replies {
            let (result, is_error) = tool_result(reply);
            assert!(is_error);
            assert_eq!(result["error"], "AgentsDisabled");
            assert_eq!(result["message"], AGENTS_DISABLED);
        }
    }

    #[test]
    fn ending_a_grant_is_recorded_by_the_host() {
        let mut harness = known_agent(GrantAnswer::Active("gh".into()));
        let replies = served(
            &mut harness,
            &[
                call(tools::REQUEST_LOGIN, json!({ "site": "github.com" })),
                call(tools::END, json!({ "grant_id": GRANT_ID })),
            ],
        );
        let (result, is_error) = tool_result(&replies[1]);
        assert!(!is_error, "{result}");
        assert_eq!(result, json!({ "ok": true }));
        assert_eq!(harness.host().host().ended.borrow().as_slice(), [GRANT_ID]);
    }

    #[test]
    fn a_tool_that_does_not_exist_or_is_called_wrongly_is_a_tool_error() {
        let mut harness = known_agent(GrantAnswer::Denied);
        let replies = served(
            &mut harness,
            &[
                call("rowel_read_password", json!({})),
                call(tools::REQUEST_LOGIN, json!({})),
                call(tools::WAIT, json!({})),
            ],
        );
        let (unknown, is_error) = tool_result(&replies[0]);
        assert!(is_error);
        assert_eq!(unknown["error"], "unknown_tool");
        let (no_site, is_error) = tool_result(&replies[1]);
        assert!(is_error);
        assert_eq!(no_site["error"], "invalid_arguments");
        let (no_grant, is_error) = tool_result(&replies[2]);
        assert!(is_error);
        assert_eq!(no_grant["error"], "invalid_arguments");
        assert!(harness.host().host().grant_requests.borrow().is_empty());
    }

    #[test]
    fn the_protocols_own_errors_and_silences() {
        let mut harness = known_agent(GrantAnswer::Denied);
        let replies = served(
            &mut harness,
            &[
                request(1, "resources/list", json!({})),
                json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": {} }),
                json!({ "jsonrpc": "2.0", "method": "tools/call", "params": { "name": tools::LIST_VISIBLE } }),
                request(2, "tools/call", json!({ "arguments": {} })),
                request(3, "tools/call", json!([])),
                Value::String("not a request".into()),
            ],
        );
        // A tool call is answered by the worker, the rest at once: matched
        // by id, as a client matches them, not by order.
        assert_eq!(replies.len(), 4, "{replies:?}");
        assert_eq!(
            by_id(&replies, json!(1))["error"]["code"],
            rpc::METHOD_NOT_FOUND
        );
        assert_eq!(
            by_id(&replies, json!(2))["error"]["code"],
            rpc::INVALID_PARAMS
        );
        assert_eq!(
            by_id(&replies, json!(3))["error"]["code"],
            rpc::INVALID_PARAMS
        );
        assert_eq!(
            by_id(&replies, Value::Null)["error"]["code"],
            rpc::INVALID_REQUEST
        );

        let agent = &mut harness.agent;
        let garbled = serve(
            Cursor::new("{not json\n"),
            Vec::new(),
            move |_: Option<&str>| agent,
        );
        assert!(garbled.is_ok());
    }

    #[test]
    fn a_parse_error_is_answered_under_a_null_id() {
        let mut harness = known_agent(GrantAnswer::Denied);
        let mut output = Vec::new();
        let agent = &mut harness.agent;
        serve(
            Cursor::new("{not json\n"),
            &mut output,
            move |_: Option<&str>| agent,
        )
        .unwrap();
        let reply: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(reply["id"], Value::Null);
        assert_eq!(reply["error"]["code"], rpc::PARSE_ERROR);
    }

    /// What the server has written so far, readable while it runs.
    #[derive(Clone, Default)]
    struct Written(Arc<Mutex<Vec<u8>>>);

    impl Write for Written {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            lock(&self.0).extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Written {
        fn replies(&self) -> Vec<Value> {
            String::from_utf8(lock(&self.0).clone())
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        /// Block until a reply under `id` is written, or fail after a while.
        fn wait_for(&self, id: Value) -> Value {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(reply) = self.replies().into_iter().find(|r| r["id"] == id) {
                    return reply;
                }
                assert!(Instant::now() < deadline, "no reply {id}");
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn send(stdin: &mut PipeWriter, line: Value) {
        writeln!(stdin, "{line}").unwrap();
    }

    fn call_as(id: u64, name: &str, arguments: Value) -> Value {
        request(
            id,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
    }

    const UP: Duration = Duration::from_secs(10);

    // While a call waits on the user, the handshake's other requests are
    // answered at once — not queued behind a dialog that may take a minute.
    #[test]
    fn ping_and_the_tool_list_are_answered_while_a_call_waits_on_the_user() {
        let dialog = Arc::new(Dialog::default());
        let mut harness = waiting_agent(GrantAnswer::Active("gh".into()), &dialog);
        let (reader, mut stdin) = io::pipe().unwrap();
        let written = Written::default();
        thread::scope(|scope| {
            let (out, agent) = (written.clone(), &mut harness.agent);
            let server = scope
                .spawn(move || serve(BufReader::new(reader), out, move |_: Option<&str>| agent));
            send(
                &mut stdin,
                call_as(1, tools::REQUEST_LOGIN, json!({ "site": "github.com" })),
            );
            assert!(dialog.wait_until_up(UP), "the call reached the dialog");
            send(&mut stdin, request(2, "ping", Value::Null));
            send(&mut stdin, request(3, "tools/list", json!({})));
            assert_eq!(written.wait_for(json!(2))["result"], json!({}));
            assert!(written.wait_for(json!(3))["result"]["tools"].is_array());
            assert!(dialog.is_up(), "the call still waits");
            assert!(written.replies().iter().all(|r| r["id"] != 1));

            dialog.answer();
            let (granted, is_error) = tool_result(&written.wait_for(json!(1)));
            assert!(!is_error, "{granted}");
            assert_eq!(granted["state"], "active");
            drop(stdin);
            server.join().unwrap().unwrap();
        });
    }

    // A call the client cancels while it waits on the user is answered with
    // nothing, its ask is withdrawn from the app — not left up for nobody —
    // under this agent's key and run, and the next call is served.
    #[test]
    fn a_cancelled_call_is_answered_with_nothing_and_its_ask_withdrawn() {
        let dialog = Arc::new(Dialog::default());
        let mut harness = waiting_agent(GrantAnswer::Active("gh".into()), &dialog);
        let run_id = harness.agent.run_id().to_string();
        let (reader, mut stdin) = io::pipe().unwrap();
        let written = Written::default();
        thread::scope(|scope| {
            let (out, agent) = (written.clone(), &mut harness.agent);
            let server = scope
                .spawn(move || serve(BufReader::new(reader), out, move |_: Option<&str>| agent));
            send(
                &mut stdin,
                call_as(7, tools::REQUEST_LOGIN, json!({ "site": "github.com" })),
            );
            assert!(dialog.wait_until_up(UP));
            send(
                &mut stdin,
                json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 7, "reason": "user" } }),
            );
            let deadline = Instant::now() + UP;
            while dialog.is_up() {
                assert!(Instant::now() < deadline, "the ask is still up");
                thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(
                dialog.withdrawals()[0],
                (AGENT_KEY.to_string(), run_id.clone())
            );

            send(&mut stdin, request(8, "ping", Value::Null));
            send(&mut stdin, call_as(9, tools::LIST_VISIBLE, json!({})));
            let (listed, is_error) = tool_result(&written.wait_for(json!(9)));
            assert!(!is_error, "{listed}");
            drop(stdin);
            server.join().unwrap().unwrap();
        });
        let replies = written.replies();
        assert!(replies.iter().all(|r| r["id"] != 7), "{replies:?}");
        assert_eq!(by_id(&replies, json!(8))["result"], json!({}));
        assert_eq!(dialog.asked(), 1);
    }

    // A call cancelled before its turn never reaches the app at all.
    #[test]
    fn a_call_cancelled_in_the_queue_is_never_made() {
        let dialog = Arc::new(Dialog::default());
        let mut harness = waiting_agent(GrantAnswer::Active("gh".into()), &dialog);
        let (reader, mut stdin) = io::pipe().unwrap();
        let written = Written::default();
        thread::scope(|scope| {
            let (out, agent) = (written.clone(), &mut harness.agent);
            let server = scope
                .spawn(move || serve(BufReader::new(reader), out, move |_: Option<&str>| agent));
            send(
                &mut stdin,
                call_as(1, tools::REQUEST_LOGIN, json!({ "site": "github.com" })),
            );
            assert!(dialog.wait_until_up(UP));
            send(
                &mut stdin,
                call_as(2, tools::REQUEST_LOGIN, json!({ "site": "gitlab.com" })),
            );
            send(
                &mut stdin,
                json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 2 } }),
            );
            send(&mut stdin, request(3, "ping", Value::Null));
            written.wait_for(json!(3));
            dialog.answer();
            written.wait_for(json!(1));
            drop(stdin);
            server.join().unwrap().unwrap();
        });
        assert!(written.replies().iter().all(|r| r["id"] != 2));
        assert_eq!(harness.host().host().grant_requests.borrow().len(), 1);
    }

    // An approval routed to someone else comes back `pending` under its
    // grant's id, with no time to ask again — the field is there and null —
    // and keeps the id: it is the one `rowel_wait` and `rowel_end` take.
    #[test]
    fn a_routed_pending_keeps_the_grant_to_wait_on() {
        let mut harness = known_agent(GrantAnswer::Pending(None));
        let replies = served(
            &mut harness,
            &[call(tools::REQUEST_LOGIN, json!({ "site": "github.com" }))],
        );
        let (pending, is_error) = tool_result(&replies[0]);
        assert!(!is_error);
        assert_eq!(pending["state"], "pending");
        assert_eq!(pending["retryAfterMs"], Value::Null);
        assert_eq!(pending["grantId"], GRANT_ID);
    }

    // A call's time runs from when it was read. One still waiting its turn
    // when that time is up — the call before it holding on past its own — is
    // answered then, by itself, and never made: its request would be for a
    // caller who has stopped waiting.
    #[test]
    fn a_call_whose_time_runs_out_in_the_queue_is_answered_then_and_never_made() {
        let dialog = Arc::new(Dialog::default());
        // No second connection: the first call's ask cannot be withdrawn,
        // so it holds the worker until the dialog is answered.
        let mut harness = harness(
            Mock {
                grant_answer: GrantAnswer::Active("gh".into()),
                dialog: Some(dialog.clone()),
                ..Mock::unlocked().known_agent(AGENT_NAME, AGENT_KEY, "claude-code")
            },
            Role::Agent,
            true,
        );
        let (reader, mut stdin) = io::pipe().unwrap();
        let written = Written::default();
        thread::scope(|scope| {
            let (out, agent) = (written.clone(), &mut harness.agent);
            let server = scope.spawn(move || {
                serve_within(
                    BufReader::new(reader),
                    out,
                    move |_: Option<&str>| agent,
                    Duration::from_millis(300),
                )
            });
            send(
                &mut stdin,
                call_as(1, tools::REQUEST_LOGIN, json!({ "site": "github.com" })),
            );
            assert!(dialog.wait_until_up(UP));
            send(
                &mut stdin,
                call_as(2, tools::REQUEST_LOGIN, json!({ "site": "gitlab.com" })),
            );
            let (result, is_error) = tool_result(&written.wait_for(json!(2)));
            assert!(is_error);
            assert_eq!(result["error"], "GrantUnanswered");
            assert_eq!(result["message"], UNANSWERED);
            assert!(dialog.is_up(), "answered while the first call still waits");
            dialog.answer();
            written.wait_for(json!(1));
            drop(stdin);
            server.join().unwrap().unwrap();
        });
        assert_eq!(written.replies().iter().filter(|r| r["id"] == 2).count(), 1);
        assert_eq!(harness.host().host().grant_requests.borrow().len(), 1);
    }

    // Every call read is answered, and once: one whose time is already up
    // when the worker reaches it is passed by there and answered by the
    // queue's timer, however many wait behind one another.
    #[test]
    fn calls_out_of_time_are_each_answered_once_and_never_made() {
        const CALLS: u64 = 200;
        let mut harness = known_agent(GrantAnswer::Active("gh".into()));
        let input: String = (1..=CALLS)
            .map(|id| {
                let call = call_as(id, tools::REQUEST_LOGIN, json!({ "site": "github.com" }));
                format!("{call}\n")
            })
            .collect();
        let written = Written::default();
        let agent = &mut harness.agent;
        serve_within(
            Cursor::new(input),
            written.clone(),
            move |_: Option<&str>| agent,
            Duration::ZERO,
        )
        .unwrap();
        let replies = written.replies();
        assert_eq!(replies.len() as u64, CALLS);
        for id in 1..=CALLS {
            let (result, is_error) = tool_result(by_id(&replies, json!(id)));
            assert!(is_error);
            assert_eq!(result["error"], "GrantUnanswered");
        }
        assert!(harness.host().host().grant_requests.borrow().is_empty());
    }

    // Past its budget a call stops waiting: the dialog still up is withdrawn
    // and the agent is told nobody answered — in words that do not read as
    // the user's refusal — before its client would have given up on it.
    #[test]
    fn a_call_past_its_budget_withdraws_its_ask_and_says_nobody_answered() {
        let dialog = Arc::new(Dialog::default());
        let mut harness = waiting_agent(GrantAnswer::Active("gh".into()), &dialog);
        let input = format!(
            "{}\n",
            call_as(1, tools::REQUEST_LOGIN, json!({ "site": "github.com" }))
        );
        let written = Written::default();
        let agent = &mut harness.agent;
        let started = Instant::now();
        serve_within(
            Cursor::new(input),
            written.clone(),
            move |_: Option<&str>| agent,
            Duration::from_millis(200),
        )
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        let (result, is_error) = tool_result(&written.wait_for(json!(1)));
        assert!(is_error);
        assert_eq!(result["error"], "GrantUnanswered");
        assert_eq!(result["message"], UNANSWERED);
        assert!(!dialog.is_up());
        assert_eq!(dialog.withdrawals().len(), 1);
    }

    // An ask that ran out with nobody answering is told apart from a no.
    #[test]
    fn an_unanswered_ask_is_not_reported_as_a_refusal() {
        let mut harness = known_agent(GrantAnswer::Unanswered);
        let replies = served(
            &mut harness,
            &[call(tools::REQUEST_LOGIN, json!({ "site": "github.com" }))],
        );
        let (result, is_error) = tool_result(&replies[0]);
        assert!(is_error);
        assert_eq!(result["error"], "GrantUnanswered");
        let message = result["message"].as_str().unwrap();
        assert!(message.contains("not a refusal"), "{message}");
    }

    // The agent the server speaks as is made at the first tool call, from
    // what the client called itself in `initialize`: its platform's key.
    #[test]
    fn the_agent_is_made_from_the_name_the_client_gave_at_the_handshake() {
        let mut harness = known_agent(GrantAnswer::Denied);
        let input: String = [
            request(
                1,
                "initialize",
                json!({ "protocolVersion": "2025-06-18", "clientInfo": { "name": "codex-mcp-client", "version": "0.172.0" } }),
            ),
            call_as(2, tools::LIST_VISIBLE, json!({})),
        ]
        .iter()
        .map(|line| format!("{line}\n"))
        .collect();
        let named = Mutex::new(Vec::new());
        let agent = &mut harness.agent;
        serve(Cursor::new(input), Vec::new(), |client: Option<&str>| {
            lock(&named).push(client.map(String::from));
            agent
        })
        .unwrap();
        assert_eq!(
            named.into_inner().unwrap(),
            [Some("codex-mcp-client".to_string())]
        );
    }

    // The description says how long a call may take, and what it can come
    // back with — never a `denied` state no host sends.
    #[test]
    fn a_request_tool_says_how_long_it_waits_and_what_it_returns() {
        let tools = tools::list();
        for tool in tools.as_array().unwrap().iter().take(2) {
            let text = tool["description"].as_str().unwrap();
            assert!(
                text.contains(&format!("at most {} seconds", CALL_BUDGET.as_secs())),
                "{text}"
            );
            assert!(text.contains("GrantUnanswered") && text.contains("GrantDenied"));
            assert!(!text.contains("active (go ahead), denied"), "{text}");
        }
    }
}
