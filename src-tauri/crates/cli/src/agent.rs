//! A client at the app's door: who this process says it is, how it is let in
//! under one of the machine's client keys, and what it may say once it is.
//! The MCP server speaks as an agent — grants, never a value — under the key
//! of the agent platform that launched it, and `rowel run`, `rowel redact`
//! and the post-tool hook speak as the sidecar, the one client that resolves
//! a placeholder under a grant (`spec/04`). Both speak to the app only
//! through [`Broker`], so their tests can speak to the broker's scripted
//! host instead.

use std::fmt;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rowel_broker::actions::{Hello, Proof};
use rowel_broker::client::{ChannelError, Peer, PeerError, Refused, Transport};
use rowel_broker::grant::{ItemSelector, Mode, Pin, ResolveContext, Target};
use rowel_broker::protocol::{str_of, Code};
use rowel_broker::reference::Reference;
use serde::Serialize;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::keys::{ClientKey, Keys, Role};
use crate::transport;
use crate::workload;
use crate::CLIENT_ID;

/// The agent platforms Rowel knows by name, each with a key of its own.
pub const KNOWN_PLATFORMS: [&str; 3] = ["claude-code", "codex", "cursor"];

/// What this process is, for the app's dialog and its record of the client,
/// from the environment alone: `$ROWEL_PLATFORM` names it outright;
/// otherwise the variables an agent sets in what it launches say which one
/// is running us — Claude Code sets `CLAUDECODE` for its shell commands and
/// its MCP servers alike; Codex launches an MCP server with only a short
/// list of variables, none of them its own; Cursor's are known for its
/// shells. What `rowel hook` goes by; the MCP server asks its client first
/// ([`mcp_platform`]).
pub fn detect_platform() -> String {
    named_platform()
        .or_else(|| marked_platform().map(String::from))
        .unwrap_or_else(|| "cli".to_string())
}

/// `$ROWEL_PLATFORM`, when it names one.
pub fn named_platform() -> Option<String> {
    std::env::var("ROWEL_PLATFORM")
        .ok()
        .filter(|p| !p.trim().is_empty())
}

/// The platform the environment's markers say launched us, if any does.
fn marked_platform() -> Option<&'static str> {
    let any_set = |names: &[&str]| names.iter().any(|name| std::env::var_os(name).is_some());
    if any_set(&["CLAUDECODE", "CLAUDE_CODE"]) {
        Some("claude-code")
    } else if any_set(&["CURSOR_TRACE_ID", "CURSOR"]) {
        Some("cursor")
    } else if any_set(&["CODEX_SANDBOX", "CODEX"]) {
        Some("codex")
    } else {
        None
    }
}

/// The platform an MCP client names itself as in `initialize`'s
/// `clientInfo.name`: `claude-code`, `codex-mcp-client`, `cursor-vscode`.
pub fn platform_of_client(name: &str) -> Option<&'static str> {
    let name = name.trim().to_ascii_lowercase();
    if name.starts_with("claude-code") {
        Some("claude-code")
    } else if name.starts_with("codex") {
        Some("codex")
    } else if name.starts_with("cursor") {
        Some("cursor")
    } else {
        None
    }
}

/// What the MCP server speaks as: `$ROWEL_PLATFORM` when set, else what the
/// client said it is (`client`, its `clientInfo.name`) — the one statement
/// that reaches a server whatever environment its client gives it — else
/// the environment's markers, else `cli`. `--platform` wins over all of it,
/// and is the caller's.
pub fn mcp_platform(client: Option<&str>) -> String {
    named_platform()
        .or_else(|| client.and_then(platform_of_client).map(String::from))
        .or_else(|| marked_platform().map(String::from))
        .unwrap_or_else(|| "cli".to_string())
}

/// The platform's name as a person reads it, which is what a fresh agent
/// introduces itself as until the app's dialog gives it a name.
pub fn label(platform: &str) -> &'static str {
    match platform {
        "claude-code" => "Claude Code",
        "codex" => "Codex",
        "cursor" => "Cursor",
        _ => "Agent",
    }
}

/// What the sidecar says it runs on, and the name it introduces itself as:
/// it is the CLI itself, whatever agent launched the shell it runs in.
pub const SIDECAR_PLATFORM: &str = "cli";
pub use rowel_broker::actions::SIDECAR_NAME;

/// What a client asks for. The selector, targets and modes are the broker's
/// own types, so the request is the shape the host reads by construction;
/// the run id is the client's and is added when the request is sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantAsk {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub items: ItemSelector,
    pub targets: Vec<Target>,
    /// What the command comes to, for `env`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin: Option<Pin>,
    pub modes: Vec<Mode>,
}

/// The actions of a client, each answering with the opened reply — envelope
/// fields included, as the channel hands it over — except `resolve`, whose
/// reply is the one value and nothing else is kept of it. The host refuses
/// `resolve` to an agent key; the trait carries it for both roles because
/// the sidecar is the same code under another key.
pub trait Broker {
    fn request_grant(&mut self, ask: &GrantAsk) -> Result<Map<String, Value>, AgentError>;
    /// The grant's state once it is settled, or as it stands after `within`
    /// (at most [`WAIT_MS`]).
    fn wait_grant(
        &mut self,
        grant_id: &str,
        within: Duration,
    ) -> Result<Map<String, Value>, AgentError>;
    fn end_grant(&mut self, grant_id: &str) -> Result<Map<String, Value>, AgentError>;
    fn list_visible(&mut self) -> Result<Map<String, Value>, AgentError>;
    fn resolve(
        &mut self,
        grant_id: &str,
        reference: &Reference,
        ctx: &ResolveContext,
    ) -> Result<Zeroizing<String>, AgentError>;
    /// What withdraws, from another thread, the grant request this broker
    /// has waiting on a person while `request_grant` blocks on it; `None`
    /// for a broker that has no way to.
    fn withdrawal(&self) -> Option<Box<dyn Withdraw + Send>> {
        None
    }
}

impl<B: Broker + ?Sized> Broker for &mut B {
    fn request_grant(&mut self, ask: &GrantAsk) -> Result<Map<String, Value>, AgentError> {
        (**self).request_grant(ask)
    }
    fn wait_grant(
        &mut self,
        grant_id: &str,
        within: Duration,
    ) -> Result<Map<String, Value>, AgentError> {
        (**self).wait_grant(grant_id, within)
    }
    fn end_grant(&mut self, grant_id: &str) -> Result<Map<String, Value>, AgentError> {
        (**self).end_grant(grant_id)
    }
    fn list_visible(&mut self) -> Result<Map<String, Value>, AgentError> {
        (**self).list_visible()
    }
    fn resolve(
        &mut self,
        grant_id: &str,
        reference: &Reference,
        ctx: &ResolveContext,
    ) -> Result<Zeroizing<String>, AgentError> {
        (**self).resolve(grant_id, reference, ctx)
    }
    fn withdrawal(&self) -> Option<Box<dyn Withdraw + Send>> {
        (**self).withdrawal()
    }
}

/// Taking down this process's grant request that is waiting on a person,
/// from beside the call that waits on it.
pub trait Withdraw {
    /// Withdraw the request, if one is waiting: `false` once it is clear
    /// the host cannot (an older one, without the action), so there is no use in
    /// asking it again.
    fn withdraw(&mut self) -> bool;
}

/// The longest a `wait-grant` asks the host to hold the request for a
/// pending grant before answering with its state as it stands; the MCP
/// server asks for no longer than its call has left.
pub const WAIT_MS: u64 = 60_000;

/// How long `rowel run` keeps asking while the app's consent slot is busy,
/// and how long any client keeps re-sending an `associate` the busy slot
/// turned away, before the caller is handed the answer as it stands.
pub const PENDING_BUDGET_MS: u64 = 60_000;

/// The shortest wait between two asks of a busy slot, whatever
/// `retryAfterMs` said: a host that said `0` is asked again shortly, not in
/// a loop.
const MIN_RETRY_MS: u64 = 100;

/// How long a request may keep its caller waiting, and whether the caller
/// still waits at all: what [`decided`] keeps asking within, what the MCP
/// server calls off when its client cancels the call, and what the call's
/// watcher withdraws the ask on once it runs out. The deadline is the wall
/// clock's and runs from when the request was read, so a request's own
/// round trips count against it, and so does its wait behind another: one
/// whose time runs out before it is begun is never begun ([`Budget::begin`],
/// [`Budget::lapses`]).
pub struct Budget {
    deadline: Instant,
    state: Mutex<Waiting>,
    changed: Condvar,
}

#[derive(Default)]
struct Waiting {
    called_off: bool,
    begun: bool,
    lapsed: bool,
    ended: bool,
}

impl Budget {
    pub fn new(within: Duration) -> Self {
        let now = Instant::now();
        Self {
            deadline: now.checked_add(within).unwrap_or(now),
            state: Mutex::new(Waiting::default()),
            changed: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, Waiting> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The time left before the deadline.
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// The caller stopped waiting: nothing more is asked, and the answer is
    /// nobody's.
    pub fn call_off(&self) {
        self.state().called_off = true;
        self.changed.notify_all();
    }

    pub fn is_called_off(&self) -> bool {
        self.state().called_off
    }

    /// The request is taken up: whether there is anyone to do it for — it
    /// was not called off, and its time did not run out while it waited its
    /// turn. One that begins is its doer's to answer from here on; one out
    /// of time is [`Budget::lapses`]'s to answer, whichever of the two saw
    /// the deadline pass first.
    pub fn begin(&self) -> bool {
        let mut state = self.state();
        if state.called_off || state.lapsed || self.remaining().is_zero() {
            return false;
        }
        state.begun = true;
        self.changed.notify_all();
        true
    }

    /// Block until the request is begun or called off, or its time runs
    /// out with neither: whether it lapsed, waiting its turn. True once at
    /// most — for whoever then answers that nobody was asked. That the
    /// request has ended does not settle it: one passed by for being out of
    /// time ([`Budget::begin`]) has ended with no answer, and is answered
    /// from here.
    pub fn lapses(&self) -> bool {
        let mut state = self.state();
        loop {
            if state.begun || state.called_off || state.lapsed {
                return false;
            }
            let left = self.remaining();
            if left.is_zero() {
                state.lapsed = true;
                return true;
            }
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// The request is over, answered or not: whoever watches it stops.
    pub fn end(&self) {
        self.state().ended = true;
        self.changed.notify_all();
    }

    /// Wait `pause`, unless the request is called off first: whether the
    /// whole pause went by.
    pub fn pause(&self, pause: Duration) -> bool {
        let state = self.state();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, pause, |s| !s.called_off)
            .unwrap_or_else(|e| e.into_inner());
        !state.called_off
    }

    /// Block until the request ends, is called off, or runs out of time:
    /// whether it is still going — called off or out of time, with an ask
    /// that may be up for nobody.
    pub fn watch(&self) -> bool {
        let mut state = self.state();
        loop {
            if state.ended {
                return false;
            }
            let left = self.remaining();
            if state.called_off || left.is_zero() {
                return true;
            }
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Wait up to `pause` for the request to end: whether it has.
    pub fn wait_ended(&self, pause: Duration) -> bool {
        let state = self.state();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, pause, |s| !s.ended)
            .unwrap_or_else(|e| e.into_inner());
        state.ended
    }
}

/// A grant request, asked again while the answer is `pending` with a
/// `retryAfterMs`. That reply means the app's one consent slot was taken by
/// another dialog and the request was never put to the user — no grant was
/// issued, so nothing waits on it and `wait-grant` cannot settle it; asking
/// again once that dialog has closed is what settles it. The host is asked
/// again as long as the wait fits what is left of `budget` and the budget is
/// not called off; a `pending` that will not, or one without a
/// `retryAfterMs` (a routed approval, Tier 2), is the caller's to act on.
/// The reply comes back as the host sent it; the MCP tools pick their
/// fields from it.
pub fn decided(
    broker: &mut dyn Broker,
    ask: &GrantAsk,
    budget: &Budget,
) -> Result<Map<String, Value>, AgentError> {
    loop {
        let reply = broker.request_grant(ask)?;
        let retry_after_ms = reply.get("retryAfterMs").and_then(Value::as_u64);
        match (str_of(&reply, "state"), retry_after_ms) {
            ("pending", Some(ms)) => {
                let pause = Duration::from_millis(ms.max(MIN_RETRY_MS));
                if pause > budget.remaining() || !budget.pause(pause) {
                    return Ok(reply);
                }
            }
            _ => return Ok(reply),
        }
    }
}

/// The message that turns `AgentsDisabled` into the one thing to do about it.
pub const AGENTS_DISABLED: &str = "Turn on Agents in Rowel › Settings › Browser & agents";

/// What to do when the broker would not enrol the sidecar. The app enrols
/// the tool it carries by itself, so what is left to check is its switches
/// and which tool this is; a headless broker enrols the keys in its config.
pub const NOT_ENROLLED: &str = "Rowel has not set the command line tool up for the open lockbox. In the app, turn on \"Agents can use items in this lockbox\" for it and use the rowel command the app installs (Settings › General › Command line tool). A rowel serve broker lets in the sidecars whose keys its config lists under \"sidecars\"; rowel status shows this machine's.";

/// The message that keeps `GrantUnanswered` from reading as a refusal.
pub const UNANSWERED: &str =
    "Nobody answered Rowel's dialog in time. This is not a refusal: the user may not have seen it. Ask again once they are ready to answer.";

/// Why an action got no answer: the app was not there, the key file could
/// not be read or written, the workload token the environment offered could
/// not be turned into a proof, the channel made no sense of a reply, or the
/// host said no.
#[derive(Debug)]
pub enum AgentError {
    Unreachable(io::Error),
    Keys(io::Error),
    Identity(io::Error),
    Channel(ChannelError),
    /// The broker has not enrolled this machine's sidecar in the open
    /// lockbox, and would not when asked.
    NotEnrolled,
    Refused(Refused),
}

impl From<PeerError> for AgentError {
    fn from(error: PeerError) -> Self {
        match error {
            PeerError::Io(e) => AgentError::Unreachable(e),
            PeerError::Channel(e) => AgentError::Channel(e),
            PeerError::Refused(r) => AgentError::Refused(r),
        }
    }
}

impl AgentError {
    /// The short machine-readable word for the error: the refusal's code
    /// name (or its raw number for one this client does not know), or what
    /// went wrong before the host was asked. What a tool result's `error`
    /// and the proxy's error body carry.
    pub fn kind(&self) -> String {
        match self {
            AgentError::Unreachable(_) => "unreachable".to_string(),
            AgentError::Keys(_) => "key_file".to_string(),
            AgentError::Identity(_) => "workload_identity".to_string(),
            AgentError::Channel(ChannelError::Outdated) => "outdated".to_string(),
            AgentError::Channel(_) => "protocol".to_string(),
            AgentError::NotEnrolled => "not_enrolled".to_string(),
            AgentError::Refused(refused) => refused
                .code
                .map_or_else(|| refused.raw.to_string(), |code| format!("{code:?}")),
        }
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::Unreachable(e) => {
                write!(f, "Rowel is not running or not reachable: {e}")?;
                match transport::app_hint() {
                    Some(hint) => write!(f, ". {hint}"),
                    None => Ok(()),
                }
            }
            AgentError::Keys(e) => write!(f, "the client key could not be used: {e}"),
            AgentError::Identity(e) => write!(f, "the workload identity could not be proved: {e}"),
            AgentError::Channel(e @ ChannelError::Outdated) => write!(f, "{e}"),
            AgentError::Channel(e) => write!(f, "the app answered out of protocol: {e}"),
            AgentError::NotEnrolled => f.write_str(NOT_ENROLLED),
            AgentError::Refused(r) if r.code == Some(Code::AgentsDisabled) => {
                f.write_str(AGENTS_DISABLED)
            }
            AgentError::Refused(r) if r.code == Some(Code::GrantUnanswered) => {
                f.write_str(UNANSWERED)
            }
            AgentError::Refused(r) => f.write_str(&r.message),
        }
    }
}

impl std::error::Error for AgentError {}

/// What an association carries of `key`: its public half and proofs made
/// for this connection. Never a pre-proof key itself, and nothing at all to
/// a host that does not check proofs: the broker is whatever the
/// environment names, and either would let it in as this client elsewhere.
fn shown<T: Transport>(
    peer: &mut Peer<T>,
    key: &ClientKey,
    field: &str,
) -> Result<Map<String, Value>, PeerError> {
    let identity = key.identity().ok_or(ChannelError::Sealing)?;
    let mut shown = Map::new();
    shown.insert(field.into(), identity.public_key().into());
    shown.insert("keyProof".into(), peer.key_proof(&identity)?.into());
    if let Some(legacy) = &key.legacy_key {
        let proof = peer.legacy_proof(legacy, &identity)?;
        shown.insert("legacyProof".into(), proof.into());
    }
    Ok(shown)
}

/// `test-associate` under `key`: the host knows this key under this name, or
/// refuses with `AssociationFailed`.
pub fn test_associate<T: Transport>(peer: &mut Peer<T>, key: &ClientKey) -> Result<(), PeerError> {
    let mut message = shown(peer, key, "key")?;
    message.insert("id".into(), key.name.as_str().into());
    peer.call("test-associate", Value::Object(message))
        .map(|_| ())
}

/// `associate` under `key` as a client of `role` from `platform`: the user is
/// asked — or, with a `proof`, a Rowel Server verifies who this is instead —
/// and the name given comes back as the reply's `id`. The capabilities name
/// what this binary can do with a grant, so a host can tell a sidecar that
/// resolves from an agent that only asks. An `associate` the app turned away
/// because another dialog held its one slot — a refusal with a
/// `retryAfterMs` — is sent again after that wait, for as long as the waits
/// fit in [`PENDING_BUDGET_MS`]: two clients let in at the same moment are
/// asked one after the other, not the second refused.
pub fn associate<T: Transport>(
    peer: &mut Peer<T>,
    key: &ClientKey,
    role: Role,
    platform: &str,
    proof: Option<Proof>,
) -> Result<String, PeerError> {
    let capabilities = match role {
        Role::Agent => vec!["grants".to_string()],
        Role::Sidecar => vec!["grants".to_string(), "resolve".to_string()],
    };
    let hello = Hello {
        kind: role.kind(),
        platform: Some(platform.to_string()),
        version: Some(env!("CARGO_PKG_VERSION").to_string()),
        capabilities,
        proof,
    };
    let mut message = shown(peer, key, "idKey")?;
    message.insert("key".into(), peer.public_key().into());
    message.insert(
        "hello".into(),
        serde_json::to_value(hello).map_err(|_| ChannelError::Sealing)?,
    );
    let message = Value::Object(message);
    let budget = Budget::new(Duration::from_millis(PENDING_BUDGET_MS));
    loop {
        match peer.call("associate", message.clone()) {
            Ok(reply) => return Ok(str_of(&reply, "id").to_string()),
            Err(PeerError::Refused(refused)) => {
                let pause = refused
                    .retry_after_ms
                    .filter(|_| refused.code == Some(Code::ActionCancelledOrDenied))
                    .map(|ms| Duration::from_millis(ms.max(MIN_RETRY_MS)));
                match pause {
                    Some(pause) if pause <= budget.remaining() => std::thread::sleep(pause),
                    _ => return Err(PeerError::Refused(refused)),
                }
            }
            Err(other) => return Err(other),
        }
    }
}

/// What connects an [`Agent`] to the app: the socket, or in a test the
/// broker's own `Connection`. Shareable across threads, so the proxy can hold
/// its sidecar behind a mutex and reach it from any of the runtime's threads,
/// and an agent's withdrawal can open a connection of its own beside the one
/// a request waits on.
pub type Connector<T> = Box<dyn Fn() -> io::Result<T> + Send + Sync>;

/// A client of either role over one connection, made and let in at the first
/// action — so the MCP handshake works with the app closed — and made again
/// when it no longer serves: after an I/O error, which is the app having
/// restarted since; after `AssociationFailed`, which is the user having
/// forgotten the client in Settings or switched to a lockbox that does not
/// know its key, and is let in again there; after a reply the channel makes
/// no sense of, since the connection may be out of step.
pub struct Agent<T: Transport> {
    connect: Arc<dyn Fn() -> io::Result<T> + Send + Sync>,
    keys: Keys,
    platform: String,
    name: String,
    run_id: String,
    peer: Option<Peer<T>>,
    /// The key the connection was let in under, once it was: what a
    /// withdrawal proves itself with on a connection of its own.
    known: Arc<Mutex<Option<ClientKey>>>,
}

impl<T: Transport> Agent<T> {
    /// A client from `platform`, of the role `keys` holds the key for, and
    /// introducing itself as `name` until the app's dialog gives it one.
    pub fn new(connect: Connector<T>, keys: Keys, platform: String, name: String) -> Self {
        Self {
            connect: Arc::from(connect),
            keys,
            platform,
            name,
            run_id: fresh_run_id(),
            peer: None,
            known: Arc::default(),
        }
    }

    /// The sidecar: the CLI's own identity, whatever launched it.
    pub fn sidecar(connect: Connector<T>, keys: Keys) -> Self {
        Self::new(
            connect,
            keys,
            SIDECAR_PLATFORM.to_string(),
            SIDECAR_NAME.to_string(),
        )
    }

    /// The run id every grant request, resolve and end of this process
    /// carries.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// One action on an associated connection. A connection the app has
    /// dropped, or one whose association no longer holds, is made and let in
    /// again, once; a reply out of step drops the connection, for the next
    /// action to start afresh; any other failure is the answer.
    fn call(&mut self, action: &str, message: Value) -> Result<Map<String, Value>, AgentError> {
        let mut again = true;
        loop {
            let error = match self.associated()?.call(action, message.clone()) {
                Ok(reply) => return Ok(reply),
                Err(error) => error,
            };
            let (stale, retry) = match &error {
                PeerError::Io(_) => (true, true),
                PeerError::Refused(refused) => {
                    let lost = refused.code == Some(Code::AssociationFailed);
                    (lost, lost)
                }
                PeerError::Channel(_) => (true, false),
            };
            if stale {
                self.peer = None;
            }
            if !(retry && again) {
                return Err(error.into());
            }
            again = false;
        }
    }

    /// The connection, made and let in if it is not yet. `test-associate` first
    /// — a key the app knows is let straight in — then `associate`, which asks
    /// the user and names the client, or at a Rowel Server carries the
    /// workload token the environment offers so no one need be asked
    /// (`workload`). A connection whose association failed is dropped, so
    /// the next action starts over rather than on a half-open door.
    fn associated(&mut self) -> Result<&mut Peer<T>, AgentError> {
        if self.peer.is_none() {
            let transport = (self.connect)().map_err(AgentError::Unreachable)?;
            let mut peer = Peer::connect(transport, CLIENT_ID)?;
            self.let_in(&mut peer)?;
            self.peer = Some(peer);
        }
        Ok(self.peer.as_mut().expect("connected above"))
    }

    /// `test-associate` under the record's name, then `associate` when the
    /// open lockbox does not know the key under it. An app that already lets
    /// the key in under another name — another lockbox's — answers that
    /// `associate` with the record it has and asks nobody, and the name it
    /// gives is kept, so the next connection to this lockbox is let straight
    /// in.
    ///
    /// A sidecar is not let in by a person: the broker enrols it, under a key
    /// of the broker's choosing — the app has the tool it carries mint one,
    /// replacing the record this process read. So a sidecar that is refused
    /// reads its record again and, finding another key there, asks once more
    /// under that one.
    fn let_in(&mut self, peer: &mut Peer<T>) -> Result<(), AgentError> {
        let load = |keys: &Keys, name: &str| keys.load_or_mint(name).map_err(AgentError::Keys);
        let key = load(&self.keys, &self.name)?;
        let sidecar = self.keys.role() == Role::Sidecar;
        let unenrolled = |error: &AgentError| {
            sidecar
                && matches!(error, AgentError::Refused(refused)
                    if refused.code == Some(Code::AssociationFailed))
        };
        let tried = key.key.clone();
        match self.let_in_under(peer, key) {
            Err(error) if unenrolled(&error) => {}
            other => return other,
        }
        let key = load(&self.keys, &self.name)?;
        if key.key == tried {
            return Err(AgentError::NotEnrolled);
        }
        self.let_in_under(peer, key).map_err(|error| match error {
            error if unenrolled(&error) => AgentError::NotEnrolled,
            error => error,
        })
    }

    fn let_in_under(&mut self, peer: &mut Peer<T>, mut key: ClientKey) -> Result<(), AgentError> {
        match test_associate(peer, &key) {
            Ok(()) => {
                *lock(&self.known) = Some(key);
                return Ok(());
            }
            Err(PeerError::Refused(refused)) if refused.code == Some(Code::AssociationFailed) => {}
            Err(other) => return Err(other.into()),
        }
        // The proof is fetched only now: it is bound to the session key the
        // exchange just made, and a known key needs none.
        let proof = workload::proof_for(&peer.public_key()).map_err(AgentError::Identity)?;
        let name = associate(peer, &key, self.keys.role(), &self.platform, proof)?;
        if !name.is_empty() && name != key.name {
            key.name = name;
            self.keys.save(&key).map_err(AgentError::Keys)?;
        }
        *lock(&self.known) = Some(key);
        Ok(())
    }
}

/// [`Withdraw`] for an [`Agent`]'s requests: a connection of its own, made
/// when first needed and let in under the agent's key, so no second
/// association is asked for.
pub struct Withdrawal<T: Transport> {
    connect: Arc<dyn Fn() -> io::Result<T> + Send + Sync>,
    known: Arc<Mutex<Option<ClientKey>>>,
    run_id: String,
    peer: Option<Peer<T>>,
}

impl<T: Transport> Withdraw for Withdrawal<T> {
    fn withdraw(&mut self) -> bool {
        // Not let in yet: no ask of this client's can be up.
        let Some(key) = lock(&self.known).clone() else {
            return true;
        };
        if self.peer.is_none() {
            let connected = (self.connect)()
                .map_err(PeerError::Io)
                .and_then(|transport| Peer::connect(transport, CLIENT_ID))
                .and_then(|mut peer| test_associate(&mut peer, &key).map(|()| peer));
            match connected {
                Ok(peer) => self.peer = Some(peer),
                Err(_) => return true,
            }
        }
        let peer = self.peer.as_mut().expect("connected above");
        match peer.call("withdraw-request", json!({ "runId": self.run_id })) {
            Ok(_) => true,
            Err(PeerError::Refused(refused)) => refused.code != Some(Code::IncorrectAction),
            Err(_) => {
                self.peer = None;
                true
            }
        }
    }
}

fn lock<V>(mutex: &Mutex<V>) -> MutexGuard<'_, V> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl<T: Transport + Send + 'static> Broker for Agent<T> {
    fn request_grant(&mut self, ask: &GrantAsk) -> Result<Map<String, Value>, AgentError> {
        let mut message =
            serde_json::to_value(ask).map_err(|_| AgentError::Channel(ChannelError::Sealing))?;
        message["runId"] = self.run_id.clone().into();
        self.call("request-grant", message)
    }

    fn wait_grant(
        &mut self,
        grant_id: &str,
        within: Duration,
    ) -> Result<Map<String, Value>, AgentError> {
        let timeout_ms = u64::try_from(within.as_millis())
            .unwrap_or(u64::MAX)
            .min(WAIT_MS);
        self.call(
            "wait-grant",
            json!({ "grantId": grant_id, "timeoutMs": timeout_ms }),
        )
    }

    fn end_grant(&mut self, grant_id: &str) -> Result<Map<String, Value>, AgentError> {
        self.call(
            "end-grant",
            json!({ "grantId": grant_id, "runId": self.run_id }),
        )
    }

    fn list_visible(&mut self) -> Result<Map<String, Value>, AgentError> {
        self.call("list-visible", json!({}))
    }

    // The value is moved out of the opened reply, not copied, so the one
    // String that held it is the one wiped on drop; the rest of the reply is
    // the envelope.
    fn resolve(
        &mut self,
        grant_id: &str,
        reference: &Reference,
        ctx: &ResolveContext,
    ) -> Result<Zeroizing<String>, AgentError> {
        let message = json!({
            "runId": self.run_id,
            "grantId": grant_id,
            "ref": reference.to_string(),
            "context": ctx,
        });
        let mut reply = self.call("resolve", message)?;
        match reply.remove("value") {
            Some(Value::String(value)) => Ok(Zeroizing::new(value)),
            _ => Err(AgentError::Channel(ChannelError::BadReply)),
        }
    }

    fn withdrawal(&self) -> Option<Box<dyn Withdraw + Send>> {
        Some(Box::new(Withdrawal {
            connect: self.connect.clone(),
            known: self.known.clone(),
            run_id: self.run_id.clone(),
            peer: None,
        }))
    }
}

/// Sixteen random bytes as hex: opaque, well under the host's 64 characters,
/// and new for every process so the audit log tells one run from the next.
fn fresh_run_id() -> String {
    rand::random::<[u8; 16]>()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_id_is_hex_and_fresh_per_process() {
        let (a, b) = (fresh_run_id(), fresh_run_id());
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn a_platform_has_a_label_a_person_reads() {
        assert_eq!(label("claude-code"), "Claude Code");
        assert_eq!(label("codex"), "Codex");
        assert_eq!(label("cursor"), "Cursor");
        assert_eq!(label("something-else"), "Agent");
    }

    #[test]
    fn a_grant_ask_is_the_shape_the_host_reads() {
        let ask = GrantAsk {
            reason: None,
            items: ItemSelector::Lockbox,
            targets: vec![Target::Origin("https://github.com".into())],
            pin: None,
            modes: vec![Mode::Fill],
        };
        assert_eq!(
            serde_json::to_value(&ask).unwrap(),
            json!({ "items": "lockbox", "targets": [{ "origin": "https://github.com" }], "modes": ["fill"] })
        );
        let ask = GrantAsk {
            reason: Some("deploy".into()),
            items: ItemSelector::Ids(vec!["item-1".into()]),
            targets: vec![Target::Http {
                host: "api.stripe.com".into(),
                path: "/v1/*".into(),
                methods: vec![],
            }],
            pin: None,
            modes: vec![Mode::Header],
        };
        assert_eq!(
            serde_json::to_value(&ask).unwrap(),
            json!({
                "reason": "deploy",
                "items": { "ids": ["item-1"] },
                "targets": [{ "http": { "host": "api.stripe.com", "path": "/v1/*", "methods": [] } }],
                "modes": ["header"],
            })
        );
    }

    /// A host whose answers to `request-grant` are scripted, in order; the
    /// last one repeats.
    struct Scripted {
        answers: Vec<Map<String, Value>>,
        asked: usize,
    }

    impl Broker for Scripted {
        fn request_grant(&mut self, _ask: &GrantAsk) -> Result<Map<String, Value>, AgentError> {
            let answer = self.answers[self.asked.min(self.answers.len() - 1)].clone();
            self.asked += 1;
            Ok(answer)
        }
        fn wait_grant(
            &mut self,
            _grant_id: &str,
            _within: Duration,
        ) -> Result<Map<String, Value>, AgentError> {
            Ok(Map::new())
        }
        fn end_grant(&mut self, _grant_id: &str) -> Result<Map<String, Value>, AgentError> {
            Ok(Map::new())
        }
        fn list_visible(&mut self) -> Result<Map<String, Value>, AgentError> {
            Ok(Map::new())
        }
        fn resolve(
            &mut self,
            _grant_id: &str,
            _reference: &Reference,
            _ctx: &ResolveContext,
        ) -> Result<Zeroizing<String>, AgentError> {
            Ok(Zeroizing::new(String::new()))
        }
    }

    fn reply(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn budget() -> Budget {
        Budget::new(Duration::from_millis(PENDING_BUDGET_MS))
    }

    fn login_ask() -> GrantAsk {
        GrantAsk {
            reason: None,
            items: ItemSelector::Lockbox,
            targets: vec![Target::Origin("https://github.com".into())],
            pin: None,
            modes: vec![Mode::Fill],
        }
    }

    // A busy consent slot answers `pending` with a short `retryAfterMs` and
    // issues nothing: the request is asked again after the wait, as many
    // times as the budget allows, and the caller gets the decided state.
    #[test]
    fn a_pending_with_a_short_retry_is_asked_again_until_decided() {
        let busy = reply(json!({ "grantId": "g", "state": "pending", "retryAfterMs": 1 }));
        let active = reply(json!({ "grantId": "g", "state": "active", "items": [] }));
        let mut broker = Scripted {
            answers: vec![busy.clone(), busy, active],
            asked: 0,
        };
        let result = decided(&mut broker, &login_ask(), &budget()).unwrap();
        assert_eq!(result["state"], "active");
        assert_eq!(broker.asked, 3);
    }

    // A `pending` the caller must act on itself comes back as it is: one
    // whose wait would not fit the budget, and one with no `retryAfterMs`
    // at all, which is a routed approval to be waited on.
    #[test]
    fn a_pending_past_the_budget_or_without_a_retry_comes_back_as_it_is() {
        let long = reply(
            json!({ "grantId": "g", "state": "pending", "retryAfterMs": PENDING_BUDGET_MS + 1 }),
        );
        let mut broker = Scripted {
            answers: vec![long],
            asked: 0,
        };
        let result = decided(&mut broker, &login_ask(), &budget()).unwrap();
        assert_eq!(result["state"], "pending");
        assert_eq!(result["retryAfterMs"], PENDING_BUDGET_MS + 1);
        assert_eq!(broker.asked, 1);

        let routed = reply(json!({ "grantId": "g", "state": "pending" }));
        let mut broker = Scripted {
            answers: vec![routed],
            asked: 0,
        };
        let result = decided(&mut broker, &login_ask(), &budget()).unwrap();
        assert_eq!(result["state"], "pending");
        assert_eq!(broker.asked, 1);
    }

    // A host that says `retryAfterMs: 0` is asked again after a short pause,
    // not in a loop, and only while the budget lasts; a wait too long to fit
    // — however long — ends the asking without arithmetic that overflows.
    #[test]
    fn a_retry_of_zero_does_not_spin_and_a_huge_one_does_not_overflow() {
        let now = reply(json!({ "state": "pending", "retryAfterMs": 0 }));
        let mut broker = Scripted {
            answers: vec![now],
            asked: 0,
        };
        let started = Instant::now();
        let result = decided(
            &mut broker,
            &login_ask(),
            &Budget::new(Duration::from_millis(350)),
        )
        .unwrap();
        assert_eq!(result["state"], "pending");
        assert!(
            (2..=4).contains(&broker.asked),
            "asked {} times",
            broker.asked
        );
        assert!(started.elapsed() >= Duration::from_millis(MIN_RETRY_MS));

        let short = reply(json!({ "state": "pending", "retryAfterMs": 1 }));
        let huge = reply(json!({ "state": "pending", "retryAfterMs": u64::MAX }));
        let mut broker = Scripted {
            answers: vec![short, huge],
            asked: 0,
        };
        let result = decided(&mut broker, &login_ask(), &budget()).unwrap();
        assert_eq!(result["retryAfterMs"], u64::MAX);
        assert_eq!(broker.asked, 2);
    }

    // Once whoever asked stops waiting, the slot is asked no more.
    #[test]
    fn a_called_off_request_is_asked_no_more() {
        let busy = reply(json!({ "state": "pending", "retryAfterMs": 1 }));
        let mut broker = Scripted {
            answers: vec![busy],
            asked: 0,
        };
        let budget = budget();
        budget.call_off();
        let result = decided(&mut broker, &login_ask(), &budget).unwrap();
        assert_eq!(result["state"], "pending");
        assert_eq!(broker.asked, 1);
    }

    // A request passed by for being out of time has ended with no answer:
    // its lapse is still there to report, once, whoever looked first.
    #[test]
    fn a_request_passed_by_out_of_time_still_lapses_once() {
        let budget = Budget::new(Duration::ZERO);
        assert!(!budget.begin());
        budget.end();
        assert!(budget.lapses());
        assert!(!budget.lapses());
    }

    #[test]
    fn an_mcp_client_names_its_platform() {
        assert_eq!(platform_of_client("claude-code"), Some("claude-code"));
        assert_eq!(platform_of_client("codex-mcp-client"), Some("codex"));
        assert_eq!(platform_of_client("cursor-vscode"), Some("cursor"));
        assert_eq!(platform_of_client("Cursor"), Some("cursor"));
        assert_eq!(platform_of_client("some-inspector"), None);
    }

    use crate::testing::{harness, AGENT_KEY, AGENT_NAME};
    use rowel_broker::testing::Mock;

    fn listed(agent: &mut Agent<crate::testing::Shared>) -> Result<Map<String, Value>, AgentError> {
        agent.list_visible()
    }

    // The user forgets the agent in Settings: its next action is let in
    // again — the dialog, as on first use — rather than failing until the
    // process is restarted.
    #[test]
    fn a_forgotten_agent_is_let_in_again_at_its_next_action() {
        let mut harness = harness(
            Mock {
                consent: Some("Claude again".into()),
                ..Mock::unlocked().known_agent(AGENT_NAME, AGENT_KEY, "claude-code")
            },
            Role::Agent,
            true,
        );
        listed(&mut harness.agent).unwrap();
        harness.host().host().clients.borrow_mut().clear();

        listed(&mut harness.agent).unwrap();
        let connection = harness.host();
        let clients = connection.host().clients.borrow();
        // The lockbox forgot the pre-proof key, so the new record is filed
        // under the pair's public half.
        let stored = harness.keys().load().unwrap().unwrap();
        let proved = stored.identity().unwrap().public_key();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].key, proved);
        assert_eq!(clients[0].auth_key.as_deref(), Some(proved.as_str()));
        assert_eq!(clients[0].name, "Claude again");
        drop(clients);
        drop(connection);
        assert_eq!(stored.name, "Claude again");
    }

    // A sidecar is the broker's to let in: nobody is asked, whatever they
    // would have said, and the key it proves is the one enrolled.
    #[test]
    fn a_sidecar_the_broker_enrols_is_let_in_with_nobody_asked() {
        let mut harness = harness(
            Mock {
                consent: None,
                enrols: Some("Rowel CLI".into()),
                ..Mock::unlocked()
            },
            Role::Sidecar,
            false,
        );
        listed(&mut harness.agent).unwrap();
        let proved = harness.keys().load().unwrap().unwrap().key;
        let connection = harness.host();
        let clients = connection.host().clients.borrow();
        assert_eq!(clients.len(), 1);
        assert!(clients[0].resolves());
        assert_eq!(clients[0].auth_key.as_deref(), Some(proved.as_str()));
    }

    // A broker that enrols none: the dialog would say yes, and is not what
    // lets a sidecar in.
    #[test]
    fn a_sidecar_the_broker_does_not_enrol_is_told_what_to_do() {
        let mut harness = harness(
            Mock {
                consent: Some("Rowel CLI".into()),
                ..Mock::unlocked()
            },
            Role::Sidecar,
            false,
        );
        let error = listed(&mut harness.agent).unwrap_err();
        assert_eq!(error.kind(), "not_enrolled");
        assert_eq!(error.to_string(), NOT_ENROLLED);
        let connection = harness.host();
        assert!(connection.host().clients.borrow().is_empty());
        assert_eq!(connection.host().enrol_asks.borrow().len(), 1, "asked once");
    }

    // The app enrols a key it has the tool mint, in place of the one this
    // process read: refused under the old one, the sidecar reads its record
    // again and is let in under the new.
    #[test]
    fn a_sidecar_whose_key_the_broker_replaced_asks_again_under_the_new_one() {
        let enrolled = ClientKey::mint("Rowel CLI");
        // Where the harness keeps the key, known once it is made.
        let path = Arc::new(Mutex::new(None::<std::path::PathBuf>));
        let (at, replacement) = (path.clone(), enrolled.clone());
        let mock = Mock {
            on_enrol: Some(Box::new(move || {
                let path = lock(&at).clone().expect("the harness is made");
                Keys::in_file(Role::Sidecar, path)
                    .save(&replacement)
                    .unwrap()
            })),
            ..Mock::unlocked().known_sidecar("Rowel CLI", &enrolled.key)
        };
        mock.clients.borrow_mut()[0].auth_key = Some(enrolled.key.clone());
        let mut harness = harness(mock, Role::Sidecar, false);
        *lock(&path) = Some(harness.key_path.clone());
        listed(&mut harness.agent).unwrap();
        assert_eq!(harness.keys().load().unwrap().unwrap().key, enrolled.key);
        let connection = harness.host();
        assert_eq!(connection.host().enrol_asks.borrow().len(), 1);
        assert_eq!(connection.host().clients.borrow().len(), 1);
    }

    // A refusal to let it in again is the answer, not a loop: one dialog per
    // action.
    #[test]
    fn a_forgotten_agent_refused_at_the_dialog_is_told_so_once() {
        let mut harness = harness(
            Mock {
                consent: None,
                ..Mock::unlocked().known_agent(AGENT_NAME, AGENT_KEY, "claude-code")
            },
            Role::Agent,
            true,
        );
        listed(&mut harness.agent).unwrap();
        harness.host().host().clients.borrow_mut().clear();
        let error = listed(&mut harness.agent).unwrap_err();
        assert_eq!(error.kind(), "ActionCancelledOrDenied");
    }

    // A switch to a lockbox the key was never let into asks there; back in
    // one that knows the key under another name — another lockbox's — a new
    // process is let in with nobody asked, and keeps that lockbox's name.
    #[test]
    fn a_lockbox_switch_asks_once_where_the_key_is_new_and_never_where_it_is_known() {
        let mut harness = harness(
            Mock {
                consent: Some("Claude (work)".into()),
                ..Mock::unlocked().known_agent(AGENT_NAME, AGENT_KEY, "claude-code")
            },
            Role::Agent,
            true,
        );
        listed(&mut harness.agent).unwrap();
        let home = harness.host().host().clients.replace(Vec::new());
        listed(&mut harness.agent).unwrap();
        assert_eq!(
            harness.keys().load().unwrap().unwrap().name,
            "Claude (work)"
        );

        *harness.host().host().clients.borrow_mut() = home;
        let link = harness.link.clone();
        let mut next_process = Agent::new(
            Box::new(move || Ok(link.clone())),
            harness.keys(),
            "claude-code".into(),
            AGENT_NAME.into(),
        );
        harness.host().host().associate_busy.set(u32::MAX);
        listed(&mut next_process).unwrap();
        assert_eq!(harness.keys().load().unwrap().unwrap().name, AGENT_NAME);
    }

    /// The broker's connection, but one that falls a reply behind once
    /// `lag` is set — what a socket does after a reply was lost — and stays
    /// behind for as long as it is used.
    struct Lagging {
        inner: crate::testing::Shared,
        lag: Arc<std::sync::atomic::AtomicBool>,
        late: Option<Vec<u8>>,
    }

    impl Transport for Lagging {
        fn roundtrip(&mut self, request: &[u8]) -> io::Result<Vec<u8>> {
            let reply = self.inner.roundtrip(request)?;
            if self.late.is_none() && !self.lag.swap(false, std::sync::atomic::Ordering::SeqCst) {
                return Ok(reply);
            }
            Ok(self.late.replace(reply).unwrap_or_else(|| b"{}".to_vec()))
        }
    }

    // A reply the channel makes no sense of drops the connection: the next
    // action starts on a fresh one rather than staying a reply behind.
    #[test]
    fn a_reply_out_of_step_drops_the_connection() {
        let harness = harness(
            Mock::unlocked().known_agent(AGENT_NAME, AGENT_KEY, "claude-code"),
            Role::Agent,
            true,
        );
        let lag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (link, trigger) = (harness.link.clone(), lag.clone());
        let mut agent = Agent::new(
            Box::new(move || {
                Ok(Lagging {
                    inner: link.clone(),
                    lag: trigger.clone(),
                    late: None,
                })
            }),
            harness.keys(),
            "claude-code".into(),
            AGENT_NAME.into(),
        );
        agent.list_visible().unwrap();
        lag.store(true, std::sync::atomic::Ordering::SeqCst);
        let error = agent.list_visible().unwrap_err();
        assert_eq!(error.kind(), "protocol");
        agent.list_visible().unwrap();
        agent.list_visible().unwrap();
    }

    // Two clients let in at the same moment: the second finds the dialog
    // taken, waits as told, and is asked once the first has been answered.
    #[test]
    fn an_associate_that_finds_the_dialog_taken_is_sent_again() {
        let mut harness = harness(
            Mock {
                consent: Some("Claude Code".into()),
                ..Mock::unlocked()
            },
            Role::Agent,
            false,
        );
        harness.host().host().associate_busy.set(2);
        listed(&mut harness.agent).unwrap();
        let connection = harness.host();
        assert_eq!(connection.host().associate_busy.get(), 0);
        assert_eq!(connection.host().clients.borrow().len(), 1);
    }
}
