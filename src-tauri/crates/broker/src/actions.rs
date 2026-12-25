//! What a client may ask for, and what it gets.
//!
//! One [`Connection`] per client process: it owns the session keys and
//! remembers which client has proved an association on it. The vault is
//! reached through [`Host`], a handful of operations with no notion of
//! sessions, stores or Tauri, so the whole exchange runs against a fake in
//! the tests and against the app (`super::AppHost`) in the binary.
//!
//! Three kinds of client speak the one protocol ([`ClientKind`]). What each
//! may say is a fixed vocabulary, checked right after the association: an
//! extension fills and so receives secrets; an agent asks for grants and is
//! told *granted*, *denied* or *pending*, never a password; a sidecar asks
//! for grants too and, alone, resolves a placeholder under one — the one
//! reply besides a fill that carries a value. The kind is the stored
//! record's, never what the connection claims. A sidecar's record is the
//! host's own to write ([`Host::enrol`]): no person is asked to let one in,
//! since a dialog cannot tell the command line tool from a program that
//! says it is one.

use std::fmt;

use rowel_core::models::zeroize_map;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::grant::{
    hides_text, GrantReply, GrantRequest, ItemSelector, Mode, Pin, ResolveContext, State, Target,
};
use super::hub::Hub;
use super::passkeys::{self, Assertion, Registration};
use super::protocol::{self, str_of, Code, Session, KEY_PROOFS};
use super::reference::Reference;
use super::signal::Signal;

/// A login the extension may fill: the one secret it needs and the identity
/// it shows in its picker. `totp` is the current code, when the entry has a
/// seed, so the extension can fill the second step without another ask.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Login {
    /// What the extension names the login by when it asks for its code or
    /// saves over it: the item's id, or for a login in a lockbox that is not
    /// open, whatever the host addresses it by there.
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub totp: Option<String>,
    /// The name of the lockbox the login is in, when that is not the open
    /// one: sent as the entry's `group`, which the extension shows beside it.
    pub lockbox: Option<String>,
}

// What the extension's picker shows, never the password or the code.
impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("lockbox", &self.lockbox)
            .finish_non_exhaustive()
    }
}

/// Which lockboxes a request for a login is answered from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The open lockbox alone: a fill in agent mode, a fill under a grant,
    /// and whatever a host with one lockbox serves.
    Open,
    /// Every lockbox that fills for a person: the open one first, then each
    /// that fills beside it — for the app, those whose key it holds, that
    /// are not an org's and whose switch is on.
    All,
}

/// What a client is, which decides what it may ask for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    /// The browser extension: the one client a secret is served to for a fill.
    #[default]
    Extension,
    /// A coding agent, an MCP server, a hook: asks for grants, never a value.
    Agent,
    /// The CLI or proxy that performs `header`, `body` and `env` modes under a grant.
    Sidecar,
}

impl ClientKind {
    /// Whether a client of this kind may say `action` at all, past the
    /// association. The vocabulary is the point of the kinds: a fill's
    /// secrets go only to an extension, a grant is asked for only by an
    /// agent or a sidecar, a placeholder is resolved only by a sidecar — one
    /// the host enrolled ([`Client::permits`]) — and the few actions that
    /// carry nothing personal are everyone's. An action not named here is
    /// not permitted to anyone, which is the safe answer for one a later
    /// host adds.
    pub fn permits(self, action: &str) -> bool {
        match action {
            "get-databasehash" | "generate-password" | "lock-database" => true,
            "get-logins" | "get-totp" | "set-login" | "passkeys-register" | "passkeys-get"
            | "has-passkey" | "get-signals" | "report-exposure" => self == ClientKind::Extension,
            "request-grant" | "wait-grant" | "end-grant" | "grant-status" | "list-visible"
            | "withdraw-request" => self != ClientKind::Extension,
            "resolve" => self == ClientKind::Sidecar,
            _ => false,
        }
    }
}

/// A client the user let in: the name they gave it and its identification
/// public key. Kept inside the vault it was let into (see `super::clients`),
/// which is what makes the key worth something: the KeePassXC protocol has
/// no step in which an extension proves it holds the private half, so
/// whoever can present the public key is that client. A command line client
/// does prove it ([`Client::auth_key`], `super::proof`). A row stored
/// before there were kinds is `{"name","key"}` and reads back as an extension
/// created at time zero, which is what it was.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Client {
    pub name: String,
    /// The identification public key, base64: what rules, grants and the
    /// log name the client by. The whole credential when `auth_key` is unset.
    pub key: String,
    /// When set, only a proof of this key's private half lets the client
    /// in. Differs from `key` for a client let in before proofs, whose
    /// record keeps the `key` its rules name ([`Host::bind_client`]). Stored
    /// apart from the record (`lockbox::CLIENT_AUTH_KEYS_META`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
    #[serde(default)]
    pub kind: ClientKind,
    /// What the client said it runs on when it was let in: `claude-code`,
    /// `codex`, `cursor`, `browser-use`, `cli`, …
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default)]
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at_ms: Option<i64>,
    /// Tier 2 only: the agent definition this client resolved to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// An extension in a browser an AI agent drives, as the user marked it
    /// in Rowel: every fill it asks for is a grant, whatever the extension
    /// says of its own agent mode, so the agent cannot switch the extension
    /// out of it. Not written while off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub driven_by_agent: bool,
    /// A sidecar the host itself let in ([`Host::enrol`]): the only client
    /// a value is resolved for ([`Client::permits`]). A sidecar a person let
    /// in at a dialog, before hosts enrolled them, is stored without it and
    /// resolves nothing until the host enrols it. Not written while off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enrolled: bool,
}

impl Client {
    /// Whether `key` lets its holder in as this client; `possessed` is
    /// whether the holder proved its private half on this connection.
    pub fn answers_to(&self, key: &str, possessed: bool) -> bool {
        match &self.auth_key {
            Some(auth_key) => possessed && auth_key == key,
            None => self.key == key,
        }
    }

    /// No two records may share a key in either field: rules name a client
    /// by its key, so a second record would inherit the first's.
    pub fn goes_by(&self, key: &str) -> bool {
        self.key == key || self.auth_key.as_deref() == Some(key)
    }

    /// Whether the client may say `action`: its kind's vocabulary
    /// ([`ClientKind::permits`]), and `resolve` only for a sidecar the host
    /// enrolled.
    pub fn permits(&self, action: &str) -> bool {
        self.kind.permits(action) && (action != "resolve" || self.resolves())
    }

    /// Whether this is a sidecar the host enrolled: the one client a value
    /// is resolved for. Always one that proves its key, which is how it was
    /// enrolled: a record that lost the key it proves is let in by whoever
    /// presents its public one, and is given no value on that.
    pub fn resolves(&self) -> bool {
        self.kind == ClientKind::Sidecar && self.enrolled && self.auth_key.is_some()
    }

    /// Whether the client fills for a person: an extension the user did not
    /// mark as an agent's. The one kind of client whose pairing can roam
    /// ([`Host::roaming_clients`]).
    pub fn fills_for_a_person(&self) -> bool {
        self.kind == ClientKind::Extension && !self.driven_by_agent
    }
}

/// What a client says it is, inside the sealed `associate` / `test-associate`.
/// An unmodified KeePassXC-Browser sends none, and none is an extension.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hello {
    #[serde(default)]
    pub kind: ClientKind,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Who the client is, said with a token its platform minted rather than
    /// by a person answering the dialog (`spec/02`, workload identity). Only
    /// a Rowel Server verifies one; this broker carries it to the host, and
    /// a host that does not read proofs ignores it. Inside the `hello` rather
    /// than beside it so `Host::associate` keeps its shape across every host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Proof>,
}

/// A workload identity proof: `kind` names the verifier (`oidc` for a JWT a
/// platform minted), `token` is the credential as the platform gave it, and
/// `nonce` echoes the server's challenge for a platform whose audience is
/// fixed. The token is what grants access, so `Debug` never shows it: a
/// `Hello` is logged by hosts, and a proof travels inside one.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proof {
    pub kind: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

impl std::fmt::Debug for Proof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proof")
            .field("kind", &self.kind)
            .field("token", &format_args!("<{} chars>", self.token.len()))
            .field("nonce", &self.nonce)
            .finish()
    }
}

/// The name a sidecar's record goes by when a host makes one: nobody is asked
/// to let a sidecar in ([`Host::enrol`]), so nobody names it.
pub const SIDECAR_NAME: &str = "Rowel CLI";

/// What this broker can do beyond KeePassXC's protocol, told to every client
/// at association. The version string stays `2.7.7` for the extension's sake,
/// so this is the one place a client learns the agent actions exist; an
/// action added later adds a word here, so a client can tell a host that
/// serves it from one that will refuse it.
pub const BROKER_CAPABILITIES: [&str; 4] = ["grants", "signals", "resolve", "has-passkey"];

/// An item as an agent may see it: a name to ask for it by, enough to tell the
/// user which account it is, and which fields a grant could cover. Never a
/// value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VisibleRef {
    /// `rowel://<lockbox id>/<item id>`.
    #[serde(rename = "ref")]
    pub reference: String,
    pub title: String,
    pub kind: String,
    pub fields: Vec<String>,
}

/// Which families of clients the local broker serves. Sharing a socket is
/// not sharing a permission: a stored pairing must still be enabled on each
/// request, in addition to the action, lockbox and grant checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientAccess {
    pub extensions: bool,
    pub agents: bool,
}

impl ClientAccess {
    /// Whether there is any reason to listen on the data-directory socket.
    pub fn listening(self) -> bool {
        self.extensions || self.agents
    }

    pub fn check(self, kind: ClientKind) -> Result<(), Code> {
        match kind {
            ClientKind::Extension => self
                .extensions
                .then_some(())
                .ok_or(Code::ActionCancelledOrDenied),
            ClientKind::Agent | ClientKind::Sidecar => {
                self.agents.then_some(()).ok_or(Code::AgentsDisabled)
            }
        }
    }
}

/// The vault as the client host sees it.
pub trait Host {
    /// Whether the host is still switched on. Asked before every request, so
    /// turning it off in Settings ends the connections that are up, not only
    /// the ones to come.
    fn enabled(&self) -> bool;
    /// A desktop host has independent switches. Hosts without these switches
    /// retain their own admission policy and the same per-kind vocabulary.
    fn client_access(&self) -> ClientAccess {
        ClientAccess {
            extensions: true,
            agents: true,
        }
    }
    /// The connections this host is served on, which its clear signals
    /// reach: every serving loop registers there, and only there, so a signal
    /// one host raises never reaches another host's connections in the same
    /// process.
    fn hub(&self) -> &Hub;
    /// A stable digest of the open vault, or `None` while locked. The
    /// extension keys its associations by it, so each workspace is its own.
    fn database_hash(&self) -> Option<String>;
    /// The session the open vault is in: it changes whenever another vault,
    /// or none, takes its place — a lock, a switch to another lockbox. A
    /// request is let in and answered within one session
    /// ([`Connection::handle`]), so that a client one lockbox let in is never
    /// answered from the lockbox that took its place meanwhile. A host with
    /// one vault, whose clients are the same whenever it is open, has one
    /// session.
    fn session(&self) -> u64 {
        0
    }
    /// The clients let into the open vault. Empty while locked.
    fn clients(&self) -> Vec<Client>;
    /// The clients whose pairing roams: it is good in every lockbox that
    /// fills for a person ([`Reach::All`]), not only in the one that let the
    /// client in. For the app, those let in by a lockbox without agent
    /// access, the open one or one that fills beside it; a lockbox that
    /// serves agents keeps its pairings to itself. Only the ones that fill
    /// for a person count ([`Client::fills_for_a_person`]). A host with one
    /// lockbox has none.
    fn roaming_clients(&self) -> Vec<Client> {
        Vec::new()
    }
    /// Of the digests an extension holds associations under (its
    /// `connectedKeys`), one of a lockbox beside the open one whose pairings
    /// roam: the hash to tell an extension that holds none for the open
    /// lockbox, so that it proves the association it has. `None` when it
    /// holds none of those, and always for a host with one lockbox.
    fn roaming_hash(&self, _held: &[String]) -> Option<String> {
        None
    }
    /// Ask the user whether the client holding `key`, which says it is `who`,
    /// may be let in, and let it into the open vault if they say so: the
    /// record as stored, proving the key when `possessed`. Never asked for a
    /// sidecar, which is the host's to let in ([`Host::enrol`]). A key the open
    /// vault already lets in ([`Client::answers_to`]) is its record, with
    /// nobody asked — the client lost its own copy of the name, or holds
    /// the name another lockbox gave it. A key a record goes by without
    /// answering to it is `AssociationFailed`, with nobody asked. A refusal
    /// or no
    /// answer is `ActionCancelledOrDenied`; the same with a `retry_after_ms`
    /// is an ask that never went up because another held the dialog, for the
    /// client to make again then. An agent is refused with `AgentsDisabled`
    /// while the app's Agents switch is off, without a dialog; a yes that
    /// could not be kept — the write failed, or the vault that asked is no
    /// longer the one open — is `AssociationFailed`, so the client is never
    /// told it is in when the next request will find it is not.
    fn associate(&self, key: &str, possessed: bool, who: &Hello) -> Result<Client, Refusal>;
    /// [`Host::associate`], told the session key the channel was opened
    /// with: what the connection calls. A Rowel Server needs it, since a
    /// workload proof is bound to the channel by that key and a token lifted
    /// from one channel must fail on every other (`spec/02`); every other
    /// host asks a person, and the person is the binding, so the default
    /// lets the key go.
    fn associate_on_channel(
        &self,
        _session_key: &str,
        key: &str,
        possessed: bool,
        who: &Hello,
    ) -> Result<Client, Refusal> {
        self.associate(key, possessed, who)
    }
    /// Set `auth_key` on the record let in under `key` before proofs, once
    /// the connection has checked both proofs. `AssociationFailed` when the
    /// record is missing or already bound, or another goes by `auth_key`,
    /// or the record is a sidecar the host enrolled and `auth_key` is not
    /// the key it is filed under.
    fn bind_client(&self, _key: &str, _auth_key: &str) -> Result<Client, Code> {
        Err(Code::AssociationFailed)
    }
    /// A client that proved `key` on this connection asks to be the
    /// sidecar, and the open vault holds no enrolled sidecar it answers to:
    /// the record the host enrols, with nobody asked. Which key that is, is
    /// the host's to know and never the asker's to say — the app enrols the
    /// key of the command line tool it carries, a headless broker the keys
    /// its operator listed, a Rowel Server what its trust policy admits for
    /// the proof in `who`, bound to the channel by `session_key`. `asked` is
    /// the record the asker answers to, if the vault has one. The connection
    /// lets the asker in only when it answers to the record that comes back
    /// ([`Client::answers_to`]), so a host may enrol a key other than the one
    /// that asked. Every refusal is `AssociationFailed`, with nothing
    /// written: a host that enrols no sidecars lets none in.
    fn enrol(
        &self,
        _session_key: &str,
        _key: &str,
        _who: &Hello,
        _asked: Option<&Client>,
    ) -> Result<Client, Refusal> {
        Err(Code::AssociationFailed.into())
    }
    /// A known client proved itself again (`test-associate`): the host notes
    /// `last_seen_at_ms`. A host with nothing to note need not answer.
    fn client_seen(&self, _key: &str) {}
    /// Every login for the page at `page_url`, whose host is `host` (a bare
    /// hostname, lowercase), secrets unsealed: those one of whose websites
    /// admits the page by its own rule (`rowel_core::host::login_matches`). An
    /// `http://` page gets only a login saved for `http://`, and a login saved
    /// with a port is not one another port gets ([`site_matches`]). From the
    /// lockboxes `reach` names, the open one's first; one from another
    /// lockbox is labelled with its name ([`Login::lockbox`]).
    fn logins_for(&self, page_url: &str, host: &str, reach: Reach) -> Vec<Login>;
    /// The current code for the login `id` — a [`Login::id`] from the
    /// lockboxes `reach` names — if it has a seed.
    fn totp(&self, id: &str, reach: Reach) -> Option<String>;
    fn generate_password(&self) -> Option<String>;
    /// Save what the user typed into a page: over the username and password
    /// of the login `id`, a [`Login::id`] from the lockboxes `reach` names,
    /// in the lockbox it is in; or as a new login for `url` titled `host`, in
    /// the open lockbox. An `id` none of them holds a login under is
    /// [`Code::NoValidUuidProvided`]; any other error is a write that failed.
    fn save_login(
        &self,
        id: Option<&str>,
        url: &str,
        host: &str,
        username: &str,
        password: &str,
        reach: Reach,
    ) -> Result<(), Code>;
    /// Create a passkey in the open vault, asking the user first and telling
    /// them which client asks: the credential for the page, or the ceremony's
    /// error code. The whole of it is `passkeys::register` over this host's
    /// vault and prompt.
    fn passkey_register(&self, client: &Client, registration: Registration) -> Result<Value, Code>;
    /// Sign in with a passkey from the open vault, asking the user first.
    fn passkey_get(&self, client: &Client, assertion: Assertion) -> Result<Value, Code>;
    /// Whether the open vault holds at least one passkey for `rp_id`, an rpId
    /// already checked against the page's origin: yes or no, and nothing
    /// about which accounts. Not a use — nothing is signed and nobody is
    /// asked — so it leaves no row. The default says no, so a host that has
    /// not implemented it offers nothing by omission.
    fn has_passkey(&self, _rp_id: &str) -> Result<bool, Code> {
        Ok(false)
    }
    fn lock(&self);
    /// The extension wants the vault open: bring the app forward.
    fn unlock_requested(&self);
    /// A person clicked Unlock in the extension's own popup: unlock with
    /// biometrics, the app left where it is, where the host can; otherwise
    /// as [`Host::unlock_requested`], which is all the default does and all
    /// a host without biometric unlock needs.
    fn biometric_unlock_requested(&self) {
        self.unlock_requested();
    }
    /// A client asks to use items at targets in modes. Blocks for the user's
    /// answer in Tier 1, like `associate`; `pending` with `retry_after_ms`
    /// when another ask holds the dialog.
    fn request_grant(&self, client: &Client, req: GrantRequest) -> Result<GrantReply, Code>;
    /// The state of grant `id` once it is settled, or after `timeout_ms`. In
    /// Tier 1 a grant is settled when `request_grant` answers, so this is the
    /// status at once; the long poll is Tier 2's.
    fn wait_grant(&self, client: &Client, id: &str, timeout_ms: u64) -> Result<GrantReply, Code>;
    /// The state of grant `id`, `uses` filled. Only for the grant's own client.
    fn grant_status(&self, client: &Client, id: &str) -> Result<GrantReply, Code>;
    /// The client is done with grant `id`: revoke it and sign out of its
    /// sites. Its own grant, or the one its run `run_id` was the one run of
    /// ([`Grant::claimed_by_run`](super::grant::Grant::claimed_by_run)).
    fn end_grant(&self, client: &Client, id: &str, run_id: Option<&str>) -> Result<(), Code>;
    /// The client withdraws the grant request of its run `run_id` that is
    /// still waiting on a person — whoever asked it stopped waiting — from a
    /// connection of its own, the one that asked being blocked on the answer.
    /// The ask comes down as nobody's answer would ([`Code::GrantUnanswered`]
    /// to the request, no denial on the client's record) and its dialog
    /// closes. Only the client's own ask, and only that run's: a run id is
    /// the client's word, and another client's ask is not its to take down.
    /// Nothing waiting is nothing to do. The default does nothing, so the ask
    /// of a host that cannot withdraw one runs its course.
    fn withdraw_request(&self, _client: &Client, _run_id: &str) {}
    /// The items `client` may ask for by name: those its own rules and active
    /// grants admit, in `lockbox` or the open one. Never the whole vault.
    /// A closed vault or either disabled agent-access switch is an explicit
    /// refusal, not a successful empty list.
    fn visible_items(
        &self,
        client: &Client,
        lockbox: Option<&str>,
    ) -> Result<Vec<VisibleRef>, Code>;
    /// The signals queued for `client` since it last asked, which this call
    /// clears.
    fn take_signals(&self, client: &Client) -> Vec<Signal>;
    /// Whether grant `grant_id` is active and covers `item_id` in `mode`
    /// right now, for `client`: a fill grant an agent requested is claimed by
    /// the first extension served under it and refused to any other
    /// (`Grant::served_to`). A yes is a use, and is made only once its row is
    /// in: one that will not write is `AuditUnavailable`, and nothing is
    /// served.
    fn grant_covers(
        &self,
        client: &Client,
        grant_id: &str,
        item_id: &str,
        mode: Mode,
    ) -> Result<bool, Code>;
    /// [`Host::grant_covers`] over the grants `client` holds or was served
    /// under, for a step that names none: the TOTP step of an extension in
    /// agent mode that sent no `grantId`. Never claims a grant it was not
    /// served under.
    fn client_grant_covers(&self, client: &Client, item_id: &str, mode: Mode)
        -> Result<bool, Code>;
    /// The extension found a filled secret showing on the page: end the grant
    /// and log it.
    fn report_exposure(&self, client: &Client, grant_id: &str);
    /// The value a placeholder names, for a sidecar acting under grant
    /// `grant_id` at `ctx.target` — the only reply in the protocol that
    /// carries a secret to anything but an extension. The host checks that
    /// the grant is active, was issued in the lockbox `reference` names and
    /// the open one, admits the item, covers the target in the mode the
    /// target implies ([`ResolveTarget::mode`](super::grant::ResolveTarget::mode)),
    /// that `run_id`, the sidecar's own run, is one the grant admits
    /// ([`Grant::admits_run`](super::grant::Grant::admits_run)), and that the
    /// field exists on the item; a yes is a use, counted and
    /// written as a `used` row. Everything that is not a yes is `GrantDenied`
    /// (or `GrantExpired` from `Grant::use_once`), whatever the reason: a
    /// grant id is a capability, and why it did not work is not for whoever
    /// has heard of it. The default refuses, so a host that has not
    /// implemented the sidecar's verb serves nothing by omission.
    fn resolve(
        &self,
        _client: &Client,
        _run_id: Option<&str>,
        _grant_id: &str,
        _reference: &Reference,
        _ctx: &ResolveContext,
    ) -> Result<Zeroizing<String>, Code> {
        Err(Code::GrantDenied)
    }
}

/// A refusal as `dispatch` raises one: the code, and — for a grant that is
/// still pending, or an `associate` not yet put to anyone, because another
/// ask holds the dialog — when to ask again. Rides in the clear beside
/// `errorCode`, where the extension reads only the fields it knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: Code,
    pub retry_after_ms: Option<u64>,
}

impl From<Code> for Refusal {
    fn from(code: Code) -> Self {
        Self {
            code,
            retry_after_ms: None,
        }
    }
}

pub struct Connection<H> {
    host: H,
    session: Session,
    /// The identification keys this connection proved or showed that a
    /// lockbox let in, the latest first: one per pairing the client holds,
    /// since a browser paired in two lockboxes holds two and only some
    /// requests carry them all. Held as keys rather than records or a flag:
    /// each is checked against the lockboxes' lists on every use, so
    /// forgetting the client in Settings, or switching to a workspace that
    /// does not let it in, ends its access with the next request, and what
    /// the client is stays the lockbox's word, not the connection's.
    proved: Vec<Proved>,
    /// Whether a key this connection proved was an extension's. It admits
    /// nothing, since every request is still checked against the lists, and
    /// decides only that the connection ends once autofill is off
    /// ([`Connection::ended`]).
    extension: bool,
    /// Whether a key this connection proved was not a person's extension's:
    /// an agent's, a sidecar's, or an extension an agent drives. It admits
    /// nothing either, and decides only that an unlock request here never
    /// puts up the biometric prompt ([`Connection::unlock_requested`]), which
    /// is asked while the vault is locked and the lists cannot be read.
    agent: bool,
    /// The hash the last `get-databasehash` told the client, when it was not
    /// the open vault's: the open vault's at the time, and the one told. The
    /// replies that follow carry it while the open vault is still that one.
    told: Option<(String, String)>,
}

/// A record key this connection showed, and the key it proved possession
/// of, if any. A record with an `auth_key` is admitted only by the latter,
/// so one that was bound after its key was presented here is no longer let in.
#[derive(Clone)]
struct Proved {
    key: String,
    possessed: Option<String>,
}

impl Proved {
    fn admits(&self, client: &Client) -> bool {
        client.key == self.key && (client.auth_key.is_none() || client.auth_key == self.possessed)
    }
}

/// A client a request found: its stored record, whether the open lockbox's
/// own list holds it — the one list an agent, an extension in agent mode and
/// a grant are answered under — and whether a pairing it holds roams.
struct Admitted {
    client: Client,
    here: bool,
    roams: bool,
}

impl<H: Host> Connection<H> {
    pub fn new(host: H) -> Self {
        Self {
            host,
            session: Session::new(),
            proved: Vec::new(),
            extension: false,
            agent: false,
            told: None,
        }
    }

    pub fn host(&self) -> &H {
        &self.host
    }

    /// Whether the connection is over: the host is off, or autofill is and
    /// this is an extension's connection. Asked before every request, and a
    /// request that finds it so is not answered, so an extension sees the app
    /// gone when autofill is turned off, whatever the Agents switch says.
    pub fn ended(&self) -> bool {
        !self.host.enabled() || (self.extension && !self.host.client_access().extensions)
    }

    /// One request in, one reply out, both JSON. Never fails: whatever cannot
    /// be answered is refused in the protocol's own words.
    pub fn handle(&mut self, raw: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&self.reply(raw)).unwrap_or_default()
    }

    fn reply(&mut self, raw: &[u8]) -> Value {
        let Ok(Value::Object(request)) = serde_json::from_slice::<Value>(raw) else {
            return protocol::error_reply("", Code::EmptyMessageReceived);
        };
        let action = str_of(&request, "action").to_string();
        if action == "change-public-keys" {
            // A proof is one session's. Without this, a broker relaying a
            // client's frames could let it prove its key, then exchange a
            // key of its own on the same connection and be that client.
            for proved in &mut self.proved {
                proved.possessed = None;
            }
            return self.session.exchange(&request);
        }
        // Read before anything of the vault is: the request is answered only
        // if this is still the session when its answer is ready.
        let session = self.host.session();
        // Everything else needs the vault open, and is refused before it is
        // even unsealed — as KeePassXC does. `triggerUnlock` rides on the
        // outside of the request for exactly this case.
        let Some(hash) = self.host.database_hash() else {
            if action == "get-databasehash"
                && str_of(&request, "triggerUnlock") == "true"
                && self.host.client_access().extensions
            {
                self.unlock_requested(&request);
            }
            return protocol::error_reply(&action, Code::DatabaseNotOpened);
        };
        let (mut message, nonce) = match self.session.open(&request) {
            Ok(opened) => opened,
            Err(code) => return protocol::error_reply(&action, code),
        };
        if str_of(&message, "action") != action {
            // Refused, but unsealed already, with whatever the page typed in it.
            zeroize_map(&mut message);
            return protocol::error_reply(&action, Code::IncorrectAction);
        }
        let outcome = self.dispatch(&action, &message, &hash);
        // A save's message holds the password typed into the page.
        zeroize_map(&mut message);
        match outcome {
            // The vault the client was let into gave way to another, or to
            // none, while the request was answered: what was read may be the
            // next one's, which never let the client in, so none of it is
            // sent. A lock the client asked for ends the session itself.
            Ok(mut params) if action != "lock-database" && self.host.session() != session => {
                zeroize_map(&mut params);
                protocol::error_reply(&action, Code::DatabaseNotOpened)
            }
            Ok(params) => self.session.seal(&action, &nonce, params),
            Err(refusal) => {
                let mut reply = protocol::error_reply(&action, refusal.code);
                if let Some(ms) = refusal.retry_after_ms {
                    reply["retryAfterMs"] = ms.into();
                }
                reply
            }
        }
    }

    fn dispatch(
        &mut self,
        action: &str,
        message: &Map<String, Value>,
        open: &str,
    ) -> Result<Map<String, Value>, Refusal> {
        if action == "get-databasehash" {
            return Ok(params(json!({
                "hash": self.tell(open, message),
                KEY_PROOFS: "true",
            })));
        }
        let hash = match &self.told {
            Some((was_open, told)) if was_open == open => told.clone(),
            _ => open.to_string(),
        };
        let hash = hash.as_str();
        match action {
            "associate" => {
                // `key` is the session key the message is sealed under, sent
                // again inside it; `idKey` is the one the client keeps — and
                // never the SSH agent's, which no client may be let in under.
                let key = str_of(message, "key");
                let id_key = str_of(message, "idKey");
                if key.is_empty()
                    || Some(key) != self.session.client_key()
                    || id_key.is_empty()
                    || id_key == crate::ssh::CLIENT_KEY
                {
                    return Err(Code::AssociationFailed.into());
                }
                let hello = hello_of(message)?;
                // Check the proposed kind before a dialog, and the actual
                // record afterwards: an existing key keeps its stored kind.
                self.host.client_access().check(hello.kind)?;
                let possessed = self.possessed(message, id_key)?;
                let known = self.known(message, id_key, None, possessed)?;
                // A sidecar is the host's to enrol, and never reaches the
                // dialog: a person cannot tell the command line tool from a
                // program that says it is one, and what they would be
                // allowing is a client that is handed values.
                let enrolled = known.as_ref().is_some_and(Client::resolves);
                let client = match known {
                    _ if hello.kind == ClientKind::Sidecar && !enrolled => {
                        if !possessed {
                            return Err(Code::AssociationFailed.into());
                        }
                        self.host.enrol(key, id_key, &hello, known.as_ref())?
                    }
                    Some(known) => known,
                    None => {
                        let taken = |c: &Client| c.goes_by(id_key);
                        // Only an extension is let in on a key it merely
                        // presents: the dialog cannot tell such an ask from
                        // the command line's own, whose public key is known.
                        let unproved = hello.kind != ClientKind::Extension && !possessed;
                        if unproved || self.host.clients().iter().any(taken) {
                            return Err(Code::AssociationFailed.into());
                        }
                        self.host
                            .associate_on_channel(key, id_key, possessed, &hello)?
                    }
                };
                if !client.answers_to(id_key, possessed) {
                    return Err(Code::AssociationFailed.into());
                }
                self.host.client_access().check(client.kind)?;
                let reply = association_reply(hash, &client);
                self.prove(&client, client.auth_key.as_deref());
                Ok(reply)
            }
            "test-associate" => {
                let id = str_of(message, "id");
                let key = str_of(message, "key");
                // Read for its shape only: what the client is was settled when
                // it was let in, and a malformed one is refused like any other
                // malformed association.
                hello_of(message)?;
                let possessed = self.possessed(message, key)?;
                let known = match self.known(message, key, Some(id), possessed)? {
                    Some(here) => here,
                    None => self
                        .roaming_clients()
                        .into_iter()
                        .find(|c| c.name == id && c.answers_to(key, false))
                        .ok_or(Code::AssociationFailed)?,
                };
                // A sidecar the host has not enrolled is let in as nothing
                // less either: its holder asks again with `associate`, which
                // is where the host enrols it.
                if known.kind == ClientKind::Sidecar && !known.resolves() {
                    return Err(Code::AssociationFailed.into());
                }
                self.host.client_access().check(known.kind)?;
                self.host.client_seen(&known.key);
                let reply = association_reply(hash, &known);
                self.prove(&known, known.auth_key.as_deref());
                Ok(reply)
            }
            "get-logins" => {
                let (client, reach) = self.admit_fill(action, message)?;
                let url = str_of(message, "url");
                if url.is_empty() {
                    return Err(Code::NoUrlProvided.into());
                }
                let host = site_host(url).ok_or(Code::NoUrlProvided)?;
                let logins = self.host.logins_for(url, &host, reach);
                if logins.is_empty() {
                    return Err(Code::NoLoginsFound.into());
                }
                // In agent mode a fill is a grant: the page's logins are the
                // candidates, the host asks (or finds a standing rule), and
                // only what was admitted is served, under the grant's id. A
                // grant the extension already holds is served without asking
                // again, and wins over `agentMode` when both are sent — the
                // grant is the more specific instruction, and asking again
                // would raise a second dialog for a yes already given. An
                // extension the user marked as driven by an agent is in agent
                // mode whatever its message says.
                let grant_id = str_of(message, "grantId");
                let (logins, grant_id) = if !grant_id.is_empty() {
                    let mut covered: Vec<Login> = Vec::new();
                    for login in logins {
                        if self
                            .host
                            .grant_covers(&client, grant_id, &login.id, Mode::Fill)?
                        {
                            covered.push(login);
                        }
                    }
                    if covered.is_empty() {
                        return Err(Code::GrantDenied.into());
                    }
                    (covered, None)
                } else if agent_mode(&client, message) {
                    let request = GrantRequest {
                        client_key: client.key.clone(),
                        agent_id: None,
                        acting_for: None,
                        items: ItemSelector::Ids(logins.iter().map(|l| l.id.clone()).collect()),
                        targets: vec![Target::Origin(url.to_string())],
                        pin: None,
                        modes: vec![Mode::Fill],
                        run_id: None,
                        reason: None,
                    };
                    // The extension knows no code past `AuditUnavailable`:
                    // an ask nobody answered is a fill it does not get.
                    let reply =
                        self.host
                            .request_grant(&client, request)
                            .map_err(|code| match code {
                                Code::GrantUnanswered => Code::GrantDenied,
                                code => code,
                            })?;
                    match reply.state {
                        State::Active => {}
                        State::Pending => {
                            return Err(Refusal {
                                code: Code::GrantPending,
                                retry_after_ms: reply.retry_after_ms,
                            })
                        }
                        _ => return Err(Code::GrantDenied.into()),
                    }
                    let admitted: Vec<Login> = logins
                        .into_iter()
                        .filter(|login| reply.items.iter().any(|item| item.id == login.id))
                        .collect();
                    if admitted.is_empty() {
                        return Err(Code::GrantDenied.into());
                    }
                    (admitted, Some(reply.grant_id))
                } else {
                    (logins, None)
                };
                let entries: Vec<Value> = logins
                    .iter()
                    .map(|login| {
                        let mut entry = json!({
                            "login": login.username,
                            "password": login.password,
                            "name": login.title,
                            "uuid": login.id,
                        });
                        if let Some(code) = &login.totp {
                            entry["totp"] = code.as_str().into();
                        }
                        if let Some(lockbox) = &login.lockbox {
                            entry["group"] = lockbox.as_str().into();
                        }
                        entry
                    })
                    .collect();
                let mut reply = json!({ "count": entries.len(), "entries": entries, "hash": hash });
                if let Some(grant_id) = grant_id {
                    reply["grantId"] = grant_id.into();
                }
                Ok(params(reply))
            }
            "get-totp" => {
                let (client, reach) = self.admit_fill(action, message)?;
                let id = str_of(message, "uuid");
                if id.is_empty() {
                    return Err(Code::NoValidUuidProvided.into());
                }
                // Under a grant, the code goes only with a login the grant
                // covers for a fill — checked before any code is generated.
                // In agent mode there is no code without a grant: the one the
                // step names by `grantId`, or else one the client holds for
                // the login (a marked extension may send neither flag nor
                // id). Refused otherwise, rather than served the way a
                // person's click would be.
                let grant_id = str_of(message, "grantId");
                let covered = if !grant_id.is_empty() {
                    self.host.grant_covers(&client, grant_id, id, Mode::Fill)?
                } else if agent_mode(&client, message) {
                    self.host.client_grant_covers(&client, id, Mode::Fill)?
                } else {
                    true
                };
                if !covered {
                    return Err(Code::GrantDenied.into());
                }
                let code = self.host.totp(id, reach).ok_or(Code::NoValidUuidProvided)?;
                Ok(params(json!({ "totp": code })))
            }
            "set-login" => {
                let (_, reach) = self.admit_fill(action, message)?;
                let url = str_of(message, "url");
                let host = site_host(url).ok_or(Code::NoUrlProvided)?;
                let id = Some(str_of(message, "uuid")).filter(|id| !id.is_empty());
                let saved = self.host.save_login(
                    id,
                    url,
                    &host,
                    str_of(message, "login"),
                    str_of(message, "password"),
                    reach,
                );
                // KeePassXC answers a save with its outcome inside a sealed
                // reply, not with a refusal; the extension reads `error`.
                let error = match saved {
                    Ok(()) => "success",
                    Err(Code::NoValidUuidProvided) => return Err(Code::NoValidUuidProvided.into()),
                    Err(_) => "error",
                };
                Ok(params(
                    json!({ "count": null, "entries": null, "error": error, "hash": hash }),
                ))
            }
            "generate-password" => {
                let password = self
                    .host
                    .generate_password()
                    .ok_or(Code::ActionCancelledOrDenied)?;
                Ok(params(json!({ "password": password })))
            }
            // Past the association check, a passkey ceremony answers inside a
            // sealed reply whatever happens — the page reads its outcome from
            // `response.errorCode`, and a refusal in the clear would reach it
            // only as "cancelled".
            "passkeys-register" => {
                let client = self.admit(action, message)?;
                let outcome = passkeys::registration(message)
                    .and_then(|r| self.host.passkey_register(&client, r));
                Ok(passkeys::reply(outcome))
            }
            "passkeys-get" => {
                let client = self.admit(action, message)?;
                let outcome =
                    passkeys::assertion(message).and_then(|a| self.host.passkey_get(&client, a));
                Ok(passkeys::reply(outcome))
            }
            // Whether to offer the site's passkey in the field's dropdown: a
            // yes or a no for an rpId checked as a sign-in checks it, never
            // which accounts. Refused in agent mode, where the extension
            // draws nothing in the page.
            "has-passkey" => {
                let client = self.admit(action, message)?;
                if agent_mode(&client, message) {
                    return Err(Code::NotPermittedForKind.into());
                }
                let rp_id = passkeys::relying_party(message)?;
                let held = self.host.has_passkey(&rp_id)?;
                Ok(params(json!({ "hasPasskey": held })))
            }
            // Locking takes no secret, but it is the user's session to end:
            // a client that was never let in does not get to end it.
            //
            // A person's extension whose pairing roams here may end it too, as
            // it may fill ([`Self::admit_fill`]): locking seals, and gives it
            // nothing.
            "lock-database" => {
                self.admit_fill(action, message)?;
                self.host.lock();
                Ok(Map::new())
            }
            // The page showed a secret the extension had filled: the grant
            // ends and the log says so. Nothing comes back, but it is the
            // user's grant to end, so a stranger is refused as for a lock.
            "report-exposure" => {
                let client = self.admit(action, message)?;
                let grant_id = grant_id_of(message)?;
                self.host.report_exposure(&client, grant_id);
                Ok(Map::new())
            }
            // The extension was woken by `rowel-signal`: what the host has
            // queued for it, which the host forgets as it hands over.
            "get-signals" => {
                let client = self.admit(action, message)?;
                let signals = self.host.take_signals(&client);
                Ok(params(json!({ "signals": signals })))
            }
            // An agent asks. The request is read strictly — a selector, at
            // least one target, at least one mode — because a grant is never
            // wider than its request, and a request the host had to guess at
            // would be. `runId` and `reason` are the agent's own words,
            // recorded and bounded, never trusted for anything.
            "request-grant" => {
                let client = self.admit(action, message)?;
                let run_id = str_of(message, "runId");
                if run_id.chars().count() > MAX_RUN_ID_CHARS {
                    return Err(Code::GrantDenied.into());
                }
                let reason = shown(str_of(message, "reason"), MAX_REASON_CHARS);
                let items: ItemSelector = field_of(message, "items").ok_or(Code::GrantDenied)?;
                let targets: Vec<Target> = field_of(message, "targets").ok_or(Code::GrantDenied)?;
                let modes: Vec<Mode> = field_of(message, "modes").ok_or(Code::GrantDenied)?;
                // Only an `env` request has one. One that does not read is
                // refused rather than taken for absent.
                let pin: Option<Pin> = match message.get("pin") {
                    None | Some(Value::Null) => None,
                    Some(_) => Some(field_of(message, "pin").ok_or(Code::GrantDenied)?),
                };
                if targets.is_empty() || modes.is_empty() {
                    return Err(Code::GrantDenied.into());
                }
                let request = GrantRequest {
                    client_key: client.key.clone(),
                    agent_id: client.agent_id.clone(),
                    acting_for: None,
                    items,
                    targets,
                    pin,
                    modes,
                    run_id: (!run_id.is_empty()).then(|| run_id.to_string()),
                    reason: (!reason.is_empty()).then_some(reason),
                };
                let reply = self.host.request_grant(&client, request)?;
                Ok(grant_reply(&reply))
            }
            "wait-grant" => {
                let client = self.admit(action, message)?;
                let grant_id = grant_id_of(message)?;
                let timeout_ms = message
                    .get("timeoutMs")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .min(MAX_WAIT_MS);
                let reply = self.host.wait_grant(&client, grant_id, timeout_ms)?;
                Ok(grant_reply(&reply))
            }
            "grant-status" => {
                let client = self.admit(action, message)?;
                let grant_id = grant_id_of(message)?;
                let reply = self.host.grant_status(&client, grant_id)?;
                Ok(grant_reply(&reply))
            }
            "end-grant" => {
                let client = self.admit(action, message)?;
                let grant_id = grant_id_of(message)?;
                self.host.end_grant(&client, grant_id, run_id_of(message))?;
                Ok(params(json!({ "ok": true })))
            }
            // Sent on a second connection while the first waits on the ask:
            // this one answers at once, whether or not an ask was there to
            // come down, and the first hears how its ask ended.
            "withdraw-request" => {
                let client = self.admit(action, message)?;
                let run_id = run_id_of(message).ok_or(Code::NoValidUuidProvided)?;
                self.host.withdraw_request(&client, run_id);
                Ok(params(json!({ "ok": true })))
            }
            "list-visible" => {
                let client = self.admit(action, message)?;
                let lockbox = Some(str_of(message, "lockbox")).filter(|l| !l.is_empty());
                let items = self.host.visible_items(&client, lockbox)?;
                Ok(params(json!({ "items": items })))
            }
            // A sidecar names a placeholder and where the value is going, and
            // the host answers under the grant. A `ref` or `context` that
            // does not read is `GrantDenied`, the same word as a grant that
            // does not cover it: the grant id is a capability, and a request
            // under one is not told which part of it was wrong. A `runId` that
            // does not read is no run at all, which a grant good for one run
            // does not serve.
            "resolve" => {
                let client = self.admit(action, message)?;
                let grant_id = grant_id_of(message)?;
                let reference =
                    Reference::parse(str_of(message, "ref")).ok_or(Code::GrantDenied)?;
                let ctx: ResolveContext = field_of(message, "context").ok_or(Code::GrantDenied)?;
                let value =
                    self.host
                        .resolve(&client, run_id_of(message), grant_id, &reference, &ctx)?;
                // The `Zeroizing` wrapper covers the host's copy; the reply's
                // is scrubbed as a fill's password is, once `Session::seal`
                // has sealed it.
                Ok(params(json!({ "value": value.as_str() })))
            }
            // The extension asks for groups before saving a new login; a vault
            // has none, and this is the code it takes for "put it at the root".
            "get-database-groups" => Err(Code::NoGroupsFound.into()),
            _ => Err(Code::IncorrectAction.into()),
        }
    }

    /// A locked vault asked to open. `biometricUnlock` beside `triggerUnlock`
    /// is the extension saying a person clicked Unlock in its own popup,
    /// which may put up the host's biometric prompt. Who asks cannot be
    /// proved while the vault is locked — the clients are inside it — so a
    /// connection that proved a key of anything but an extension no agent
    /// drives brings the app forward instead, whatever it says.
    fn unlock_requested(&self, request: &Map<String, Value>) {
        if !self.agent && flag_of(request, "biometricUnlock") {
            self.host.biometric_unlock_requested();
        } else {
            self.host.unlock_requested();
        }
    }

    /// The client behind an action that needs one: associated in the open
    /// lockbox, and of a kind that may say `action`. The kind is checked
    /// second, so a stranger hears the refusal it always heard and a known
    /// client hears which door it knocked on.
    ///
    /// A client only a roaming pairing lets in is a stranger here: that
    /// pairing reaches a person's fill and nothing else
    /// ([`Self::admit_fill`]). A passkey ceremony, a grant and everything
    /// else act on the open lockbox, which never let it in.
    fn admit(&mut self, action: &str, message: &Map<String, Value>) -> Result<Client, Code> {
        let admitted = self.admitted(action, message)?;
        if !admitted.here {
            return Err(Code::AssociationFailed);
        }
        Ok(admitted.client)
    }

    /// The client behind a request for a login, and the lockboxes it is
    /// answered from. A person's fill under a pairing that roams reaches
    /// every lockbox that fills for one. Everything else reaches the open
    /// lockbox alone, and only for a client the open lockbox let in: a
    /// pairing that does not roam; and agent mode — the client marked as an
    /// agent's, or the extension's own `agentMode` — and a fill under a
    /// grant, as they always did, since the grants, the rules and the audit
    /// log are there.
    ///
    /// What widens the reach is what the lockboxes hold: the mark on the
    /// client and which of them let it in. What the request says of itself
    /// can only narrow it.
    fn admit_fill(
        &mut self,
        action: &str,
        message: &Map<String, Value>,
    ) -> Result<(Client, Reach), Code> {
        let admitted = self.admitted(action, message)?;
        let person = admitted.client.fills_for_a_person()
            && !flag_of(message, "agentMode")
            && str_of(message, "grantId").is_empty();
        let reach = match (person && admitted.roams, admitted.here) {
            (true, _) => Reach::All,
            (false, true) => Reach::Open,
            (false, false) => return Err(Code::AssociationFailed),
        };
        Ok((admitted.client, reach))
    }

    /// The client behind `action`, wherever it was let in, of a kind that
    /// may say it: for [`Self::admit`] and [`Self::admit_fill`], which decide
    /// what that is good for.
    fn admitted(&mut self, action: &str, message: &Map<String, Value>) -> Result<Admitted, Code> {
        let admitted = self.require_association(message)?;
        if !admitted.client.permits(action) {
            return Err(Code::NotPermittedForKind);
        }
        Ok(admitted)
    }

    // An association proved on this connection, or one the request carries:
    // the extension sends every identification key it holds with a fill, and
    // one the user let in before is as good as a fresh `test-associate`
    // (never for a record that proves its key: [`Proved::admits`]). The
    // ones a lockbox let in are kept for the connection, because the code and
    // the update that follow a fill carry none. Either way a key has to be in
    // a list now — not when it was proved — so a forget, or a switch to a
    // workspace that does not let it in, takes effect on the next request
    // rather than at the next reconnect. The open lockbox's record of the
    // client comes first, kind and mark included; a roaming pairing among the
    // keys widens what that client reaches, and lets in one the open lockbox
    // does not know.
    //
    // The lists are one session's: reading the roaming pairings can take a
    // moment, and a client the open lockbox let in is not let in by the
    // lockbox that took its place meanwhile. So a session that ended while
    // they were read lets nobody in, and whatever acts on the answer — a
    // save, a passkey — is not reached.
    fn require_association(&mut self, message: &Map<String, Value>) -> Result<Admitted, Code> {
        let session = self.host.session();
        let mut keys = self.proved.clone();
        keys.extend(
            message
                .get("keys")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_object)
                .map(|offer| Proved {
                    key: str_of(offer, "key").to_string(),
                    possessed: None,
                }),
        );
        let find = |known: Vec<Client>| {
            keys.iter().find_map(|key| {
                let client = known.iter().find(|c| key.admits(c))?;
                Some((client.clone(), key.possessed.clone()))
            })
        };
        let here = find(self.host.clients());
        let mut roaming = find(self.roaming_clients()).map(|(client, _)| client);
        if self.host.session() != session {
            return Err(Code::DatabaseNotOpened);
        }
        // This is also the admission path for keys carried inline, without
        // a test-associate, and proofs from before a switch changed. Never
        // fall back to a different role if the open lockbox's record is off.
        let (is_here, roams) = (here.is_some(), roaming.is_some());
        let (mut client, possessed) = match here {
            Some(here) => here,
            None => (roaming.take().ok_or(Code::AssociationFailed)?, None),
        };
        self.host.client_access().check(client.kind)?;
        // The lockbox changed under a live connection to one that knows the
        // same pre-proof key: this connection proved the pair it was bound
        // to elsewhere, so the record here is bound too, rather than left
        // open to that key until the client reconnects.
        if let Some(auth_key) = possessed {
            if client.auth_key.is_none() && client.kind != ClientKind::Extension {
                client = self.host.bind_client(&client.key, &auth_key)?;
            }
        }
        if let Some(beside) = roaming {
            self.prove(&beside, None);
        }
        self.prove(&client, None);
        Ok(Admitted {
            client,
            here: is_here,
            roams,
        })
    }

    /// Keep `client`'s key as one this connection showed, ahead of the
    /// others. `None` keeps what it proved before.
    fn prove(&mut self, client: &Client, possessed: Option<&str>) {
        let before = self.proved.iter().position(|p| p.key == client.key);
        let possessed = possessed
            .map(String::from)
            .or_else(|| before.and_then(|at| self.proved.remove(at).possessed));
        self.proved.retain(|proved| proved.key != client.key);
        self.proved.insert(
            0,
            Proved {
                key: client.key.clone(),
                possessed,
            },
        );
        self.extension |= client.kind == ClientKind::Extension;
        self.agent |= !client.fills_for_a_person();
    }

    /// A proof that does not hold is refused, not read as no proof.
    fn possessed(&self, message: &Map<String, Value>, id_key: &str) -> Result<bool, Code> {
        match message.get("keyProof") {
            None => Ok(false),
            Some(proof) => proof
                .as_str()
                .is_some_and(|proof| self.session.proves(id_key, proof))
                .then_some(true)
                .ok_or(Code::AssociationFailed),
        }
    }

    /// The open lockbox's record `id_key` lets its sender in as, binding a
    /// pre-proof record whose key the sender shows it knows (`legacyProof`).
    /// Never an extension's: binding it would shut the browser out.
    fn known(
        &self,
        message: &Map<String, Value>,
        id_key: &str,
        name: Option<&str>,
        possessed: bool,
    ) -> Result<Option<Client>, Code> {
        let clients = self.host.clients();
        let named = |c: &&Client| name.is_none_or(|name| c.name == name);
        let answering = |c: &&Client| c.answers_to(id_key, possessed);
        if let Some(known) = clients.iter().filter(named).find(answering) {
            // A record filed under the very key just proved, but not bound:
            // bind it, or presenting the key would go on being enough.
            let unbound = possessed && known.auth_key.is_none();
            return if unbound && known.kind != ClientKind::Extension {
                self.bind(known, id_key)
            } else {
                Ok(Some(known.clone()))
            };
        }
        let legacy_proof = str_of(message, "legacyProof");
        if !possessed || legacy_proof.is_empty() {
            return Ok(None);
        }
        // Never a record the host enrolled: that one was filed under a key
        // its sidecar proved, which is public and vouches for nobody. Should
        // it lose the key it proves, only proving that key gets it back.
        let legacy = clients.iter().filter(named).find(|c| {
            c.auth_key.is_none()
                && !c.enrolled
                && c.kind != ClientKind::Extension
                && self.session.knows(&c.key, id_key, legacy_proof)
        });
        match legacy {
            Some(legacy) => self.bind(legacy, id_key),
            None => Ok(None),
        }
    }

    /// The switches are checked first: a bind is a write, and none is made
    /// for a kind of client that is switched off.
    fn bind(&self, client: &Client, auth_key: &str) -> Result<Option<Client>, Code> {
        self.host.client_access().check(client.kind)?;
        self.host.bind_client(&client.key, auth_key).map(Some)
    }

    /// The roaming clients that fill for a person, whatever the host lists:
    /// no other kind of pairing ever roams.
    fn roaming_clients(&self) -> Vec<Client> {
        if !self.host.client_access().extensions {
            return Vec::new();
        }
        self.host
            .roaming_clients()
            .into_iter()
            .filter(Client::fills_for_a_person)
            .collect()
    }

    /// The hash a `get-databasehash` tells the client: the open vault's,
    /// unless the client holds no association under it and does under the
    /// hash of a lockbox beside it whose pairings roam
    /// (`Host::roaming_hash`). An extension asks to prove an association
    /// only under the hash it was told, so this is what lets the one it has
    /// be proved; whether the key is let in is still decided on every
    /// request ([`Self::require_association`]).
    fn tell(&mut self, open: &str, message: &Map<String, Value>) -> String {
        let held: Vec<String> = message
            .get("connectedKeys")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        let told = if !self.host.client_access().extensions || held.iter().any(|hash| hash == open)
        {
            None
        } else {
            self.host.roaming_hash(&held)
        };
        self.told = told.clone().map(|told| (open.to_string(), told));
        told.unwrap_or_else(|| open.to_string())
    }
}

/// The most an agent may say about itself, per field, so a stored record and
/// a dialog line stay a line.
const MAX_PLATFORM_CHARS: usize = 64;
const MAX_VERSION_CHARS: usize = 32;
const MAX_CAPABILITY_CHARS: usize = 32;
/// Spec `02`: a run id is opaque and at most 64 characters; a reason is at
/// most 300, and is cut rather than refused because it is for the dialog and
/// the log, not for the decision.
const MAX_RUN_ID_CHARS: usize = 64;
const MAX_REASON_CHARS: usize = 300;
/// Spec `04`: the longest a `wait-grant` may ask to wait.
const MAX_WAIT_MS: u64 = 120_000;

/// The `hello` inside an association: absent is an extension that predates
/// kinds, present is read strictly and bounded. One that does not read is
/// refused as the association it is part of.
fn hello_of(message: &Map<String, Value>) -> Result<Hello, Code> {
    let mut hello = match message.get("hello") {
        None | Some(Value::Null) => Hello::default(),
        Some(hello) => {
            serde_json::from_value(hello.clone()).map_err(|_| Code::AssociationFailed)?
        }
    };
    if let Some(platform) = hello.platform.as_mut() {
        *platform = shown(platform, MAX_PLATFORM_CHARS);
    }
    if let Some(version) = hello.version.as_mut() {
        clamp(version, MAX_VERSION_CHARS);
    }
    for capability in hello.capabilities.iter_mut() {
        clamp(capability, MAX_CAPABILITY_CHARS);
    }
    Ok(hello)
}

/// What every client hears when it is in: the hash and the name, as KeePassXC
/// answers, plus what this broker can do beyond that, and — for a client that
/// is not an extension — its id key under the name the agent protocol gives it.
fn association_reply(hash: &str, client: &Client) -> Map<String, Value> {
    let mut reply = json!({
        "hash": hash,
        "id": client.name,
        "brokerCapabilities": BROKER_CAPABILITIES,
    });
    if client.kind != ClientKind::Extension {
        reply["clientId"] = client.key.as_str().into();
    }
    params(reply)
}

/// A `grantId` the message must carry; the code for a missing one is the
/// protocol's for a missing identifier, as `report-exposure` answers.
fn grant_id_of(message: &Map<String, Value>) -> Result<&str, Code> {
    Some(str_of(message, "grantId"))
        .filter(|id| !id.is_empty())
        .ok_or(Code::NoValidUuidProvided)
}

/// The `runId` the message carries, or `None` when it names none a host would
/// keep: absent, empty, or longer than an id is.
fn run_id_of(message: &Map<String, Value>) -> Option<&str> {
    Some(str_of(message, "runId"))
        .filter(|id| !id.is_empty() && id.chars().count() <= MAX_RUN_ID_CHARS)
}

/// A typed field of the message, or `None` when it is absent or not of that
/// shape.
fn field_of<T: for<'de> Deserialize<'de>>(message: &Map<String, Value>, key: &str) -> Option<T> {
    serde_json::from_value(message.get(key)?.clone()).ok()
}

/// A `GrantReply` as the agent reads it: its own camelCase serialisation, the
/// one shape every grant action answers with.
fn grant_reply(reply: &GrantReply) -> Map<String, Value> {
    params(serde_json::to_value(reply).unwrap_or_default())
}

/// Cut `text` to at most `max_chars` characters, on a character boundary, so
/// a bound is never a panic inside a multi-byte character.
pub fn clamp(text: &mut String, max_chars: usize) {
    if let Some((end, _)) = text.char_indices().nth(max_chars) {
        text.truncate(end);
    }
}

/// What a client says that a dialog shows and nothing decides — its reason,
/// the platform it runs on — as it may be shown: at most `max_chars`
/// characters, each one that would hide text (`grant::hides_text`) a space.
/// Spaced out, not refused, as it is cut rather than refused: a newline in a
/// reason costs the agent nothing, and nothing in the dialog hides behind
/// it — the platform is the name an agent is let in under by default, and
/// that name leads the grant dialog's title.
fn shown(text: &str, max_chars: usize) -> String {
    text.chars()
        .take(max_chars)
        .map(|c| if hides_text(c) { ' ' } else { c })
        .collect()
}

fn params(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

/// Agent mode, as the extension says it or as the user marked the client in
/// Rowel. Either turns it on; the extension cannot turn the mark off.
fn agent_mode(client: &Client, message: &Map<String, Value>) -> bool {
    client.driven_by_agent || flag_of(message, "agentMode")
}

/// A flag as the extension sends one — the string `"true"`, which is how
/// KeePassXC-Browser writes every boolean — or as a JSON `true`.
fn flag_of(map: &Map<String, Value>, key: &str) -> bool {
    match map.get(key) {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => text == "true",
        _ => false,
    }
}

// Which logins belong to a site is the core's rule, so the iOS AutoFill
// extension serves a site exactly what this host does.
pub use rowel_core::host::{host_matches, is_public_suffix, site_host, site_matches};
