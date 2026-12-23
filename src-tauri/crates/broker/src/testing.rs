//! A vault to talk to, and an extension to talk to it: the scripted [`Host`]
//! the protocol tests run a [`Connection`] against, and the extension's side
//! of the sealed channel — the production [`Channel`], with the checks a test
//! wants as assertions. Lent to the app's own tests under `test-support`.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::actions::{
    Client, ClientKind, Connection, Hello, Host, Login, Reach, Refusal, VisibleRef,
};
use crate::client::{Channel, ChannelError, Transport};
use crate::grant::{
    pin_holds, GrantReply, GrantRequest, Mode, Pin, ResolveContext, State, Target, VisibleItem,
};
use crate::hub::Hub;
use crate::passkeys::{self, Assertion, Registration};
use crate::protocol::{Code, NONCE_LEN, VERSION};
use crate::reference::{Field, Reference};
use crate::signal::Signal;
use rowel_core::crypto::{PayloadCipher, VaultKey};
use rowel_core::models::Entry;
use rowel_core::passkey::store::{MemoryVault, PasskeyVault};
use rowel_core::passkey::{Ceremony, UserConsent};
use rowel_core::store::{migrate, SqliteStore, VaultStore};

// --- a vault to talk to ------------------------------------------------------

pub struct Mock {
    pub enabled: Cell<bool>,
    pub extensions_enabled: Cell<bool>,
    pub locked: Cell<bool>,
    pub logins: Vec<Login>,
    /// What `resolve` serves, by (item id, field name as the placeholder
    /// writes it): the logins' secrets and an API key, in the one lockbox
    /// this host has open, [`LOCKBOX`].
    pub secrets: HashMap<(String, String), String>,
    /// What a `token` grant is served in place of an item's key, by item id:
    /// the access token the real host would mint from it.
    pub tokens: HashMap<String, String>,
    pub clients: RefCell<Vec<Client>>,
    /// What the user answers an `associate` with.
    pub consent: Option<String>,
    /// How many `associate`s find the dialog taken by another ask, and are
    /// told to ask again after a millisecond, before one is put to the user.
    pub associate_busy: Cell<u32>,
    /// The name the host enrols a sidecar that asks under, whatever key it
    /// proved; `None` enrols none.
    pub enrols: Option<String>,
    /// Every key a sidecar asked to be enrolled under, in order.
    pub enrol_asks: RefCell<Vec<String>>,
    /// Run as a sidecar asks to be enrolled, before the answer: what a host
    /// does on the side, such as the app replacing the tool's key.
    pub on_enrol: Option<Box<dyn Fn() + Send>>,
    /// The app's Agents switch: off, and an agent is refused at the door.
    pub agents_enabled: Cell<bool>,
    /// The yes cannot be kept: the write fails, or the vault changed hands.
    pub remember_fails: Cell<bool>,
    /// Every key `client_seen` was told about, in order.
    pub seen: RefCell<Vec<String>>,
    pub totp: Option<String>,
    pub locks: Cell<u32>,
    pub raises: Cell<u32>,
    /// How many unlock requests asked for the biometric unlock.
    pub biometric_unlocks: Cell<u32>,
    /// Every `save_login`: id, url, host, username, password.
    pub saves: RefCell<Vec<Save>>,
    /// Whether a save fails as a write, not as an unknown id.
    pub read_only: bool,
    /// The vault's passkeys, and what the user answers a passkey ask with:
    /// whether at all, and which account when it is a sign-in.
    pub passkeys: MemoryVault,
    pub passkey_consent: bool,
    pub passkey_choice: usize,
    /// Every passkey ask the user was shown.
    pub passkey_asks: Arc<Mutex<Vec<String>>>,
    /// Which client each passkey ceremony was asked for.
    pub passkey_requests: RefCell<Vec<Client>>,
    /// Every rpId `has_passkey` was asked about.
    pub passkey_lookups: RefCell<Vec<String>>,
    /// What the host answers a grant request with.
    pub grant_answer: GrantAnswer,
    /// The dialog a grant request waits on before `grant_answer` is given,
    /// when there is one: shared with the hosts of the client's other
    /// connections, which is where a withdrawal comes from.
    pub dialog: Option<Arc<Dialog>>,
    /// Every grant request, with the client key it came in under.
    pub grant_requests: RefCell<Vec<(String, GrantRequest)>>,
    /// The grants the host knows, by id — which is what `grant_covers` and
    /// `grant_status` answer from. An `Active` answer adds its grant here.
    pub grants: RefCell<HashMap<String, MockGrant>>,
    /// Every grant ended by its client, by id.
    pub ended: RefCell<Vec<String>>,
    /// What `visible_items` answers, whoever asks.
    pub visible: Vec<VisibleRef>,
    /// What `take_signals` hands each client, by client key.
    pub signals: RefCell<HashMap<String, Vec<Signal>>>,
    /// Every exposure reported, by grant id.
    pub exposures: RefCell<Vec<String>>,
    /// The log will not take a row: every use a grant would allow is
    /// refused with `AuditUnavailable`, as the real host refuses it.
    pub audit_fails: Cell<bool>,
    /// The connections serving this host, and no other.
    pub hub: Hub,
    /// The lockboxes that fill beside the open one: the logins they hold for
    /// GitHub, labelled and addressed as the app sends them.
    pub beside: Vec<Login>,
    /// The clients those lockboxes let in, whatever their kind, their
    /// pairings roaming: the broker, not the host, is what admits only a
    /// person's extension from there.
    pub beside_clients: Vec<Client>,
    /// Those lockboxes' hashes, which `roaming_hash` picks among.
    pub beside_hashes: Vec<String>,
    /// Whether the open lockbox serves agents, and so keeps its pairings to
    /// itself.
    pub serves_agents: bool,
    /// The reach of every request for a login, in order.
    pub reaches: RefCell<Vec<Reach>>,
    /// The session the open vault is in, which a lock ends.
    pub session: Cell<u64>,
    /// The host call during which the session ends, as a switch to another
    /// lockbox landing there ends it.
    pub ends_session_in: Cell<Option<&'static str>>,
}

pub type Save = (Option<String>, String, String, String, String);

/// A grant as the scripted host keeps it: who it was issued to, the one item
/// and mode it covers, where (none meaning anywhere) and what a command there
/// is pinned to, where it is in its
/// life, and who has been served under it — enough for the protocol tests to
/// see every shape the real host sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockGrant {
    pub client_key: String,
    pub item: String,
    pub mode: Mode,
    pub targets: Vec<Target>,
    pub pin: Option<Pin>,
    pub state: State,
    pub uses: u32,
    pub served_to: Option<String>,
    /// Answered for the run: an `env` grant that serves more than one.
    pub for_run: bool,
}

impl MockGrant {
    /// `Grant::is_single_run`, as the scripted host sees it.
    fn is_single_run(&self) -> bool {
        self.mode == Mode::Env && !self.for_run
    }
}

/// How the scripted host answers `request_grant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantAnswer {
    /// Approved for the one item named; the grant then covers it in the
    /// first mode asked for.
    Active(String),
    Denied,
    /// Pending: with a retry, another ask held the dialog and nothing was
    /// issued, so the reply names no grant; without one, an approval routed
    /// elsewhere, under the grant's id.
    Pending(Option<u64>),
    /// The ask went up and nobody answered it.
    Unanswered,
    /// Agents are off, as the app answers today.
    Disabled,
}

/// A grant dialog the scripted host puts up and leaves up until the test
/// answers it or the client that asked withdraws it — what a real ask looks
/// like to a client waiting on one. Shared by the hosts of the client's
/// connections, since a withdrawal comes on a connection of its own.
#[derive(Default)]
pub struct Dialog {
    state: Mutex<DialogState>,
    changed: Condvar,
}

#[derive(Default)]
struct DialogState {
    /// The client key and run id of the ask up, if one is.
    up: Option<(String, String)>,
    /// How the ask up came down, once it has.
    outcome: Option<DialogOutcome>,
    /// Every withdrawal asked for, client key and run id, whether or not it
    /// found its ask.
    withdrawals: Vec<(String, String)>,
    /// How many asks went up, in all.
    asked: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DialogOutcome {
    Answered,
    Withdrawn,
}

impl Dialog {
    fn state(&self) -> MutexGuard<'_, DialogState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Put an ask up for `client_key`'s run `run_id` and block until it comes
    /// down: whether it was answered, rather than withdrawn.
    fn ask(&self, client_key: &str, run_id: &str) -> bool {
        let mut state = self.state();
        state.up = Some((client_key.to_string(), run_id.to_string()));
        state.outcome = None;
        state.asked += 1;
        self.changed.notify_all();
        loop {
            if let Some(outcome) = state.outcome.take() {
                state.up = None;
                self.changed.notify_all();
                return outcome == DialogOutcome::Answered;
            }
            state = self.changed.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn withdraw(&self, client_key: &str, run_id: &str) {
        let mut state = self.state();
        state
            .withdrawals
            .push((client_key.to_string(), run_id.to_string()));
        let ours = state
            .up
            .as_ref()
            .is_some_and(|(key, run)| key == client_key && run == run_id);
        if ours && state.outcome.is_none() {
            state.outcome = Some(DialogOutcome::Withdrawn);
            self.changed.notify_all();
        }
    }

    /// Block until an ask is up, or `within` has passed: whether one is.
    pub fn wait_until_up(&self, within: Duration) -> bool {
        let state = self.state();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, within, |s| s.up.is_none() || s.outcome.is_some())
            .unwrap_or_else(|e| e.into_inner());
        state.up.is_some()
    }

    /// Answer the ask up, if one is: the host goes on to its `grant_answer`.
    pub fn answer(&self) {
        let mut state = self.state();
        if state.up.is_some() && state.outcome.is_none() {
            state.outcome = Some(DialogOutcome::Answered);
            self.changed.notify_all();
        }
    }

    /// Every withdrawal asked for so far.
    pub fn withdrawals(&self) -> Vec<(String, String)> {
        self.state().withdrawals.clone()
    }

    /// How many asks have gone up.
    pub fn asked(&self) -> u32 {
        self.state().asked
    }

    /// Whether an ask is up now.
    pub fn is_up(&self) -> bool {
        let state = self.state();
        state.up.is_some() && state.outcome.is_none()
    }
}

/// The id of the grant an `Active` answer issues.
pub const GRANT_ID: &str = "grant-1";
/// When a grant the scripted host issues ends.
pub const GRANT_EXPIRES_AT_MS: i64 = 900_000;
/// The id of the one lockbox the scripted host has open: what a placeholder
/// must name for `resolve` to look further.
pub const LOCKBOX: &str = "lb";

/// The user's answer to a passkey ask, noting what they were asked.
struct Answer {
    allow: bool,
    choice: usize,
    asks: Arc<Mutex<Vec<String>>>,
}

impl UserConsent for Answer {
    fn approve(&self, ceremony: Ceremony<'_>) -> Option<usize> {
        self.asks.lock().unwrap().push(format!("{ceremony:?}"));
        self.allow.then_some(self.choice)
    }
}

impl Mock {
    pub fn unlocked() -> Self {
        Self {
            enabled: Cell::new(true),
            extensions_enabled: Cell::new(true),
            locked: Cell::new(false),
            logins: vec![login("gh", "GitHub", "octocat", "hunter2", Some("123456"))],
            secrets: [
                ("gh", "password", "hunter2"),
                ("gh", "otp", "123456"),
                ("stripe", "apiKey", "sk_test_mock"),
            ]
            .into_iter()
            .map(|(item, field, value)| ((item.into(), field.into()), value.into()))
            .collect(),
            tokens: HashMap::new(),
            clients: RefCell::new(Vec::new()),
            consent: Some("Chrome".into()),
            associate_busy: Cell::new(0),
            enrols: None,
            enrol_asks: RefCell::default(),
            on_enrol: None,
            agents_enabled: Cell::new(true),
            remember_fails: Cell::new(false),
            seen: RefCell::new(Vec::new()),
            totp: Some("654321".into()),
            locks: Cell::new(0),
            raises: Cell::new(0),
            biometric_unlocks: Cell::new(0),
            saves: RefCell::new(Vec::new()),
            read_only: false,
            passkeys: MemoryVault::new(),
            passkey_consent: true,
            passkey_choice: 0,
            passkey_asks: Arc::default(),
            passkey_requests: RefCell::new(Vec::new()),
            passkey_lookups: RefCell::new(Vec::new()),
            grant_answer: GrantAnswer::Disabled,
            dialog: None,
            grant_requests: RefCell::new(Vec::new()),
            grants: RefCell::new(HashMap::new()),
            ended: RefCell::new(Vec::new()),
            visible: Vec::new(),
            signals: RefCell::new(HashMap::new()),
            exposures: RefCell::new(Vec::new()),
            audit_fails: Cell::new(false),
            hub: Hub::default(),
            beside: Vec::new(),
            beside_clients: Vec::new(),
            beside_hashes: Vec::new(),
            serves_agents: false,
            reaches: RefCell::new(Vec::new()),
            session: Cell::new(0),
            ends_session_in: Cell::new(None),
        }
    }

    /// With a second lockbox, "Work", filling beside the open one: one
    /// login for GitHub, with a code, and the hash `work-hash`.
    pub fn with_work(self) -> Self {
        Self {
            beside: vec![Login {
                lockbox: Some("Work".into()),
                ..login("w1:gh", "GitHub", "octocorp", "s3cret", Some("777777"))
            }],
            beside_hashes: vec!["work-hash".into()],
            ..self
        }
    }

    /// With `client` let into a lockbox beside the open one, its pairing
    /// roaming, and not into the open one.
    pub fn known_beside(mut self, client: Client) -> Self {
        self.beside_clients.push(client);
        self
    }

    /// With agent access on in the open lockbox: a pairing made in it stays
    /// in it.
    pub fn serving_agents(self) -> Self {
        Self {
            serves_agents: true,
            ..self
        }
    }

    /// With a grant already in force for `item_id` in `mode`, anywhere.
    /// Issued to no client this side knows — an agent's, as far as whoever
    /// asks under it can tell — so the first client served under it claims it.
    pub fn granting(self, grant_id: &str, item_id: &str, mode: Mode) -> Self {
        self.grant(grant_id, item_id, mode, Vec::new())
    }

    /// As `granting`, at `target` only: what a sidecar's `resolve` is checked
    /// against.
    pub fn granting_at(self, grant_id: &str, item_id: &str, mode: Mode, target: Target) -> Self {
        self.grant(grant_id, item_id, mode, vec![target])
    }

    fn grant(self, grant_id: &str, item_id: &str, mode: Mode, targets: Vec<Target>) -> Self {
        self.grants.borrow_mut().insert(
            grant_id.into(),
            MockGrant {
                client_key: String::new(),
                item: item_id.into(),
                mode,
                targets,
                pin: None,
                state: State::Active,
                uses: 0,
                served_to: None,
                for_run: false,
            },
        );
        self
    }

    fn answer(&self) -> Answer {
        Answer {
            allow: self.passkey_consent,
            choice: self.passkey_choice,
            asks: self.passkey_asks.clone(),
        }
    }

    /// With an extension already let in under `name`.
    pub fn known(self, name: &str, key: &str) -> Self {
        self.clients
            .borrow_mut()
            .push(client(name, key, &Hello::default()));
        self
    }

    /// With an extension let in under `name` and marked by the user as one
    /// in a browser an AI agent drives.
    pub fn known_driven(self, name: &str, key: &str) -> Self {
        let driven = Client {
            driven_by_agent: true,
            ..client(name, key, &Hello::default())
        };
        self.clients.borrow_mut().push(driven);
        self
    }

    /// With an agent from `platform` already let in under `name`.
    pub fn known_agent(self, name: &str, key: &str, platform: &str) -> Self {
        let hello = Hello {
            kind: ClientKind::Agent,
            platform: Some(platform.into()),
            ..Hello::default()
        };
        self.clients.borrow_mut().push(client(name, key, &hello));
        self
    }

    /// With a sidecar — `rowel run`, `rowel proxy` — already let in under
    /// `name`.
    pub fn known_sidecar(self, name: &str, key: &str) -> Self {
        let hello = Hello {
            kind: ClientKind::Sidecar,
            platform: Some("cli".into()),
            ..Hello::default()
        };
        self.clients.borrow_mut().push(Client {
            enrolled: true,
            ..client(name, key, &hello)
        });
        self
    }

    /// With a sidecar a person let in at the dialog, before hosts enrolled
    /// them: stored as one, and not enrolled.
    pub fn legacy_sidecar(self, name: &str, key: &str) -> Self {
        let hello = Hello {
            kind: ClientKind::Sidecar,
            platform: Some("cli".into()),
            ..Hello::default()
        };
        self.clients.borrow_mut().push(client(name, key, &hello));
        self
    }

    /// The reply for the grant `id` as `client` may see it: its own grants
    /// only, since a grant id is a capability and its state is not for
    /// whoever has heard of it.
    fn status_of(&self, client: &Client, id: &str) -> Result<GrantReply, Code> {
        let grants = self.grants.borrow();
        let grant = grants
            .get(id)
            .filter(|grant| grant.client_key == client.key)
            .ok_or(Code::GrantDenied)?;
        Ok(GrantReply {
            grant_id: id.into(),
            state: grant.state,
            expires_at_ms: Some(GRANT_EXPIRES_AT_MS),
            retry_after_ms: None,
            uses: grant.uses,
            items: self.visible_item(&grant.item).into_iter().collect(),
        })
    }

    /// End the session when `call` is the host call it is set to end in.
    fn passing(&self, call: &str) {
        if self.ends_session_in.get() == Some(call) {
            self.session.set(self.session.get() + 1);
        }
    }

    /// The login `id` of a lockbox beside the open one, when `reach` takes
    /// in theirs.
    fn beside(&self, id: &str, reach: Reach) -> Option<&Login> {
        (reach == Reach::All)
            .then(|| self.beside.iter().find(|login| login.id == id))
            .flatten()
    }

    fn visible_item(&self, item_id: &str) -> Option<VisibleItem> {
        self.logins
            .iter()
            .find(|login| login.id == item_id)
            .map(|login| VisibleItem {
                id: login.id.clone(),
                title: login.title.clone(),
                username: Some(login.username.clone()),
            })
    }
}

/// A stored client as the scripted host writes one: what the `hello` said,
/// at time zero, since this host has no clock.
pub fn client(name: &str, key: &str, hello: &Hello) -> Client {
    Client {
        name: name.into(),
        key: key.into(),
        auth_key: None,
        kind: hello.kind,
        platform: hello.platform.clone(),
        created_at_ms: 0,
        last_seen_at_ms: None,
        agent_id: None,
        driven_by_agent: false,
        enrolled: false,
    }
}

pub fn login(id: &str, title: &str, username: &str, password: &str, totp: Option<&str>) -> Login {
    Login {
        id: id.into(),
        title: title.into(),
        username: username.into(),
        password: password.into(),
        totp: totp.map(String::from),
        lockbox: None,
    }
}

impl Host for Mock {
    fn enabled(&self) -> bool {
        self.enabled.get() && self.client_access().listening()
    }
    fn client_access(&self) -> crate::actions::ClientAccess {
        crate::actions::ClientAccess {
            extensions: self.extensions_enabled.get(),
            agents: self.agents_enabled.get(),
        }
    }
    fn hub(&self) -> &Hub {
        &self.hub
    }
    fn database_hash(&self) -> Option<String> {
        (!self.locked.get()).then(|| "abc123".to_string())
    }
    fn clients(&self) -> Vec<Client> {
        self.clients.borrow().clone()
    }
    fn session(&self) -> u64 {
        self.session.get()
    }
    fn roaming_clients(&self) -> Vec<Client> {
        self.passing("roaming_clients");
        let mut roaming = self.beside_clients.clone();
        if !self.serves_agents {
            roaming.extend(self.clients());
        }
        roaming
    }
    fn roaming_hash(&self, held: &[String]) -> Option<String> {
        self.beside_hashes
            .iter()
            .find(|hash| held.contains(hash))
            .cloned()
    }
    // The real hosts' order: the Agents switch, a key already let in (its
    // record, nobody asked), a dialog another ask holds, then the user.
    fn associate(&self, key: &str, possessed: bool, who: &Hello) -> Result<Client, Refusal> {
        if who.kind != ClientKind::Extension && !self.agents_enabled.get() {
            return Err(Code::AgentsDisabled.into());
        }
        if let Some(known) = self.clients.borrow().iter().find(|c| c.goes_by(key)) {
            return known
                .answers_to(key, possessed)
                .then(|| known.clone())
                .ok_or(Code::AssociationFailed.into());
        }
        if self.associate_busy.get() > 0 {
            self.associate_busy.set(self.associate_busy.get() - 1);
            return Err(Refusal {
                code: Code::ActionCancelledOrDenied,
                retry_after_ms: Some(1),
            });
        }
        let name = self.consent.clone().ok_or(Code::ActionCancelledOrDenied)?;
        if self.remember_fails.get() {
            return Err(Code::AssociationFailed.into());
        }
        let stored = Client {
            auth_key: possessed.then(|| key.to_string()),
            ..client(&name, key, who)
        };
        self.clients.borrow_mut().push(stored.clone());
        Ok(stored)
    }
    fn bind_client(&self, key: &str, auth_key: &str) -> Result<Client, Code> {
        let mut clients = self.clients.borrow_mut();
        let taken = clients.iter().any(|c| c.key != key && c.goes_by(auth_key));
        if self.remember_fails.get() || taken {
            return Err(Code::AssociationFailed);
        }
        // An enrolled record is bound to nothing but the key it is filed
        // under, which is the one its sidecar proved to be enrolled.
        let unbound = |c: &&mut Client| {
            c.key == key
                && c.auth_key.is_none()
                && c.kind != ClientKind::Extension
                && (!c.enrolled || c.key == auth_key)
        };
        let client = clients
            .iter_mut()
            .find(unbound)
            .ok_or(Code::AssociationFailed)?;
        client.auth_key = Some(auth_key.to_string());
        Ok(client.clone())
    }
    // The asker's own key, as a headless broker enrols a key its operator
    // listed: the record that goes by it, kept, or a new one.
    fn enrol(
        &self,
        _session_key: &str,
        key: &str,
        who: &Hello,
        _asked: Option<&Client>,
    ) -> Result<Client, Refusal> {
        self.enrol_asks.borrow_mut().push(key.to_string());
        if let Some(on_enrol) = &self.on_enrol {
            on_enrol();
        }
        let name = self.enrols.clone().ok_or(Code::AssociationFailed)?;
        let mut clients = self.clients.borrow_mut();
        let at = match clients.iter().position(|c| c.goes_by(key)) {
            Some(at)
                if clients[at].kind == ClientKind::Extension
                    || !clients[at].answers_to(key, true) =>
            {
                return Err(Code::AssociationFailed.into())
            }
            Some(at) => at,
            None => {
                clients.push(client(&name, key, who));
                clients.len() - 1
            }
        };
        let record = &mut clients[at];
        record.kind = ClientKind::Sidecar;
        record.enrolled = true;
        record.auth_key = Some(key.to_string());
        Ok(record.clone())
    }
    fn client_seen(&self, key: &str) {
        self.seen.borrow_mut().push(key.to_string());
    }
    fn logins_for(&self, _page_url: &str, host: &str, reach: Reach) -> Vec<Login> {
        self.passing("logins_for");
        self.reaches.borrow_mut().push(reach);
        if host != "github.com" {
            return Vec::new();
        }
        let mut logins = self.logins.clone();
        if reach == Reach::All {
            logins.extend(self.beside.iter().cloned());
        }
        logins
    }
    fn totp(&self, id: &str, reach: Reach) -> Option<String> {
        self.reaches.borrow_mut().push(reach);
        if id == "gh" {
            return self.totp.clone();
        }
        self.beside(id, reach)?.totp.clone()
    }
    fn generate_password(&self) -> Option<String> {
        Some("generated".into())
    }
    fn save_login(
        &self,
        id: Option<&str>,
        url: &str,
        host: &str,
        username: &str,
        password: &str,
        reach: Reach,
    ) -> Result<(), Code> {
        self.reaches.borrow_mut().push(reach);
        if id.is_some_and(|id| id != "gh" && self.beside(id, reach).is_none()) {
            return Err(Code::NoValidUuidProvided);
        }
        if self.read_only {
            return Err(Code::ActionCancelledOrDenied);
        }
        self.saves.borrow_mut().push((
            id.map(String::from),
            url.into(),
            host.into(),
            username.into(),
            password.into(),
        ));
        Ok(())
    }
    // The real ceremonies, over an in-memory vault and a scripted user.
    fn passkey_register(&self, client: &Client, registration: Registration) -> Result<Value, Code> {
        self.passkey_requests.borrow_mut().push(client.clone());
        passkeys::register(&self.passkeys, self.answer(), registration)
    }
    fn passkey_get(&self, client: &Client, assertion: Assertion) -> Result<Value, Code> {
        self.passkey_requests.borrow_mut().push(client.clone());
        passkeys::assert(&self.passkeys, self.answer(), assertion)
    }
    fn has_passkey(&self, rp_id: &str) -> Result<bool, Code> {
        self.passkey_lookups.borrow_mut().push(rp_id.to_string());
        Ok(!self.passkeys.find(rp_id).unwrap().is_empty())
    }
    fn lock(&self) {
        self.locks.set(self.locks.get() + 1);
        self.session.set(self.session.get() + 1);
    }
    fn unlock_requested(&self) {
        self.raises.set(self.raises.get() + 1);
    }
    fn biometric_unlock_requested(&self) {
        self.biometric_unlocks.set(self.biometric_unlocks.get() + 1);
    }
    fn request_grant(&self, client: &Client, req: GrantRequest) -> Result<GrantReply, Code> {
        let mode = req.modes.first().copied().unwrap_or(Mode::Fill);
        let targets = req.targets.clone();
        let pin = req.pin.clone();
        let run_id = req.run_id.clone().unwrap_or_default();
        self.grant_requests
            .borrow_mut()
            .push((client.key.clone(), req));
        if let Some(dialog) = &self.dialog {
            if !dialog.ask(&client.key, &run_id) {
                return Err(Code::GrantUnanswered);
            }
        }
        let reply = |state, retry_after_ms, items| GrantReply {
            grant_id: GRANT_ID.into(),
            state,
            expires_at_ms: (state == State::Active).then_some(GRANT_EXPIRES_AT_MS),
            retry_after_ms,
            uses: 0,
            items,
        };
        match &self.grant_answer {
            GrantAnswer::Disabled => Err(Code::AgentsDisabled),
            GrantAnswer::Unanswered => Err(Code::GrantUnanswered),
            GrantAnswer::Denied => Ok(reply(State::Denied, None, Vec::new())),
            GrantAnswer::Pending(Some(retry)) => Ok(GrantReply {
                grant_id: String::new(),
                ..reply(State::Pending, Some(*retry), Vec::new())
            }),
            GrantAnswer::Pending(None) => Ok(reply(State::Pending, None, Vec::new())),
            GrantAnswer::Active(item) => {
                self.grants.borrow_mut().insert(
                    GRANT_ID.into(),
                    MockGrant {
                        client_key: client.key.clone(),
                        item: item.clone(),
                        mode,
                        targets,
                        pin,
                        state: State::Active,
                        uses: 0,
                        served_to: None,
                        for_run: false,
                    },
                );
                let items = self.visible_item(item).into_iter().collect();
                Ok(reply(State::Active, None, items))
            }
        }
    }
    fn wait_grant(&self, client: &Client, id: &str, _timeout_ms: u64) -> Result<GrantReply, Code> {
        self.status_of(client, id)
    }
    fn grant_status(&self, client: &Client, id: &str) -> Result<GrantReply, Code> {
        self.status_of(client, id)
    }
    // The client's own grant, or the one its run claimed.
    fn end_grant(&self, client: &Client, id: &str, run_id: Option<&str>) -> Result<(), Code> {
        let mut grants = self.grants.borrow_mut();
        let grant = grants
            .get_mut(id)
            .filter(|grant| {
                grant.client_key == client.key
                    || (grant.is_single_run()
                        && run_id.is_some()
                        && grant.served_to.as_deref() == run_id)
            })
            .ok_or(Code::GrantDenied)?;
        grant.state = State::Revoked;
        self.ended.borrow_mut().push(id.to_string());
        Ok(())
    }
    fn withdraw_request(&self, client: &Client, run_id: &str) {
        if let Some(dialog) = &self.dialog {
            dialog.withdraw(&client.key, run_id);
        }
    }
    fn visible_items(
        &self,
        _client: &Client,
        _lockbox: Option<&str>,
    ) -> Result<Vec<VisibleRef>, Code> {
        if !self.agents_enabled.get() {
            return Err(Code::AgentsDisabled);
        }
        Ok(self.visible.clone())
    }
    fn take_signals(&self, client: &Client) -> Vec<Signal> {
        self.signals
            .borrow_mut()
            .remove(&client.key)
            .unwrap_or_default()
    }
    // The claim as the real host makes it: the grant's own client is always
    // served; anyone else is served only if nobody, or they themselves, were
    // served before. A yes is a use, and goes nowhere without its row.
    fn grant_covers(
        &self,
        client: &Client,
        grant_id: &str,
        item_id: &str,
        mode: Mode,
    ) -> Result<bool, Code> {
        let mut grants = self.grants.borrow_mut();
        let Some(grant) = grants.get_mut(grant_id) else {
            return Ok(false);
        };
        let entitled = grant.client_key == client.key
            || grant
                .served_to
                .as_deref()
                .is_none_or(|served| served == client.key);
        if !entitled || grant.item != item_id || grant.mode != mode {
            return Ok(false);
        }
        // Over, for one who may be served under it: said so, as the real
        // host says it, so the extension asks afresh.
        if matches!(grant.state, State::Expired | State::Spent) {
            return Err(Code::GrantExpired);
        }
        if grant.state != State::Active {
            return Ok(false);
        }
        if grant.client_key != client.key && grant.served_to.is_none() {
            grant.served_to = Some(client.key.clone());
        }
        if self.audit_fails.get() {
            return Err(Code::AuditUnavailable);
        }
        grant.uses += 1;
        Ok(true)
    }
    // Only the grants this client was issued or already served under: a step
    // that names no grant never claims one.
    fn client_grant_covers(
        &self,
        client: &Client,
        item_id: &str,
        mode: Mode,
    ) -> Result<bool, Code> {
        let ids: Vec<String> = self
            .grants
            .borrow()
            .iter()
            .filter(|(_, g)| {
                g.client_key == client.key || g.served_to.as_deref() == Some(&client.key)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &ids {
            if self.grant_covers(client, id, item_id, mode)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn report_exposure(&self, _client: &Client, grant_id: &str) {
        self.exposures.borrow_mut().push(grant_id.to_string());
    }
    // The check as the real host makes it, in one word for every no: the
    // grant exists — anyone's, the id being the capability — and is active,
    // in this lockbox, for this item, in a mode the target is served under,
    // at this target (or anywhere), and the item has the field. A `token`
    // grant is served the item's access token, and only for its key. An `env`
    // grant not answered for the run is claimed by the first run served under
    // it. A yes is a use.
    fn resolve(
        &self,
        _client: &Client,
        run_id: Option<&str>,
        grant_id: &str,
        reference: &Reference,
        ctx: &ResolveContext,
    ) -> Result<Zeroizing<String>, Code> {
        let mut grants = self.grants.borrow_mut();
        let grant = grants.get_mut(grant_id).ok_or(Code::GrantDenied)?;
        let probe = ctx.target.probe();
        let covered = grant.state == State::Active
            && reference.lockbox == LOCKBOX
            && grant.item == reference.item
            && ctx.target.served_under(grant.mode)
            && pin_holds(grant.pin.as_ref(), ctx.pin.as_ref())
            && (grant.targets.is_empty() || grant.targets.iter().any(|t| t.matches(&probe)));
        let admitted = !grant.is_single_run()
            || run_id.is_some_and(|run| grant.served_to.as_deref().is_none_or(|by| by == run));
        if !covered || !admitted {
            return Err(Code::GrantDenied);
        }
        let secret = self
            .secrets
            .get(&(reference.item.clone(), reference.field.to_string()))
            .ok_or(Code::GrantDenied)?;
        let value = match grant.mode {
            Mode::Token if reference.field != Field::ApiKey => return Err(Code::GrantDenied),
            Mode::Token => self
                .tokens
                .get(&reference.item)
                .ok_or(Code::TokenNotSetUp)?,
            _ => secret,
        };
        if self.audit_fails.get() {
            return Err(Code::AuditUnavailable);
        }
        if grant.is_single_run() {
            grant.served_to = run_id.map(String::from);
        }
        grant.uses += 1;
        Ok(Zeroizing::new(value.clone()))
    }
}

// --- the extension's side ----------------------------------------------------

/// The one name the test extension gives itself in every envelope.
const CLIENT_ID: &str = "test";

/// The extension's side of the channel, with the checks the production
/// [`Channel`] makes turned into assertions, so a reply that is not what the
/// host should have sent fails the test where it happens.
pub struct Extension {
    channel: Channel,
}

impl Default for Extension {
    fn default() -> Self {
        Self::new()
    }
}

pub fn nonce() -> [u8; NONCE_LEN] {
    rand::random()
}

impl Extension {
    pub fn new() -> Self {
        Self {
            channel: Channel::new(),
        }
    }

    pub fn public_key(&self) -> String {
        self.channel.public_key()
    }

    /// The channel underneath, for a test that builds a request by hand.
    pub fn channel(&self) -> &Channel {
        &self.channel
    }

    /// `change-public-keys`, and the host's raw reply. A refusal comes back
    /// as sent; anything else must be a well-formed exchange.
    pub fn exchange<H: Host>(&mut self, connection: &mut Connection<H>) -> Value {
        let (request, nonce) = self.channel.exchange_request(CLIENT_ID);
        let response = raw(connection, &request);
        match self.channel.accept_exchange(&nonce, &response) {
            Ok(version) => assert_eq!(version, VERSION),
            Err(ChannelError::Refused(_)) => {}
            Err(error) => panic!("{error}: {response}"),
        }
        response
    }

    /// A sealed request. The reply is opened and checked the way the extension
    /// checks it, and its message returned; a refusal comes back as sent.
    pub fn send<H: Host>(
        &self,
        connection: &mut Connection<H>,
        action: &str,
        message: Value,
    ) -> Value {
        self.send_with(connection, action, message, Map::new())
    }

    /// As `send`, with `outer` on the envelope beside the sealed message —
    /// `triggerUnlock`, which the host reads before it unseals anything.
    pub fn send_with<H: Host>(
        &self,
        connection: &mut Connection<H>,
        action: &str,
        message: Value,
        outer: Map<String, Value>,
    ) -> Value {
        let (mut request, nonce) = self
            .channel
            .seal(CLIENT_ID, action, message)
            .expect("keys exchanged");
        for (key, value) in outer {
            request[key] = value;
        }
        let response = raw(connection, &request);
        match self.channel.open(action, &nonce, &response) {
            Ok(opened) => {
                assert_eq!(opened["version"], VERSION);
                Value::Object(opened)
            }
            Err(ChannelError::Refused(_)) => response,
            Err(error) => panic!("{error}: {response}"),
        }
    }
}

/// A `Connection` is its own transport: the frame goes in, the reply comes
/// out, no socket between. It is what lets the CLI's tests drive a
/// `Peer<Connection<Mock>>` in-process.
impl<H: Host> Transport for Connection<H> {
    fn roundtrip(&mut self, request: &[u8]) -> io::Result<Vec<u8>> {
        Ok(self.handle(request))
    }
}

pub fn raw<H: Host>(connection: &mut Connection<H>, request: &Value) -> Value {
    let reply = connection.handle(&serde_json::to_vec(request).unwrap());
    serde_json::from_slice(&reply).unwrap()
}

pub fn error_code(response: &Value) -> u8 {
    response["errorCode"]
        .as_str()
        .expect("a refusal carries errorCode as a string")
        .parse()
        .unwrap()
}

pub fn ready() -> (Extension, Connection<Mock>) {
    let mut extension = Extension::new();
    let mut connection = Connection::new(Mock::unlocked());
    extension.exchange(&mut connection);
    (extension, connection)
}

// --- a store to talk to -------------------------------------------------------

pub fn vault() -> (tempfile::TempDir, SqliteStore, PayloadCipher) {
    let dir = tempfile::tempdir().unwrap();
    let key = VaultKey::legacy_from_password("pw");
    let store =
        SqliteStore::open(&dir.path().join("vault.db"), key.sqlcipher_key().as_slice()).unwrap();
    (dir, store, key.payload_cipher())
}

pub fn stored(store: &SqliteStore, cipher: &PayloadCipher, id: &str) -> Entry {
    let record = store.get(id).unwrap().unwrap();
    cipher.unseal(&record.id, &record.payload).unwrap()
}

pub fn seed(store: &SqliteStore, cipher: &PayloadCipher, entry: &Entry) {
    let payload = cipher.seal(entry).unwrap();
    store
        .upsert(&migrate::build_record(entry, payload).unwrap())
        .unwrap();
}
