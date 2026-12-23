//! The app as a [`Host`]: the open vault behind the broker's protocol, its
//! asks put to the user through the consent slot, and the app's lists and
//! timers told of what changed. The locks around the grant engine are taken
//! by the broker's host shell (`rowel_broker::agents::host`), over what the
//! app lends it here ([`AgentHost`]).

use std::sync::MutexGuard;

use serde_json::Value;
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use super::actions::{
    Client, ClientAccess, ClientKind, Hello, Host, Login, Reach, Refusal, VisibleRef,
};
use super::beside;
use super::consent::{
    ask, busy_refusal, refuse_grant_ask, Answer, AskKind, AskUser, Busy, NotAsked, StepUp, CONSENT,
};
use super::passkeys::{Assertion, Registration};
use super::protocol::Code;
use super::{clients, clients_in, logins_in, server, Asking, Lockbox, Verdict};
use crate::crypto::PayloadCipher;
use crate::error::Result;
use crate::models::{EntryMetaDto, GeneratorOptions};
use crate::session::Epoch;
use crate::state::AppState;
use crate::store::SqliteStore;
use crate::{agents, commands, events, session, settings, storage, window, workspace};
use rowel_broker::agents::enrol::Carried;
use rowel_broker::agents::host::{self, AgentHost, Change, Unasked};
use rowel_broker::agents::AgentState;
use rowel_broker::grant::{
    Approval, GrantReply, GrantRequest, Mode, Pin, ResolveContext, SshUse, Target,
};
use rowel_broker::lockbox::{mark_seen, save_failed, save_login_in, totp_in};
use rowel_broker::policy::defaults;
use rowel_broker::reference::Reference;
use rowel_broker::token::{Exchange, Minted};
use rowel_broker::Signal;

/// The open vault, as [`Host`] sees it.
pub struct AppHost(pub AppHandle);

/// The command line tool this app carries, as the sidecar it enrols.
static CARRIED: Carried = Carried::new();

impl Host for AppHost {
    fn enabled(&self) -> bool {
        self.client_access().listening()
    }

    fn client_access(&self) -> ClientAccess {
        settings::current(&self.0).browser.client_access()
    }

    fn hub(&self) -> &rowel_broker::hub::Hub {
        server::hub(&self.0)
    }

    fn database_hash(&self) -> Option<String> {
        let state = self.0.state::<AppState>();
        let unlocked = state.session.lock().unwrap().is_unlocked();
        if !unlocked {
            return None;
        }
        // The workspace, not the vault's sync id: every vault has one from
        // its first open, and the extension's association follows it.
        Some(beside::lockbox_hash(&workspace::active_id(&self.0)))
    }

    fn session(&self) -> u64 {
        let state = self.0.state::<AppState>();
        let epoch = state.session.lock().unwrap().epoch();
        epoch.into()
    }

    fn clients(&self) -> Vec<Client> {
        clients(&self.0)
    }

    fn roaming_clients(&self) -> Vec<Client> {
        beside::roaming_clients(&self.0, || clients(&self.0))
    }

    fn roaming_hash(&self, held: &[String]) -> Option<String> {
        beside::roaming_hash(&self.0, held)
    }

    // The user is asked with the session lock let go — they may take a
    // minute — so the vault that asked is remembered by its epoch, and the
    // key is written only if that is still the vault open when they answer
    // (`host::remember_client`). A workspace switch in between makes the
    // approval nobody's: the vault it was given for is closed, and the one
    // now open was never asked for. An agent is refused at the door while
    // the Agents switch is off, with no dialog: the switch is where the user
    // says whether agents exist for this app at all, and a dialog would be
    // asking them again. A key the vault already lets in is its record, with
    // no dialog either: the user answered for it once. A dialog another ask
    // holds is "ask again shortly", as it is for a grant.
    fn associate(
        &self,
        key: &str,
        possessed: bool,
        who: &Hello,
    ) -> std::result::Result<Client, Refusal> {
        let app = &self.0;
        self.client_access().check(who.kind)?;
        // The dialog lets in what is never handed a value by its kind: a
        // sidecar is enrolled (`enrol`), and the connection does not bring
        // one here.
        if who.kind == ClientKind::Sidecar {
            return Err(Code::AssociationFailed.into());
        }
        let state = app.state::<AppState>();
        let epoch = commands::unlocked_epoch(&state).map_err(|_| Code::DatabaseNotOpened)?;
        let known = {
            let session = state.session.lock().unwrap();
            let store = session
                .store_at(epoch)
                .map_err(|_| Code::DatabaseNotOpened)?;
            clients_in(store).into_iter().find(|c| c.goes_by(key))
        };
        if let Some(known) = known {
            self.client_access().check(known.kind)?;
            return known
                .answers_to(key, possessed)
                .then_some(known)
                .ok_or(Code::AssociationFailed.into());
        }
        let pairing = match ask(app, key, who) {
            Ok(Some(pairing)) => pairing,
            Ok(None) => return Err(Code::ActionCancelledOrDenied.into()),
            Err(Busy) => return Err(busy_refusal()),
        };
        // The switch may have changed while the consent dialog was open.
        self.client_access().check(who.kind)?;
        let driven_by_agent = pairing.driven_by_agent && who.kind == ClientKind::Extension;
        host::remember_client(
            self,
            epoch,
            key,
            possessed,
            who,
            pairing.name,
            driven_by_agent,
        )
        .map_err(Refusal::from)
    }

    fn bind_client(&self, key: &str, auth_key: &str) -> std::result::Result<Client, Code> {
        host::bind_client(self, key, auth_key)
    }

    // The app's one sidecar is the command line tool it carries, under the
    // key that tool says when the app runs it from its own bundle
    // (`cli::sidecar_key`). Nobody is asked: the Agents switch and the
    // lockbox's agent access are what the person said, and what the sidecar
    // may then use is still theirs to allow, grant by grant.
    fn enrol(
        &self,
        _session_key: &str,
        key: &str,
        _who: &Hello,
        asked: Option<&Client>,
    ) -> std::result::Result<Client, Refusal> {
        self.client_access().check(ClientKind::Sidecar)?;
        // The first thing a sidecar says in a session may be this: the
        // switches are read before the enrolment looks at them.
        agents::initialise(&self.0);
        let state = self.0.state::<AppState>();
        let epoch = commands::unlocked_epoch(&state).map_err(|_| Code::DatabaseNotOpened)?;
        CARRIED
            .enrol(self, epoch, key, asked, crate::cli::sidecar_key)
            .map_err(Refusal::from)
    }

    fn client_seen(&self, key: &str) {
        let state = self.0.state::<AppState>();
        let now = agents::now_ms();
        let session = state.session.lock().unwrap();
        if let Ok(store) = session.store() {
            mark_seen(store, key, now);
        }
    }

    // The open lockbox's under the session lock, let go before the others
    // are found: that takes `workspace_lock`, the outer lock.
    fn logins_for(&self, page_url: &str, host: &str, reach: Reach) -> Vec<Login> {
        let state = self.0.state::<AppState>();
        let (epoch, logins) = {
            let session = state.session.lock().unwrap();
            let (Ok(cipher), Ok(store)) = (session.payload_cipher(), session.store()) else {
                return Vec::new();
            };
            (session.epoch(), logins_in(store, &cipher, page_url, host))
        };
        if reach == Reach::All {
            let beside = beside::logins(&self.0, page_url, host);
            return beside::unless_ended(&state, epoch, logins, beside);
        }
        logins
    }

    fn totp(&self, id: &str, reach: Reach) -> Option<String> {
        if let (Reach::All, Some((lockbox, item))) = (reach, beside::addressed(id)) {
            return beside::totp(&self.0, lockbox, item);
        }
        let state = self.0.state::<AppState>();
        let session = state.session.lock().unwrap();
        let cipher = session.payload_cipher().ok()?;
        totp_in(session.store().ok()?, &cipher, id)
    }

    fn generate_password(&self) -> Option<String> {
        let defaults = settings::current(&self.0).generator;
        commands::generator::generate_password(GeneratorOptions {
            length: defaults.length,
            numbers: defaults.numbers,
            symbols: defaults.symbols,
            uppercase: defaults.uppercase,
            lowercase: Some(defaults.lowercase),
            exclude: Some(defaults.exclude),
            exclude_similar_characters: Some(defaults.exclude_similar_characters),
            strict: Some(true),
        })
        .ok()
    }

    fn save_login(
        &self,
        id: Option<&str>,
        url: &str,
        host: &str,
        username: &str,
        password: &str,
        reach: Reach,
    ) -> std::result::Result<(), Code> {
        if let (Reach::All, Some(at)) = (reach, id.and_then(beside::addressed)) {
            return beside::save(&self.0, at, url, host, username, password);
        }
        let state = self.0.state::<AppState>();
        let (epoch, entries) = {
            let session = state.session.lock().unwrap();
            let cipher = session.payload_cipher().map_err(save_failed)?;
            let store = session.store().map_err(save_failed)?;
            let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            save_login_in(store, &cipher, id, url, host, username, password, &now)?;
            // The row is in. A list that will not read back is not a save
            // that failed: the extension is told the truth about the write,
            // and the frontend goes without this one refresh.
            let entries = session::list_metas(store)
                .map_err(|e| log::warn!("browser host: {e}"))
                .ok();
            (session.epoch(), entries)
        };
        self.written(epoch, entries);
        Ok(())
    }

    fn passkey_register(
        &self,
        client: &Client,
        registration: Registration,
    ) -> std::result::Result<Value, Code> {
        let consent = self.ask_user(&registration.origin, client);
        let (credential, epoch) = host::passkey_register(self, client, registration, consent)?;
        // The passkey is on a login — a new one, or the one for the site.
        let entries = {
            let state = self.0.state::<AppState>();
            let session = state.session.lock().unwrap();
            let listed = session.store_at(epoch).and_then(session::list_metas);
            listed.map_err(|e| log::warn!("browser host: {e}")).ok()
        };
        self.written(epoch, entries);
        Ok(credential)
    }

    fn passkey_get(
        &self,
        client: &Client,
        assertion: Assertion,
    ) -> std::result::Result<Value, Code> {
        let consent = self.ask_user(&assertion.origin, client);
        host::passkey_get(self, client, assertion, consent)
    }

    fn has_passkey(&self, rp_id: &str) -> std::result::Result<bool, Code> {
        host::has_passkey(self, rp_id)
    }

    fn lock(&self) {
        session::lock(&self.0);
    }

    fn unlock_requested(&self) {
        window::raise(&self.0);
    }

    fn biometric_unlock_requested(&self) {
        super::unlock::requested(&self.0);
    }

    // A fill in agent mode, as `associate` is asked: policy and the store
    // under the session lock, the lock let go for the minute the user may
    // take, and the lockbox's epoch checked again before anything the answer
    // decides is written — a lock or a lockbox switch in between makes the
    // yes nobody's (`host::request_grant`).
    fn request_grant(
        &self,
        client: &Client,
        req: GrantRequest,
    ) -> std::result::Result<GrantReply, Code> {
        let app = &self.0;
        // The switches are the session's to say (`AgentState::access`): read
        // from the files by the first request of the session, consulted
        // under the locks by every release below.
        agents::initialise(app);
        let lockbox = workspace::active_id(app);
        // The app's rules are all in the lockbox; it holds none beside it.
        host::request_grant(self, &lockbox, &[], client, req)
    }

    fn wait_grant(
        &self,
        client: &Client,
        id: &str,
        _timeout_ms: u64,
    ) -> std::result::Result<GrantReply, Code> {
        self.grant_status(client, id)
    }

    fn grant_status(&self, client: &Client, id: &str) -> std::result::Result<GrantReply, Code> {
        agents::initialise(&self.0);
        host::grant_status(self, client, id)
    }

    fn end_grant(
        &self,
        client: &Client,
        id: &str,
        run_id: Option<&str>,
    ) -> std::result::Result<(), Code> {
        agents::initialise(&self.0);
        host::end_grant(self, client, id, run_id)
    }

    // Through the slot, as a change of the switches refuses the ask up: the
    // request blocked on it settles as nobody's answer, and its dialog is
    // told to close.
    fn withdraw_request(&self, client: &Client, run_id: &str) {
        if let Some(ask_id) = CONSENT.withdraw(&client.key, run_id) {
            events::agent_grant_closed(&self.0, &ask_id);
        }
    }

    // Only the open lockbox has anything to show: one is open at a time in
    // Tier 1, and the others are sealed.
    fn visible_items(
        &self,
        client: &Client,
        lockbox: Option<&str>,
    ) -> std::result::Result<Vec<VisibleRef>, Code> {
        let app = &self.0;
        agents::initialise(app);
        let open = workspace::active_id(app);
        host::visible_items(self, &open, client, lockbox)
    }

    fn take_signals(&self, client: &Client) -> Vec<Signal> {
        agents::initialise(&self.0);
        host::take_signals(self, client)
    }

    // A predicate with a side effect, on purpose: a yes here is the login or
    // its code about to be served, so it is a use of the grant — counted on
    // it and written as a `used` row — and this is the one place the grant is
    // in hand to say so. The targets are not checked again: the TOTP step
    // comes with no URL, and the grant was narrowed to its page when it was
    // issued.
    fn grant_covers(
        &self,
        client: &Client,
        grant_id: &str,
        item_id: &str,
        mode: Mode,
    ) -> std::result::Result<bool, Code> {
        agents::initialise(&self.0);
        host::grant_covers(self, client, grant_id, item_id, mode)
    }

    fn client_grant_covers(
        &self,
        client: &Client,
        item_id: &str,
        mode: Mode,
    ) -> std::result::Result<bool, Code> {
        agents::initialise(&self.0);
        host::client_grant_covers(self, client, item_id, mode)
    }

    fn report_exposure(&self, client: &Client, grant_id: &str) {
        agents::initialise(&self.0);
        host::report_exposure(self, client, grant_id);
    }

    // The lockbox's registry name is read first, under `workspace_lock`,
    // which is the outer lock and must not be taken inside the session's.
    fn resolve(
        &self,
        client: &Client,
        run_id: Option<&str>,
        grant_id: &str,
        reference: &Reference,
        ctx: &ResolveContext,
    ) -> std::result::Result<Zeroizing<String>, Code> {
        let app = &self.0;
        agents::initialise(app);
        let lockbox = Lockbox {
            id: workspace::active_id(app),
            name: workspace::active_name(app),
        };
        host::resolve(self, &lockbox, client, run_id, grant_id, reference, ctx)
    }
}

// The app's locks, in the engine's order: `workspace_lock` — taken before
// any of these, by `agents::initialise` — then the session, then
// `AppState::agents`, then the settings.
impl AgentHost for AppHost {
    type Epoch = Epoch;

    fn with_session<T>(&self, op: impl FnOnce(Epoch, Option<&SqliteStore>) -> T) -> T {
        let state = self.0.state::<AppState>();
        let session = state.session.lock().unwrap();
        op(session.epoch(), session.store().ok())
    }

    fn with_vault<T>(
        &self,
        at: Option<Epoch>,
        op: impl FnOnce(Result<(&SqliteStore, &PayloadCipher)>) -> T,
    ) -> T {
        let state = self.0.state::<AppState>();
        let session = state.session.lock().unwrap();
        let store = match at {
            Some(epoch) => session.store_at(epoch),
            None => session.store(),
        };
        match store.and_then(|store| Ok((store, session.payload_cipher()?))) {
            Ok((store, cipher)) => op(Ok((store, &cipher))),
            Err(e) => op(Err(e)),
        }
    }

    fn agents(&self) -> MutexGuard<'_, AgentState> {
        self.0.state::<AppState>().inner().agents.lock().unwrap()
    }

    // Read before any lock is taken, by `agents::initialise` at the start of
    // every `Host` method that reaches the agents' state: the open lockbox's
    // access is read under `workspace_lock`, which must not be taken under
    // this one.
    fn initialise(&self, _held: &mut AgentState) {}

    fn writer_id(&self) -> String {
        storage::install_id(&self.0)
    }

    // Through the one consent slot, as an `associate` is asked: the dialog
    // goes up under the slot lock, once `going_up` has let it, and the wait
    // is outside it. Another decision on screen is `Busy`.
    fn ask_grant(
        &self,
        client: &Client,
        asking: &Asking,
        going_up: impl FnOnce(&mut AgentState) -> std::result::Result<(), &'static str>,
    ) -> std::result::Result<Verdict, Unasked> {
        let app = &self.0;
        let ask_id = crate::crypto::random_hex_id();
        let step_up = asking.grant.approval == Approval::StepUp;
        let verify = step_up.then(StepUp::current);
        let targets: Vec<events::AskTarget> = asking
            .grant
            .targets
            .iter()
            .map(|target| ask_target(target, asking.grant.pin.as_ref()))
            .collect();
        let mode = asking.grant.modes.first().copied().unwrap_or(Mode::Fill);
        let default_standing_days = settings::current(app).browser.agents.default_standing_days;
        // A request that names its run may be withdrawn by its client.
        let owner = asking
            .grant
            .run_id
            .clone()
            .map(|run_id| (client.key.clone(), run_id));
        let asked = CONSENT.try_ask_for(&ask_id, AskKind::Grant { step_up }, owner, || {
            // Under the slot, before the dialog goes up: the epoch checked
            // and the ask put on the client's record under the agents lock,
            // which is let go before the dialog is drawn. A change of the
            // switches from here on finds the ask in the slot and refuses it
            // there.
            going_up(&mut self.agents())?;
            events::agent_grant(
                app,
                events::AgentGrantAsk {
                    id: &ask_id,
                    client_name: &asking.client_name,
                    client_kind: client.kind,
                    targets,
                    mode: mode.as_str(),
                    reason: asking.grant.reason.as_deref(),
                    // Session end is the grant's, whoever asked: a fill
                    // through the extension in agent mode ends the login it
                    // enabled too, so that dialog warns the same. A secret
                    // grant signs nothing in, so nothing out.
                    ends_session: asking.grant.modes.contains(&Mode::Fill),
                    step_up,
                    verify: verify.map(StepUp::as_str),
                    candidates: asking
                        .candidates
                        .iter()
                        .map(|c| c.visible.clone())
                        .collect(),
                    default_standing_days,
                    run_hours: asking.grant.run_id.is_some().then_some(defaults::RUN_HOURS),
                    server: None,
                },
            );
            window::raise(app);
            Ok(())
        });
        match asked {
            Err(NotAsked::Busy) => Err(Unasked::Busy),
            Err(NotAsked::Refused(reason)) => Err(Unasked::Refused(reason)),
            Ok(Some(Answer::Grant(answer))) => Ok(Verdict::Answered(answer)),
            Ok(Some(Answer::Withdrawn)) => Ok(Verdict::Withdrawn),
            Ok(_) => Ok(Verdict::Unanswered),
        }
    }

    fn changed(&self, change: Change) {
        let app = &self.0;
        match change {
            Change::Grants {
                wake_extensions: true,
            } => agents::grants_changed(app),
            Change::Grants {
                wake_extensions: false,
            } => {
                agents::rearm(app);
                events::agents_changed(app);
            }
            // The grant ask up on screen is refused through the slot and its
            // dialog told to close: its settle would find the epoch moved,
            // and a dialog the user can no longer complete should not stay
            // up.
            Change::Access => {
                if let Some(ask_id) = refuse_grant_ask() {
                    events::agent_grant_closed(app, &ask_id);
                }
                agents::grants_changed(app);
            }
            // Settings › Browser & agents, if it is open, lists it now.
            Change::Clients => events::browser_clients(app),
            // A refresh token a token endpoint rotated is on its item: the
            // list refreshed and the change on its way to the other devices,
            // as after a save from the extension.
            Change::Items => {
                let state = app.state::<AppState>();
                let (epoch, entries) = {
                    let session = state.session.lock().unwrap();
                    let listed = session.store().and_then(session::list_metas);
                    let entries = listed.map_err(|e| log::warn!("browser host: {e}")).ok();
                    (session.epoch(), entries)
                };
                self.written(epoch, entries);
            }
        }
    }

    // Over the app's HTTP client, to a public HTTPS token URL only
    // (`token::mint`).
    fn mint(&self, exchange: &Exchange) -> std::result::Result<Minted, Code> {
        super::token::mint(exchange)
    }
}

impl AppHost {
    fn ask_user(&self, origin: &str, client: &Client) -> AskUser {
        AskUser {
            app: self.0.clone(),
            origin: origin.to_string(),
            client: client.clone(),
        }
    }

    /// A write from the extension, or a refresh token a token endpoint
    /// rotated, is in, in the session `epoch` names.
    fn written(&self, epoch: Epoch, entries: Option<Vec<EntryMetaDto>>) {
        let state = self.0.state::<AppState>();
        // The list the frontend shows, refreshed the way a sync merge
        // refreshes it — for the session that wrote it. A lock or a workspace
        // switch that landed since would otherwise be shown this vault's rows
        // over its own. A list that did not read back just goes without it.
        if let Some(entries) = entries {
            if commands::same_session(&state, epoch).is_ok() {
                events::vault_merged(&self.0, entries);
            }
        }
        // And the change on its way to the user's other devices, as a save
        // from the editor schedules it.
        commands::sync::request_run_if_ready(&self.0, &state);
    }
}

// --- the grant dialog -------------------------------------------------------------

/// A target as the grant dialog names it: the site of a page, the request
/// pattern or the command line as the agent wrote it — with what a command is
/// pinned to — what an SSH signature is for.
pub(super) fn ask_target(target: &Target, pin: Option<&Pin>) -> events::AskTarget {
    match target {
        Target::Origin(origin) => events::AskTarget::Origin {
            origin: agents::site_origin(origin),
        },
        Target::Http {
            host,
            path,
            methods,
        } => events::AskTarget::Http {
            host: host.clone(),
            path: path.clone(),
            methods: methods.clone(),
        },
        Target::Command(line) => events::AskTarget::Command {
            line: line.clone(),
            program: pin.map(|pin| pin.program.clone()),
            cwd: pin.map(|pin| pin.cwd.clone()),
        },
        Target::Ssh { key, purpose } => {
            let key = key.clone();
            match purpose {
                SshUse::Login {
                    user,
                    host,
                    host_key,
                } => events::AskTarget::SshLogin {
                    key,
                    user: user.clone(),
                    host: host.clone(),
                    host_key: host_key.clone(),
                },
                SshUse::Namespace(namespace) => events::AskTarget::SshNamespace {
                    key,
                    namespace: namespace.clone(),
                },
                SshUse::Unverified => events::AskTarget::SshUnverified { key },
            }
        }
    }
}
