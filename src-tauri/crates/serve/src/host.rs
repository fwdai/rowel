//! The headless broker as a `Host`: the app's `AppHost` method by method,
//! with the broker's host shell taking the locks (`agents::host`) and its
//! engine doing the deciding over a lockbox this process opened itself, and
//! the asks going to a queue a terminal answers rather than to a dialog.
//!
//! What the host holds: the session (the open lockbox, or nothing), the
//! agents' state the engine runs over, the approvals queue, and the files
//! it watches — the config and the lockbox registry. Lock order, everywhere:
//! session → agents → approvals, and the settings cell innermost, as the
//! app reads its settings innermost; never agents → session. An ask blocks
//! with no lock held.
//!
//! The switches: the lockbox's `agents` flag comes from the registry, read
//! into the agents' state by the first request of a session and re-read
//! when `workspaces.json` changes, so `rowel admin agents off` cuts a
//! running broker off and revokes what it should; the app's Agents switch
//! is implied on — this process *is* the agents broker. The epoch rule is
//! the app's: a seal moves the session counter and resets the agents'
//! state, so a grant decided in one session settles in no other.
//!
//! A seal has a cause ([`Seal`]), kept beside the sealed session, and the
//! cause is what may open the lockbox again: only the idle lock's may be
//! lifted with no operator — by the next request, in key-file mode. A lock
//! someone asked for stays until an operator opens it the way it was opened
//! at start: the password at the terminal (`run`), or a restart that reads
//! the key file again.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use rowel_broker::actions::{Client, Hello, Host, Login, Reach, Refusal, VisibleRef, SIDECAR_NAME};
use rowel_broker::agents::enrol::{enrol_client, Enrolment};
use rowel_broker::agents::host::{self, AgentHost, Change, Unasked};
use rowel_broker::agents::{self, now_ms, target_text, AccessState, AgentState, Asking, Verdict};
use rowel_broker::grant::{Approval, GrantReply, GrantRequest, Mode, ResolveContext, VisibleItem};
use rowel_broker::hub::Hub;
use rowel_broker::lockbox::{
    clients_in, logins_in, mark_seen, save_failed, save_login_in, totp_in,
};
use rowel_broker::passkeys::{Assertion, Registration};
use rowel_broker::protocol::Code;
use rowel_broker::reference::Reference;
use rowel_broker::Signal;
use rowel_core::crypto::PayloadCipher;
use rowel_core::error::Result as CoreResult;
use rowel_core::passkey::{Ceremony, UserConsent};
use rowel_core::store::SqliteStore;
use rowel_core::workspace::{self, Registry};

use crate::approvals::{self, Answer, Approvals, AskKind, PendingAsk};
use crate::config::{self, Config, Watched};
use crate::unlock::{self, Opened};

/// What the process was started with that the config file does not say, or
/// says otherwise: the command line wins.
#[derive(Clone, Debug, Default)]
pub struct Overrides {
    pub ask_timeout_ms: Option<u64>,
    pub idle_lock_ms: Option<u64>,
}

/// The open lockbox, and which session it is: the counter moves at every
/// unlock and every seal, so work prepared against one session can tell, at
/// the moment it writes, that the session is no longer the one in front of
/// it — the app's `Session::epoch`.
struct Session {
    opened: Option<Opened>,
    epoch: u64,
    /// Why the lockbox is sealed, once it has been: `None` while it is open
    /// and before the first unlock.
    sealed_by: Option<Seal>,
}

/// Why the lockbox was sealed, which decides what may open it again. Ordered
/// by how final it is: a seal never weakens the cause the lockbox is already
/// sealed under, so an idle lock that lands just after `rowel admin lock`
/// cannot turn it back into one the next request lifts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Seal {
    /// Nothing came in for the idle lock's length: a timeout, not a
    /// decision. In key-file mode the next request opens the lockbox again
    /// from the file; in password mode the terminal asks for the password.
    Idle,
    /// `rowel admin lock`, a client's `lock-database`, or the process on
    /// its way out: someone decided it. Only an operator opens it again —
    /// the password at the terminal in password mode, a restart in key-file
    /// and key-fd mode.
    Lock,
}

impl Session {
    fn store(&self) -> Result<&SqliteStore, Code> {
        self.opened
            .as_ref()
            .map(|o| &o.store)
            .ok_or(Code::DatabaseNotOpened)
    }
}

/// The files the host watches, and what it last read from them.
struct Settings {
    config: Config,
    config_file: Watched,
    registry_file: Watched,
    /// The lockbox's `agents` flag as the registry last said it.
    lockbox_on: bool,
    overrides: Overrides,
}

impl Settings {
    fn ask_timeout(&self) -> Duration {
        Duration::from_millis(
            self.overrides
                .ask_timeout_ms
                .unwrap_or(self.config.ask_timeout_ms),
        )
    }

    fn idle_lock(&self) -> Option<Duration> {
        self.overrides
            .idle_lock_ms
            .or(self.config.idle_lock_ms)
            .map(Duration::from_millis)
    }
}

struct Shared {
    root: PathBuf,
    lockbox: agents::Lockbox,
    lockbox_dir: PathBuf,
    writer_id: String,
    session: Mutex<Session>,
    agents: Mutex<AgentState>,
    approvals: Approvals,
    settings: Mutex<Settings>,
    /// The key file to open the lockbox from again after an idle seal, when
    /// the broker runs in that mode: the next request lifts it itself.
    key_file: Option<PathBuf>,
    /// When the last request came in, for the idle lock.
    last_used_ms: AtomicI64,
    /// The connections serving this lockbox, which its seals, unlocks and
    /// wake-ups reach, and no other host's.
    hub: Hub,
}

/// The headless broker as a `Host`. Cheap to clone: every connection holds
/// one over the same state.
#[derive(Clone)]
pub struct HeadlessHost(Arc<Shared>);

/// What `rowel admin` and `rowel approve` are told about the broker.
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub lockbox: String,
    pub unlocked: bool,
    pub pending: usize,
    pub active_grants: usize,
}

/// An answer to an ask, as `rowel approve` sends it over the control socket.
#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnswerRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<usize>,
    #[serde(default)]
    pub deny: bool,
    /// *This run*: the yes covers further requests the client marks as the
    /// same run, up to the run's cap. Only for an ask whose request named a
    /// run, and never with `days`.
    #[serde(default)]
    pub run: bool,
    /// The master password, for a step-up ask. Wiped after use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Zeroizing<String>>,
}

impl HeadlessHost {
    /// A host for the lockbox `lockbox_id` under `root`, sealed, reading its
    /// config from `config_path` and its install id from the root.
    /// `key_file` is the file to open the lockbox from again after an idle
    /// seal, when there is one.
    pub fn new(
        root: &Path,
        lockbox_id: &str,
        config_path: &Path,
        overrides: Overrides,
        key_file: Option<PathBuf>,
        notice: Option<approvals::Notice>,
    ) -> Result<Self, config::ConfigError> {
        let config = Config::load(config_path)?;
        let registry = Registry::load(root);
        let (name, lockbox_on) = registry
            .workspaces
            .iter()
            .find(|w| w.id == lockbox_id)
            .map(|w| (w.name.clone(), w.agents))
            .unwrap_or((None, false));
        Ok(Self(Arc::new(Shared {
            root: root.to_path_buf(),
            lockbox: agents::Lockbox {
                id: lockbox_id.to_string(),
                name,
            },
            lockbox_dir: workspace::dir_of(root, lockbox_id),
            writer_id: crate::writer_id_in(root),
            session: Mutex::new(Session {
                opened: None,
                epoch: 0,
                sealed_by: None,
            }),
            agents: Mutex::new(AgentState::default()),
            approvals: notice.map(Approvals::new).unwrap_or_default(),
            settings: Mutex::new(Settings {
                config,
                config_file: Watched::new(config_path.to_path_buf()),
                registry_file: Watched::new(root.join(workspace::REGISTRY_FILE)),
                lockbox_on,
                overrides,
            }),
            key_file,
            last_used_ms: AtomicI64::new(now_ms()),
            hub: Hub::default(),
        })))
    }

    pub fn root(&self) -> &Path {
        &self.0.root
    }

    pub fn lockbox_id(&self) -> &str {
        &self.0.lockbox.id
    }

    /// The config as last read.
    pub fn config(&self) -> Config {
        self.settings().config.clone()
    }

    pub fn approvals(&self) -> &Approvals {
        &self.0.approvals
    }

    // --- the session -------------------------------------------------------------

    fn session(&self) -> MutexGuard<'_, Session> {
        self.0.session.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn settings(&self) -> MutexGuard<'_, Settings> {
        self.0.settings.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The lockbox is open: serve it from now on. Every connected extension
    /// is told, as the app tells them. An operator's unlock — at start, or
    /// the password at the terminal — whatever the lockbox was sealed by.
    pub fn unlock(&self, opened: Opened) {
        self.unlock_if(opened, |_| true);
    }

    /// [`HeadlessHost::unlock`], only if `still` holds of the session under
    /// its lock; otherwise `opened` is dropped. Whether it was installed.
    fn unlock_if(&self, opened: Opened, still: impl FnOnce(&Session) -> bool) -> bool {
        {
            let mut session = self.session();
            if !still(&session) {
                return false;
            }
            session.opened = Some(opened);
            session.sealed_by = None;
            session.epoch += 1;
        }
        self.touch();
        self.0.hub.notify_unlocked();
        true
    }

    /// Seal the lockbox for `cause`: nothing is served until the next
    /// unlock, every grant goes, the switches are read afresh by the next
    /// session's first request, every ask waiting is refused, and every
    /// connected extension is told. The cause is kept, unless the lockbox is
    /// already sealed under a more final one ([`Seal`]). Whether anything was
    /// open to seal.
    pub fn seal(&self, cause: Seal) -> bool {
        let was_open = {
            let mut session = self.session();
            let was_open = session.opened.take().is_some();
            session.sealed_by = session.sealed_by.max(Some(cause));
            session.epoch += 1;
            // Under the session lock, as the app resets under
            // `session::sealed`: no request can decide against the old
            // session and settle against the new one.
            self.agents().reset();
            was_open
        };
        self.0.approvals.refuse_all();
        if was_open {
            self.0.hub.notify_locked();
        }
        was_open
    }

    pub fn is_unlocked(&self) -> bool {
        self.session().opened.is_some()
    }

    /// Open the lockbox from the key file again, when the broker runs in that
    /// mode and the idle lock is what sealed it: the material is there to be
    /// read, and nobody decided the seal. Any other seal is left for an
    /// operator. The open runs with no lock held, and lands only if nothing
    /// sealed or opened the lockbox meanwhile — a `rowel admin lock` that
    /// comes in while it runs wins.
    fn reopen_if_idle(&self) {
        let Some(key_file) = &self.0.key_file else {
            return;
        };
        let epoch = {
            let session = self.session();
            if session.sealed_by != Some(Seal::Idle) {
                return;
            }
            session.epoch
        };
        match unlock::open(
            &self.0.root,
            &self.0.lockbox.id,
            &unlock::Unlock::KeyFile(key_file.clone()),
        ) {
            Ok(opened) => {
                self.unlock_if(opened, |session| session.epoch == epoch);
            }
            Err(e) => log::warn!("the key file no longer opens the lockbox: {e}"),
        }
    }

    fn touch(&self) {
        self.0.last_used_ms.store(now_ms(), Ordering::Relaxed);
    }

    // --- the files watched ------------------------------------------------------------

    /// Read the config and the registry again if either changed, and act on
    /// a change of the lockbox's flag: the one path the switch moves through
    /// (`host::change_access`), which bumps the epoch, revokes active grants
    /// when the lockbox is cut off, and — with the locks let go — refuses
    /// the grant asks waiting, as the app closes the dialog.
    pub fn refresh(&self) {
        let flag = {
            let mut settings = self.settings();
            if settings.config_file.changed() {
                match Config::load(settings.config_file.path()) {
                    Ok(config) => {
                        log::info!("config reloaded");
                        settings.config = config;
                    }
                    Err(e) => log::warn!("{e}; keeping the config as it was"),
                }
            }
            if settings.registry_file.changed() {
                let registry = Registry::load(&self.0.root);
                let on = registry
                    .workspaces
                    .iter()
                    .find(|w| w.id == self.0.lockbox.id)
                    .is_some_and(|w| w.agents);
                if on != settings.lockbox_on {
                    settings.lockbox_on = on;
                    Some(on)
                } else {
                    None
                }
            } else {
                None
            }
        };
        let Some(on) = flag else {
            return;
        };
        // Never fails: the flag is not written from here, only applied.
        let _ = host::change_access(self, "lockbox", |access| -> CoreResult<((), bool)> {
            match access {
                Some(access) if access.lockbox_on != on => {
                    access.lockbox_on = on;
                    Ok(((), true))
                }
                // Not read yet this session: the next request reads the flag
                // as it stands now.
                _ => Ok(((), false)),
            }
        });
    }

    fn ask_timeout(&self) -> Duration {
        self.settings().ask_timeout()
    }

    // --- housekeeping -----------------------------------------------------------------

    /// What a timer does once a second: expire what is due and tell the
    /// extensions, seal an idle lockbox, read the files again. Whether the
    /// idle lock sealed it.
    pub fn tick(&self) -> bool {
        let now = now_ms();
        let changed = host::tick(self, now);
        if changed {
            self.0.hub.notify_signals();
        }
        self.refresh();
        let idle = self.settings().idle_lock();
        let idle_sealed = idle.is_some_and(|idle| {
            let last = self.0.last_used_ms.load(Ordering::Relaxed);
            now.saturating_sub(last) >= idle.as_millis() as i64 && self.is_unlocked()
        });
        if idle_sealed {
            log::info!("idle; the lockbox is sealed");
            self.seal(Seal::Idle);
        }
        idle_sealed
    }

    // --- the control socket's view -------------------------------------------------------

    pub fn pending(&self) -> Vec<PendingAsk> {
        self.0.approvals.pending()
    }

    pub fn status(&self) -> Status {
        let now = now_ms();
        Status {
            lockbox: self.0.lockbox.id.clone(),
            unlocked: self.is_unlocked(),
            pending: self.0.approvals.pending().len(),
            active_grants: self
                .agents()
                .grants
                .iter()
                .filter(|g| g.is_active(now))
                .count(),
        }
    }

    /// Answer the ask `request` names, as `rowel approve` asks to. A step-up
    /// ask's yes takes the master password: it is derived through the
    /// lockbox's own KDF sidecar and compared with the held key's SQLCipher
    /// subkey in constant time, as the app's `prove_password` compares; a
    /// mismatch refuses the yes and says so, and the ask waits on for
    /// another try or a no, as the app's dialog does.
    pub fn answer(&self, request: AnswerRequest) -> Result<(), String> {
        let ask = self
            .0
            .approvals
            .find(&request.id)
            .ok_or_else(|| "no ask is waiting under that id".to_string())?;
        let answer = match &ask.kind {
            AskKind::Associate { hello, .. } => Answer::Pairing((!request.deny).then(|| {
                request
                    .name
                    .clone()
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or_else(|| approvals::label(hello.platform.as_deref()).to_string())
            })),
            AskKind::Passkey { .. } => {
                Answer::Account((!request.deny).then(|| request.account.unwrap_or(0)))
            }
            AskKind::Grant {
                candidates,
                step_up,
                run,
                mode,
                ..
            } => {
                if request.deny {
                    Answer::Grant(None)
                } else {
                    if request.run && !run {
                        return Err("the request named no run: --run is not an answer to it".into());
                    }
                    if request.days.is_some() && !mode.may_stand() {
                        return Err(format!(
                            "a yes in {} mode is never kept as a rule: --days is not an answer to it",
                            mode.as_str()
                        ));
                    }
                    if request.run && request.days.is_some() {
                        return Err("--run or --days, not both".into());
                    }
                    let item_id = match (&request.item, candidates.as_slice()) {
                        (Some(item), _) => item.clone(),
                        (None, [only]) => only.id.clone(),
                        (None, []) => return Err("the ask names no item to allow".into()),
                        (None, _) => {
                            return Err("several items match: say which with --item <id>".into())
                        }
                    };
                    let password = request.password.as_deref().map(String::as_str);
                    if *step_up && !self.password_matches(password)? {
                        return Err(
                            "the password did not match; the request is still waiting".into()
                        );
                    }
                    Answer::Grant(Some(agents::GrantAnswer {
                        item_id,
                        standing_days: request.days,
                        for_run: request.run,
                    }))
                }
            }
        };
        self.0
            .approvals
            .answer(&request.id, answer)
            .map_err(|e| e.to_string())
    }

    /// Whether `password` is the master password of the open lockbox. The
    /// derivation (Argon2id) runs with no lock held; only the comparison is
    /// made under the session lock.
    fn password_matches(&self, password: Option<&str>) -> Result<bool, String> {
        let password = password.ok_or_else(|| {
            "this ask needs the master password: rowel approve prompts for it".to_string()
        })?;
        let kdf = unlock::kdf_params(&self.0.lockbox_dir).map_err(|e| e.to_string())?;
        let candidate = unlock::derive(password, kdf.as_ref()).map_err(|e| e.to_string())?;
        let session = self.session();
        let opened = session
            .opened
            .as_ref()
            .ok_or_else(|| "the lockbox is sealed".to_string())?;
        let held = opened.key.sqlcipher_key();
        Ok(bool::from(candidate.sqlcipher_key()[..].ct_eq(&held[..])))
    }
}

/// The prompt a ceremony asks through: the approvals queue, told which page
/// is asking and through which client. Never auto — the answer is the
/// user-presence gesture the site requires.
struct AskUser {
    host: HeadlessHost,
    origin: String,
    client: Client,
}

impl UserConsent for AskUser {
    fn approve(&self, ceremony: Ceremony<'_>) -> Option<usize> {
        let (text, accounts) = match ceremony {
            Ceremony::Register {
                rp_id, user_name, ..
            } => (
                format!(
                    "create a passkey for {rp_id}{}",
                    user_name.map(|u| format!(" ({u})")).unwrap_or_default()
                ),
                Vec::new(),
            ),
            Ceremony::SignIn { rp_id, accounts } => (
                format!("sign in to {rp_id} with a passkey"),
                accounts.iter().map(|a| a.user_name.clone()).collect(),
            ),
        };
        let kind = AskKind::Passkey {
            origin: self.origin.clone(),
            client_name: self.client.name.clone(),
            ceremony: text,
            accounts,
        };
        let timeout = self.host.ask_timeout();
        match self.host.0.approvals.ask(kind, timeout) {
            Some(Answer::Account(account)) => account,
            _ => None,
        }
    }
}

impl Host for HeadlessHost {
    fn enabled(&self) -> bool {
        true
    }

    fn hub(&self) -> &Hub {
        &self.0.hub
    }

    // The lockbox id digested, the app's scheme, so an extension's
    // association made against the app follows the lockbox here. Every
    // sealed request begins with this call, which is where an idle lock in
    // key-file mode is lifted — and no other seal.
    fn database_hash(&self) -> Option<String> {
        self.reopen_if_idle();
        if !self.is_unlocked() {
            return None;
        }
        Some(hex::encode(Sha256::digest(self.0.lockbox.id.as_bytes())))
    }

    fn clients(&self) -> Vec<Client> {
        let session = self.session();
        session.store().map(clients_in).unwrap_or_default()
    }

    // A key the lockbox already lets in is its record, with nobody asked.
    // Otherwise the person is asked with the session lock let go, and the
    // key is written only if the session that asked is still the one open
    // (`host::remember_client`).
    fn associate(&self, key: &str, possessed: bool, who: &Hello) -> Result<Client, Refusal> {
        self.touch();
        let epoch = {
            let session = self.session();
            let store = session.store()?;
            if let Some(known) = clients_in(store).into_iter().find(|c| c.goes_by(key)) {
                return known
                    .answers_to(key, possessed)
                    .then_some(known)
                    .ok_or(Code::AssociationFailed.into());
            }
            session.epoch
        };
        let kind = AskKind::Associate {
            key: key.to_string(),
            hello: who.clone(),
        };
        let name = match self.0.approvals.ask(kind, self.ask_timeout()) {
            Some(Answer::Pairing(Some(name))) => name,
            _ => return Err(Code::ActionCancelledOrDenied.into()),
        };
        host::remember_client(self, epoch, key, possessed, who, name, false).map_err(Refusal::from)
    }

    fn bind_client(&self, key: &str, auth_key: &str) -> Result<Client, Code> {
        self.touch();
        host::bind_client(self, key, auth_key)
    }

    // The sidecars are the ones the operator listed (`Config::sidecars`):
    // the key that asked, when it is one of them. The log names a key that
    // is not, which is how the operator learns what to list.
    fn enrol(
        &self,
        _session_key: &str,
        key: &str,
        who: &Hello,
        _asked: Option<&Client>,
    ) -> Result<Client, Refusal> {
        self.touch();
        if !self.settings().config.sidecars.iter().any(|k| k == key) {
            log::info!(
                "a sidecar asked to be let in under a key the config does not list under \"sidecars\": {key}"
            );
            return Err(Code::AssociationFailed.into());
        }
        let epoch = self.session().epoch;
        let enrolment = Enrolment {
            key,
            name: SIDECAR_NAME,
            platform: who.platform.as_deref(),
            onto: None,
            sole: false,
        };
        enrol_client(self, epoch, &enrolment).map_err(Refusal::from)
    }

    fn client_seen(&self, key: &str) {
        self.touch();
        let session = self.session();
        if let Ok(store) = session.store() {
            mark_seen(store, key, now_ms());
        }
    }

    // One lockbox: every reach is the open one.
    fn logins_for(&self, page_url: &str, host: &str, _reach: Reach) -> Vec<Login> {
        self.touch();
        let session = self.session();
        match &session.opened {
            Some(opened) => logins_in(&opened.store, &opened.cipher, page_url, host),
            None => Vec::new(),
        }
    }

    fn totp(&self, id: &str, _reach: Reach) -> Option<String> {
        self.touch();
        let session = self.session();
        let opened = session.opened.as_ref()?;
        totp_in(&opened.store, &opened.cipher, id)
    }

    // The app's generator settings are the app's; a headless broker has
    // none to offer, and the extension handles the refusal.
    fn generate_password(&self) -> Option<String> {
        None
    }

    fn save_login(
        &self,
        id: Option<&str>,
        url: &str,
        host: &str,
        username: &str,
        password: &str,
        _reach: Reach,
    ) -> Result<(), Code> {
        self.touch();
        let session = self.session();
        let opened = session
            .opened
            .as_ref()
            .ok_or_else(|| save_failed(rowel_core::error::Error::Locked))?;
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        save_login_in(
            &opened.store,
            &opened.cipher,
            id,
            url,
            host,
            username,
            password,
            &now,
        )
    }

    fn passkey_register(&self, client: &Client, registration: Registration) -> Result<Value, Code> {
        self.touch();
        let consent = AskUser {
            host: self.clone(),
            origin: registration.origin.clone(),
            client: client.clone(),
        };
        host::passkey_register(self, client, registration, consent)
            .map(|(credential, _)| credential)
    }

    fn passkey_get(&self, client: &Client, assertion: Assertion) -> Result<Value, Code> {
        self.touch();
        let consent = AskUser {
            host: self.clone(),
            origin: assertion.origin.clone(),
            client: client.clone(),
        };
        host::passkey_get(self, client, assertion, consent)
    }

    // Not activity: a page asks it on load, and that must not keep the
    // lockbox from its idle lock.
    fn has_passkey(&self, rp_id: &str) -> Result<bool, Code> {
        host::has_passkey(self, rp_id)
    }

    // A client's lock is one someone decided, as `rowel admin lock` is.
    fn lock(&self) {
        self.seal(Seal::Lock);
    }

    // There is no window to raise; a sealed broker is unlocked at its
    // terminal, by its key file at the next request after an idle lock, or
    // by a restart.
    fn unlock_requested(&self) {
        log::debug!("a client asked for the lockbox to be unlocked");
    }

    // The app's three phases (`host::request_grant`), with the config's
    // rules beside the lockbox's. A `token` request is refused first: this
    // host makes no outbound requests, so it has nothing to mint a token
    // with, and an ask it could never serve is not put to anyone.
    fn request_grant(&self, client: &Client, req: GrantRequest) -> Result<GrantReply, Code> {
        self.touch();
        if req.modes.contains(&Mode::Token) {
            return Err(Code::TokenUnsupported);
        }
        self.refresh();
        let extra = self.settings().config.rules.clone();
        host::request_grant(self, &self.0.lockbox.id, &extra, client, req)
    }

    fn wait_grant(&self, client: &Client, id: &str, _timeout_ms: u64) -> Result<GrantReply, Code> {
        self.grant_status(client, id)
    }

    fn grant_status(&self, client: &Client, id: &str) -> Result<GrantReply, Code> {
        self.touch();
        host::grant_status(self, client, id)
    }

    fn end_grant(&self, client: &Client, id: &str, run_id: Option<&str>) -> Result<(), Code> {
        self.touch();
        host::end_grant(self, client, id, run_id)
    }

    // The ask leaves the queue, and its thread settles it as nobody's
    // answer.
    fn withdraw_request(&self, client: &Client, run_id: &str) {
        self.touch();
        if self.0.approvals.withdraw(&client.key, run_id) {
            log::info!("rowel serve: {} withdrew its request", client.name);
        }
    }

    // Only the open lockbox has anything to show.
    fn visible_items(
        &self,
        client: &Client,
        lockbox: Option<&str>,
    ) -> Result<Vec<VisibleRef>, Code> {
        self.touch();
        self.refresh();
        host::visible_items(self, &self.0.lockbox.id, client, lockbox)
    }

    fn take_signals(&self, client: &Client) -> Vec<Signal> {
        host::take_signals(self, client)
    }

    fn grant_covers(
        &self,
        client: &Client,
        grant_id: &str,
        item_id: &str,
        mode: Mode,
    ) -> Result<bool, Code> {
        self.touch();
        host::grant_covers(self, client, grant_id, item_id, mode)
    }

    fn client_grant_covers(
        &self,
        client: &Client,
        item_id: &str,
        mode: Mode,
    ) -> Result<bool, Code> {
        self.touch();
        host::client_grant_covers(self, client, item_id, mode)
    }

    fn report_exposure(&self, client: &Client, grant_id: &str) {
        self.touch();
        host::report_exposure(self, client, grant_id);
    }

    fn resolve(
        &self,
        client: &Client,
        run_id: Option<&str>,
        grant_id: &str,
        reference: &Reference,
        ctx: &ResolveContext,
    ) -> Result<Zeroizing<String>, Code> {
        self.touch();
        self.refresh();
        host::resolve(
            self,
            &self.0.lockbox,
            client,
            run_id,
            grant_id,
            reference,
            ctx,
        )
    }
}

// The broker's locks, in the engine's order: session → agents → approvals,
// the settings cell innermost.
impl AgentHost for HeadlessHost {
    type Epoch = u64;

    fn with_session<T>(&self, op: impl FnOnce(u64, Option<&SqliteStore>) -> T) -> T {
        let session = self.session();
        op(session.epoch, session.store().ok())
    }

    fn with_vault<T>(
        &self,
        at: Option<u64>,
        op: impl FnOnce(CoreResult<(&SqliteStore, &PayloadCipher)>) -> T,
    ) -> T {
        let session = self.session();
        let opened = session
            .opened
            .as_ref()
            .filter(|_| at.is_none_or(|epoch| epoch == session.epoch))
            .map(|opened| (&opened.store, &opened.cipher))
            .ok_or(rowel_core::error::Error::Locked);
        op(opened)
    }

    fn agents(&self) -> MutexGuard<'_, AgentState> {
        self.0.agents.lock().unwrap_or_else(|e| e.into_inner())
    }

    // The lockbox's flag as the registry last said it, and the Agents switch
    // on — this process is the broker.
    fn initialise(&self, held: &mut AgentState) {
        if held.access.is_some() {
            return;
        }
        let lockbox_on = self.settings().lockbox_on;
        held.initialise(AccessState {
            enabled: true,
            lockbox_on,
            ssh: false,
        });
    }

    fn writer_id(&self) -> String {
        self.0.writer_id.clone()
    }

    // Queued under the agents lock, as the app queues under its slot, once
    // `going_up` has let it; the wait is with no lock held. A queue is never
    // busy.
    fn ask_grant(
        &self,
        client: &Client,
        asking: &Asking,
        going_up: impl FnOnce(&mut AgentState) -> Result<(), &'static str>,
    ) -> Result<Verdict, Unasked> {
        let step_up = asking.grant.approval == Approval::StepUp;
        let kind = AskKind::Grant {
            client_name: asking.client_name.clone(),
            client_kind: client.kind,
            mode: asking.grant.modes.first().copied().unwrap_or(Mode::Fill),
            targets: asking
                .grant
                .targets
                .iter()
                .map(|target| match &asking.grant.pin {
                    // A command, with the program it runs and the folder.
                    Some(pin) => {
                        format!("{} ({} in {})", target_text(target), pin.program, pin.cwd)
                    }
                    None => target_text(target),
                })
                .collect(),
            reason: asking.grant.reason.clone(),
            candidates: asking
                .candidates
                .iter()
                .map(|c| c.visible.clone())
                .collect::<Vec<VisibleItem>>(),
            step_up,
            run: asking.grant.run_id.is_some(),
        };
        let timeout = self.ask_timeout();
        // A request that names its run may be withdrawn by its client.
        let owner = asking
            .grant
            .run_id
            .clone()
            .map(|run_id| (client.key.clone(), run_id));
        let ticket = {
            let mut held = self.agents();
            going_up(&mut held).map_err(Unasked::Refused)?;
            self.0.approvals.enqueue_for(kind, timeout, owner)
        };
        Ok(match ticket.wait() {
            Some(Answer::Grant(answer)) => Verdict::Answered(answer),
            Some(Answer::Withdrawn) => Verdict::Withdrawn,
            _ => Verdict::Unanswered,
        })
    }

    fn changed(&self, change: Change) {
        match change {
            Change::Grants { wake_extensions } => {
                if wake_extensions {
                    self.0.hub.notify_signals();
                }
            }
            // The grant asks waiting are refused, as the app closes its
            // dialog.
            Change::Access => {
                self.0.approvals.refuse_grants();
                self.0.hub.notify_signals();
            }
            // No list of clients to keep current, and no item written here:
            // this host mints no token, so rotates no refresh token.
            Change::Clients | Change::Items => {}
        }
    }
}
