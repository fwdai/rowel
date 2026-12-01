//! The app as a [`Host`]: the open vault behind the broker's protocol, its
//! asks put to the user through the consent slot, and the app's lists and
//! timers told of what changed.

use serde_json::Value;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use super::actions::{Client, ClientKind, Hello, Host, Login, Refusal, VisibleRef};
use super::consent::{
    ask, busy_refusal, busy_reply, Answer, AskKind, Busy, NotAsked, StepUp, CONSENT,
};
use super::passkey_vault::{AskUser, OpenVault};
use super::passkeys::{self, Assertion, CeremonyLog, Registration};
use super::protocol::Code;
use super::{
    client_covered, clients, clients_in, covered, decide, logins_in, resolved, server, settle,
    visible_in, Asking, Lockbox, Locked, Prepared, Verdict,
};
use crate::models::{EntryMetaDto, GeneratorOptions};
use crate::session::Epoch;
use crate::state::AppState;
use crate::{agents, commands, events, session, settings, storage, window, workspace};
use rowel_broker::agents::{
    candidates_in, deny_unasked, reply_for, report_exposure_in, visible_access, GrantEnd,
};
use rowel_broker::audit::Event;
use rowel_broker::grant::{Approval, GrantReply, GrantRequest, Mode, ResolveContext, Target};
use rowel_broker::lockbox::{mark_seen, save_failed, save_login_in, totp_in, write_clients};
use rowel_broker::policy::defaults;
use rowel_broker::reference::Reference;
use rowel_broker::Signal;

/// The open vault, as [`Host`] sees it.
pub struct AppHost(pub AppHandle);

impl Host for AppHost {
    fn enabled(&self) -> bool {
        settings::current(&self.0).browser.enabled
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
        let id = crate::workspace::active_id(&self.0);
        Some(hex::encode(Sha256::digest(id.as_bytes())))
    }

    fn clients(&self) -> Vec<Client> {
        clients(&self.0)
    }

    // The user is asked with the session lock let go — they may take a
    // minute — so the vault that asked is remembered by its epoch, and the
    // key is written only if that is still the vault open when they answer.
    // A workspace switch in between makes the approval nobody's: the vault
    // it was given for is closed, and the one now open was never asked for.
    // An agent is refused at the door while the Agents switch is off, with
    // no dialog: the switch is where the user says whether agents exist for
    // this app at all, and a dialog would be asking them again. A key the
    // vault already lets in is its record, with no dialog either: the user
    // answered for it once. A dialog another ask holds is "ask again
    // shortly", as it is for a grant.
    fn associate(&self, key: &str, who: &Hello) -> std::result::Result<Client, Refusal> {
        let app = &self.0;
        if who.kind != ClientKind::Extension && !settings::current(app).browser.agents.enabled {
            return Err(Code::AgentsDisabled.into());
        }
        let state = app.state::<AppState>();
        let epoch = commands::unlocked_epoch(&state).map_err(|_| Code::DatabaseNotOpened)?;
        let known = {
            let session = state.session.lock().unwrap();
            let store = session
                .store_at(epoch)
                .map_err(|_| Code::DatabaseNotOpened)?;
            clients_in(store).into_iter().find(|c| c.key == key)
        };
        if let Some(known) = known {
            return Ok(known);
        }
        let pairing = match ask(app, key, who) {
            Ok(Some(pairing)) => pairing,
            Ok(None) => return Err(Code::ActionCancelledOrDenied.into()),
            Err(Busy) => return Err(busy_refusal()),
        };
        let writer = storage::install_id(app);
        let now = agents::now_ms();
        let session = state.session.lock().unwrap();
        let store = session.store_at(epoch).map_err(|_| {
            log::warn!("browser host: the vault changed hands while the user was asked");
            Code::AssociationFailed
        })?;
        let mut clients = clients_in(store);
        // A key already in — the client lost its own record of the answer
        // and asked again — is the record it has, not a second one.
        if let Some(known) = clients.iter().find(|c| c.key == key) {
            return Ok(known.clone());
        }
        let client = Client {
            name: pairing.name,
            key: key.to_string(),
            kind: who.kind,
            platform: who.platform.clone(),
            created_at_ms: now,
            last_seen_at_ms: Some(now),
            agent_id: None,
            driven_by_agent: pairing.driven_by_agent && who.kind == ClientKind::Extension,
        };
        clients.push(client.clone());
        write_clients(store, &clients).map_err(|e| {
            log::warn!("browser host: could not remember the client: {e}");
            Code::AssociationFailed
        })?;
        agents::note(
            store,
            &writer,
            agents::draft(Event::Associated, key, &clients),
            now,
        );
        // Settings › Browser & agents, if it is open, lists it now.
        events::browser_clients(app);
        Ok(client)
    }

    fn client_seen(&self, key: &str) {
        let state = self.0.state::<AppState>();
        let now = agents::now_ms();
        let session = state.session.lock().unwrap();
        if let Ok(store) = session.store() {
            mark_seen(store, key, now);
        }
    }

    fn logins_for(&self, page_url: &str, host: &str) -> Vec<Login> {
        let state = self.0.state::<AppState>();
        let session = state.session.lock().unwrap();
        let (Ok(cipher), Ok(store)) = (session.payload_cipher(), session.store()) else {
            return Vec::new();
        };
        logins_in(store, &cipher, page_url, host)
    }

    fn totp(&self, id: &str) -> Option<String> {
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
    ) -> std::result::Result<(), Code> {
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
        let vault = self.open_vault(client, &registration.origin)?;
        let epoch = vault.epoch;
        let consent = self.ask_user(&registration.origin, client);
        let outcome = passkeys::register(&vault, consent, registration);
        let credential = vault.settle(outcome)?;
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
        let vault = self.open_vault(client, &assertion.origin)?;
        let consent = self.ask_user(&assertion.origin, client);
        let outcome = passkeys::assert(&vault, consent, assertion);
        vault.settle(outcome)
    }

    fn lock(&self) {
        session::lock(&self.0);
    }

    fn unlock_requested(&self) {
        window::raise(&self.0);
    }

    // A fill in agent mode, as `associate` is asked: policy and the store
    // under the session lock, the lock let go for the minute the user may
    // take, and the lockbox's epoch checked again before anything the answer
    // decides is written — a lock or a lockbox switch in between makes the
    // yes nobody's.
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
        let writer = storage::install_id(app);
        let (prepared, epoch) = self.decide_grant(&lockbox, &writer, client, req)?;
        let asking = match prepared {
            Prepared::Answered(reply) => return Ok(reply),
            Prepared::Ask(asking) => *asking,
        };

        let ask_id = crate::crypto::random_hex_id();
        let step_up = asking.grant.approval == Approval::StepUp;
        let verify = step_up.then(StepUp::current);
        let targets: Vec<events::AskTarget> = asking.grant.targets.iter().map(ask_target).collect();
        let mode = asking.grant.modes.first().copied().unwrap_or(Mode::Fill);
        let default_standing_days = settings::current(app).browser.agents.default_standing_days;
        let state = app.state::<AppState>();
        // A request that names its run may be withdrawn by its client.
        let owner = asking
            .grant
            .run_id
            .clone()
            .map(|run_id| (client.key.clone(), run_id));
        let asked = CONSENT.try_ask_for(&ask_id, AskKind::Grant { step_up }, owner, || {
            // Under the slot, before the dialog goes up: a switch that moved
            // since the decision means no dialog, and one that moves from
            // here on finds the ask in the slot and refuses it there. The
            // ask goes on the client's record here and nowhere earlier,
            // because the limit is on asks that reach a person: a slot
            // another dialog holds never gets this far, so asking again
            // once it closes — which is what "ask again shortly" invites —
            // is not counted against the client.
            {
                let mut held = state.agents.lock().unwrap();
                held.access_since(asking.access_epoch)?;
                held.rate(&client.key).record_ask(agents::now_ms());
            }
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
        let answer = match asked {
            // Another decision is on screen. Not a refusal: the client asks
            // again once that dialog has closed.
            Err(NotAsked::Busy) => return Ok(busy_reply()),
            Err(NotAsked::Refused(reason)) => {
                return self.deny_unasked(&writer, client, epoch, &asking, reason)
            }
            Ok(Some(Answer::Grant(answer))) => Verdict::Answered(answer),
            Ok(Some(Answer::Withdrawn)) => Verdict::Withdrawn,
            Ok(_) => Verdict::Unanswered,
        };
        self.settle_grant(&writer, client, epoch, asking, answer)
    }

    fn wait_grant(
        &self,
        client: &Client,
        id: &str,
        _timeout_ms: u64,
    ) -> std::result::Result<GrantReply, Code> {
        self.grant_status(client, id)
    }

    // The state as the log says it: what is due to expire does so first, with
    // its row and its signal, so the reply never says `active` of a grant the
    // next use would find expired.
    fn grant_status(&self, client: &Client, id: &str) -> std::result::Result<GrantReply, Code> {
        let app = &self.0;
        agents::initialise(app);
        let writer = storage::install_id(app);
        let state = app.state::<AppState>();
        let now = agents::now_ms();
        let (reply, flipped) = {
            let session = state.session.lock().unwrap();
            let store = session.store().map_err(|_| Code::DatabaseNotOpened)?;
            let mut held = state.agents.lock().unwrap();
            let flipped = agents::expire_due(Some(store), &mut held, &writer, now);
            let grant = held
                .grants
                .iter()
                .find(|g| g.id == id && g.client_key == client.key)
                .ok_or(Code::GrantDenied)?;
            let items = candidates_in(store, &grant.items)
                .into_iter()
                .map(|c| c.visible)
                .collect();
            (reply_for(grant, items), flipped)
        };
        if flipped {
            agents::grants_changed(app);
        }
        Ok(reply)
    }

    fn end_grant(&self, client: &Client, id: &str) -> std::result::Result<(), Code> {
        agents::initialise(&self.0);
        match agents::end_grant_by(&self.0, id, Some(&client.key), r#"{"reason":"agent"}"#) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Code::GrantDenied),
            Err(_) => Err(Code::DatabaseNotOpened),
        }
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
    // Tier 1, and the others are sealed. A request naming another lockbox
    // is answered with nothing rather than with the open one's items under
    // the wrong name.
    fn visible_items(
        &self,
        client: &Client,
        lockbox: Option<&str>,
    ) -> std::result::Result<Vec<VisibleRef>, Code> {
        let app = &self.0;
        agents::initialise(app);
        let state = app.state::<AppState>();
        let now = agents::now_ms();
        let open = workspace::active_id(app);
        let session = state.session.lock().unwrap();
        let store = session.store().map_err(|_| Code::DatabaseNotOpened)?;
        let held = state.agents.lock().unwrap();
        visible_access(&held)?;
        if lockbox.is_some_and(|named| named != open) {
            return Ok(Vec::new());
        }
        visible_in(store, &held, client, &open, now)
    }

    fn take_signals(&self, client: &Client) -> Vec<Signal> {
        agents::initialise(&self.0);
        let state = self.0.state::<AppState>();
        let mut held = state.agents.lock().unwrap();
        held.signals.remove(&client.key).unwrap_or_default()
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
        self.with_locked(|ctx| covered(ctx, &client.key, grant_id, item_id, mode))
    }

    fn client_grant_covers(
        &self,
        client: &Client,
        item_id: &str,
        mode: Mode,
    ) -> std::result::Result<bool, Code> {
        self.with_locked(|ctx| client_covered(ctx, &client.key, item_id, mode))
    }

    // The page showed what was filled: the grant ends now, whatever was left
    // of its window, the log says why, and every extension signs out of the
    // site — when the reporter is the grant's client or the extension served
    // under it, and once (`report_exposure_in`). With the vault locked there
    // is no grant left to end.
    fn report_exposure(&self, client: &Client, grant_id: &str) {
        let app = &self.0;
        agents::initialise(app);
        let writer = storage::install_id(app);
        let state = app.state::<AppState>();
        let now = agents::now_ms();
        let end = {
            let session = state.session.lock().unwrap();
            let Ok(store) = session.store() else {
                return;
            };
            let mut held = state.agents.lock().unwrap();
            report_exposure_in(
                Locked {
                    store,
                    held: &mut held,
                    writer: &writer,
                    now,
                },
                grant_id,
                &client.key,
            )
        };
        match end {
            GrantEnd::Ended => agents::grants_changed(app),
            GrantEnd::AlreadyOver => {}
            GrantEnd::NotFound => {
                log::debug!("browser host: exposure reported for {grant_id}, not the reporter's")
            }
        }
    }

    // The one reply that carries a value to something other than an
    // extension, made in the same critical section every other release is
    // made in: the switches, the grant, the item and the field are checked
    // and the value unsealed under the session and agents locks, so a switch
    // going off cannot interleave with it. The lockbox's registry name is
    // read first, under `workspace_lock`, which is the outer lock and must
    // not be taken inside the session's.
    fn resolve(
        &self,
        client: &Client,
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
        let writer = storage::install_id(app);
        let state = app.state::<AppState>();
        let now = agents::now_ms();
        let session = state.session.lock().unwrap();
        let store = session.store().map_err(|_| Code::DatabaseNotOpened)?;
        let cipher = session
            .payload_cipher()
            .map_err(|_| Code::DatabaseNotOpened)?;
        let mut held = state.agents.lock().unwrap();
        resolved(
            Locked {
                store,
                held: &mut held,
                writer: &writer,
                now,
            },
            &cipher,
            &lockbox,
            client,
            grant_id,
            reference,
            ctx,
        )
    }
}

impl AppHost {
    /// The open vault for a ceremony `client` runs for the page at `origin`.
    fn open_vault(&self, client: &Client, origin: &str) -> std::result::Result<OpenVault, Code> {
        let state = self.0.state::<AppState>();
        let epoch = commands::unlocked_epoch(&state).map_err(|_| Code::DatabaseNotOpened)?;
        Ok(OpenVault {
            app: self.0.clone(),
            epoch,
            log: CeremonyLog::new(&storage::install_id(&self.0), client, origin),
        })
    }

    fn ask_user(&self, origin: &str, client: &Client) -> AskUser {
        AskUser {
            app: self.0.clone(),
            origin: origin.to_string(),
            client: client.clone(),
        }
    }

    // `check` under the session and agents locks, over the open store, once
    // the session has read the switches; false while locked.
    fn with_locked(
        &self,
        check: impl FnOnce(Locked<'_>) -> std::result::Result<bool, Code>,
    ) -> std::result::Result<bool, Code> {
        let app = &self.0;
        agents::initialise(app);
        let writer = storage::install_id(app);
        let state = app.state::<AppState>();
        let now = agents::now_ms();
        let session = state.session.lock().unwrap();
        let Ok(store) = session.store() else {
            return Ok(false);
        };
        let mut held = state.agents.lock().unwrap();
        check(Locked {
            store,
            held: &mut held,
            writer: &writer,
            now,
        })
    }

    // Everything a grant request decides before anyone is asked, under the
    // session and agents locks (`decide`): the rate, a grant already held,
    // the rules, policy — and the grant itself when policy allows without
    // asking. Whatever was served, the list and the timer follow, and the
    // extensions are woken for a fill grant an agent now holds. The session
    // it was decided in comes back beside it: the engine knows no sessions,
    // and an ask settles only in the one that asked.
    fn decide_grant(
        &self,
        lockbox: &str,
        writer: &str,
        client: &Client,
        req: GrantRequest,
    ) -> std::result::Result<(Prepared, Epoch), Code> {
        let app = &self.0;
        let state = app.state::<AppState>();
        let now = agents::now_ms();
        let session = state.session.lock().unwrap();
        let store = session.store().map_err(|_| Code::DatabaseNotOpened)?;
        let epoch = session.epoch();
        let mut held = state.agents.lock().unwrap();
        let prepared = decide(
            Locked {
                store,
                held: &mut held,
                writer,
                now,
            },
            lockbox,
            client,
            req,
            // The app's rules are all in the lockbox; it holds none beside it.
            &[],
        )?;
        drop(held);
        drop(session);
        if matches!(prepared, Prepared::Answered(_)) {
            agents::rearm(app);
            events::agents_changed(app);
            if client.kind != ClientKind::Extension {
                server::hub(app).notify_signals();
            }
        }
        Ok((prepared, epoch))
    }

    // A grant decided but never asked about: the switches moved between the
    // decision and the dialog. The refusal goes on record in the session
    // that decided it (`deny_unasked`), and nowhere if that session is gone.
    fn deny_unasked(
        &self,
        writer: &str,
        client: &Client,
        epoch: Epoch,
        asking: &Asking,
        reason: &str,
    ) -> std::result::Result<GrantReply, Code> {
        let state = self.0.state::<AppState>();
        let now = agents::now_ms();
        let session = state.session.lock().unwrap();
        if let Ok(store) = session.store_at(epoch) {
            deny_unasked(store, writer, client, asking, reason, now);
        }
        Err(Code::GrantDenied)
    }

    // The user has answered (or not): under the session lock again, and only
    // if it is still the session that asked, the grant is settled (`settle`)
    // — active for the one item picked, or denied.
    fn settle_grant(
        &self,
        writer: &str,
        client: &Client,
        epoch: Epoch,
        asking: Asking,
        verdict: Verdict,
    ) -> std::result::Result<GrantReply, Code> {
        let app = &self.0;
        let state = app.state::<AppState>();
        let now = agents::now_ms();
        let session = state.session.lock().unwrap();
        let store = session.store_at(epoch).map_err(|_| {
            log::warn!("browser host: the vault changed hands while the user decided on a grant");
            Code::GrantDenied
        })?;
        let mut held = state.agents.lock().unwrap();
        let reply = settle(
            Locked {
                store,
                held: &mut held,
                writer,
                now,
            },
            client,
            asking,
            verdict,
        )?;
        drop(held);
        drop(session);
        agents::rearm(app);
        events::agents_changed(app);
        if client.kind != ClientKind::Extension {
            server::hub(app).notify_signals();
        }
        Ok(reply)
    }

    /// A write from the extension is in, in the session `epoch` names.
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
/// pattern or the command line as the agent wrote it.
pub(super) fn ask_target(target: &Target) -> events::AskTarget {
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
        Target::Command(line) => events::AskTarget::Command { line: line.clone() },
    }
}
