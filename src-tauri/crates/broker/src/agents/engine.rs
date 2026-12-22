//! A grant request between the lock and the ask, and every release under one:
//! what is decided before anyone is asked, what the answer settles, whether a
//! grant covers a fill, what a placeholder resolves to, and what an agent may
//! see. All of it under [`Locked`], which the host takes before calling in.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use rowel_core::crypto::PayloadCipher;
use rowel_core::host;
use rowel_core::models::Entry;
use rowel_core::store::{identity, EntryMeta, SqliteStore, VaultStore};

use crate::actions::{self, Client, ClientKind, VisibleRef};
use crate::audit::{Draft, Event};
use crate::grant::{
    pin_holds, Approval, CandidateItem, Grant, GrantReply, GrantRequest, ItemSelector, Mode, Probe,
    ResolveContext, State, Target, VisibleItem,
};
use crate::lockbox::{
    clients_in, field_value, item_by_name, live_rules, rotated_record, write_rules_in,
};
use crate::policy::{self, defaults, AgentSelector, Decision, Floors, Limits};
use crate::protocol::Code;
use crate::reference::{self, Field, Reference};
use crate::signal::Signal;
use crate::ssh;
use crate::token::{Exchange, Held, Minted};

use super::audit::{
    about, audit_target_of, client_label, draft, note, origin_of, record, record_with,
    resolve_target_text, site_origin,
};
use super::state::AgentState;

/// What a grant is decided, settled or checked against, under the session
/// and agents locks: the open store, what the agents lock guards — the
/// grants held and the switches as the session holds them — and whose log
/// the rows go to. The caller holds both locks for the whole of it, which is
/// what makes the check of the switches and the release one critical
/// section; nothing of the app is in it, so the tests run the same code over
/// a store of their own.
pub struct Locked<'a> {
    pub store: &'a SqliteStore,
    pub held: &'a mut AgentState,
    pub writer: &'a str,
    pub now: i64,
}

/// What the user answered a grant ask with: which of the candidates the
/// dialog listed — the agent may be given that one and no other — and how
/// long the yes lasts: for "allow for N days", how many; for "allow for this
/// run", `for_run`; neither is this once. Serialized too: an answer given on
/// a member's device travels to the Rowel Server in this shape (`POST
/// /v1/approvals/{id}`), so the dialog's answer and the wire's are one
/// struct, and an answer from before *this run* still reads.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GrantAnswer {
    pub item_id: String,
    pub standing_days: Option<u32>,
    #[serde(default)]
    pub for_run: bool,
}

/// How long a yes lasts, as the answer says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lasting {
    /// The rule's own window (`policy::defaults::PERSONAL_TTL_MS`).
    Once,
    /// Further requests of the same run, up to the run's cap
    /// (`policy::defaults::RUN_TTL_MS`).
    Run,
    /// A standing rule for this many days, besides the grant.
    Days(u32),
}

impl GrantAnswer {
    /// The answer's length, or the reason the `denied` row names: an answer
    /// both for a run and for days is one no dialog gives.
    pub fn lasting(&self) -> Result<Lasting, &'static str> {
        match (self.standing_days, self.for_run) {
            (None, false) => Ok(Lasting::Once),
            (None, true) => Ok(Lasting::Run),
            (Some(days), false) => Ok(Lasting::Days(days)),
            (Some(_), true) => Err("answer"),
        }
    }
}

/// What a grant request came to before anyone was asked: answered already
/// (served from a grant held, allowed outright by a rule), or waiting on the
/// user.
pub enum Prepared {
    Answered(GrantReply),
    // Boxed: an ask carries the whole grant and its candidates, a reply a
    // fraction of that.
    Ask(Box<Asking>),
}

/// A grant policy let through to the dialog, as it waits: the grant as it
/// stands — its targets are where the dialog says the item would go — and
/// what the dialog was shown. Which session it was decided in is the host's
/// to remember beside it: nothing here knows one.
pub struct Asking {
    /// The switches' epoch it was decided under (`AgentState::access_epoch`):
    /// a change since, whatever it left the switches at, settles it as a no.
    pub access_epoch: u64,
    pub grant: Grant,
    pub candidates: Vec<Candidate>,
    pub client_name: String,
}

/// How the ask came down: with the user's answer — a pick, or a refusal — or
/// without one, which is a minute gone by (or a dialog of another kind
/// answering by mistake), or the client withdrawing the request it no longer
/// waits on (`Host::withdraw_request`).
pub enum Verdict {
    Answered(Option<GrantAnswer>),
    Unanswered,
    Withdrawn,
}

/// One of the page's logins, as policy sees it and as the dialog shows it:
/// nothing sealed in either.
#[derive(Clone)]
pub struct Candidate {
    pub item: CandidateItem,
    pub visible: VisibleItem,
}

/// The open lockbox as a placeholder may name it: by its id, or by the slug
/// of its registry name when it has one. Both are this device's and may
/// change — the name by a rename, the id when the lockbox is promoted to
/// primary — so a placeholder that has to last names the vault id of the
/// lockbox's data instead ([`Lockbox::is_named`]).
pub struct Lockbox {
    pub id: String,
    pub name: Option<String>,
}

impl Lockbox {
    /// Whether `name` names this lockbox, whose data is in `store`: its id,
    /// its registry name as a slug, or the vault id of its data
    /// (`rowel_core::store::identity`), the one name that stays with it
    /// through a rename, a promotion to primary and a restore on another
    /// device. What a `.env` moved in from Health is written with.
    fn is_named(&self, store: &SqliteStore, name: &str) -> bool {
        name == self.id
            || self
                .name
                .as_deref()
                .is_some_and(|registered| reference::slug(registered) == name)
            || identity::vault_id(store)
                .ok()
                .flatten()
                .is_some_and(|id| id == name)
    }
}

/// Everything a grant request decides before anyone is asked: the rate, a
/// grant this client already holds for the place (served), the rules,
/// policy, and the grant itself when policy allows without asking (served).
/// Both releases come after one look at the switches under the same locks.
///
/// The rate comes first, before anything else is looked at or written: a
/// client being held back hears `RateLimited`, and only the first refusal of
/// each stretch of being held back goes on the log (`RateState::admit`), so
/// a client looping a request leaves a bounded trace whatever it asks for.
/// Every refusal after it counts toward the client's cool-down (`deny`),
/// whatever the reason, since every one is a row. What reaches nobody and
/// refuses nothing — a grant held, served again; an ask a busy dialog sends
/// back — counts toward nothing.
///
/// Two classes of request come through here. A *site* request (`fill`,
/// `passkey`) names a page and is answered with the login itself, so its
/// activation is a use. A *secret* request (`header`, `body`, `token`,
/// `env`) names where a sidecar will use a value and is answered with
/// nothing but the grant's id: the value leaves only through `resolve`,
/// which is where its uses are counted and its `used` rows written. The two
/// never mix in one request.
///
/// `extra` are rules the host holds outside the lockbox — a headless
/// broker's config file — evaluated after the baseline and before the
/// lockbox's own; the app has none and passes `&[]`.
///
/// Only a client the lockbox lists is decided for ([`let_in`]): the
/// connection proved its association before these locks were taken, and a
/// forget in between took it back (`forget_client_in`). That one hears
/// `AssociationFailed`, as it will from its next request. The SSH agent's
/// client is the one exception, never listed and always let in
/// ([`clients_for`]). A `sign` request, which is its and no other client's
/// ([`well_targeted`]), is answered as a site's is, with the grant active
/// and its use counted — the host makes the signature once this returns —
/// and its candidates are the items it names.
pub fn decide(
    ctx: Locked<'_>,
    lockbox: &str,
    client: &Client,
    req: GrantRequest,
    extra: &[policy::Rule],
) -> Result<Prepared, Code> {
    let Locked {
        store,
        held,
        writer,
        now,
    } = ctx;
    let client_key = client.key.as_str();
    let clients = clients_for(store, client);
    if !let_in(&clients, client_key) {
        return Err(Code::AssociationFailed);
    }
    let client_name = client_label(&clients, client_key);
    let row = |event: Event| draft(event, client_key, &clients);
    // A refusal before there is a grant to be about: the place and the
    // mode are still worth the row.
    let refusal = |event: Event, detail: String| {
        let mut draft = row(event);
        draft.target = req.targets.first().map(audit_target_of);
        draft.mode = req.modes.first().copied();
        draft.detail = Some(detail);
        draft
    };
    // Every refusal below: on record, and a denial on the client's rate.
    let deny = |held: &mut AgentState, detail: String| {
        note(store, writer, refusal(Event::Denied, detail), now);
        held.rate(client_key).record_denial(now);
        Code::GrantDenied
    };
    if let Err(held_back) = held.rate(client_key).admit(&Limits::default(), now) {
        if held_back.first {
            let detail = format!(
                r#"{{"reason":"rate","retryAfterMs":{}}}"#,
                held_back.retry_after_ms
            );
            note(store, writer, refusal(Event::RateLimited, detail), now);
        }
        return Err(Code::RateLimited);
    }
    if !well_targeted(&req, client_key) {
        return Err(deny(held, r#"{"reason":"no_target"}"#.into()));
    }
    let secret = is_secret(&req.modes);
    // The switches as the session holds them, under the locks and before
    // either release below. The app's off is the extension's `AgentsDisabled`
    // and no row; the lockbox's off is a refusal on record.
    match held.access_for(client_key) {
        Ok(()) => {}
        Err("lockbox") => return Err(deny(held, r#"{"reason":"lockbox"}"#.into())),
        Err(_) => return Err(Code::AgentsDisabled),
    }
    let access_epoch = held.access_epoch;

    // What the request could be about. The extension names the page's logins
    // itself — it has them in hand, since it asked for them. An agent names a
    // site and, at most, a selector: the candidates are the lockbox's logins
    // for that site, as the plaintext host columns have them, narrowed by
    // the selector. A secret request names items, by id or by the slug of
    // their title, among the kinds that have a field to serve. No payload is
    // opened to decide a grant.
    let candidates = if secret {
        match secret_candidates_in(store, &req.items) {
            Some(candidates) => candidates,
            None => return Err(deny(held, r#"{"reason":"no_candidates"}"#.into())),
        }
    } else if client.kind == ClientKind::Extension || req.modes.contains(&Mode::Sign) {
        candidates_in(store, &req.items)
    } else {
        let origin = origin_of(&req.targets).unwrap_or_default();
        site_candidates_in(store, origin, &req.items)
    };
    // The concrete places asked for: a page is itself; an HTTP target is one
    // probe per method it names, or one for any; a command is its line. A
    // rule has to cover every one of them.
    let probes: Vec<Probe> = req.targets.iter().flat_map(Target::probes).collect();

    // A grant this client already holds for the place is served, not asked
    // for again: a username-first sign-in asks for the page's logins twice,
    // and the second time is the same yes; a sidecar that requests before
    // every command gets the grant it already has. A fill reuse is a use —
    // the login is in the reply; an agent's is signalled again, since the
    // page it is for may be in a tab opened since. A secret reuse releases
    // nothing and is written nowhere: its uses are `resolve`'s — and it has
    // to admit every item asked for ([`admits_all`]), where a page's grant
    // need only admit one of the page's logins. A grant answered for a run
    // serves that run alone, and a command's grant a run has claimed serves
    // no further request ([`Grant::serves_run`]). One for a command serves
    // the command it was given for ([`pin_holds`]).
    let reusable = held.grants.iter_mut().find(|g| {
        g.client_key == client_key
            && g.is_active(now)
            && g.serves_run(req.run_id.as_deref())
            && pin_holds(g.pin.as_ref(), req.pin.as_ref())
            && req.modes.iter().all(|m| g.modes.contains(m))
            && probes
                .iter()
                .all(|probe| g.targets.iter().any(|t| t.matches(probe)))
            && if secret {
                admits_all(&g.items, &candidates)
            } else {
                candidates.iter().any(|c| g.items.admits(&c.item))
            }
    });
    if let Some(grant) = reusable {
        let items = admitted(&candidates, &grant.items);
        if !secret {
            use_grant(
                store,
                writer,
                grant,
                None,
                |counted| about(row(Event::Used), counted, Some(r#"{"reuse":true}"#)),
                now,
            )?;
        }
        let grant = grant.clone();
        queue_fill(held, &clients, client, &grant, &items);
        return Ok(Prepared::Answered(reply_for(&grant, items)));
    }

    // The baseline every lockbox with the switch on starts with, then the
    // host's own rules, then the lockbox's — the ones the user wrote by
    // answering "for N days".
    let mut rules = defaults::personal();
    rules.extend(extra.iter().cloned());
    rules.extend(live_rules(store, now));

    let items: Vec<CandidateItem> = candidates.iter().map(|c| c.item.clone()).collect();
    let decision = policy::evaluate(&rules, &req, &items, &probes, &Floors::default());
    let (terms, rule_id) = match &decision {
        Decision::Denied(reason) => {
            let reason = serde_json::to_string(reason).unwrap_or_default();
            return Err(deny(held, format!(r#"{{"reason":{reason}}}"#)));
        }
        Decision::Allow { rule_id, .. } => {
            (decision.terms().ok_or(Code::GrantDenied)?, rule_id.clone())
        }
    };
    let mut grant = Grant::from_request(lockbox, req, terms, now);
    // A grant is never wider than the rule that allowed it: what the
    // winning rule admits among the page's logins is what may be served,
    // and what the dialog offers.
    if let Some(rule) = rule_id.and_then(|id| rules.into_iter().find(|r| r.id == id)) {
        grant.items = ItemSelector::Ids(
            candidates
                .iter()
                .filter(|c| rule.items.admits(&c.item))
                .map(|c| c.item.id.clone())
                .collect(),
        );
        // Nobody is asked, so the grant is as wide as the rule: one an
        // operator wrote for a line alone holds the command to that line.
        if grant.approval == Approval::Auto && rule.pin.is_none() {
            grant.pin = None;
        }
    }
    let candidates: Vec<Candidate> = candidates
        .into_iter()
        .filter(|c| grant.items.admits(&c.item))
        .collect();

    match grant.approval {
        // `requested` is written here only for a request that is decided
        // here; an ask writes its own once the dialog has really gone up,
        // so a slot that was busy leaves no row behind.
        Approval::Auto => {
            note(
                store,
                writer,
                about(row(Event::Requested), &grant, None),
                now,
            );
            grant.state = State::Active;
            grant.approver = Some("policy".into());
            activate(store, writer, &row, &mut grant, None, now)?;
            let items: Vec<VisibleItem> = candidates.into_iter().map(|c| c.visible).collect();
            queue_fill(held, &clients, client, &grant, &items);
            let reply = reply_for(&grant, items);
            held.grants.push(grant);
            Ok(Prepared::Answered(reply))
        }
        // Not yet on record as an ask: that is written when the dialog goes
        // up, which a busy slot never lets it do.
        Approval::Ask | Approval::StepUp => Ok(Prepared::Ask(Box::new(Asking {
            access_epoch,
            grant,
            candidates,
            client_name,
        }))),
    }
}

/// A grant decided but never asked about: the switches moved between the
/// decision and the dialog. No `requested` row — nothing reached the
/// screen — just the refusal, in the session that decided it (`store` is
/// that session's, which the host has checked is still the one open).
pub fn deny_unasked(
    store: &SqliteStore,
    writer: &str,
    client: &Client,
    asking: &Asking,
    reason: &str,
    now: i64,
) {
    let clients = clients_for(store, client);
    let mut grant = asking.grant.clone();
    grant.state = State::Denied;
    note(
        store,
        writer,
        about(
            draft(Event::Denied, &client.key, &clients),
            &grant,
            Some(&format!(r#"{{"reason":"{reason}"}}"#)),
        ),
        now,
    );
}

/// A grant goes active, on record: `granted`, and — for a site grant, whose
/// reply carries the login — a use counted and written at once. A secret
/// grant's reply carries nothing, so nothing is counted here: its uses are
/// `resolve`'s to count, one per value served. `detail` goes on the `granted`
/// row. A row that will not write is `AuditUnavailable`, and the caller keeps
/// nothing of the grant: it is not among the grants held until this has
/// returned, and a failure drops it, so what this did to it is dropped too.
fn activate(
    store: &SqliteStore,
    writer: &str,
    row: &dyn Fn(Event) -> Draft,
    grant: &mut Grant,
    detail: Option<&str>,
    now: i64,
) -> Result<(), Code> {
    record(
        store,
        writer,
        about(row(Event::Granted), grant, detail),
        now,
    )?;
    if !is_secret(&grant.modes) {
        use_grant(
            store,
            writer,
            grant,
            None,
            |counted| about(row(Event::Used), counted, None),
            now,
        )?;
    }
    Ok(())
}

/// Count one use of `grant` — and claim it for `claim`, the extension served
/// under another client's grant or the run of a command good for one — write the `used` row `row` builds from the
/// counted copy, and only then keep the copy: a row that will not write
/// leaves the grant exactly as it was, so a use the log does not hold never
/// spends, counts or claims anything. Every use of a grant goes through here.
fn use_grant(
    store: &SqliteStore,
    writer: &str,
    grant: &mut Grant,
    claim: Option<&str>,
    row: impl FnOnce(&Grant) -> Draft,
    now: i64,
) -> Result<(), Code> {
    let mut counted = grant.clone();
    counted.use_once(now)?;
    if let Some(client_key) = claim {
        counted.served_to = Some(client_key.to_string());
    }
    record(store, writer, row(&counted), now)?;
    *grant = counted;
    Ok(())
}

/// Whether the lockbox still lists the client holding `key` among `clients`,
/// read under the locks a grant is decided and settled under. A forget
/// removes it there, under the same locks (`forget_client_in`), so a request
/// or an answer on either side of one sees it whole.
fn let_in(clients: &[Client], key: &str) -> bool {
    clients.iter().any(|client| client.key == key)
}

/// Whether `selector` admits every one of `candidates`, there being at least
/// one: what a secret request needs of a held grant, as `policy::evaluate`
/// needs it of a rule, since a command runs with every item it named or not
/// at all.
fn admits_all(selector: &ItemSelector, candidates: &[Candidate]) -> bool {
    !candidates.is_empty() && candidates.iter().all(|c| selector.admits(&c.item))
}

/// Whether `modes` are a secret request's ([`Mode::is_secret`]) rather than
/// a site's. A request mixing the two is refused before this is asked
/// ([`well_targeted`]).
fn is_secret(modes: &[Mode]) -> bool {
    modes.iter().any(|mode| mode.is_secret())
}

/// Whether `req` names exactly one target and one mode, the target being the
/// kind of place the mode is performed at, written to cover no more than it
/// shows and short and plain enough to be shown whole ([`Target::fits`]).
/// The dialog, Settings and the log name one place and one mode, and a grant
/// is never wider than its request, so every grant and every rule an answer
/// writes covers exactly what the person was shown. A rule stored for a
/// place no request may name any longer is kept and listed, and answers
/// nothing: the request for it is refused here, before any rule is read.
/// A command is asked for with what it is pinned to, which is shown too and
/// held to the same ([`crate::grant::Pin::fits`]); nothing else has a pin.
/// `sign` is the SSH agent's client's (`client_key`), and that client asks
/// for nothing else: the SSH agent's switch is all that lets it in
/// ([`clients_for`]), so it is held to the one mode the switch is about.
fn well_targeted(req: &GrantRequest, client_key: &str) -> bool {
    let ([target], [mode]) = (req.targets.as_slice(), req.modes.as_slice()) else {
        return false;
    };
    let pinned = match &req.pin {
        Some(pin) => *mode == Mode::Env && pin.fits(),
        None => *mode != Mode::Env,
    };
    target.fits(*mode) && pinned && (*mode == Mode::Sign) == (client_key == ssh::CLIENT_KEY)
}

/// The clients a request of `client`'s is decided among: the lockbox's, and
/// `client` itself when it is the SSH agent's (`ssh::CLIENT_KEY`), which no
/// lockbox lists — the SSH agent's switch is what lets it in.
fn clients_for(store: &SqliteStore, client: &Client) -> Vec<Client> {
    let mut clients = clients_in(store);
    if client.key == ssh::CLIENT_KEY {
        clients.push(client.clone());
    }
    clients
}

/// The user has answered (or not): the grant becomes active for the one
/// item picked — a standing answer writes its rule first, a yes for the run
/// lasts until the run's cap — or denied. The
/// switches come first, under the same locks as the release, and the epoch
/// the request was decided under: a yes given while a switch moved is no
/// yes, and the row names the switch. Nor is a yes for a client forgotten
/// while its ask was waiting ([`let_in`]): it activates nothing and writes
/// no rule, and the row says `client`. The SSH agent's client answers to its
/// own switch rather than to these, and to the epoch alone here
/// (`AgentState::access_since_for`).
pub fn settle(
    ctx: Locked<'_>,
    client: &Client,
    asking: Asking,
    verdict: Verdict,
) -> Result<GrantReply, Code> {
    let Locked {
        store,
        held,
        writer,
        now,
    } = ctx;
    let Asking {
        access_epoch,
        mut grant,
        candidates,
        ..
    } = asking;
    let client_key = client.key.as_str();
    let clients = clients_for(store, client);
    let row = |event: Event| draft(event, client_key, &clients);

    // The ask went up and came down: the request is on record first,
    // whatever the answer was, as it stood when the user saw it.
    note(
        store,
        writer,
        about(row(Event::Requested), &grant, None),
        now,
    );

    // A yes for the run is only for a request that named one: the dialog
    // offers it for no other, and a grant for a run of none would serve
    // nothing again anyway ([`Grant::serves_run`]). A yes for days is only
    // for a mode and a target whose yes may stand (`Mode::may_stand`,
    // `Target::may_stand`): the dialog offers none for `body` or for an
    // unverified SSH sign-in, so an answer that brings one anyway is no
    // answer it gave.
    let settled = held
        .access_since_for(client_key, access_epoch)
        .and_then(|()| let_in(&clients, client_key).then_some(()).ok_or("client"))
        .and_then(|()| outcome(&verdict, &candidates))
        .and_then(|(picked, lasting)| match lasting {
            Lasting::Run if grant.run_id.is_none() => Err("run"),
            Lasting::Days(_)
                if !grant.modes.iter().all(|mode| mode.may_stand())
                    || !grant.targets.iter().all(Target::may_stand) =>
            {
                Err("answer")
            }
            _ => Ok((picked, lasting)),
        });
    // A site request's yes is for the one login picked; a secret request's
    // is for every item it named, since the command or the request needs
    // them all at once — the pick is still required to be one of them, so
    // a stale dialog cannot answer for a request it was not drawn for.
    let (items, lasting) = match settled {
        Ok((_, lasting)) if is_secret(&grant.modes) => (
            candidates.iter().map(|c| c.visible.clone()).collect(),
            lasting,
        ),
        Ok((picked, lasting)) => (vec![picked.visible.clone()], lasting),
        Err(reason) => {
            grant.state = State::Denied;
            note(
                store,
                writer,
                about(
                    row(Event::Denied),
                    &grant,
                    Some(&format!(r#"{{"reason":"{reason}"}}"#)),
                ),
                now,
            );
            // An ask that ran out, or that the client withdrew, is nobody's
            // no: it starts no cool-down, and the client is told nobody
            // answered, so an agent does not take it for the user's refusal.
            if matches!(reason, "timeout" | "withdrawn") {
                return Err(Code::GrantUnanswered);
            }
            held.rate(client_key).record_denial(now);
            return Err(Code::GrantDenied);
        }
    };

    grant.items = ItemSelector::Ids(items.iter().map(|i| i.id.clone()).collect());
    grant.state = State::Active;
    grant.approver = Some("user".into());
    // A yes for the run outlives the rule's window up to the run's cap, from
    // the moment it was given, and the `granted` row says it was for the run.
    let mut granted = None;
    if lasting == Lasting::Run {
        grant.for_run = true;
        grant.expires_at_ms = now.saturating_add(defaults::RUN_TTL_MS);
        granted = Some(r#"{"for":"run"}"#);
    }
    if let Lasting::Days(days) = lasting {
        let days = days.clamp(1, defaults::MAX_STANDING_DAYS);
        let rule = standing_rule(client_key, &grant, days, now);
        let mut added = about(
            row(Event::RuleAdded),
            &grant,
            Some(&format!(r#"{{"ruleId":"{}","days":{days}}}"#, rule.id)),
        );
        added.grant_id = None;
        added.approval = Some(Approval::Auto);
        let mut rules = live_rules(store, now);
        rules.push(rule);
        // A rule is a release to come, so it is stored only with its row, in
        // one transaction: one that will not commit leaves neither. The yes
        // it came with is not the rule's to refuse — its own rows below
        // decide that, and fail closed as well — so it still goes ahead,
        // only without the memory of it, and the next visit asks again.
        if record_with(store, writer, added, now, |tx| write_rules_in(tx, &rules)).is_err() {
            log::warn!("browser host: the standing rule was not kept");
        }
    }
    activate(store, writer, &row, &mut grant, granted, now)?;
    held.rate(client_key).record_grant(now);
    queue_fill(held, &clients, client, &grant, &items);
    let reply = reply_for(&grant, items);
    held.grants.push(grant);
    Ok(reply)
}

/// The rule a "for N days" writes: this client, the items the settled
/// `grant` admits, where it is for, in its mode. For a fill that is the one
/// login picked at the site — not the page, since the rule outlives this
/// visit. For a secret grant it is every item the request named and the
/// request's one target, so a standing `env` rule names the full command
/// line and what it was pinned to, lifts the floor for that command alone,
/// and answers the whole request next time (`policy::evaluate`). For a
/// signature it is the key and what it signed for: the user at the host, or
/// the namespace.
/// `standing_for` takes one item, so it is given the first and the whole
/// list put in its place; a settled
/// grant has one target, one mode and at least one item ([`well_targeted`],
/// `outcome`), and the fallbacks are only so that this cannot panic.
fn standing_rule(client_key: &str, grant: &Grant, days: u32, now: i64) -> policy::Rule {
    let first_id = match &grant.items {
        ItemSelector::Ids(ids) => ids.first().cloned().unwrap_or_default(),
        _ => String::new(),
    };
    if let Some(origin) = origin_of(&grant.targets) {
        return defaults::standing(client_key, &first_id, &site_origin(origin), days, now);
    }
    let mode = grant.modes.first().copied().unwrap_or(Mode::Header);
    let target = grant
        .targets
        .first()
        .cloned()
        .unwrap_or(Target::Command(String::new()));
    let mut rule = defaults::standing_for(client_key, &first_id, target, mode, days, now);
    rule.items = grant.items.clone();
    rule.pin = grant.pin.clone();
    rule
}

/// Whether a grant of `client`'s is one the extensions are told about: an
/// agent's fill grant. The extension's own grants need no telling — it holds
/// the reply — and nothing but a fill is the extension's to perform.
fn signals_fill(client: &Client, grant: &Grant) -> bool {
    client.kind != ClientKind::Extension && grant.modes.contains(&Mode::Fill)
}

/// An agent's fill grant is active: every extension of the lockbox is told,
/// since the host cannot tell which browser profile has the page open
/// (`Grant::served_to` settles that at the first fill). The item is the one
/// the grant admits — the dialog's pick, or the standing rule's one item.
fn queue_fill(
    held: &mut AgentState,
    clients: &[Client],
    client: &Client,
    grant: &Grant,
    items: &[VisibleItem],
) {
    let Some(item) = items.first() else {
        return;
    };
    if !signals_fill(client, grant) {
        return;
    }
    let Some(origin) = origin_of(&grant.targets) else {
        return;
    };
    held.signal_extensions(
        clients,
        &Signal::FillGrant {
            grant_id: grant.id.clone(),
            origin: site_origin(origin),
            item: item.clone(),
            auto_submit: false,
            expires_at_ms: grant.expires_at_ms,
        },
    );
}

/// Whether grant `grant_id` is active and covers `item_id` in `mode` right
/// now, for the client holding `client_key` — a predicate with a side
/// effect, on purpose: a yes here is the login or its code about to be
/// served, so it is a use of the grant, counted on it and written as a
/// `used` row, and this is the one place the grant is in hand to say so. A
/// yes whose row will not write is `AuditUnavailable`: nothing is served. The
/// switches come first, under the same locks: a grant still on the list is
/// not served once the session's switches say no. The targets are not
/// checked again: the TOTP step comes with no URL, and the grant was
/// narrowed to its page when it was issued. A grant another client requested
/// — an agent's, signalled to every extension — is claimed by the first
/// extension served under it (`Grant::served_to`) and refused to any other.
/// A grant this client may be served under that is over by time or by use
/// is `GrantExpired`, not a no: the extension forgets it and asks afresh,
/// where a refusal leaves it nothing to do but give up — and that the window
/// closed is no secret from whoever holds the id.
pub fn covered(
    ctx: Locked<'_>,
    client_key: &str,
    grant_id: &str,
    item_id: &str,
    mode: Mode,
) -> Result<bool, Code> {
    covered_via(ctx, client_key, grant_id, item_id, mode, "grantId")
}

/// [`covered`], with what the `used` row says the grant was found by.
fn covered_via(
    ctx: Locked<'_>,
    client_key: &str,
    grant_id: &str,
    item_id: &str,
    mode: Mode,
    via: &str,
) -> Result<bool, Code> {
    let Locked {
        store,
        held,
        writer,
        now,
    } = ctx;
    if held.access_on().is_err() {
        return Ok(false);
    }
    let Some(grant) = held.find_mut(grant_id) else {
        return Ok(false);
    };
    // Who may be served under it: the client it was issued to, the
    // extension that claimed it, or — an agent's not yet claimed — any.
    let entitled = grant.client_key == client_key
        || grant
            .served_to
            .as_deref()
            .is_none_or(|served| served == client_key);
    if !entitled || !grant.modes.contains(&mode) {
        return Ok(false);
    }
    if grant.is_due(now) || matches!(grant.state, State::Spent | State::Expired) {
        return Err(Code::GrantExpired);
    }
    if !grant.is_active(now) {
        return Ok(false);
    }
    // An agent's grant not yet claimed is claimed by this use — on the
    // counted copy, so a use the log does not take claims nothing.
    let claim = (grant.client_key != client_key && grant.served_to.is_none()).then_some(client_key);
    // The item as the grant's selector sees it. Every grant issued here
    // names ids, which the id alone answers; a wider selector reads the
    // row's kind and tags, nothing sealed.
    let item = match &grant.items {
        ItemSelector::Ids(_) => CandidateItem {
            id: item_id.to_string(),
            kind: String::new(),
            tags: Vec::new(),
        },
        _ => match store.row_meta(item_id) {
            Ok(Some(meta)) => candidate_item(&meta),
            _ => return Ok(false),
        },
    };
    if !grant.items.admits(&item) {
        return Ok(false);
    }
    let clients = clients_in(store);
    let used = use_grant(
        store,
        writer,
        grant,
        claim,
        |counted| {
            let mut row = about(
                draft(Event::Used, &counted.client_key, &clients),
                counted,
                Some(&format!(r#"{{"via":"{via}"}}"#)),
            );
            row.item_id = Some(item_id.to_string());
            row.mode = Some(mode);
            row
        },
        now,
    );
    // A use refused is a no; a use the log would not take is a refusal.
    match used {
        Err(Code::AuditUnavailable) => Err(Code::AuditUnavailable),
        used => Ok(used.is_ok()),
    }
}

/// [`covered`] over the grants the client holding `client_key` was issued or
/// already served under: the first that covers `item_id` counts the use.
/// What an extension's TOTP step is served under when it names no grant; a
/// grant nobody has been served under yet is not claimed this way, and one
/// that is over is passed by, so it cannot answer for a live one after it.
pub fn client_covered(
    ctx: Locked<'_>,
    client_key: &str,
    item_id: &str,
    mode: Mode,
) -> Result<bool, Code> {
    let Locked {
        store,
        held,
        writer,
        now,
    } = ctx;
    let ids: Vec<String> = held
        .grants
        .iter()
        .filter(|g| g.client_key == client_key || g.served_to.as_deref() == Some(client_key))
        .filter(|g| g.is_active(now))
        .map(|g| g.id.clone())
        .collect();
    for id in &ids {
        let ctx = Locked {
            store,
            held: &mut *held,
            writer,
            now,
        };
        if covered_via(ctx, client_key, id, item_id, mode, "client")? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// One placeholder a sidecar asks the value of: who asks, in which run of
/// its own, under which grant, which placeholder of the open lockbox, and
/// where the value is to go.
pub struct Resolving<'a> {
    pub lockbox: &'a Lockbox,
    pub client: &'a Client,
    pub run_id: Option<&'a str>,
    pub grant_id: &'a str,
    pub reference: &'a Reference,
    pub rctx: &'a ResolveContext,
}

/// What a placeholder comes to under the locks ([`resolved`]): the value to
/// hand the sidecar, or — under a `token` grant with no access token held for
/// the item — the item and the exchange to mint one with, which the host
/// makes with the locks let go and brings back to [`kept`].
pub enum Resolution {
    Value(Zeroizing<String>),
    Mint {
        item_id: String,
        exchange: Box<Exchange>,
    },
}

/// The value `asked.reference` names, for a sidecar acting under
/// `asked.grant_id` at `asked.rctx.target` — the whole of `Host::resolve`
/// under the session and agents locks, over the open store and the grants
/// held, and the one way a value leaves for a sidecar. The switches come
/// first, read from the state the host initialised. Then the grant: the id is
/// the capability, and it must be active and for the open lockbox, which the
/// placeholder must name too, by id or by the registry name's slug. The item
/// is found by id or by the unique slug of its title; the field must be one
/// the item's kind has; the grant must cover the item at the target in the
/// one of its modes the target is served under
/// ([`crate::grant::ResolveTarget::served_under`]) — `header` or `token` for a
/// value the sidecar puts in a request header, `body` for one it puts in the
/// body, which a grant asked for in the other covers nowhere — and a command
/// must be, as the sidecar measured it for this very resolve, what the grant
/// was given for ([`pin_holds`]). A command's
/// grant good for one run ([`Grant::is_single_run`]) is claimed by the first
/// run served under it, and refused to every other. Only then is
/// the payload unsealed and the field read, and a field that is absent or
/// empty is a refusal — there is nothing to serve. A yes is a use, counted
/// and written as a `used` row that names the sidecar, the field and the one
/// place the value went, and a row that will not write is `AuditUnavailable`
/// with no value. Every no is `GrantDenied` (or `GrantExpired` from
/// `use_once`), whatever the reason: why a capability did not work is not for
/// whoever holds it.
///
/// Under a `token` grant the value is the access token held for the item,
/// and the key is never served: with none held, one near its end, or one
/// minted from what the item no longer says (its key, token URL, client or
/// scopes edited since), the item's exchange comes back to be made
/// ([`Resolution::Mint`]) and nothing is counted yet. An item that does not
/// say how to mint is `TokenNotSetUp`, a covered item's own business rather
/// than the grant's.
pub fn resolved(
    ctx: Locked<'_>,
    cipher: &PayloadCipher,
    asked: &Resolving<'_>,
) -> Result<Resolution, Code> {
    let Locked {
        store,
        held,
        writer,
        now,
    } = ctx;
    let (item, entry, mode) = releasable(store, held, cipher, asked, now)?;
    let value = if mode == Mode::Token {
        let exchange = Exchange::of(&entry).ok_or(Code::TokenNotSetUp)?;
        let token = held.tokens.get(&item.id);
        match token.filter(|token| token.serves(&exchange, now)) {
            Some(token) => token.access_token.clone(),
            None => {
                return Ok(Resolution::Mint {
                    item_id: item.id,
                    exchange: Box::new(exchange),
                })
            }
        }
    } else {
        field_value(&entry, &asked.reference.field).ok_or(Code::GrantDenied)?
    };
    let clients = clients_in(store);
    let grant = held.find_mut(asked.grant_id).ok_or(Code::GrantDenied)?;
    let claim = asked.run_id.filter(|_| grant.is_single_run());
    use_grant(
        store,
        writer,
        grant,
        claim,
        |counted| {
            let mut row = about(
                draft(Event::Used, &asked.client.key, &clients),
                counted,
                // The field as the placeholder wrote it, JSON-escaped: an env
                // key may hold a quote or a backslash.
                Some(&format!(
                    r#"{{"via":"resolve","field":{}}}"#,
                    serde_json::Value::from(asked.reference.field.to_string())
                )),
            );
            row.item_id = Some(item.id);
            row.mode = Some(mode);
            row.target = Some(resolve_target_text(&asked.rctx.target));
            row
        },
        now,
    )?;
    Ok(Resolution::Value(value))
}

/// What item `item_id`'s token endpoint issued for `exchange` while the locks
/// were let go, kept: the access token held for the item, and a refresh token
/// the endpoint rotated to written to the item, in one transaction with the
/// `minted` row. Whether the item was written.
///
/// This is the item's business and not the grant's. The endpoint has spent
/// the refresh token it was sent whatever became of the grant meanwhile, so
/// the new one is written whether or not the grant still stands; whether the
/// access token goes anywhere is [`resolved`]'s to say, asked again. Only the
/// item itself can refuse: one that no longer says the exchange that was made
/// — its key, token URL, client or scopes edited meanwhile — is not the item
/// the token was minted for, and nothing is written over the edit or held. A
/// row that will not write holds and writes nothing either.
pub fn kept(
    ctx: Locked<'_>,
    cipher: &PayloadCipher,
    asked: &Resolving<'_>,
    item_id: &str,
    exchange: &Exchange,
    minted: Minted,
) -> Result<bool, Code> {
    let Locked {
        store,
        held,
        writer,
        now,
    } = ctx;
    let entry = unsealed(store, cipher, item_id)
        .filter(|entry| Exchange::of(entry).as_ref() == Some(exchange))
        .ok_or_else(|| {
            log::warn!("agents: item {item_id} changed while a token was minted for it");
            Code::GrantDenied
        })?;
    let rotated = minted
        .refresh_token
        .as_ref()
        .filter(|refresh| !exchange.spends(Some(refresh.as_str())));
    let written = rotated.is_some();
    let detail = format!(
        r#"{{"host":{},"rotated":{written}}}"#,
        serde_json::Value::from(exchange.host()),
    );
    let clients = clients_in(store);
    let row = draft(Event::Minted, &asked.client.key, &clients);
    // About the grant the token was asked under, as far as it is still held.
    let mut row = match held.find_mut(asked.grant_id) {
        Some(grant) => about(row, grant, Some(&detail)),
        None => Draft {
            grant_id: Some(asked.grant_id.to_string()),
            detail: Some(detail),
            ..row
        },
    };
    row.item_id = Some(item_id.to_string());
    row.mode = Some(Mode::Token);
    row.target = Some(resolve_target_text(&asked.rctx.target));
    let from = match rotated {
        Some(refresh) => {
            let stamp = chrono::DateTime::from_timestamp_millis(now)
                .unwrap_or_default()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let record = rotated_record(cipher, entry, refresh, &stamp).map_err(|e| {
                log::warn!("agents: the rotated refresh token could not be sealed: {e}");
                Code::TokenUnavailable
            })?;
            record_with(store, writer, row, now, |tx| tx.upsert(&record))?;
            exchange.rotated(refresh)
        }
        None => {
            record(store, writer, row, now)?;
            exchange.clone()
        }
    };
    let token = Held::new(minted.access_token, minted.expires_in_s, now, from);
    held.tokens.insert(item_id.to_string(), token);
    Ok(written)
}

/// A `token` ask whose items cannot all mint — no HTTPS token URL or no
/// client ID on one of them ([`Exchange::of`]) — refused before it goes up,
/// since a yes would serve nothing: on record as a `denied` row naming
/// `token`, a denial on the client's rate as every refusal is, and
/// `TokenNotSetUp`, which says what is missing. Whether an item can mint is
/// sealed with it, so this opens the candidates' payloads, as nothing else
/// before an ask does. Only a `token` ask is brought here.
pub fn refuse_unmintable(
    ctx: Locked<'_>,
    cipher: &PayloadCipher,
    client: &Client,
    asking: &Asking,
) -> Result<(), Code> {
    let Locked {
        store,
        held,
        writer,
        now,
    } = ctx;
    let mints = |candidate: &Candidate| {
        unsealed(store, cipher, &candidate.item.id)
            .is_some_and(|entry| Exchange::of(&entry).is_some())
    };
    if asking.candidates.iter().all(mints) {
        return Ok(());
    }
    deny_unasked(store, writer, client, asking, "token", now);
    held.rate(&client.key).record_denial(now);
    Err(Code::TokenNotSetUp)
}

/// What every release to a sidecar checks first, under the locks, and in
/// this order ([`resolved`]): the switches; the grant by id, active, in the
/// open lockbox the placeholder names, for the command it was given for, and
/// not another run's; the item and a field its kind has;
/// the mode of the grant's the place is served under, covering the item
/// there — and for `token`, a placeholder for the item's key, the one field
/// that mints. Then the item, unsealed. Every no is `GrantDenied`.
fn releasable(
    store: &SqliteStore,
    held: &mut AgentState,
    cipher: &PayloadCipher,
    asked: &Resolving<'_>,
    now: i64,
) -> Result<(CandidateItem, Entry, Mode), Code> {
    let Resolving {
        lockbox,
        grant_id,
        reference,
        rctx,
        ..
    } = asked;
    held.access_on().map_err(|_| Code::GrantDenied)?;
    let grant = held.find_mut(grant_id).ok_or(Code::GrantDenied)?;
    if !grant.is_active(now)
        || grant.lockbox_id != lockbox.id
        || !lockbox.is_named(store, &reference.lockbox)
        || !pin_holds(grant.pin.as_ref(), rctx.pin.as_ref())
        || !grant.admits_run(asked.run_id)
    {
        return Err(Code::GrantDenied);
    }
    let metas = store.list().map_err(|_| Code::GrantDenied)?;
    let meta = item_by_name(&metas, &reference.item).ok_or(Code::GrantDenied)?;
    if !reference.field.kinds().contains(&meta.kind.as_str()) {
        return Err(Code::GrantDenied);
    }
    let item = candidate_item(meta);
    let mode = grant
        .modes
        .iter()
        .copied()
        .find(|mode| rctx.target.served_under(*mode))
        .ok_or(Code::GrantDenied)?;
    if !grant.covers(&item, &rctx.target.probe(), mode, now)
        || (mode == Mode::Token && reference.field != Field::ApiKey)
    {
        return Err(Code::GrantDenied);
    }
    let entry = unsealed(store, cipher, &item.id).ok_or(Code::GrantDenied)?;
    Ok((item, entry, mode))
}

/// Item `id` of the open lockbox, unsealed; `None` when there is no such row
/// or it will not open.
fn unsealed(store: &SqliteStore, cipher: &PayloadCipher, id: &str) -> Option<Entry> {
    let record = store.get(id).ok().flatten()?;
    cipher.unseal(&record.id, &record.payload).ok()
}

/// What the answer comes to: the candidate the user picked and for how long,
/// or the reason the `denied` row names.
pub fn outcome<'c>(
    verdict: &Verdict,
    candidates: &'c [Candidate],
) -> Result<(&'c Candidate, Lasting), &'static str> {
    match verdict {
        Verdict::Answered(Some(answer)) => {
            let picked = candidates
                .iter()
                .find(|c| c.item.id == answer.item_id)
                .ok_or("item")?;
            Ok((picked, answer.lasting()?))
        }
        Verdict::Answered(None) => Err("user"),
        Verdict::Unanswered => Err("timeout"),
        Verdict::Withdrawn => Err("withdrawn"),
    }
}

/// The items `selector` names among the open vault's rows, from the list's
/// metadata alone — kind, tags, title and username are plaintext columns;
/// no payload is opened to decide a grant.
pub fn candidates_in(store: &SqliteStore, selector: &ItemSelector) -> Vec<Candidate> {
    let metas = match store.list() {
        Ok(metas) => metas,
        Err(e) => {
            log::warn!("browser host: could not list the vault: {e}");
            return Vec::new();
        }
    };
    metas
        .into_iter()
        .filter_map(|meta| candidate_of(meta, selector))
        .collect()
}

/// The lockbox's logins for the site at `origin`, as an agent's request names
/// them: the rows one of whose websites' plaintext hosts is the origin's host
/// or a parent of it ([`host::row_may_match`], the same first pass a fill
/// makes), then what `selector` keeps of those. The columns only narrow, and
/// carry no rules: what is served under the grant is still decided by the
/// sealed websites and their rules at fill time (`lockbox::logins_in`), so a
/// login offered here for a website it is never filled on is never served
/// there. An origin with no host names nothing.
fn site_candidates_in(
    store: &SqliteStore,
    origin: &str,
    selector: &ItemSelector,
) -> Vec<Candidate> {
    let Some(host) = actions::site_host(origin) else {
        return Vec::new();
    };
    let metas = match store.list() {
        Ok(metas) => metas,
        Err(e) => {
            log::warn!("browser host: could not list the vault: {e}");
            return Vec::new();
        }
    };
    metas
        .into_iter()
        .filter(|meta| {
            meta.kind == "login"
                && host::row_may_match(&host, meta.url_hosts.as_deref(), &meta.url_host)
        })
        .filter_map(|meta| candidate_of(meta, selector))
        .collect()
}

/// The items a secret request names, among the kinds that have a field a
/// sidecar could be served (`reference::fields_for`): a note or an identity
/// is never a candidate, whatever the selector says. Ids may be written as
/// the slug of the item's title, the way a placeholder writes them
/// ([`item_by_name`]); the candidates carry the ids, so the grant does too.
/// `None` when a name among `Ids` picks out nothing servable: the command
/// needs every item it named, so a request for something that is not there
/// is not answered with the rest.
fn secret_candidates_in(store: &SqliteStore, selector: &ItemSelector) -> Option<Vec<Candidate>> {
    let metas = match store.list() {
        Ok(metas) => metas,
        Err(e) => {
            log::warn!("browser host: could not list the vault: {e}");
            return None;
        }
    };
    let servable = |meta: &EntryMeta| !reference::fields_for(&meta.kind).is_empty();
    let by_id = match selector {
        ItemSelector::Ids(names) => ItemSelector::Ids(
            names
                .iter()
                .map(|name| {
                    item_by_name(&metas, name)
                        .filter(|meta| servable(meta))
                        .map(|meta| meta.id.clone())
                })
                .collect::<Option<Vec<String>>>()?,
        ),
        other => other.clone(),
    };
    Some(
        metas
            .into_iter()
            .filter(servable)
            .filter_map(|meta| candidate_of(meta, &by_id))
            .collect(),
    )
}

/// `meta` as a selector sees it: id, kind and tags, nothing sealed.
fn candidate_item(meta: &EntryMeta) -> CandidateItem {
    CandidateItem {
        id: meta.id.clone(),
        kind: meta.kind.clone(),
        tags: serde_json::from_str(&meta.tags).unwrap_or_default(),
    }
}

/// `meta` as a candidate, if `selector` admits it.
fn candidate_of(meta: EntryMeta, selector: &ItemSelector) -> Option<Candidate> {
    let item = candidate_item(&meta);
    selector.admits(&item).then(|| Candidate {
        visible: VisibleItem {
            id: meta.id,
            title: meta.title,
            username: meta.username.filter(|u| !u.is_empty()),
        },
        item,
    })
}

fn admitted(candidates: &[Candidate], selector: &ItemSelector) -> Vec<VisibleItem> {
    candidates
        .iter()
        .filter(|c| selector.admits(&c.item))
        .map(|c| c.visible.clone())
        .collect()
}

pub fn reply_for(grant: &Grant, items: Vec<VisibleItem>) -> GrantReply {
    GrantReply {
        grant_id: grant.id.clone(),
        state: grant.state,
        expires_at_ms: Some(grant.expires_at_ms),
        retry_after_ms: None,
        uses: grant.uses,
        items,
    }
}

/// The items `client` may ask for by name, in `lockbox`: what its own live
/// rules admit — the ones that name its key, never the baseline, which names
/// every client and would make the whole lockbox visible to anyone let in —
/// and what its own active grants admit. From the list's metadata alone, like
/// every other decision about a grant: no payload is opened to say what
/// exists.
pub fn visible_in(
    store: &SqliteStore,
    held: &AgentState,
    client: &Client,
    lockbox: &str,
    now: i64,
) -> Result<Vec<VisibleRef>, Code> {
    // The switches gate the names as they gate the uses: an agent let in
    // before the Agents switch, or the lockbox's access, went off learns
    // nothing more from its standing rules than it could use.
    visible_access(held)?;
    let rules = live_rules(store, now);
    let selectors: Vec<&ItemSelector> = rules
        .iter()
        .filter(|rule| matches!(&rule.agents, AgentSelector::Ids(ids) if ids.contains(&client.key)))
        .map(|rule| &rule.items)
        .chain(
            held.grants
                .iter()
                .filter(|g| g.client_key == client.key && g.is_active(now))
                .map(|g| &g.items),
        )
        .collect();
    if selectors.is_empty() {
        return Ok(Vec::new());
    }
    let metas = match store.list() {
        Ok(metas) => metas,
        Err(e) => {
            log::warn!("browser host: could not list the vault: {e}");
            return Err(Code::DatabaseNotOpened);
        }
    };
    Ok(metas
        .into_iter()
        .filter(|meta| {
            let item = candidate_item(meta);
            selectors.iter().any(|selector| selector.admits(&item))
        })
        .map(|meta| VisibleRef {
            reference: format!("rowel://{lockbox}/{}", meta.id),
            title: meta.title,
            fields: reference::fields_for(&meta.kind)
                .iter()
                .map(|f| f.to_string())
                .collect(),
            kind: meta.kind,
        })
        .collect())
}

/// The switches as `visible_items` answers them: the lockbox's off is a
/// refusal, the app's off is `AgentsDisabled`, as at a request.
pub fn visible_access(held: &AgentState) -> Result<(), Code> {
    match held.access_on() {
        Ok(()) => {}
        Err("lockbox") => return Err(Code::GrantDenied),
        Err(_) => return Err(Code::AgentsDisabled),
    }
    Ok(())
}
