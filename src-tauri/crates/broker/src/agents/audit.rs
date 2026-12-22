//! What goes on a row about an agent, and the words Settings and the log
//! share for a target, a client and a mode. Nothing secret goes in a row: the
//! target is reduced to scheme, host and path — no query, fragment or user
//! name — before it is written.

use rowel_core::store::{Result as StoreResult, SqliteStore, StoreTx};

use crate::actions::{clamp, Client, ClientKind};
use crate::audit::{ActorKind, Draft, Event, Writer};
use crate::grant::{Grant, ItemSelector, Mode, Pin, ResolveTarget, SshUse, Target};
use crate::policy::{AgentSelector, Rule};
use crate::protocol::Code;

/// A row about what client `key` did, as the kind of client the lockbox's
/// record says it is. A key the lockbox never named — a stale association —
/// is written as an extension, the one kind there was before there were
/// kinds, and the only kind that reaches the host without a record.
pub fn draft(event: Event, key: &str, clients: &[Client]) -> Draft {
    let client = client_of(clients, key);
    let kind = client.as_ref().map_or(ClientKind::Extension, |c| c.kind);
    let mut draft = Draft::new(actor_kind(kind), event);
    draft.actor_id = Some(key.to_string());
    draft.actor_name = Some(client.map_or_else(|| key_fingerprint(key), |c| c.name));
    draft
}

/// The client holding `key` among `clients`, or else the SSH agent's
/// (`ssh::client`), which no lockbox lists.
fn client_of(clients: &[Client], key: &str) -> Option<Client> {
    clients
        .iter()
        .find(|c| c.key == key)
        .cloned()
        .or_else(|| (key == crate::ssh::CLIENT_KEY).then(crate::ssh::client))
}

/// The log's word for a client of `kind`.
pub fn actor_kind(kind: ClientKind) -> ActorKind {
    match kind {
        ClientKind::Extension => ActorKind::Extension,
        ClientKind::Agent => ActorKind::Agent,
        ClientKind::Sidecar => ActorKind::Sidecar,
    }
}

/// `draft`, about `grant`: its id, the item when it names one, its first
/// target reduced to what the log may hold ([`audit_target_of`]) with what a
/// command is pinned to, the mode,
/// the gate and who passed it, and the agent's own words for what it is
/// doing (`run_id`, `acting_for`).
pub fn about(mut draft: Draft, grant: &Grant, detail: Option<&str>) -> Draft {
    draft.grant_id = Some(grant.id.clone());
    draft.run_id = grant.run_id.clone();
    draft.acting_for = grant.acting_for.clone();
    draft.item_id = single_id(&grant.items);
    draft.target = grant
        .targets
        .first()
        .map(|target| with_pin(audit_target_of(target), grant.pin.as_ref()));
    draft.mode = Some(first_mode(&grant.modes));
    draft.approval = Some(grant.approval);
    draft.approver = grant.approver.clone();
    draft.detail = detail.map(str::to_string);
    draft
}

/// Chain `draft` onto the lockbox's log as the row a release stands on: a
/// grant going active, a use — a login, a code, a value, an assertion — or
/// a standing rule, which is a release to come. The log fails closed: a row
/// that will not write is `AuditUnavailable`, and the caller releases
/// nothing, so there is no use the log does not hold. A release is written
/// `record(…)?;` and then made, in the same section as its decision.
pub fn record(store: &SqliteStore, writer_id: &str, draft: Draft, now_ms: i64) -> Result<(), Code> {
    Writer::new(writer_id, store)
        .record(draft, now_ms)
        .map(drop)
        .map_err(|e| {
            log::warn!("agents: could not write the audit row, so nothing is released: {e}");
            Code::AuditUnavailable
        })
}

/// [`record`], for a release that writes the store too — a passkey saved, a
/// standing rule — in one transaction with its row
/// (`SqliteStore::commit_with_audit`): both commit or neither does, so the
/// vault never keeps what the log does not hold. Either half failing is
/// `AuditUnavailable`, since either way the row is not in, and nothing of
/// `write` is left behind.
pub fn record_with<T>(
    store: &SqliteStore,
    writer_id: &str,
    draft: Draft,
    now_ms: i64,
    write: impl FnOnce(&StoreTx<'_>) -> StoreResult<T>,
) -> Result<T, Code> {
    Writer::new(writer_id, store)
        .chain(draft, now_ms)
        .map_err(|e| e.to_string())
        .and_then(|row| {
            store
                .commit_with_audit(&row, write)
                .map_err(|e| e.to_string())
        })
        .map_err(|e| {
            log::warn!("agents: could not write the audit row, so nothing is released: {e}");
            Code::AuditUnavailable
        })
}

/// Chain `draft` onto the lockbox's log as a row about something that
/// releases nothing: a refusal, an end, a client let in or forgotten, an ask
/// put up. A row that will not write is logged, and what it describes still
/// happens — failing closed means never releasing without a row, not
/// refusing to end what is live. A releasing event goes through [`record`].
pub fn note(store: &SqliteStore, writer_id: &str, draft: Draft, now_ms: i64) {
    debug_assert!(
        !releases(draft.event),
        "a {} row goes through `record`",
        draft.event.as_str()
    );
    if let Err(e) = Writer::new(writer_id, store).record(draft, now_ms) {
        log::warn!("agents: could not write the audit row: {e}");
    }
}

/// Whether a row of `event` is one a release stands on ([`record`]).
fn releases(event: Event) -> bool {
    matches!(
        event,
        Event::Granted | Event::Used | Event::Minted | Event::RuleAdded | Event::KeyUnwrapped
    )
}

/// A URL as the log may hold it: scheme, host and path, never the query or
/// the fragment, which is where a page puts tokens and the like, nor the
/// `user:password@` before the host. The user name is found the way a client
/// reads the URL (`url::Url`) when it reads as one with a host, and is
/// otherwise whatever comes before the last `@` of the authority — the text
/// after the scheme and any slashes that lead it, up to the next `/` or `\`
/// — so `host/path` text with no scheme and a scheme-relative `//host/path`
/// are reduced too. A URL with no user name is kept as written, less its
/// query.
pub fn audit_target(url: &str) -> String {
    let url = url.split(['?', '#']).next().unwrap_or_default();
    match url::Url::parse(url) {
        Ok(mut parsed) if parsed.has_host() => {
            if parsed.username().is_empty() && parsed.password().is_none() {
                return url.to_string();
            }
            // Neither fails on a URL with a host.
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.into()
        }
        _ => {
            let scheme = match url.find("://") {
                Some(at) if !url[..at].contains(['/', '\\']) => at + 1,
                _ => 0,
            };
            let slashes = url[scheme..]
                .bytes()
                .take_while(|b| matches!(b, b'/' | b'\\'))
                .count();
            let (scheme, rest) = url.split_at(scheme + slashes);
            let (authority, path) = rest.split_at(rest.find(['/', '\\']).unwrap_or(rest.len()));
            let host = authority
                .rsplit_once('@')
                .map_or(authority, |(_, host)| host);
            format!("{scheme}{host}{path}")
        }
    }
}

/// The origin of the page a request named — scheme, host and port — which is
/// what a standing rule is written for and what the dialog shows: a rule is
/// about a site, not about the page's path, and never about its query
/// string. A URL that will not parse keeps what the log would keep.
pub fn site_origin(url: &str) -> String {
    match url::Url::parse(url).map(|u| u.origin()) {
        Ok(origin @ url::Origin::Tuple(..)) => origin.ascii_serialization(),
        _ => audit_target(url),
    }
}

/// What to call a client: the name the user gave it, or the SSH agent's own
/// name, or — for a key the open lockbox never let in, which a stale
/// association can be — its two ends, as Settings shows a key.
pub fn client_label(clients: &[Client], key: &str) -> String {
    client_of(clients, key).map_or_else(|| key_fingerprint(key), |c| c.name)
}

fn key_fingerprint(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 12 {
        return key.to_string();
    }
    let head: String = chars[..8].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

/// A target as the log may hold it: an origin cut to scheme, host and path
/// ([`audit_target`]); an HTTP pattern as `host/path`, cut the same way —
/// a client may write a query into the path or a user name into the host —
/// the methods being the row's own business; a command line whole
/// ([`clamped_line`]); an SSH use as Settings shows it, clamped the same way.
pub fn audit_target_of(target: &Target) -> String {
    match target {
        Target::Origin(origin) => audit_target(origin),
        Target::Http { host, path, .. } => audit_target(&host_path(host, path)),
        Target::Command(line) => clamped_line(line),
        Target::Ssh { .. } => clamped_line(&target_text(target)),
    }
}

/// A target as Settings shows it: an origin as written; an HTTP pattern as
/// `host/path`, led by the methods it names (`GET, POST api.stripe.com/v1/*`)
/// when it names any; a command line as written; an SSH sign-in as
/// `user@host` with the fingerprint of the host's key after the name it was
/// given — the key is what the rule is for — a namespace as `namespace git`,
/// and a signature nothing named as `unverified`.
pub fn target_text(target: &Target) -> String {
    match target {
        Target::Origin(origin) => origin.clone(),
        Target::Http {
            host,
            path,
            methods,
        } if methods.is_empty() => host_path(host, path),
        Target::Http {
            host,
            path,
            methods,
        } => format!("{} {}", methods.join(", "), host_path(host, path)),
        Target::Command(line) => line.clone(),
        Target::Ssh { purpose, .. } => match purpose {
            SshUse::Login {
                user,
                host,
                host_key,
            } if host == host_key => format!("{user}@{host}"),
            SshUse::Login {
                user,
                host,
                host_key,
            } => format!("{user}@{host} ({host_key})"),
            SshUse::Namespace(namespace) => format!("namespace {namespace}"),
            SshUse::Unverified => "unverified".into(),
        },
    }
}

/// A command line in words, and after it the program it runs and the folder
/// it runs in, when it is pinned to them: `sh deploy.sh (/bin/sh in
/// /work/shop)`. Each is clamped as a line is, since a request refused for
/// them is written too.
pub fn with_pin(line: String, pin: Option<&Pin>) -> String {
    match pin {
        Some(pin) => format!(
            "{line} ({} in {})",
            clamped_line(&pin.program),
            clamped_line(&pin.cwd)
        ),
        None => line,
    }
}

/// Where a sidecar used a value, as the log holds it: `host/path` of the
/// one request, never its query — a sidecar's path could carry one — nor a
/// user name before the host ([`audit_target`]), or the one command line,
/// clamped. Whether it went in a header or the body is the row's mode.
pub fn resolve_target_text(target: &ResolveTarget) -> String {
    match target {
        ResolveTarget::Http { host, path, .. } | ResolveTarget::Body { host, path, .. } => {
            audit_target(&host_path(host, path))
        }
        ResolveTarget::Command(line) => clamped_line(line),
    }
}

/// `api.stripe.com/v1/balance`: no scheme, since the proxy reaches a header
/// target on any other machine over TLS only (plain HTTP is for a host on
/// this machine, `localhost` or a loopback address), and one slash between
/// host and path however the path was written. As written: a row takes it
/// through [`audit_target`].
fn host_path(host: &str, path: &str) -> String {
    format!("{host}/{}", path.trim_start_matches('/'))
}

/// A command line as a row holds it: whole, up to the most a request may
/// name (`grant::MAX_TARGET_CHARS`), so the row holds every line a dialog
/// showed as the dialog showed it. A longer one — a request refused for its
/// length, a rule stored before there was a bound — is cut there and ends
/// in `…`, so a cut line never reads as a whole one.
fn clamped_line(line: &str) -> String {
    let mut clamped = line.to_string();
    clamp(&mut clamped, MAX_LINE_CHARS);
    if clamped.len() < line.len() {
        clamped.push('…');
    }
    clamped
}

const MAX_LINE_CHARS: usize = crate::grant::MAX_TARGET_CHARS;

/// The origin among `targets`, when there is one: the site a fill grant is
/// for, which is what the extensions are told to sign out of.
pub fn origin_of(targets: &[Target]) -> Option<&str> {
    targets.iter().find_map(|t| match t {
        Target::Origin(origin) => Some(origin.as_str()),
        _ => None,
    })
}

/// The one item a selector names, when it names exactly one.
pub fn single_id(selector: &ItemSelector) -> Option<String> {
    match selector {
        ItemSelector::Ids(ids) if ids.len() == 1 => ids.first().cloned(),
        _ => None,
    }
}

/// A grant's or a rule's first mode, which is what a row says it is for. A
/// grant has at least one; one stored without any reads as a fill, the mode
/// there was before there were others.
pub(super) fn first_mode(modes: &[Mode]) -> Mode {
    modes.first().copied().unwrap_or(Mode::Fill)
}

/// The client a rule of the user's names, when it names one by key.
pub(super) fn rule_client(rule: &Rule) -> Option<String> {
    match &rule.agents {
        AgentSelector::Ids(ids) => ids.first().cloned(),
        _ => None,
    }
}
