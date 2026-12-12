//! The SSH agent: OpenSSH's agent protocol over a socket of the app's, the
//! open lockbox's `ssh` items for keys, and a grant for every signature.
//!
//! It offers the keys an `ssh` item holds (`keys`) and signs with one only
//! once the grant engine says yes (`agents::host::request_grant`): the
//! requester is one client built in ([`client`]), the mode is `sign`, the
//! target is what the signature is for, read out of the data (`purpose`) —
//! a sign-in to a host the connection proved it talks to, a namespace, or
//! unverified — and the item is the key's. So the dialog, "for N days", the
//! rules and grants Settings lists and the rows the log keeps are the ones
//! every other grant has, and a signature is all that ever leaves: the key
//! stays sealed in the lockbox and opened in this process only.
//!
//! Keys come from the open lockbox and no other (`with_vault(None, …)` and
//! [`SshHost::open_lockbox`] are the one place that says so). A sealed vault
//! answers as an agent with no keys.

#[cfg(test)]
mod fixtures;
mod hosts;
mod keys;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod peer;
mod purpose;
mod wire;

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use signature::Signer;
use ssh_key::PublicKey;

use crate::actions::{Client, ClientKind};
use crate::agents::host::{self, AgentHost, BUSY_RETRY_MS};
use crate::grant::{GrantRequest, ItemSelector, Mode, State, Target};
use crate::policy::defaults;

pub use hosts::host_name;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use hosts::user_known_hosts;
use keys::{sealed_in, Opened, Sealed};
use purpose::{purpose, Bindings};
use wire::Request;

/// The SSH agent's client key: no lockbox lists it, and no client may be let
/// in under it (`actions`, `associate`). The grant engine knows it by this
/// key (`agents::engine::clients_for`).
pub const CLIENT_KEY: &str = "builtin:ssh-agent";

/// What the dialog, Settings and the log call the SSH agent's client.
pub const CLIENT_NAME: &str = "SSH on this computer";

/// How long a signature waits for the dialog while another ask holds it.
const BUSY_WAIT: Duration = Duration::from_secs(60);

/// The SSH agent's client, named for the process that asked (`peer`) when
/// one is known: `SSH on this computer (ssh from git)`.
pub fn client(process: Option<&str>) -> Client {
    Client {
        name: match process {
            Some(process) => format!("{CLIENT_NAME} ({process})"),
            None => CLIENT_NAME.to_string(),
        },
        key: CLIENT_KEY.to_string(),
        kind: ClientKind::Agent,
        platform: None,
        created_at_ms: 0,
        last_seen_at_ms: None,
        agent_id: None,
        driven_by_agent: false,
    }
}

/// What the SSH agent needs of its host beyond the grant engine's.
pub trait SshHost: AgentHost {
    /// Whether the SSH agent's switch is on: checked before every message,
    /// and a connection ends at the first one that finds it off.
    fn ssh_enabled(&self) -> bool;

    /// The open lockbox's id, for the grant; read before any lock is taken,
    /// as before any other request of the host's.
    fn open_lockbox(&self) -> String;

    /// The user's `known_hosts`, as text, to name a host by
    /// ([`host_name`]).
    fn known_hosts(&self) -> String;
}

/// Serve one connection until the client hangs up, sends what no agent
/// takes, or finds the switch off. `client` is [`client`], named for the
/// process at the other end.
pub fn serve<H: SshHost>(host: &H, mut stream: impl Read + Write, client: &Client) {
    let mut bindings = Bindings::default();
    while let Ok(Some(body)) = wire::read_message(&mut stream) {
        if !host.ssh_enabled() {
            return;
        }
        let reply = answer(host, client, &mut bindings, &body);
        if wire::write_message(&mut stream, &reply).is_err() {
            return;
        }
    }
}

/// The reply to one message.
fn answer<H: SshHost>(host: &H, client: &Client, bindings: &mut Bindings, body: &[u8]) -> Vec<u8> {
    match wire::parse(body) {
        Request::Identities => identities(host),
        Request::Sign { key, data } => {
            sign(host, client, bindings, &key, &data).unwrap_or_else(wire::failure)
        }
        Request::SessionBind {
            host_key,
            session_id,
            signature,
            forwarding,
        } => match bindings.bind(&host_key, &session_id, &signature, forwarding) {
            true => wire::success(),
            false => wire::failure(),
        },
        Request::Other => wire::failure(),
    }
}

/// The keys on offer, each named by its item's title: none while sealed.
fn identities<H: SshHost>(host: &H) -> Vec<u8> {
    let offered: Vec<(Vec<u8>, String)> = sealed(host)
        .into_iter()
        .filter_map(Sealed::open)
        .filter_map(|opened| Some((opened.public_blob()?, opened.title)))
        .collect();
    wire::identities(
        offered
            .iter()
            .map(|(blob, title)| (blob.as_slice(), title.as_str())),
    )
}

/// `data` signed with the key whose public blob is `key`, once the grant
/// engine says yes. `None` — `SSH_AGENT_FAILURE` — for a connection bound
/// for forwarding, a key the agent does not offer, a no, a dialog nobody
/// answered, and a vault sealed meanwhile. The key is opened before anyone
/// is asked, so a key that does not open asks nobody anything.
fn sign<H: SshHost>(
    host: &H,
    client: &Client,
    bindings: &Bindings,
    key: &[u8],
    data: &[u8],
) -> Option<Vec<u8>> {
    if bindings.forwarding() {
        return None;
    }
    let public = PublicKey::from_bytes(key).ok()?;
    let opened = sealed(host)
        .into_iter()
        .find(|sealed| sealed.public_blob().as_deref() == Some(key))?
        .open()?;
    let known_hosts = host.known_hosts();
    let target = purpose(data, &public, bindings, |host_key| {
        host_name(&known_hosts, host_key)
    });
    let request = GrantRequest {
        client_key: CLIENT_KEY.to_string(),
        agent_id: None,
        acting_for: None,
        items: ItemSelector::Ids(vec![opened.item_id.clone()]),
        targets: vec![Target::Ssh(target)],
        modes: vec![Mode::Sign],
        run_id: None,
        reason: None,
    };
    if !granted(host, client, request) {
        return None;
    }
    signed(&opened, data)
}

/// Whether the grant engine lets `request` through: a grant this client
/// holds for it, a rule, or the person's yes. An ask another holds the
/// dialog for is asked again shortly, for up to [`BUSY_WAIT`].
fn granted<H: SshHost>(host: &H, client: &Client, request: GrantRequest) -> bool {
    let rule = defaults::ssh_signing(CLIENT_KEY);
    let until = Instant::now() + BUSY_WAIT;
    loop {
        let lockbox = host.open_lockbox();
        match host::request_grant(
            host,
            &lockbox,
            std::slice::from_ref(&rule),
            client,
            request.clone(),
        ) {
            Ok(reply) if matches!(reply.state, State::Active | State::Spent) => return true,
            Ok(reply) if reply.state == State::Pending && Instant::now() < until => {
                let wait = reply.retry_after_ms.unwrap_or(BUSY_RETRY_MS);
                std::thread::sleep(Duration::from_millis(wait));
                if !host.ssh_enabled() {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn signed(opened: &Opened, data: &[u8]) -> Option<Vec<u8>> {
    let signature = opened.key.try_sign(data).ok()?;
    wire::sign_response(&signature)
}

/// The open lockbox's `ssh` items as they were sealed: none while sealed.
fn sealed<H: SshHost>(host: &H) -> Vec<Sealed> {
    host.with_vault(None, |vault| match vault {
        Ok((store, cipher)) => sealed_in(store, cipher),
        Err(_) => Vec::new(),
    })
}

#[cfg(test)]
mod tests;
