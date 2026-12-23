//! Enrolling a sidecar: the one kind of client a host lets in by itself
//! (`Host::enrol`), since it is the one a value is resolved for and no dialog
//! can tell the command line tool from a program that says it is one.
//!
//! [`enrol_client`] is the write every host makes. Which key it enrols is
//! the host's to know: a headless broker's operator lists them; the app
//! enrols the key of the tool it carries ([`Carried`]), as that tool says it
//! when the app runs it.

use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::audit::{draft, note};
use super::host::{AgentHost, Change};
use super::now_ms;
use crate::actions::{Client, ClientKind, SIDECAR_NAME};
use crate::audit::Event;
use crate::lockbox::{clients_in, write_clients};
use crate::protocol::Code;

/// What a host enrols as a sidecar ([`enrol_client`]).
pub struct Enrolment<'a> {
    /// The key the sidecar proves: the host's to say, never the asker's.
    pub key: &'a str,
    /// The name and platform a record made for it goes by.
    pub name: &'a str,
    pub platform: Option<&'a str>,
    /// The record to enrol when none goes by `key` yet, by its key: the
    /// sidecar's own from before its key was replaced, which keeps the rules
    /// that name it. Taken only when it is a sidecar's.
    pub onto: Option<&'a str>,
    /// The host has one sidecar: with no record of `key` and none to enrol
    /// onto, the one already enrolled is given the key, not joined by a
    /// second — and whichever record is enrolled, any other stops being one.
    pub sole: bool,
}

/// `Host::enrol`'s write: the record of the sidecar holding `enrolment.key`,
/// enrolled in the open lockbox with nobody asked. Only in the session
/// `epoch` names, and only while both switches are on, which is the consent
/// there is for it. The record that already answers to the key is the one
/// enrolled, kept with its name and the rules that name it; never an
/// extension's, which would shut the browser out, nor one the key only
/// names while it proves another. Otherwise the record
/// [`Enrolment::onto`] names, then the sole sidecar's, then a new one. On
/// the log, unless the record was already as asked. Every refusal is
/// `AssociationFailed`, with nothing written.
pub fn enrol_client<H: AgentHost>(
    host: &H,
    epoch: H::Epoch,
    enrolment: &Enrolment<'_>,
) -> std::result::Result<Client, Code> {
    let Enrolment {
        key,
        name,
        platform,
        onto,
        sole,
    } = *enrolment;
    let writer = host.writer_id();
    let now = now_ms();
    let (client, changed) = host.with_session(|current, store| {
        let store = store
            .filter(|_| current == epoch)
            .ok_or(Code::AssociationFailed)?;
        {
            let mut held = host.agents();
            host.initialise(&mut held);
            held.access_on().map_err(|_| Code::AssociationFailed)?;
        }
        let mut clients = clients_in(store);
        let sidecar = |c: &Client| c.kind == ClientKind::Sidecar;
        let at = match clients.iter().position(|c| c.goes_by(key)) {
            // An extension's, or one that is only named by the key and
            // proves another: neither is this sidecar's to take.
            Some(at)
                if clients[at].kind == ClientKind::Extension
                    || !clients[at].answers_to(key, true) =>
            {
                return Err(Code::AssociationFailed)
            }
            Some(at) => Some(at),
            None => onto
                .and_then(|onto| clients.iter().position(|c| c.key == onto && sidecar(c)))
                .or_else(|| {
                    sole.then(|| clients.iter().position(Client::resolves))
                        .flatten()
                }),
        };
        let at = at.unwrap_or_else(|| {
            clients.push(Client {
                name: name.to_string(),
                key: key.to_string(),
                auth_key: None,
                kind: ClientKind::Sidecar,
                platform: platform.map(String::from),
                created_at_ms: now,
                last_seen_at_ms: Some(now),
                agent_id: None,
                driven_by_agent: false,
                enrolled: false,
            });
            clients.len() - 1
        });
        // The host's one sidecar is this record and no other: one enrolled
        // before under a key the tool no longer holds is a sidecar no more.
        let stale = sole
            && clients
                .iter()
                .enumerate()
                .any(|(i, other)| i != at && other.enrolled);
        let record = &clients[at];
        if !stale && record.resolves() && record.auth_key.as_deref() == Some(key) {
            return Ok((record.clone(), false));
        }
        if sole {
            for (i, other) in clients.iter_mut().enumerate() {
                other.enrolled &= i == at;
            }
        }
        let record = &mut clients[at];
        record.kind = ClientKind::Sidecar;
        record.enrolled = true;
        record.auth_key = Some(key.to_string());
        let client = record.clone();
        write_clients(store, &clients).map_err(|e| {
            log::warn!("browser host: could not enrol the sidecar: {e}");
            Code::AssociationFailed
        })?;
        let mut row = draft(Event::Associated, &client.key, &clients);
        row.detail = Some(json!({ "enrolled": super::audit::key_fingerprint(key) }).to_string());
        note(store, &writer, row, now);
        Ok((client, true))
    })?;
    if changed {
        host.changed(Change::Clients);
    }
    Ok(client)
}

/// What the command line tool says of its sidecar key when the host that
/// carries it asks (`rowel-cli sidecar-key`): public halves, which let
/// nobody in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolKey {
    /// The key the tool held when it was asked, if it held one. Whoever
    /// proves this key is a program that reads the tool's record.
    pub found: Option<String>,
    /// The key it holds now: `found`, when that is the key the host said it
    /// expects, and otherwise one the tool minted in its place.
    pub key: String,
}

/// A host that carries its own command line tool, and enrols that tool's
/// key as its one sidecar.
///
/// The host never enrols a key it is shown or merely finds in the tool's
/// record, which other programs of the user's can write: it runs the tool
/// from its own bundle and enrols the key the tool minted there, or kept
/// because it is the one the host already had from it. What it had is the
/// key it last got from the tool in this process, and failing that the key
/// the open lockbox's sidecar is enrolled under.
#[derive(Default)]
pub struct Carried {
    /// One enrolment at a time: two would each have the tool replace the
    /// key the other is about to enrol.
    one: Mutex<()>,
    /// The key the tool last said it holds.
    key: Mutex<Option<String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Carried {
    pub const fn new() -> Self {
        Self {
            one: Mutex::new(()),
            key: Mutex::new(None),
        }
    }

    /// `Host::enrol` for the client that proved `asker` and answers to the
    /// record `asked`: the tool's key, enrolled in the session `epoch`
    /// names. `tool` runs the tool, telling it the key the host expects, and
    /// is not run while a switch is off: it may replace the tool's key, and
    /// would for nothing. The asker's own record is the one enrolled when
    /// the asker proved the key the tool held — it is the tool — and that
    /// record is a sidecar's, so the rules that name it stay its own; the
    /// key enrolled is still the tool's new one, never the asker's.
    pub fn enrol<H: AgentHost>(
        &self,
        host: &H,
        epoch: H::Epoch,
        asker: &str,
        asked: Option<&Client>,
        tool: impl FnOnce(Option<&str>) -> Option<ToolKey>,
    ) -> std::result::Result<Client, Code> {
        let _one = lock(&self.one);
        let enrolled = host.with_session(|current, store| {
            let store = store
                .filter(|_| current == epoch)
                .ok_or(Code::AssociationFailed)?;
            let mut held = host.agents();
            host.initialise(&mut held);
            held.access_on().map_err(|_| Code::AssociationFailed)?;
            let sidecar = clients_in(store).into_iter().find(Client::resolves);
            Ok::<_, Code>(sidecar.and_then(|client| client.auth_key))
        })?;
        let expected = lock(&self.key).clone().or(enrolled);
        let tool = tool(expected.as_deref())
            .filter(|tool| crate::proof::is_key(&tool.key))
            .ok_or(Code::AssociationFailed)?;
        *lock(&self.key) = Some(tool.key.clone());
        let onto = asked
            .filter(|_| tool.found.as_deref() == Some(asker))
            .map(|record| record.key.as_str());
        let enrolment = Enrolment {
            key: &tool.key,
            name: SIDECAR_NAME,
            platform: Some("cli"),
            onto,
            sole: true,
        };
        enrol_client(host, epoch, &enrolment)
    }
}
