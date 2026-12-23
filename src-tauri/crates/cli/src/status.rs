//! `rowel-cli status`: the facts a person wants before pointing an agent at
//! Rowel, one per line — is the app there, is the vault open, where this
//! machine's keys live — each agent platform's that exists, the ones this
//! tool knows by name looked for outright and any other by the file its
//! record leaves, the one every agent shared before if nobody has taken it
//! over, and the sidecar's —
//! whether they exist and whether the app knows them. Nothing here lets a
//! client in or makes one: a key that is not yet let in is reported, not
//! associated, and the shared one is not adopted or changed (reading any
//! other record from an earlier release does bring it up to date: into the
//! secure store, with a key pair, which a lockbox that knows the old key is
//! then bound to).

use rowel_broker::client::{Peer, PeerError};
use rowel_broker::protocol::Code;

use crate::agent::{label, test_associate, KNOWN_PLATFORMS};
use crate::keys::{self, ClientKey, Keys, Role};
use crate::{transport, CLIENT_ID};

/// Print the report. Exit 0 when the broker is reachable, 1 when it is not.
pub fn run() -> i32 {
    // The first line names what was tried: the app on this machine, or the
    // broker `ROWEL_BROKER` points at and where. A variable that is not a
    // broker URL is the reason `connect` gives below, under the broker's name.
    let (what, at) = match transport::broker() {
        Ok(Some(broker)) => ("broker:", format!(" at {broker}")),
        Ok(None) => ("app:", String::new()),
        Err(_) => ("broker:", String::new()),
    };
    let mut peer = match transport::connect()
        .map_err(PeerError::from)
        .and_then(|socket| Peer::connect(socket, CLIENT_ID))
    {
        Ok(peer) => {
            println!("{what:<13} reachable{at} (protocol {})", peer.version());
            Some(peer)
        }
        Err(error) => {
            println!("{what:<13} not reachable{at} ({error})");
            if let Some(hint) = transport::app_hint() {
                println!("{:<13} {hint}", "");
            }
            None
        }
    };

    // The hash is refused in the clear while the vault is locked, before
    // anything is unsealed, so the refusal is the answer.
    let unreachable = format!("unknown ({} not reachable)", what.trim_end_matches(':'));
    let (vault, open) = match peer.as_mut() {
        None => (unreachable.clone(), None),
        Some(peer) => match peer.call("get-databasehash", serde_json::json!({})) {
            Ok(_) => ("open".to_string(), Some(true)),
            Err(PeerError::Refused(refused)) if refused.code == Some(Code::DatabaseNotOpened) => {
                ("locked".to_string(), Some(false))
            }
            Err(error) => (format!("unknown ({error})"), Some(false)),
        },
    };
    println!("vault:        {vault}");

    // The records that are there, each with what to call it; a platform
    // with none yet is not listed, nor the shared record once taken over.
    let mut records: Vec<(String, Keys, Option<ClientKey>)> = Vec::new();
    let mut unreadable: Vec<(String, String, String)> = Vec::new();
    let mut agents = keys::agent_platforms()
        .into_iter()
        .filter_map(|platform| {
            // A platform this tool knows goes by its name, any other by the
            // id its `--platform` gave it.
            let what = if KNOWN_PLATFORMS.contains(&platform.as_str()) {
                label(&platform).to_string()
            } else {
                platform.clone()
            };
            Some((what, Keys::for_agent(&platform)?))
        })
        .map(|(what, keys)| (what, keys, false))
        .collect::<Vec<_>>();
    if let Some(shared) = Keys::for_platform(Role::Agent) {
        agents.push(("shared by every agent".to_string(), shared, true));
    }
    for (what, keys, shared) in agents {
        // The shared record is left as an older release reads it until a
        // platform takes it over: pairing would replace the key it sends.
        let loaded = if shared {
            keys.load_locked()
        } else {
            keys.load_proving()
        };
        match loaded {
            Ok(Some(key)) if key.adopted_by.is_some() => {}
            Ok(Some(key)) => records.push((format!("agent key ({what}):"), keys, Some(key))),
            Ok(None) => {}
            Err(error) => unreadable.push((
                format!("agent key ({what}):"),
                keys.location(),
                error.to_string(),
            )),
        }
    }
    if records.is_empty() && unreadable.is_empty() {
        let first = Keys::for_platform(Role::Agent).map(|keys| keys.location());
        match first {
            Some(where_) => println!(
                "{:<13} {where_} (not created yet; an agent's first tool call creates its own)",
                "agent key:"
            ),
            None => println!("{:<13} no config directory for this user", "agent key:"),
        }
    }
    match Keys::for_platform(Role::Sidecar) {
        None => println!("{:<13} no config directory for this user", "sidecar key:"),
        Some(keys) => match keys.load_proving() {
            Ok(key) => records.push(("sidecar key:".to_string(), keys, key)),
            Err(error) => unreadable.push((
                "sidecar key:".to_string(),
                keys.location(),
                error.to_string(),
            )),
        },
    }
    for (label, where_, error) in unreadable {
        println!("{label:<13} {where_} (unreadable: {error})");
    }
    for (label, keys, key) in records {
        let where_ = keys.location();
        let first_use = match keys.role() {
            Role::Agent => "its first tool call",
            Role::Sidecar => "the first rowel run",
        };
        let Some(key) = key else {
            println!("{label:<13} {where_} (not created yet; {first_use} creates it)");
            continue;
        };
        if key.identity().is_none() {
            println!("{label:<13} {where_} (from an earlier release; the first agent to run takes it over)");
            continue;
        }
        let known = match (peer.as_mut(), open) {
            (None, _) => unreachable.clone(),
            (Some(_), Some(false)) => "unknown (vault locked)".to_string(),
            (Some(peer), _) => match test_associate(peer, &key) {
                Ok(()) => format!("let in as \"{}\"", key.name),
                Err(PeerError::Refused(refused))
                    if refused.code == Some(Code::AssociationFailed) =>
                {
                    // An agent asks a person; a sidecar is enrolled by the
                    // broker, which asks nobody.
                    match keys.role() {
                        Role::Agent => format!("not let in yet; {first_use} asks"),
                        Role::Sidecar => format!(
                            "not enrolled yet; the app enrols it at {first_use}, a rowel serve broker once its config lists the key"
                        ),
                    }
                }
                Err(error) => format!("unknown ({error})"),
            },
        };
        println!("{label:<13} {where_} ({known})");
        // The public half, which is what an operator lists and a rule
        // names, and lets nobody in.
        println!("{:<13} key {}", "", key.key);
    }

    if peer.is_some() {
        0
    } else {
        1
    }
}
