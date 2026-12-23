//! `rowel-cli sidecar-key`: what the app runs, as the tool it carries, to
//! learn the key it enrols as this machine's sidecar.
//!
//! A sidecar is handed values, so the app lets one in itself and asks nobody
//! (`rowel_broker::actions::Host::enrol`): a dialog cannot tell this tool
//! from a program that says it is this tool. What the app enrols is the key
//! this command prints, read from the output of a process the app started
//! from its own bundle, which no other program can speak for. The key is the
//! record's own when the app already knows it (`--expect`), and otherwise one
//! minted here, replacing whatever the record held: a key the app merely
//! found there could be one somebody else put there and holds too.
//!
//! One line of JSON on stdout (`ToolKey`): `found`, the key the record held
//! when it was read, and `key`, the one it holds now. Public halves only,
//! which let nobody in (`rowel_broker::proof`). Anyone
//! may run this, and all it does for them is replace the tool's key, which
//! the app then enrols afresh the next time the tool asks.

use std::io::{self, Write};

use rowel_broker::agents::enrol::ToolKey;

use crate::agent::SIDECAR_NAME;
use crate::keys::{Keys, Role};

pub fn run(expected: Option<String>) -> i32 {
    let Some(keys) = Keys::for_platform(Role::Sidecar) else {
        eprintln!("rowel-cli: no config directory for this user");
        return 1;
    };
    match execute(&keys, expected.as_deref(), &mut io::stdout()) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("rowel-cli: the sidecar key could not be read or written: {error}");
            1
        }
    }
}

pub fn execute(keys: &Keys, expected: Option<&str>, out: &mut impl Write) -> io::Result<()> {
    let enrolling = keys.enrolling(SIDECAR_NAME, expected)?;
    // The public half of the private key the record holds, worked out from
    // it: what the tool will prove, whatever the record says its key is.
    let key = enrolling.key.identity().map(|pair| pair.public_key());
    let said = ToolKey {
        found: enrolling.found,
        key: key.ok_or_else(|| io::Error::other("the record holds no private half"))?,
    };
    writeln!(out, "{}", serde_json::to_string(&said)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ClientKey;
    use serde_json::Value;

    fn printed(keys: &Keys, expected: Option<&str>) -> Value {
        let mut out = Vec::new();
        execute(keys, expected, &mut out).unwrap();
        serde_json::from_slice(&out).unwrap()
    }

    fn keys(dir: &std::path::Path) -> Keys {
        Keys::in_file(Role::Sidecar, dir.join("sidecar.json"))
    }

    #[test]
    fn a_key_the_host_does_not_expect_is_replaced_by_one_minted_here() {
        let dir = tempfile::tempdir().unwrap();
        let keys = keys(dir.path());
        // Whatever was there: the tool's own first key, or one put there.
        let planted = keys.load_or_mint("planted").unwrap();

        let first = printed(&keys, None);
        assert_eq!(first["found"], planted.key.as_str());
        assert_ne!(first["key"], planted.key.as_str(), "never the key found");
        let stored = keys.load().unwrap().unwrap();
        assert_eq!(stored.name, "planted", "the record keeps its name");
        assert_eq!(first["key"], stored.key.as_str());
        assert_eq!(
            stored.identity().unwrap().public_key(),
            stored.key,
            "and holds the private half of what was printed"
        );

        // Expecting another key than the record's is no reason to keep it.
        let second = printed(&keys, Some(planted.key.as_str()));
        assert_eq!(second["found"], first["key"]);
        assert_ne!(second["key"], first["key"]);
    }

    #[test]
    fn the_key_the_host_expects_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let keys = keys(dir.path());
        let first = printed(&keys, None);
        assert_eq!(first["found"], Value::Null, "there was no record");
        assert_eq!(keys.load().unwrap().unwrap().name, SIDECAR_NAME);

        let again = printed(&keys, first["key"].as_str());
        assert_eq!(again["found"], first["key"]);
        assert_eq!(again["key"], first["key"]);
    }

    // The public half as the record spells it is not what is compared: a
    // record written by hand could say any key is its own.
    #[test]
    fn a_record_that_only_names_the_expected_key_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let keys = keys(dir.path());
        let genuine = printed(&keys, None)["key"].as_str().unwrap().to_string();
        let mut forged = keys.load_or_mint("forged").unwrap();
        forged = ClientKey {
            key: genuine.clone(),
            ..ClientKey::mint(forged.name)
        };
        keys.save(&forged).unwrap();

        let reply = printed(&keys, Some(&genuine));
        assert_ne!(reply["found"], genuine.as_str());
        assert_ne!(reply["key"], genuine.as_str());

        // Nor is it what is printed when the record is kept: the key said is
        // the one the private half makes.
        let held = keys.load().unwrap().unwrap();
        let proves = held.identity().unwrap().public_key();
        keys.save(&ClientKey {
            key: genuine.clone(),
            ..held
        })
        .unwrap();
        let reply = printed(&keys, Some(&proves));
        assert_eq!(reply["key"], proves.as_str());
    }

    // A record from before keys were proved keeps the key the lockboxes
    // know it by, which is what binds its records to the new pair.
    #[test]
    fn a_pre_proof_record_keeps_its_old_key_beside_the_new_pair() {
        let dir = tempfile::tempdir().unwrap();
        let keys = keys(dir.path());
        keys.save(&ClientKey::new("old-key", "rowel run")).unwrap();

        let reply = printed(&keys, None);
        assert_eq!(reply["found"], Value::Null, "it held no private half");
        let stored = keys.load().unwrap().unwrap();
        assert_eq!(stored.legacy_key.as_deref(), Some("old-key"));
        assert_eq!(stored.name, "rowel run");
        assert_eq!(reply["key"], stored.key.as_str());
    }
}
