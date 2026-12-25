use std::fs;
use std::path::{Path, PathBuf};

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePublicKey, EncodePrivateKey};
use passkey_types::ctap2::{AuthenticatorData, Flags};
use passkey_types::encoding::base64url;
use rowel_core::crypto::{seal_workspace_key, VaultKey};
use rowel_core::models::{Entry, Passkey};
use rowel_core::store::{migrate, SqliteStore, VaultStore};
use rowel_core::workspace::{Registry, Workspace};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;

// The app key the app enrolled: an Argon2id master, as every vault with a KDF
// sidecar has.
const APP_KEY: [u8; 32] = [7; 32];

// A container laid out as the app leaves it: the primary's vault in the data
// dir, with its KDF sidecar and the marker a Face ID enrolment writes.
fn container() -> (tempfile::TempDir, PathBuf) {
    let container = tempfile::tempdir().unwrap();
    let root = layout::app_group_root(container.path());
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join(BIOMETRIC_FILE), "protected").unwrap();
    (container, root)
}

fn container_path(container: &tempfile::TempDir) -> String {
    container.path().to_string_lossy().into_owned()
}

// A vault at `dir` keyed by `material`, holding `entries`, sealed and
// upserted as the app saves them.
fn vault_at(dir: &Path, material: &[u8], entries: &[Entry]) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(KDF_SIDECAR_FILE), "{}").unwrap();
    let key = VaultKey::from_material(Zeroizing::new(material.to_vec()), true);
    let store = SqliteStore::open(&dir.join(DB_FILE), key.sqlcipher_key().as_slice()).unwrap();
    let cipher = key.payload_cipher();
    for entry in entries {
        let payload = cipher.seal(entry).unwrap();
        store
            .upsert(&migrate::build_record(entry, payload).unwrap())
            .unwrap();
    }
}

fn login(id: &str, website: &str, username: &str, password: &str) -> Entry {
    serde_json::from_value(serde_json::json!({
        "id": id, "type": "login", "title": id,
        "website": website, "username": username, "password": password
    }))
    .unwrap()
}

fn open_primary(container: &tempfile::TempDir) -> Arc<Vault> {
    let location = vault_location(container_path(container)).unwrap();
    open_vault(location, APP_KEY.to_vec()).unwrap()
}

fn records(vault: &Vault, sites: &[&str]) -> Vec<String> {
    let mut records: Vec<String> = vault
        .credentials_for(sites.iter().map(|s| s.to_string()).collect())
        .unwrap()
        .into_iter()
        .map(|c| c.record)
        .collect();
    records.sort();
    records
}

// --- where the vault is ---------------------------------------------------

// No registry is the one-workspace install: the primary, in the data dir, and
// the keychain item the protected gate stores the app key under.
#[test]
fn with_no_registry_the_vault_is_the_primary_in_the_data_dir() {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[]);

    assert_eq!(
        vault_location(container_path(&container)).unwrap(),
        VaultLocation {
            root: root.to_string_lossy().into_owned(),
            workspace: PRIMARY_ID.into(),
            keychain_service: keychain::SERVICE.into(),
            keychain_account: keychain::ACCOUNT.into(),
        }
    );
}

// The registry names the active workspace, whose vault is in its own
// directory, and opens through its key sealed under the app key.
#[test]
fn the_registry_names_the_workspace_that_is_opened() {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[login("home", "home.test", "a", "p")]);
    let own_key = [9u8; 32];
    let dir = dir_of(&root, "w2");
    vault_at(&dir, &own_key, &[login("work", "work.test", "b", "q")]);
    fs::write(
        dir.join(WRAPPED_KEY_FILE),
        seal_workspace_key(&APP_KEY, "w2", &own_key).unwrap(),
    )
    .unwrap();
    // The primary's switch is off here, so the active one is all that opens.
    Registry {
        active: "w2".into(),
        workspaces: vec![
            workspace(PRIMARY_ID, None, false),
            workspace("w2", None, true),
        ],
    }
    .save(&root)
    .unwrap();

    let location = vault_location(container_path(&container)).unwrap();
    assert_eq!(location.workspace, "w2");
    let vault = open_vault(location, APP_KEY.to_vec()).unwrap();
    assert_eq!(records(&vault, &[]), ["w2/work"]);
}

fn workspace(id: &str, name: Option<&str>, fill_when_not_open: bool) -> Workspace {
    Workspace {
        id: id.into(),
        name: name.map(String::from),
        vault_id: None,
        item_count: None,
        color: None,
        agents: false,
        server: None,
        fill_when_not_open,
    }
}

// A lockbox beside the primary, keyed by `material` sealed under the app key.
fn beside(root: &Path, id: &str, material: &[u8], entries: &[Entry]) {
    let dir = dir_of(root, id);
    vault_at(&dir, material, entries);
    fs::write(
        dir.join(WRAPPED_KEY_FILE),
        seal_workspace_key(&APP_KEY, id, material).unwrap(),
    )
    .unwrap();
}

// The primary active with a login for GitHub, and beside it: Work, which
// fills beside it; Side, switched off; an org lockbox; and one with nothing
// sealed under the app key. Each holds a login for GitHub too.
fn lockboxes(active: &str) -> tempfile::TempDir {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[login("gh", "github.com", "me", "p0")]);
    beside(
        &root,
        "w2",
        &[2; 32],
        &[login("gh", "github.com", "work", "p2")],
    );
    beside(
        &root,
        "w3",
        &[3; 32],
        &[login("gh", "github.com", "side", "p3")],
    );
    beside(
        &root,
        "org",
        &[4; 32],
        &[login("gh", "github.com", "org", "p4")],
    );
    fs::write(
        dir_of(&root, "org").join(KDF_SIDECAR_FILE),
        rowel_core::crypto::KdfParams::external("kid", 1)
            .to_json()
            .unwrap(),
    )
    .unwrap();
    vault_at(
        &dir_of(&root, "w5"),
        &[5; 32],
        &[login("gh", "github.com", "unsealed", "p5")],
    );
    Registry {
        active: active.into(),
        workspaces: vec![
            workspace(PRIMARY_ID, None, true),
            workspace("w2", Some("Work"), true),
            workspace("w3", Some("Side"), false),
            workspace("org", Some("Acme"), true),
            workspace("w5", Some("Own password"), true),
        ],
    }
    .save(&root)
    .unwrap();
    container
}

// --- the lockboxes beside the active one ------------------------------------

// The sheet lists the active lockbox's logins first, then each that fills
// beside it, named; not one switched off, an org lockbox, or one the app key
// does not open. The main lockbox, unnamed, goes by "Personal".
#[test]
fn the_list_covers_every_lockbox_that_fills_beside_the_active_one() {
    let container = lockboxes(PRIMARY_ID);
    let vault = open_primary(&container);
    let listed: Vec<(String, Option<String>, String)> = vault
        .credentials_for(vec!["https://github.com".into()])
        .unwrap()
        .into_iter()
        .map(|c| (c.record, c.lockbox, c.user))
        .collect();
    assert_eq!(
        listed,
        [
            ("default/gh".to_string(), None, "me".to_string()),
            (
                "w2/gh".to_string(),
                Some("Work".to_string()),
                "work".to_string()
            ),
        ]
    );

    let container = lockboxes("w2");
    let vault = open_primary(&container);
    let listed: Vec<(String, Option<String>)> = vault
        .credentials_for(vec!["github.com".into()])
        .unwrap()
        .into_iter()
        .map(|c| (c.record, c.lockbox))
        .collect();
    assert_eq!(
        listed,
        [
            ("w2/gh".to_string(), None),
            ("default/gh".to_string(), Some("Personal".to_string())),
        ]
    );
}

// A fill is the record's lockbox's, by the same rule as the active one's;
// a record of a lockbox that does not fill beside it is not found, whatever
// iOS still holds.
#[test]
fn a_fill_is_the_record_s_lockbox_s_and_no_other() {
    let container = lockboxes(PRIMARY_ID);
    let vault = open_primary(&container);
    let site = || vec!["github.com".to_string()];
    assert_eq!(
        vault.password("w2/gh".into(), site()).unwrap(),
        Password {
            user: "work".into(),
            password: "p2".into()
        }
    );
    assert_eq!(
        vault
            .password("default/gh".into(), site())
            .unwrap()
            .password,
        "p0"
    );
    for record in ["w3/gh", "org/gh", "w5/gh", "w2/gone"] {
        assert!(
            matches!(
                vault.password(record.into(), site()),
                Err(AutofillError::NotFound)
            ),
            "{record}"
        );
    }
    assert!(matches!(
        vault.password("w2/gh".into(), vec!["example.com".into()]),
        Err(AutofillError::NotFound)
    ));
}

// A lockbox beside the active one that will not open with its sealed key is
// left out, and the active one answers as ever.
#[test]
fn a_lockbox_beside_that_will_not_open_is_left_out() {
    let container = lockboxes(PRIMARY_ID);
    let root = layout::app_group_root(container.path());
    fs::write(
        dir_of(&root, "w2").join(WRAPPED_KEY_FILE),
        seal_workspace_key(&[8; 32], "w2", &[2; 32]).unwrap(),
    )
    .unwrap();
    let vault = open_primary(&container);
    assert_eq!(records(&vault, &["github.com"]), ["default/gh"]);
}

// Passkeys beside the active lockbox are offered named and sign from the
// lockbox they are in; with no record, one account across the lockboxes
// signs and two are not a guess. A new passkey is the active lockbox's.
#[test]
fn passkeys_beside_the_active_lockbox_are_offered_and_sign_from_where_they_are() {
    let (alice, alice_key) = imported("alice", RP_ID, "2024-01-01T00:00:00Z", 1);
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[]);
    beside(
        &root,
        "w2",
        &[2; 32],
        &[with_passkey("alice-login", "https://example.com", alice)],
    );
    Registry {
        active: PRIMARY_ID.into(),
        workspaces: vec![
            workspace(PRIMARY_ID, None, true),
            workspace("w2", Some("Work"), true),
        ],
    }
    .save(&root)
    .unwrap();
    let vault = open_primary(&container);

    let accounts = vault.passkeys_for(RP_ID.into(), vec![]).unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].record, "w2/alice-login");
    assert_eq!(accounts[0].lockbox.as_deref(), Some("Work"));
    for record in [None, Some("w2/alice-login")] {
        let hash = client_data_hash(&format!("{record:?}"));
        let asserted = vault.assert_passkey(assertion(&hash, &[], record)).unwrap();
        verify_assertion(&alice_key, &asserted, &hash);
    }

    let registered = vault.register_passkey(registration("carol", &[])).unwrap();
    let accounts = vault.passkeys_for(RP_ID.into(), vec![]).unwrap();
    assert_eq!(accounts[0].user_name, "carol", "the active lockbox's first");
    assert!(accounts[0].record.starts_with("default/"));
    assert_eq!(accounts[0].credential_id, registered.credential_id);
    let hash = client_data_hash("no pick");
    assert!(matches!(
        vault.assert_passkey(assertion(&hash, &[], None)),
        Err(AutofillError::Denied)
    ));

    // An allow list that leaves another lockbox's account alone is one.
    let hash = client_data_hash("allowed");
    let asserted = vault
        .assert_passkey(assertion(&hash, &[b"cred-alice".to_vec()], None))
        .unwrap();
    verify_assertion(&alice_key, &asserted, &hash);
}

// The lockboxes are one authenticator to iOS, so a credential the site
// excludes bars a new passkey whichever of them holds it, and nothing is
// written. One the site names that no lockbox holds is no bar.
#[test]
fn a_passkey_another_lockbox_holds_excludes_a_new_one() {
    let (alice, _) = imported("alice", RP_ID, "2024-01-01T00:00:00Z", 1);
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[]);
    beside(
        &root,
        "w2",
        &[2; 32],
        &[with_passkey("alice-login", "https://example.com", alice)],
    );
    Registry {
        active: PRIMARY_ID.into(),
        workspaces: vec![
            workspace(PRIMARY_ID, None, true),
            workspace("w2", Some("Work"), true),
        ],
    }
    .save(&root)
    .unwrap();
    let vault = open_primary(&container);

    assert!(matches!(
        vault.register_passkey(registration("alice", &[b"cred-alice".to_vec()])),
        Err(AutofillError::Excluded)
    ));
    let accounts = vault.passkeys_for(RP_ID.into(), vec![]).unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].record, "w2/alice-login");

    vault
        .register_passkey(registration("alice", &[b"not ours".to_vec()]))
        .unwrap();
    assert_eq!(vault.passkeys_for(RP_ID.into(), vec![]).unwrap().len(), 2);
}

// A workspace with nothing sealed under the app key only opens with its own
// password, which the extension does not ask for.
#[test]
fn a_workspace_with_no_sealed_key_is_locked() {
    let (container, root) = container();
    vault_at(&dir_of(&root, "w2"), &[9; 32], &[]);
    let mut registry = Registry::default();
    registry.workspaces.push(Workspace {
        id: "w2".into(),
        name: None,
        vault_id: None,
        item_count: None,
        color: None,
        agents: false,
        server: None,
        fill_when_not_open: true,
    });
    registry.active = "w2".into();
    registry.save(&root).unwrap();

    assert!(matches!(
        vault_location(container_path(&container)),
        Err(AutofillError::Locked)
    ));
}

// The marker names the gate, and with it the item's account.
#[test]
fn a_prompt_enrolment_is_read_from_its_own_account() {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[]);
    fs::write(root.join(BIOMETRIC_FILE), "prompt").unwrap();

    let location = vault_location(container_path(&container)).unwrap();
    assert_eq!(location.keychain_account, keychain::ACCOUNT_PROMPT);
}

#[test]
fn no_face_id_enrolment_is_locked() {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[]);
    fs::remove_file(root.join(BIOMETRIC_FILE)).unwrap();

    assert!(matches!(
        vault_location(container_path(&container)),
        Err(AutofillError::Locked)
    ));
}

// An empty container is no vault — and opening it anyway creates none.
#[test]
fn an_empty_container_has_no_vault_and_is_left_empty() {
    let (container, root) = container();
    assert!(matches!(
        vault_location(container_path(&container)),
        Err(AutofillError::NoVault)
    ));

    let location = VaultLocation {
        root: root.to_string_lossy().into_owned(),
        workspace: PRIMARY_ID.into(),
        keychain_service: keychain::SERVICE.into(),
        keychain_account: keychain::ACCOUNT.into(),
    };
    assert!(matches!(
        open_vault(location, APP_KEY.to_vec()),
        Err(AutofillError::NoVault)
    ));
    assert!(!root.join(DB_FILE).exists());
}

// A master-password change the app was stopped in the middle of: the app
// rolls the vault back at its next unlock, and until then the extension keeps
// out — before it asks for Face ID, and at the open.
#[test]
fn a_password_change_in_flight_keeps_the_vault_closed() {
    let (container, root) = container();
    vault_at(
        &root,
        &APP_KEY,
        &[login("github", "github.com", "alice", "pw")],
    );
    let location = vault_location(container_path(&container)).unwrap();
    fs::write(root.join(DB_REKEY_BACKUP_FILE), "snapshot").unwrap();

    assert!(matches!(
        vault_location(container_path(&container)),
        Err(AutofillError::Recovering)
    ));
    assert!(matches!(
        open_vault(location.clone(), APP_KEY.to_vec()),
        Err(AutofillError::Recovering)
    ));

    fs::remove_file(root.join(DB_REKEY_BACKUP_FILE)).unwrap();
    assert!(open_vault(location, APP_KEY.to_vec()).is_ok());
}

#[test]
fn a_missing_kdf_sidecar_does_not_blame_the_key() {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[]);
    let location = vault_location(container_path(&container)).unwrap();
    fs::remove_file(root.join(KDF_SIDECAR_FILE)).unwrap();

    assert!(matches!(
        open_vault(location, APP_KEY.to_vec()),
        Err(AutofillError::Io { .. })
    ));
}

#[test]
fn a_key_that_does_not_open_the_vault_is_the_wrong_key() {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[]);
    let location = vault_location(container_path(&container)).unwrap();

    assert!(matches!(
        open_vault(location, vec![8; 32]),
        Err(AutofillError::WrongKey)
    ));
}

// --- which logins are offered ---------------------------------------------

fn matching_vault() -> (tempfile::TempDir, Arc<Vault>) {
    let (container, root) = container();
    vault_at(
        &root,
        &APP_KEY,
        &[
            login("github", "https://github.com/login", "alice", "pw1"),
            login("gist", "https://gist.github.com", "alice", "pw2"),
            login("bank", "https://bank.co.uk", "bob", "pw3"),
            login("suffix", "https://co.uk", "eve", "pw4"),
            login("lookalike", "https://notgithub.com", "mallory", "pw5"),
        ],
    );
    let vault = open_primary(&container);
    (container, vault)
}

// A site gets its own logins and its parents', whether iOS names it as a
// domain or as the page's URL; a lookalike gets neither.
#[test]
fn a_site_is_offered_its_own_and_its_parents_logins() {
    let (_container, vault) = matching_vault();

    assert_eq!(records(&vault, &["github.com"]), ["default/github"]);
    assert_eq!(
        records(&vault, &["gist.github.com"]),
        ["default/gist", "default/github"]
    );
    assert_eq!(
        records(&vault, &["https://www.github.com/login?next=/"]),
        ["default/github"]
    );
    assert!(records(&vault, &["example.com"]).is_empty());
}

// A login saved under a public suffix is everyone's parent, so it is no one's.
#[test]
fn a_login_under_a_public_suffix_is_not_offered_beneath_it() {
    let (_container, vault) = matching_vault();

    assert_eq!(records(&vault, &["online.bank.co.uk"]), ["default/bank"]);
}

// With no site to go by, every login is on offer; and nothing in the list is
// a secret.
#[test]
fn no_identifiers_offers_every_login_by_name() {
    let (_container, vault) = matching_vault();

    let all = vault.credentials_for(vec![]).unwrap();
    assert_eq!(all.len(), 5);
    let github = all.iter().find(|c| c.record == "default/github").unwrap();
    assert_eq!(
        github,
        &Credential {
            record: "default/github".into(),
            title: "github".into(),
            user: "alice".into(),
            host: "github.com".into(),
            lockbox: None,
        }
    );
}

// A login that signs in with an email lists by it, as QuickType shows it.
#[test]
fn a_login_with_no_username_is_listed_by_its_email() {
    let (container, root) = container();
    let entry: Entry = serde_json::from_value(serde_json::json!({
        "id": "e1", "type": "login", "title": "Acme", "website": "acme.test",
        "email": "alice@acme.test", "password": "pw"
    }))
    .unwrap();
    vault_at(&root, &APP_KEY, &[entry]);

    let vault = open_primary(&container);
    let listed = vault.credentials_for(vec!["acme.test".into()]).unwrap();
    assert_eq!(listed[0].user, "alice@acme.test");
    assert_eq!(
        vault
            .password("default/e1".into(), vec!["acme.test".into()])
            .unwrap(),
        Password {
            user: "alice@acme.test".into(),
            password: "pw".into(),
        }
    );
}

// A name with spaces around it is listed trimmed, as the listing's column and
// the app's QuickType label have it, whether read from the column or from the
// payload — and filled as saved, as the browser host fills it: the label is
// cosmetic, the name is the credential.
#[test]
fn a_name_with_spaces_around_it_is_listed_trimmed_and_filled_as_saved() {
    let (container, root) = container();
    let by_email: Entry = serde_json::from_value(serde_json::json!({
        "id": "mail", "type": "login", "title": "mail", "website": "acme.test",
        "email": " alice@acme.test ", "password": "pw"
    }))
    .unwrap();
    vault_at(
        &root,
        &APP_KEY,
        &[login("padded", "acme.test", "  bob ", "pw"), by_email],
    );

    let vault = open_primary(&container);
    let listed = vault.credentials_for(vec!["acme.test".into()]).unwrap();
    let names: Vec<&str> = listed.iter().map(|c| c.user.as_str()).collect();
    assert_eq!(names, ["alice@acme.test", "bob"]);
    for (record, name) in [
        ("default/padded", "  bob "),
        ("default/mail", " alice@acme.test "),
    ] {
        let filled = vault
            .password(record.into(), vec!["acme.test".into()])
            .unwrap();
        assert_eq!(filled.user, name, "{record}");
    }
}

// --- filling --------------------------------------------------------------

#[test]
fn a_record_fills_its_own_name_and_password() {
    let (_container, vault) = matching_vault();

    assert_eq!(
        vault
            .password(
                "default/bank".into(),
                vec!["https://bank.co.uk/login".into()]
            )
            .unwrap(),
        Password {
            user: "bob".into(),
            password: "pw3".into(),
        }
    );
}

// Gone, another workspace's, or no record at all: nothing to fill.
#[test]
fn a_record_that_is_not_here_is_not_found() {
    let (_container, vault) = matching_vault();

    for record in ["default/gone", "w2/bank", "bank", ""] {
        assert!(
            matches!(
                vault.password(record.into(), vec![]),
                Err(AutofillError::NotFound)
            ),
            "{record}"
        );
    }
}

// The site iOS is filling for is checked against the vault at the fill, not
// taken from the suggestion: the record of a login moved to another site
// since the app published it is refused for the old one — and admitted for
// the new one, its parents, or when iOS names no site at all.
#[test]
fn a_record_fills_only_for_a_site_its_login_is_for() {
    let (_container, vault) = matching_vault();
    let fill = |sites: &[&str]| {
        vault.password(
            "default/gist".into(),
            sites.iter().map(|s| s.to_string()).collect(),
        )
    };

    assert!(matches!(
        fill(&["notgithub.com"]),
        Err(AutofillError::NotFound)
    ));
    assert!(matches!(
        fill(&["github.com"]),
        Err(AutofillError::NotFound)
    ));
    assert_eq!(fill(&["gist.github.com"]).unwrap().password, "pw2");
    assert_eq!(
        fill(&["https://gist.github.com/alice"]).unwrap().password,
        "pw2"
    );
    assert_eq!(
        fill(&["example.com", "gist.github.com"]).unwrap().password,
        "pw2"
    );
    assert_eq!(fill(&[]).unwrap().password, "pw2");
}

// A login with several websites, each under its own rule.
fn several_websites() -> Entry {
    serde_json::from_value(serde_json::json!({
        "id": "multi", "type": "login", "title": "Acme",
        "username": "alice", "password": "pw",
        "website": "https://acme.test",
        "websites": [
            {"url": "https://acme.test", "match": "site"},
            {"url": "https://acme-sso.test/login", "match": "site"},
            {"url": "https://portal.corp.test", "match": "exact"},
            {"url": "https://partner.test", "match": "never"}
        ]
    }))
    .unwrap()
}

// A site is offered a login by any of its websites, each by its own rule, in
// the list and at the fill alike: the site rule on the host and beneath it,
// exact on the host alone, never on nothing.
#[test]
fn a_site_is_offered_a_login_by_any_of_its_websites_under_its_rule() {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[several_websites()]);
    let vault = open_primary(&container);
    let fill = |site: &str| vault.password("default/multi".into(), vec![site.into()]);

    for site in [
        "acme.test",
        "acme-sso.test",
        "id.acme-sso.test",
        "portal.corp.test",
        "https://www.portal.corp.test/login",
    ] {
        assert_eq!(records(&vault, &[site]), ["default/multi"], "{site}");
        assert_eq!(fill(site).unwrap().password, "pw", "{site}");
    }
    for site in [
        "eu.portal.corp.test",
        "corp.test",
        "partner.test",
        "sso.partner.test",
    ] {
        assert!(records(&vault, &[site]).is_empty(), "{site}");
        assert!(matches!(fill(site), Err(AutofillError::NotFound)), "{site}");
    }
    // Listed under its first website whichever one it was offered by.
    let listed = vault.credentials_for(vec!["acme-sso.test".into()]).unwrap();
    assert_eq!(listed[0].host, "acme.test");
}

// A page's URL is held to the scheme and port a login was saved with, in the
// list and at the fill alike, as on the desktop. A bare domain has neither,
// so it is matched by host.
#[test]
fn a_page_url_is_held_to_the_saved_scheme_and_port() {
    let (container, root) = container();
    vault_at(
        &root,
        &APP_KEY,
        &[
            login("tls", "https://bank.test", "alice", "pw"),
            login("bare", "bare.test", "alice", "pw"),
            login("plain", "http://plain.test", "alice", "pw"),
            login("port", "https://port.test:8443", "alice", "pw"),
            login("local", "localhost:3000", "alice", "pw"),
        ],
    );
    let vault = open_primary(&container);

    for (site, record, admitted) in [
        ("https://bank.test/login", "default/tls", true),
        ("https://bank.test:8443/", "default/tls", true),
        ("https://online.bank.test/", "default/tls", true),
        ("http://bank.test/login", "default/tls", false),
        ("http://online.bank.test/", "default/tls", false),
        ("bank.test", "default/tls", true),
        ("https://bare.test/", "default/bare", true),
        ("http://bare.test/", "default/bare", false),
        ("http://plain.test/", "default/plain", true),
        ("https://plain.test/", "default/plain", true),
        ("https://port.test:8443/", "default/port", true),
        ("https://port.test/", "default/port", false),
        ("https://port.test:9443/", "default/port", false),
        ("port.test", "default/port", true),
        // As the app publishes that login to QuickType.
        ("port.test:8443", "default/port", true),
        ("http://localhost:3000/", "default/local", true),
        ("http://localhost:4000/", "default/local", false),
    ] {
        let expected: &[&str] = if admitted { &[record] } else { &[] };
        assert_eq!(records(&vault, &[site]), expected, "{site}");
        let filled = vault.password(record.into(), vec![site.into()]);
        assert_eq!(filled.is_ok(), admitted, "{site}");
    }
}

// The host columns are plaintext the SQLCipher key can rewrite, and carry no
// rule: a row re-pointed at another site is opened there and refused.
#[test]
fn a_host_column_the_sealed_websites_do_not_hold_offers_nothing() {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[]);
    let vault = open_primary(&container);
    let entry = several_websites();
    let mut record =
        migrate::build_record(&entry, vault.lockboxes[0].cipher.seal(&entry).unwrap()).unwrap();
    record.url_host = "evil.test".into();
    record.url_hosts = Some(r#"["evil.test","partner.test"]"#.into());
    vault.lockboxes[0].store.upsert(&record).unwrap();

    for site in ["evil.test", "partner.test"] {
        assert!(records(&vault, &[site]).is_empty(), "{site}");
        assert!(matches!(
            vault.password("default/multi".into(), vec![site.into()]),
            Err(AutofillError::NotFound)
        ));
    }
}

// A login with a passkey on it, as the app names it for the site.
fn login_with_a_passkey(id: &str, website: &str, username: &str, password: &str) -> Entry {
    let mut entry = login(id, website, username, password);
    entry.passkeys = Some(vec![serde_json::from_value(serde_json::json!({
        "credentialId": "Y3JlZA", "rpId": website, "userHandle": "dXNlcg",
        "userName": username, "userDisplayName": "Alice Example"
    }))
    .unwrap()]);
    entry
}

// A login without a password is not a password to offer, in the list or at
// the fill, by the rule the app's QuickType identities go by: a passkey on
// the row, or no username, and the payload decides — the passkey-only kind an
// import brings, and an email login with nothing to fill, are left out. A
// login with a username and no passkey the listing vouches for, as the app
// does, so it is offered, and fills what it has.
#[test]
fn a_login_with_no_password_is_not_offered_as_one() {
    let (container, root) = container();
    let email_only: Entry = serde_json::from_value(serde_json::json!({
        "id": "mail", "type": "login", "title": "mail", "website": "acme.test",
        "email": "alice@acme.test"
    }))
    .unwrap();
    vault_at(
        &root,
        &APP_KEY,
        &[
            login_with_a_passkey("keyed", "acme.test", "alice", ""),
            login_with_a_passkey("both", "acme.test", "alice", "pw0"),
            email_only,
            login("bare", "acme.test", "carol", ""),
            login("filled", "acme.test", "bob", "pw"),
        ],
    );

    let vault = open_primary(&container);
    assert_eq!(
        records(&vault, &["acme.test"]),
        ["default/bare", "default/both", "default/filled"]
    );
    assert_eq!(records(&vault, &[]), records(&vault, &["acme.test"]));
    let fill = |record: &str| vault.password(record.into(), vec!["acme.test".into()]);
    assert!(matches!(
        fill("default/keyed"),
        Err(AutofillError::NotFound)
    ));
    assert!(matches!(fill("default/mail"), Err(AutofillError::NotFound)));
    assert_eq!(fill("default/both").unwrap().password, "pw0");
    assert_eq!(fill("default/bare").unwrap().password, "");
}

// A login in the trash is gone as far as filling goes, whatever iOS still
// holds for it.
#[test]
fn a_deleted_login_is_not_filled() {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[login("old", "acme.test", "alice", "pw")]);
    let vault = open_primary(&container);
    vault.lockboxes[0].store.delete("old").unwrap();

    assert!(records(&vault, &["acme.test"]).is_empty());
    assert!(matches!(
        vault.password("default/old".into(), vec!["acme.test".into()]),
        Err(AutofillError::NotFound)
    ));
}

// --- passkeys -------------------------------------------------------------
//
// Checked the way a relying party checks what iOS passes on to it, as the
// desktop host's ceremony tests check theirs (`browser/tests/ceremonies.rs` in
// the app). The two verifiers below are a few lines each and duplicated
// rather than shared: those tests read the browser's JSON, these the bytes iOS
// hands over, and the crates share no test code.

const RP_ID: &str = "example.com";

// iOS hashes the clientDataJSON it wrote; any 32 bytes stand in for it.
fn client_data_hash(what: &str) -> Vec<u8> {
    Sha256::digest(what).to_vec()
}

fn registration(user: &str, exclude: &[Vec<u8>]) -> PasskeyRegistration {
    PasskeyRegistration {
        rp_id: RP_ID.into(),
        rp_name: Some("Example Inc".into()),
        user_name: user.into(),
        user_display_name: None,
        user_handle: format!("handle-{user}").into_bytes(),
        client_data_hash: client_data_hash("webauthn.create"),
        excluded_credential_ids: exclude.to_vec(),
        supported_algorithms: vec![-8, -7, -257],
    }
}

fn assertion(hash: &[u8], allow: &[Vec<u8>], record: Option<&str>) -> PasskeyAssertion {
    PasskeyAssertion {
        rp_id: RP_ID.into(),
        client_data_hash: hash.to_vec(),
        allowed_credential_ids: allow.to_vec(),
        record: record.map(str::to_string),
    }
}

/// What a relying party checks of an attestation; the public key it keeps.
fn verify_registration(registered: &RegisteredPasskey) -> VerifyingKey {
    let attestation: coset::cbor::value::Value =
        coset::cbor::de::from_reader(registered.attestation_object.as_slice()).unwrap();
    let fields = attestation
        .as_map()
        .expect("the attestation object is a map");
    let field = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| key.as_text() == Some(name))
            .map(|(_, value)| value)
            .unwrap_or_else(|| panic!("no {name}"))
    };
    assert_eq!(field("fmt").as_text(), Some("none"));
    let parsed = AuthenticatorData::from_slice(field("authData").as_bytes().unwrap()).unwrap();
    assert_eq!(parsed.rp_id_hash(), Sha256::digest(RP_ID).as_slice());
    assert!(parsed.flags.contains(Flags::UP | Flags::UV | Flags::AT));
    let attested = parsed.attested_credential_data.unwrap();
    assert_eq!(
        attested.credential_id(),
        registered.credential_id.as_slice()
    );
    let spki = rowel_core::passkey::key::cose_to_spki(&attested.key).unwrap();
    VerifyingKey::from(p256::PublicKey::from_public_key_der(&spki).unwrap())
}

/// What a relying party checks of an assertion: its own rpId, a verified user,
/// the zero counter of a synced passkey, and a signature under `key` over the
/// authenticator data and the hash iOS gave.
fn verify_assertion(key: &VerifyingKey, asserted: &AssertedPasskey, hash: &[u8]) {
    let parsed = AuthenticatorData::from_slice(&asserted.authenticator_data).unwrap();
    assert_eq!(parsed.rp_id_hash(), Sha256::digest(RP_ID).as_slice());
    assert!(parsed.flags.contains(Flags::UP | Flags::UV));
    assert_eq!(parsed.counter, Some(0));
    let mut signed = asserted.authenticator_data.clone();
    signed.extend(hash);
    let signature = Signature::from_der(&asserted.signature).unwrap();
    key.verify(&signed, &signature)
        .expect("the assertion verifies under the key the site was given");
}

fn empty_vault() -> (tempfile::TempDir, Arc<Vault>) {
    let (container, root) = container();
    vault_at(&root, &APP_KEY, &[]);
    let vault = open_primary(&container);
    (container, vault)
}

#[test]
fn a_passkey_registered_in_the_extension_signs_in_with_it() {
    let (_container, vault) = empty_vault();

    let registered = vault.register_passkey(registration("alice", &[])).unwrap();
    let key = verify_registration(&registered);

    // Kept on a new login for the site, named after the relying party.
    let accounts = vault.passkeys_for(RP_ID.into(), vec![]).unwrap();
    assert_eq!(accounts.len(), 1);
    let account = &accounts[0];
    assert_eq!(account.credential_id, registered.credential_id);
    assert_eq!(account.user_name, "alice");
    assert!(account.created_at.is_some());
    let (_, id) = account.record.split_once('/').unwrap();
    assert_eq!(
        vault.lockboxes[0].store.get(id).unwrap().unwrap().title,
        "Example Inc"
    );
    // A login with no password is not one the password list offers.
    assert!(vault
        .credentials_for(vec![RP_ID.into()])
        .unwrap()
        .is_empty());

    // Named in the allow list, discovered without one, and named by its
    // QuickType identity's record.
    let id = registered.credential_id.clone();
    for (allow, record) in [
        (vec![id.clone()], None),
        (vec![], None),
        (vec![id.clone()], Some(account.record.as_str())),
    ] {
        let hash = client_data_hash(&format!("webauthn.get {allow:?} {record:?}"));
        let asserted = vault
            .assert_passkey(assertion(&hash, &allow, record))
            .unwrap();
        verify_assertion(&key, &asserted, &hash);
        assert_eq!(asserted.credential_id, id);
        assert_eq!(asserted.user_handle, b"handle-alice");
    }
}

#[test]
fn a_passkey_for_an_account_the_vault_already_has_is_refused() {
    let (_container, vault) = empty_vault();
    let first = vault.register_passkey(registration("alice", &[])).unwrap();

    assert!(matches!(
        vault.register_passkey(registration("alice", &[first.credential_id])),
        Err(AutofillError::Excluded)
    ));
    assert_eq!(vault.passkeys_for(RP_ID.into(), vec![]).unwrap().len(), 1);

    // An exclude list naming someone else's credential is no bar.
    vault
        .register_passkey(registration("alice", &[b"not ours".to_vec()]))
        .unwrap();
    assert_eq!(vault.passkeys_for(RP_ID.into(), vec![]).unwrap().len(), 2);
}

#[test]
fn a_site_that_takes_no_es256_key_gets_no_passkey() {
    let (_container, vault) = empty_vault();

    let rsa_only = PasskeyRegistration {
        supported_algorithms: vec![-8, -257],
        ..registration("alice", &[])
    };
    assert!(matches!(
        vault.register_passkey(rsa_only),
        Err(AutofillError::Unsupported)
    ));
    assert!(vault.passkeys_for(RP_ID.into(), vec![]).unwrap().is_empty());

    // No list is any algorithm.
    let any = PasskeyRegistration {
        supported_algorithms: vec![],
        ..registration("alice", &[])
    };
    verify_registration(&vault.register_passkey(any).unwrap());
}

// A passkey as an import leaves it, for `user` at `rp_id`, made at
// `created_at`, with the key `seed` makes: and that key's public half.
fn imported(user: &str, rp_id: &str, created_at: &str, seed: u8) -> (Passkey, VerifyingKey) {
    let secret = p256::SecretKey::from_slice(&[seed; 32]).unwrap();
    let passkey = Passkey {
        credential_id: base64url(format!("cred-{user}").as_bytes()),
        rp_id: rp_id.into(),
        rp_name: None,
        user_handle: base64url(user.as_bytes()),
        user_name: user.into(),
        user_display_name: format!("{user} Example"),
        private_key: base64url(secret.to_pkcs8_der().unwrap().as_bytes()),
        counter: 0,
        created_at: Some(created_at.into()),
    };
    (passkey, VerifyingKey::from(SigningKey::from(secret)))
}

fn with_passkey(id: &str, website: &str, passkey: Passkey) -> Entry {
    let mut entry = login(id, website, "", "pw");
    entry.passkeys = Some(vec![passkey]);
    entry
}

// Two accounts at the site, each on its own login, and one at another site.
fn two_accounts() -> (tempfile::TempDir, Arc<Vault>, VerifyingKey) {
    let (alice, alice_key) = imported("alice", RP_ID, "2024-01-01T00:00:00Z", 1);
    let (bob, _) = imported("bob", RP_ID, "2025-01-01T00:00:00Z", 2);
    let (carol, _) = imported("carol", "other.test", "2025-06-01T00:00:00Z", 3);
    let (container, root) = container();
    vault_at(
        &root,
        &APP_KEY,
        &[
            with_passkey("alice-login", "https://example.com", alice),
            with_passkey("bob-login", "https://example.com", bob),
            with_passkey("carol-login", "https://other.test", carol),
        ],
    );
    let vault = open_primary(&container);
    (container, vault, alice_key)
}

#[test]
fn a_site_lists_its_own_passkeys_newest_first() {
    let (_container, vault, _) = two_accounts();

    let accounts = vault.passkeys_for(RP_ID.into(), vec![]).unwrap();
    assert_eq!(
        accounts,
        [
            PasskeyAccount {
                record: "default/bob-login".into(),
                credential_id: b"cred-bob".to_vec(),
                user_name: "bob".into(),
                user_display_name: "bob Example".into(),
                created_at: Some("2025-01-01T00:00:00Z".into()),
                lockbox: None,
            },
            PasskeyAccount {
                record: "default/alice-login".into(),
                credential_id: b"cred-alice".to_vec(),
                user_name: "alice".into(),
                user_display_name: "alice Example".into(),
                created_at: Some("2024-01-01T00:00:00Z".into()),
                lockbox: None,
            },
        ]
    );
    // A passkey is its rpId's alone: not a subdomain's, not another site's.
    assert!(vault
        .passkeys_for("login.example.com".into(), vec![])
        .unwrap()
        .is_empty());
    let other = vault.passkeys_for("other.test".into(), vec![]).unwrap();
    assert_eq!(other.len(), 1);
    assert_eq!(other[0].user_name, "carol");
}

#[test]
fn the_allow_list_decides_what_is_offered_and_what_signs() {
    let (_container, vault, alice_key) = two_accounts();
    let alice = b"cred-alice".to_vec();
    let unknown = b"someone else's".to_vec();

    let offered = vault
        .passkeys_for(RP_ID.into(), vec![alice.clone()])
        .unwrap();
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].user_name, "alice");
    assert!(vault
        .passkeys_for(RP_ID.into(), vec![unknown.clone()])
        .unwrap()
        .is_empty());

    // One account left, so nothing to pick.
    let hash = client_data_hash("alice");
    let asserted = vault
        .assert_passkey(assertion(&hash, &[alice], None))
        .unwrap();
    verify_assertion(&alice_key, &asserted, &hash);
    assert_eq!(asserted.user_handle, b"alice");

    assert!(matches!(
        vault.assert_passkey(assertion(&hash, &[unknown], None)),
        Err(AutofillError::NotFound)
    ));
}

#[test]
fn with_two_accounts_the_record_picks_which_signs() {
    let (_container, vault, alice_key) = two_accounts();

    // The older account: not the one the library would have taken.
    let hash = client_data_hash("pick");
    let asserted = vault
        .assert_passkey(assertion(&hash, &[], Some("default/alice-login")))
        .unwrap();
    assert_eq!(asserted.credential_id, b"cred-alice");
    assert_eq!(asserted.user_handle, b"alice");
    verify_assertion(&alice_key, &asserted, &hash);

    // Two accounts and no pick is not a guess.
    assert!(matches!(
        vault.assert_passkey(assertion(&hash, &[], None)),
        Err(AutofillError::Denied)
    ));
    // A record with no passkey for the site, or of another workspace.
    for record in ["default/carol-login", "default/gone", "w2/alice-login"] {
        assert!(
            matches!(
                vault.assert_passkey(assertion(&hash, &[], Some(record))),
                Err(AutofillError::NotFound)
            ),
            "{record}"
        );
    }
}

// A second passkey for the site lands on the login it already has, so one
// record names both; the credential id in the allow list names the passkey.
#[test]
fn one_login_with_two_passkeys_signs_with_the_one_named() {
    let (_container, vault) = empty_vault();
    let first = vault.register_passkey(registration("alice", &[])).unwrap();
    let first_key = verify_registration(&first);
    vault.register_passkey(registration("bob", &[])).unwrap();

    let accounts = vault.passkeys_for(RP_ID.into(), vec![]).unwrap();
    assert_eq!(accounts.len(), 2);
    assert_eq!(accounts[0].record, accounts[1].record);
    assert_eq!(accounts[1].user_name, "alice", "newest first");

    let hash = client_data_hash("first");
    let asserted = vault
        .assert_passkey(assertion(
            &hash,
            std::slice::from_ref(&first.credential_id),
            Some(&accounts[1].record),
        ))
        .unwrap();
    assert_eq!(asserted.credential_id, first.credential_id);
    assert_eq!(asserted.user_handle, b"handle-alice");
    verify_assertion(&first_key, &asserted, &hash);
}
