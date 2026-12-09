use std::path::Path;

use zeroize::Zeroizing;

use super::*;
use crate::models::Entry;
use crate::store::{migrate, VaultStore};
use rowel_broker::actions::ClientKind;
use rowel_broker::lockbox::write_clients;

const OPEN: u8 = 1;
const WORK: u8 = 2;
const SIDE: u8 = 3;
const GH: &str = "https://github.com/login";
const SEED: &str = "otpauth://totp/GitHub:octo?secret=JBSWY3DPEHPK3PXP";

fn key(byte: u8) -> VaultKey {
    VaultKey::from_material(Zeroizing::new(vec![byte; 32]), true)
}

fn store_in(dir: &Path, byte: u8) -> SqliteStore {
    std::fs::create_dir_all(dir).unwrap();
    SqliteStore::open(
        &dir.join(crate::storage::DB_FILE),
        &*key(byte).sqlcipher_key(),
    )
    .unwrap()
}

fn login(id: &str, website: &str, username: &str, password: &str) -> Entry {
    Entry {
        id: id.into(),
        kind: "login".into(),
        title: id.into(),
        username: Some(username.into()),
        password: Some(password.into()),
        website: Some(website.into()),
        created_at: Some("2025-06-01T00:00:00.000Z".into()),
        updated_at: Some("2025-06-01T00:00:00.000Z".into()),
        ..Entry::default()
    }
}

fn save(store: &SqliteStore, byte: u8, entry: &Entry) {
    let payload = key(byte).payload_cipher().seal(entry).unwrap();
    store
        .upsert(&migrate::build_record(entry, payload).unwrap())
        .unwrap();
}

fn unsealed(dir: &Path, byte: u8, id: &str) -> Entry {
    let store = store_in(dir, byte);
    let record = store.get(id).unwrap().unwrap();
    key(byte)
        .payload_cipher()
        .unseal(&record.id, &record.payload)
        .unwrap()
}

/// A lockbox beside the open one, holding `entries`, with its key: an
/// Argon2id master, which its descriptor beside the database says.
fn lockbox(id: &str, name: Option<&str>, dir: &Path, byte: u8, entries: &[Entry]) -> Held {
    let store = store_in(dir, byte);
    crate::storage::atomic_write_file(
        &dir.join(crate::storage::KDF_SIDECAR_FILE),
        &crate::crypto::KdfParams::default_argon2id()
            .to_json()
            .unwrap(),
    )
    .unwrap();
    for entry in entries {
        save(&store, byte, entry);
    }
    Held {
        id: id.into(),
        name: name.map(String::from),
        dir: dir.to_path_buf(),
        material: Zeroizing::new(vec![byte; 32]),
    }
}

/// An unlocked app whose open lockbox, in `dir`, holds `entries`.
fn unlocked(dir: &Path, entries: &[Entry]) -> (AppState, Epoch) {
    let store = store_in(dir, OPEN);
    for entry in entries {
        save(&store, OPEN, entry);
    }
    let state = AppState::default();
    let epoch = {
        let mut session = state.session.lock().unwrap();
        session.set(key(OPEN), store, false);
        session.epoch()
    };
    (state, epoch)
}

fn lock(state: &AppState) {
    state.session.lock().unwrap().clear_for_test();
}

fn extension(name: &str, key: &str) -> Client {
    Client {
        name: name.into(),
        key: key.into(),
        kind: ClientKind::Extension,
        platform: None,
        created_at_ms: 0,
        last_seen_at_ms: None,
        agent_id: None,
        driven_by_agent: false,
    }
}

const CLAIMED: Option<()> = Some(());
const BUSY: Option<()> = None;

// A login in a lockbox that is not open is offered for its site, under the
// id that names its lockbox, labelled with that lockbox's name — or the
// main lockbox's label, unnamed — and in the order the lockboxes are in.
#[test]
fn another_lockbox_s_login_is_offered_for_its_site_labelled_and_addressed() {
    let (open, work, main) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (state, epoch) = unlocked(open.path(), &[]);
    let answering = Answering {
        epoch,
        ring: 0,
        lockboxes: vec![
            lockbox(
                "w1",
                Some("Work"),
                work.path(),
                WORK,
                &[
                    login("gh", GH, "octocorp", "s3cret"),
                    login("ex", "https://example.com", "x", "y"),
                ],
            ),
            lockbox(
                "default",
                None,
                main.path(),
                SIDE,
                &[login("gh", "github.com", "octocat", "hunter2")],
            ),
        ],
    };

    let logins = answering.logins(&state, CLAIMED, GH, "github.com", "Persönlich");
    let seen: Vec<_> = logins
        .iter()
        .map(|l| (l.id.as_str(), l.lockbox.as_deref(), l.password.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            ("w1:gh", Some("Work"), "s3cret"),
            ("default:gh", Some("Persönlich"), "hunter2"),
        ]
    );
    assert!(answering
        .logins(
            &state,
            CLAIMED,
            "https://other.test",
            "other.test",
            "Personal"
        )
        .is_empty());
}

// One that does not open with its key is passed over, and the rest answer.
#[test]
fn a_lockbox_that_will_not_open_is_left_out() {
    let (open, work, broken) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (state, epoch) = unlocked(open.path(), &[]);
    let mut wrong = lockbox(
        "w2",
        Some("Side"),
        broken.path(),
        SIDE,
        &[login("gh", GH, "a", "b")],
    );
    wrong.material = Zeroizing::new(vec![WORK; 32]);
    let answering = Answering {
        epoch,
        ring: 0,
        lockboxes: vec![
            wrong,
            lockbox(
                "w1",
                Some("Work"),
                work.path(),
                WORK,
                &[login("gh", GH, "c", "d")],
            ),
        ],
    };
    let logins = answering.logins(&state, CLAIMED, GH, "github.com", "Personal");
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].id, "w1:gh");
}

// With a run holding the claim nothing beside the open lockbox is read: no
// login, no code, no client list to keep.
#[test]
fn with_a_run_holding_the_claim_no_other_lockbox_is_read() {
    let (open, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = unlocked(open.path(), &[]);
    let gh = Entry {
        otp: Some(SEED.into()),
        ..login("gh", GH, "octocorp", "s3cret")
    };
    let answering = Answering {
        epoch,
        ring: 0,
        lockboxes: vec![lockbox("w1", Some("Work"), work.path(), WORK, &[gh])],
    };
    assert!(answering
        .logins(&state, BUSY, GH, "github.com", "Personal")
        .is_empty());
    assert_eq!(answering.totp(&state, BUSY, "w1", "gh"), None);
    assert_eq!(answering.clients(&state, BUSY), None);
    assert!(answering.totp(&state, CLAIMED, "w1", "gh").is_some());
}

// A lock while the other lockboxes are read ends the open one's answer too:
// its logins were read before the lock, and none is sent after it.
#[test]
fn a_lock_while_the_others_are_read_sends_no_login_at_all() {
    let open = tempfile::tempdir().unwrap();
    let (state, epoch) = unlocked(open.path(), &[]);
    let read = |id: &str| Login {
        id: id.into(),
        title: "GitHub".into(),
        username: "octocorp".into(),
        password: "s3cret".into(),
        totp: None,
        lockbox: None,
    };

    let both = unless_ended(&state, epoch, vec![read("here")], vec![read("w1:there")]);
    assert_eq!(
        both.iter()
            .map(|login| login.id.as_str())
            .collect::<Vec<_>>(),
        ["here", "w1:there"]
    );

    lock(&state);
    assert!(unless_ended(&state, epoch, vec![read("here")], vec![read("w1:there")]).is_empty());
}

// A lock between finding the lockboxes and reading them ends everything:
// nothing read is handed over, nothing is written, and nothing is kept.
#[test]
fn a_lock_ends_everything_read_beside_the_open_lockbox() {
    let (open, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = unlocked(open.path(), &[]);
    let gh = Entry {
        otp: Some(SEED.into()),
        ..login("gh", GH, "octocorp", "s3cret")
    };
    let held = lockbox("w1", Some("Work"), work.path(), WORK, &[gh]);
    write_clients(&store_in(work.path(), WORK), &[extension("Chrome", "k")]).unwrap();
    let answering = Answering {
        epoch,
        ring: 0,
        lockboxes: vec![held],
    };
    let clients = answering.clients(&state, CLAIMED).unwrap();
    lock(&state);

    assert!(answering
        .logins(&state, CLAIMED, GH, "github.com", "Personal")
        .is_empty());
    assert_eq!(answering.totp(&state, CLAIMED, "w1", "gh"), None);
    assert_eq!(answering.clients(&state, CLAIMED), None);
    answering.remember(&state, &clients);
    assert!(state.answering_clients.lock().unwrap().read.is_none());
    let saved = answering.save(
        &state,
        "w1",
        "gh",
        GH,
        "github.com",
        "octocorp",
        "n3w",
        "2026-12-09T00:00:00.000Z",
    );
    assert_eq!(saved.err(), Some(Code::ActionCancelledOrDenied));
    assert_eq!(
        unsealed(work.path(), WORK, "gh").password.as_deref(),
        Some("s3cret")
    );
}

// The code and an update addressed to a login in one lockbox are that
// lockbox's: another lockbox holding a login under the same id, and the open
// one, are left as they were.
#[test]
fn a_code_and_an_update_land_in_the_lockbox_the_login_is_in_and_nowhere_else() {
    let (open, work, side) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (state, epoch) = unlocked(open.path(), &[login("gh", GH, "octocat", "hunter2")]);
    let coded = Entry {
        otp: Some(SEED.into()),
        ..login("gh", GH, "octocorp", "s3cret")
    };
    let answering = || Answering {
        epoch,
        ring: 0,
        lockboxes: vec![
            lockbox(
                "w1",
                Some("Work"),
                work.path(),
                WORK,
                std::slice::from_ref(&coded),
            ),
            lockbox(
                "w2",
                Some("Side"),
                side.path(),
                SIDE,
                &[login("gh", GH, "sider", "old")],
            ),
        ],
    };

    let code = answering().totp(&state, CLAIMED, "w1", "gh").unwrap();
    assert_eq!(code, rowel_core::otp::code_now(SEED).unwrap().code);
    assert_eq!(answering().totp(&state, CLAIMED, "w2", "gh"), None);

    let (held, _) = answering()
        .save(
            &state,
            "w2",
            "gh",
            GH,
            "github.com",
            "sider",
            "n3w",
            "2026-12-09T00:00:00.000Z",
        )
        .unwrap();
    assert_eq!(held.id, "w2");
    let updated = unsealed(side.path(), SIDE, "gh");
    assert_eq!(updated.password.as_deref(), Some("n3w"));
    assert_eq!(
        updated.updated_at.as_deref(),
        Some("2026-12-09T00:00:00.000Z")
    );
    assert_eq!(updated.password_history.unwrap()[0].password, "old");
    assert_eq!(
        unsealed(work.path(), WORK, "gh").password.as_deref(),
        Some("s3cret")
    );
    let open_row = {
        let session = state.session.lock().unwrap();
        let record = session.store().unwrap().get("gh").unwrap().unwrap();
        key(OPEN)
            .payload_cipher()
            .unseal(&record.id, &record.payload)
            .unwrap()
    };
    assert_eq!(open_row.password.as_deref(), Some("hunter2"));

    // A lockbox that does not answer is no lockbox to save into.
    let refused = answering().save(
        &state,
        "w9",
        "gh",
        GH,
        "github.com",
        "x",
        "y",
        "2026-12-09T00:00:00.000Z",
    );
    assert_eq!(refused.err(), Some(Code::NoValidUuidProvided));
}

// What another lockbox let in admits a person's extension alone; an agent
// and an extension marked as an agent's it let in are not handed over.
#[test]
fn another_lockbox_s_clients_are_its_person_s_extensions() {
    let (open, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = unlocked(open.path(), &[]);
    let held = lockbox("w1", Some("Work"), work.path(), WORK, &[]);
    write_clients(
        &store_in(work.path(), WORK),
        &[
            extension("Chrome", "person"),
            Client {
                kind: ClientKind::Agent,
                ..extension("Claude", "agent")
            },
            Client {
                driven_by_agent: true,
                ..extension("Comet", "marked")
            },
        ],
    )
    .unwrap();
    let answering = Answering {
        epoch,
        ring: 7,
        lockboxes: vec![held],
    };
    let clients = answering.clients(&state, CLAIMED).unwrap();
    assert_eq!(clients, [extension("Chrome", "person")]);
}

// What is kept of the other lockboxes' clients is the session's, under the
// keys and the lockboxes it was read under: a lock, a change of keys or of
// which lockboxes answer reads it again, and a lock drops it.
#[test]
fn the_clients_kept_are_the_session_s_under_its_keys_and_lockboxes() {
    let (open, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = unlocked(open.path(), &[]);
    let ring = state.keyring.lock().unwrap().generation();
    let answering = Answering {
        epoch,
        ring,
        lockboxes: vec![lockbox("w1", Some("Work"), work.path(), WORK, &[])],
    };
    let clients = [extension("Chrome", "person")];
    answering.remember(&state, &clients);
    let kept = |under: &ReadUnder| state.answering_clients.lock().unwrap().get(under);
    assert_eq!(kept(&answering.read_under()).unwrap(), clients);

    let fewer = ReadUnder {
        lockboxes: Vec::new(),
        ..answering.read_under()
    };
    assert_eq!(kept(&fewer), None, "another set of lockboxes answers");

    state.keyring.lock().unwrap().insert("w2", &[9; 32]);
    let rekeyed = ReadUnder {
        ring: state.keyring.lock().unwrap().generation(),
        ..answering.read_under()
    };
    assert_eq!(kept(&rekeyed), None, "the ring's keys changed");
    answering.remember(&state, &clients);
    assert!(
        kept(&rekeyed).is_none(),
        "not kept under keys that have moved on"
    );

    state.answering_clients.lock().unwrap().clear();
    assert!(state.answering_clients.lock().unwrap().read.is_none());
}

// An extension holding a key under an answering lockbox's hash is told that
// hash; one holding none of theirs is told nothing from here.
#[test]
fn the_hash_told_is_an_answering_lockbox_s_the_extension_holds() {
    let (open, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (_state, epoch) = unlocked(open.path(), &[]);
    let answering = Answering {
        epoch,
        ring: 0,
        lockboxes: vec![lockbox("w1", Some("Work"), work.path(), WORK, &[])],
    };
    let work_hash = lockbox_hash("w1");
    assert_eq!(
        answering.hash(&["other".into(), work_hash.clone()]),
        Some(work_hash)
    );
    assert_eq!(answering.hash(&[lockbox_hash("w2")]), None);
}

#[test]
fn an_address_names_its_lockbox_and_item() {
    assert_eq!(address("w1", "a1b2"), "w1:a1b2");
    assert_eq!(addressed("w1:a1b2"), Some(("w1", "a1b2")));
    assert_eq!(addressed("a1b2"), None);
}

// The label of the unnamed main lockbox is the webview's own word for it, in
// every language the app ships, English when the language is not one.
#[test]
fn the_unnamed_main_lockbox_is_labelled_as_the_webview_labels_it() {
    let mut tags: Vec<&str> = UNNAMED.iter().map(|(tag, _)| *tag).collect();
    tags.sort_unstable();
    let mut shipped = locale::SUPPORTED.to_vec();
    shipped.sort_unstable();
    assert_eq!(tags, shipped);
    let catalogues = [
        (
            "en-US",
            include_str!("../../../../src/i18n/locales/en-US.json"),
        ),
        (
            "de-DE",
            include_str!("../../../../src/i18n/locales/de-DE.json"),
        ),
        (
            "fr-FR",
            include_str!("../../../../src/i18n/locales/fr-FR.json"),
        ),
        (
            "pl-PL",
            include_str!("../../../../src/i18n/locales/pl-PL.json"),
        ),
        (
            "pt-BR",
            include_str!("../../../../src/i18n/locales/pt-BR.json"),
        ),
        (
            "ru-RU",
            include_str!("../../../../src/i18n/locales/ru-RU.json"),
        ),
        (
            "sv-SE",
            include_str!("../../../../src/i18n/locales/sv-SE.json"),
        ),
        (
            "tr-TR",
            include_str!("../../../../src/i18n/locales/tr-TR.json"),
        ),
        (
            "uk-UA",
            include_str!("../../../../src/i18n/locales/uk-UA.json"),
        ),
        (
            "zh-CN",
            include_str!("../../../../src/i18n/locales/zh-CN.json"),
        ),
    ];
    for (tag, json) in catalogues {
        let catalogue: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(catalogue["Personal"], unnamed_in(tag), "{tag}");
    }
    assert_eq!(unnamed_in("xx-XX"), "Personal");
}
