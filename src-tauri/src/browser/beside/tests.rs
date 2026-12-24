use std::path::Path;

use zeroize::Zeroizing;

use super::*;
use crate::models::Entry;
use crate::session::Epoch;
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
    let mut entry = Entry::default();
    entry.id = id.into();
    entry.kind = "login".into();
    entry.title = id.into();
    entry.username = Some(username.into());
    entry.password = Some(password.into());
    entry.website = Some(website.into());
    entry.created_at = Some("2025-06-01T00:00:00.000Z".into());
    entry.updated_at = Some("2025-06-01T00:00:00.000Z".into());
    entry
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

/// A lockbox beside the open one, holding `entries`, with its registry record
/// and its key: an Argon2id master, which its descriptor beside the database
/// says. It serves no agents, so a pairing made in it roams.
fn lockbox(
    id: &str,
    name: Option<&str>,
    dir: &Path,
    byte: u8,
    entries: &[Entry],
) -> (Workspace, Held) {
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
    let workspace = Workspace {
        id: id.into(),
        name: name.map(String::from),
        vault_id: None,
        item_count: None,
        color: None,
        agents: false,
        server: None,
        fill_when_not_open: true,
    };
    let held = Held {
        id: id.into(),
        dir: dir.to_path_buf(),
        material: Zeroizing::new(vec![byte; 32]),
    };
    (workspace, held)
}

/// What fills beside the open lockbox in the session at `epoch`, the open
/// one serving no agents.
fn beside(epoch: Epoch, lockboxes: Vec<(Workspace, Held)>) -> Beside {
    Beside {
        epoch,
        open_roams: true,
        lockboxes,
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
        let mut session = state.session.lock();
        session.set(key(OPEN), store, false);
        session.epoch()
    };
    (state, epoch)
}

fn lock(state: &AppState) {
    state.session.lock().clear_for_test();
}

fn extension(name: &str, key: &str) -> Client {
    Client {
        name: name.into(),
        key: key.into(),
        auth_key: None,
        kind: ClientKind::Extension,
        platform: None,
        created_at_ms: 0,
        last_seen_at_ms: None,
        agent_id: None,
        driven_by_agent: false,
        enrolled: false,
    }
}

/// A fill's hold on the lockboxes beside the open one, with nothing in its way.
fn reading(state: &AppState) -> BesideRead<'_> {
    sync::read_beside(state).expect("nothing holds the run claim")
}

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
    let beside = beside(
        epoch,
        vec![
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
    );

    let logins = beside.logins(&state, &reading(&state), GH, "github.com", "Persönlich");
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
    assert!(beside
        .logins(
            &state,
            &reading(&state),
            "https://other.test",
            "other.test",
            "Personal"
        )
        .is_empty());
}

// One that does not open with its key is passed over, and the rest fill.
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
    wrong.1.material = Zeroizing::new(vec![WORK; 32]);
    let beside = beside(
        epoch,
        vec![
            wrong,
            lockbox(
                "w1",
                Some("Work"),
                work.path(),
                WORK,
                &[login("gh", GH, "c", "d")],
            ),
        ],
    );
    let logins = beside.logins(&state, &reading(&state), GH, "github.com", "Personal");
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].id, "w1:gh");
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
    let gh = {
        let mut entry = login("gh", GH, "octocorp", "s3cret");
        entry.otp = Some(SEED.into());
        entry
    };
    let work_lockbox = lockbox("w1", Some("Work"), work.path(), WORK, &[gh]);
    write_clients(&store_in(work.path(), WORK), &[extension("Chrome", "k")]).unwrap();
    let beside = beside(epoch, vec![work_lockbox]);
    let (clients, _) = beside.roaming_clients(&state, &reading(&state)).unwrap();
    lock(&state);

    assert!(beside
        .logins(&state, &reading(&state), GH, "github.com", "Personal")
        .is_empty());
    assert_eq!(beside.totp(&state, &reading(&state), "w1", "gh"), None);
    assert!(beside.roaming_clients(&state, &reading(&state)).is_none());
    beside.remember(&state, &clients);
    assert!(state.roaming_beside.lock().0.is_none());
    let saved = beside.save(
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
    let coded = {
        let mut entry = login("gh", GH, "octocorp", "s3cret");
        entry.otp = Some(SEED.into());
        entry
    };
    let found = || {
        beside(
            epoch,
            vec![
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
        )
    };

    let code = found().totp(&state, &reading(&state), "w1", "gh").unwrap();
    assert_eq!(code, rowel_core::otp::code_now(SEED).unwrap().code);
    assert_eq!(found().totp(&state, &reading(&state), "w2", "gh"), None);

    let (held, _) = found()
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
    assert_eq!(
        updated.password_history.as_ref().unwrap()[0].password,
        "old"
    );
    assert_eq!(
        unsealed(work.path(), WORK, "gh").password.as_deref(),
        Some("s3cret")
    );
    let open_row = {
        let session = state.session.lock();
        let record = session.store().unwrap().get("gh").unwrap().unwrap();
        key(OPEN)
            .payload_cipher()
            .unseal(&record.id, &record.payload)
            .unwrap()
    };
    assert_eq!(open_row.password.as_deref(), Some("hunter2"));

    // A lockbox that does not fill beside the open one is no lockbox to save
    // into.
    let refused = found().save(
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

// A pairing roams from a lockbox that serves no agents, for a person's
// extension alone: an agent and an extension marked as an agent's it let in
// are not handed over. A lockbox with agent access on fills beside the open
// one all the same, and keeps every pairing made in it: its clients are not
// read, and its hash is told to nobody.
#[test]
fn a_pairing_roams_from_a_lockbox_without_agent_access_and_for_a_person_alone() {
    let (open, work, agents) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (state, epoch) = unlocked(open.path(), &[]);
    let work_lockbox = lockbox("w1", Some("Work"), work.path(), WORK, &[]);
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
    let (mut record, held) = lockbox(
        "a1",
        Some("Agents"),
        agents.path(),
        SIDE,
        &[login("gh", GH, "bot", "pw")],
    );
    record.agents = true;
    write_clients(
        &store_in(agents.path(), SIDE),
        &[extension("Comet", "unmarked")],
    )
    .unwrap();
    let beside = beside(epoch, vec![work_lockbox, (record, held)]);

    let (clients, whole) = beside.roaming_clients(&state, &reading(&state)).unwrap();
    assert_eq!(clients, [extension("Chrome", "person")]);
    assert!(whole);
    assert_eq!(
        beside.roaming_hash(&[lockbox_hash("a1"), lockbox_hash("w1")]),
        Some(lockbox_hash("w1"))
    );
    assert_eq!(beside.roaming_hash(&[lockbox_hash("a1")]), None);
    assert_eq!(
        beside
            .logins(&state, &reading(&state), GH, "github.com", "Personal")
            .len(),
        1,
        "it still fills beside the open one"
    );
}

// A read that left a lockbox out says so, so that it is not kept for the
// session in that lockbox's place.
#[test]
fn a_read_that_left_a_lockbox_out_is_not_whole() {
    let (open, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = unlocked(open.path(), &[]);
    let mut wrong = lockbox("w1", Some("Work"), work.path(), WORK, &[]);
    wrong.1.material = Zeroizing::new(vec![SIDE; 32]);
    let (clients, whole) = beside(epoch, vec![wrong])
        .roaming_clients(&state, &reading(&state))
        .unwrap();
    assert!(clients.is_empty());
    assert!(!whole);
}

// What is kept of the roaming pairings is the session's, for the lockboxes
// it was read from: another session or another set of lockboxes reads it
// again, and a lock drops it.
#[test]
fn the_pairings_kept_are_the_session_s_for_the_lockboxes_they_were_read_from() {
    let (open, work) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = unlocked(open.path(), &[]);
    let found = beside(
        epoch,
        vec![lockbox("w1", Some("Work"), work.path(), WORK, &[])],
    );
    let clients = [extension("Chrome", "person")];
    found.remember(&state, &clients);
    let kept = |beside: &Beside| state.roaming_beside.lock().get(beside);
    assert_eq!(kept(&found).unwrap(), clients);

    assert_eq!(
        kept(&beside(epoch, Vec::new())),
        None,
        "another set of lockboxes fills beside the open one"
    );

    lock(&state);
    let next = {
        let mut session = state.session.lock();
        session.set(key(OPEN), store_in(open.path(), OPEN), false);
        session.epoch()
    };
    let again = beside(
        next,
        vec![lockbox("w1", Some("Work"), work.path(), WORK, &[])],
    );
    assert_eq!(kept(&again), None, "another session");
    found.remember(&state, &clients);
    assert_eq!(kept(&again), None, "not kept for a session that is over");
}

#[test]
fn an_address_names_its_lockbox_and_item() {
    assert_eq!(address("w1", "a1b2"), "w1:a1b2");
    assert_eq!(addressed("w1:a1b2"), Some(("w1", "a1b2")));
    assert_eq!(addressed("a1b2"), None);
}
