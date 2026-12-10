use zeroize::Zeroizing;

use super::*;
use crate::crypto::KdfParams;
use crate::models::{Entry, ExtraField, Passkey, PasswordHistoryItem};
use crate::workspace::{dir_of, PRIMARY_ID};

const SOURCE: u8 = 1;
const TARGET: u8 = 2;

fn key(byte: u8) -> VaultKey {
    VaultKey::from_material(Zeroizing::new(vec![byte; 32]), true)
}

fn store_in(dir: &Path, byte: u8) -> SqliteStore {
    std::fs::create_dir_all(dir).unwrap();
    SqliteStore::open(&dir.join(storage::DB_FILE), &*key(byte).sqlcipher_key()).unwrap()
}

// A login with everything an item can hold beside its fields: a custom field,
// a password it had before, a passkey with its private key, a tag.
fn login(id: &str) -> Entry {
    Entry {
        id: id.into(),
        kind: "login".into(),
        title: "Bank".into(),
        username: Some("alice".into()),
        password: Some("now".into()),
        website: Some("https://bank.example/login".into()),
        tags: Some(vec!["money".into()]),
        extra: Some(vec![ExtraField {
            label: "PIN".into(),
            value: "1234".into(),
            secret: true,
            ..ExtraField::default()
        }]),
        password_history: Some(vec![PasswordHistoryItem {
            password: "before".into(),
            replaced_at: "2026-01-01T00:00:00.000Z".into(),
        }]),
        passkeys: Some(vec![Passkey {
            credential_id: "cred".into(),
            rp_id: "bank.example".into(),
            rp_name: None,
            user_handle: "dWgx".into(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            private_key: "the-private-key".into(),
            counter: 3,
            created_at: None,
        }]),
        created_at: Some("2025-06-01T00:00:00.000Z".into()),
        updated_at: Some("2025-06-02T00:00:00.000Z".into()),
        ..Entry::default()
    }
}

fn save(store: &SqliteStore, byte: u8, entry: &Entry) {
    let payload = key(byte).payload_cipher().seal(entry).unwrap();
    store
        .upsert(&migrate::build_record(entry, payload).unwrap())
        .unwrap();
}

fn attach(store: &SqliteStore, byte: u8, entry_id: &str, file_id: &str, bytes: &[u8]) {
    let blob = key(byte)
        .attachment_cipher()
        .unwrap()
        .seal(file_id, bytes)
        .unwrap();
    store
        .insert_attachment(&Attachment {
            meta: AttachmentMeta {
                id: file_id.into(),
                entry_id: entry_id.into(),
                name: "scan.pdf".into(),
                mime: Some("application/pdf".into()),
                size: bytes.len() as i64,
                created_at: 0,
                updated_at: 0,
                deleted_at: None,
            },
            blob,
        })
        .unwrap();
}

/// The open lockbox: a session over a store in `dir` holding the starred login
/// `it1` with a file.
fn open_source(dir: &Path) -> (AppState, Epoch) {
    let store = store_in(dir, SOURCE);
    save(&store, SOURCE, &login("it1"));
    store.set_favorite("it1", true).unwrap();
    attach(&store, SOURCE, "it1", "f1", b"hello");
    let state = AppState::default();
    let epoch = {
        let mut session = state.session.lock().unwrap();
        session.set(key(SOURCE), store, false);
        session.epoch()
    };
    (state, epoch)
}

fn with_source<T>(state: &AppState, read: impl FnOnce(&SqliteStore) -> T) -> T {
    read(state.session.lock().unwrap().store().unwrap())
}

fn run(
    state: &AppState,
    epoch: Epoch,
    ids: &[&str],
    to: &mut Destination,
    mode: Mode,
) -> TransferReport {
    let ids: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
    transfer_all(
        state,
        epoch,
        &ids,
        &Ciphers::of(&key(SOURCE)),
        to,
        mode,
        |moved| remove_moved(state, epoch, moved),
    )
    .0
}

// The id of the one live item in `store`.
fn only(store: &SqliteStore) -> String {
    let rows = store.list().unwrap();
    assert_eq!(rows.len(), 1);
    rows[0].id.clone()
}

fn unsealed(store: &SqliteStore, id: &str) -> Entry {
    let record = store.get(id).unwrap().unwrap();
    key(TARGET)
        .payload_cipher()
        .unseal(&record.id, &record.payload)
        .unwrap()
}

fn file_of(store: &SqliteStore, entry_id: &str) -> (AttachmentMeta, Vec<u8>) {
    let metas = store.list_attachments(entry_id).unwrap();
    assert_eq!(metas.len(), 1);
    let file = store.get_attachment(&metas[0].id).unwrap().unwrap();
    let bytes = key(TARGET)
        .attachment_cipher()
        .unwrap()
        .unseal(&file.meta.id, &file.blob)
        .unwrap();
    (file.meta, bytes.to_vec())
}

// Everything the item holds arrives under the other lockbox's key, under the
// an id of its own, with a new modification time; the file is sealed afresh
// under an id of its own too.
#[test]
fn a_moved_item_arrives_whole_under_the_other_lockboxs_key() {
    let (source_dir, target_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = open_source(source_dir.path());
    let target = store_in(target_dir.path(), TARGET);
    let mut to = Destination::new(&target, &key(TARGET)).unwrap();

    let report = run(&state, epoch, &["it1"], &mut to, Mode::Move);

    assert_eq!(report.done, ["it1"]);
    assert!(report.failed.is_empty());
    // Under an id of its own there: one it shared with the row it left could
    // lose to an emptied row of that id the other lockbox has yet to pull.
    let moved = only(&target);
    assert_ne!(moved, "it1");
    let entry = unsealed(&target, &moved);
    assert_eq!(entry.password.as_deref(), Some("now"));
    assert_eq!(entry.extra.as_ref().unwrap()[0].value, "1234");
    assert_eq!(
        entry.password_history.as_ref().unwrap()[0].password,
        "before"
    );
    assert_eq!(
        entry.passkeys.as_ref().unwrap()[0].private_key,
        "the-private-key"
    );
    assert_eq!(entry.tags.as_deref(), Some(&["money".to_string()][..]));
    let row = target.row_meta(&moved).unwrap().unwrap();
    assert!(row.favorite);
    assert!(row.has_passkey);
    assert_eq!(row.username.as_deref(), Some("alice"));
    assert_eq!(row.created_at, 1_748_736_000_000);
    assert!(row.updated_at > 1_748_822_400_000);
    let (meta, bytes) = file_of(&target, &moved);
    assert_eq!(bytes, b"hello");
    assert_eq!(meta.name, "scan.pdf");
    assert_ne!(meta.id, "f1");
    // Not under the open lockbox's key any more.
    let record = target.get(&moved).unwrap().unwrap();
    assert!(key(SOURCE)
        .payload_cipher()
        .unseal(&moved, &record.payload)
        .is_err());
}

// The source keeps no restorable copy, and the emptied row it keeps instead
// is what its sync pack carries: a device still holding the item loses it at
// its next merge, file and all.
#[test]
fn a_moved_item_leaves_no_archive_and_its_removal_travels_in_the_sync_export() {
    let (source_dir, target_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let peer_dir = tempfile::tempdir().unwrap();
    let (state, epoch) = open_source(source_dir.path());
    let peer = store_in(peer_dir.path(), SOURCE);
    with_source(&state, |source| {
        peer.merge(
            &source.export_for_sync().unwrap(),
            &source.export_attachments_for_sync().unwrap(),
            &[],
        )
        .unwrap();
    });
    let target = store_in(target_dir.path(), TARGET);
    let mut to = Destination::new(&target, &key(TARGET)).unwrap();

    run(&state, epoch, &["it1"], &mut to, Mode::Move);

    let (records, files) = with_source(&state, |source| {
        assert!(source.get("it1").unwrap().is_none());
        assert!(source.list_deleted().unwrap().is_empty());
        (
            source.export_for_sync().unwrap(),
            source.export_attachments_for_sync().unwrap(),
        )
    });
    let shell = records.iter().find(|r| r.id == "it1").unwrap();
    assert!(shell.deleted_at.is_some());
    assert!(shell.payload.is_empty());
    assert!(files.iter().all(|f| f.blob.is_empty()));

    assert!(peer.get("it1").unwrap().is_some());
    peer.merge(&records, &files, &[]).unwrap();
    assert!(peer.get("it1").unwrap().is_none());
    assert!(peer.list_deleted().unwrap().is_empty());
    assert!(peer.list_attachments("it1").unwrap().is_empty());
}

// A copy is a new item under a new id, made now; the original stays as it was.
#[test]
fn a_copy_is_a_new_item_and_the_original_stays() {
    let (source_dir, target_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = open_source(source_dir.path());
    let target = store_in(target_dir.path(), TARGET);
    let mut to = Destination::new(&target, &key(TARGET)).unwrap();

    let report = run(&state, epoch, &["it1"], &mut to, Mode::Copy);

    assert_eq!(report.done, ["it1"]);
    let rows = target.list().unwrap();
    assert_eq!(rows.len(), 1);
    let copy = &rows[0];
    assert_ne!(copy.id, "it1");
    assert!(copy.favorite);
    assert!(copy.created_at > 1_748_736_000_000);
    let entry = unsealed(&target, &copy.id);
    assert_eq!(
        entry.passkeys.as_ref().unwrap()[0].private_key,
        "the-private-key"
    );
    assert_eq!(file_of(&target, &copy.id).1, b"hello");
    with_source(&state, |source| {
        assert!(source.get("it1").unwrap().is_some());
        assert_eq!(source.list_attachments("it1").unwrap().len(), 1);
    });
}

// An item whose files do not fit what is left of the other lockbox's budget
// stays where it is, and the rest of the batch goes on.
#[test]
fn an_item_past_the_other_lockboxs_file_budget_is_refused_and_the_rest_go() {
    let (source_dir, target_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = open_source(source_dir.path());
    with_source(&state, |source| save(source, SOURCE, &login("it2")));
    let target = store_in(target_dir.path(), TARGET);
    let mut to = Destination::new(&target, &key(TARGET)).unwrap();
    assert_eq!(to.room, MAX_VAULT_ATTACHMENT_BYTES);
    to.room = 4;

    let report = run(&state, epoch, &["it1", "it2"], &mut to, Mode::Move);

    assert_eq!(report.done, ["it2"]);
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].id, "it1");
    assert!(!report.failed[0].in_both);
    assert!(matches!(report.failed[0].error, Error::VaultFull));
    assert_eq!(target.list().unwrap().len(), 1);
    with_source(&state, |source| {
        assert!(source.get("it1").unwrap().is_some());
        assert_eq!(source.list_attachments("it1").unwrap().len(), 1);
    });
}

// A write the other lockbox refuses changes nothing: the item is where it was.
#[test]
fn a_failed_write_to_the_other_lockbox_changes_nothing() {
    let (source_dir, target_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = open_source(source_dir.path());
    let target = store_in(target_dir.path(), TARGET);
    let mut to = Destination::new(&target, &key(TARGET)).unwrap();
    // Every use from here on opens the file with a key that does not open it.
    target.park(&[9; 32]);

    let report = run(&state, epoch, &["it1"], &mut to, Mode::Move);

    assert!(report.done.is_empty());
    assert!(!report.failed[0].in_both);
    with_source(&state, |source| {
        assert!(source.get("it1").unwrap().is_some());
        assert_eq!(source.list_attachments("it1").unwrap().len(), 1);
    });
    target.park(&*key(TARGET).sqlcipher_key());
    assert!(target.list().unwrap().is_empty());
}

// The other lockbox has the item; the open one could not let go of it. Both
// hold it, and the report says so.
#[test]
fn a_move_whose_removal_fails_is_reported_as_in_both() {
    let (source_dir, target_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = open_source(source_dir.path());
    let target = store_in(target_dir.path(), TARGET);
    let mut to = Destination::new(&target, &key(TARGET)).unwrap();

    let report = transfer_all(
        &state,
        epoch,
        &["it1".to_string()],
        &Ciphers::of(&key(SOURCE)),
        &mut to,
        Mode::Move,
        |_| Err(Error::Other("disk full".into())),
    )
    .0;

    assert!(report.done.is_empty());
    assert!(report.failed[0].in_both);
    assert_eq!(target.list().unwrap().len(), 1);
    with_source(&state, |source| {
        assert!(source.get("it1").unwrap().is_some())
    });
}

// An edit that lands between the read and the removal would go with the
// removal, so the removal is refused instead.
#[test]
fn an_item_changed_while_it_moves_is_not_removed() {
    let source_dir = tempfile::tempdir().unwrap();
    let (state, epoch) = open_source(source_dir.path());
    let stored = read_stored(&state, epoch, "it1").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    with_source(&state, |source| source.set_favorite("it1", false).unwrap());

    assert!(remove_moved(&state, epoch, &stored).is_err());
    with_source(&state, |source| {
        assert!(source.get("it1").unwrap().is_some())
    });
}

// The shell a move out of the other lockbox left is final in every merge.
// An item moved back has an id of its own, so it does not lose to the shell,
// here or once another device's copy of it is pulled.
#[test]
fn an_item_moved_back_where_it_left_a_shell_is_not_lost_to_it() {
    let (source_dir, target_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = open_source(source_dir.path());
    let target = store_in(target_dir.path(), TARGET);
    save(&target, TARGET, &login("it1"));
    target.delete("it1").unwrap();
    target.purge("it1").unwrap();
    let mut to = Destination::new(&target, &key(TARGET)).unwrap();

    let report = run(&state, epoch, &["it1"], &mut to, Mode::Move);

    assert_eq!(report.done, ["it1"]);
    let rows = target.list().unwrap();
    assert_eq!(rows.len(), 1);
    assert_ne!(rows[0].id, "it1");
    assert!(target.list_deleted().unwrap().is_empty());

    // The shell arriving again from another device leaves the item alone.
    let shell = target
        .export_for_sync()
        .unwrap()
        .into_iter()
        .find(|record| record.id == "it1")
        .unwrap();
    target.merge_records(&[shell]).unwrap();
    assert_eq!(target.list().unwrap().len(), 1);
}

// The removal is one write: where it cannot be made, the item is still in
// the open lockbox as it was, live and with its files, not left in its
// Archive.
#[test]
fn a_removal_is_whole_or_not_at_all() {
    let source_dir = tempfile::tempdir().unwrap();
    let (state, epoch) = open_source(source_dir.path());
    let stored = read_stored(&state, epoch, "it1").unwrap();

    remove_moved(&state, epoch, &stored).unwrap();

    with_source(&state, |source| {
        assert!(source.get("it1").unwrap().is_none());
        assert!(source.list_deleted().unwrap().is_empty());
        assert!(source.list_attachments("it1").unwrap().is_empty());
    });
}

// What is left of a batch belongs to a session that ended: nothing more moves.
#[test]
fn a_batch_stops_when_the_session_ends() {
    let (source_dir, target_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = open_source(source_dir.path());
    let target = store_in(target_dir.path(), TARGET);
    let mut to = Destination::new(&target, &key(TARGET)).unwrap();
    state.session.lock().unwrap().clear_for_test();

    let ids = ["it1".to_string()];
    let (report, stopped) = transfer_all(
        &state,
        epoch,
        &ids,
        &Ciphers::of(&key(SOURCE)),
        &mut to,
        Mode::Move,
        |_| panic!("nothing is removed"),
    );

    assert!(stopped);
    assert!(report.done.is_empty() && report.failed.is_empty());
    assert!(target.list().unwrap().is_empty());
}

// A lock part way through a batch stops it, and says what crossed before it:
// those items are in the other lockbox, which has to sync them.
#[test]
fn a_batch_stopped_part_way_reports_what_crossed() {
    let (source_dir, target_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (state, epoch) = open_source(source_dir.path());
    let target = store_in(target_dir.path(), TARGET);
    let mut to = Destination::new(&target, &key(TARGET)).unwrap();

    let ids = ["it1".to_string(), "it1".to_string()];
    let (report, stopped) = transfer_all(
        &state,
        epoch,
        &ids,
        &Ciphers::of(&key(SOURCE)),
        &mut to,
        Mode::Move,
        |moved| {
            remove_moved(&state, epoch, moved)?;
            state.session.lock().unwrap().clear_for_test();
            Ok(())
        },
    );

    assert!(stopped);
    assert_eq!(report.done, ["it1"]);
    assert_eq!(target.list().unwrap().len(), 1);
}

// The primary, open; a lockbox beside it; and an org lockbox, told by its
// descriptor.
fn lockboxes(root: &Path) -> Registry {
    let org = dir_of(root, "0r61");
    std::fs::create_dir_all(&org).unwrap();
    storage::atomic_write_file(
        &org.join(storage::KDF_SIDECAR_FILE),
        &KdfParams::external("kid", 1).to_json().unwrap(),
    )
    .unwrap();
    serde_json::from_str(
        r#"{"active":"default","workspaces":[
            {"id":"default","name":null},
            {"id":"a1b2","name":"Work"},
            {"id":"0r61","name":"Deploy","server":"https://rowel.acme.example"}
        ]}"#,
    )
    .unwrap()
}

#[test]
fn items_go_only_to_another_lockbox_and_never_into_or_out_of_an_org_one() {
    let root = tempfile::tempdir().unwrap();
    let registry = lockboxes(root.path());
    let root = root.path();

    assert_eq!(
        target_of(root, &registry, PRIMARY_ID, "a1b2").unwrap(),
        dir_of(root, "a1b2")
    );
    assert!(matches!(
        target_of(root, &registry, PRIMARY_ID, "0r61"),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        target_of(root, &registry, "0r61", "a1b2"),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        target_of(root, &registry, PRIMARY_ID, PRIMARY_ID),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        target_of(root, &registry, PRIMARY_ID, "gone"),
        Err(Error::NotFound)
    ));
}

// Search lists the live rows of a lockbox its key opens, and passes over one
// it does not open and one that has no database, without making one.
#[test]
fn search_lists_live_rows_and_passes_over_a_lockbox_it_cannot_open() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path(), TARGET);
    storage::atomic_write_file(
        &dir.path().join(storage::KDF_SIDECAR_FILE),
        &KdfParams::default_argon2id().to_json().unwrap(),
    )
    .unwrap();
    save(&store, TARGET, &login("live"));
    save(&store, TARGET, &login("archived"));
    store.delete("archived").unwrap();
    drop(store);
    let held = |byte: u8, dir: &Path| Held {
        id: "a1b2".into(),
        name: None,
        dir: dir.to_path_buf(),
        material: Zeroizing::new(vec![byte; 32]),
    };

    let rows = rows_of(&held(TARGET, dir.path()));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].entry.id, "live");
    assert_eq!(rows[0].workspace_id, "a1b2");
    let json = serde_json::to_value(&rows[0]).unwrap();
    assert_eq!(json["workspaceId"], "a1b2");
    assert_eq!(json["title"], "Bank");
    assert!(json.get("password").is_none());

    assert!(rows_of(&held(SOURCE, dir.path())).is_empty());
    let empty = tempfile::tempdir().unwrap();
    assert!(rows_of(&held(TARGET, empty.path())).is_empty());
    assert!(!empty.path().join(storage::DB_FILE).exists());
}
