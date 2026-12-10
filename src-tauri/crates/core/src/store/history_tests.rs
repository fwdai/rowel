//! Items' past versions: which writes keep one, which do not, and where they
//! go.

use std::path::PathBuf;

use super::{migrate, Record, SqliteStore, VaultStore, VERSIONS_KEPT};
use crate::crypto::{self, KdfParams, PayloadCipher, VaultKey};
use crate::models::Entry;

const KEY: &[u8] = &[0x22; 32];

fn store() -> (tempfile::TempDir, SqliteStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("vault.db"), KEY).unwrap();
    (dir, store)
}

fn cipher() -> PayloadCipher {
    let params = KdfParams::argon2id(b"salt-history-0123456789", 256, 1, 1);
    VaultKey::Argon2 {
        master: crypto::derive(b"pw", &params).unwrap(),
    }
    .payload_cipher()
}

fn login(password: &str, updated_at: &str) -> Entry {
    serde_json::from_value(serde_json::json!({
        "id": "1", "type": "login", "title": "Site",
        "website": "https://ex.com", "username": "alice",
        "password": password, "updatedAt": updated_at
    }))
    .unwrap()
}

fn sealed(cipher: &PayloadCipher, entry: &Entry) -> Record {
    migrate::build_record(entry, cipher.seal(entry).unwrap()).unwrap()
}

// A row as sync and import carry it: its own stamp, and an opaque payload.
fn row(payload: &[u8], updated_at: i64) -> Record {
    Record {
        updated_at,
        created_at: 1,
        deleted_at: None,
        ..migrate::build_record(&login("x", "2026-01-01T00:00:00Z"), payload.to_vec()).unwrap()
    }
}

fn payloads(store: &SqliteStore, id: &str) -> Vec<Vec<u8>> {
    store
        .versions(id)
        .unwrap()
        .iter()
        .map(|v| store.version(id, v.id).unwrap().unwrap().payload)
        .collect()
}

fn password_of(cipher: &PayloadCipher, payload: &[u8]) -> String {
    cipher.unseal("1", payload).unwrap().password.unwrap()
}

// A save that replaces what the item holds keeps the stored payload, byte for
// byte, and the list row says the item has history.
#[test]
fn a_save_keeps_what_it_replaces_as_it_was_stored() {
    let (_dir, store) = store();
    let cipher = cipher();
    let first = sealed(&cipher, &login("one", "2026-01-01T00:00:00Z"));
    store.save(&first, &migrate::same_item(&cipher)).unwrap();
    assert!(store.versions("1").unwrap().is_empty());
    assert!(!store.list().unwrap()[0].has_history);

    let second = sealed(&cipher, &login("two", "2026-01-02T00:00:00Z"));
    store.save(&second, &migrate::same_item(&cipher)).unwrap();

    assert_eq!(payloads(&store, "1"), [first.payload]);
    assert_eq!(password_of(&cipher, &payloads(&store, "1")[0]), "one");
    assert!(store.list().unwrap()[0].has_history);
    assert!(store.row_meta("1").unwrap().unwrap().has_history);
}

// The same item sealed again — a fresh nonce, a new save stamp — is no
// version; nor is a write of the same bytes, nor a change to the star.
#[test]
fn a_save_that_changes_nothing_keeps_no_version() {
    let (_dir, store) = store();
    let cipher = cipher();
    let same = migrate::same_item(&cipher);
    store
        .save(
            &sealed(&cipher, &login("one", "2026-01-01T00:00:00Z")),
            &same,
        )
        .unwrap();
    let again = sealed(&cipher, &login("one", "2026-03-01T00:00:00Z"));
    store.save(&again, &same).unwrap();
    store.upsert(&again).unwrap();
    store.set_favorite("1", true).unwrap();

    assert!(store.versions("1").unwrap().is_empty());
    assert!(!store.list().unwrap()[0].has_history);
}

// Ten are kept, newest first; the eleventh edit drops the oldest.
#[test]
fn an_item_keeps_its_last_ten_versions() {
    let (_dir, store) = store();
    let cipher = cipher();
    let same = migrate::same_item(&cipher);
    for n in 0..=VERSIONS_KEPT + 1 {
        let entry = login(&format!("pw{n}"), "2026-01-01T00:00:00Z");
        store.save(&sealed(&cipher, &entry), &same).unwrap();
    }

    let kept: Vec<String> = payloads(&store, "1")
        .iter()
        .map(|p| password_of(&cipher, p))
        .collect();
    assert_eq!(kept.len(), VERSIONS_KEPT);
    assert_eq!(kept.first().map(String::as_str), Some("pw10"));
    assert_eq!(kept.last().map(String::as_str), Some("pw1"));
    let metas = store.versions("1").unwrap();
    assert!(metas
        .windows(2)
        .all(|w| w[0].replaced_at >= w[1].replaced_at));
}

// Archiving keeps an item's history; deleting it for good takes it, as does
// reclaiming its tombstone.
#[test]
fn a_purge_deletes_the_versions_and_an_archive_keeps_them() {
    let (_dir, store) = store();
    for (id, payload) in [("0", b"a"), ("0", b"b"), ("1", b"c"), ("1", b"d")] {
        store
            .upsert(&Record {
                id: id.into(),
                ..row(payload, 0)
            })
            .unwrap();
    }
    assert_eq!(store.versions("0").unwrap().len(), 1);
    assert_eq!(store.versions("1").unwrap().len(), 1);

    store.delete("0").unwrap();
    assert_eq!(
        store.versions("0").unwrap().len(),
        1,
        "an archive keeps them"
    );
    store.purge("0").unwrap();
    assert!(store.versions("0").unwrap().is_empty());

    // A purge of a live item purges nothing, and takes nothing.
    store.purge("1").unwrap();
    assert_eq!(store.versions("1").unwrap().len(), 1);
    store.delete("1").unwrap();
    store.purge_tombstones_before(i64::MAX).unwrap();
    assert!(store.versions("1").unwrap().is_empty());
}

// An item that moved to another lockbox is taken out in one write, and its
// history here goes with it.
#[test]
fn an_item_taken_out_for_good_takes_its_versions() {
    let (_dir, store) = store();
    for (id, payload) in [("0", b"a"), ("0", b"b"), ("1", b"c"), ("1", b"d")] {
        store
            .upsert(&Record {
                id: id.into(),
                ..row(payload, 0)
            })
            .unwrap();
    }

    store.delete_for_good("0").unwrap();

    assert!(store.versions("0").unwrap().is_empty());
    assert_eq!(store.versions("1").unwrap().len(), 1);
}

// The sync merge's loser is kept: what this device held, replaced by a later
// edit from another. A judge that unseals says when a row holds the same item,
// under the same stamp (that edit re-sealed) or a later one, and those keep
// none.
#[test]
fn a_merge_keeps_the_local_row_it_replaces() {
    let (_dir, store) = store();
    let cipher = cipher();
    let mine = Record {
        updated_at: 100,
        ..sealed(&cipher, &login("mine", "2026-01-01T00:00:00Z"))
    };
    store.import(std::slice::from_ref(&mine)).unwrap();

    let resealed = Record {
        updated_at: 100,
        ..sealed(&cipher, &login("mine", "2026-01-01T00:00:00Z"))
    };
    store
        .merge_judged(
            std::slice::from_ref(&resealed),
            &[],
            &[],
            &migrate::same_item(&cipher),
        )
        .unwrap();
    assert!(
        store.versions("1").unwrap().is_empty(),
        "the same edit re-sealed"
    );

    let restamped = Record {
        updated_at: 150,
        ..sealed(&cipher, &login("mine", "2026-01-05T00:00:00Z"))
    };
    store
        .merge_judged(
            std::slice::from_ref(&restamped),
            &[],
            &[],
            &migrate::same_item(&cipher),
        )
        .unwrap();
    assert!(store.versions("1").unwrap().is_empty(), "the same item");

    let theirs = Record {
        updated_at: 200,
        ..sealed(&cipher, &login("theirs", "2026-01-09T00:00:00Z"))
    };
    store
        .merge_judged(
            std::slice::from_ref(&theirs),
            &[],
            &[],
            &migrate::same_item(&cipher),
        )
        .unwrap();
    assert_eq!(payloads(&store, "1"), [restamped.payload]);
    assert_eq!(store.get("1").unwrap().unwrap().payload, theirs.payload);

    // A losing row leaves the history alone; a purge that wins takes it.
    store
        .merge_records(&[Record {
            updated_at: 50,
            ..row(b"old", 50)
        }])
        .unwrap();
    assert_eq!(store.versions("1").unwrap().len(), 1);
    let shell = Record {
        payload: Vec::new(),
        deleted_at: Some(300),
        ..row(b"", 300)
    };
    store.merge_records(&[shell]).unwrap();
    assert!(store.versions("1").unwrap().is_empty());
}

// Two devices that saved different edits in the same millisecond: the merge
// orders them by their hashes, and whichever way it falls, the edit it puts
// another over is kept. A merger that cannot unseal takes an equal stamp for a
// re-seal, as a re-key's is.
#[test]
fn a_merge_keeps_the_loser_of_two_edits_under_one_stamp() {
    let cipher = cipher();
    let at = |password: &str| Record {
        updated_at: 100,
        ..sealed(&cipher, &login(password, "2026-01-01T00:00:00Z"))
    };
    let (a, b) = (at("mine"), at("theirs"));

    let mut replaced = 0;
    for (held, incoming) in [(&a, &b), (&b, &a)] {
        let (_dir, store) = store();
        store.import(std::slice::from_ref(held)).unwrap();
        store
            .merge_judged(
                std::slice::from_ref(incoming),
                &[],
                &[],
                &migrate::same_item(&cipher),
            )
            .unwrap();
        if store.get("1").unwrap().unwrap().payload == incoming.payload {
            assert_eq!(payloads(&store, "1"), std::slice::from_ref(&held.payload));
            replaced += 1;
        } else {
            assert!(store.versions("1").unwrap().is_empty());
        }
    }
    assert_eq!(
        replaced, 1,
        "one order of the two puts a row over the other"
    );

    let (_dir, store) = store();
    store.import(std::slice::from_ref(&a)).unwrap();
    store.merge_records(std::slice::from_ref(&b)).unwrap();
    assert!(store.versions("1").unwrap().is_empty());
}

// An import is a write like any other: a row under another stamp is an edit,
// and one under the stamp it had — what a re-key writes — is not.
#[test]
fn an_import_keeps_a_version_only_of_another_edit() {
    let (_dir, store) = store();
    store.import(&[row(b"one", 100)]).unwrap();
    store.import(&[row(b"one-resealed", 100)]).unwrap();
    assert!(store.versions("1").unwrap().is_empty());
    store.import(&[row(b"two", 200)]).unwrap();
    assert_eq!(payloads(&store, "1"), [b"one-resealed".to_vec()]);
}

// A re-key writes every version's payload back under its id, the rest of the
// row as it was.
#[test]
fn versions_are_resealed_in_place() {
    let (_dir, store) = store();
    store.upsert(&row(b"one", 0)).unwrap();
    store.upsert(&row(b"two", 0)).unwrap();
    let mut all = store.all_versions().unwrap();
    assert_eq!(all.len(), 1);
    let before = all[0].clone();
    all[0].payload = b"one, re-sealed".to_vec();
    store.reseal_versions(&all).unwrap();

    let after = store.version("1", before.id).unwrap().unwrap();
    assert_eq!(after.payload, b"one, re-sealed");
    assert_eq!(
        (after.entry_id, after.replaced_at),
        (before.entry_id, before.replaced_at)
    );
    assert_eq!(store.version("2", before.id).unwrap(), None);
}

// Forgetting writes the item and takes every version with it, keeping none
// of what it replaced.
#[test]
fn a_save_that_forgets_leaves_no_version() {
    let (_dir, store) = store();
    store.upsert(&row(b"one", 0)).unwrap();
    store.upsert(&row(b"two", 0)).unwrap();
    store.save_forgetting_versions(&row(b"three", 0)).unwrap();
    assert!(store.versions("1").unwrap().is_empty());
    assert_eq!(store.get("1").unwrap().unwrap().payload, b"three");
}

// A pack leaves this device: the copy it is made from holds no version, and
// is no bigger for the ones the vault keeps. The vault keeps them.
#[test]
fn a_pack_snapshot_carries_no_version() {
    let (dir, store) = store();
    let big = |n: u8| vec![n; 64 * 1024];
    for n in 0..6 {
        store.upsert(&row(&big(n), 0)).unwrap();
    }
    assert_eq!(store.versions("1").unwrap().len(), 5);

    let full: PathBuf = dir.path().join("full.db");
    store.snapshot_to(&full, KEY).unwrap();
    let packed: PathBuf = dir.path().join("packed.db");
    store.snapshot_for_pack(&packed, KEY).unwrap();

    let copy = SqliteStore::open_snapshot(&packed, KEY).unwrap();
    assert!(copy.all_versions().unwrap().is_empty());
    assert_eq!(
        copy.export_for_sync().unwrap(),
        store.export_for_sync().unwrap()
    );
    drop(copy);
    let size = |p: &PathBuf| std::fs::metadata(p).unwrap().len();
    assert!(
        size(&packed) + 5 * 64 * 1024 <= size(&full),
        "{} vs {}",
        size(&packed),
        size(&full)
    );
    assert_eq!(store.versions("1").unwrap().len(), 5);
}
