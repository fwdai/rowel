use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{
    migrate, record_hash, Attachment, AttachmentMeta, AuditCut, AuditRecord, ImageCache, Record,
    SqliteStore, StoreError, VaultStore, SYNC_META_PREFIX,
};
use crate::crypto::{self, KdfParams, VaultKey};
use crate::models::Entry;

const KEY: &[u8] = &[0x11; 32];

// Low-cost Argon2id params keep the key-schedule tests fast; production uses the
// 64 MiB defaults.
fn argon2_params(salt: &[u8]) -> KdfParams {
    KdfParams::argon2id(salt, 256, 1, 1)
}

fn argon2_key(password: &str, params: &KdfParams) -> VaultKey {
    VaultKey::Argon2 {
        master: crypto::derive(password.as_bytes(), params).unwrap(),
    }
}

fn sample_entry() -> Entry {
    serde_json::from_value(serde_json::json!({
        "id": "1", "type": "login", "title": "Site",
        "website": "https://ex.com/login", "username": "alice",
        "password": "s3cret", "tags": ["work"]
    }))
    .unwrap()
}

// A login whose only credential is a passkey: no website and no password, which
// is exactly the shape a Bitwarden import of a passkey-only item lands in.
fn passkey_entry() -> Entry {
    serde_json::from_value(serde_json::json!({
        "id": "p1", "type": "login", "title": "Acme",
        "passkeys": [{
            "credentialId": "Y3JlZDE", "rpId": "acme.test", "rpName": "Acme",
            "userHandle": "dWgx", "userName": "alice",
            "userDisplayName": "Alice", "privateKey": "cGsx"
        }]
    }))
    .unwrap()
}

// A fresh, unique DB path under the temp dir for each test.
fn tmp_db() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "rowel-store-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("vault.db")
}

fn rec(id: &str, payload: &[u8]) -> Record {
    Record {
        id: id.into(),
        kind: "login".into(),
        title: "Example".into(),
        tags: "[\"a\",\"b\"]".into(),
        url_host: "example.com".into(),
        created_at: 0,
        updated_at: 0,
        deleted_at: None,
        payload: payload.to_vec(),
        card_brand: None,
        favorite: false,
        has_passkey: false,
        file_name: None,
        var_count: None,
        username: None,
        doc_type: None,
        doc_country: None,
        url_hosts: None,
        template: None,
    }
}

// A record with the timestamps merge actually reasons about. `created_at` is
// held constant so a differing `updated_at` is the only axis under test.
fn stamped(id: &str, payload: &[u8], updated_at: i64) -> Record {
    Record {
        created_at: 100,
        updated_at,
        ..rec(id, payload)
    }
}

// An ordinary tombstone: `delete` only stamps `deleted_at`, so the payload is
// still there. Keeping it non-empty here is what separates this from the
// content-free shell `purge` leaves behind, which the merge treats as absorbing.
fn tombstone(id: &str, at: i64) -> Record {
    Record {
        deleted_at: Some(at),
        ..stamped(id, b"sealed-payload", at)
    }
}

// Seed rows with their timestamps intact (import, unlike upsert, does not stamp).
fn seeded(recs: &[Record]) -> SqliteStore {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store.import(recs).unwrap();
    store
}

fn row(store: &SqliteStore, id: &str) -> Record {
    store
        .export_for_sync()
        .unwrap()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap()
}

#[test]
fn crud_round_trip() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store.upsert(&rec("1", b"secret-blob")).unwrap();

    let got = store.get("1").unwrap().unwrap();
    assert_eq!(got.id, "1");
    assert_eq!(got.title, "Example");
    assert_eq!(store.list().unwrap().len(), 1);
    assert_eq!(store.get("missing").unwrap(), None);
}

#[test]
fn payload_is_byte_identical() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    // Arbitrary non-utf8 bytes: the store must never interpret the payload.
    let blob: Vec<u8> = (0u16..=255).map(|b| b as u8).collect();
    store.upsert(&rec("1", &blob)).unwrap();
    assert_eq!(store.get("1").unwrap().unwrap().payload, blob);
}

#[test]
fn delete_tombstones_and_hides_from_list() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store.upsert(&rec("1", b"x")).unwrap();
    store.delete("1").unwrap();

    assert!(store.list().unwrap().is_empty());
    assert_eq!(store.get("1").unwrap(), None);

    let exported = store.export_for_sync().unwrap();
    assert_eq!(exported.len(), 1);
    assert!(exported[0].deleted_at.is_some());
}

// The count the lock screen shows is the list's length, never the table's:
// archived rows and purged shells are tombstones, not items.
#[test]
fn count_live_counts_what_the_list_shows() {
    let store = seeded(&[
        rec("1", b"a"),
        rec("2", b"b"),
        tombstone("3", 1_000),
        Record {
            payload: Vec::new(),
            ..tombstone("4", 2_000)
        },
    ]);
    assert_eq!(store.count_live().unwrap(), 2);
    assert_eq!(
        store.count_live().unwrap() as usize,
        store.list().unwrap().len()
    );
}

#[test]
fn list_deleted_lists_tombstones_newest_first() {
    let store = seeded(&[
        stamped("live", b"x", 100),
        Record {
            deleted_at: Some(200),
            ..stamped("old", b"x", 200)
        },
        Record {
            deleted_at: Some(300),
            ..stamped("new", b"x", 300)
        },
    ]);

    let ids: Vec<String> = store
        .list_deleted()
        .unwrap()
        .into_iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(ids, ["new", "old"]);
}

#[test]
fn restore_clears_the_tombstone_and_bumps_updated_at() {
    let store = seeded(&[Record {
        deleted_at: Some(1000),
        ..stamped("1", b"x", 1000)
    }]);

    store.restore("1").unwrap();

    assert_eq!(store.list().unwrap().len(), 1);
    assert!(store.list_deleted().unwrap().is_empty());
    // The bump is what lets the restore beat the tombstone peers still hold.
    assert!(row(&store, "1").updated_at > 1000);
}

#[test]
fn purge_empties_the_row_and_drops_it_from_the_trash() {
    let store = seeded(&[Record {
        deleted_at: Some(1000),
        title: "Secret Thing".into(),
        username: Some("alice".into()),
        doc_type: Some("passport".into()),
        doc_country: Some("UKR".into()),
        ..stamped("1", b"sealed-payload", 1000)
    }]);

    store.purge("1").unwrap();

    // The tombstone stays (sync still needs to know the id is gone) but carries
    // nothing, so the Trash no longer offers it.
    assert!(store.list_deleted().unwrap().is_empty());
    let purged = row(&store, "1");
    assert!(purged.deleted_at.is_some());
    assert!(purged.payload.is_empty());
    assert_eq!(purged.title, "");
    assert_eq!(purged.username, None);
    assert_eq!((purged.doc_type, purged.doc_country), (None, None));
    assert!(purged.updated_at > 1000);
}

#[test]
fn purge_only_touches_tombstones() {
    let store = seeded(&[stamped("1", b"sealed-payload", 1000)]);

    store.purge("1").unwrap();

    assert_eq!(store.get("1").unwrap().unwrap().payload, b"sealed-payload");
}

// A live item taken out for good in one write is left as a delete and then a
// purge leave it: gone from the vault, not in the Trash, an emptied tombstone
// for sync.
#[test]
fn delete_for_good_archives_and_empties_a_live_row_at_once() {
    let store = seeded(&[
        Record {
            title: "Secret Thing".into(),
            username: Some("alice".into()),
            ..stamped("1", b"sealed-payload", 1000)
        },
        stamped("2", b"another", 1000),
    ]);

    store.delete_for_good("1").unwrap();

    assert!(store.get("1").unwrap().is_none());
    assert!(store.list_deleted().unwrap().is_empty());
    let gone = row(&store, "1");
    assert!(gone.deleted_at.is_some());
    assert!(gone.payload.is_empty());
    assert_eq!(gone.title, "");
    assert_eq!(gone.username, None);
    assert_eq!(store.get("2").unwrap().unwrap().payload, b"another");
}

// "Delete forever" has to hold for someone who later gets the database key
// too: the freed ciphertext must be zeroed, not left in a free page until it
// happens to be reused. The pragma is set per connection, so this checks the
// one `open` configures.
#[test]
fn the_store_zeroes_what_it_frees() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    assert_eq!(store.pragma_i64("secure_delete").unwrap(), 1);
}

#[test]
fn purge_beats_a_peer_that_still_holds_the_row() {
    let store = seeded(&[Record {
        deleted_at: Some(1000),
        ..stamped("1", b"sealed-payload", 1000)
    }]);
    store.purge("1").unwrap();

    // The peer never saw the purge and pushes the row back, payload included.
    // A hard DELETE would take it; the stamped empty row must win instead.
    store
        .merge_records(&[Record {
            deleted_at: Some(1000),
            ..stamped("1", b"sealed-payload", 1000)
        }])
        .unwrap();

    assert!(row(&store, "1").payload.is_empty());
    assert!(store.list_deleted().unwrap().is_empty());
}

// The sibling case, and the one last-writer-wins gets wrong: the peer did not
// just re-push the row, it *edited* it after the purge, so its copy is newer.
// LWW would hand the sealed payload back live — "Delete forever" has to beat a
// newer stamp, not merely an equal one.
#[test]
fn purge_beats_a_peer_that_edited_the_row_afterwards() {
    let store = seeded(&[Record {
        deleted_at: Some(1000),
        ..stamped("1", b"sealed-payload", 1000)
    }]);
    store.purge("1").unwrap();

    store
        .merge_records(&[stamped("1", b"edited-after-the-purge", i64::MAX)])
        .unwrap();

    assert!(row(&store, "1").payload.is_empty());
    assert!(row(&store, "1").deleted_at.is_some());
    assert!(store.list().unwrap().is_empty());
    assert!(store.list_deleted().unwrap().is_empty());
}

// The other direction, and the reason the guard is symmetric: the purge has to
// *travel*. Were the shell only absorbing locally, the peer that holds a newer
// edit would keep its payload, the two digests would never match, and the pair
// would push at each other forever.
#[test]
fn a_purged_shell_destroys_the_payload_on_the_peer_too() {
    let purged = seeded(&[Record {
        deleted_at: Some(1000),
        ..stamped("1", b"sealed-payload", 1000)
    }]);
    purged.purge("1").unwrap();
    let peer = seeded(&[stamped("1", b"edited-after-the-purge", i64::MAX)]);

    peer.merge_records(&purged.export_for_sync().unwrap())
        .unwrap();

    assert!(row(&peer, "1").payload.is_empty());
    assert!(peer.list().unwrap().is_empty());
    // Both sides converged on the shell, so nothing is left to push.
    assert_eq!(peer.state_digest().unwrap(), purged.state_digest().unwrap());
    // And replaying it changes nothing.
    assert_eq!(
        peer.merge_records(&purged.export_for_sync().unwrap())
            .unwrap(),
        0
    );
}

#[test]
fn set_favorite_round_trips_and_bumps_updated_at() {
    let store = seeded(&[stamped("1", b"x", 1000)]);
    assert!(!store.list().unwrap()[0].favorite);

    store.set_favorite("1", true).unwrap();

    assert!(store.list().unwrap()[0].favorite);
    // Last-writer-wins on updated_at is the only reason a star propagates.
    assert!(row(&store, "1").updated_at > 1000);

    store.set_favorite("1", false).unwrap();
    assert!(!store.list().unwrap()[0].favorite);
}

// The Trash offers no star (`favorite-toggle` is not rendered on a tombstone),
// so this only guards the store — but the bump would give a deleted row a fresh
// `updated_at` for the sync merge to carry, which is worth refusing outright.
#[test]
fn set_favorite_only_touches_live_rows() {
    let store = seeded(&[Record {
        deleted_at: Some(1000),
        ..stamped("1", b"x", 1000)
    }]);

    store.set_favorite("1", true).unwrap();

    let got = row(&store, "1");
    assert!(!got.favorite);
    assert_eq!(got.updated_at, 1000);
}

// The commands that report back a row they just wrote read it through
// `row_meta`, which — like the write itself — has to see rows `list` hides.
#[test]
fn row_meta_sees_a_tombstone_that_list_hides() {
    let store = seeded(&[stamped("1", b"x", 1000)]);
    store.delete("1").unwrap();

    assert!(store.list().unwrap().is_empty());
    let meta = store.row_meta("1").unwrap().unwrap();
    assert!(meta.deleted_at.is_some());
    assert_eq!(meta.title, "Example");
    assert_eq!(store.row_meta("missing").unwrap(), None);
}

#[test]
fn saving_an_entry_leaves_the_star_alone() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store.upsert(&rec("1", b"x")).unwrap();
    store.set_favorite("1", true).unwrap();

    // An ordinary save carries favorite: false (build_record never reads a star),
    // so `upsert` must not write the column over the top of set_favorite.
    store.upsert(&rec("1", b"edited")).unwrap();

    assert!(store.list().unwrap()[0].favorite);
    assert_eq!(store.get("1").unwrap().unwrap().payload, b"edited");
}

#[test]
fn favorite_travels_through_a_sync_merge() {
    let store = seeded(&[stamped("1", b"x", 1000)]);

    store
        .merge_records(&[Record {
            favorite: true,
            ..stamped("1", b"x", 2000)
        }])
        .unwrap();

    assert!(store.list().unwrap()[0].favorite);
}

#[test]
fn favorite_is_part_of_a_records_identity() {
    let plain = stamped("1", b"x", 1000);
    let starred = Record {
        favorite: true,
        ..plain.clone()
    };
    assert_ne!(record_hash(&plain), record_hash(&starred));
}

#[test]
fn build_record_flags_an_entry_that_holds_a_passkey() {
    let plain = migrate::build_record(&sample_entry(), b"sealed".to_vec()).unwrap();
    assert!(!plain.has_passkey);

    let with_key = migrate::build_record(&passkey_entry(), b"sealed".to_vec()).unwrap();
    assert!(with_key.has_passkey);
}

fn env_entry(file_name: Option<&str>, body: &str) -> Entry {
    let mut value = serde_json::json!({
        "id": "e1", "type": "env", "title": "api · production", "body": body
    });
    if let Some(name) = file_name {
        value["fileName"] = serde_json::Value::String(name.into());
    }
    serde_json::from_value(value).unwrap()
}

// The list subtitle is `fileName · N vars`, drawn from columns so the row needs
// no reveal — so both have to come off the plaintext at save time, and a name
// the file never had has to stay absent rather than read as an empty string.
#[test]
fn build_record_stamps_an_env_files_name_and_variable_count() {
    let body = "# Database\nDATABASE_URL=postgres://x\nexport DB_POOL=10\n\nPORT = 3000 # dev\n";
    let named =
        migrate::build_record(&env_entry(Some(".env.production"), body), b"s".to_vec()).unwrap();
    assert_eq!(named.file_name.as_deref(), Some(".env.production"));
    assert_eq!(named.var_count, Some(3));

    let pasted = migrate::build_record(&env_entry(None, body), b"s".to_vec()).unwrap();
    assert_eq!(pasted.file_name, None);
    assert_eq!(pasted.var_count, Some(3));

    // A blank name is no name.
    let blank = migrate::build_record(&env_entry(Some("  "), body), b"s".to_vec()).unwrap();
    assert_eq!(blank.file_name, None);

    // Every other kind leaves both NULL, so the columns say nothing about it.
    let login = migrate::build_record(&sample_entry(), b"s".to_vec()).unwrap();
    assert_eq!((login.file_name, login.var_count), (None, None));
}

#[test]
fn build_record_stamps_a_logins_username() {
    let login = migrate::build_record(&sample_entry(), b"s".to_vec()).unwrap();
    assert_eq!(login.username.as_deref(), Some("alice"));

    let bare = migrate::build_record(&passkey_entry(), b"s".to_vec()).unwrap();
    assert_eq!(bare.username.as_deref(), Some(""));

    let env = migrate::build_record(&env_entry(None, "A=1\n"), b"s".to_vec()).unwrap();
    assert_eq!(env.username, None);
}

fn identity_entry(doc_type: Option<&str>, country: &str) -> Entry {
    let mut value = serde_json::json!({
        "id": "i1", "type": "identity", "title": "Passport", "country": country
    });
    if let Some(doc_type) = doc_type {
        value["doc_type"] = serde_json::Value::String(doc_type.into());
    }
    serde_json::from_value(value).unwrap()
}

// The type is stamped on every identity, so it is the backfill's marker; the
// country only when it is a code the list can draw a cover for.
#[test]
fn build_record_stamps_an_identitys_document_type_and_country() {
    let stamp = |entry: &Entry| {
        let rec = migrate::build_record(entry, b"s".to_vec()).unwrap();
        (rec.doc_type, rec.doc_country)
    };
    let some = |s: &str| Some(s.to_string());

    assert_eq!(
        stamp(&identity_entry(Some("passport"), " ukr ")),
        (some("passport"), some("UKR"))
    );
    assert_eq!(
        stamp(&identity_entry(Some("id_card"), "United Kingdom")),
        (some("id_card"), None)
    );
    assert_eq!(stamp(&identity_entry(None, "GB")), (some(""), None));
    assert_eq!(stamp(&sample_entry()), (None, None));
}

// The host of every website a page may be offered the login on, each cut the
// way `url_host` is and none twice — not one under the `never` rule; a
// passkey-only login has its rpId, as there. Stamped on every login, so a
// NULL is the backfill's marker.
#[test]
fn build_record_stamps_every_website_host_of_a_login() {
    let hosts = |entry: &Entry| migrate::build_record(entry, b"s".to_vec()).unwrap();
    let login: Entry = serde_json::from_value(serde_json::json!({
        "id": "l1", "type": "login", "title": "Site",
        "website": "https://a.test/login",
        "websites": [
            {"url": "https://a.test/login", "match": "site"},
            {"url": "http://b.test:8080/x", "match": "exact"},
            {"url": "a.test/other", "match": "never"},
            {"url": "https://c.test", "match": "never"},
            {"url": " ", "match": "site"}
        ]
    }))
    .unwrap();
    let record = hosts(&login);
    assert_eq!(record.url_host, "a.test");
    assert_eq!(
        record.url_hosts.as_deref(),
        Some(r#"["a.test","b.test:8080"]"#)
    );

    assert_eq!(
        hosts(&sample_entry()).url_hosts.as_deref(),
        Some(r#"["ex.com"]"#)
    );
    assert_eq!(
        hosts(&passkey_entry()).url_hosts.as_deref(),
        Some(r#"["acme.test"]"#)
    );
    // A rule is a row's own: a URL held under `never` and under `site` is
    // offered by the second, so its host is a candidate.
    let both: Entry = serde_json::from_value(serde_json::json!({
        "id": "l3", "type": "login", "title": "Site",
        "website": "https://d.test",
        "websites": [
            {"url": "https://d.test", "match": "never"},
            {"url": "https://d.test", "match": "site"}
        ]
    }))
    .unwrap();
    assert_eq!(hosts(&both).url_hosts.as_deref(), Some(r#"["d.test"]"#));
    let bare = {
        let mut entry = Entry::default();
        entry.id = "l2".into();
        entry.kind = "login".into();
        entry
    };
    assert_eq!(hosts(&bare).url_hosts.as_deref(), Some("[]"));
    assert_eq!(hosts(&env_entry(None, "A=1\n")).url_hosts, None);
}

// A custom item's template, trimmed, `""` for one made from none; every other
// kind leaves the column NULL.
#[test]
fn build_record_stamps_a_custom_items_template() {
    let custom = |template: Option<&str>| {
        let mut entry = Entry::default();
        entry.id = "c1".into();
        entry.kind = "custom".into();
        entry.title = "Wi-Fi".into();
        entry.template = template.map(Into::into);
        entry
    };
    let stamp = |e: &Entry| migrate::build_record(e, b"s".to_vec()).unwrap().template;
    assert_eq!(stamp(&custom(Some(" wifi "))).as_deref(), Some("wifi"));
    assert_eq!(stamp(&custom(None)).as_deref(), Some(""));
    assert_eq!(stamp(&sample_entry()), None);
}

// The two columns are written, read back, listed and carried by sync like
// the other derived ones.
#[test]
fn the_website_hosts_and_the_template_round_trip_through_the_store() {
    let stamped_row = Record {
        url_hosts: Some(r#"["a.test","b.test"]"#.into()),
        template: Some("wifi".into()),
        ..stamped("1", b"x", 1000)
    };
    let store = seeded(std::slice::from_ref(&stamped_row));
    assert_eq!(store.export_for_sync().unwrap(), vec![stamped_row.clone()]);
    let meta = &store.list().unwrap()[0];
    assert_eq!(meta.url_hosts, stamped_row.url_hosts);
    assert_eq!(meta.template, stamped_row.template);

    store.set_url_hosts("1", r#"["c.test"]"#).unwrap();
    let row = store.get("1").unwrap().unwrap();
    assert_eq!(row.url_hosts.as_deref(), Some(r#"["c.test"]"#));
    assert_eq!(row.updated_at, 1000, "a backfill is not an edit");

    assert_ne!(record_hash(&stamped_row), record_hash(&row));
    let unstamped = Record {
        url_hosts: None,
        template: None,
        ..stamped_row.clone()
    };
    assert!(super::hash::derived_rank(&stamped_row) > super::hash::derived_rank(&unstamped));
}

// What counts as a variable line, and what does not: comments, blank lines,
// a bare word, a name starting with a digit, and `export` glued to `=`.
#[test]
fn env_var_count_reads_assignment_lines_only() {
    let count = |body: &str| migrate::derived_var_count(&env_entry(None, body)).unwrap();
    assert_eq!(count(""), 0);
    assert_eq!(count("# only a comment\n\n"), 0);
    assert_eq!(count("A=1\nB=\n_C = 3\n  export D=4\n"), 4);
    assert_eq!(count("1A=1\nno equals\n=oops\nexport\n"), 0);
    // `export=1` names a variable called `export`; `export  X=1` names `X`.
    assert_eq!(count("export=1\nexport\tX=1\n"), 2);
    // CRLF endings do not break the line walk.
    assert_eq!(count("A=1\r\nB=2\r\n"), 2);
}

// An imported passkey-only login has no website, and the relying-party id is
// the site the credential is bound to — otherwise the row has no subtitle and
// typing the site's name finds nothing.
#[test]
fn build_record_falls_back_to_the_passkeys_rp_id_for_the_host() {
    let record = migrate::build_record(&passkey_entry(), b"sealed".to_vec()).unwrap();
    assert_eq!(record.url_host, "acme.test");

    // A website of its own still wins: it is what the user typed.
    let mut entry = passkey_entry();
    entry.website = Some("https://login.acme.example/in".into());
    let record = migrate::build_record(&entry, b"sealed".to_vec()).unwrap();
    assert_eq!(record.url_host, "login.acme.example");
}

#[test]
fn has_passkey_round_trips_through_upsert_get_and_list() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store
        .upsert(&migrate::build_record(&passkey_entry(), b"sealed".to_vec()).unwrap())
        .unwrap();

    assert!(store.get("p1").unwrap().unwrap().has_passkey);
    assert!(store.list().unwrap()[0].has_passkey);
    assert!(store.row_meta("p1").unwrap().unwrap().has_passkey);
}

// The mirror image of `saving_an_entry_leaves_the_star_alone`: this flag IS
// derived from the payload being written, so removing the last passkey has to
// clear it rather than leave a glyph on a row that no longer has one.
#[test]
fn saving_an_entry_updates_the_passkey_flag() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store
        .upsert(&migrate::build_record(&passkey_entry(), b"sealed".to_vec()).unwrap())
        .unwrap();

    let mut stripped = passkey_entry();
    stripped.passkeys = None;
    store
        .upsert(&migrate::build_record(&stripped, b"sealed".to_vec()).unwrap())
        .unwrap();

    assert!(!store.list().unwrap()[0].has_passkey);
}

#[test]
fn has_passkey_survives_import_and_export_for_sync() {
    let flagged = Record {
        has_passkey: true,
        ..stamped("1", b"x", 1000)
    };
    let store = seeded(std::slice::from_ref(&flagged));

    assert_eq!(store.export_for_sync().unwrap(), vec![flagged]);
    assert!(store.list().unwrap()[0].has_passkey);
}

#[test]
fn has_passkey_is_part_of_a_records_identity() {
    let plain = stamped("1", b"x", 1000);
    let flagged = Record {
        has_passkey: true,
        ..plain.clone()
    };
    assert_ne!(record_hash(&plain), record_hash(&flagged));
}

#[test]
fn upsert_stamps_updated_at() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    // Seed via import so the low timestamp is preserved, then upsert to bump it.
    let mut r = rec("1", b"x");
    r.updated_at = 1000;
    store.import(&[r]).unwrap();

    store.upsert(&rec("1", b"y")).unwrap();
    assert!(store.get("1").unwrap().unwrap().updated_at > 1000);
}

#[test]
fn import_preserves_timestamps() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    let mut r = rec("1", b"x");
    r.created_at = 111;
    r.updated_at = 222;
    store.import(&[r]).unwrap();

    let got = &store.export_for_sync().unwrap()[0];
    assert_eq!(got.created_at, 111);
    assert_eq!(got.updated_at, 222);
}

#[test]
fn meta_get_set() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    assert_eq!(store.meta_get("kdf").unwrap(), None);
    store.meta_set("kdf", "argon2id").unwrap();
    assert_eq!(store.meta_get("kdf").unwrap().as_deref(), Some("argon2id"));
    // Schema DDL versioning lives in `user_version`, not the app `meta` table.
    assert_eq!(store.meta_get("schema_version").unwrap(), None);
}

#[test]
fn meta_set_many_writes_every_pair() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store
        .meta_set_many(&[("vault_name", "Work"), ("vault_name_updated_ms", "7")])
        .unwrap();
    assert_eq!(
        store.meta_get("vault_name").unwrap().as_deref(),
        Some("Work")
    );
    assert_eq!(
        store.meta_get("vault_name_updated_ms").unwrap().as_deref(),
        Some("7")
    );
}

// The point of the batch: a pair that only means anything together must never
// be left half-written. A name under the stamp of the name before it is a
// rename every other device then reads as stale and refuses.
#[test]
fn a_failed_batch_writes_none_of_its_pairs() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store
        .refuse_meta_key_for_test("vault_name_updated_ms")
        .unwrap();

    let failed = store.meta_set_many(&[("vault_name", "Work"), ("vault_name_updated_ms", "7")]);

    assert!(failed.is_err());
    assert_eq!(store.meta_get("vault_name").unwrap(), None);
    assert_eq!(store.meta_get("vault_name_updated_ms").unwrap(), None);
}

// The one open failure that may reach the user as "wrong password": it is the
// only one that names the key, and the only one the unlock lockout counts.
#[test]
fn wrong_key_fails() {
    let path = tmp_db();
    SqliteStore::open(&path, KEY)
        .unwrap()
        .upsert(&rec("1", b"x"))
        .unwrap();
    match SqliteStore::open(&path, &[0x22; 32]) {
        Err(StoreError::WrongKey) => {}
        Err(other) => panic!("expected WrongKey, got error: {other}"),
        Ok(_) => panic!("expected WrongKey, but the open succeeded"),
    }
}

#[test]
fn reopen_after_commit_persists() {
    let path = tmp_db();
    {
        let store = SqliteStore::open(&path, KEY).unwrap();
        store.upsert(&rec("1", b"durable")).unwrap();
    }
    let store = SqliteStore::open(&path, KEY).unwrap();
    assert_eq!(store.get("1").unwrap().unwrap().payload, b"durable");
}

#[cfg(unix)]
#[test]
fn file_mode_is_0600() {
    use std::os::unix::fs::PermissionsExt;
    let path = tmp_db();
    SqliteStore::open(&path, KEY).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn snapshot_is_encrypted_and_reopens() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store.upsert(&rec("1", b"durable")).unwrap();

    let snap = tmp_db().with_file_name("snapshot.db");
    store.snapshot_to(&snap, KEY).unwrap();

    // The snapshot reopens with the same key and carries the committed row.
    let restored = SqliteStore::open(&snap, KEY).unwrap();
    assert_eq!(restored.get("1").unwrap().unwrap().payload, b"durable");
    // It is genuinely encrypted: a wrong key cannot open it.
    assert!(SqliteStore::open(&snap, &[0x22; 32]).is_err());
}

#[test]
fn rekey_reencrypts_db_in_place() {
    let path = tmp_db();
    let store = SqliteStore::open(&path, KEY).unwrap();
    store.upsert(&rec("1", b"durable")).unwrap();

    const KEY2: &[u8] = &[0x22; 32];
    store.rekey(KEY2).unwrap();
    // The live handle keeps working after rekey.
    assert_eq!(store.get("1").unwrap().unwrap().payload, b"durable");
    // Rekey checkpoints: the re-encrypted pages are in the main file and no
    // frame of the old-key database is left behind in the WAL. Without this,
    // `vault.db` alone still opens under the previous password.
    let wal = path.with_file_name("vault.db-wal");
    assert_eq!(wal.metadata().map(|m| m.len()).unwrap_or(0), 0);
    drop(store);

    // Reopening requires the new key; the old key no longer opens it.
    assert!(SqliteStore::open(&path, KEY).is_err());
    let store = SqliteStore::open(&path, KEY2).unwrap();
    assert_eq!(store.get("1").unwrap().unwrap().payload, b"durable");
}

// The one open failure that must NOT read as a wrong key: a vault stamped by
// a newer build (user_version above this binary's migration list).
#[test]
fn future_schema_fails_as_schema_newer_not_wrong_key() {
    let path = tmp_db();
    {
        let store = SqliteStore::open(&path, KEY).unwrap();
        store.set_user_version(99).unwrap();
    }
    match SqliteStore::open(&path, KEY) {
        Err(StoreError::SchemaNewer) => {}
        Err(other) => panic!("expected SchemaNewer, got error: {other}"),
        Ok(_) => panic!("expected SchemaNewer, but the open succeeded"),
    }
}

// A vault a future build migrated to version 99, carrying `floor`.
fn future_db(floor: Option<i64>) -> std::path::PathBuf {
    let path = tmp_db();
    let store = SqliteStore::open(&path, KEY).unwrap();
    store.set_user_version(99).unwrap();
    store.set_reader_floor(floor).unwrap();
    path
}

// The device's own vault is read and written in full, so a floor this build
// is past does not open it: only a snapshot is read on those terms.
#[test]
fn a_reader_floor_opens_a_newer_schema_as_a_snapshot_only() {
    let path = future_db(Some(1));
    assert!(matches!(
        SqliteStore::open(&path, KEY),
        Err(StoreError::SchemaNewer)
    ));
    assert!(SqliteStore::open_snapshot(&path, KEY).is_ok());
}

// A floor is the number of a migration that ran. One that is not, or none at
// all, says nothing this build can go by, and the snapshot is refused.
#[test]
fn a_newer_schema_without_a_floor_that_makes_sense_is_refused() {
    for floor in [None, Some(0), Some(100)] {
        assert!(matches!(
            SqliteStore::open_snapshot(&future_db(floor), KEY),
            Err(StoreError::SchemaNewer)
        ));
    }
}

// A version below zero is one no build ever stamped. It must fail the open,
// not pass for a fully migrated schema.
#[test]
fn a_negative_schema_version_is_refused() {
    let path = tmp_db();
    {
        let store = SqliteStore::open(&path, KEY).unwrap();
        store.set_user_version(-1).unwrap();
    }
    assert!(matches!(
        SqliteStore::open(&path, KEY),
        Err(StoreError::Other(_))
    ));
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const MISS_TTL_MS: i64 = 7 * DAY_MS;

#[test]
fn favicon_round_trips_an_icon_and_a_miss() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    // Nothing recorded is not the same answer as "recorded: no icon".
    assert_eq!(
        store
            .get_image(ImageCache::Favicons, "ex.com", MISS_TTL_MS)
            .unwrap(),
        None
    );

    store
        .put_image(
            ImageCache::Favicons,
            "ex.com",
            Some("data:image/png;base64,AA"),
        )
        .unwrap();
    store
        .put_image(ImageCache::Favicons, "nope.com", None)
        .unwrap();

    assert_eq!(
        store
            .get_image(ImageCache::Favicons, "ex.com", MISS_TTL_MS)
            .unwrap(),
        Some(Some("data:image/png;base64,AA".into()))
    );
    assert_eq!(
        store
            .get_image(ImageCache::Favicons, "nope.com", MISS_TTL_MS)
            .unwrap(),
        Some(None)
    );
}

// One row per host: a host that gains an icon after a recorded miss keeps the
// icon, not both answers.
#[test]
fn favicon_put_replaces_the_previous_answer() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store
        .put_image(ImageCache::Favicons, "ex.com", None)
        .unwrap();
    store
        .put_image(
            ImageCache::Favicons,
            "ex.com",
            Some("data:image/png;base64,BB"),
        )
        .unwrap();
    assert_eq!(
        store
            .get_image(ImageCache::Favicons, "ex.com", MISS_TTL_MS)
            .unwrap(),
        Some(Some("data:image/png;base64,BB".into()))
    );

    store
        .put_image(ImageCache::Favicons, "ex.com", None)
        .unwrap();
    assert_eq!(
        store
            .get_image(ImageCache::Favicons, "ex.com", MISS_TTL_MS)
            .unwrap(),
        Some(None)
    );
}

// A miss is only as good as its TTL: past it the host is due for a retry, and
// the caller must see the same "nothing usable" it sees for a host never
// looked up. A hit has no TTL at all.
#[test]
fn a_miss_expires_but_a_hit_does_not() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store
        .put_image(ImageCache::Favicons, "nope.com", None)
        .unwrap();
    store
        .put_image(
            ImageCache::Favicons,
            "ex.com",
            Some("data:image/png;base64,CC"),
        )
        .unwrap();

    // A TTL of zero makes every recorded miss stale, whatever the clock says.
    assert_eq!(
        store
            .get_image(ImageCache::Favicons, "nope.com", 0)
            .unwrap(),
        None
    );
    assert_eq!(
        store.get_image(ImageCache::Favicons, "ex.com", 0).unwrap(),
        Some(Some("data:image/png;base64,CC".into()))
    );
}

// The cache is vault data, so it is inside the encrypted database and travels
// with it — a reopen finds it, and it is subject to the same key.
#[test]
fn favicons_survive_a_reopen() {
    let path = tmp_db();
    {
        let store = SqliteStore::open(&path, KEY).unwrap();
        store
            .put_image(
                ImageCache::Favicons,
                "ex.com",
                Some("data:image/png;base64,DD"),
            )
            .unwrap();
    }
    let store = SqliteStore::open(&path, KEY).unwrap();
    assert_eq!(
        store
            .get_image(ImageCache::Favicons, "ex.com", MISS_TTL_MS)
            .unwrap(),
        Some(Some("data:image/png;base64,DD".into()))
    );
}

// The favicons table arrived as a migration, so a vault created by an earlier
// build gains it on open rather than failing every lookup.
#[test]
fn the_favicons_table_is_migrated_into_an_existing_vault() {
    let path = tmp_db();
    {
        let store = SqliteStore::open(&path, KEY).unwrap();
        store.upsert(&rec("1", b"x")).unwrap();
        // Rewind to the schema the build before this table stamped, and drop
        // the table it did not have.
        store.drop_favicons_for_test().unwrap();
    }
    let store = SqliteStore::open(&path, KEY).unwrap();
    assert_eq!(store.list().unwrap().len(), 1);
    store
        .put_image(ImageCache::Favicons, "ex.com", None)
        .unwrap();
    assert_eq!(
        store
            .get_image(ImageCache::Favicons, "ex.com", MISS_TTL_MS)
            .unwrap(),
        Some(None)
    );
    // Everything after it lands too: the document columns, the emblem cache
    // and the audit log.
    store.set_doc_meta("1", "passport", Some("UKR")).unwrap();
    store.put_image(ImageCache::Emblems, "UKR", None).unwrap();
    store.audit_insert(&audit_rec("dev", 1, 1)).unwrap();
    assert_eq!(store.audit_rows("dev").unwrap().len(), 1);
}

// --- the audit log -------------------------------------------------------------

fn audit_rec(writer_id: &str, seq: i64, ts_ms: i64) -> AuditRecord {
    AuditRecord {
        id: format!("{writer_id}-{seq}"),
        writer_id: writer_id.into(),
        seq,
        ts_ms,
        prev_hash: [seq as u8; 32],
        hash: [seq as u8 + 1; 32],
        actor_kind: "extension".into(),
        actor_id: Some("id-key".into()),
        actor_name: Some("Chrome".into()),
        run_id: None,
        acting_for: None,
        grant_id: Some("g1".into()),
        item_id: Some("gh".into()),
        target: Some("https://github.com".into()),
        mode: Some("fill".into()),
        approval: Some("ask".into()),
        approver: Some("user".into()),
        event: "used".into(),
        detail: Some("{\"submitted\":true}".into()),
    }
}

#[test]
fn an_audit_row_round_trips_and_each_writer_has_its_own_newest() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    assert_eq!(store.audit_last("dev-a").unwrap(), None);
    assert!(store.audit_rows("dev-a").unwrap().is_empty());

    let first = audit_rec("dev-a", 1, 100);
    let second = audit_rec("dev-a", 2, 300);
    let other = audit_rec("dev-b", 1, 200);
    store.audit_insert(&first).unwrap();
    store.audit_insert(&second).unwrap();
    store.audit_insert(&other).unwrap();

    assert_eq!(
        store.audit_rows("dev-a").unwrap(),
        vec![first.clone(), second.clone()]
    );
    assert_eq!(store.audit_rows("dev-b").unwrap(), vec![other.clone()]);
    assert_eq!(store.audit_last("dev-a").unwrap(), Some((2, second.hash)));
    assert_eq!(store.audit_last("dev-b").unwrap(), Some((1, other.hash)));

    // Recent: across writers, newest first, bounded, from the stamp given.
    assert_eq!(
        store.audit_recent(0, &["used"], 10).unwrap(),
        vec![second.clone(), other.clone(), first.clone()]
    );
    assert_eq!(
        store.audit_recent(0, &["used"], 2).unwrap(),
        vec![second.clone(), other]
    );
    assert_eq!(
        store.audit_recent(300, &["used"], 10).unwrap(),
        vec![second]
    );
    assert!(store.audit_recent(301, &["used"], 10).unwrap().is_empty());
    assert!(store.audit_recent(0, &[], 10).unwrap().is_empty());
}

// The events asked for are chosen before the limit: a week whose newest rows
// are all bookkeeping still shows the uses behind them.
#[test]
fn recent_audit_rows_are_chosen_by_event_before_the_limit() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    let used = audit_rec("dev-a", 1, 100);
    store.audit_insert(&used).unwrap();
    for seq in 2..=11 {
        store
            .audit_insert(&AuditRecord {
                event: "granted".into(),
                ..audit_rec("dev-a", seq, 100 + seq)
            })
            .unwrap();
    }
    assert_eq!(
        store.audit_recent(0, &["used", "denied"], 5).unwrap(),
        vec![used]
    );
    assert_eq!(store.audit_recent(0, &["granted"], 5).unwrap().len(), 5);
}

// A write and the row it stands on are one commit: kept together, and when
// the row will not go in — the log refusing it, or its `seq` already taken —
// the write is rolled back with it, whichever of the writes it was.
#[test]
fn a_write_commits_with_its_audit_row_or_not_at_all() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store
        .commit_with_audit(&audit_rec("dev", 1, 100), |tx| {
            tx.upsert(&rec("1", b"one"))?;
            tx.meta_set("rules", "[1]")
        })
        .unwrap();
    assert_eq!(store.get("1").unwrap().unwrap().payload, b"one");
    assert_eq!(store.meta_get("rules").unwrap().as_deref(), Some("[1]"));
    assert_eq!(
        store.audit_rows("dev").unwrap(),
        vec![audit_rec("dev", 1, 100)]
    );

    let taken = AuditRecord {
        id: "another-id".into(),
        ..audit_rec("dev", 1, 101)
    };
    assert!(store
        .commit_with_audit(&taken, |tx| tx.upsert(&rec("2", b"two")))
        .is_err());
    assert_eq!(store.get("2").unwrap(), None, "a taken seq keeps nothing");

    store.refuse_audit_writes().unwrap();
    assert!(store
        .commit_with_audit(&audit_rec("dev", 2, 200), |tx| {
            tx.upsert(&rec("1", b"changed"))?;
            tx.meta_set("rules", "[1,2]")
        })
        .is_err());
    assert_eq!(store.get("1").unwrap().unwrap().payload, b"one");
    assert_eq!(store.meta_get("rules").unwrap().as_deref(), Some("[1]"));
    assert_eq!(store.audit_rows("dev").unwrap().len(), 1);

    // A write that fails itself writes no row either.
    let no_row = SqliteStore::open(&tmp_db(), KEY).unwrap();
    let failed: Result<(), StoreError> =
        no_row.commit_with_audit(&audit_rec("dev", 1, 100), |tx| {
            tx.meta_set("k", "v")?;
            Err(StoreError::Other("the write failed".into()))
        });
    assert!(failed.is_err());
    assert_eq!(no_row.meta_get("k").unwrap(), None);
    assert!(no_row.audit_rows("dev").unwrap().is_empty());
}

#[test]
fn a_second_audit_row_with_a_writers_seq_is_refused() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store.audit_insert(&audit_rec("dev-a", 1, 100)).unwrap();
    let fork = AuditRecord {
        id: "another-id".into(),
        ..audit_rec("dev-a", 1, 101)
    };
    assert!(store.audit_insert(&fork).is_err());
    assert_eq!(store.audit_rows("dev-a").unwrap().len(), 1);
    // The same seq under another writer is another chain.
    store.audit_insert(&audit_rec("dev-b", 1, 100)).unwrap();
}

// The log merges as a union of rows, a row being its whole contents: the same
// row seen twice lands once, and anything else — a second row at a writer's
// `seq` (a forked chain), a copy of a known row altered behind its unchanged
// id and hash — lands beside what is here and never replaces it, so every
// device ends up holding the same rows to the byte. None of it counts as a
// change to the entry list.
#[test]
fn merge_takes_audit_rows_as_a_union_and_never_overwrites_one() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    let first = audit_rec("dev-a", 1, 100);
    store.audit_insert(&first).unwrap();

    let behind_its_hash = AuditRecord {
        target: Some("https://altered.example".into()),
        ..first.clone()
    };
    let fork = AuditRecord {
        id: "dev-a-1-fork".into(),
        hash: [7u8; 32],
        ..first.clone()
    };
    let other = audit_rec("dev-b", 1, 200);
    let incoming = [
        first.clone(),
        behind_its_hash.clone(),
        fork.clone(),
        other.clone(),
        other.clone(),
    ];
    assert_eq!(
        store.merge(&[], &[], &incoming).unwrap(),
        0,
        "log rows are not what the merge counts"
    );

    let held = store.audit_all().unwrap();
    assert_eq!(held.len(), 4, "each distinct row once");
    for row in [&first, &behind_its_hash, &fork, &other] {
        assert!(held.contains(row), "{row:?}");
    }
    // Merged again, in another order, nothing changes: the set is settled.
    let digest = store.state_digest().unwrap();
    let mut again = incoming.to_vec();
    again.reverse();
    store.merge(&[], &[], &again).unwrap();
    assert_eq!(store.audit_all().unwrap().len(), 4);
    assert_eq!(store.state_digest().unwrap(), digest);
    // The writer carries on from one side of the fork, the same one anywhere.
    assert_eq!(
        store.audit_last("dev-a").unwrap().map(|(seq, _)| seq),
        Some(1)
    );
}

// Two vaults holding a row under the same id and chain hash but with different
// contents — one copy altered behind its hash — are not in the same state: the
// digest reads the row whole, so they push and merge until both hold both.
#[test]
fn the_digest_tells_a_row_altered_behind_its_hash_from_the_original() {
    let clean = SqliteStore::open(&tmp_db(), KEY).unwrap();
    let tampered = SqliteStore::open(&tmp_db(), KEY).unwrap();
    let row = audit_rec("dev-a", 1, 100);
    clean.audit_insert(&row).unwrap();
    tampered
        .audit_insert(&AuditRecord {
            target: Some("https://altered.example".into()),
            ..row.clone()
        })
        .unwrap();
    assert_ne!(
        clean.state_digest().unwrap(),
        tampered.state_digest().unwrap()
    );

    clean
        .merge(&[], &[], &tampered.audit_all().unwrap())
        .unwrap();
    tampered
        .merge(&[], &[], &clean.audit_all().unwrap())
        .unwrap();
    assert_eq!(clean.audit_all().unwrap().len(), 2);
    assert_eq!(
        clean.state_digest().unwrap(),
        tampered.state_digest().unwrap()
    );
}

#[test]
fn audit_all_lists_every_chain_in_order() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    assert!(store.audit_all().unwrap().is_empty());
    let rows = [
        audit_rec("dev-b", 1, 300),
        audit_rec("dev-a", 2, 200),
        audit_rec("dev-a", 1, 100),
    ];
    for row in &rows {
        store.audit_insert(row).unwrap();
    }
    assert_eq!(
        store.audit_all().unwrap(),
        vec![rows[2].clone(), rows[1].clone(), rows[0].clone()]
    );
}

// Retention takes a prefix of every writer's chain — its leading run of rows
// old enough to go, never past a younger one — and says of each how far it
// went.
#[test]
fn audit_prune_reclaims_every_writers_aged_prefix() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    // dev-a's second stamp is older than its first, as a clock that stepped
    // back would leave them; the prefix still goes whole. dev-c is all young.
    // dev-d's newest row carries an old stamp — a reset clock, or a row forged
    // into a synced pack — above young rows: it takes nothing with it.
    for row in [
        audit_rec("dev-d", 1, 7_000),
        audit_rec("dev-d", 2, 8_000),
        audit_rec("dev-d", 3, 100),
        audit_rec("dev-a", 1, 1_000),
        audit_rec("dev-a", 2, 500),
        audit_rec("dev-a", 3, 5_000),
        audit_rec("dev-a", 4, 9_000),
        audit_rec("dev-b", 1, 100),
        audit_rec("dev-b", 2, 200),
        audit_rec("dev-c", 1, 7_000),
    ] {
        store.audit_insert(&row).unwrap();
    }

    // Each cut names the newest row that went — its stamp is `[seq + 1; 32]`
    // in `audit_rec` — for the writer's next row to chain from.
    assert_eq!(
        store.audit_prune(5_000).unwrap(),
        [
            AuditCut {
                writer_id: "dev-a".into(),
                seq: 2,
                hash: [3; 32],
            },
            AuditCut {
                writer_id: "dev-b".into(),
                seq: 2,
                hash: [3; 32],
            },
        ]
    );
    let seqs = |writer: &str| -> Vec<i64> {
        store
            .audit_rows(writer)
            .unwrap()
            .iter()
            .map(|r| r.seq)
            .collect()
    };
    assert_eq!(seqs("dev-a"), [3, 4]);
    assert!(seqs("dev-b").is_empty());
    assert_eq!(seqs("dev-c"), [1]);
    assert_eq!(seqs("dev-d"), [1, 2, 3]);

    assert!(
        store.audit_prune(5_000).unwrap().is_empty(),
        "nothing that old is left"
    );
    assert_eq!(seqs("dev-a"), [3, 4]);
    assert_eq!(seqs("dev-c"), [1]);
}

// The digest is what decides a push, so the log has to move it — and a vault
// with no log rows has to digest exactly as it did before the table existed.
#[test]
fn the_digest_sees_audit_rows_and_ignores_their_absence() {
    let a = seeded(&[stamped("1", b"x", 1000)]);
    let b = seeded(&[stamped("1", b"x", 1000)]);
    assert_eq!(
        a.state_digest().unwrap(),
        super::vault_digest(
            &a.export_for_sync().unwrap(),
            std::iter::empty(),
            std::iter::empty()
        )
    );
    assert_eq!(
        a.state_digest().unwrap(),
        super::state_digest(&a.export_for_sync().unwrap())
    );

    b.audit_insert(&audit_rec("dev-b", 1, 100)).unwrap();
    assert_ne!(a.state_digest().unwrap(), b.state_digest().unwrap());

    a.merge(&[], &[], &b.audit_all().unwrap()).unwrap();
    assert_eq!(a.state_digest().unwrap(), b.state_digest().unwrap());

    // The same rows beside a file still agree, and a file alone still differs.
    a.import_attachments(&[att_at("a1", b"file", 1000)])
        .unwrap();
    assert_ne!(a.state_digest().unwrap(), b.state_digest().unwrap());
    b.import_attachments(&[att_at("a1", b"file", 1000)])
        .unwrap();
    assert_eq!(a.state_digest().unwrap(), b.state_digest().unwrap());
}

// The caches share their rules, not their rows: an emblem is never answered
// out of the favicons, nor a favicon out of the emblems.
#[test]
fn each_image_cache_keeps_its_own_rows() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store
        .put_image(ImageCache::Emblems, "UKR", Some("data:image/png;base64,EE"))
        .unwrap();

    assert_eq!(
        store
            .get_image(ImageCache::Emblems, "UKR", MISS_TTL_MS)
            .unwrap(),
        Some(Some("data:image/png;base64,EE".into()))
    );
    assert_eq!(
        store
            .get_image(ImageCache::Favicons, "UKR", MISS_TTL_MS)
            .unwrap(),
        None
    );
}

#[test]
fn reopening_a_migrated_db_is_idempotent() {
    let path = tmp_db();
    {
        let store = SqliteStore::open(&path, KEY).unwrap();
        store.upsert(&rec("1", b"x")).unwrap();
    }
    // Opening an already-at-latest DB re-runs no migration and does not error.
    let store = SqliteStore::open(&path, KEY).unwrap();
    assert_eq!(store.list().unwrap().len(), 1);
    // schema DDL versioning lives in user_version, not the app `meta` table.
    assert_eq!(store.meta_get("schema_version").unwrap(), None);
}

// save_entry then reveal_entry, exercised through the Argon2id key schedule:
// seal a plaintext entry under the payload key, upsert one row, unseal it back.
#[test]
fn save_then_reveal_round_trips_one_row() {
    let key = argon2_key("pw", &argon2_params(b"salt-a-01234567890123456789012345"));
    let cipher = key.payload_cipher();
    let store = SqliteStore::open(&tmp_db(), &*key.sqlcipher_key()).unwrap();

    let entry = sample_entry();
    let payload = cipher.seal(&entry).unwrap();
    let record = migrate::build_record(&entry, payload).unwrap();
    store.upsert(&record).unwrap();
    // Saving the same id again updates the single row (no whole-vault rewrite).
    store.upsert(&record).unwrap();

    let list = store.list().unwrap();
    assert_eq!(list.len(), 1);
    // The list carries only non-secret metadata — the password never appears.
    assert_eq!(list[0].url_host, "ex.com");
    let meta_json = serde_json::to_string(&(
        &list[0].title,
        &list[0].tags,
        &list[0].url_host,
        &list[0].kind,
    ))
    .unwrap();
    assert!(!meta_json.contains("s3cret"));

    // reveal_entry: unseal the stored payload with the session payload key.
    let rec = store.get("1").unwrap().unwrap();
    let revealed = cipher.unseal(&rec.id, &rec.payload).unwrap();
    assert_eq!(revealed.password.as_deref(), Some("s3cret"));
    assert_eq!(revealed.username.as_deref(), Some("alice"));
}

// Setup writes an Argon2id descriptor; unlock re-derives from that (serialized)
// descriptor and opens the same DB. A wrong password derives a different key and
// the open fails.
#[test]
fn argon2_descriptor_reproduces_key_and_opens() {
    let path = tmp_db();
    let params = argon2_params(b"salt-b-01234567890123456789012345");

    // setup: derive, open, save a sealed entry.
    let key = argon2_key("master-pw", &params);
    {
        let store = SqliteStore::open(&path, &*key.sqlcipher_key()).unwrap();
        let cipher = key.payload_cipher();
        let payload = cipher.seal(&sample_entry()).unwrap();
        store
            .upsert(&migrate::build_record(&sample_entry(), payload).unwrap())
            .unwrap();
    }

    // The persisted descriptor is Argon2id and round-trips through JSON (sidecar).
    let sidecar = params.to_json().unwrap();
    assert!(sidecar.contains("\"algo\":\"argon2id\""));
    let reloaded = KdfParams::from_json(&sidecar).unwrap();

    // unlock: re-derive from the reloaded descriptor and reopen.
    let key2 = argon2_key("master-pw", &reloaded);
    let store2 = SqliteStore::open(&path, &*key2.sqlcipher_key()).unwrap();
    let revealed = key2
        .payload_cipher()
        .unseal("1", &store2.get("1").unwrap().unwrap().payload)
        .unwrap();
    assert_eq!(revealed.password.as_deref(), Some("s3cret"));

    // A wrong password derives a different SQLCipher key → open fails.
    let wrong = argon2_key("wrong-pw", &reloaded);
    assert!(SqliteStore::open(&path, &*wrong.sqlcipher_key()).is_err());
}

// Back-compat: a DB created with the legacy deterministic key (no sidecar) still
// opens via the legacy `VaultKey` fallback, and its payloads unseal.
#[test]
fn legacy_sidecarless_vault_opens() {
    let path = tmp_db();
    let key = VaultKey::legacy_from_password("master-pw");
    {
        let store = SqliteStore::open(&path, &*key.sqlcipher_key()).unwrap();
        let payload = key.payload_cipher().seal(&sample_entry()).unwrap();
        store
            .upsert(&migrate::build_record(&sample_entry(), payload).unwrap())
            .unwrap();
    }

    let key2 = VaultKey::legacy_from_password("master-pw");
    let store2 = SqliteStore::open(&path, &*key2.sqlcipher_key()).unwrap();
    let revealed = key2
        .payload_cipher()
        .unseal("1", &store2.get("1").unwrap().unwrap().payload)
        .unwrap();
    assert_eq!(revealed.password.as_deref(), Some("s3cret"));
}

// change_master_password: re-seal every payload under the new payload key, rekey
// the DB to the new SQLCipher key, and write a fresh descriptor. The new
// descriptor + new password opens and reveals; the old key no longer opens.
#[test]
fn change_password_reseals_rekeys_and_new_descriptor_opens() {
    let path = tmp_db();
    let old = argon2_key(
        "old-pw",
        &argon2_params(b"salt-c-01234567890123456789012345"),
    );
    let store = SqliteStore::open(&path, &*old.sqlcipher_key()).unwrap();
    let payload = old.payload_cipher().seal(&sample_entry()).unwrap();
    store
        .upsert(&migrate::build_record(&sample_entry(), payload).unwrap())
        .unwrap();

    // Fresh Argon2id params (new salt) → new key; re-seal old→new, import, rekey.
    let new_params = argon2_params(b"salt-d-01234567890123456789012345");
    let new = argon2_key("new-pw", &new_params);
    let (old_cipher, new_cipher) = (old.payload_cipher(), new.payload_cipher());
    let resealed: Vec<Record> = store
        .export_for_sync()
        .unwrap()
        .into_iter()
        .map(|mut r| {
            let entry = old_cipher.unseal(&r.id, &r.payload).unwrap();
            r.payload = new_cipher.seal(&entry).unwrap();
            r
        })
        .collect();
    store.import(&resealed).unwrap();
    store.rekey(&*new.sqlcipher_key()).unwrap();
    drop(store);

    // The old key no longer opens; the new descriptor + password does.
    assert!(SqliteStore::open(&path, &*old.sqlcipher_key()).is_err());
    let reopened = argon2_key(
        "new-pw",
        &KdfParams::from_json(&new_params.to_json().unwrap()).unwrap(),
    );
    let store2 = SqliteStore::open(&path, &*reopened.sqlcipher_key()).unwrap();
    let revealed = reopened
        .payload_cipher()
        .unseal("1", &store2.get("1").unwrap().unwrap().payload)
        .unwrap();
    assert_eq!(revealed.password.as_deref(), Some("s3cret"));
}

// Crash-recovery composition for change_master_password: snapshot the old-keyed
// DB, then re-key it (simulating a change that then "crashes"), then restore the
// snapshot back over the DB. The recovered DB must open under the OLD key with the
// original payload intact — proving the snapshot is a valid rollback point.
#[test]
fn snapshot_then_rekey_then_restore_recovers_old_key() {
    let path = tmp_db();
    let backup = path.with_file_name("vault.db.rekey-backup");
    let old = argon2_key(
        "old-pw",
        &argon2_params(b"salt-f-01234567890123456789012345"),
    );

    {
        let store = SqliteStore::open(&path, &*old.sqlcipher_key()).unwrap();
        let payload = old.payload_cipher().seal(&sample_entry()).unwrap();
        store
            .upsert(&migrate::build_record(&sample_entry(), payload).unwrap())
            .unwrap();
        // Recovery point, then the destructive rekey.
        store.snapshot_to(&backup, &*old.sqlcipher_key()).unwrap();
        let new = argon2_key(
            "new-pw",
            &argon2_params(b"salt-g-01234567890123456789012345"),
        );
        store.rekey(&*new.sqlcipher_key()).unwrap();
    } // connection closed

    // "Crash" rollback: drop stale WAL/SHM, copy the snapshot back over the DB.
    for suffix in ["-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(p));
    }
    std::fs::copy(&backup, &path).unwrap();

    // The restored DB opens with the OLD key and the payload is intact.
    let store = SqliteStore::open(&path, &*old.sqlcipher_key()).unwrap();
    let revealed = old
        .payload_cipher()
        .unseal("1", &store.get("1").unwrap().unwrap().payload)
        .unwrap();
    assert_eq!(revealed.password.as_deref(), Some("s3cret"));
}

// import_swftx re-seals a `.swftx` encrypted under a *different* master password
// into the open store: expose under the source key, re-seal under the current
// payload key, upsert. Reveal with the current key must return the original
// plaintext, and importing twice must merge by id (no duplicate rows).
#[test]
fn import_swftx_reseals_across_passwords_and_upserts_by_id() {
    use crate::crypto::{hash_secret, Cryptor};
    use crate::models::VaultData;

    let src = Cryptor::new(&hash_secret("source-pw"));
    let plain: Vec<Entry> = ["1", "2"]
        .iter()
        .map(|id| {
            serde_json::from_value(serde_json::json!({
                "id": id, "type": "login", "title": format!("Site {id}"),
                "website": "https://example.com/login", "username": "alice",
                "password": "hunter2", "tags": ["work"]
            }))
            .unwrap()
        })
        .collect();

    // The source `.swftx`: entries obscured and sealed under the source password.
    let blob = src
        .encrypt_data(&VaultData {
            entries: plain.iter().map(|e| src.obscure(e).unwrap()).collect(),
        })
        .unwrap();

    // Decrypt with the source cryptor (as the command does), then re-seal each
    // entry under the current session's Argon2id payload key.
    let file: VaultData = src.decrypt_data(&blob).unwrap();
    let key = argon2_key(
        "current-pw",
        &argon2_params(b"salt-e-01234567890123456789012345"),
    );
    let cipher = key.payload_cipher();
    let store = SqliteStore::open(&tmp_db(), &*key.sqlcipher_key()).unwrap();
    for r in migrate::reseal_swftx(&file.entries, &src, &cipher).unwrap() {
        store.upsert(&r).unwrap();
    }
    // Re-importing the same file merges by id — the count stays at 2.
    for r in migrate::reseal_swftx(&file.entries, &src, &cipher).unwrap() {
        store.upsert(&r).unwrap();
    }
    assert_eq!(store.list().unwrap().len(), 2);

    // Reveal with the current payload key returns the original plaintext secrets.
    let revealed = cipher
        .unseal("1", &store.get("1").unwrap().unwrap().payload)
        .unwrap();
    assert_eq!(revealed.password.as_deref(), Some("hunter2"));
    assert_eq!(revealed.username.as_deref(), Some("alice"));
}

// A `.swftx` backup has to carry the star. It is a column, never a payload
// field, so the export re-attaches it (`export_entry`) and the import threads it
// back through `build_record` — miss either half and a backup silently unstars
// the whole vault.
#[test]
fn swftx_round_trip_preserves_a_starred_record() {
    use crate::crypto::{hash_secret, Cryptor};
    use crate::models::VaultData;

    let key = argon2_key(
        "current-pw",
        &argon2_params(b"salt-h-01234567890123456789012345"),
    );
    let cipher = key.payload_cipher();
    let source = SqliteStore::open(&tmp_db(), &*key.sqlcipher_key()).unwrap();
    let entry = sample_entry();
    source
        .upsert(&migrate::build_record(&entry, cipher.seal(&entry).unwrap()).unwrap())
        .unwrap();
    source.set_favorite("1", true).unwrap();

    // export_vault: project every live row back to a plaintext entry, obscured
    // and sealed under the backup password.
    let out = Cryptor::new(&hash_secret("backup-pw"));
    let blob = out
        .encrypt_data(&VaultData {
            entries: source
                .export_for_sync()
                .unwrap()
                .iter()
                .map(|r| migrate::export_entry(r, &cipher, &out).unwrap())
                .collect(),
        })
        .unwrap();

    // import_backup: decrypt the file and re-seal it into a fresh vault.
    let file: VaultData = out.decrypt_data(&blob).unwrap();
    let restored = SqliteStore::open(&tmp_db(), &*key.sqlcipher_key()).unwrap();
    restored
        .import(&migrate::reseal_swftx(&file.entries, &out, &cipher).unwrap())
        .unwrap();

    let list = restored.list().unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].favorite);
    // The secrets still round-trip, so the star did not ride in on a broken export.
    let revealed = cipher
        .unseal("1", &restored.get("1").unwrap().unwrap().payload)
        .unwrap();
    assert_eq!(revealed.password.as_deref(), Some("s3cret"));
}

// A wrong source password fails the file decrypt before the store is touched.
#[test]
fn import_swftx_wrong_source_password_errors() {
    use crate::crypto::{hash_secret, Cryptor};
    use crate::models::VaultData;

    let src = Cryptor::new(&hash_secret("source-pw"));
    let entry: Entry = serde_json::from_value(serde_json::json!({
        "id": "1", "type": "login", "title": "Site", "password": "hunter2"
    }))
    .unwrap();
    let blob = src
        .encrypt_data(&VaultData {
            entries: vec![src.obscure(&entry).unwrap()],
        })
        .unwrap();

    let wrong = Cryptor::new(&hash_secret("not-the-password"));
    assert!(wrong.decrypt_data::<VaultData>(&blob).is_err());
}

// ---- sync merge primitives ------------------------------------------------

// The length prefixes exist so that shifting a byte across a field boundary is
// a different preimage; without them ("ab","c") and ("a","bc") would collide,
// and the merge tie-break would call two different records equal.
#[test]
fn record_hash_separates_adjacent_fields() {
    let mut a = rec("1", b"x");
    a.title = "ab".into();
    a.tags = "c".into();
    let mut b = a.clone();
    b.title = "a".into();
    b.tags = "bc".into();

    assert_ne!(record_hash(&a), record_hash(&b));
    // Same content, same hash — the id is deliberately not part of it.
    assert_eq!(record_hash(&a), record_hash(&a.clone()));
    assert_eq!(
        record_hash(&a),
        record_hash(&Record {
            id: "2".into(),
            ..a
        })
    );
}

#[test]
fn merge_newer_incoming_wins() {
    let store = seeded(&[stamped("1", b"old", 1000)]);
    assert_eq!(
        store.merge_records(&[stamped("1", b"new", 2000)]).unwrap(),
        1
    );

    let got = row(&store, "1");
    assert_eq!(got.payload, b"new");
    assert_eq!(got.updated_at, 2000);
}

#[test]
fn merge_older_incoming_is_a_no_op() {
    let store = seeded(&[stamped("1", b"local", 2000)]);
    let before = row(&store, "1");

    assert_eq!(
        store
            .merge_records(&[stamped("1", b"stale", 1000)])
            .unwrap(),
        0
    );
    // Byte-identical, timestamps included: the loser must not touch the row.
    assert_eq!(row(&store, "1"), before);
}

#[test]
fn merge_inserts_unknown_record_verbatim() {
    let store = seeded(&[]);
    let mut incoming = stamped("1", b"fresh", 222);
    incoming.created_at = 111;

    assert_eq!(store.merge_records(&[incoming]).unwrap(), 1);

    let got = row(&store, "1");
    // created_at is carried over, not re-stamped to now as upsert would.
    assert_eq!((got.created_at, got.updated_at), (111, 222));
    assert_eq!(got.payload, b"fresh");
}

#[test]
fn merge_newer_tombstone_beats_older_edit() {
    let store = seeded(&[stamped("1", b"live", 1000)]);
    assert_eq!(store.merge_records(&[tombstone("1", 2000)]).unwrap(), 1);

    assert_eq!(store.get("1").unwrap(), None);
    assert_eq!(row(&store, "1").deleted_at, Some(2000));
}

// The mirror case: an edit made after the delete resurrects the entry. That is
// LWW working, not a bug — the user's later intent wins.
#[test]
fn merge_newer_edit_beats_older_tombstone() {
    let store = seeded(&[tombstone("1", 1000)]);
    assert_eq!(
        store
            .merge_records(&[stamped("1", b"revived", 2000)])
            .unwrap(),
        1
    );

    let got = store.get("1").unwrap().unwrap();
    assert_eq!(got.payload, b"revived");
    assert_eq!(got.deleted_at, None);
}

#[test]
fn merge_tie_on_identical_content_writes_nothing() {
    let store = seeded(&[stamped("1", b"same", 1000)]);
    let mine = store.export_for_sync().unwrap();
    assert_eq!(store.merge_records(&mine).unwrap(), 0);
}

// The convergence property. On an exact timestamp tie the two sides hold
// different content, so *someone* must yield — and both must pick the same
// side, or they diverge permanently and push at each other forever.
#[test]
fn merge_tie_picks_the_same_winner_on_both_sides() {
    let a = seeded(&[stamped("1", b"aaa", 5000)]);
    let b = seeded(&[stamped("1", b"bbb", 5000)]);
    let (from_a, from_b) = (a.export_for_sync().unwrap(), b.export_for_sync().unwrap());

    a.merge_records(&from_b).unwrap();
    b.merge_records(&from_a).unwrap();

    assert_eq!(a.state_digest().unwrap(), b.state_digest().unwrap());
    // Exactly one of the two payloads survived on both sides.
    let payload = row(&a, "1").payload;
    assert_eq!(payload, row(&b, "1").payload);
    assert!(payload == b"aaa" || payload == b"bbb");
}

// A backfill stamps a derived column without moving `updated_at`, so the
// stamped row and a peer's pre-column copy tie on time. The stamped side must
// win — in both directions — or the hash can pick the NULL side every time.
#[test]
fn merge_tie_prefers_the_row_whose_derived_columns_are_stamped() {
    // A payload whose NULL copy beats the stamped one on hash alone.
    let (unstamped, backfilled) = (0u8..)
        .map(|n| {
            let unstamped = stamped("1", &[n], 5000);
            let backfilled = Record {
                username: Some("alice".into()),
                ..unstamped.clone()
            };
            (unstamped, backfilled)
        })
        .find(|(u, b)| record_hash(u) > record_hash(b))
        .unwrap();

    let a = seeded(std::slice::from_ref(&backfilled));
    assert_eq!(
        a.merge_records(std::slice::from_ref(&unstamped)).unwrap(),
        0
    );
    assert_eq!(row(&a, "1").username.as_deref(), Some("alice"));

    let b = seeded(std::slice::from_ref(&unstamped));
    assert_eq!(
        b.merge_records(std::slice::from_ref(&backfilled)).unwrap(),
        1
    );
    assert_eq!(row(&b, "1").username.as_deref(), Some("alice"));
}

// Two real edits of one login in the same millisecond — one drops its last
// passkey — both carry a stamped username, so the rank ties and the hash
// decides, exactly as before. Keeping a passkey must not be a systematic win.
#[test]
fn merge_tie_between_two_stamped_edits_is_still_decided_by_hash() {
    let edit = |payload: &[u8], has_passkey: bool| Record {
        username: Some("alice".into()),
        has_passkey,
        ..stamped("1", payload, 5000)
    };
    // A pair where the passkey-keeping side loses on hash.
    let (keeps, drops) = (0u8..)
        .map(|n| (edit(&[n], true), edit(&[n, n], false)))
        .find(|(keeps, drops)| record_hash(drops) > record_hash(keeps))
        .unwrap();

    let store = seeded(std::slice::from_ref(&keeps));
    assert_eq!(
        store.merge_records(std::slice::from_ref(&drops)).unwrap(),
        1
    );
    assert!(!row(&store, "1").has_passkey);
}

#[test]
fn merge_is_idempotent() {
    let source = seeded(&[stamped("1", b"x", 1000), stamped("2", b"y", 2000)]);
    let target = seeded(&[stamped("1", b"older", 500)]);
    let export = source.export_for_sync().unwrap();

    assert_eq!(target.merge_records(&export).unwrap(), 2);
    let digest = target.state_digest().unwrap();

    // Replaying the same batch is a no-op — every record now ties itself.
    assert_eq!(target.merge_records(&export).unwrap(), 0);
    assert_eq!(target.state_digest().unwrap(), digest);
}

// A stamp no clock here reaches: a row last written by a device running ahead.
const AHEAD: i64 = 9_000_000_000_000;

// `write` on a store that took `planted` from a peer: the write's stamp beats
// the planted one, the peer's copy coming back does not undo it, and the peer
// takes it. Returns the row as the write left it.
fn outlives_a_row_stamped_ahead(planted: Record, write: impl Fn(&SqliteStore)) -> Record {
    let store = seeded(&[]);
    store.merge_records(std::slice::from_ref(&planted)).unwrap();
    write(&store);
    let written = row(&store, "1");
    assert!(written.updated_at > planted.updated_at);

    let peer = seeded(std::slice::from_ref(&planted));
    assert_eq!(store.merge_records(&[planted]).unwrap(), 0);
    assert_eq!(row(&store, "1"), written);

    let export = store.export_for_sync().unwrap();
    assert_eq!(peer.merge_records(&export).unwrap(), 1);
    assert_eq!(peer.merge_records(&export).unwrap(), 0);
    assert_eq!(peer.state_digest().unwrap(), store.state_digest().unwrap());
    written
}

#[test]
fn a_save_over_a_row_stamped_ahead_survives_the_merge() {
    let written = outlives_a_row_stamped_ahead(stamped("1", b"theirs", AHEAD), |s| {
        s.upsert(&rec("1", b"mine")).unwrap();
    });
    assert_eq!(written.payload, b"mine");
    assert_eq!(written.updated_at, AHEAD + 1);
}

// The tombstone outranks the row, while `deleted_at` stays the time it was
// deleted, so the sweep reclaims it when it would any other.
#[test]
fn a_delete_of_a_row_stamped_ahead_survives_the_merge() {
    let written = outlives_a_row_stamped_ahead(stamped("1", b"x", AHEAD), |s| {
        s.delete("1").unwrap();
    });
    assert!(written.deleted_at.unwrap() < AHEAD);
}

#[test]
fn a_restore_of_a_row_deleted_ahead_survives_the_merge() {
    let written = outlives_a_row_stamped_ahead(tombstone("1", AHEAD), |s| {
        s.restore("1").unwrap();
    });
    assert_eq!(written.deleted_at, None);
}

#[test]
fn a_star_on_a_row_stamped_ahead_survives_the_merge() {
    let written = outlives_a_row_stamped_ahead(stamped("1", b"x", AHEAD), |s| {
        s.set_favorite("1", true).unwrap();
    });
    assert!(written.favorite);
}

// A purge takes no stamp past the held one and needs none: the shell absorbs.
#[test]
fn a_purge_of_a_row_stamped_ahead_survives_the_merge() {
    let planted = stamped("1", b"x", AHEAD);
    let store = seeded(std::slice::from_ref(&planted));
    store.delete_for_good("1").unwrap();
    let digest = store.state_digest().unwrap();

    assert_eq!(store.merge_records(&[planted]).unwrap(), 0);
    assert_eq!(store.state_digest().unwrap(), digest);
}

// Nothing outranks the last stamp there is, so a write over it ties and the
// content decides. What matters is that the stamp stays an integer: a REAL
// would fail every later read of the row.
#[test]
fn a_write_over_the_last_stamp_saturates() {
    let store = seeded(&[stamped("1", b"x", i64::MAX)]);
    store.upsert(&rec("1", b"mine")).unwrap();
    assert_eq!(row(&store, "1").updated_at, i64::MAX);
    store.set_favorite("1", true).unwrap();
    assert_eq!(row(&store, "1").updated_at, i64::MAX);
    store.delete("1").unwrap();
    assert_eq!(row(&store, "1").updated_at, i64::MAX);
    store.restore("1").unwrap();
    assert_eq!(row(&store, "1").updated_at, i64::MAX);
}

#[test]
fn a_write_over_an_older_stamp_takes_the_wall_clock() {
    let store = seeded(&[stamped("1", b"x", 1000)]);
    let before = super::now_ms();
    store.upsert(&rec("1", b"mine")).unwrap();
    let after = super::now_ms();
    assert!((before..=after).contains(&row(&store, "1").updated_at));
}

#[test]
fn merge_is_commutative_across_divergent_stores() {
    let a = seeded(&[
        stamped("1", b"a1", 100), // b wins
        stamped("2", b"a2", 300), // a wins
        stamped("3", b"a3", 100), // only in a
    ]);
    let b = seeded(&[
        stamped("1", b"b1", 200),
        stamped("2", b"b2", 200),
        stamped("4", b"b4", 100), // only in b
    ]);
    let (from_a, from_b) = (a.export_for_sync().unwrap(), b.export_for_sync().unwrap());

    a.merge_records(&from_b).unwrap();
    b.merge_records(&from_a).unwrap();

    assert_eq!(a.state_digest().unwrap(), b.state_digest().unwrap());
    assert_eq!(row(&a, "1").payload, b"b1");
    assert_eq!(row(&a, "2").payload, b"a2");
    // Records held by only one side are additions, never conflicts.
    assert_eq!(a.export_for_sync().unwrap().len(), 4);
}

#[test]
fn merge_preserves_timestamps_end_to_end() {
    let mut original = stamped("1", b"x", 222);
    original.created_at = 111;
    let a = seeded(&[original]);
    let b = seeded(&[]);

    b.merge_records(&a.export_for_sync().unwrap()).unwrap();

    assert_eq!(row(&b, "1"), row(&a, "1"));
}

#[test]
fn state_digest_matches_exactly_on_equal_state() {
    let rows = [stamped("1", b"x", 100), stamped("2", b"y", 200)];
    let a = seeded(&rows);
    let b = seeded(&rows);
    assert_eq!(a.state_digest().unwrap(), b.state_digest().unwrap());

    // Any content change moves the digest.
    b.merge_records(&[stamped("2", b"changed", 300)]).unwrap();
    assert_ne!(a.state_digest().unwrap(), b.state_digest().unwrap());
}

// Tombstones are state: a vault that has seen a delete is not the same vault as
// one that never held the row, and the digest has to say so or the delete never
// propagates.
#[test]
fn state_digest_counts_tombstones() {
    let a = seeded(&[stamped("1", b"x", 100)]);
    let b = seeded(&[stamped("1", b"x", 100), tombstone("2", 100)]);
    assert_ne!(a.state_digest().unwrap(), b.state_digest().unwrap());

    b.purge_tombstones_before(200).unwrap();
    assert_eq!(a.state_digest().unwrap(), b.state_digest().unwrap());
}

#[test]
fn purge_tombstones_before_spares_live_and_recent_rows() {
    let store = seeded(&[
        stamped("live", b"x", 1000),
        tombstone("old", 1000),
        tombstone("recent", 9000),
    ]);

    assert_eq!(store.purge_tombstones_before(5000).unwrap(), 1);

    let mut ids: Vec<String> = store
        .export_for_sync()
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect();
    ids.sort();
    assert_eq!(ids, ["live", "recent"]);
}

// Restore scrubs the source device's sync bookkeeping by prefix. The match must
// be a literal prefix — `_` is a LIKE wildcard, so a naive `LIKE 'sync_%'` would
// also eat `syncopation`.
// The database is owner-only from the moment it exists — not chmod'ed after the
// open and the migrations, when the file (and its WAL) had already been on disk
// under the umask for the whole open. The `-wal` and `-shm` files SQLite adds
// take the main file's mode, so a write after the open has to leave them 0600
// as well; `snapshot_to` creates its destination the same way.
#[cfg(unix)]
#[test]
fn the_database_and_its_wal_are_owner_only_from_creation() {
    use std::os::unix::fs::PermissionsExt;
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let sibling = |path: &std::path::Path, suffix: &str| {
        let mut s = path.as_os_str().to_owned();
        s.push(suffix);
        PathBuf::from(s)
    };

    let path = tmp_db();
    let store = SqliteStore::open(&path, KEY).unwrap();
    store.upsert(&rec("a", b"payload")).unwrap();

    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&sibling(&path, "-wal")), 0o600);
    assert_eq!(mode(&sibling(&path, "-shm")), 0o600);

    let snapshot = path.with_file_name("snapshot.db");
    store.snapshot_to(&snapshot, KEY).unwrap();
    assert_eq!(mode(&snapshot), 0o600);

    // A database that already exists with a looser mode is tightened before it
    // is opened, so a vault written by an older build catches up on first open.
    drop(store);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let _reopened = SqliteStore::open(&path, KEY).unwrap();
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn meta_delete_prefix_removes_only_the_namespace() {
    let store = SqliteStore::open(&tmp_db(), KEY).unwrap();
    store.meta_set("sync_last_digest", "deadbeef").unwrap();
    store.meta_set("sync_remote_rev", "r1").unwrap();
    store.meta_set("syncopation", "keep").unwrap();
    store.meta_set("kdf", "argon2id").unwrap();

    assert_eq!(store.meta_delete_prefix(SYNC_META_PREFIX).unwrap(), 2);

    assert_eq!(store.meta_get("sync_last_digest").unwrap(), None);
    assert_eq!(store.meta_get("sync_remote_rev").unwrap(), None);
    assert_eq!(
        store.meta_get("syncopation").unwrap().as_deref(),
        Some("keep")
    );
    assert_eq!(store.meta_get("kdf").unwrap().as_deref(), Some("argon2id"));
}

// --- attachments --------------------------------------------------------------

fn att(id: &str, entry_id: &str, blob: &[u8]) -> Attachment {
    Attachment {
        meta: AttachmentMeta {
            id: id.into(),
            entry_id: entry_id.into(),
            name: format!("{id}.pdf"),
            mime: Some("application/pdf".into()),
            size: blob.len() as i64,
            created_at: 100,
            updated_at: 100,
            deleted_at: None,
        },
        blob: blob.to_vec(),
    }
}

// An attachment of entry "1" at a given `updated_at`, as the merge reasons.
fn att_at(id: &str, blob: &[u8], updated_at: i64) -> Attachment {
    let mut a = att(id, "1", blob);
    a.meta.updated_at = updated_at;
    a
}

fn att_row(store: &SqliteStore, id: &str) -> Attachment {
    store
        .export_attachments_for_sync()
        .unwrap()
        .into_iter()
        .find(|a| a.meta.id == id)
        .unwrap()
}

fn listed(store: &SqliteStore, entry_id: &str) -> Vec<String> {
    store
        .list_attachments(entry_id)
        .unwrap()
        .into_iter()
        .map(|m| m.id)
        .collect()
}

#[test]
fn an_attachment_round_trips_and_lists_under_its_entry_only() {
    let store = seeded(&[stamped("1", b"x", 1000), stamped("2", b"y", 1000)]);
    store
        .insert_attachment(&att("a1", "1", b"sealed-file"))
        .unwrap();
    store.insert_attachment(&att("b1", "2", b"other")).unwrap();

    let metas = store.list_attachments("1").unwrap();
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].name, "a1.pdf");
    assert_eq!(metas[0].size, 11);
    // The insert stamps both clocks, like `upsert` does for an entry.
    assert!(metas[0].created_at > 100);
    assert_eq!(metas[0].created_at, metas[0].updated_at);

    let got = store.get_attachment("a1").unwrap().unwrap();
    assert_eq!(got.blob, b"sealed-file");
    assert_eq!(got.meta.entry_id, "1");
    assert_eq!(store.get_attachment("missing").unwrap(), None);
}

#[test]
fn removing_an_attachment_discards_its_blob_and_hides_it() {
    let store = seeded(&[stamped("1", b"x", 1000)]);
    store
        .insert_attachment(&att("a1", "1", b"sealed-file"))
        .unwrap();

    store.remove_attachment("a1").unwrap();

    assert!(listed(&store, "1").is_empty());
    assert_eq!(store.get_attachment("a1").unwrap(), None);
    // The tombstone stays for sync, with nothing of the file left in it.
    let shell = att_row(&store, "a1");
    assert!(shell.meta.deleted_at.is_some());
    assert!(shell.blob.is_empty());
    assert_eq!((shell.meta.name.as_str(), shell.meta.size), ("", 0));
}

#[test]
fn deleting_an_entry_tombstones_its_attachments_and_restoring_brings_them_back() {
    let store = seeded(&[stamped("1", b"x", 1000)]);
    store.insert_attachment(&att("a1", "1", b"kept")).unwrap();
    store
        .insert_attachment(&att("a2", "1", b"removed"))
        .unwrap();
    store.remove_attachment("a2").unwrap();

    store.delete("1").unwrap();
    assert!(listed(&store, "1").is_empty());
    let tombstone = att_row(&store, "a1");
    assert_eq!(tombstone.meta.deleted_at, row(&store, "1").deleted_at);
    assert_eq!(tombstone.blob, b"kept", "an archived entry keeps its files");

    store.restore("1").unwrap();
    // The one the delete took comes back; the one removed before it does not.
    assert_eq!(listed(&store, "1"), vec!["a1"]);
    assert_eq!(store.get_attachment("a1").unwrap().unwrap().blob, b"kept");
    assert_eq!(store.get_attachment("a2").unwrap(), None);
}

#[test]
fn purging_an_entry_purges_its_attachments() {
    let store = seeded(&[stamped("1", b"x", 1000), stamped("2", b"y", 1000)]);
    store
        .insert_attachment(&att("a1", "1", b"secret-file"))
        .unwrap();
    store
        .insert_attachment(&att("b1", "2", b"untouched"))
        .unwrap();
    store.delete("1").unwrap();

    store.purge("1").unwrap();

    let shell = att_row(&store, "a1");
    assert!(shell.blob.is_empty());
    assert!(shell.meta.deleted_at.is_some());
    assert_eq!(shell.meta.name, "");
    assert_eq!(
        store.get_attachment("b1").unwrap().unwrap().blob,
        b"untouched"
    );
}

#[test]
fn reclaiming_tombstones_takes_the_attachments_with_them() {
    let store = seeded(&[stamped("live", b"x", 1000), tombstone("old", 1000)]);
    store
        .insert_attachment(&att("a1", "live", b"kept"))
        .unwrap();
    store
        .insert_attachment(&att("a2", "live", b"gone"))
        .unwrap();
    store.remove_attachment("a2").unwrap();
    let mut archived = att("o1", "old", b"archived");
    archived.meta.deleted_at = Some(1000);
    store.import_attachments(&[archived]).unwrap();

    store.purge_tombstones_before(i64::MAX).unwrap();

    let ids: Vec<String> = store
        .export_attachments_for_sync()
        .unwrap()
        .into_iter()
        .map(|a| a.meta.id)
        .collect();
    assert_eq!(ids, vec!["a1"]);
}

#[test]
fn merge_attachments_is_last_writer_wins_and_a_newer_tombstone_wins() {
    let store = seeded(&[stamped("1", b"x", 1000)]);
    store
        .import_attachments(&[att_at("a1", b"v1", 1000)])
        .unwrap();

    // Older incoming: nothing written.
    assert_eq!(
        store
            .merge_attachments(&[att_at("a1", b"v0", 500)])
            .unwrap(),
        0
    );
    assert_eq!(att_row(&store, "a1").blob, b"v1");

    // A peer removed it later — a blob-less shell, which is what a removal is:
    // the shell wins. (A tombstone that kept its blob is an archive, and under
    // a live entry the reconcile brings it back; see
    // `an_entry_a_merge_brings_back_brings_its_archived_files_with_it`.)
    let mut tomb = att_at("a1", b"", 2000);
    tomb.meta.deleted_at = Some(2000);
    assert_eq!(store.merge_attachments(&[tomb]).unwrap(), 1);
    assert!(listed(&store, "1").is_empty());
    assert!(att_row(&store, "a1").blob.is_empty());

    // An unknown row arrives verbatim.
    assert_eq!(
        store
            .merge_attachments(&[att_at("a2", b"new", 3000)])
            .unwrap(),
        1
    );
    assert_eq!(att_row(&store, "a2").meta.updated_at, 3000);
}

// "Remove" has to hold against a peer that still holds the file live — even
// one whose copy is stamped later — or a sync would hand it straight back.
#[test]
fn a_removed_attachment_does_not_come_back_from_a_peer() {
    let store = seeded(&[stamped("1", b"x", 1000)]);
    store
        .import_attachments(&[att_at("a1", b"file", 1000)])
        .unwrap();
    store.remove_attachment("a1").unwrap();

    assert_eq!(
        store
            .merge_attachments(&[att_at("a1", b"file", i64::MAX)])
            .unwrap(),
        0
    );
    assert!(att_row(&store, "a1").blob.is_empty());
    assert!(listed(&store, "1").is_empty());

    // And the shell travels: the peer that held it live gives it up.
    let peer = seeded(&[stamped("1", b"x", 1000)]);
    peer.import_attachments(&[att_at("a1", b"file", i64::MAX)])
        .unwrap();
    peer.merge_attachments(&store.export_attachments_for_sync().unwrap())
        .unwrap();
    assert_eq!(
        peer.export_attachments_for_sync().unwrap(),
        store.export_attachments_for_sync().unwrap()
    );
}

// A purge arriving through the entry merge takes the entry's files on this
// device too — including one added here that the purging peer never saw.
#[test]
fn a_merged_entry_purge_purges_its_attachments_here() {
    let purged = seeded(&[tombstone("1", 1000)]);
    purged.purge("1").unwrap();
    let peer = seeded(&[stamped("1", b"x", 1000)]);
    peer.insert_attachment(&att("a1", "1", b"added-here"))
        .unwrap();

    peer.merge_records(&purged.export_for_sync().unwrap())
        .unwrap();

    assert!(att_row(&peer, "a1").blob.is_empty());
    assert!(listed(&peer, "1").is_empty());
}

// --- an attachment never outlives its entry -------------------------------------
//
// Live entry: the file may be live or tombstoned. Archived entry: tombstoned
// too. Purged or missing entry: a purged shell. However a row got there.

// A shell: tombstoned, with nothing of the file left in it.
fn is_shell(a: &Attachment) -> bool {
    a.meta.deleted_at.is_some() && a.blob.is_empty() && a.meta.name.is_empty()
}

// The peer added a file before it heard of the purge here: the merge keeps the
// entry purged, and the file has to go with it rather than arrive live.
#[test]
fn a_peer_file_for_an_entry_purged_here_arrives_as_a_shell() {
    let store = seeded(&[tombstone("1", 1000)]);
    store.purge("1").unwrap();

    store
        .merge_attachments(&[att_at("a1", b"file", i64::MAX - 1)])
        .unwrap();

    assert!(is_shell(&att_row(&store, "a1")));
    assert!(listed(&store, "1").is_empty());
    assert_eq!(store.get_attachment("a1").unwrap(), None);
    assert_eq!(store.attachment_bytes().unwrap(), 0);
}

// A purge that stopped between the entry and its files — written here directly,
// as a crash would leave it. Nothing lists or hands out the file meanwhile, and
// the next merge, whatever it carries, finishes the purge.
#[test]
fn a_purge_cut_short_is_finished_by_the_next_merge() {
    let store = seeded(&[tombstone("1", 1000)]);
    store.purge("1").unwrap();
    store
        .import_attachments(&[att("a1", "1", b"left")])
        .unwrap();

    assert!(listed(&store, "1").is_empty());
    assert_eq!(store.get_attachment("a1").unwrap(), None);

    assert_eq!(store.merge_records(&[]).unwrap(), 1);
    assert!(is_shell(&att_row(&store, "a1")));
}

// The entry and its files are emptied together or not at all.
#[test]
fn a_purge_that_fails_on_the_files_leaves_the_entry_too() {
    let store = seeded(&[tombstone("1", 1000)]);
    let mut archived = att("a1", "1", b"file");
    archived.meta.deleted_at = Some(1000);
    store.import_attachments(&[archived]).unwrap();
    store.refuse_attachment_writes_for_test().unwrap();

    assert!(store.purge("1").is_err());

    assert_eq!(row(&store, "1").payload, b"sealed-payload");
    assert_eq!(att_row(&store, "a1").blob, b"file");
}

// Two devices archive the same entry at different instants, and the one whose
// archive wins never saw the other's file: the file stays archived at its own
// instant, and the restore must bring it back all the same — what makes a
// file restorable is that it still has its bytes, not when it was archived.
#[test]
fn a_file_archived_at_another_instant_than_its_entry_is_restored_with_it() {
    let store = seeded(&[tombstone("1", 2000)]);
    let mut archived = att("a1", "1", b"file");
    archived.meta.deleted_at = Some(1000);
    archived.meta.updated_at = 1000;
    store.import_attachments(&[archived]).unwrap();
    assert!(listed(&store, "1").is_empty());

    store.restore("1").unwrap();

    assert_eq!(listed(&store, "1"), vec!["a1"]);
    assert_eq!(store.get_attachment("a1").unwrap().unwrap().blob, b"file");
}

// The entry comes back live through a merge rather than a restore — a peer
// edited it after this device archived it — and its archived files come back
// with it: a file that still has its bytes is never left hidden under an entry
// that is on screen. Stamped from the entry's row, so every device agrees.
#[test]
fn an_entry_a_merge_brings_back_brings_its_archived_files_with_it() {
    let store = seeded(&[tombstone("1", 1000)]);
    let mut archived = att("a1", "1", b"file");
    archived.meta.deleted_at = Some(1000);
    archived.meta.updated_at = 1000;
    store.import_attachments(&[archived]).unwrap();

    assert_eq!(
        store
            .merge_records(&[stamped("1", b"edited", 3000)])
            .unwrap(),
        2
    );

    assert_eq!(listed(&store, "1"), vec!["a1"]);
    let back = att_row(&store, "a1");
    assert_eq!(back.meta.deleted_at, None);
    assert_eq!(back.meta.updated_at, 3000);
}

// A file a peer added to an entry archived here is archived with it, at the
// entry's own `deleted_at`, and a restore brings it back.
#[test]
fn a_peer_file_for_an_entry_archived_here_is_archived_and_restored_with_it() {
    let store = seeded(&[tombstone("1", 1000)]);

    store
        .merge_attachments(&[att_at("a1", b"file", 2000)])
        .unwrap();

    let archived = att_row(&store, "a1");
    assert_eq!(archived.meta.deleted_at, Some(1000));
    assert_eq!(archived.blob, b"file");
    assert!(listed(&store, "1").is_empty());

    store.restore("1").unwrap();
    assert_eq!(listed(&store, "1"), vec!["a1"]);
}

// A file's state is its entry's, so the entry's stamp is what carries a delete
// or a restore, even for a file whose own stamp is ahead of both.
#[test]
fn a_file_stamped_ahead_follows_its_entry_through_a_delete_and_a_restore() {
    let entry = stamped("1", b"x", AHEAD);
    let file = att_at("a1", b"file", AHEAD + 1000);
    let (store, peer) = (seeded(&[]), seeded(&[]));
    for s in [&store, &peer] {
        s.merge_records(std::slice::from_ref(&entry)).unwrap();
        s.merge_attachments(std::slice::from_ref(&file)).unwrap();
    }
    let exchange = || {
        for (from, to) in [(&peer, &store), (&store, &peer)] {
            let recs = from.export_for_sync().unwrap();
            let atts = from.export_attachments_for_sync().unwrap();
            to.merge(&recs, &atts, &[]).unwrap();
            let digest = to.state_digest().unwrap();
            to.merge(&recs, &atts, &[]).unwrap();
            assert_eq!(to.state_digest().unwrap(), digest);
        }
        assert_eq!(store.state_digest().unwrap(), peer.state_digest().unwrap());
    };

    store.delete("1").unwrap();
    exchange();
    for s in [&store, &peer] {
        assert!(s.list().unwrap().is_empty());
        assert!(att_row(s, "a1").meta.deleted_at.is_some());
    }

    store.restore("1").unwrap();
    exchange();
    for s in [&store, &peer] {
        assert_eq!(listed(s, "1"), vec!["a1"]);
    }

    store.remove_attachment("a1").unwrap();
    exchange();
    assert!(is_shell(&att_row(&peer, "a1")));
}

// Belt and braces: even a live row under an archived entry is never listed or
// handed out, merge or no merge.
#[test]
fn a_live_file_under_an_archived_entry_is_not_listed() {
    let store = seeded(&[tombstone("1", 1000)]);
    store
        .import_attachments(&[att("a1", "1", b"file")])
        .unwrap();

    assert!(listed(&store, "1").is_empty());
    assert_eq!(store.get_attachment("a1").unwrap(), None);
}

#[test]
fn attachment_bytes_counts_every_file_the_vault_still_holds() {
    let store = seeded(&[stamped("1", b"x", 1000), tombstone("2", 1000)]);
    store.insert_attachment(&att("a1", "1", b"12345")).unwrap();
    store.insert_attachment(&att("a2", "1", b"gone")).unwrap();
    store.remove_attachment("a2").unwrap();
    let mut archived = att("b1", "2", b"123");
    archived.meta.deleted_at = Some(1000);
    store.import_attachments(&[archived]).unwrap();

    // The archived file still rides every pack; the removed one does not.
    assert_eq!(store.attachment_bytes().unwrap(), 8);
}

#[test]
fn the_digest_sees_attachments_and_ignores_their_absence() {
    let a = seeded(&[stamped("1", b"x", 1000)]);
    let b = seeded(&[stamped("1", b"x", 1000)]);
    // No attachments: the digest is the entries' alone, as before they existed.
    assert_eq!(
        a.state_digest().unwrap(),
        super::state_digest(&a.export_for_sync().unwrap())
    );

    b.import_attachments(&[att_at("a1", b"file", 1000)])
        .unwrap();
    assert_ne!(a.state_digest().unwrap(), b.state_digest().unwrap());

    a.merge_attachments(&b.export_attachments_for_sync().unwrap())
        .unwrap();
    assert_eq!(a.state_digest().unwrap(), b.state_digest().unwrap());
}
