//! An item's past versions on this device (`SqliteStore::versions`): listed by
//! when each was replaced, opened one at a time, and restored as the item.
//!
//! A version is unsealed here and only for the one the user opens, under the
//! same rules as a reveal: the session has to be unlocked, and what goes out
//! is `Entry::redacted`. The list carries no payload at all.

use serde::Serialize;
use tauri::{AppHandle, State};

use crate::credential_identities;
use crate::crypto::PayloadCipher;
use crate::error::{Error, Result};
use crate::models::{Entry, EntryMetaDto};
use crate::session::{meta_dto_of, store_err};
use crate::state::AppState;
use crate::store::{migrate, SqliteStore, VaultStore};

/// One past version as the history list shows it: which, and when the write
/// that replaced it landed here (RFC 3339).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryVersionDto {
    pub id: i64,
    pub replaced_at: String,
}

// The past versions of item `id` on this device, newest first: when each was
// replaced, and nothing it held.
#[tauri::command]
pub fn list_entry_versions(id: String, state: State<'_, AppState>) -> Result<Vec<EntryVersionDto>> {
    let session = state.session.lock().unwrap();
    let versions = session.store()?.versions(&id).map_err(store_err)?;
    Ok(versions
        .into_iter()
        .map(|version| EntryVersionDto {
            id: version.id,
            replaced_at: chrono::DateTime::from_timestamp_millis(version.replaced_at)
                .map(|at| at.to_rfc3339())
                .unwrap_or_default(),
        })
        .collect())
}

// One past version of item `id`, unsealed, as a reveal hands out an item.
#[tauri::command]
pub fn reveal_entry_version(id: String, version: i64, state: State<'_, AppState>) -> Result<Entry> {
    let session = state.session.lock().unwrap();
    let mut entry = unseal_version(session.store()?, &session.payload_cipher()?, &id, version)?;
    entry.reconcile_ssh_public(None);
    Ok(entry.redacted())
}

// Make version `version` of item `id` the item again. A save in all but where
// the content comes from: what the item holds now becomes a past version, and
// its password history goes on from the current one.
#[tauri::command]
pub fn restore_entry_version(
    id: String,
    version: i64,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<EntryMetaDto> {
    let session = state.session.lock().unwrap();
    let store = session.store()?;
    restore_version_in(
        store,
        &session.payload_cipher()?,
        &id,
        version,
        &super::vault::now(),
    )?;
    // Off this thread, so it reads the vault once this lock is let go.
    credential_identities::publish(&app);
    meta_dto_of(store, &id)
}

fn unseal_version(
    store: &SqliteStore,
    cipher: &PayloadCipher,
    id: &str,
    version: i64,
) -> Result<Entry> {
    let stored = store
        .version(id, version)
        .map_err(store_err)?
        .ok_or(Error::NotFound)?;
    cipher.unseal(&stored.entry_id, &stored.payload)
}

/// Write version `version` of the live item `id` over it, stamped `now`.
/// The version comes out of Rust whole — passkey keys and the keys a newer
/// build wrote included. Two things are taken from the row it replaces: the
/// password history and its stamp, which move on from there as a save's do
/// (`Entry::record_password_change`), and its passkeys, which are kept beside
/// the version's own. A passkey is a credential a site holds the other half
/// of: one registered since the version was made would otherwise be left in
/// history alone, to age out of it, and the account with it. An archived item
/// is not restored into: it is `NotFound`, as its reveal is.
pub(crate) fn restore_version_in(
    store: &SqliteStore,
    cipher: &PayloadCipher,
    id: &str,
    version: i64,
    now: &str,
) -> Result<()> {
    let mut entry = unseal_version(store, cipher, id, version)?;
    let current = store.get(id).map_err(store_err)?.ok_or(Error::NotFound)?;
    let mut current = cipher.unseal(&current.id, &current.payload)?;
    entry.record_password_change(Some(&mut current), now);
    keep_passkeys(&mut entry, &mut current);
    entry.updated_at = Some(now.to_string());
    let payload = cipher.seal(&entry)?;
    store
        .save(
            &migrate::build_record(&entry, payload)?,
            &migrate::same_item(cipher),
        )
        .map_err(store_err)
}

// `current`'s passkeys, then those of `entry` it does not hold: the item's own
// first, since theirs are the counters last signed with.
fn keep_passkeys(entry: &mut Entry, current: &mut Entry) {
    let mut kept = current.passkeys.take().unwrap_or_default();
    for passkey in entry.passkeys.take().unwrap_or_default() {
        if !kept
            .iter()
            .any(|held| held.credential_id == passkey.credential_id)
        {
            kept.push(passkey);
        }
    }
    entry.passkeys = (!kept.is_empty()).then_some(kept);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::vault::{merge_into, save_in};
    use crate::crypto::VaultKey;

    const THEN: &str = "2026-01-01T00:00:00.000Z";
    const NOW: &str = "2026-09-26T12:00:00.000Z";

    fn open(dir: &tempfile::TempDir) -> (SqliteStore, PayloadCipher) {
        let key = VaultKey::legacy_from_password("pw");
        let store = SqliteStore::open(&dir.path().join("vault.db"), key.sqlcipher_key().as_slice())
            .unwrap();
        (store, key.payload_cipher())
    }

    fn login(password: &str) -> Entry {
        serde_json::from_value(serde_json::json!({
            "id": "l1", "type": "login", "title": "Site", "username": "alice",
            "password": password, "createdAt": THEN, "updatedAt": THEN
        }))
        .unwrap()
    }

    // What the webview sends back for the item as it is stored now, edited by
    // `edit`, with the save stamp it puts on every save.
    fn from_the_webview(
        store: &SqliteStore,
        cipher: &PayloadCipher,
        edit: impl FnOnce(&mut Entry),
    ) -> Entry {
        let mut entry = current(store, cipher).redacted();
        edit(&mut entry);
        entry.updated_at = Some(NOW.into());
        entry
    }

    fn passwords(store: &SqliteStore, cipher: &PayloadCipher) -> Vec<String> {
        store
            .versions("l1")
            .unwrap()
            .iter()
            .map(|v| {
                unseal_version(store, cipher, "l1", v.id)
                    .unwrap()
                    .password
                    .unwrap()
            })
            .collect()
    }

    fn current(store: &SqliteStore, cipher: &PayloadCipher) -> Entry {
        let record = store.get("l1").unwrap().unwrap();
        cipher.unseal(&record.id, &record.payload).unwrap()
    }

    // A save from the app keeps what it replaced; the same item sent back with
    // nothing changed but its save stamp keeps nothing.
    #[test]
    fn an_app_save_keeps_a_version_and_an_unchanged_one_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let (store, cipher) = open(&dir);
        save_in(&store, &cipher, login("one"), THEN).unwrap();

        let unchanged = from_the_webview(&store, &cipher, |_| {});
        save_in(&store, &cipher, unchanged, NOW).unwrap();
        assert!(passwords(&store, &cipher).is_empty());

        let changed = from_the_webview(&store, &cipher, |e| e.password = Some("two".into()));
        save_in(&store, &cipher, changed, NOW).unwrap();
        assert_eq!(passwords(&store, &cipher), ["one"]);
        assert!(store.row_meta("l1").unwrap().unwrap().has_history);
    }

    // A `.swftx` brought in over the item keeps what it held when the file
    // changes it, and nothing when the file holds it as it is.
    #[test]
    fn an_import_that_changes_an_item_keeps_a_version() {
        let dir = tempfile::tempdir().unwrap();
        let (store, cipher) = open(&dir);
        save_in(&store, &cipher, login("one"), THEN).unwrap();
        let record =
            |entry: &Entry| migrate::build_record(entry, cipher.seal(entry).unwrap()).unwrap();

        let same = current(&store, &cipher);
        merge_into(&store, &cipher, &[record(&same)]).unwrap();
        assert!(passwords(&store, &cipher).is_empty());

        merge_into(&store, &cipher, &[record(&login("from the file"))]).unwrap();
        assert_eq!(passwords(&store, &cipher), ["one"]);
    }

    // A version restored is the item again, whole; what the item held is kept
    // as a version of its own, and the password history goes on from it.
    #[test]
    fn a_restore_round_trips_and_keeps_what_it_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let (store, cipher) = open(&dir);
        let mut first = login("one");
        first.note = Some("the first note".into());
        save_in(&store, &cipher, first, THEN).unwrap();
        let second = from_the_webview(&store, &cipher, |e| {
            e.password = Some("two".into());
            e.note = None;
        });
        save_in(&store, &cipher, second, NOW).unwrap();
        let version = store.versions("l1").unwrap()[0].id;

        restore_version_in(&store, &cipher, "l1", version, NOW).unwrap();

        let restored = current(&store, &cipher);
        assert_eq!(restored.password.as_deref(), Some("one"));
        assert_eq!(restored.note.as_deref(), Some("the first note"));
        assert_eq!(restored.updated_at.as_deref(), Some(NOW));
        let history: Vec<&str> = restored
            .password_history
            .iter()
            .flatten()
            .map(|item| item.password.as_str())
            .collect();
        assert_eq!(history, ["two", "one"]);
        assert_eq!(passwords(&store, &cipher), ["two", "one"]);
    }

    // A passkey registered after the version was made stays on the item when
    // the version is restored, beside the one the version held and the item
    // has since lost.
    #[test]
    fn a_restore_keeps_the_items_passkeys_beside_the_versions() {
        let dir = tempfile::tempdir().unwrap();
        let (store, cipher) = open(&dir);
        let passkey = |id: &str| -> crate::models::Passkey {
            serde_json::from_value(serde_json::json!({
                "credentialId": id, "rpId": "acme.test", "userHandle": "dWgx",
                "userName": "alice", "userDisplayName": "Alice", "privateKey": "a2V5"
            }))
            .unwrap()
        };
        let write = |entry: &Entry| {
            store
                .save(
                    &migrate::build_record(entry, cipher.seal(entry).unwrap()).unwrap(),
                    &migrate::same_item(&cipher),
                )
                .unwrap()
        };
        let mut first = login("one");
        first.passkeys = Some(vec![passkey("old")]);
        write(&first);
        let mut second = login("two");
        second.passkeys = Some(vec![passkey("new")]);
        second.updated_at = Some(NOW.into());
        write(&second);
        let version = store.versions("l1").unwrap()[0].id;

        restore_version_in(&store, &cipher, "l1", version, NOW).unwrap();

        let restored = current(&store, &cipher);
        assert_eq!(restored.password.as_deref(), Some("one"));
        let ids: Vec<&str> = restored
            .passkeys
            .iter()
            .flatten()
            .map(|key| key.credential_id.as_str())
            .collect();
        assert_eq!(ids, ["new", "old"]);
    }

    // A version is opened for its own item only, and an archived item has
    // nothing to restore into.
    #[test]
    fn a_version_belongs_to_its_item_and_an_archived_one_is_not_restored() {
        let dir = tempfile::tempdir().unwrap();
        let (store, cipher) = open(&dir);
        save_in(&store, &cipher, login("one"), THEN).unwrap();
        let changed = from_the_webview(&store, &cipher, |e| e.password = Some("two".into()));
        save_in(&store, &cipher, changed, NOW).unwrap();
        let version = store.versions("l1").unwrap()[0].id;

        assert!(matches!(
            unseal_version(&store, &cipher, "other", version),
            Err(Error::NotFound)
        ));
        store.delete("l1").unwrap();
        assert!(matches!(
            restore_version_in(&store, &cipher, "l1", version, NOW),
            Err(Error::NotFound)
        ));
    }
}
