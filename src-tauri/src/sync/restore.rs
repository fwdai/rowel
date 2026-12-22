//! Fresh-install restore: adopt a remote `.rowel` pack as *the* local vault.
//!
//! This is the one path that installs a vault it did not create, and it only
//! ever runs on an install that has none. A device that already holds a vault
//! merges instead (the sync engine); replacing an existing DB with a remote
//! snapshot would silently discard whatever had not been pushed yet.
//!
//! A pack carries its vault id inside the snapshot, and a restore keeps it. A
//! Drive restore then stamps the id the pack was *filed under* on top
//! (`commands::setup`): the file name is where the account addresses the
//! vault, and the snapshot can lag it — the engine commits an adopted id only
//! after the run that pushed the pack has succeeded.
//!
//! A pack under a bound key is restored as the lockbox its key names or not at
//! all; a backup file takes that id.

// Reached from onboarding's `setup_restore_from_account`, which is what supplies
// the two things this path needs and no other caller can: the master password
// (asked for on a screen that runs before a vault exists) and account credentials
// held in memory, since the token file is sealed under a vault key that does not
// exist until this function has produced one.

use std::fs;
use std::path::Path;

use tauri::AppHandle;

use super::engine::remote_pack_error;
use super::pack::{self, PackError};
use crate::crypto::recovery::RecoveryCode;
use crate::crypto::{self, KdfParams, VaultKey};
use crate::error::{Error, Result};
use crate::storage;
use crate::store::{identity, SqliteStore, StoreError, SYNC_META_PREFIX};

/// What opens a pack being restored: the password its key derives from, or
/// the code of the recovery kit its header carries.
#[derive(Clone, Copy)]
pub enum Secret<'a> {
    Password(&'a str),
    Code(&'a RecoveryCode),
}

/// Restore the vault carried by `bytes` into this install's data dir.
pub fn restore_from_pack(
    app: &AppHandle,
    bytes: &[u8],
    secret: Secret<'_>,
    filed_as: Option<&str>,
) -> Result<(VaultKey, SqliteStore)> {
    restore_with(
        &storage::db_path(app)?,
        &storage::kdf_sidecar_path(app)?,
        bytes,
        secret,
        filed_as,
    )
}

/// A bound key belongs to one lockbox: a pack under it filed as another is a
/// copy someone put there. Any other descriptor goes by its file name.
fn may_be_filed_as(params: &KdfParams, filed_as: &str) -> bool {
    params.lockbox().is_none_or(|own| own == filed_as)
}

#[cfg(test)]
pub fn restore_at(
    db_path: &Path,
    sidecar_path: &Path,
    bytes: &[u8],
    password: &str,
) -> Result<(VaultKey, SqliteStore)> {
    restore_with(
        db_path,
        sidecar_path,
        bytes,
        Secret::Password(password),
        None,
    )
}

/// The path-level core of [`restore_from_pack`].
///
/// Sequence: refuse if a vault is already here, unpack, refuse a pack that is
/// not the vault it is filed as, write the KDF sidecar, derive, write the
/// snapshot, open, and keep the header's recovery slot if it verifies under the
/// key the open proved. Opening is what validates the password — SQLCipher
/// cannot read a byte under the wrong key — and what surfaces a snapshot from a
/// future build as [`Error::VaultTooNew`] rather than as a wrong password.
///
/// A code is tried against the kit in the header and proved by the same open a
/// password is; a header with no kit, or a code that is not its kit's, writes
/// nothing.
///
/// `filed_as` is the vault id an account files the pack under, `None` for a
/// backup file ([`may_be_filed_as`]).
pub fn restore_with(
    db_path: &Path,
    sidecar_path: &Path,
    bytes: &[u8],
    secret: Secret<'_>,
    filed_as: Option<&str>,
) -> Result<(VaultKey, SqliteStore)> {
    // Hard guard, before anything is read or written. Not `db_exists` (which
    // ignores a zero-length file): if anything at all sits at the vault path,
    // this install is not the fresh install this path is for.
    if db_path.exists() {
        // The same refusal `setup::guard_no_vault` gives, reached from the
        // other side: a vault is here, so this install is not a fresh one.
        return Err(Error::AlreadySetUp);
    }

    // Validated before the first write, so a bad file never touches the disk.
    let unpacked = pack::unpack(bytes)?;
    let params = KdfParams::from_json(&unpacked.kdf_params_json)?;
    if filed_as.is_some_and(|id| !may_be_filed_as(&params, id)) {
        return Err(remote_pack_error(PackError::BadKdf));
    }
    let recovery_path = sidecar_path.with_file_name(storage::RECOVERY_SIDECAR_FILE);
    if let Secret::Code(_) = secret {
        if unpacked.recovery.is_none() {
            return Err(Error::NoRecoveryKit);
        }
    }

    let installed = install(
        db_path,
        sidecar_path,
        &recovery_path,
        &unpacked,
        &params,
        secret,
    );
    match installed {
        Ok(restored) => Ok(restored),
        Err(e) => {
            // Everything this function wrote goes away. A half-restored install
            // is the worst outcome available: a sidecar whose params do not
            // match the DB, or a DB that never finished, reads as "wrong master
            // password" forever after, and the user has no way to tell that
            // from actually mistyping it.
            storage::remove_db_files(db_path);
            let _ = fs::remove_file(sidecar_path);
            let _ = fs::remove_file(&recovery_path);
            Err(e)
        }
    }
}

// The write half, split out so `restore_with` has exactly one cleanup site.
fn install(
    db_path: &Path,
    sidecar_path: &Path,
    recovery_path: &Path,
    unpacked: &pack::Unpacked,
    params: &KdfParams,
    secret: Secret<'_>,
) -> Result<(VaultKey, SqliteStore)> {
    // Sidecar first, same invariant as `create_vault`: a DB must never exist
    // without the descriptor needed to open it. Written verbatim from the
    // header so the restored install derives byte-identically to the source.
    storage::atomic_write_file(sidecar_path, &unpacked.kdf_params_json)?;

    let (master, wrong) = match secret {
        Secret::Password(password) => (
            crypto::derive(password.as_bytes(), params)?,
            Error::InvalidPassword,
        ),
        Secret::Code(code) => {
            let kit = unpacked.recovery.as_ref().ok_or(Error::NoRecoveryKit)?;
            let master = kit
                .open_with_code(code)
                .map_err(|_| Error::RecoveryCodeWrong)?;
            (master, Error::RecoveryCodeWrong)
        }
    };
    let key = VaultKey::Argon2 { master };

    write_private(db_path, &unpacked.snapshot)?;

    // Same split `session::open_with_key` draws: only the key verification is
    // a wrong password (or code). A snapshot this build cannot write or read
    // for any other reason is a restore failure, and says so.
    let store = SqliteStore::open(db_path, &*key.sqlcipher_key()).map_err(|e| match e {
        StoreError::WrongKey => wrong,
        StoreError::SchemaNewer => Error::VaultTooNew,
        e => Error::Other(format!("could not open the restored vault: {e}")),
    })?;

    // The snapshot carries the *source* device's sync bookkeeping. Keeping it
    // would have this install believe it had already synced state it has never
    // seen; scrubbing by prefix keeps that true for keys the engine has not
    // invented yet.
    store
        .meta_delete_prefix(SYNC_META_PREFIX)
        .map_err(crate::session::store_err)?;

    // Whatever the snapshot says: under any other id its next run would file
    // the pack where every device refuses it.
    if let Some(lockbox) = params.lockbox() {
        identity::adopt_vault_id(&store, lockbox).map_err(crate::session::store_err)?;
    }

    // Only now that the key is proved can the header's slot be checked under
    // it; one that does not verify is not kept.
    if let Some(slot) = &unpacked.recovery {
        crate::recovery::take(recovery_path, &unpacked.kdf_params_json, &key, slot)?;
    }

    Ok((key, store))
}

// Create the DB file 0600 from the outset — `SqliteStore::open` chmods it too,
// but only after the bytes are already on disk and readable.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::recovery::{RecoveryCode, RecoverySlot};
    use crate::store::{Record, VaultStore};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const PASSWORD: &str = "correct horse battery staple";

    const VAULT: &str = "v1";

    // Low-cost Argon2id keeps these tests fast; production uses the 64 MiB defaults.
    fn unbound() -> KdfParams {
        KdfParams::argon2id(b"salt-restore-0123456789012345678", 256, 1, 1)
    }

    fn params() -> KdfParams {
        bound_to(VAULT)
    }

    fn bound_to(vault: &str) -> KdfParams {
        let mut bound = unbound().bind(vault).unwrap();
        if let KdfParams::Argon2idBound { nonce, .. } = &mut bound {
            *nonce = "n0".into();
        }
        bound
    }

    fn key_for(password: &str) -> VaultKey {
        key_under(&params(), password)
    }

    fn key_under(params: &KdfParams, password: &str) -> VaultKey {
        VaultKey::Argon2 {
            master: crypto::derive(password.as_bytes(), params).unwrap(),
        }
    }

    fn tmp_dir() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rowel-restore-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn record(id: &str) -> Record {
        Record {
            id: id.into(),
            kind: "login".into(),
            title: "Example".into(),
            tags: "[]".into(),
            url_host: "example.com".into(),
            created_at: 100,
            updated_at: 200,
            deleted_at: None,
            payload: b"sealed".to_vec(),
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

    // A source vault plus its packed bytes — what the remote drive would hold.
    fn packed_source() -> (SqliteStore, Vec<u8>) {
        packed_source_with(None)
    }

    // The same, with a recovery slot in the pack's header.
    fn packed_source_with(recovery: Option<&RecoverySlot>) -> (SqliteStore, Vec<u8>) {
        packed(&params(), VAULT, recovery)
    }

    fn packed(
        params: &KdfParams,
        vault: &str,
        recovery: Option<&RecoverySlot>,
    ) -> (SqliteStore, Vec<u8>) {
        let dir = tmp_dir();
        let key = key_under(params, PASSWORD);
        let store = SqliteStore::open(&dir.join("vault.db"), &*key.sqlcipher_key()).unwrap();
        store.import(&[record("1"), record("2")]).unwrap();
        // Bookkeeping the restore must not inherit.
        store.meta_set("sync_last_digest", "deadbeef").unwrap();
        // …and app meta that it must keep.
        store.meta_set("kdf", "argon2id").unwrap();
        identity::adopt_vault_id(&store, vault).unwrap();

        let bytes = pack::pack_store(
            &store,
            &*key.sqlcipher_key(),
            &params.to_json().unwrap(),
            recovery,
            &dir.join("scratch"),
        )
        .unwrap();
        (store, bytes)
    }

    // Where a fresh install's vault would go: an empty data dir.
    fn fresh_target() -> (PathBuf, PathBuf) {
        let dir = tmp_dir();
        (dir.join("vault.db"), dir.join("vault.kdf.json"))
    }

    fn is_empty(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().next().is_none()
    }

    #[test]
    fn restores_a_packed_vault_onto_a_fresh_install() {
        let (source, bytes) = packed_source();
        let (db, sidecar) = fresh_target();

        let (_, store) = restore_at(&db, &sidecar, &bytes, PASSWORD).unwrap();

        assert_eq!(
            store.state_digest().unwrap(),
            source.state_digest().unwrap()
        );
        assert_eq!(store.list().unwrap().len(), 2);
        assert_eq!(store.get("1").unwrap().unwrap().payload, b"sealed");
        // The sidecar is the source's descriptor verbatim, so the next unlock
        // derives the same key this restore just did.
        assert_eq!(
            fs::read_to_string(&sidecar).unwrap(),
            params().to_json().unwrap()
        );
    }

    #[test]
    fn restore_scrubs_the_source_devices_sync_bookkeeping() {
        let (_, bytes) = packed_source();
        let (db, sidecar) = fresh_target();

        let (_, store) = restore_at(&db, &sidecar, &bytes, PASSWORD).unwrap();

        assert_eq!(store.meta_get("sync_last_digest").unwrap(), None);
        // Scrubbing is scoped to the prefix: app meta is untouched.
        assert_eq!(store.meta_get("kdf").unwrap().as_deref(), Some("argon2id"));
    }

    // The restored vault *is* the source vault, so it answers to the same name
    // on Drive. The id is deliberately not under `SYNC_META_PREFIX`: scrubbing
    // it would make the next sync mint a second id, and the account would end
    // up holding the same vault twice under two names.
    #[test]
    fn restore_keeps_the_vault_id_the_pack_carries() {
        let (source, bytes) = packed_source();
        let (db, sidecar) = fresh_target();

        let (_, store) = restore_at(&db, &sidecar, &bytes, PASSWORD).unwrap();

        let restored = identity::vault_id(&store).unwrap();
        assert!(restored.is_some());
        assert_eq!(restored, identity::vault_id(&source).unwrap());
    }

    #[test]
    fn a_restored_vault_answers_to_the_id_its_key_is_bound_to() {
        let restored_id = |params: &KdfParams, filed_as| {
            let (_, bytes) = packed(params, "a1", None);
            let (db, sidecar) = fresh_target();
            let secret = Secret::Password(PASSWORD);
            let restored = restore_with(&db, &sidecar, &bytes, secret, filed_as);
            if restored.is_err() {
                assert!(is_empty(db.parent().unwrap()));
            }
            restored.map(|(_, store)| identity::vault_id(&store).unwrap().unwrap())
        };
        let bound = bound_to("b2");

        assert_eq!(restored_id(&unbound(), None).unwrap(), "a1");
        assert_eq!(restored_id(&unbound(), Some("c3")).unwrap(), "a1");
        assert_eq!(restored_id(&bound, None).unwrap(), "b2");
        assert_eq!(restored_id(&bound, Some("b2")).unwrap(), "b2");
        assert!(restored_id(&bound, Some("a1")).is_err());
    }

    #[test]
    fn restore_refuses_when_a_vault_is_already_installed() {
        let (_, bytes) = packed_source();
        let (db, sidecar) = fresh_target();
        fs::write(&db, b"an existing vault").unwrap();

        assert!(restore_at(&db, &sidecar, &bytes, PASSWORD).is_err());
        // Untouched: the local vault is authoritative, and no sidecar appeared.
        assert_eq!(fs::read(&db).unwrap(), b"an existing vault");
        assert!(!sidecar.exists());
    }

    #[test]
    fn a_wrong_password_leaves_no_remnants_behind() {
        let (_, bytes) = packed_source();
        let (db, sidecar) = fresh_target();

        match restore_at(&db, &sidecar, &bytes, "wrong password").map(|_| ()) {
            Err(Error::InvalidPassword) => {}
            other => panic!("expected InvalidPassword, got {other:?}"),
        }
        // Exactly as the install started — nothing to masquerade as a broken vault.
        assert!(is_empty(db.parent().unwrap()));
    }

    #[test]
    fn a_snapshot_from_a_future_build_says_so_and_still_cleans_up() {
        let dir = tmp_dir();
        let key = key_for(PASSWORD);
        let store = SqliteStore::open(&dir.join("vault.db"), &*key.sqlcipher_key()).unwrap();
        store.import(&[record("1")]).unwrap();
        store.set_user_version(99).unwrap();
        let bytes = pack::pack_store(
            &store,
            &*key.sqlcipher_key(),
            &params().to_json().unwrap(),
            None,
            &dir.join("scratch"),
        )
        .unwrap();

        let (db, sidecar) = fresh_target();
        match restore_at(&db, &sidecar, &bytes, PASSWORD).map(|_| ()) {
            Err(Error::VaultTooNew) => {}
            other => panic!("expected VaultTooNew, got {other:?}"),
        }
        assert!(is_empty(db.parent().unwrap()));
    }

    #[test]
    fn a_corrupt_pack_is_rejected_before_anything_is_written() {
        let (_, bytes) = packed_source();
        let (db, sidecar) = fresh_target();

        assert!(restore_at(&db, &sidecar, &bytes[..bytes.len() / 2], PASSWORD).is_err());
        assert!(is_empty(db.parent().unwrap()));
    }

    // The slot in the header is kept once the password has opened the pack
    // and the slot verifies under the key it derived; one made for some other
    // key is not.
    #[test]
    fn a_restore_keeps_the_recovery_slot_that_verifies_and_no_other() {
        let code = RecoveryCode::generate();
        let kit = RecoverySlot::seal(&key_for(PASSWORD), &code, 1_000).unwrap();
        let (_, bytes) = packed_source_with(Some(&kit));
        let (db, sidecar) = fresh_target();

        let (key, _) = restore_at(&db, &sidecar, &bytes, PASSWORD).unwrap();

        let path = crate::recovery::path_in(db.parent().unwrap());
        let kept = crate::recovery::load(&path).unwrap();
        assert_eq!(kept, kit);
        let opened = kept.open_with_code(&code).unwrap();
        assert_eq!(&**opened, key.biometric_material());

        let foreign = RecoverySlot::seal(&key_for("another"), &code, 2_000).unwrap();
        let (_, bytes) = packed_source_with(Some(&foreign));
        let (db, sidecar) = fresh_target();
        restore_at(&db, &sidecar, &bytes, PASSWORD).unwrap();
        assert!(!crate::recovery::path_in(db.parent().unwrap()).exists());
    }

    // A restore by a lost password's recovery code: the kit in the header
    // opens the master, the open proves it, and the kit is kept. A code that
    // is not the kit's, or a pack with no kit, writes nothing.
    #[test]
    fn a_restore_opens_with_the_code_of_the_kit_the_pack_carries() {
        let code = RecoveryCode::generate();
        let kit = RecoverySlot::seal(&key_for(PASSWORD), &code, 1_000).unwrap();
        let (source, bytes) = packed_source_with(Some(&kit));
        let (db, sidecar) = fresh_target();

        let (key, store) = restore_with(&db, &sidecar, &bytes, Secret::Code(&code), None).unwrap();

        assert_eq!(
            key.biometric_material(),
            key_for(PASSWORD).biometric_material()
        );
        assert_eq!(
            store.state_digest().unwrap(),
            source.state_digest().unwrap()
        );
        assert!(crate::recovery::path_in(db.parent().unwrap()).exists());

        let (db, sidecar) = fresh_target();
        let wrong = RecoveryCode::generate();
        assert!(matches!(
            restore_with(&db, &sidecar, &bytes, Secret::Code(&wrong), None).map(|_| ()),
            Err(Error::RecoveryCodeWrong)
        ));
        assert!(is_empty(db.parent().unwrap()));

        let (_, without) = packed_source();
        assert!(matches!(
            restore_with(&db, &sidecar, &without, Secret::Code(&code), None).map(|_| ()),
            Err(Error::NoRecoveryKit)
        ));
        assert!(is_empty(db.parent().unwrap()));
    }

    #[test]
    fn a_failed_restore_leaves_no_recovery_slot_behind() {
        let kit = RecoverySlot::seal(&key_for(PASSWORD), &RecoveryCode::generate(), 1_000).unwrap();
        let (_, bytes) = packed_source_with(Some(&kit));
        let (db, sidecar) = fresh_target();

        assert!(restore_at(&db, &sidecar, &bytes, "wrong password").is_err());
        assert!(is_empty(db.parent().unwrap()));
    }
}
