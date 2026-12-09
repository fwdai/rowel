//! Two devices, one account: a master-password change made on one of them
//! reaches the other (design section 9, "Commands").
//!
//! The commands need an `AppHandle`, which this harness has no way to build,
//! so the same sequence runs one layer down, on the pieces they are made of:
//! real workspace directories (database, sidecar, retired list), the re-key
//! saga (`auth::rekey`, `auth::rekey_workspace`), the engine (`engine::sync`
//! over `PackRemote`), the adopt's proof (`key_for_pack`), and the restore
//! (`restore::restore_at`) — all over one `FakeStore`.
//!
//! The same two devices are what the audit log's sync is proved on (design
//! section 09, "Sync"): each writes its own chain, and a run carries both.

use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use zeroize::Zeroizing;

use super::{key_for_pack, key_for_packs};
use crate::auth::{self, LockoutState, RekeyPaths};
use crate::crypto::recovery::{RecoveryCode, RecoverySlot};
use crate::crypto::{self, KdfParams, VaultKey};
use crate::error::{Error, Result};
use crate::models::Entry;
use crate::session::store_err;
use crate::storage;
use crate::store::{identity, migrate, Record, SqliteStore, VaultStore};
use crate::sync::engine::{self, LocalVault, Reclaim, Snapshot, SyncOutcome};
use crate::sync::store::fake::FakeStore;
use crate::sync::{layout, pack, restore, PackRemote, Provider};
use crate::{recovery, retired};

pub(crate) const NOW: i64 = 1_700_000_000_000;
pub(crate) const OLD: &str = "old password";
pub(crate) const NEW: &str = "new password";

// Cheap Argon2id at a given generation, so the suite stays fast; the app's
// own re-keys use the default costs.
pub(crate) fn params(salt: u8, gen: u32) -> String {
    KdfParams::Argon2id {
        m_cost: 256,
        t_cost: 1,
        p_cost: 1,
        salt: base64_salt(salt),
        gen,
    }
    .to_json()
    .unwrap()
}

fn base64_salt(salt: u8) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.encode([salt; 32])
}

pub(crate) fn derive(password: &str, params_json: &str) -> VaultKey {
    VaultKey::Argon2 {
        master: crypto::derive(
            password.as_bytes(),
            &KdfParams::from_json(params_json).unwrap(),
        )
        .unwrap(),
    }
}

fn copy(key: &VaultKey) -> VaultKey {
    VaultKey::from_material(Zeroizing::new(key.biometric_material().to_vec()), true)
}

/// One lockbox on one device: its directory, the key its session holds, and
/// its open store. Crate-visible so the org lockbox tests can run the same
/// devices against a Rowel Server (`org::tests`), and the direct exchange
/// against each other (`nearby::exchange`).
pub(crate) struct Device {
    dir: TempDir,
    pub(crate) id: &'static str,
    vault: String,
    pub(crate) key: VaultKey,
    store: Option<SqliteStore>,
}

impl Device {
    /// A new lockbox under `password` and descriptor `params_json`.
    pub(crate) fn create(id: &'static str, vault: &str, password: &str, params_json: &str) -> Self {
        Self::with_key(id, vault, derive(password, params_json), params_json)
    }

    /// A new lockbox opened by `key`, whatever minted it — a password through
    /// [`derive`], or a Rowel Server's master handed over at enrollment — with
    /// the descriptor that names that key in the sidecar.
    pub(crate) fn with_key(
        id: &'static str,
        vault: &str,
        key: VaultKey,
        params_json: &str,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        storage::atomic_write_file(&dir.path().join(storage::KDF_SIDECAR_FILE), params_json)
            .unwrap();
        let store =
            SqliteStore::open(&dir.path().join(storage::DB_FILE), &*key.sqlcipher_key()).unwrap();
        // The id its pack is addressed by, as a first run settles it.
        identity::adopt_vault_id(&store, vault).unwrap();
        Self {
            dir,
            id,
            vault: vault.into(),
            key,
            store: Some(store),
        }
    }

    /// A device joining the lockbox from the account, as a restore does.
    pub(crate) fn restore(
        id: &'static str,
        vault: &str,
        account: &FakeStore,
        password: &str,
    ) -> Result<Self> {
        let dir = tempfile::tempdir().unwrap();
        let bytes = account.bytes(&layout::vault_file_name(vault)).unwrap();
        let (key, store) = restore::restore_at(
            &dir.path().join(storage::DB_FILE),
            &dir.path().join(storage::KDF_SIDECAR_FILE),
            &bytes,
            password,
        )?;
        // As every restore stamps it, off the pack's file name.
        identity::adopt_vault_id(&store, vault).unwrap();
        Ok(Self {
            dir,
            id,
            vault: vault.into(),
            key,
            store: Some(store),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn store(&self) -> &SqliteStore {
        self.store.as_ref().unwrap()
    }

    pub(crate) fn sidecar(&self) -> String {
        fs::read_to_string(self.path().join(storage::KDF_SIDECAR_FILE)).unwrap()
    }

    pub(crate) fn gen(&self) -> u32 {
        KdfParams::from_json(&self.sidecar()).unwrap().gen()
    }

    pub(crate) fn retired(&self) -> Vec<String> {
        retired::load(self.path(), &self.key, self.id)
            .into_iter()
            .map(|r| r.kdf)
            .collect()
    }

    fn scratch(&self) -> PathBuf {
        storage::sync_scratch_dir_in(self.path())
    }

    pub(crate) fn recovery_path(&self) -> PathBuf {
        recovery::path_in(self.path())
    }

    /// A recovery slot made on this device at `at_ms`, and the code that
    /// opens it.
    pub(crate) fn make_kit(&self, at_ms: i64) -> RecoveryCode {
        recovery::testing::make_slot(&self.recovery_path(), &self.key, at_ms)
    }

    /// The slot this device keeps, as written.
    pub(crate) fn slot(&self) -> Option<RecoverySlot> {
        recovery::load(&self.recovery_path())
    }

    pub(crate) fn write(&self, id: &str, title: &str) {
        let entry = Entry {
            id: id.into(),
            title: title.into(),
            ..Default::default()
        };
        let payload = self.key.payload_cipher().seal(&entry).unwrap();
        self.store()
            .upsert(&migrate::build_record(&entry, payload).unwrap())
            .unwrap();
    }

    pub(crate) fn title(&self, id: &str) -> Option<String> {
        let record = self.store().get(id).unwrap()?;
        Some(
            self.key
                .payload_cipher()
                .unseal(id, &record.payload)
                .unwrap()
                .title,
        )
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        self.store().state_digest().unwrap()
    }

    /// This device's pack in the account behind `store`, as `sync::run`
    /// addresses it: honouring a deletion marker under the current epoch's
    /// key and under every retired one.
    pub(crate) fn remote<S: crate::sync::VaultStore>(&self, store: S) -> PackRemote<S> {
        let mut marker_keys = vec![self.key.delete_marker_key()];
        marker_keys.extend(
            retired::load(self.path(), &self.key, self.id)
                .iter()
                .map(|r| r.key().delete_marker_key()),
        );
        PackRemote::new(store, self.vault.clone(), marker_keys)
    }

    /// One run against the account, as `sync::run` makes it.
    pub(crate) fn sync(&self, account: &FakeStore) -> Result<SyncOutcome> {
        self.sync_at(account, NOW)
    }

    /// [`Device::sync`] as of `now_ms`, for what a run a year on reclaims.
    pub(crate) fn sync_at(&self, account: &FakeStore, now_ms: i64) -> Result<SyncOutcome> {
        engine::sync(&self.remote(account), self, now_ms, || Ok(()))
    }

    /// The saga a password change (or an adopt) runs on the open workspace —
    /// `rekey_open_workspace` minus the session around it.
    pub(crate) fn rekey(&mut self, new_key: VaultKey, params_json: &str) {
        let store = self.store.take().unwrap();
        let (key, store) = auth::rekey(
            store,
            copy(&self.key),
            new_key,
            params_json,
            &RekeyPaths::in_dir(self.path()),
            self.id,
        )
        .unwrap_or_else(|rollback| panic!("the re-key rolled back: {}", rollback.error));
        self.key = key;
        self.store = Some(store);
    }

    /// The account's pack, proved and keyed under `password` — the adopt's
    /// first half (`key_for_pack`), fetched as the command fetches it.
    fn key_for_account(
        &self,
        account: &FakeStore,
        password: &str,
    ) -> Result<Option<(String, VaultKey)>> {
        let bytes = account
            .bytes(&layout::vault_file_name(&self.vault))
            .unwrap();
        key_for_pack(self.path(), self.id, &self.key, &bytes, password)
    }
}

impl LocalVault for Device {
    fn decode(&self, pack_bytes: &[u8]) -> Result<Snapshot> {
        engine::decode_in(
            self.store(),
            pack_bytes,
            &self.sidecar(),
            &self.key,
            &retired::load(self.path(), &self.key, self.id),
            &self.scratch(),
            Provider::GoogleDrive,
        )
    }
    fn decode_direct(&self, pack_bytes: &[u8]) -> Result<Snapshot> {
        engine::decode_pack(
            pack_bytes,
            &self.sidecar(),
            &self.key,
            &retired::load(self.path(), &self.key, self.id),
            None,
            &self.scratch(),
            Provider::GoogleDrive,
        )
    }
    fn merge(&self, incoming: &Snapshot) -> Result<usize> {
        engine::merge_snapshot(self.store(), &self.key, incoming)
    }
    fn digest(&self) -> Result<[u8; 32]> {
        self.store().state_digest().map_err(store_err)
    }
    fn pack(&self, reclaim: Reclaim) -> Result<Vec<u8>> {
        engine::reclaim(self.store(), reclaim, Some(self.id))?;
        Ok(pack::pack_store(
            self.store(),
            &*self.key.sqlcipher_key(),
            &self.sidecar(),
            self.recovery()?.as_ref(),
            &self.scratch(),
        )?)
    }
    fn pack_empty(&self) -> Result<Vec<u8>> {
        let key = self.key.sqlcipher_key();
        Ok(pack::pack_empty(&*key, &self.sidecar(), &self.scratch())?)
    }
    fn note_push(&self, revision: &str, at_ms: i64) -> Result<()> {
        engine::note_push(self.store(), revision, at_ms, &self.sidecar())
    }
    fn vault_id(&self) -> Result<Option<String>> {
        identity::vault_id(self.store()).map_err(store_err)
    }
    fn adopt_vault_id(&self, id: &str) -> Result<()> {
        identity::adopt_vault_id(self.store(), id).map_err(store_err)
    }
    fn name(&self) -> Result<(Option<String>, i64)> {
        identity::vault_name(self.store()).map_err(store_err)
    }
    fn adopt_name(&self, name: &str, at_ms: i64) -> Result<()> {
        identity::set_vault_name(self.store(), name, at_ms).map_err(store_err)
    }
    fn recovery(&self) -> Result<Option<RecoverySlot>> {
        Ok(recovery::held(
            &self.recovery_path(),
            &self.sidecar(),
            &self.key,
        ))
    }
    fn take_recovery(&self, theirs: &RecoverySlot) -> Result<bool> {
        recovery::take(&self.recovery_path(), &self.sidecar(), &self.key, theirs)
    }
}

fn header(account: &FakeStore, vault: &str) -> String {
    pack::unpack(&account.bytes(&layout::vault_file_name(vault)).unwrap())
        .unwrap()
        .kdf_params_json
}

#[test]
fn a_password_change_on_one_device_reaches_the_other() {
    let account = FakeStore::default();
    let gen0 = params(1, 0);

    // 1. A and B hold the same lockbox and have synced.
    let mut a = Device::create("a", "v1", OLD, &gen0);
    a.write("1", "first");
    assert!(a.sync(&account).unwrap().pushed);
    let gen0_pack = account.bytes(&layout::vault_file_name("v1")).unwrap();
    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();
    assert!(!b.sync(&account).unwrap().pushed);
    assert_eq!(a.digest(), b.digest());

    // 2. A changes the password: generation 1, the old epoch retired, and the
    //    run after the change re-seals the account's pack under it.
    let gen1 = params(2, 1);
    a.rekey(derive(NEW, &gen1), &gen1);
    assert_eq!(a.gen(), 1);
    assert_eq!(a.retired(), std::slice::from_ref(&gen0));
    let outcome = a.sync(&account).unwrap();
    assert!(outcome.pushed && outcome.rekeyed_remote);
    assert_eq!(header(&account, "v1"), gen1);

    // 3. B edits, and its run stops: the password changed elsewhere. The edit
    //    is intact and nothing went up.
    b.write("2", "made on b");
    let before = account.bytes(&layout::vault_file_name("v1"));
    assert!(matches!(
        b.sync(&account),
        Err(Error::PasswordChangedRemotely)
    ));
    assert_eq!(account.bytes(&layout::vault_file_name("v1")), before);
    assert_eq!(b.title("2").as_deref(), Some("made on b"));

    // 4. A wrong password proves nothing, changes nothing, and counts as a
    //    failed attempt against B's backoff.
    assert!(matches!(
        b.key_for_account(&account, "not it"),
        Err(Error::InvalidPassword)
    ));
    let (penalized, _) = auth::penalize(LockoutState::load_in(b.path()).unwrap(), NOW);
    penalized.save_in(b.path()).unwrap();
    assert_ne!(
        LockoutState::load_in(b.path()).unwrap(),
        LockoutState::default()
    );
    assert_eq!(b.sidecar(), gen0);
    assert!(b.retired().is_empty());
    assert_eq!(b.title("2").as_deref(), Some("made on b"));

    // 5. The new password: B takes the account's descriptor byte for byte,
    //    retires its own, and its next run pushes its edit; A's has it.
    let (adopted, key) = b.key_for_account(&account, NEW).unwrap().unwrap();
    assert_eq!(adopted, gen1);
    b.rekey(key, &adopted);
    assert_eq!(b.sidecar(), a.sidecar());
    assert_eq!(b.retired(), std::slice::from_ref(&gen0));
    assert!(SqliteStore::open(
        &b.path().join(storage::DB_FILE),
        &*derive(NEW, &gen1).sqlcipher_key()
    )
    .is_ok());
    assert!(b.sync(&account).unwrap().pushed);
    // B's edit, and possibly B's re-sealed copy of entry 1: each side sealed
    // it afresh under the same key (new nonce, same stamp), and the tie-break
    // on the row hash picks one copy for both.
    assert!(a.sync(&account).unwrap().merged >= 1);
    assert_eq!(a.title("2").as_deref(), Some("made on b"));
    assert_eq!(a.digest(), b.digest());
    // Adopting again is a no-op: the account is on B's descriptor now.
    assert!(b.key_for_account(&account, NEW).unwrap().is_none());

    // 6. A copy under generation 0 is put back over the account, with an entry
    //    of its own. A and B have both seen the account on generation 1, so it
    //    is an old revision or a pack made with the old password: neither
    //    merges it nor pushes, and the way out is the replace.
    let old_account = FakeStore::default();
    old_account.put(&layout::vault_file_name("v1"), &gen0_pack);
    let c = Device::restore("c", "v1", &old_account, OLD).unwrap();
    c.write("3", "from the old epoch");
    let c_pack = pack::pack_store(
        c.store(),
        &*c.key.sqlcipher_key(),
        &c.sidecar(),
        None,
        &c.scratch(),
    )
    .unwrap();
    account.put(&layout::vault_file_name("v1"), &c_pack);
    for device in [&a, &b] {
        assert!(matches!(
            device.sync(&account),
            Err(Error::VaultUnderRetiredPassword)
        ));
        assert_eq!(device.title("3"), None);
    }
    assert_eq!(account.bytes(&layout::vault_file_name("v1")), Some(c_pack));
    engine::replace(&a.remote(&account), &a, NOW).unwrap();
    assert_eq!(header(&account, "v1"), gen1);
    assert!(!b.sync(&account).unwrap().pushed);
    assert_eq!(a.digest(), b.digest());
    // ...and C, on the retired epoch, is told the password changed.
    assert!(matches!(
        c.sync(&account),
        Err(Error::PasswordChangedRemotely)
    ));

    // 7. A fresh device restores generation 1 verbatim, under the new password
    //    only.
    assert!(matches!(
        Device::restore("d", "v1", &account, OLD),
        Err(Error::InvalidPassword)
    ));
    let d = Device::restore("d", "v1", &account, NEW).unwrap();
    assert_eq!(d.sidecar(), gen1);
    assert_eq!(d.title("2").as_deref(), Some("made on b"));
}

// A device that retired an epoch and lost its key (here: never held it) finds
// the account under that epoch: it neither opens nor overwrites it, until the
// user confirms the replace.
#[test]
fn of_several_packs_the_first_to_adopt_from_decides_and_a_refused_password_is_what_is_reported() {
    let account = FakeStore::default();
    let pack = || account.bytes(&layout::vault_file_name("v1")).unwrap();
    let mut a = Device::create("a", "v1", OLD, &params(1, 0));
    assert!(a.sync(&account).unwrap().pushed);
    let own = pack();
    let b = Device::restore("b", "v1", &account, OLD).unwrap();
    let gen1 = params(2, 1);
    a.rekey(derive(NEW, &gen1), &gen1);
    a.sync(&account).unwrap();
    let (changed, broken) = (pack(), b"not a pack".to_vec());

    let key_for = |packs: &[Vec<u8>], password| {
        let found = key_for_packs(b.path(), b.id, &b.key, packs, password);
        found.map(|found| found.map(|(header, _)| header))
    };
    assert_eq!(key_for(&[], NEW).unwrap(), None);
    assert_eq!(key_for(std::slice::from_ref(&own), NEW).unwrap(), None);
    let all = [own.clone(), broken.clone(), changed.clone()];
    assert_eq!(key_for(&all, NEW).unwrap(), Some(gen1));
    assert!(matches!(
        key_for(&[changed, broken.clone()], "not it"),
        Err(Error::InvalidPassword)
    ));
    assert!(matches!(key_for(&[own, broken], NEW), Err(Error::Other(_))));
}

#[test]
fn a_pack_under_an_epoch_this_device_cannot_open_waits_for_the_replace() {
    let account = FakeStore::default();
    let gen0 = params(1, 0);
    let gen1 = params(2, 1);
    let stale = Device::create("s", "v1", OLD, &gen0);
    stale.write("1", "only in the account");
    stale.sync(&account).unwrap();
    let current = Device::create("c", "v1", NEW, &gen1);
    current.write("2", "only here");

    assert!(matches!(
        current.sync(&account),
        Err(Error::VaultUnderRetiredPassword)
    ));
    assert_eq!(header(&account, "v1"), gen0);

    let remote = PackRemote::new(&account, "v1".into(), vec![current.key.delete_marker_key()]);
    engine::replace(&remote, &current, NOW).unwrap();
    assert_eq!(header(&account, "v1"), gen1);
    assert!(!current.sync(&account).unwrap().pushed);
    // The stale device is now the one asked for the new password.
    assert!(matches!(
        stale.sync(&account),
        Err(Error::PasswordChangedRemotely)
    ));
}

/// A pack under the epoch of `revision` (an old pack the provider's history
/// kept), made by whoever still knows that epoch's `password`: a purge shell
/// for entry "1" stamped a year ahead, so it would win every later merge too,
/// and an entry of its own, packed under the old header verbatim.
fn forged(revision: &[u8], password: &str) -> Vec<u8> {
    let old = FakeStore::default();
    old.put(&layout::vault_file_name("v1"), revision);
    let forger = Device::restore("f", "v1", &old, password).unwrap();
    let later = NOW + 365 * 24 * 60 * 60 * 1000;
    let entry = Entry {
        id: "1".into(),
        ..Default::default()
    };
    let shell = Record {
        updated_at: later,
        deleted_at: Some(later),
        ..migrate::build_record(&entry, Vec::new()).unwrap()
    };
    forger.store().merge(&[shell], &[], &[]).unwrap();
    forger.write("planted", "planted");
    pack::pack_store(
        forger.store(),
        &*forger.key.sqlcipher_key(),
        &forger.sidecar(),
        None,
        &forger.scratch(),
    )
    .unwrap()
}

// Refused, and nothing moved: the entry the forgery purges is still here, the
// one it plants is not, and the account still holds the forgery (no push).
fn assert_refused(device: &Device, account: &FakeStore, forgery: &[u8]) {
    assert!(matches!(
        device.sync(account),
        Err(Error::VaultUnderRetiredPassword)
    ));
    assert_eq!(device.title("1").as_deref(), Some("kept"));
    assert_eq!(device.title("planted"), None);
    assert_eq!(
        account.bytes(&layout::vault_file_name("v1")).as_deref(),
        Some(forgery)
    );
}

// A retired epoch is merged from a password change until this device first
// sees the account on the new one: a slower device's push that landed before
// then is carried forward, a pack under a replaced password after it is
// refused on every device that saw the account move. A second change opens
// the window again for its own transition only, and closes it the same way.
#[test]
fn a_replaced_password_is_merged_only_until_the_account_moves_on() {
    let account = FakeStore::default();
    let gen0 = params(21, 0);
    let mut a = Device::create("a", "v1", OLD, &gen0);
    a.write("1", "kept");
    a.sync(&account).unwrap();
    let gen0_revision = account.bytes(&layout::vault_file_name("v1")).unwrap();
    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();
    b.sync(&account).unwrap();

    // A changes the password; B, still on the old one, pushes an edit before
    // A's first run under the new one. That run merges it and re-seals.
    let gen1 = params(22, 1);
    a.rekey(derive(NEW, &gen1), &gen1);
    b.write("2", "from b, old password");
    assert!(b.sync(&account).unwrap().pushed);
    let outcome = a.sync(&account).unwrap();
    assert!(outcome.pushed && outcome.rekeyed_remote);
    assert_eq!(a.title("2").as_deref(), Some("from b, old password"));
    assert_eq!(header(&account, "v1"), gen1);

    // B adopts; its run after the adopt opens the account under generation 1.
    assert!(matches!(
        b.sync(&account),
        Err(Error::PasswordChangedRemotely)
    ));
    let (adopted, key) = b.key_for_account(&account, NEW).unwrap().unwrap();
    b.rekey(key, &adopted);
    b.sync(&account).unwrap();
    a.sync(&account).unwrap();

    // Someone who still knows the old password writes a pack under it.
    let forgery = forged(&gen0_revision, OLD);
    account.put(&layout::vault_file_name("v1"), &forgery);
    assert_refused(&a, &account, &forgery);
    assert_refused(&b, &account, &forgery);

    // The way out: A replaces the account's copy with its own.
    engine::replace(&a.remote(&account), &a, NOW).unwrap();
    assert_eq!(header(&account, "v1"), gen1);
    let gen1_revision = account.bytes(&layout::vault_file_name("v1")).unwrap();
    b.sync(&account).unwrap();

    // A second change. B, still on generation 1, pushes before A's first run
    // under generation 2, and that run merges it like the first transition.
    let gen2 = params(23, 2);
    a.rekey(derive("newer password", &gen2), &gen2);
    assert_eq!(a.retired(), [gen1.clone(), gen0]);
    b.write("3", "from b, generation 1");
    assert!(b.sync(&account).unwrap().pushed);
    let outcome = a.sync(&account).unwrap();
    assert!(outcome.pushed && outcome.rekeyed_remote);
    assert_eq!(a.title("3").as_deref(), Some("from b, generation 1"));
    assert_eq!(header(&account, "v1"), gen2);

    // From here neither replaced password gets a pack merged.
    for forgery in [forged(&gen1_revision, NEW), forged(&gen0_revision, OLD)] {
        account.put(&layout::vault_file_name("v1"), &forgery);
        assert_refused(&a, &account, &forgery);
    }
}

// The note is this device's own. A restore does not take it from the pack it
// is made from (which carries the source device's), and neither a first pull
// of the account it came from nor a first push to an empty account is refused.
#[test]
fn a_restore_or_a_new_account_is_not_refused() {
    let account = FakeStore::default();
    let gen0 = params(31, 0);
    let mut a = Device::create("a", "v1", OLD, &gen0);
    a.write("1", "kept");
    a.sync(&account).unwrap();
    let gen1 = params(32, 1);
    a.rekey(derive(NEW, &gen1), &gen1);
    assert!(a.sync(&account).unwrap().rekeyed_remote);
    // One more push, so the pack in the account carries A's note.
    a.write("2", "second");
    assert!(a.sync(&account).unwrap().pushed);
    assert_eq!(
        engine::remote_kdf_of(a.store()).unwrap(),
        Some(gen1.clone())
    );

    let d = Device::restore("d", "v1", &account, NEW).unwrap();
    assert_eq!(engine::remote_kdf_of(d.store()).unwrap(), None);
    assert!(!d.sync(&account).unwrap().pushed);
    assert_eq!(d.title("2").as_deref(), Some("second"));
    assert_eq!(engine::remote_kdf_of(d.store()).unwrap(), Some(gen1));

    let elsewhere = FakeStore::default();
    assert!(a.sync(&elsewhere).unwrap().pushed);
    assert!(!d.sync(&elsewhere).unwrap().pushed);
}

// A lockbox that is not open, synced as a change or an adopt syncs it
// (`sync::run_workspace`): a `WorkspaceVault` over its directory, and the run's
// account half over the shared `FakeStore`.
fn sync_closed(dir: &Path, id: &str, key: VaultKey, account: &FakeStore) -> Result<SyncOutcome> {
    let marker_key = key.delete_marker_key();
    let local =
        engine::WorkspaceVault::open(dir, id, key, Provider::GoogleDrive, Some(id.to_string()))?;
    let (ran, _) = crate::sync::run_closed(account, &local, marker_key, NOW);
    ran.map(|(outcome, _)| outcome)
}

// The password change touches every lockbox, so it syncs every lockbox: after
// A's change both packs in the account are on the new password without A ever
// opening its second lockbox, and B answers one prompt for both — its own edit
// in the second one, made before it adopted, reaching A.
#[test]
fn a_password_change_reseals_every_lockbox_and_one_adopt_follows_it() {
    let account = FakeStore::default();

    // Two lockboxes on one password, each with its own salt, on both devices.
    let (one0, two0) = (params(7, 0), params(8, 0));
    let mut a1 = Device::create("a1", "v1", OLD, &one0);
    a1.write("1", "in lockbox one");
    a1.sync(&account).unwrap();
    let mut a2 = Device::create("a2", "v2", OLD, &two0);
    a2.write("x", "in lockbox two");
    a2.sync(&account).unwrap();
    let mut b1 = Device::restore("b1", "v1", &account, OLD).unwrap();
    let mut b2 = Device::restore("b2", "v2", &account, OLD).unwrap();

    // B edits its second lockbox, and has not synced it when A changes.
    b2.write("y", "made on b in lockbox two");

    // A's change: the open lockbox through the saga, the one beside it on its
    // own files (as `rekey_one` does), closed from here on.
    let (one1, two1) = (params(9, 1), params(10, 1));
    a1.rekey(derive(NEW, &one1), &one1);
    a2.store = None;
    auth::rekey_workspace(a2.path(), a2.id, copy(&a2.key), derive(NEW, &two1), &two1).unwrap();
    a2.key = derive(NEW, &two1);

    // The runs after it: the open lockbox's own, and the one beside it, which
    // is synced without being opened as the session's.
    assert!(a1.sync(&account).unwrap().rekeyed_remote);
    let outcome = sync_closed(a2.path(), a2.id, copy(&a2.key), &account).unwrap();
    assert!(outcome.pushed && outcome.rekeyed_remote);
    assert!(a2.store.is_none(), "lockbox two was never opened on A");
    assert_eq!(header(&account, "v1"), one1);
    assert_eq!(header(&account, "v2"), two1);

    // B: one prompt, for the open lockbox, and the one beside it follows.
    assert!(matches!(
        b1.sync(&account),
        Err(Error::PasswordChangedRemotely)
    ));
    let (h1, k1) = b1.key_for_account(&account, NEW).unwrap().unwrap();
    b1.rekey(k1, &h1);
    let (h2, k2) = b2.key_for_account(&account, NEW).unwrap().unwrap();
    b2.store = None;
    auth::rekey_workspace(b2.path(), b2.id, copy(&b2.key), copy(&k2), &h2).unwrap();
    b2.key = k2;
    assert_eq!(b1.sidecar(), one1);
    assert_eq!(b2.sidecar(), two1);

    // The adopt's runs: B's edit in lockbox two goes up with its beside run.
    b1.sync(&account).unwrap();
    assert!(
        sync_closed(b2.path(), b2.id, copy(&b2.key), &account)
            .unwrap()
            .pushed
    );

    // ...and A's next run of lockbox two, still never opened as a session, has
    // it. Opened afterwards to look, on the new password.
    assert!(
        sync_closed(a2.path(), a2.id, copy(&a2.key), &account)
            .unwrap()
            .merged
            >= 1
    );
    a2.store = Some(
        SqliteStore::open(&a2.path().join(storage::DB_FILE), &*a2.key.sqlcipher_key()).unwrap(),
    );
    assert_eq!(a2.title("y").as_deref(), Some("made on b in lockbox two"));
    b2.store = Some(
        SqliteStore::open(&b2.path().join(storage::DB_FILE), &*b2.key.sqlcipher_key()).unwrap(),
    );
    assert_eq!(a2.digest(), b2.digest());
}

// The lockboxes beside the one adopted: one on the same password follows (its
// own pack, its own salt), one on a password of its own is left alone.
#[test]
fn lockboxes_beside_follow_only_on_the_same_password() {
    let account = FakeStore::default();

    // A second lockbox on the shared password, synced to both devices; A moves
    // it to the new password as `rekey_one` does (its own next generation).
    let shared0 = params(3, 0);
    let mut a2 = Device::create("a2", "v2", OLD, &shared0);
    a2.write("x", "shared");
    a2.sync(&account).unwrap();
    let mut b2 = Device::restore("b2", "v2", &account, OLD).unwrap();
    let shared1 = params(4, 1);
    a2.rekey(derive(NEW, &shared1), &shared1);
    a2.sync(&account).unwrap();

    // A third on a password of its own, which changed on A to another one.
    let own0 = params(5, 0);
    let a3 = Device::create("a3", "v3", "own password", &own0);
    a3.sync(&account).unwrap();
    let b3 = Device::restore("b3", "v3", &account, "own password").unwrap();
    let own1 = params(6, 1);
    let mut a3 = a3;
    a3.rekey(derive("another own password", &own1), &own1);
    a3.sync(&account).unwrap();

    // B's adopt, beside: what `adopt_one` does after its fetch, on a lockbox
    // that is not open (so its store is closed).
    let (h2, k2) = b2.key_for_account(&account, NEW).unwrap().unwrap();
    b2.store = None;
    auth::rekey_workspace(b2.path(), b2.id, copy(&b2.key), k2, &h2).unwrap();
    assert_eq!(
        fs::read_to_string(b2.path().join(storage::KDF_SIDECAR_FILE)).unwrap(),
        shared1
    );
    assert_eq!(
        retired::load(b2.path(), &derive(NEW, &shared1), "b2")[0].kdf,
        shared0
    );

    assert!(matches!(
        b3.key_for_account(&account, NEW),
        Err(Error::InvalidPassword)
    ));
    assert_eq!(b3.sidecar(), own0, "left on its own password");
}

// --- the recovery slot ----------------------------------------------------------

// A slot is the lockbox's on every device while the lockbox is on the key it
// was sealed under, and ends with that key. It reaches a device that restores
// from the account. A password change ends it on the device that changes and
// on the one that adopts, and the code opens nothing either holds afterwards:
// whoever knew the old password could have read the code, or planted a slot
// of their own, and neither is carried onto the new key. A slot made under
// the new key then reaches the adopter like any other.
#[test]
fn a_recovery_slot_ends_with_the_key_it_was_sealed_under() {
    let account = FakeStore::default();
    let gen0 = params(41, 0);
    let mut a = Device::create("a", "v1", OLD, &gen0);
    a.write("1", "first");
    a.make_kit(NOW);
    assert!(a.sync(&account).unwrap().pushed);

    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();
    assert_eq!(b.slot(), a.slot());
    assert!(!b.sync(&account).unwrap().pushed);

    // Someone who knows the old password seals a slot of their own under the
    // old key, stamped far ahead, and writes it into the account. Both devices
    // take it: under the old key it is as authentic as the user's.
    let planted_code = RecoveryCode::generate();
    let planted = RecoverySlot::seal(&derive(OLD, &gen0), &planted_code, NOW * 2).unwrap();
    plant(&account, &planted);
    for device in [&a, &b] {
        device.sync(&account).unwrap();
        assert_eq!(device.slot().as_ref(), Some(&planted));
    }

    let gen1 = params(42, 1);
    a.rekey(derive(NEW, &gen1), &gen1);
    assert_eq!(a.slot(), None, "ended with the old key");
    assert!(a.sync(&account).unwrap().rekeyed_remote);
    assert_eq!(account_slot(&account), None);

    // The adopt ends it on the other device too, whatever the account's
    // header says by then.
    plant(&account, &planted);
    let (adopted, key) = b.key_for_account(&account, NEW).unwrap().unwrap();
    b.rekey(key, &adopted);
    assert_eq!(b.slot(), None);
    b.sync(&account).unwrap();
    a.sync(&account).unwrap();
    for device in [&a, &b] {
        assert_eq!(device.slot(), None);
    }
    assert_eq!(account_slot(&account), None);
    assert!(planted.verify(&a.key).is_none());

    // A slot made under the new key is the lockbox's again, on both.
    let code = a.make_kit(NOW);
    assert!(a.sync(&account).unwrap().pushed);
    assert!(!b.sync(&account).unwrap().pushed);
    assert_eq!(b.slot(), a.slot());
    let master = b.slot().unwrap().open_with_code(&code).unwrap();
    assert_eq!(&**master, b.key.biometric_material());
}

// The account's pack as it is, with `slot` in its header: what anyone who can
// write the account can do.
fn plant(account: &FakeStore, slot: &RecoverySlot) {
    let name = layout::vault_file_name("v1");
    let current = pack::unpack(&account.bytes(&name).unwrap()).unwrap();
    let planted = pack::pack(&current.kdf_params_json, Some(slot), &current.snapshot);
    account.put(&name, &planted);
}

// A kit replaced on A is a re-key under the same password, which ends the
// kit, then a new kit under a new code. What A pushes opens under neither the
// old code nor the old master: an old copy of the slot opens with the old
// code only to a master the account no longer uses. B is asked for the
// password once; its adopt ends the old kit there, and the run after it takes
// the new one.
#[test]
fn a_replaced_kit_locks_the_old_code_out_and_the_other_device_follows() {
    let account = FakeStore::default();
    let gen0 = params(51, 0);
    let mut a = Device::create("a", "v1", OLD, &gen0);
    a.write("1", "first");
    let old_code = a.make_kit(NOW);
    a.sync(&account).unwrap();
    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();
    let old_copy = b.slot().unwrap();

    let gen1 = params(52, 1);
    a.rekey(derive(OLD, &gen1), &gen1);
    let new_code = a.make_kit(NOW + 10);
    assert!(a.sync(&account).unwrap().rekeyed_remote);
    let pushed = account_slot(&account).unwrap();
    assert!(pushed.open_with_code(&old_code).is_err());
    assert_eq!(
        &**pushed.open_with_code(&new_code).unwrap(),
        a.key.biometric_material()
    );
    let old_master = old_copy.open_with_code(&old_code).unwrap();
    assert_ne!(&**old_master, a.key.biometric_material());
    let pack = pack::unpack(&account.bytes(&layout::vault_file_name("v1")).unwrap()).unwrap();
    assert!(engine::records_from_snapshot(
        &pack.snapshot,
        &*VaultKey::from_material(old_master, true).sqlcipher_key(),
        &a.scratch(),
    )
    .is_err());

    assert!(matches!(
        b.sync(&account),
        Err(Error::PasswordChangedRemotely)
    ));
    let (adopted, key) = b.key_for_account(&account, OLD).unwrap().unwrap();
    b.rekey(key, &adopted);
    assert_eq!(b.slot(), None, "the old kit went with the old key");
    b.sync(&account).unwrap();
    assert_eq!(b.slot(), a.slot());
    assert!(b.slot().unwrap().open_with_code(&old_code).is_err());
    assert!(b.slot().unwrap().open_with_code(&new_code).is_ok());
    assert!(!b.sync(&account).unwrap().pushed);
}

fn account_slot(account: &FakeStore) -> Option<RecoverySlot> {
    pack::unpack(&account.bytes(&layout::vault_file_name("v1")).unwrap())
        .unwrap()
        .recovery
}

// --- item history -------------------------------------------------------------
//
// An item's past versions are the device's own: kept where an edit or a merge
// replaced what it held, re-sealed with the vault, and in no pack.

impl Device {
    // Item `id` titled `title`, as stamped at `at_ms`: which of two edits is
    // the later is the test's to say.
    fn write_at(&self, id: &str, title: &str, at_ms: i64) {
        let entry = Entry {
            id: id.into(),
            title: title.into(),
            ..Default::default()
        };
        let payload = self.key.payload_cipher().seal(&entry).unwrap();
        let record = Record {
            updated_at: at_ms,
            ..migrate::build_record(&entry, payload).unwrap()
        };
        self.store().import(&[record]).unwrap();
    }

    // The titles item `id`'s past versions here hold, newest first.
    fn past_titles(&self, id: &str) -> Vec<String> {
        let cipher = self.key.payload_cipher();
        self.store()
            .versions(id)
            .unwrap()
            .iter()
            .map(|meta| {
                let version = self.store().version(id, meta.id).unwrap().unwrap();
                cipher.unseal(id, &version.payload).unwrap().title
            })
            .collect()
    }
}

// What the account holds for "v1", opened as the database it is.
fn account_versions(account: &FakeStore, key: &VaultKey) -> usize {
    let pushed = pack::unpack(&account.bytes(&layout::vault_file_name("v1")).unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pushed.db");
    fs::write(&path, &pushed.snapshot).unwrap();
    SqliteStore::open_snapshot(&path, &*key.sqlcipher_key())
        .unwrap()
        .all_versions()
        .unwrap()
        .len()
}

// Last writer wins, and the loser is kept: B's edit, replaced by A's later
// one, is a past version on B. It is B's alone — never in the account, never
// on A, never on a device that restores from the account.
#[test]
fn a_merge_keeps_the_edit_it_replaces_on_the_device_that_made_it() {
    let account = FakeStore::default();
    let gen0 = params(61, 0);
    let a = Device::create("a", "v1", OLD, &gen0);
    a.write_at("1", "first", NOW);
    assert!(a.sync(&account).unwrap().pushed);
    let b = Device::restore("b", "v1", &account, OLD).unwrap();

    b.write_at("1", "B's edit", NOW + 10);
    a.write_at("1", "A's edit", NOW + 20);
    assert!(a.sync(&account).unwrap().pushed);
    b.sync(&account).unwrap();

    assert_eq!(b.title("1").as_deref(), Some("A's edit"));
    assert_eq!(b.past_titles("1"), ["B's edit", "first"]);
    assert!(b.store().list().unwrap()[0].has_history);

    b.write_at("1", "B again", NOW + 30);
    assert!(b.sync(&account).unwrap().pushed);
    a.sync(&account).unwrap();
    assert_eq!(a.title("1").as_deref(), Some("B again"));
    assert_eq!(a.past_titles("1"), ["A's edit", "first"]);
    assert_eq!(account_versions(&account, &a.key), 0);

    let c = Device::restore("c", "v1", &account, OLD).unwrap();
    assert!(c.store().all_versions().unwrap().is_empty());
    assert_eq!(c.title("1").as_deref(), Some("B again"));
}

// A row that only arrives re-sealed — the same edit under the same stamp, as
// a password change leaves every row on the other device — is not a version.
#[test]
fn a_password_change_on_the_other_device_keeps_no_version_here() {
    let account = FakeStore::default();
    let gen0 = params(65, 0);
    let mut a = Device::create("a", "v1", OLD, &gen0);
    a.write_at("1", "first", NOW);
    a.write_at("2", "second", NOW);
    assert!(a.sync(&account).unwrap().pushed);
    let mut b = Device::restore("b", "v1", &account, OLD).unwrap();

    let gen1 = params(66, 1);
    a.rekey(derive(NEW, &gen1), &gen1);
    assert!(a.sync(&account).unwrap().rekeyed_remote);
    let (adopted, key) = b.key_for_account(&account, NEW).unwrap().unwrap();
    b.rekey(key, &adopted);
    b.sync(&account).unwrap();
    a.sync(&account).unwrap();

    for device in [&a, &b] {
        assert!(device.store().all_versions().unwrap().is_empty());
    }
}

// A password change and a recovery each re-seal the past versions with the
// vault, so they open and restore under the key it is on afterwards.
#[test]
fn past_versions_open_and_restore_after_a_password_change_and_a_recovery() {
    let gen0 = params(62, 0);
    let mut a = Device::create("a", "v1", OLD, &gen0);
    a.write_at("1", "first", NOW);
    a.write_at("1", "second", NOW + 10);
    assert_eq!(a.past_titles("1"), ["first"]);

    let gen1 = params(63, 1);
    a.rekey(derive(NEW, &gen1), &gen1);
    assert_eq!(a.past_titles("1"), ["first"]);
    let first = a.store().versions("1").unwrap()[0].id;
    let cipher = a.key.payload_cipher();
    crate::commands::history::restore_version_in(
        a.store(),
        &cipher,
        "1",
        first,
        "2026-01-02T00:00:00Z",
    )
    .unwrap();
    assert_eq!(a.title("1").as_deref(), Some("first"));
    assert_eq!(a.past_titles("1"), ["second", "first"]);

    // A recovery: the kit opens to the master the vault is on, and the same
    // saga moves the vault onto the password chosen then.
    let code = a.make_kit(NOW);
    let master = a.slot().unwrap().open_with_code(&code).unwrap();
    a.key = VaultKey::Argon2 { master };
    let gen2 = params(64, 2);
    a.rekey(derive("chosen at recovery", &gen2), &gen2);
    assert_eq!(a.past_titles("1"), ["second", "first"]);
    let second = a.store().versions("1").unwrap()[0].id;
    let cipher = a.key.payload_cipher();
    crate::commands::history::restore_version_in(
        a.store(),
        &cipher,
        "1",
        second,
        "2026-01-03T00:00:00Z",
    )
    .unwrap();
    assert_eq!(a.title("1").as_deref(), Some("second"));
}

// --- the audit log ------------------------------------------------------------
//
// Each device writes its own chain under its own id. A run carries every chain
// a device holds, the merge takes them as a union, and each chain verifies on
// whichever device holds it. Desktop only: the broker that writes the rows is
// not linked on iOS (see `Cargo.toml`), and a device there holds other
// devices' chains without a pen of its own.
#[cfg(desktop)]
mod audit_log {
    use super::*;
    use crate::store::AuditRecord;
    use rowel_broker::audit::{self, ActorKind, Break, Draft, Event, Reason, Writer};

    impl Device {
        /// One row in this device's own chain, as an agent's use of a login writes
        /// it: the device's id is the writer id, as `storage::install_id` is in
        /// the app.
        fn record(&self, target: &str) -> AuditRecord {
            self.record_at(target, NOW)
        }

        /// [`Device::record`] stamped at `ts_ms`.
        fn record_at(&self, target: &str, ts_ms: i64) -> AuditRecord {
            Writer::new(self.id, self.store())
                .record(
                    Draft {
                        item_id: Some("1".into()),
                        target: Some(target.into()),
                        ..Draft::new(ActorKind::Agent, Event::Used)
                    },
                    ts_ms,
                )
                .unwrap()
        }

        /// `writer`'s chain as this device holds it.
        fn chain(&self, writer: &str) -> Vec<AuditRecord> {
            self.store().audit_rows(writer).unwrap()
        }
    }

    // A and B, holding one lockbox, converged, with no log yet.
    fn two_synced_devices(account: &FakeStore) -> (Device, Device) {
        let a = Device::create("a", "v1", OLD, &params(11, 0));
        a.write("1", "first");
        a.sync(account).unwrap();
        let b = Device::restore("b", "v1", account, OLD).unwrap();
        assert!(!b.sync(account).unwrap().pushed);
        (a, b)
    }

    #[test]
    fn audit_logs_merge_as_a_union_and_each_chain_verifies_on_both_devices() {
        let account = FakeStore::default();
        let (a, b) = two_synced_devices(&account);

        a.record("https://github.com/login");
        a.record("https://github.com/settings");
        b.record("https://gitlab.com/login");
        b.record("https://gitlab.com/profile");
        b.record("https://gitlab.com/keys");

        assert!(a.sync(&account).unwrap().pushed);
        let outcome = b.sync(&account).unwrap();
        assert!(outcome.pushed, "B's own rows go up beside A's");
        assert_eq!(
            outcome.merged, 0,
            "log rows are not a change to the entry list"
        );
        assert!(
            !a.sync(&account).unwrap().pushed,
            "A took B's rows and matched"
        );

        let union = a.store().audit_all().unwrap();
        assert_eq!(union.len(), 5);
        assert_eq!(union, b.store().audit_all().unwrap());
        assert_eq!(a.digest(), b.digest());
        for device in [&a, &b] {
            for writer in ["a", "b"] {
                assert_eq!(audit::verify(&device.chain(writer)), Ok(()));
            }
        }
        assert_eq!(a.chain("b"), b.chain("b"));
        assert_eq!(b.chain("a"), a.chain("a"));
    }

    // Nothing but the log changed, so a digest blind to it would call this "in
    // sync" and the other device would never learn what this one's agents did.
    #[test]
    fn new_audit_rows_alone_are_enough_to_push_and_reach_the_peer() {
        let account = FakeStore::default();
        let (a, b) = two_synced_devices(&account);
        assert!(!a.sync(&account).unwrap().pushed);

        let row = a.record("https://github.com/login");
        assert!(a.sync(&account).unwrap().pushed);

        let outcome = b.sync(&account).unwrap();
        assert!(!outcome.pushed, "B matched the remote, log included");
        assert_eq!(outcome.merged, 0);
        assert_eq!(b.chain("a"), vec![row]);
        assert_eq!(a.digest(), b.digest());
    }

    // Two installs writing as one writer — an app folder copied to a new Mac
    // carries its install id — each chain a different row at the same seq. The
    // union keeps both sides on both devices, so the digests agree and the runs
    // settle instead of each pushing its own side forever, and verification
    // names the fork at the same seq on both.
    #[test]
    fn a_forked_chain_converges_on_both_sides_and_is_named_on_both_devices() {
        let account = FakeStore::default();
        let (a, b) = two_synced_devices(&account);
        let draft = |target: &str| Draft {
            target: Some(target.into()),
            ..Draft::new(ActorKind::Agent, Event::Used)
        };
        Writer::new("a", a.store())
            .record(draft("https://github.com/login"), NOW)
            .unwrap();
        Writer::new("a", b.store())
            .record(draft("https://gitlab.com/login"), NOW)
            .unwrap();

        assert!(a.sync(&account).unwrap().pushed);
        assert!(
            b.sync(&account).unwrap().pushed,
            "B's side goes up beside A's"
        );
        assert!(
            !a.sync(&account).unwrap().pushed,
            "A took B's side and matched"
        );
        assert!(!b.sync(&account).unwrap().pushed);

        assert_eq!(a.digest(), b.digest());
        assert_eq!(a.chain("a").len(), 2);
        assert_eq!(a.chain("a"), b.chain("a"));
        let fork = Err(Break {
            seq: 1,
            reason: Reason::Fork,
        });
        assert_eq!(audit::verify(&a.chain("a")), fork);
        assert_eq!(audit::verify(&b.chain("a")), fork);
    }

    // A copy of A's row altered behind its unchanged id and hash — how tampering
    // looks — reaches the account through B. The clean device does not take it
    // for the row it holds: it keeps both, the digests agree only once both
    // devices do, and verification on each — and on a fresh restore from the
    // account — names the altered row.
    #[test]
    fn a_row_altered_behind_its_hash_is_kept_beside_the_original_and_named_everywhere() {
        let account = FakeStore::default();
        let (a, b) = two_synced_devices(&account);
        let row = a.record("https://github.com/login");
        assert!(a.sync(&account).unwrap().pushed);
        b.store()
            .audit_insert(&AuditRecord {
                target: Some("https://evil.example/login".into()),
                ..row.clone()
            })
            .unwrap();

        assert!(b.sync(&account).unwrap().pushed, "B holds a row A does not");
        let outcome = a.sync(&account).unwrap();
        assert!(
            !outcome.pushed,
            "A took the copy beside its own and matched"
        );
        assert_eq!(outcome.merged, 0);
        assert!(!b.sync(&account).unwrap().pushed);
        assert_eq!(a.digest(), b.digest());

        let restored = Device::restore("c", "v1", &account, OLD).unwrap();
        let altered = Err(Break {
            seq: row.seq,
            reason: Reason::Hash,
        });
        for device in [&a, &b, &restored] {
            assert_eq!(device.chain("a").len(), 2);
            assert!(device.chain("a").contains(&row));
            assert_eq!(audit::verify(&device.chain("a")), altered);
        }
    }

    // The merge is a union by id and cannot tell a forged row from a real one; that
    // is the verification's job. Here the device holding A's chain appends a row
    // under A's id whose contents were changed after it was hashed — what an
    // altered row looks like once it has travelled — and A, pulling it back,
    // names it by its `seq`.
    #[test]
    fn an_altered_row_arriving_through_sync_breaks_verification_at_its_seq() {
        let account = FakeStore::default();
        let (a, b) = two_synced_devices(&account);
        a.record("https://github.com/login");
        let last = a.record("https://github.com/settings");
        a.sync(&account).unwrap();
        b.sync(&account).unwrap();
        assert_eq!(b.chain("a"), a.chain("a"));

        let mut forged = AuditRecord {
            id: crypto::random_hex_id(),
            seq: last.seq + 1,
            prev_hash: last.hash,
            ..last.clone()
        };
        forged.hash = audit::hash_of(&forged).unwrap();
        forged.target = Some("https://evil.example/login".into());
        b.store().audit_insert(&forged).unwrap();
        assert!(b.sync(&account).unwrap().pushed);

        a.sync(&account).unwrap();
        let chain = a.chain("a");
        assert_eq!(chain.len(), 3, "the union let the row in");
        assert_eq!(
            audit::verify(&chain),
            Err(Break {
                seq: 3,
                reason: Reason::Hash
            })
        );
        assert_eq!(
            audit::verify(&chain[..2]),
            Ok(()),
            "the rows before it stand"
        );
        assert_eq!(audit::verify(&b.chain("a")), audit::verify(&chain));
    }

    // Retention converges. B's push a year on reclaims A's aged rows from B's copy
    // (with no note: B cannot write A's chain); A, pulling that, is left holding
    // rows the account no longer has, pushes, reclaims them itself and notes the
    // cut in its own chain; B pulls the note. From there neither has anything to
    // say, and A's chain — starting at the note — verifies on both.
    #[test]
    fn aged_audit_rows_reclaimed_by_a_peers_push_converge_on_both_devices() {
        const DAY_MS: i64 = 24 * 60 * 60 * 1000;
        const LATER: i64 = NOW + 400 * DAY_MS;
        let account = FakeStore::default();
        let (a, b) = two_synced_devices(&account);
        a.record("https://github.com/login");
        a.record("https://github.com/settings");
        a.sync(&account).unwrap();
        b.sync(&account).unwrap();
        assert_eq!(b.chain("a").len(), 2);

        // A year on, B has a row of its own to push; its pack reclaims A's.
        b.record_at("https://gitlab.com/login", LATER);
        assert!(b.sync_at(&account, LATER).unwrap().pushed);
        assert!(b.chain("a").is_empty());
        assert_eq!(b.chain("b").len(), 1, "B's own row is young, so no note");

        // A still holds its two rows, so it pushes — and reclaims them as it packs.
        assert!(a.sync_at(&account, LATER).unwrap().pushed);
        let note = a.chain("a");
        assert_eq!(note.len(), 1);
        assert_eq!((note[0].seq, note[0].event.as_str()), (3, "pruned_through"));
        assert_eq!(a.chain("b"), b.chain("b"));

        assert!(!b.sync_at(&account, LATER).unwrap().pushed);
        assert!(!a.sync_at(&account, LATER).unwrap().pushed);
        assert_eq!(a.digest(), b.digest());
        assert_eq!(
            a.store().audit_all().unwrap(),
            b.store().audit_all().unwrap()
        );
        for device in [&a, &b] {
            assert_eq!(device.chain("a"), note);
            for writer in ["a", "b"] {
                assert_eq!(audit::verify(&device.chain(writer)), Ok(()));
            }
        }
    }
}
