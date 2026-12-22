//! A lockbox's recovery slot on this device (`crypto::recovery`): the sidecar
//! beside its database, `vault.recovery.json`, and what every path that moves
//! a pack or re-keys a lockbox does with it.
//!
//! - Every pack of the lockbox carries the slot the sidecar holds, when it
//!   verifies under the lockbox's key ([`held`]).
//! - A pack opened under the lockbox's current key, a restore's included, has
//!   the slot in its header taken in when that one wins ([`take`]). It is
//!   verified first: a header is writable by whoever can write the account.
//! - A re-key ends it ([`end`]), inside the saga that snapshots and rolls it
//!   back with the KDF sidecar. A slot is never moved onto another key: see
//!   `crypto::recovery` for why.
//! - A kit is made for the whole vault with one code ([`create_kit`] per
//!   lockbox, `commands::recovery`), and a lockbox whose key is minted here
//!   while the vault has one is given the primary's code ([`fill_gap`]). One
//!   that arrives from outside never is: an older code may open its key.
//!
//! Only a lockbox on a bound descriptor has a slot ([`carries`]). An org
//! lockbox, whose key its server holds, and one on the legacy key scheme never
//! do.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::crypto::recovery::{self, RecoveryCode, RecoverySlot};
use crate::crypto::{KdfParams, VaultKey};
use crate::error::{Error, Result};
use crate::session::Epoch;
use crate::storage;
use crate::store::identity;

/// Where the lockbox in `dir` keeps its slot.
pub fn path_in(dir: &Path) -> PathBuf {
    dir.join(storage::RECOVERY_SIDECAR_FILE)
}

/// Whether a lockbox under the descriptor `kdf_params_json` can hold a slot as
/// it stands: one whose key is bound to it.
pub fn carries(kdf_params_json: &str) -> bool {
    KdfParams::from_json(kdf_params_json).is_ok_and(|params| params.is_bound())
}

pub fn can_have_kit(kdf_params_json: &str) -> bool {
    matches!(
        KdfParams::from_json(kdf_params_json),
        Ok(KdfParams::Argon2id { .. } | KdfParams::Argon2idBound { .. })
    )
}

fn descriptor_in(dir: &Path) -> Option<String> {
    std::fs::read_to_string(dir.join(storage::KDF_SIDECAR_FILE)).ok()
}

/// Whether the lockbox in `dir` must be re-keyed before a kit is made for it:
/// its key is bound already, or has a slot file, so some code may open it.
pub fn needs_fresh_key(dir: &Path) -> bool {
    descriptor_in(dir).is_some_and(|kdf| carries(&kdf)) || has_unbound_slot(dir)
}

/// A slot file beside an unbound key, as builds from before bound keys wrote:
/// a recovery on this device still opens with it, and nothing else honours it.
pub fn has_unbound_slot(dir: &Path) -> bool {
    path_in(dir).exists() && !descriptor_in(dir).is_some_and(|kdf| carries(&kdf))
}

/// The slot kept at `path`, as written. `None` when there is none, or — with
/// a warning — one that cannot be read.
pub fn load(path: &Path) -> Option<RecoverySlot> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            log::warn!("the recovery slot could not be read: {e}");
            return None;
        }
    };
    serde_json::from_str(&text)
        .map_err(|e| log::warn!("the recovery slot does not parse; ignoring it: {e}"))
        .ok()
}

pub fn save(path: &Path, slot: &RecoverySlot) -> Result<()> {
    storage::atomic_write_private(path, &serde_json::to_vec(slot)?)
}

/// The slot kept at `path` if it verifies under the lockbox's `key`: what its
/// packs carry.
pub fn held(path: &Path, kdf_params_json: &str, key: &VaultKey) -> Option<RecoverySlot> {
    if !carries(kdf_params_json) {
        return None;
    }
    load(path).filter(|slot| slot.verify(key).is_some())
}

/// Take in `theirs`, the slot of a pack that opened under the lockbox's
/// current `key`, when it wins over the one kept at `path`
/// (`recovery::merge`). Whether it was written.
pub fn take(
    path: &Path,
    kdf_params_json: &str,
    key: &VaultKey,
    theirs: &RecoverySlot,
) -> Result<bool> {
    if !carries(kdf_params_json) {
        return Ok(false);
    }
    let ours = load(path);
    let kept = recovery::merge(key, ours.as_ref(), Some(theirs));
    if kept != Some(theirs) || ours.as_ref() == Some(theirs) {
        return Ok(false);
    }
    save(path, theirs)?;
    Ok(true)
}

/// The re-key's step: the lockbox is about to be on another key, and the slot
/// kept at `path` goes. One for the new key, if there is to be one, is made
/// under it afterwards, or arrives in the header of a pack sealed under it.
pub(crate) fn end(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// A kit opened by `code` for the lockbox under `key` and `kdf_params_json`,
/// kept at `path`, and the time it is stamped with: now, or one past the slot
/// it replaces when that one is later, whichever clock wrote it, as a rename
/// is (`identity::rename_stamp`). A kit made here has to win over what this
/// device held, or the next sync would hand the old one back. Refused for a
/// lockbox that cannot have one.
pub fn create_kit(
    path: &Path,
    kdf_params_json: &str,
    key: &VaultKey,
    code: &RecoveryCode,
    now_ms: i64,
) -> Result<i64> {
    if !carries(kdf_params_json) {
        return Err(Error::Unsupported(
            "this lockbox's key is not bound to it, and it can hold no recovery kit".into(),
        ));
    }
    let at_ms = match load(path).and_then(|slot| slot.verify(key)) {
        Some(held_ms) => identity::rename_stamp(held_ms, now_ms),
        None => now_ms,
    };
    save(path, &RecoverySlot::seal(key, code, at_ms)?)?;
    Ok(at_ms)
}

/// The master material `code` opens out of the slot of the lockbox in `dir`:
/// the recovery itself, which needs nothing but the code. The material is not
/// proved here; the caller opens the lockbox with it. `NoRecoveryKit` for a
/// lockbox with no slot or one that cannot be read; `RecoveryCodeWrong` for a
/// code that is not its slot's.
pub fn open_with_code(dir: &Path, code: &RecoveryCode) -> Result<Zeroizing<Vec<u8>>> {
    let Some(slot) = recoverable_slot_in(dir) else {
        return Err(Error::NoRecoveryKit);
    };
    slot.open_with_code(code)
        .map_err(|_| Error::RecoveryCodeWrong)
}

fn slot_in(dir: &Path) -> Option<RecoverySlot> {
    descriptor_in(dir)
        .filter(|kdf| carries(kdf))
        .and_then(|_| load(&path_in(dir)))
}

// What a recovery on this device opens: also a slot beside an unbound key
// ([`has_unbound_slot`]), so a kit made before keys were bound, under any key
// a password derives, still lets its owner in. The recovery re-keys the
// lockbox, which ends that slot.
fn recoverable_slot_in(dir: &Path) -> Option<RecoverySlot> {
    descriptor_in(dir)
        .filter(|kdf| KdfParams::from_json(kdf).is_ok_and(|params| !params.is_external()))
        .and_then(|_| load(&path_in(dir)))
}

/// The vault's kit as a holder of the app key reads it out of the primary's
/// slot in `root`: its code and the time it was made. `None` when the primary
/// holds no slot that verifies under that key.
pub fn primary_kit(root: &Path, app_key: &[u8]) -> Option<(RecoveryCode, i64)> {
    let key = VaultKey::from_material(Zeroizing::new(app_key.to_vec()), true);
    let (at_ms, code) = slot_in(root)?.read(&key).ok()?;
    Some((code, at_ms))
}

/// Give the lockbox in `dir`, under `material`, the vault's kit — `code`, made
/// at `at_ms` — when it has no slot of its own: none, or one that does not
/// verify under its key. One with a slot of its own is left alone even when
/// its code is another: overwriting it could have two devices trade slots for
/// good. Stamped with the kit's own time. Whether a kit was written.
pub fn fill_gap(dir: &Path, material: &[u8], code: &RecoveryCode, at_ms: i64) -> Result<bool> {
    if !descriptor_in(dir).is_some_and(|kdf| carries(&kdf)) {
        return Ok(false);
    }
    let key = VaultKey::from_material(Zeroizing::new(material.to_vec()), true);
    let path = path_in(dir);
    if load(&path).is_some_and(|slot| slot.verify(&key).is_some()) {
        return Ok(false);
    }
    save(&path, &RecoverySlot::seal(&key, code, at_ms)?)?;
    Ok(true)
}

/// The vault's kit as the launch probe reports it: read from the primary's
/// slot in `root`, verified when the app key is known and taken at its shape
/// before that (the lock screen asks whether there is a kit to recover with).
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KitStatus {
    /// `"kit"`, `"none"` (never made, or ended by a re-key), or
    /// `"unsupported"` for a vault whose primary cannot have one (a
    /// legacy-keyed vault).
    pub state: &'static str,
    /// When the kit was made, once the app key is known to read it.
    pub created_at: Option<i64>,
}

pub fn status(root: &Path, app_key: Option<&[u8]>) -> KitStatus {
    let supported = descriptor_in(root).is_some_and(|kdf| can_have_kit(&kdf));
    let slot = match app_key {
        Some(_) => slot_in(root),
        None => recoverable_slot_in(root),
    };
    let (state, created_at) = match (supported, slot, app_key) {
        (_, Some(_), None) => ("kit", None),
        (false, ..) => ("unsupported", None),
        (true, None, _) => ("none", None),
        (true, Some(slot), Some(app_key)) => {
            let key = VaultKey::from_material(Zeroizing::new(app_key.to_vec()), true);
            match slot.verify(&key) {
                Some(at_ms) => ("kit", Some(at_ms)),
                None => ("none", None),
            }
        }
    };
    KitStatus { state, created_at }
}

/// The descriptors a flow has put lockboxes on, on this device, by workspace
/// id: the only bound keys a kit's code may be sealed over.
pub type Minted = HashMap<String, String>;

/// A kit on its way to being made, in memory only: nothing is written until
/// the user has typed back a group of its code, so a flow left half way leaves
/// no kit the user never saved. Ended by every session end (a lock, a switch).
#[derive(Default)]
pub struct KitFlow {
    /// The session that may begin one kit without the password being typed
    /// again, because it was typed seconds before: the session setup just
    /// made, and one a password change, a kit replaced or a recovery left.
    granted: Option<(Epoch, Minted)>,
    pending: Option<Pending>,
}

/// A code shown and not yet confirmed.
pub struct Pending {
    pub code: RecoveryCode,
    /// The group (0-based) the user is asked to type back.
    pub group: usize,
    pub epoch: Epoch,
    pub minted: Minted,
}

impl KitFlow {
    /// Let the session `epoch` begin one kit with no password typed.
    pub fn grant(&mut self, epoch: Epoch, minted: Minted) {
        self.granted = Some((epoch, minted));
    }

    /// Spend the grant, when it is the session `epoch`'s: the keys it covers.
    pub fn take_grant(&mut self, epoch: Epoch) -> Option<Minted> {
        self.granted
            .take_if(|(granted, _)| *granted == epoch)
            .map(|(_, minted)| minted)
    }

    pub fn begin(&mut self, pending: Pending) {
        self.pending = Some(pending);
    }

    /// The pending kit, when it belongs to the session `epoch`.
    pub fn take_pending(&mut self, epoch: Epoch) -> Option<Pending> {
        self.pending.take_if(|pending| pending.epoch == epoch)
    }

    /// The session ended, or the user backed out: the code goes, scrubbed.
    pub fn clear(&mut self) {
        self.granted = None;
        self.pending = None;
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A slot made at `at_ms` for the lockbox under `key`, kept at `path`, and
    /// the code that opens it.
    pub(crate) fn make_slot(path: &Path, key: &VaultKey, at_ms: i64) -> RecoveryCode {
        let code = RecoveryCode::generate();
        save(path, &RecoverySlot::seal(key, &code, at_ms).unwrap()).unwrap();
        code
    }
}

#[cfg(test)]
mod tests {
    use super::testing::make_slot;
    use super::*;

    fn key(byte: u8) -> VaultKey {
        VaultKey::Argon2 {
            master: Zeroizing::new(vec![byte; 32]),
        }
    }

    fn kdf() -> String {
        bound("a1b2")
    }

    fn unbound_kdf() -> String {
        params().to_json().unwrap()
    }

    fn bound(lockbox: &str) -> String {
        params().bind(lockbox).unwrap().to_json().unwrap()
    }

    fn params() -> KdfParams {
        KdfParams::argon2id(b"salt-0123456789012345", 256, 1, 1)
    }

    fn org_kdf() -> String {
        KdfParams::external("kid", 1).to_json().unwrap()
    }

    fn slot(byte: u8, at_ms: i64) -> RecoverySlot {
        RecoverySlot::seal(&key(byte), &RecoveryCode::generate(), at_ms).unwrap()
    }

    // A lockbox directory with a descriptor, as a ring holds one.
    fn lockbox(kdf: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(storage::KDF_SIDECAR_FILE), kdf).unwrap();
        dir
    }

    #[test]
    fn a_slot_is_kept_owner_only_and_held_only_under_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        let code = make_slot(&path, &key(1), 1_000);

        let kept = held(&path, &kdf(), &key(1)).unwrap();
        assert_eq!(kept.verify(&key(1)), Some(1_000));
        assert_eq!(&**kept.open_with_code(&code).unwrap(), &[1u8; 32][..]);
        assert!(held(&path, &kdf(), &key(2)).is_none(), "not under that key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_kit_is_stamped_now_and_opens_with_its_code() {
        let dir = lockbox(&kdf());
        let path = path_in(dir.path());
        let code = RecoveryCode::generate();
        assert_eq!(
            create_kit(&path, &kdf(), &key(1), &code, 1_000).unwrap(),
            1_000
        );
        assert_eq!(&*open_with_code(dir.path(), &code).unwrap(), &[1u8; 32][..]);
        assert!(matches!(
            open_with_code(dir.path(), &RecoveryCode::generate()),
            Err(Error::RecoveryCodeWrong)
        ));
    }

    // A second kit made under the same key, by a clock behind the one that
    // wrote the first, still wins over it.
    #[test]
    fn a_new_kit_outranks_the_one_held_whatever_the_clock_says() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        create_kit(&path, &kdf(), &key(1), &RecoveryCode::generate(), 5_000).unwrap();
        create_kit(&path, &kdf(), &key(1), &RecoveryCode::generate(), 1_000).unwrap();
        assert_eq!(load(&path).unwrap().verify(&key(1)), Some(5_001));
    }

    #[test]
    fn an_org_lockbox_has_no_slot() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        let code = RecoveryCode::generate();
        assert!(create_kit(&path, &org_kdf(), &key(1), &code, 1).is_err());
        let slot = slot(1, 1);
        assert!(!take(&path, &org_kdf(), &key(1), &slot).unwrap());
        save(&path, &slot).unwrap();
        assert!(held(&path, &org_kdf(), &key(1)).is_none());

        let org = lockbox(&org_kdf());
        assert!(!fill_gap(org.path(), &[1; 32], &code, 1).unwrap());
        assert_eq!(status(org.path(), None).state, "unsupported");
        let code = make_slot(&path_in(org.path()), &key(1), 1_000);
        assert_eq!(status(org.path(), None).state, "unsupported");
        assert!(matches!(
            open_with_code(org.path(), &code),
            Err(Error::NoRecoveryKit)
        ));
    }

    #[test]
    fn a_slot_beside_a_key_that_is_not_bound_is_honoured_only_by_a_recovery_here() {
        let dir = lockbox(&unbound_kdf());
        let path = path_in(dir.path());
        assert!(!needs_fresh_key(dir.path()));
        let code = RecoveryCode::generate();
        assert!(create_kit(&path, &unbound_kdf(), &key(1), &code, 1).is_err());
        assert!(!take(&path, &unbound_kdf(), &key(1), &slot(1, 1)).unwrap());
        assert!(!fill_gap(dir.path(), &[1; 32], &code, 1).unwrap());
        assert!(!path.exists());

        let code = make_slot(&path, &key(1), 1_000);
        assert!(held(&path, &unbound_kdf(), &key(1)).is_none());
        assert_eq!(primary_kit(dir.path(), &[1; 32]), None);
        assert_eq!(status(dir.path(), Some(&[1; 32])).state, "none");
        assert!(has_unbound_slot(dir.path()) && needs_fresh_key(dir.path()));

        assert_eq!(status(dir.path(), None).state, "kit");
        assert_eq!(&*open_with_code(dir.path(), &code).unwrap(), &[1u8; 32][..]);
        assert!(matches!(
            open_with_code(dir.path(), &RecoveryCode::generate()),
            Err(Error::RecoveryCodeWrong)
        ));
        end(&path).unwrap();
        assert_eq!(status(dir.path(), None).state, "none");
        assert!(matches!(
            open_with_code(dir.path(), &code),
            Err(Error::NoRecoveryKit)
        ));

        let bound = lockbox(&kdf());
        assert!(needs_fresh_key(bound.path()), "with a slot or without");
        assert!(!has_unbound_slot(bound.path()));

        let pbkdf2 = KdfParams::pbkdf2_sha512(b"salt-0123456789012345", 1);
        let older = lockbox(&pbkdf2.to_json().unwrap());
        assert_eq!(status(older.path(), None).state, "unsupported");
        let code = make_slot(&path_in(older.path()), &key(1), 1_000);
        assert_eq!(status(older.path(), None).state, "kit");
        assert_eq!(status(older.path(), Some(&[1; 32])).state, "unsupported");
        assert_eq!(
            &*open_with_code(older.path(), &code).unwrap(),
            &[1u8; 32][..]
        );
        assert!(needs_fresh_key(older.path()));
    }

    #[test]
    fn a_slot_is_taken_only_when_it_verifies_and_wins() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        let (older, newer, foreign) = (slot(1, 1_000), slot(1, 2_000), slot(2, 3_000));

        assert!(!take(&path, &kdf(), &key(1), &foreign).unwrap());
        assert!(load(&path).is_none());
        assert!(take(&path, &kdf(), &key(1), &older).unwrap());
        assert!(
            !take(&path, &kdf(), &key(1), &older).unwrap(),
            "held already"
        );
        assert!(take(&path, &kdf(), &key(1), &newer).unwrap());
        assert!(!take(&path, &kdf(), &key(1), &older).unwrap());
        assert_eq!(load(&path), Some(newer));
    }

    // A slot left by a vault that was here before is under a key this lockbox
    // never had: it is not held, and the first slot that verifies replaces it.
    #[test]
    fn a_stranger_in_the_sidecar_is_not_held_and_gives_way() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        save(&path, &slot(9, 9_000)).unwrap();
        assert!(held(&path, &kdf(), &key(1)).is_none());

        let ours = slot(1, 1_000);
        assert!(take(&path, &kdf(), &key(1), &ours).unwrap());
        assert_eq!(load(&path), Some(ours));
    }

    #[test]
    fn ending_a_slot_removes_it_and_asks_nothing_of_a_lockbox_without_one() {
        let dir = lockbox(&kdf());
        let path = path_in(dir.path());
        end(&path).unwrap();
        make_slot(&path, &key(1), 1_000);
        end(&path).unwrap();
        assert!(!path.exists());
        assert!(matches!(
            open_with_code(dir.path(), &RecoveryCode::generate()),
            Err(Error::NoRecoveryKit)
        ));
    }

    #[test]
    fn a_gap_is_filled_and_a_slot_of_its_own_is_never_overwritten() {
        let code = RecoveryCode::generate();
        let at_ms = 5_000;

        // No slot: given the vault's kit, at the kit's time.
        let empty = lockbox(&kdf());
        assert!(fill_gap(empty.path(), &[2; 32], &code, at_ms).unwrap());
        let filled = load(&path_in(empty.path())).unwrap();
        assert_eq!(filled.read(&key(2)).unwrap(), (at_ms, code.clone()));
        assert!(!fill_gap(empty.path(), &[2; 32], &code, at_ms).unwrap());

        // A slot of its own under another code, older or newer: left alone.
        for own_ms in [at_ms - 1, at_ms + 1] {
            let own = lockbox(&kdf());
            make_slot(&path_in(own.path()), &key(3), own_ms);
            let before = std::fs::read(path_in(own.path())).unwrap();
            assert!(!fill_gap(own.path(), &[3; 32], &code, at_ms).unwrap());
            assert_eq!(std::fs::read(path_in(own.path())).unwrap(), before);
        }

        // A slot that does not verify under the lockbox's key is none.
        let stranger = lockbox(&kdf());
        make_slot(&path_in(stranger.path()), &key(9), at_ms + 1);
        assert!(fill_gap(stranger.path(), &[5; 32], &code, at_ms).unwrap());
        assert_eq!(
            load(&path_in(stranger.path())).unwrap().verify(&key(5)),
            Some(at_ms)
        );
    }

    #[test]
    fn the_status_reads_the_primarys_slot() {
        let root = lockbox(&kdf());
        assert_eq!(
            status(root.path(), Some(&[1; 32])),
            KitStatus {
                state: "none",
                created_at: None
            }
        );
        let code = RecoveryCode::generate();
        create_kit(&path_in(root.path()), &kdf(), &key(1), &code, 7_000).unwrap();
        assert_eq!(
            status(root.path(), Some(&[1; 32])),
            KitStatus {
                state: "kit",
                created_at: Some(7_000)
            }
        );
        // Locked: a slot that reads at all, which is what the lock screen asks.
        assert_eq!(status(root.path(), None).state, "kit");
        assert_eq!(primary_kit(root.path(), &[1; 32]), Some((code, 7_000)));
        // Under a key it is not sealed for, it is no kit.
        assert_eq!(status(root.path(), Some(&[2; 32])).state, "none");
        assert_eq!(primary_kit(root.path(), &[2; 32]), None);

        end(&path_in(root.path())).unwrap();
        assert_eq!(status(root.path(), None).state, "none");
        assert_eq!(status(root.path(), Some(&[1; 32])).state, "none");
        assert_eq!(primary_kit(root.path(), &[1; 32]), None);

        let legacy = tempfile::tempdir().unwrap();
        assert_eq!(status(legacy.path(), None).state, "unsupported");
    }

    #[test]
    fn a_flow_belongs_to_one_session_and_ends_with_it() {
        let state = crate::state::AppState::default();
        let epoch = state.session.lock().unwrap().epoch();
        let mut flow = KitFlow::default();
        let minted = Minted::from([("b1".to_string(), kdf())]);
        flow.grant(epoch, minted.clone());
        assert_eq!(flow.take_grant(epoch), Some(minted));
        assert_eq!(flow.take_grant(epoch), None, "one kit per grant");

        let pending = || Pending {
            code: RecoveryCode::generate(),
            group: 2,
            epoch,
            minted: Minted::new(),
        };
        flow.begin(pending());
        assert_eq!(flow.take_pending(epoch).map(|p| p.group), Some(2));
        flow.begin(pending());
        flow.grant(epoch, Minted::new());
        flow.clear();
        assert!(flow.take_pending(epoch).is_none());
        assert_eq!(flow.take_grant(epoch), None);

        // A lock moves the session on: what the session before it began is
        // not the next one's, even when nothing cleared it.
        flow.begin(pending());
        flow.grant(epoch, Minted::new());
        state.session.lock().unwrap().clear_for_test();
        let next = state.session.lock().unwrap().epoch();
        assert_ne!(next, epoch);
        assert!(flow.take_pending(next).is_none());
        assert_eq!(flow.take_grant(next), None);
    }

    #[test]
    fn an_unreadable_sidecar_is_no_slot() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        std::fs::write(&path, "not a slot").unwrap();
        assert!(load(&path).is_none());
        assert!(held(&path, &kdf(), &key(1)).is_none());
    }
}
