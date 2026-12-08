//! A lockbox's recovery slot on this device (`crypto::recovery`): the sidecar
//! beside its database, `vault.recovery.json`, and what every path that moves
//! a pack or re-keys a lockbox does with it.
//!
//! - Every pack of the lockbox carries the slot the sidecar holds, when it
//!   verifies under the lockbox's key ([`held`]).
//! - A pack opened under the lockbox's current key, a restore's included, has
//!   the slot in its header taken in when that one wins ([`take`]). It is
//!   verified first: a header is writable by whoever can write the account.
//! - A re-key reseals it under the new key, inside the saga that snapshots and
//!   rolls it back with the KDF sidecar ([`reseal`]).
//!
//! An org lockbox, whose key its server holds, never has a slot ([`carries`]),
//! and a lockbox on the legacy key scheme has none that verifies. Nothing but
//! the tests makes a kit ([`create_kit`]).

use std::path::{Path, PathBuf};

use crate::crypto::recovery::{self, RecoveryCode, RecoverySlot};
use crate::crypto::{KdfParams, VaultKey};
use crate::error::{Error, Result};
use crate::storage;
use crate::store::identity;

/// Where the lockbox in `dir` keeps its slot.
pub fn path_in(dir: &Path) -> PathBuf {
    dir.join(storage::RECOVERY_SIDECAR_FILE)
}

/// Whether a lockbox under the descriptor `kdf_params_json` can have a slot:
/// one whose key derives from a password, not one a server holds.
pub fn carries(kdf_params_json: &str) -> bool {
    KdfParams::from_json(kdf_params_json).is_ok_and(|params| !params.is_external())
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

/// The re-key's step: the slot kept at `path`, sealed under `old`, resealed
/// under `new` with its code and time. One that does not verify under `old`
/// is left as it is: nothing could carry it over, and it opens nothing before
/// the re-key or after.
pub(crate) fn reseal(path: &Path, old: &VaultKey, new: &VaultKey) -> Result<()> {
    let Some(slot) = load(path) else {
        return Ok(());
    };
    match slot.reseal(old, new) {
        Ok(resealed) => save(path, &resealed),
        Err(e) => {
            log::warn!("the recovery slot does not verify under the key being left: {e}");
            Ok(())
        }
    }
}

/// A new kit for the lockbox under `key` and `kdf_params_json`, kept at
/// `path`, and the code that opens it, for the user to write down. Stamped
/// past the slot already kept, whichever clock wrote that one, as a rename is
/// (`identity::rename_stamp`): a kit made here has to win over what this
/// device held, or the next sync would hand the old one back.
#[cfg_attr(not(test), allow(dead_code))]
pub fn create_kit(
    path: &Path,
    kdf_params_json: &str,
    key: &VaultKey,
    now_ms: i64,
) -> Result<RecoveryCode> {
    if !carries(kdf_params_json) {
        return Err(Error::Unsupported(
            "an org lockbox's key is its server's, and it has no recovery kit".into(),
        ));
    }
    let at_ms = match load(path).and_then(|slot| slot.verify(key)) {
        Some(held_ms) => identity::rename_stamp(held_ms, now_ms),
        None => now_ms,
    };
    let code = RecoveryCode::generate();
    save(path, &RecoverySlot::kit(key, &code, at_ms)?)?;
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    fn key(byte: u8) -> VaultKey {
        VaultKey::Argon2 {
            master: Zeroizing::new(vec![byte; 32]),
        }
    }

    fn kdf() -> String {
        KdfParams::argon2id(b"salt-0123456789012345", 256, 1, 1)
            .to_json()
            .unwrap()
    }

    fn org_kdf() -> String {
        KdfParams::external("kid", 1).to_json().unwrap()
    }

    #[test]
    fn a_kit_is_kept_owner_only_and_opens_with_its_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        let code = create_kit(&path, &kdf(), &key(1), 1_000).unwrap();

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

    // A clock behind the one that wrote the kit held here still makes a kit
    // that wins.
    #[test]
    fn a_new_kit_outranks_the_one_held_whatever_the_clock_says() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        create_kit(&path, &kdf(), &key(1), 5_000).unwrap();
        create_kit(&path, &kdf(), &key(1), 1_000).unwrap();
        assert_eq!(load(&path).unwrap().verify(&key(1)), Some(5_001));
    }

    #[test]
    fn an_org_lockbox_has_no_slot() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        assert!(create_kit(&path, &org_kdf(), &key(1), 1).is_err());
        let slot = RecoverySlot::kit(&key(1), &RecoveryCode::generate(), 1).unwrap();
        assert!(!take(&path, &org_kdf(), &key(1), &slot).unwrap());
        save(&path, &slot).unwrap();
        assert!(held(&path, &org_kdf(), &key(1)).is_none());
    }

    #[test]
    fn a_slot_is_taken_only_when_it_verifies_and_wins() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        let older = RecoverySlot::kit(&key(1), &RecoveryCode::generate(), 1_000).unwrap();
        let newer = RecoverySlot::removal(&key(1), 2_000).unwrap();
        let foreign = RecoverySlot::kit(&key(2), &RecoveryCode::generate(), 3_000).unwrap();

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

    #[test]
    fn a_reseal_carries_the_slot_to_the_new_key_and_leaves_a_stranger_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        reseal(&path, &key(1), &key(2)).unwrap();
        assert!(!path.exists(), "no slot, nothing written");

        let code = create_kit(&path, &kdf(), &key(1), 1_000).unwrap();
        reseal(&path, &key(1), &key(2)).unwrap();
        let moved = held(&path, &kdf(), &key(2)).unwrap();
        assert_eq!(moved.verify(&key(2)), Some(1_000));
        assert_eq!(&**moved.open_with_code(&code).unwrap(), &[2u8; 32][..]);

        let before = std::fs::read(&path).unwrap();
        reseal(&path, &key(7), &key(8)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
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
