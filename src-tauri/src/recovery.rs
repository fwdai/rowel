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
//!
//! An org lockbox, whose key its server holds, never has a slot ([`carries`]),
//! and a lockbox on the legacy key scheme has none that verifies.

use std::path::{Path, PathBuf};

use crate::crypto::recovery::{self, RecoverySlot};
use crate::crypto::{KdfParams, VaultKey};
use crate::error::Result;
use crate::storage;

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

/// The re-key's step: the lockbox is about to be on another key, and the slot
/// kept at `path` goes. One for the new key, if there is to be one, is made
/// under it afterwards, or arrives in the header of a pack sealed under it.
pub(crate) fn end(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::crypto::recovery::RecoveryCode;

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
    use crate::crypto::recovery::RecoveryCode;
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

    fn slot(byte: u8, at_ms: i64) -> RecoverySlot {
        RecoverySlot::seal(&key(byte), &RecoveryCode::generate(), at_ms).unwrap()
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
    fn an_org_lockbox_has_no_slot() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        let slot = slot(1, 1);
        assert!(!take(&path, &org_kdf(), &key(1), &slot).unwrap());
        save(&path, &slot).unwrap();
        assert!(held(&path, &org_kdf(), &key(1)).is_none());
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
        let dir = tempfile::tempdir().unwrap();
        let path = path_in(dir.path());
        end(&path).unwrap();
        make_slot(&path, &key(1), 1_000);
        end(&path).unwrap();
        assert!(!path.exists());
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
