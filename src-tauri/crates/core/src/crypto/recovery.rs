//! A lockbox's recovery slot: what lets a recovery code open the lockbox when
//! its master password is lost, or the record that the user removed their kit.
//!
//! A [`RecoveryCode`] is 16 random bytes, shown to a person as 30 Crockford
//! base32 characters in six groups of five: 26 carry the bytes and 4 are a
//! checksum, so a typo is caught before anything is tried with it.
//!
//! A [`RecoverySlot`] sits beside the KDF descriptor, never inside it (the
//! app's `vault.recovery.json`, and the extensions block of a `.rowel` pack).
//! It is one of two things:
//!
//! - **A kit.** The lockbox's master, sealed with AES-256-GCM under a key the
//!   code derives: HKDF-SHA256 of the code under the slot's own random salt.
//!   No Argon2id: the code is 128 random bits, so there is no guessing for a
//!   slow hash to slow down. Beside it, the code and the time the kit was made,
//!   sealed under a subkey of the master ([`VaultKey::recovery_key`]). The
//!   first blob is the recovery. The second is what lets a holder of the
//!   master re-seal the kit when the master changes, without the code, and what
//!   makes the slot and its time authentic.
//! - **A removal marker**: the time the kit was removed, sealed under the same
//!   subkey. It exists so that a removal travels between devices as a kit does.
//!   A missing slot never means a removal.
//!
//! Only a holder of the master can write a slot that [`RecoverySlot::verify`]
//! accepts. A pack's header is writable by anyone with access to the account
//! it sits in, so nothing unverified is ever kept: [`merge`] keeps the later of
//! the slots that verify and ignores the rest. Only an Argon2id-keyed lockbox
//! has a slot.

use std::fmt;

use base64::{engine::general_purpose::STANDARD, Engine};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::{hkdf, seal_aead, unseal_aead, VaultKey, KEY_LEN};
use crate::error::{Error, Result};

const CODE_LEN: usize = 16;
const SALT_LEN: usize = 16;
const STAMP_LEN: usize = 8;
const SLOT_VERSION: u32 = 1;

// Crockford's base32: no I, L, O or U, which a reader takes for 1, 1, 0 and V.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
// 26 characters are 130 bits, room for the code's 128; the first carries 3.
const DATA_CHARS: usize = 26;
const CHECK_CHARS: usize = 4;
const GROUP: usize = 5;

// The key a code derives to open its kit.
const INFO_CODE_KEY: &[u8] = b"recovery-slot-key";
// One label per blob, so no blob opens in another's place.
const AAD_MASTER: &[u8] = b"rowel recovery slot: master";
const AAD_CODE: &[u8] = b"rowel recovery slot: code";
const AAD_REMOVED: &[u8] = b"rowel recovery slot: removed";

/// A recovery code: 16 random bytes, scrubbed on drop.
pub struct RecoveryCode(Zeroizing<[u8; CODE_LEN]>);

/// Why typed text is not a recovery code. Told apart so that a typo can be
/// pointed out without the code being tried against anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CodeError {
    /// Not 30 characters of the code's alphabet once spaces and dashes are
    /// dropped.
    #[error("a recovery code is 30 letters and digits")]
    Malformed,
    /// Well formed, but the last four characters do not match the rest.
    #[error("this recovery code has a typo in it")]
    Checksum,
}

impl RecoveryCode {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; CODE_LEN]);
        rand::thread_rng().fill_bytes(&mut *bytes);
        Self(bytes)
    }

    /// The code as it is shown and printed: `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut n = u128::from_be_bytes(*self.0);
        let check = checksum(&self.0);
        let digits = (0..DATA_CHARS)
            .rev()
            .map(|i| (n >> (5 * i)) as usize & 31)
            .chain(
                (0..CHECK_CHARS)
                    .rev()
                    .map(|i| (check >> (5 * i)) as usize & 31),
            );
        let mut text = Zeroizing::new(String::with_capacity(35));
        for (i, digit) in digits.enumerate() {
            if i > 0 && i % GROUP == 0 {
                text.push('-');
            }
            text.push(char::from(ALPHABET[digit]));
        }
        n.zeroize();
        text
    }

    /// Read a code as a person typed it: case, spaces and dashes do not
    /// matter, and O, I and L read as 0, 1 and 1.
    pub fn parse(text: &str) -> std::result::Result<Self, CodeError> {
        let mut digits = Zeroizing::new(Vec::with_capacity(DATA_CHARS + CHECK_CHARS));
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            digits.push(digit_of(c).ok_or(CodeError::Malformed)?);
        }
        if digits.len() != DATA_CHARS + CHECK_CHARS || digits[0] >= 8 {
            return Err(CodeError::Malformed);
        }
        let (data, check) = digits.split_at(DATA_CHARS);
        let mut n = data.iter().fold(0u128, |n, &d| (n << 5) | u128::from(d));
        let code = Self(Zeroizing::new(n.to_be_bytes()));
        n.zeroize();
        let check = check.iter().fold(0u32, |n, &d| (n << 5) | u32::from(d));
        if check != checksum(&code.0) {
            return Err(CodeError::Checksum);
        }
        Ok(code)
    }
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCode(..)")
    }
}

fn digit_of(c: char) -> Option<u8> {
    let c = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    };
    ALPHABET
        .iter()
        .position(|&a| char::from(a) == c)
        .map(|d| d as u8)
}

// The first 20 bits of the code's SHA-256: four characters' worth.
fn checksum(code: &[u8; CODE_LEN]) -> u32 {
    let digest = Sha256::digest(code);
    u32::from_be_bytes([0, digest[0], digest[1], digest[2]]) >> 4
}

/// A lockbox's recovery slot: a kit or a removal marker (see the module).
/// Serialized as `{"v":1,"salt","key","code"}` for a kit and
/// `{"v":1,"removed"}` for a removal, each blob base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Wire", into = "Wire")]
pub struct RecoverySlot(Body);

// Ordered only so that [`merge`] breaks a tie on the stamp the same way on
// every device.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Body {
    Kit {
        salt: [u8; SALT_LEN],
        /// The master, sealed under the key the code derives.
        key: Vec<u8>,
        /// The code and the time the kit was made, sealed under the master's
        /// recovery key.
        code: Vec<u8>,
    },
    Removed {
        /// The time of the removal, sealed under the master's recovery key.
        removed: Vec<u8>,
    },
}

impl RecoverySlot {
    /// A kit for the lockbox under `key`, opened by `code`, made at `at_ms`.
    pub fn kit(key: &VaultKey, code: &RecoveryCode, at_ms: i64) -> Result<Self> {
        let (master, slot_key) = keys_of(key)?;
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut stamped = Zeroizing::new(Vec::with_capacity(CODE_LEN + STAMP_LEN));
        stamped.extend_from_slice(&*code.0);
        stamped.extend_from_slice(&at_ms.to_le_bytes());
        Ok(Self(Body::Kit {
            key: seal_aead(&*code_key(code, &salt), AAD_MASTER, master)?,
            code: seal_aead(&*slot_key, AAD_CODE, &stamped)?,
            salt,
        }))
    }

    /// The record that the lockbox under `key` had its kit removed at `at_ms`.
    pub fn removal(key: &VaultKey, at_ms: i64) -> Result<Self> {
        let (_, slot_key) = keys_of(key)?;
        Ok(Self(Body::Removed {
            removed: seal_aead(&*slot_key, AAD_REMOVED, &at_ms.to_le_bytes())?,
        }))
    }

    pub fn is_kit(&self) -> bool {
        matches!(self.0, Body::Kit { .. })
    }

    /// The master material `code` opens: the recovery itself, which needs no
    /// key, only the code. Refused for a removal marker and for a code that is
    /// not this kit's. What comes back is whatever the kit was sealed with; the
    /// caller proves it by opening the lockbox with it.
    pub fn open_with_code(&self, code: &RecoveryCode) -> Result<Zeroizing<Vec<u8>>> {
        let Body::Kit { salt, key, .. } = &self.0 else {
            return Err(Error::Crypto(
                "this lockbox's recovery kit was removed".into(),
            ));
        };
        unseal_aead(&*code_key(code, salt), AAD_MASTER, key).map(Zeroizing::new)
    }

    /// When the slot was written (a kit made, or one removed) if it is
    /// authentic under `key`: sealed by a holder of it and, for a kit, opening
    /// under its own code to `key`'s master exactly. `None` for anything else:
    /// forged, another lockbox's, or sealed under a master this lockbox has
    /// left.
    pub fn verify(&self, key: &VaultKey) -> Option<i64> {
        self.open(key).ok().map(|(at_ms, _)| at_ms)
    }

    /// The same slot under `new`, for a re-key from `old`: a kit with the same
    /// code, a removal marker, each keeping the time it was written. A re-key
    /// changes the master, not what the user last decided, so the slot it
    /// carries over is no newer than it was.
    pub fn reseal(&self, old: &VaultKey, new: &VaultKey) -> Result<Self> {
        match self.open(old)? {
            (at_ms, Some(code)) => Self::kit(new, &code, at_ms),
            (at_ms, None) => Self::removal(new, at_ms),
        }
    }

    // What `key` reads out of the slot: when it was written, and a kit's code.
    fn open(&self, key: &VaultKey) -> Result<(i64, Option<RecoveryCode>)> {
        let (master, slot_key) = keys_of(key)?;
        match &self.0 {
            Body::Kit { salt, key, code } => {
                let stamped = Zeroizing::new(unseal_aead(&*slot_key, AAD_CODE, code)?);
                let (bytes, at_ms) = stamped.split_at(CODE_LEN.min(stamped.len()));
                let bytes: [u8; CODE_LEN] = bytes.try_into().map_err(|_| malformed())?;
                let code = RecoveryCode(Zeroizing::new(bytes));
                let sealed = Zeroizing::new(unseal_aead(&*code_key(&code, salt), AAD_MASTER, key)?);
                // Compared openly: both sides are authentic by now, the code
                // blob having opened under this master's own key.
                if sealed[..] != *master {
                    return Err(Error::Crypto(
                        "this recovery kit opens another lockbox".into(),
                    ));
                }
                Ok((stamp(at_ms)?, Some(code)))
            }
            Body::Removed { removed } => {
                let at_ms = unseal_aead(&*slot_key, AAD_REMOVED, removed)?;
                Ok((stamp(&at_ms)?, None))
            }
        }
    }
}

/// Of the slots there are for one lockbox, the one to keep: the later of
/// those authentic under its current `key`, or `None` when neither is. A slot
/// that does not verify counts for nothing, and a missing one removes nothing:
/// a removal is a marker of its own. Two slots written in the same millisecond
/// are settled the same way on every device, so two devices never trade them
/// back and forth.
pub fn merge<'a>(
    key: &VaultKey,
    ours: Option<&'a RecoverySlot>,
    theirs: Option<&'a RecoverySlot>,
) -> Option<&'a RecoverySlot> {
    [ours, theirs]
        .into_iter()
        .flatten()
        .filter_map(|slot| Some((slot.verify(key)?, slot)))
        .max_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1 .0.cmp(&b.1 .0)))
        .map(|(_, slot)| slot)
}

// A slot's master and the subkey of it that seals the code and the stamps.
fn keys_of(key: &VaultKey) -> Result<(&[u8], Zeroizing<[u8; KEY_LEN]>)> {
    let slot_key = key.recovery_key().ok_or_else(|| {
        Error::Unsupported("a lockbox on the legacy key scheme has no recovery kit".into())
    })?;
    Ok((key.biometric_material(), slot_key))
}

fn code_key(code: &RecoveryCode, salt: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(hkdf(salt, &*code.0, INFO_CODE_KEY))
}

fn stamp(bytes: &[u8]) -> Result<i64> {
    let bytes: [u8; STAMP_LEN] = bytes.try_into().map_err(|_| malformed())?;
    Ok(i64::from_le_bytes(bytes))
}

fn malformed() -> Error {
    Error::Crypto("a recovery slot is malformed".into())
}

// The slot as JSON. Strict on the way in: a version this build does not know,
// or fields of neither shape, is not a slot, and its reader ignores it.
#[derive(Serialize, Deserialize)]
struct Wire {
    v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    removed: Option<String>,
}

impl TryFrom<Wire> for RecoverySlot {
    type Error = String;

    fn try_from(wire: Wire) -> std::result::Result<Self, String> {
        if wire.v != SLOT_VERSION {
            return Err(format!(
                "recovery slot version {} is not readable here",
                wire.v
            ));
        }
        let bytes = |b64: String| STANDARD.decode(b64).map_err(|e| e.to_string());
        let body = match (wire.salt, wire.key, wire.code, wire.removed) {
            (Some(salt), Some(key), Some(code), None) => Body::Kit {
                salt: bytes(salt)?
                    .try_into()
                    .map_err(|_| "a recovery slot's salt is 16 bytes".to_string())?,
                key: bytes(key)?,
                code: bytes(code)?,
            },
            (None, None, None, Some(removed)) => Body::Removed {
                removed: bytes(removed)?,
            },
            _ => return Err("a recovery slot is a kit or a removal".into()),
        };
        Ok(Self(body))
    }
}

impl From<RecoverySlot> for Wire {
    fn from(slot: RecoverySlot) -> Self {
        let mut wire = Wire {
            v: SLOT_VERSION,
            salt: None,
            key: None,
            code: None,
            removed: None,
        };
        match slot.0 {
            Body::Kit { salt, key, code } => {
                wire.salt = Some(STANDARD.encode(salt));
                wire.key = Some(STANDARD.encode(key));
                wire.code = Some(STANDARD.encode(code));
            }
            Body::Removed { removed } => wire.removed = Some(STANDARD.encode(removed)),
        }
        wire
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> VaultKey {
        VaultKey::Argon2 {
            master: Zeroizing::new(vec![byte; KEY_LEN]),
        }
    }

    fn code_of(bytes: [u8; CODE_LEN]) -> RecoveryCode {
        RecoveryCode(Zeroizing::new(bytes))
    }

    // --- the code ----------------------------------------------------------

    #[test]
    fn a_code_reads_back_from_its_text() {
        for _ in 0..64 {
            let code = RecoveryCode::generate();
            let text = code.to_text();
            assert_eq!(text.len(), 35);
            let groups: Vec<&str> = text.split('-').collect();
            assert_eq!(groups.len(), 6);
            for group in groups {
                assert_eq!(group.len(), 5);
                assert!(group.bytes().all(|b| ALPHABET.contains(&b)), "{group}");
            }
            assert_eq!(*RecoveryCode::parse(&text).unwrap().0, *code.0);
        }
        // The extremes of the 128 bits.
        for bytes in [[0u8; CODE_LEN], [0xff; CODE_LEN]] {
            let text = code_of(bytes).to_text();
            assert_eq!(*RecoveryCode::parse(&text).unwrap().0, bytes);
        }
    }

    #[test]
    fn a_code_is_read_however_it_was_typed() {
        let code = code_of(*b"\x00\x01recovery-code!");
        let text = code.to_text();
        let squeezed: String = text.chars().filter(|c| *c != '-').collect();
        let spaced = text.replace('-', " ");
        let lower = text.to_lowercase();
        // Every 0 and 1 typed as the letters a reader takes them for.
        let lookalikes = text.replacen('0', "O", 1).replace('1', "l");
        for typed in [
            squeezed,
            spaced,
            lower,
            lookalikes,
            format!("  {}\n", *text),
        ] {
            assert_eq!(*RecoveryCode::parse(&typed).unwrap().0, *code.0, "{typed}");
        }
    }

    #[test]
    fn a_typo_is_told_apart_from_text_that_is_not_a_code() {
        let text = code_of([0x5a; CODE_LEN]).to_text();
        // One character changed anywhere but the first, which carries 3 bits.
        for at in (1..text.len()).filter(|&at| text.as_bytes()[at] != b'-') {
            let mut typo = text.as_bytes().to_vec();
            typo[at] = if typo[at] == b'7' { b'8' } else { b'7' };
            let typo = String::from_utf8(typo).unwrap();
            assert_eq!(
                RecoveryCode::parse(&typo).unwrap_err(),
                CodeError::Checksum,
                "{typo}"
            );
        }
        let not_codes: [&str; 6] = [
            "",
            &text[..text.len() - 1],
            &format!("{}0", *text),
            &text.replacen(|c: char| c.is_ascii_alphanumeric(), "U", 1),
            &text.replacen(|c: char| c.is_ascii_alphanumeric(), "*", 1),
            // Past the 128 bits a code has.
            &format!("8{}", &text[1..]),
        ];
        for not_a_code in not_codes {
            assert_eq!(
                RecoveryCode::parse(not_a_code).unwrap_err(),
                CodeError::Malformed,
                "{not_a_code}"
            );
        }
    }

    #[test]
    fn a_code_does_not_print_itself() {
        assert_eq!(
            format!("{:?}", RecoveryCode::generate()),
            "RecoveryCode(..)"
        );
    }

    // --- the slot ----------------------------------------------------------

    #[test]
    fn a_kit_opens_with_its_code_to_the_master_and_verifies_under_it() {
        let code = RecoveryCode::generate();
        let kit = RecoverySlot::kit(&key(1), &code, 1_000).unwrap();

        assert!(kit.is_kit());
        assert_eq!(&**kit.open_with_code(&code).unwrap(), &[1u8; KEY_LEN][..]);
        assert!(kit.open_with_code(&RecoveryCode::generate()).is_err());
        assert_eq!(kit.verify(&key(1)), Some(1_000));
        assert_eq!(kit.verify(&key(2)), None);
        assert_eq!(kit.verify(&VaultKey::legacy_from_password("pw")), None);
    }

    #[test]
    fn a_removal_verifies_with_its_time_and_opens_nothing() {
        let removal = RecoverySlot::removal(&key(1), 2_000).unwrap();
        assert!(!removal.is_kit());
        assert_eq!(removal.verify(&key(1)), Some(2_000));
        assert_eq!(removal.verify(&key(2)), None);
        assert!(removal.open_with_code(&RecoveryCode::generate()).is_err());
    }

    #[test]
    fn a_legacy_keyed_lockbox_has_no_slot() {
        let legacy = VaultKey::legacy_from_password("pw");
        assert!(RecoverySlot::kit(&legacy, &RecoveryCode::generate(), 1).is_err());
        assert!(RecoverySlot::removal(&legacy, 1).is_err());
    }

    // The two blobs of a kit are checked against each other: a code blob from
    // one kit beside the master blob of another does not verify, though each
    // opens on its own.
    #[test]
    fn halves_of_two_kits_do_not_make_one() {
        let (one, two) = (RecoveryCode::generate(), RecoveryCode::generate());
        let first = RecoverySlot::kit(&key(1), &one, 1).unwrap();
        let second = RecoverySlot::kit(&key(1), &two, 2).unwrap();
        let (Body::Kit { salt, key: k, .. }, Body::Kit { code, .. }) = (&first.0, &second.0) else {
            unreachable!()
        };
        let mixed = RecoverySlot(Body::Kit {
            salt: *salt,
            key: k.clone(),
            code: code.clone(),
        });
        assert_eq!(mixed.verify(&key(1)), None);

        // A kit whose code opens it to some other master: sealed with this
        // lockbox's recovery key, but carrying another lockbox's master.
        let foreign = RecoverySlot::kit(&key(9), &one, 3).unwrap();
        let Body::Kit { salt, key: k, .. } = foreign.0 else {
            unreachable!()
        };
        let Body::Kit { code, .. } = first.0 else {
            unreachable!()
        };
        let planted = RecoverySlot(Body::Kit { salt, key: k, code });
        assert_eq!(planted.verify(&key(1)), None);
    }

    #[test]
    fn a_reseal_keeps_the_code_and_the_time_under_the_new_master() {
        let code = RecoveryCode::generate();
        let kit = RecoverySlot::kit(&key(1), &code, 1_000).unwrap();
        let moved = kit.reseal(&key(1), &key(2)).unwrap();
        assert_eq!(moved.verify(&key(2)), Some(1_000));
        assert_eq!(moved.verify(&key(1)), None);
        assert_eq!(&**moved.open_with_code(&code).unwrap(), &[2u8; KEY_LEN][..]);

        let removal = RecoverySlot::removal(&key(1), 2_000).unwrap();
        let moved = removal.reseal(&key(1), &key(2)).unwrap();
        assert!(!moved.is_kit());
        assert_eq!(moved.verify(&key(2)), Some(2_000));

        assert!(kit.reseal(&key(3), &key(2)).is_err(), "not under that key");
    }

    #[test]
    fn the_later_authentic_slot_wins_and_nothing_else_counts() {
        let k = key(1);
        let older = RecoverySlot::kit(&k, &RecoveryCode::generate(), 1_000).unwrap();
        let newer = RecoverySlot::removal(&k, 2_000).unwrap();
        // Authentic, but under another lockbox's master; and later than both.
        let foreign = RecoverySlot::kit(&key(2), &RecoveryCode::generate(), 9_000).unwrap();
        // Well formed, sealed by nobody.
        let forged = RecoverySlot(Body::Removed {
            removed: vec![7; 40],
        });

        assert_eq!(merge(&k, Some(&older), Some(&newer)), Some(&newer));
        // The older one replayed changes nothing, whichever side it is on.
        assert_eq!(merge(&k, Some(&newer), Some(&older)), Some(&newer));
        for bad in [&foreign, &forged] {
            assert_eq!(merge(&k, Some(&older), Some(bad)), Some(&older));
            assert_eq!(merge(&k, Some(bad), Some(&older)), Some(&older));
            assert_eq!(merge(&k, None, Some(bad)), None);
        }
        // Absence removes nothing.
        assert_eq!(merge(&k, Some(&older), None), Some(&older));
        assert_eq!(merge(&k, None, Some(&older)), Some(&older));
        assert_eq!(merge(&k, None, None), None);
    }

    #[test]
    fn two_slots_of_one_millisecond_settle_the_same_way_either_side() {
        let k = key(1);
        let code = RecoveryCode::generate();
        let a = RecoverySlot::kit(&k, &code, 5).unwrap();
        let b = RecoverySlot::kit(&k, &code, 5).unwrap();
        let c = RecoverySlot::removal(&k, 5).unwrap();
        for (x, y) in [(&a, &b), (&a, &c), (&b, &c)] {
            assert_eq!(merge(&k, Some(x), Some(y)), merge(&k, Some(y), Some(x)));
        }
    }

    #[test]
    fn a_slot_round_trips_as_json_and_refuses_what_it_is_not() {
        let kit = RecoverySlot::kit(&key(1), &RecoveryCode::generate(), 1).unwrap();
        let removal = RecoverySlot::removal(&key(1), 2).unwrap();
        for slot in [&kit, &removal] {
            let json = serde_json::to_string(slot).unwrap();
            assert!(json.starts_with(r#"{"v":1,"#), "{json}");
            assert_eq!(&serde_json::from_str::<RecoverySlot>(&json).unwrap(), slot);
        }
        let kit_json = serde_json::to_value(&kit).unwrap();
        let mut fields: Vec<&String> = kit_json.as_object().unwrap().keys().collect();
        fields.sort();
        assert_eq!(fields, ["code", "key", "salt", "v"]);

        let mut newer = kit_json.clone();
        newer["v"] = 2.into();
        let mut both = kit_json.clone();
        both["removed"] = "AAAA".into();
        let mut short_salt = kit_json.clone();
        short_salt["salt"] = STANDARD.encode([0u8; 8]).into();
        let mut half = kit_json;
        half.as_object_mut().unwrap().remove("code");
        for not_a_slot in [newer, both, short_salt, half, serde_json::json!({"v": 1})] {
            assert!(
                serde_json::from_value::<RecoverySlot>(not_a_slot.clone()).is_err(),
                "{not_a_slot}"
            );
        }
    }
}
