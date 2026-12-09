//! A lockbox's recovery slot: what lets a recovery code open the lockbox when
//! its master password is lost.
//!
//! A [`RecoveryCode`] is 16 random bytes, shown to a person as 30 Crockford
//! base32 characters in six groups of five: 26 carry the bytes and 4 are a
//! checksum, so a typo is caught before anything is tried with it.
//!
//! A [`RecoverySlot`] sits beside the KDF descriptor, never inside it (the
//! app's `vault.recovery.json`, and the extensions block of a `.rowel` pack).
//! It holds two blobs:
//!
//! - The lockbox's master, sealed with AES-256-GCM under a key the code
//!   derives: HKDF-SHA256 of the code under the slot's own random salt. No
//!   Argon2id: the code is 128 random bits, so there is no guessing for a slow
//!   hash to slow down. This is the recovery.
//! - The code and the time the slot was made, sealed under a subkey of the
//!   master ([`VaultKey::recovery_key`]). This is what makes the slot and its
//!   time authentic.
//!
//! Only a holder of the master can write a slot that [`RecoverySlot::verify`]
//! accepts. A pack's header is writable by anyone with access to the account
//! it sits in, so nothing unverified is ever kept: [`merge`] keeps the later of
//! the slots that verify and ignores the rest.
//!
//! A slot belongs to one master and is never moved to another. Whoever holds a
//! master can read the code out of its slot, and whoever holds a code and any
//! copy of its slot has that master, so the one thing that ends a code is a new
//! master: a re-key leaves the lockbox with no slot. There is therefore no
//! record of a removal either, since a removal is a re-key. Only an
//! Argon2id-keyed lockbox has a slot.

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

// The key a code derives to open its slot.
const INFO_CODE_KEY: &[u8] = b"recovery-code-key";
// One label per blob, so neither opens in the other's place.
const AAD_MASTER: &[u8] = b"rowel recovery slot: master";
const AAD_CODE: &[u8] = b"rowel recovery slot: code";

/// A recovery code: 16 random bytes, scrubbed on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryCode(Zeroizing<[u8; CODE_LEN]>);

/// How many groups of five a code is shown in.
pub const GROUPS: usize = (DATA_CHARS + CHECK_CHARS) / GROUP;

/// Why typed text is not a recovery code. Told apart so that a typo can be
/// pointed out without the code being tried against anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CodeError {
    /// Not 30 characters of the code's alphabet once spaces and dashes are
    /// dropped.
    #[error("a recovery code is 30 letters and digits")]
    Malformed,
    /// Thirty characters of the alphabet that are not a code: the last four do
    /// not match the rest, or the first is past what a code starts with.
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
        const CHARS: usize = DATA_CHARS + CHECK_CHARS;
        // Never grown: text longer than a code is refused at its 31st
        // character, so what was typed is not copied about by a reallocation.
        let mut digits = Zeroizing::new(Vec::with_capacity(CHARS));
        for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            if digits.len() == CHARS {
                return Err(CodeError::Malformed);
            }
            digits.push(digit_of(c).ok_or(CodeError::Malformed)?);
        }
        if digits.len() != CHARS {
            return Err(CodeError::Malformed);
        }
        // The first character carries 3 bits, not 5.
        if digits[0] >= 8 {
            return Err(CodeError::Checksum);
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

    /// Whether `typed` is group `index` (0 to [`GROUPS`] − 1) of this code as
    /// it is shown, read as forgivingly as [`RecoveryCode::parse`] reads the
    /// whole: what a person types back to show the code was written down.
    pub fn matches_group(&self, index: usize, typed: &str) -> bool {
        let text = self.to_text();
        let Some(group) = text.split('-').nth(index) else {
            return false;
        };
        let typed: Option<Vec<u8>> = typed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(digit_of)
            .collect();
        let shown: Option<Vec<u8>> = group.chars().map(digit_of).collect();
        typed.is_some() && typed == shown
    }
}

impl From<CodeError> for Error {
    fn from(e: CodeError) -> Self {
        match e {
            CodeError::Malformed => Error::RecoveryCodeMalformed,
            CodeError::Checksum => Error::RecoveryCodeTypo,
        }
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

/// A lockbox's recovery slot (see the module). Serialized as
/// `{"v":1,"salt","key","code"}`, each blob base64.
///
/// Ordered only so that [`merge`] breaks a tie on the stamp the same way on
/// every device.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "Wire", into = "Wire")]
pub struct RecoverySlot {
    salt: [u8; SALT_LEN],
    /// The master, sealed under the key the code derives.
    key: Vec<u8>,
    /// The code and the time the slot was made, sealed under the master's
    /// recovery key.
    code: Vec<u8>,
}

impl RecoverySlot {
    /// A slot for the lockbox under `key`, opened by `code`, made at `at_ms`.
    pub fn seal(key: &VaultKey, code: &RecoveryCode, at_ms: i64) -> Result<Self> {
        let (master, slot_key) = keys_of(key)?;
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut stamped = Zeroizing::new(Vec::with_capacity(CODE_LEN + STAMP_LEN));
        stamped.extend_from_slice(&*code.0);
        stamped.extend_from_slice(&at_ms.to_le_bytes());
        Ok(Self {
            key: seal_aead(&*code_key(code, &salt), AAD_MASTER, master)?,
            code: seal_aead(&*slot_key, AAD_CODE, &stamped)?,
            salt,
        })
    }

    /// The master material `code` opens: the recovery itself, which needs no
    /// key, only the code. Refused for a code that is not this slot's. What
    /// comes back is whatever the slot was sealed with; the caller proves it by
    /// opening the lockbox with it.
    pub fn open_with_code(&self, code: &RecoveryCode) -> Result<Zeroizing<Vec<u8>>> {
        unseal_aead(&*code_key(code, &self.salt), AAD_MASTER, &self.key).map(Zeroizing::new)
    }

    /// When the slot was made, if it is authentic under `key`: sealed by a
    /// holder of it, and opening under its own code to `key`'s master exactly.
    /// `None` for anything else: forged, another lockbox's, or sealed under a
    /// master this lockbox has left.
    pub fn verify(&self, key: &VaultKey) -> Option<i64> {
        self.read(key).ok().map(|(at_ms, _)| at_ms)
    }

    /// What `key` reads out of the slot when it is authentic under it (see
    /// [`RecoverySlot::verify`]): when it was made, and its code — what a
    /// holder of the lockbox's key can always read back out of it.
    pub fn read(&self, key: &VaultKey) -> Result<(i64, RecoveryCode)> {
        let (master, slot_key) = keys_of(key)?;
        let stamped = Zeroizing::new(unseal_aead(&*slot_key, AAD_CODE, &self.code)?);
        if stamped.len() != CODE_LEN + STAMP_LEN {
            return Err(Error::Crypto("a recovery slot is malformed".into()));
        }
        let (bytes, at_ms) = stamped.split_at(CODE_LEN);
        let mut code = RecoveryCode(Zeroizing::new([0u8; CODE_LEN]));
        code.0.copy_from_slice(bytes);
        let at_ms = i64::from_le_bytes(at_ms.try_into().expect("eight bytes"));
        // Compared openly: both sides are authentic by now, the code blob
        // having opened under this master's own key.
        if self.open_with_code(&code)?[..] != *master {
            return Err(Error::Crypto(
                "this recovery slot opens another lockbox".into(),
            ));
        }
        Ok((at_ms, code))
    }
}

/// Of the slots there are for one lockbox, the one to keep: the later of
/// those authentic under its current `key`, or `None` when neither is. A slot
/// that does not verify counts for nothing, and a missing one removes nothing.
/// Two slots made in the same millisecond are settled the same way on every
/// device, so two devices never trade them back and forth.
pub fn merge<'a>(
    key: &VaultKey,
    ours: Option<&'a RecoverySlot>,
    theirs: Option<&'a RecoverySlot>,
) -> Option<&'a RecoverySlot> {
    [ours, theirs]
        .into_iter()
        .flatten()
        .filter_map(|slot| Some((slot.verify(key)?, slot)))
        .max()
        .map(|(_, slot)| slot)
}

// A slot's master and the subkey of it that seals the code and the stamp.
fn keys_of(key: &VaultKey) -> Result<(&[u8], Zeroizing<[u8; KEY_LEN]>)> {
    let slot_key = key.recovery_key().ok_or_else(|| {
        Error::Unsupported("a lockbox on the legacy key scheme has no recovery slot".into())
    })?;
    Ok((key.biometric_material(), slot_key))
}

fn code_key(code: &RecoveryCode, salt: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(hkdf(salt, &*code.0, INFO_CODE_KEY))
}

// The slot as JSON. Strict on the way in: a version or a field this build
// does not know is not a slot it can read.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    v: u32,
    salt: String,
    key: String,
    code: String,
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
        Ok(Self {
            salt: bytes(wire.salt)?
                .try_into()
                .map_err(|_| "a recovery slot's salt is 16 bytes".to_string())?,
            key: bytes(wire.key)?,
            code: bytes(wire.code)?,
        })
    }
}

impl From<RecoverySlot> for Wire {
    fn from(slot: RecoverySlot) -> Self {
        Self {
            v: SLOT_VERSION,
            salt: STANDARD.encode(slot.salt),
            key: STANDARD.encode(slot.key),
            code: STANDARD.encode(slot.code),
        }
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
        // A first character past the 128 bits a code has is a typo too.
        assert_eq!(
            RecoveryCode::parse(&format!("8{}", &text[1..])).unwrap_err(),
            CodeError::Checksum
        );
        let not_codes: [&str; 6] = [
            "",
            &text[..text.len() - 1],
            &format!("{}0", *text),
            &text.replacen(|c: char| c.is_ascii_alphanumeric(), "U", 1),
            &text.replacen(|c: char| c.is_ascii_alphanumeric(), "*", 1),
            // However long: refused where it passes a code's length.
            &"0".repeat(4096),
        ];
        for not_a_code in not_codes {
            assert_eq!(
                RecoveryCode::parse(not_a_code).unwrap_err(),
                CodeError::Malformed,
                "{}",
                &not_a_code[..not_a_code.len().min(40)]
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
    fn a_slot_opens_with_its_code_to_the_master_and_verifies_under_it() {
        let code = RecoveryCode::generate();
        let slot = RecoverySlot::seal(&key(1), &code, 1_000).unwrap();

        assert_eq!(&**slot.open_with_code(&code).unwrap(), &[1u8; KEY_LEN][..]);
        assert!(slot.open_with_code(&RecoveryCode::generate()).is_err());
        assert_eq!(slot.verify(&key(1)), Some(1_000));
        assert_eq!(slot.verify(&key(2)), None);
        assert_eq!(slot.verify(&VaultKey::legacy_from_password("pw")), None);
        let (at_ms, read) = slot.read(&key(1)).unwrap();
        assert_eq!((at_ms, *read.0), (1_000, *code.0));
    }

    #[test]
    fn a_legacy_keyed_lockbox_has_no_slot() {
        let legacy = VaultKey::legacy_from_password("pw");
        assert!(RecoverySlot::seal(&legacy, &RecoveryCode::generate(), 1).is_err());
    }

    // The two blobs of a slot are checked against each other: a code blob from
    // one slot beside the master blob of another does not verify, though each
    // opens on its own.
    #[test]
    fn halves_of_two_slots_do_not_make_one() {
        let (one, two) = (RecoveryCode::generate(), RecoveryCode::generate());
        let first = RecoverySlot::seal(&key(1), &one, 1).unwrap();
        let second = RecoverySlot::seal(&key(1), &two, 2).unwrap();
        let mixed = RecoverySlot {
            code: second.code.clone(),
            ..first.clone()
        };
        assert_eq!(mixed.verify(&key(1)), None);

        // A slot whose code opens it to some other master: sealed with this
        // lockbox's recovery key, but carrying another lockbox's master.
        let foreign = RecoverySlot::seal(&key(9), &one, 3).unwrap();
        let planted = RecoverySlot {
            code: first.code,
            ..foreign
        };
        assert_eq!(planted.verify(&key(1)), None);
    }

    #[test]
    fn the_later_authentic_slot_wins_and_nothing_else_counts() {
        let k = key(1);
        let older = RecoverySlot::seal(&k, &RecoveryCode::generate(), 1_000).unwrap();
        let newer = RecoverySlot::seal(&k, &RecoveryCode::generate(), 2_000).unwrap();
        // Authentic, but under another lockbox's master; and later than both.
        let foreign = RecoverySlot::seal(&key(2), &RecoveryCode::generate(), 9_000).unwrap();
        // Well formed, sealed by nobody.
        let forged = RecoverySlot {
            salt: [7; SALT_LEN],
            key: vec![7; 60],
            code: vec![7; 52],
        };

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
        let a = RecoverySlot::seal(&k, &RecoveryCode::generate(), 5).unwrap();
        let b = RecoverySlot::seal(&k, &RecoveryCode::generate(), 5).unwrap();
        assert_ne!(a, b);
        assert_eq!(merge(&k, Some(&a), Some(&b)), merge(&k, Some(&b), Some(&a)));
    }

    #[test]
    fn a_slot_round_trips_as_json_and_refuses_what_it_is_not() {
        let slot = RecoverySlot::seal(&key(1), &RecoveryCode::generate(), 1).unwrap();
        let json = serde_json::to_string(&slot).unwrap();
        assert!(json.starts_with(r#"{"v":1,"#), "{json}");
        assert_eq!(serde_json::from_str::<RecoverySlot>(&json).unwrap(), slot);
        let value = serde_json::to_value(&slot).unwrap();
        let mut fields: Vec<&String> = value.as_object().unwrap().keys().collect();
        fields.sort();
        assert_eq!(fields, ["code", "key", "salt", "v"]);

        let mut newer = value.clone();
        newer["v"] = 2.into();
        let mut extra = value.clone();
        extra["removed"] = "AAAA".into();
        let mut short_salt = value.clone();
        short_salt["salt"] = STANDARD.encode([0u8; 8]).into();
        let mut half = value;
        half.as_object_mut().unwrap().remove("code");
        for not_a_slot in [newer, extra, short_salt, half, serde_json::json!({"v": 1})] {
            assert!(
                serde_json::from_value::<RecoverySlot>(not_a_slot.clone()).is_err(),
                "{not_a_slot}"
            );
        }
    }

    #[test]
    fn a_group_typed_back_matches_only_its_own_place() {
        let code = code_of(*b"\x00\x01recovery-code!");
        let text = code.to_text();
        let groups: Vec<&str> = text.split('-').collect();
        assert_eq!(groups.len(), GROUPS);
        for (index, group) in groups.iter().enumerate() {
            assert!(code.matches_group(index, group));
            assert!(code.matches_group(index, &group.to_lowercase()));
            assert!(code.matches_group(index, &format!(" {} ", group.replace('0', "o"))));
            let other = groups[(index + 1) % GROUPS];
            assert_eq!(code.matches_group(index, other), other == *group);
        }
        assert!(!code.matches_group(0, &groups[0][..4]));
        assert!(!code.matches_group(GROUPS, groups[0]));
        assert!(!code.matches_group(0, "U*U*U"));
    }

    // A holder of the key reads the slot's code back out of it: what lets the
    // vault's code be given to a lockbox that has no slot, and why a key once
    // held is enough to learn the code.
    #[test]
    fn a_slot_gives_its_code_and_time_to_its_key_and_to_no_other() {
        let code = RecoveryCode::generate();
        let slot = RecoverySlot::seal(&key(1), &code, 1_000).unwrap();
        let (at_ms, read) = slot.read(&key(1)).unwrap();
        assert_eq!((at_ms, read), (1_000, code));
        assert!(slot.read(&key(2)).is_err());
    }
}
