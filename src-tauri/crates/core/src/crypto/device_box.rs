//! A box sealed to a device: how a Rowel Server hands a device something in
//! confidence, an enrollment challenge or a lockbox master, and the key the
//! device opens it with.
//!
//! A device's key is two: an X25519 key, which is its identity, and an
//! ML-KEM-768 key ([`pq`]). A box comes in one of two forms, and the string
//! that carries it says which by its front:
//!
//! - **X25519.** Base64 of a libsodium `crypto_box_seal` sealed box to the
//!   X25519 key. Base64 has no `:`, so a string without one is this form.
//! - **Hybrid.** [`HYBRID_PREFIX`], then base64 of that same sealed box
//!   around a [`pq`] box of the plaintext. Opening it takes both secrets, so
//!   a box recorded on its way stays shut until X25519 and ML-KEM are both
//!   broken.
//!
//! The server seals with [`seal`] and the app opens with [`DeviceKey::open`],
//! which is why both halves live here (`docs/server-api.md`).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use crypto_box::{PublicKey, SecretKey};
use zeroize::Zeroizing;

use super::pq::{self, PqKey};
use crate::error::{Error, Result};

/// What a string carrying a hybrid box puts in front of its base64.
pub const HYBRID_PREFIX: &str = "pq1:";

/// An X25519 key, secret or public.
pub const X25519_LEN: usize = 32;

/// Why a box did not open, for whoever has to say so.
#[derive(Debug, PartialEq, Eq)]
pub enum Unopened {
    /// A prefix this build does not know: a newer form.
    UnknownForm,
    NotBase64,
    /// The X25519 sealed box is not to this key, or is not one.
    NotThisKey,
    /// The X25519 layer opened and the ML-KEM box inside did not: sealed to
    /// another ML-KEM key than the one this device holds.
    NotThisPqKey,
}

/// A device's key, both secrets.
pub struct DeviceKey {
    x25519: SecretKey,
    pq: PqKey,
}

impl DeviceKey {
    /// The key whose X25519 secret scalar and ML-KEM-768 seed these are.
    pub fn from_secrets(x25519: &[u8], pq_seed: &[u8]) -> Result<Self> {
        let x25519: [u8; X25519_LEN] = x25519
            .try_into()
            .map_err(|_| Error::Crypto(format!("an X25519 secret is {X25519_LEN} bytes")))?;
        Ok(Self {
            x25519: SecretKey::from_bytes(x25519),
            pq: PqKey::from_seed(pq_seed)?,
        })
    }

    /// The X25519 public key: the device's identity.
    pub fn public_key(&self) -> [u8; X25519_LEN] {
        *self.x25519.public_key().as_bytes()
    }

    /// The ML-KEM-768 encapsulation key, [`pq::PUBLIC_KEY_LEN`] bytes.
    pub fn pq_public_key(&self) -> Vec<u8> {
        self.pq.public_key()
    }

    /// What `sealed` opens to under this key. The form is read off the
    /// front, never found by trying.
    pub fn open(&self, sealed: &str) -> std::result::Result<Zeroizing<Vec<u8>>, Unopened> {
        let sealed = sealed.trim();
        let (hybrid, sealed) = match sealed.strip_prefix(HYBRID_PREFIX) {
            Some(rest) => (true, rest),
            None if !sealed.contains(':') => (false, sealed),
            None => return Err(Unopened::UnknownForm),
        };
        let sealed = STANDARD.decode(sealed).map_err(|_| Unopened::NotBase64)?;
        let opened = self
            .x25519
            .unseal(&sealed)
            .map(Zeroizing::new)
            .map_err(|_| Unopened::NotThisKey)?;
        if !hybrid {
            return Ok(opened);
        }
        self.pq.open(&opened).map_err(|_| Unopened::NotThisPqKey)
    }
}

/// `plaintext` sealed to the device whose X25519 public key is `public_key`:
/// in the hybrid form when `pq_public_key`, its ML-KEM-768 key, is given, and
/// as the X25519 box alone when it is not.
pub fn seal(public_key: &[u8], pq_public_key: Option<&[u8]>, plaintext: &[u8]) -> Result<String> {
    let public_key: [u8; X25519_LEN] = public_key
        .try_into()
        .map_err(|_| Error::Crypto(format!("an X25519 public key is {X25519_LEN} bytes")))?;
    let inner = pq_public_key
        .map(|pq_public_key| pq::seal(pq_public_key, plaintext))
        .transpose()?;
    let sealed = PublicKey::from(public_key)
        .seal(
            &mut rand::thread_rng(),
            inner.as_deref().unwrap_or(plaintext),
        )
        .map_err(|_| Error::Crypto("sealing to the device failed".into()))?;
    let prefix = if inner.is_some() { HYBRID_PREFIX } else { "" };
    Ok(format!("{prefix}{}", STANDARD.encode(sealed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(x25519: u8, pq: u8) -> DeviceKey {
        DeviceKey::from_secrets(&[x25519; X25519_LEN], &[pq; pq::SEED_LEN]).unwrap()
    }

    /// `plaintext` sealed to `key` in each form: the X25519 box alone, then
    /// the hybrid.
    fn both_forms(key: &DeviceKey, plaintext: &[u8]) -> [String; 2] {
        let pq_key = key.pq_public_key();
        [None, Some(pq_key.as_slice())]
            .map(|pq_key| seal(&key.public_key(), pq_key, plaintext).unwrap())
    }

    #[test]
    fn one_key_opens_both_forms_and_another_opens_neither() {
        let device = key(1, 2);
        let [x25519, hybrid] = both_forms(&device, &[42u8; 32]);
        assert!(!x25519.contains(':'));
        assert!(hybrid.starts_with(HYBRID_PREFIX));
        // The sizes `docs/server-api.md` gives: 32 + 16 around 32, and
        // 32 + 16 around 1088 + 32 + 16.
        let len = |b64: &str| STANDARD.decode(b64).unwrap().len();
        assert_eq!(len(&x25519), 80);
        assert_eq!(len(&hybrid[HYBRID_PREFIX.len()..]), 1184);
        for sealed in [&x25519, &hybrid] {
            assert_eq!(&*device.open(sealed).unwrap(), &[42u8; 32]);
            assert_eq!(key(3, 4).open(sealed).err(), Some(Unopened::NotThisKey));
        }
        assert_eq!(device.open("not base64!").err(), Some(Unopened::NotBase64));
        assert_eq!(
            device.open("pq1:not base64!").err(),
            Some(Unopened::NotBase64)
        );
    }

    // A hybrid box takes both secrets: either half beside another key's other
    // half opens nothing, and the prefix, not the bytes, says which form a
    // box is.
    #[test]
    fn a_hybrid_box_needs_both_secrets() {
        let [x25519, hybrid] = both_forms(&key(1, 2), &[42u8; 32]);

        let other_pq = key(1, 9);
        assert_eq!(
            other_pq.open(&hybrid).err(),
            Some(Unopened::NotThisPqKey),
            "the X25519 layer opened and the ML-KEM one did not"
        );
        assert!(other_pq.open(&x25519).is_ok(), "which X25519 opens alone");
        assert_eq!(key(9, 2).open(&hybrid).err(), Some(Unopened::NotThisKey));

        // Stripped of its prefix, a hybrid box opens to its inner box, never
        // to the plaintext; and an X25519 box under the prefix has no inner
        // box to open.
        let stripped = hybrid.strip_prefix(HYBRID_PREFIX).unwrap();
        assert_ne!(&*key(1, 2).open(stripped).unwrap(), &[42u8; 32]);
        assert_eq!(
            key(1, 2).open(&format!("{HYBRID_PREFIX}{x25519}")).err(),
            Some(Unopened::NotThisPqKey)
        );
    }

    #[test]
    fn a_prefix_this_build_does_not_know_is_refused_for_what_it_is() {
        let key = key(1, 2);
        let [x25519, hybrid] = both_forms(&key, &[42u8; 32]);
        for sealed in [
            format!("pq2:{x25519}"),
            hybrid.replacen("pq1:", "PQ1:", 1),
            format!(":{x25519}"),
        ] {
            assert_eq!(key.open(&sealed).err(), Some(Unopened::UnknownForm));
        }
    }

    #[test]
    fn a_key_is_its_two_secrets() {
        assert_eq!(key(1, 2).public_key(), key(1, 3).public_key());
        assert_eq!(key(1, 2).pq_public_key(), key(4, 2).pq_public_key());
        assert_ne!(key(1, 2).public_key(), key(5, 2).public_key());
        assert!(DeviceKey::from_secrets(&[0u8; 31], &[0u8; 64]).is_err());
        assert!(DeviceKey::from_secrets(&[0u8; 32], &[0u8; 63]).is_err());
        assert!(seal(&[0u8; 31], None, b"x").is_err());
        assert!(seal(&key(1, 2).public_key(), Some(&[0u8; 16]), b"x").is_err());
    }

    // The layout on the wire, pinned: a hybrid box sealed by the build that
    // set the format, to the key whose X25519 secret is 32 bytes of 1 and
    // whose ML-KEM seed is the bytes 0 to 63, holding 32 bytes of 42. A
    // server and an app are built apart, so a dependency that changed the
    // suite's labels or an encoding under them would seal boxes the other
    // cannot open; this fails first. `docs/server-api.md` names the file as
    // the vector to check another implementation against.
    #[test]
    fn a_box_from_the_first_build_still_opens() {
        const BOX: &str = include_str!("../../../../tests/fixtures/device-box-pq1.txt");
        let seed: Vec<u8> = (0..pq::SEED_LEN as u8).collect();
        let key = DeviceKey::from_secrets(&[1u8; X25519_LEN], &seed).unwrap();
        assert_eq!(&*key.open(BOX).unwrap(), &[42u8; 32]);
    }
}
