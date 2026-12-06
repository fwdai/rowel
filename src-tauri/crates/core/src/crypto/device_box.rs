//! A box sealed to a device: how a Rowel Server hands a device something in
//! confidence, an enrollment challenge or a lockbox master, and the key the
//! device opens it with.
//!
//! A device's key is two: an X25519 key, which is its identity, and an
//! ML-KEM-768 key ([`pq`]). A box is base64 of a libsodium `crypto_box_seal`
//! sealed box to the X25519 key, around a [`pq`] box of the plaintext.
//! Opening it takes both secrets, so a box recorded on its way stays shut
//! until X25519 and ML-KEM are both broken.
//!
//! The server seals with [`seal`] and the app opens with [`DeviceKey::open`],
//! which is why both halves live here (`docs/server-api.md`).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use crypto_box::{PublicKey, SecretKey};
use zeroize::Zeroizing;

use super::pq::{self, PqKey};
use crate::error::{Error, Result};

/// An X25519 key, secret or public.
pub const X25519_LEN: usize = 32;

/// Why a box did not open, for whoever has to say so.
#[derive(Debug, PartialEq, Eq)]
pub enum Unopened {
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

    /// What `sealed` opens to under this key: the X25519 layer, then the
    /// ML-KEM one inside it.
    pub fn open(&self, sealed: &str) -> std::result::Result<Zeroizing<Vec<u8>>, Unopened> {
        let sealed = STANDARD
            .decode(sealed.trim())
            .map_err(|_| Unopened::NotBase64)?;
        let inner = self
            .x25519
            .unseal(&sealed)
            .map(Zeroizing::new)
            .map_err(|_| Unopened::NotThisKey)?;
        self.pq.open(&inner).map_err(|_| Unopened::NotThisPqKey)
    }
}

/// `plaintext` sealed to the device whose X25519 public key is `public_key`
/// and whose ML-KEM-768 public key is `pq_public_key`.
pub fn seal(public_key: &[u8], pq_public_key: &[u8], plaintext: &[u8]) -> Result<String> {
    let public_key: [u8; X25519_LEN] = public_key
        .try_into()
        .map_err(|_| Error::Crypto(format!("an X25519 public key is {X25519_LEN} bytes")))?;
    let inner = pq::seal(pq_public_key, plaintext)?;
    let sealed = PublicKey::from(public_key)
        .seal(&mut rand::thread_rng(), &inner)
        .map_err(|_| Error::Crypto("sealing to the device failed".into()))?;
    Ok(STANDARD.encode(sealed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(x25519: u8, pq: u8) -> DeviceKey {
        DeviceKey::from_secrets(&[x25519; X25519_LEN], &[pq; pq::SEED_LEN]).unwrap()
    }

    fn sealed_to(key: &DeviceKey, plaintext: &[u8]) -> String {
        seal(&key.public_key(), &key.pq_public_key(), plaintext).unwrap()
    }

    // A box takes both secrets: either half beside another key's other half
    // opens nothing, and the failure says which layer it was.
    #[test]
    fn a_box_opens_under_both_secrets_and_nothing_less() {
        let sealed = sealed_to(&key(1, 2), &[42u8; 32]);
        // The size `docs/server-api.md` gives: 32 + 16 around 1088 + 32 + 16.
        assert_eq!(STANDARD.decode(&sealed).unwrap().len(), 1184);
        assert_eq!(&*key(1, 2).open(&sealed).unwrap(), &[42u8; 32]);
        assert_ne!(
            sealed_to(&key(1, 2), &[42u8; 32]),
            sealed,
            "fresh each time"
        );

        assert_eq!(key(9, 2).open(&sealed).err(), Some(Unopened::NotThisKey));
        assert_eq!(key(1, 9).open(&sealed).err(), Some(Unopened::NotThisPqKey));
        assert_eq!(
            key(1, 2).open("not base64!").err(),
            Some(Unopened::NotBase64)
        );

        // A sealed box to the X25519 key alone has no ML-KEM box inside.
        let x25519_only = STANDARD.encode(
            PublicKey::from(key(1, 2).public_key())
                .seal(&mut rand::thread_rng(), &[42u8; 32])
                .unwrap(),
        );
        assert_eq!(
            key(1, 2).open(&x25519_only).err(),
            Some(Unopened::NotThisPqKey)
        );
    }

    #[test]
    fn a_key_is_its_two_secrets() {
        assert_eq!(key(1, 2).public_key(), key(1, 3).public_key());
        assert_eq!(key(1, 2).pq_public_key(), key(4, 2).pq_public_key());
        assert_ne!(key(1, 2).public_key(), key(5, 2).public_key());
        assert!(DeviceKey::from_secrets(&[0u8; 31], &[0u8; 64]).is_err());
        assert!(DeviceKey::from_secrets(&[0u8; 32], &[0u8; 63]).is_err());
        assert!(seal(&[0u8; 31], &key(1, 2).pq_public_key(), b"x").is_err());
        assert!(seal(&key(1, 2).public_key(), &[0u8; 16], b"x").is_err());
    }

    // The layout on the wire, pinned: a box sealed by the build that set the
    // format, to the key whose X25519 secret is 32 bytes of 1 and whose
    // ML-KEM seed is the bytes 0 to 63, holding 32 bytes of 42. A server and
    // an app are built apart, so a dependency that changed the suite's labels
    // or an encoding under them would seal boxes the other cannot open; this
    // fails first. `docs/server-api.md` names the file as the vector to check
    // another implementation against.
    #[test]
    fn a_box_from_the_first_build_still_opens() {
        const BOX: &str = include_str!("../../../../tests/fixtures/device-box.txt");
        let seed: Vec<u8> = (0..pq::SEED_LEN as u8).collect();
        let key = DeviceKey::from_secrets(&[1u8; X25519_LEN], &seed).unwrap();
        assert_eq!(&*key.open(BOX).unwrap(), &[42u8; 32]);
    }
}
