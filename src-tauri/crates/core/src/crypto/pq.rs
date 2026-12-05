//! The post-quantum layer of what a Rowel Server seals to a device: the
//! device's ML-KEM-768 key, and a box sealed to its public half.
//!
//! A box is RFC 9180 HPKE, base mode, single shot, in the suite ML-KEM-768
//! (KEM `0x0041`, as draft-ietf-hpke-pq assigns it), HKDF-SHA256 (KDF
//! `0x0001`) and AES-256-GCM (AEAD `0x0002`), with [`INFO`] as the `info`
//! and an empty `aad`. On the wire it is the KEM's ciphertext, then the
//! AEAD's: `enc` ([`ENC_LEN`] bytes) ‖ `ct` (the plaintext's length and a
//! 16-byte tag).
//!
//! It is one layer, never the whole of a box. What a server hands a device
//! is this box nested inside a `crypto_box` sealed box to the device's X25519
//! enrollment key (the app's `org::enrollment`), so opening it takes both
//! secrets and reading a recorded one takes breaking both. The server seals
//! with this code and the app opens with it, which is why it lives here with
//! both halves public (`docs/server-api.md`).

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::MlKem768;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// The `info` every box is sealed under: what it is for and which layout it
/// is, bound into the HPKE key schedule, so a box sealed for anything else
/// does not open as one of these.
pub const INFO: &[u8] = b"rowel device seal pq1";

/// What a JSON field carrying a hybrid box (`challenge`, `wrappedMaster`)
/// puts in front of the base64 of the outer `crypto_box` sealed box. A bare
/// base64 string is the X25519 box alone; base64 has no `:`, so the two are
/// never confused.
pub const HYBRID_PREFIX: &str = "pq1:";

/// An ML-KEM-768 encapsulation key: what a device publishes
/// (`devicePqPubkey`) and [`seal`] seals to.
pub const PUBLIC_KEY_LEN: usize = 1184;

/// The FIPS 203 seed a decapsulation key is made from, `d ‖ z`: all of the
/// secret there is to keep.
pub const SEED_LEN: usize = 64;

/// The ML-KEM-768 ciphertext at the front of a box.
pub const ENC_LEN: usize = 1088;

/// AES-256-GCM's tag, at the end of a box.
const TAG_LEN: usize = 16;

/// A device's ML-KEM-768 decapsulation key, whole from its seed.
pub struct PqKey(<MlKem768 as Kem>::PrivateKey);

impl PqKey {
    /// A fresh key: a random seed, which is FIPS 203's key generation.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        rand::thread_rng().fill_bytes(&mut *seed);
        Self::from_seed(&*seed).expect("a seed of SEED_LEN bytes is a key")
    }

    /// The key these [`SEED_LEN`] bytes are the seed of. Any 64 bytes are
    /// one; any other length is not.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        <MlKem768 as Kem>::PrivateKey::from_bytes(seed)
            .map(Self)
            .map_err(|_| Error::Crypto(format!("an ML-KEM-768 seed is {SEED_LEN} bytes")))
    }

    /// The seed, scrubbed on drop.
    pub fn to_seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        self.0.write_exact(&mut *seed);
        seed
    }

    /// The encapsulation key, [`PUBLIC_KEY_LEN`] bytes.
    pub fn public_key(&self) -> Vec<u8> {
        MlKem768::sk_to_pk(&self.0).to_bytes().to_vec()
    }

    /// What a box [`seal`] made for this key's public half opens to. A box
    /// cut short, altered anywhere, or sealed to another key does not open.
    pub fn open(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if sealed.len() < ENC_LEN + TAG_LEN {
            return Err(Error::Crypto(
                "the ML-KEM box is too short to be one".into(),
            ));
        }
        let (enc, ct) = sealed.split_at(ENC_LEN);
        let enc = <MlKem768 as Kem>::EncappedKey::from_bytes(enc)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        hpke::single_shot_open::<AesGcm256, HkdfSha256, MlKem768>(
            &OpModeR::Base,
            &self.0,
            &enc,
            INFO,
            ct,
            &[],
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Crypto("the ML-KEM box does not open under this key".into()))
    }
}

/// `plaintext` sealed to the encapsulation key `public_key`: a fresh
/// encapsulation each time, so sealing the same bytes twice makes two boxes.
/// Bytes that are not an encapsulation key — the wrong length, or a key
/// FIPS 203's modulus check refuses — are refused.
pub fn seal(public_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let public_key = <MlKem768 as Kem>::PublicKey::from_bytes(public_key).map_err(|_| {
        Error::Crypto(format!(
            "an ML-KEM-768 public key is {PUBLIC_KEY_LEN} bytes of a valid key"
        ))
    })?;
    let (enc, ct) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, MlKem768>(
        &OpModeS::Base,
        &public_key,
        INFO,
        plaintext,
        &[],
    )
    .map_err(|e| Error::Crypto(e.to_string()))?;
    let mut sealed = Vec::with_capacity(ENC_LEN + ct.len());
    sealed.extend_from_slice(&enc.to_bytes());
    sealed.extend_from_slice(&ct);
    Ok(sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn a_box_opens_under_its_key_and_no_other() {
        let key = PqKey::generate();
        let public = key.public_key();
        assert_eq!(public.len(), PUBLIC_KEY_LEN);
        let sealed = seal(&public, b"the master").unwrap();
        assert_eq!(sealed.len(), ENC_LEN + b"the master".len() + TAG_LEN);
        assert_eq!(&*key.open(&sealed).unwrap(), b"the master");
        assert!(PqKey::generate().open(&sealed).is_err(), "another key");
        assert_ne!(seal(&public, b"the master").unwrap(), sealed, "fresh");
        // An empty plaintext is still a box.
        assert!(key.open(&seal(&public, b"").unwrap()).unwrap().is_empty());
    }

    // ML-KEM rejects implicitly — an altered ciphertext decapsulates to a
    // secret, just the wrong one — so it is the AEAD's tag that refuses
    // every one of these.
    #[test]
    fn a_box_cut_short_lengthened_or_altered_does_not_open() {
        let key = PqKey::generate();
        let sealed = seal(&key.public_key(), &[42u8; 32]).unwrap();
        for len in [0, ENC_LEN, ENC_LEN + TAG_LEN - 1, sealed.len() - 1] {
            assert!(key.open(&sealed[..len]).is_err(), "cut to {len}");
        }
        let mut longer = sealed.clone();
        longer.push(0);
        assert!(key.open(&longer).is_err(), "lengthened");
        for at in [0, ENC_LEN - 1, ENC_LEN, sealed.len() - 1] {
            let mut altered = sealed.clone();
            altered[at] ^= 1;
            assert!(key.open(&altered).is_err(), "byte {at} altered");
        }
        assert!(seal(&key.public_key()[1..], b"x").is_err(), "not a key");
        assert!(seal(&[0xff; PUBLIC_KEY_LEN], b"x").is_err(), "out of range");
    }

    // The seed is all that is stored, so it has to make the same key in
    // every build: the server holds the public half it made.
    #[test]
    fn the_key_is_its_seed() {
        let key = PqKey::generate();
        let again = PqKey::from_seed(&*key.to_seed()).unwrap();
        assert_eq!(again.public_key(), key.public_key());
        let sealed = seal(&key.public_key(), b"x").unwrap();
        assert_eq!(&*again.open(&sealed).unwrap(), b"x");
        assert!(PqKey::from_seed(&[0u8; 32]).is_err());
        assert!(PqKey::from_seed(&[0u8; SEED_LEN + 1]).is_err());

        // Pinned to someone else's key generation: RFC 9935's ML-KEM-768
        // example (Appendix C), whose seed is the bytes 0 to 63, and the
        // SHA-256 of the public key its example certificate carries.
        let seed: Vec<u8> = (0..SEED_LEN as u8).collect();
        let pinned = PqKey::from_seed(&seed).unwrap();
        assert_eq!(&pinned.to_seed()[..], &seed[..]);
        assert_eq!(
            hex::encode(Sha256::digest(pinned.public_key())),
            "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9"
        );
    }

    // The layout on the wire, pinned: a box sealed by the build that set the
    // format, to the key of the seed 0 to 63, holding 32 bytes of 42. A
    // server and an app are built apart, so a dependency that changed the
    // suite's labels or the KEM's encoding under them would seal boxes the
    // other cannot open; this fails first.
    #[test]
    fn a_box_from_the_first_build_still_opens() {
        const BOX: &str = include_str!("../../../../tests/fixtures/pq1-box.hex");
        let seed: Vec<u8> = (0..SEED_LEN as u8).collect();
        let key = PqKey::from_seed(&seed).unwrap();
        let sealed = hex::decode(BOX.trim()).unwrap();
        assert_eq!(&*key.open(&sealed).unwrap(), &[42u8; 32]);
    }
}
