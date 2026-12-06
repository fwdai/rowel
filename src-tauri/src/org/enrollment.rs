//! This device's enrollment key: the key a Rowel Server seals org lockbox
//! masters to (`crypto::device_box::DeviceKey`), where it is kept, and what
//! it is asked to open.
//!
//! One job. The key only ever receives sealed boxes — a challenge at
//! enrollment, a master once approved, a new master at every rotation — and
//! signs nothing; a member proves who they are to the server through the
//! sign-in, and a device proves it is this device by being able to open what
//! was sealed to it, which is what answering the challenge shows the server.
//! Approving a new device is comparing its fingerprint on a device that is
//! already approved, which is why the fingerprint is short enough to read
//! aloud.
//!
//! The key is two: an X25519 key, the device's identity — the server knows
//! the device by its public half, and the fingerprint is of it alone — and an
//! ML-KEM-768 key, a second lock on the same boxes for a server that knows
//! its public half. Each lives in a root-level file of its own
//! ([`KEY_FILES`]), sealed under the app key like every non-primary
//! workspace's key: without an unlocked vault there is no enrollment key, so
//! a stolen disk holds nothing a server would hand a master to.

use std::path::Path;

#[cfg(any(desktop, test))]
use base64::engine::general_purpose::STANDARD;
#[cfg(any(desktop, test))]
use base64::Engine;
use rand::RngCore;
use zeroize::Zeroizing;

use super::sealed::SealedFile;
use crate::crypto::device_box::{DeviceKey, Unopened, X25519_LEN};
use crate::crypto::{self, pq};
use crate::error::{Error, Result};
use crate::storage;

/// An org lockbox master is the vault key's 32 bytes.
const MASTER_LEN: usize = 32;

/// The random secret of an enrollment challenge, behind its context.
#[cfg(any(desktop, test))]
const CHALLENGE_LEN: usize = 32;

/// The X25519 secret's 32 bytes, in the file every build has read.
const X25519_FILE: SealedFile = SealedFile::new(
    storage::ENROLLMENT_KEY_FILE,
    "enrollment",
    "this device's enrollment key",
);

/// The ML-KEM-768 key's 64-byte seed.
const PQ_FILE: SealedFile = SealedFile::new(
    storage::ENROLLMENT_PQ_KEY_FILE,
    "enrollment-pq",
    "this device's ML-KEM enrollment key",
);

/// Both files, for what handles every file sealed under the app key
/// (`org::reseal_under`, `org::set_aside_stale`).
pub(crate) const KEY_FILES: [SealedFile; 2] = [X25519_FILE, PQ_FILE];

/// The secret `file` holds, or — when there is no file — `len` fresh random
/// bytes, sealed into one first. Random bytes are what a new key of either
/// kind is: an X25519 secret scalar, and the FIPS 203 seed an ML-KEM key is
/// generated from.
fn open_or_mint(
    file: &SealedFile,
    root: &Path,
    app_key: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(secret) = file.open(root, app_key)? {
        return Ok(secret);
    }
    let mut secret = Zeroizing::new(vec![0u8; len]);
    rand::thread_rng().fill_bytes(&mut secret);
    file.write(root, app_key, &secret)?;
    Ok(secret)
}

pub(crate) struct EnrollmentKey(DeviceKey);

impl EnrollmentKey {
    #[cfg(test)]
    pub(crate) fn generate() -> Self {
        let mut secrets = Zeroizing::new([0u8; X25519_LEN + pq::SEED_LEN]);
        rand::thread_rng().fill_bytes(&mut *secrets);
        let (x25519, pq_seed) = secrets.split_at(X25519_LEN);
        Self(DeviceKey::from_secrets(x25519, pq_seed).unwrap())
    }

    /// The X25519 public half, as the server stores it and as `enroll` sends
    /// it (`devicePubkey`).
    #[cfg(any(desktop, test))]
    pub(crate) fn public_key_b64(&self) -> String {
        STANDARD.encode(self.0.public_key())
    }

    /// The ML-KEM-768 public half, as `enroll` sends it (`devicePqPubkey`).
    #[cfg(any(desktop, test))]
    pub(crate) fn pq_public_key_b64(&self) -> String {
        STANDARD.encode(self.0.pq_public_key())
    }

    /// The X25519 public key as a person compares it ([`fingerprint_of`]).
    pub(crate) fn fingerprint(&self) -> String {
        crypto::key_fingerprint_bytes(&self.0.public_key())
    }

    /// The master inside a box the server wrapped to this key
    /// (`Lockbox::wrapped_master`), in either form. Anything that opens to
    /// other than 32 bytes is refused: it is not a master, whoever sealed it.
    pub(crate) fn unseal_master(&self, sealed: &str) -> Result<Zeroizing<Vec<u8>>> {
        let master = self.open_sealed("the wrapped master", sealed)?;
        if master.len() != MASTER_LEN {
            return Err(Error::Crypto(format!(
                "the wrapped master is {} bytes, not {MASTER_LEN}",
                master.len()
            )));
        }
        Ok(master)
    }

    /// The secret inside an enrollment challenge the server at `server_url`
    /// (as `connections::normalize_url` spells it) sealed to this key, in
    /// either form, which `ServerClient::enroll` hands back as the proof that
    /// this app holds the key. Only a challenge for that server is opened:
    /// the context `ENROLL_CHALLENGE_CONTEXT`, then `server_url` and a NUL,
    /// then the 32 bytes. A wrapped master sent in its place is refused
    /// rather than handed back in the clear, and so is another server's
    /// challenge, which a server this app also signs in to could otherwise
    /// relay to it and pass the answer off as this device's there.
    #[cfg(any(desktop, test))]
    pub(crate) fn open_challenge(
        &self,
        sealed: &str,
        server_url: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let not_one = || Error::Crypto("the enrollment challenge is not one".into());
        let opened = self.open_sealed("the enrollment challenge", sealed)?;
        let named = opened
            .strip_prefix(crypto::ENROLL_CHALLENGE_CONTEXT)
            .filter(|named| named.len() > CHALLENGE_LEN)
            .ok_or_else(not_one)?;
        let (head, secret) = named.split_at(named.len() - CHALLENGE_LEN);
        let url = head.strip_suffix(&[0]).ok_or_else(not_one)?;
        if url != server_url.as_bytes() {
            return Err(Error::Crypto(format!(
                "the enrollment challenge was issued for another server than {server_url}; \
                 nothing was sent back"
            )));
        }
        Ok(Zeroizing::new(secret.to_vec()))
    }

    /// What `sealed`, named `what` in any error, opens to under this key.
    fn open_sealed(&self, what: &str, sealed: &str) -> Result<Zeroizing<Vec<u8>>> {
        self.0.open(sealed).map_err(|why| {
            Error::Crypto(match why {
                Unopened::UnknownForm => {
                    format!(
                        "{what} is sealed in a form this build does not read; a newer Rowel may"
                    )
                }
                Unopened::NotBase64 => format!("{what} is not base64"),
                Unopened::NotThisKey => {
                    format!("{what} does not open under this device's enrollment key")
                }
                // The server seals to the ML-KEM key the device last
                // enrolled, and enrolling again replaces it.
                Unopened::NotThisPqKey => format!(
                    "{what} is sealed to an ML-KEM key this device no longer holds; sign in to \
                     the Rowel Server again so it has the one this device holds now"
                ),
            })
        })
    }
}

/// A public key as a person compares it, of the base64 the server lists a
/// device's key as (`client::Device::public_key`): the one rule in
/// `rowel_core::crypto::key_fingerprint`, shared with the server's command
/// line so every screen shows the same digits.
pub(crate) fn fingerprint_of(public_key_b64: &str) -> Result<String> {
    crypto::key_fingerprint(public_key_b64)
}

/// This install's enrollment key, each half generated on first use and
/// sealed under `app_key` in the root from then on. An install that has the
/// X25519 file and not the ML-KEM one — every install from before there was
/// one — keeps the first as it is and mints the second.
///
/// A file that is there but does not open is an error, never a reason to
/// mint another: the server holds the public half of the key that was
/// enrolled, and a fresh one would leave every org lockbox wrapped to a key
/// this device no longer has, with nothing to say why.
pub(crate) fn load_or_create(root: &Path, app_key: &[u8]) -> Result<EnrollmentKey> {
    let x25519 = open_or_mint(&X25519_FILE, root, app_key, X25519_LEN)?;
    let pq_seed = open_or_mint(&PQ_FILE, root, app_key, pq::SEED_LEN)?;
    DeviceKey::from_secrets(&x25519, &pq_seed).map(EnrollmentKey)
}

/// [`load_or_create`] for the running app: the root and the app key from the
/// ring, under the sidecars lock, so a password change replacing the app key
/// cannot interleave with the write of a file sealed under it.
pub(crate) fn load_or_create_for(app: &tauri::AppHandle) -> Result<EnrollmentKey> {
    use tauri::Manager;
    let state = app.state::<crate::state::AppState>();
    let root = storage::root_dir(app)?;
    let _sidecars = state.sidecars.lock().unwrap();
    let app_key = state
        .keyring
        .lock()
        .unwrap()
        .app_key()
        .ok_or(Error::Locked)?;
    load_or_create(&root, &app_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::device_box;

    const APP_KEY: &[u8] = &[7u8; 32];

    /// `plaintext` sealed to `key` as a server seals it, in each form: the
    /// X25519 box alone, then the hybrid.
    fn both_forms(key: &EnrollmentKey, plaintext: &[u8]) -> [String; 2] {
        let pq_key = key.0.pq_public_key();
        [None, Some(pq_key.as_slice())]
            .map(|pq_key| device_box::seal(&key.0.public_key(), pq_key, plaintext).unwrap())
    }

    #[test]
    fn a_master_opens_in_either_form_and_nothing_else_does() {
        let key = EnrollmentKey::generate();
        let master = [42u8; 32];
        for sealed in both_forms(&key, &master) {
            assert_eq!(&*key.unseal_master(&sealed).unwrap(), &master[..]);
            let other = EnrollmentKey::generate();
            assert!(other.unseal_master(&sealed).is_err(), "not this device");
        }
        for short in both_forms(&key, &[1u8; 16]) {
            assert!(key.unseal_master(&short).is_err(), "not a master");
        }
        assert!(key.unseal_master("not base64!").is_err());
        // A hybrid box stripped of its prefix opens to its inner box, which
        // is no master.
        let [_, hybrid] = both_forms(&key, &master);
        assert!(key
            .unseal_master(hybrid.strip_prefix("pq1:").unwrap())
            .is_err());
    }

    // The proof a challenge is answered with is what it opened to, so a
    // master sent as a challenge must not open as one — the context sets the
    // two apart, and the length alone does not — and neither may a challenge
    // another server issued. In either form.
    #[test]
    fn a_challenge_opens_to_its_secret_for_its_server_alone() {
        const SERVER: &str = "https://rowel.acme.example";
        let key = EnrollmentKey::generate();
        let secret = [9u8; 32];
        let challenge = |url: &str| {
            [
                crypto::ENROLL_CHALLENGE_CONTEXT,
                url.as_bytes(),
                &[0],
                &secret,
            ]
            .concat()
        };
        let forms = ["X25519", "hybrid"];
        for (form, sealed) in forms.iter().zip(both_forms(&key, &challenge(SERVER))) {
            assert_eq!(
                &*key.open_challenge(&sealed, SERVER).unwrap(),
                &secret[..],
                "{form}"
            );
            assert!(key.unseal_master(&sealed).is_err(), "{form}: not a master");
            assert!(
                EnrollmentKey::generate()
                    .open_challenge(&sealed, SERVER)
                    .is_err(),
                "{form}"
            );
        }
        let refused = |what: &str, plaintext: &[u8]| {
            for (form, sealed) in forms.iter().zip(both_forms(&key, plaintext)) {
                assert!(
                    key.open_challenge(&sealed, SERVER).is_err(),
                    "{form}: {what}"
                );
            }
        };
        for elsewhere in [
            "https://rowel.evil.example",
            "https://rowel.acme.example/x",
            "",
        ] {
            refused(elsewhere, &challenge(elsewhere));
        }
        refused("a master, not a challenge", &[42u8; 32]);
        refused("no context", &[SERVER.as_bytes(), &[0], &secret].concat());
    }

    // Why a box did not open is said in words a member can act on: a form
    // from a newer build, and an ML-KEM key the server holds that this device
    // no longer does, which the next sign-in replaces.
    #[test]
    fn a_box_that_does_not_open_says_why() {
        let key = EnrollmentKey::generate();
        let [x25519, hybrid] = both_forms(&key, &[42u8; 32]);
        let why = |sealed: &str| match key.unseal_master(sealed) {
            Err(Error::Crypto(why)) => why,
            other => panic!("{sealed:.8}: refused with a reason, got {:?}", other.err()),
        };
        assert!(why(&format!("pq2:{x25519}")).contains("does not read"));
        assert!(why(&format!("pq1:{x25519}")).contains("sign in"));
        let other = EnrollmentKey::generate();
        match other.unseal_master(&hybrid) {
            Err(Error::Crypto(why)) => assert!(why.contains("enrollment key"), "{why}"),
            other => panic!("another device opens nothing, got {:?}", other.err()),
        }
    }

    // Pinned: a fingerprint is what two people compare across two screens, so
    // its derivation and its spelling must never drift between builds. The
    // ML-KEM key is not in it.
    #[test]
    fn the_fingerprint_is_pinned() {
        let key = EnrollmentKey(DeviceKey::from_secrets(&[1u8; 32], &[2u8; 64]).unwrap());
        assert_eq!(key.fingerprint(), "1a92 f238 52dc 908d");
        assert_eq!(key.fingerprint().len(), 19);
        let other_pq = EnrollmentKey(DeviceKey::from_secrets(&[1u8; 32], &[3u8; 64]).unwrap());
        assert_eq!(other_pq.fingerprint(), key.fingerprint());
        // The same digits off the base64 the server lists the key as.
        assert_eq!(
            fingerprint_of(&key.public_key_b64()).unwrap(),
            key.fingerprint()
        );
        assert!(fingerprint_of("not base64!").is_err());
        assert!(fingerprint_of(&STANDARD.encode([1u8; 16])).is_err());
    }

    /// Both files under `new` instead of `old`, as `org::reseal_under` moves them.
    fn reseal(root: &Path, old: &[u8], new: &[u8]) {
        for file in &KEY_FILES {
            file.reseal(root, old, new).unwrap();
        }
    }

    // A password change moves both sealed files onto the new app key, and
    // under the old one each reads as sealed under another key: the verdict
    // `org::set_aside_stale` acts on, which a load never acts on itself.
    #[test]
    fn the_sealed_key_follows_the_app_key() {
        let root = tempfile::tempdir().unwrap();
        let paths = KEY_FILES.map(|file| root.path().join(file.name));
        reseal(root.path(), APP_KEY, &[5u8; 32]);
        assert!(
            paths.iter().all(|path| !path.exists()),
            "nothing to re-seal is not an error, and mints nothing"
        );

        let minted = load_or_create(root.path(), APP_KEY).unwrap();
        reseal(root.path(), APP_KEY, &[5u8; 32]);
        for file in &KEY_FILES {
            assert!(
                matches!(
                    file.open(root.path(), APP_KEY),
                    Err(Error::SealedUnderAnotherKey)
                ),
                "{}",
                file.name
            );
        }
        assert!(matches!(
            load_or_create(root.path(), APP_KEY),
            Err(Error::SealedUnderAnotherKey)
        ));
        assert!(
            paths.iter().all(|path| path.exists()),
            "a load that fails never replaces the key"
        );
        let moved = load_or_create(root.path(), &[5u8; 32]).unwrap();
        assert_eq!(moved.public_key_b64(), minted.public_key_b64());
        assert_eq!(moved.pq_public_key_b64(), minted.pq_public_key_b64());
    }

    #[test]
    fn the_key_is_minted_once_and_sealed_under_the_app_key() {
        let root = tempfile::tempdir().unwrap();
        let first = load_or_create(root.path(), APP_KEY).unwrap();
        let paths = KEY_FILES.map(|file| root.path().join(file.name));
        assert!(paths.iter().all(|path| path.exists()));
        let second = load_or_create(root.path(), APP_KEY).unwrap();
        assert_eq!(first.public_key_b64(), second.public_key_b64());
        assert_eq!(first.pq_public_key_b64(), second.pq_public_key_b64());

        // Another app key opens neither, and replaces neither.
        let before = paths.clone().map(|path| std::fs::read(path).unwrap());
        assert!(load_or_create(root.path(), &[9u8; 32]).is_err());
        assert_eq!(
            paths.clone().map(|path| std::fs::read(path).unwrap()),
            before
        );

        // An ML-KEM file that is there and does not open is the same error
        // beside an X25519 file that does, and is not replaced either.
        let [_, pq_path] = &paths;
        let elsewhere =
            crypto::seal_workspace_key(&[9u8; 32], "enrollment-pq", &[0u8; 64]).unwrap();
        std::fs::write(pq_path, &elsewhere).unwrap();
        assert!(matches!(
            load_or_create(root.path(), APP_KEY),
            Err(Error::SealedUnderAnotherKey)
        ));
        std::fs::write(pq_path, "not base64!").unwrap();
        assert!(matches!(
            load_or_create(root.path(), APP_KEY),
            Err(Error::Crypto(_))
        ));
        assert_eq!(std::fs::read(pq_path).unwrap(), b"not base64!");
    }

    // An install from before the ML-KEM key has the X25519 file alone, as
    // that build sealed it: the load reads it as it always did, leaves it
    // untouched, and mints the ML-KEM key beside it, once.
    #[test]
    fn an_install_with_the_x25519_file_alone_gains_the_ml_kem_file() {
        let root = tempfile::tempdir().unwrap();
        let x25519_path = root.path().join(storage::ENROLLMENT_KEY_FILE);
        let pq_path = root.path().join(storage::ENROLLMENT_PQ_KEY_FILE);
        let old = crypto::seal_workspace_key(APP_KEY, "enrollment", &[1u8; 32]).unwrap();
        std::fs::write(&x25519_path, &old).unwrap();

        let upgraded = load_or_create(root.path(), APP_KEY).unwrap();
        assert_eq!(
            upgraded.fingerprint(),
            "1a92 f238 52dc 908d",
            "the same identity"
        );
        assert_eq!(std::fs::read_to_string(&x25519_path).unwrap(), old);
        assert!(pq_path.exists());
        let again = load_or_create(root.path(), APP_KEY).unwrap();
        assert_eq!(again.pq_public_key_b64(), upgraded.pq_public_key_b64());
    }
}
