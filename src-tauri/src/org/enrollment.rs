//! This device's enrollment key: the X25519 keypair an install generates,
//! whose public half a Rowel Server wraps org lockbox masters to, and beside
//! it an ML-KEM-768 keypair (`crypto::pq`) that a server which knows its
//! public half wraps them to as well.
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
//! The X25519 key is the device's identity: the server knows the device by
//! its public half, and the fingerprint is of it alone. The ML-KEM key is a
//! second lock on the same boxes. A box comes in one of two forms, told apart
//! by a prefix (`EnrollmentKey::open_sealed`): the `crypto_box` sealed box
//! to the X25519 key, as base64, or that same sealed box around a
//! `crypto::pq` box of the plaintext, as `pq1:` and base64. The second takes
//! both secrets to open, so a box recorded on its way here stays shut until
//! X25519 and ML-KEM are both broken.
//!
//! Each half lives in a root-level file of its own ([`KEY_FILES`]), sealed
//! under the app key like every non-primary workspace's key: without an
//! unlocked vault there is no enrollment key, so a stolen disk holds nothing
//! a server would hand a master to.

use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use crypto_box::SecretKey;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::crypto::{self, pq, pq::PqKey};
use crate::error::{Error, Result};
use crate::storage;

/// An org lockbox master is the vault key's 32 bytes.
const MASTER_LEN: usize = 32;

/// The random secret of an enrollment challenge, behind its context.
#[cfg(any(desktop, test))]
const CHALLENGE_LEN: usize = 32;

/// An X25519 secret scalar.
const X25519_LEN: usize = 32;

/// One of the files the key is kept in: sealed under the app key
/// (`crypto::seal_workspace_key`) and bound to an id of its own, so neither
/// opens under the other's name, nor a sidecar moved under either.
pub(crate) struct KeyFile {
    /// Its name in the root.
    pub(crate) name: &'static str,
    seal_id: &'static str,
    /// What it holds, as a message names it.
    pub(crate) what: &'static str,
}

/// The X25519 secret's 32 bytes, in the file every build has read.
const X25519_FILE: KeyFile = KeyFile {
    name: storage::ENROLLMENT_KEY_FILE,
    seal_id: "enrollment",
    what: "this device's enrollment key",
};

/// The ML-KEM-768 key's 64-byte seed.
const PQ_FILE: KeyFile = KeyFile {
    name: storage::ENROLLMENT_PQ_KEY_FILE,
    seal_id: "enrollment-pq",
    what: "this device's ML-KEM enrollment key",
};

/// Both files, for what handles every file sealed under the app key
/// (`org::reseal_under`, `org::set_aside_stale`).
pub(crate) const KEY_FILES: [KeyFile; 2] = [X25519_FILE, PQ_FILE];

impl KeyFile {
    /// The secret the file holds under `app_key`, or `None` when there is no
    /// file. Never mints one. The wrong-key verdict passes through as it is:
    /// the one failure a caller may act on (`org::set_aside_stale`).
    pub(crate) fn open(&self, root: &Path, app_key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = root.join(self.name);
        if !path.exists() {
            return Ok(None);
        }
        let sealed = std::fs::read_to_string(&path)?;
        crypto::open_workspace_key(app_key, self.seal_id, &sealed)
            .map(Some)
            .map_err(|e| match e {
                Error::SealedUnderAnotherKey => e,
                e => Error::Crypto(format!(
                    "{} does not open under the app key: {e}",
                    self.what
                )),
            })
    }

    /// The secret the file holds, or — when there is no file — `len` fresh
    /// random bytes, sealed into one first. Random bytes are what a new key
    /// of either kind is: an X25519 secret scalar, and the FIPS 203 seed an
    /// ML-KEM key is generated from.
    fn open_or_mint(&self, root: &Path, app_key: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(secret) = self.open(root, app_key)? {
            return Ok(secret);
        }
        let mut secret = Zeroizing::new(vec![0u8; len]);
        rand::thread_rng().fill_bytes(&mut secret);
        let sealed = crypto::seal_workspace_key(app_key, self.seal_id, &secret)?;
        storage::atomic_write_private(&root.join(self.name), sealed.as_bytes())?;
        Ok(secret)
    }

    /// The file sealed under `new` instead of `old`: a master-password change
    /// replaced the app key (`appkey::replace_app_key`). Nothing to do for a
    /// file not minted yet.
    pub(crate) fn reseal(&self, root: &Path, old: &[u8], new: &[u8]) -> Result<()> {
        let Some(secret) = self.open(root, old)? else {
            return Ok(());
        };
        let sealed = crypto::seal_workspace_key(new, self.seal_id, &secret)?;
        storage::atomic_write_private(&root.join(self.name), sealed.as_bytes())
    }
}

pub(crate) struct EnrollmentKey {
    /// The identity.
    x25519: SecretKey,
    pq: PqKey,
}

impl EnrollmentKey {
    #[cfg(test)]
    pub(crate) fn generate() -> Self {
        Self {
            x25519: SecretKey::generate(&mut rand::thread_rng()),
            pq: PqKey::generate(),
        }
    }

    /// The key whose X25519 secret scalar and ML-KEM-768 seed these are.
    fn from_secrets(x25519: &[u8], pq_seed: &[u8]) -> Result<Self> {
        let x25519: [u8; X25519_LEN] = x25519
            .try_into()
            .map_err(|_| Error::Crypto("an enrollment key is 32 bytes".into()))?;
        Ok(Self {
            x25519: SecretKey::from_bytes(x25519),
            pq: PqKey::from_seed(pq_seed)?,
        })
    }

    /// The X25519 public half, as the server stores it and as `enroll` sends
    /// it (`devicePubkey`).
    #[cfg(any(desktop, test))]
    pub(crate) fn public_key_b64(&self) -> String {
        STANDARD.encode(self.x25519.public_key().as_bytes())
    }

    /// The ML-KEM-768 public half, as `enroll` sends it (`devicePqPubkey`).
    #[cfg(any(desktop, test))]
    pub(crate) fn pq_public_key_b64(&self) -> String {
        STANDARD.encode(self.pq.public_key())
    }

    /// The X25519 public key as a person compares it ([`fingerprint_of`]).
    pub(crate) fn fingerprint(&self) -> String {
        crypto::key_fingerprint_bytes(self.x25519.public_key().as_bytes())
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

    /// What `sealed`, named `what` in any error, opens to under this key. The
    /// form is read off the front, never found by trying: bare base64 is the
    /// X25519 sealed box alone; `pq1:` (`crypto::pq::HYBRID_PREFIX`) and
    /// base64 is that box around a `crypto::pq` box, opened by the one secret
    /// and then the other. Any other prefix is a form this build does not
    /// read.
    fn open_sealed(&self, what: &str, sealed: &str) -> Result<Zeroizing<Vec<u8>>> {
        let sealed = sealed.trim();
        let (hybrid, sealed) = match sealed.strip_prefix(pq::HYBRID_PREFIX) {
            Some(rest) => (true, rest),
            None if !sealed.contains(':') => (false, sealed),
            None => {
                return Err(Error::Crypto(format!(
                    "{what} is sealed in a form this build does not read; a newer Rowel may"
                )))
            }
        };
        let sealed = STANDARD
            .decode(sealed)
            .map_err(|e| Error::Crypto(format!("{what} is not base64: {e}")))?;
        let not_here = || {
            Error::Crypto(format!(
                "{what} does not open under this device's enrollment key"
            ))
        };
        let opened = Zeroizing::new(self.x25519.unseal(&sealed).map_err(|_| not_here())?);
        if !hybrid {
            return Ok(opened);
        }
        self.pq.open(&opened).map_err(|_| not_here())
    }
}

/// A public key as a person compares it, of the base64 the server lists a
/// device's key as (`client::Device::public_key`): the one rule in
/// `rowel_core::crypto::key_fingerprint`, shared with the server's command
/// line so every screen shows the same digits.
pub(crate) fn fingerprint_of(public_key_b64: &str) -> Result<String> {
    crypto::key_fingerprint(public_key_b64)
}

/// `plaintext` sealed as the server seals a master or a challenge, to the
/// device whose X25519 public key is `public_key_b64`: in the hybrid form
/// when the server holds the device's ML-KEM public key, `pq_public_key_b64`,
/// and as the X25519 box alone when it does not. The fake server's half of
/// [`EnrollmentKey::unseal_master`] and [`EnrollmentKey::open_challenge`].
#[cfg(test)]
pub(crate) fn seal_to(
    public_key_b64: &str,
    pq_public_key_b64: Option<&str>,
    plaintext: &[u8],
) -> Result<String> {
    let bytes: [u8; 32] = STANDARD
        .decode(public_key_b64)
        .map_err(|e| Error::Crypto(e.to_string()))?
        .try_into()
        .map_err(|_| Error::Crypto("a device public key is 32 bytes".into()))?;
    let inner = match pq_public_key_b64 {
        Some(pq_key) => {
            let pq_key = STANDARD
                .decode(pq_key)
                .map_err(|e| Error::Crypto(e.to_string()))?;
            Some(pq::seal(&pq_key, plaintext)?)
        }
        None => None,
    };
    let sealed = crypto_box::PublicKey::from(bytes)
        .seal(
            &mut rand::thread_rng(),
            inner.as_deref().unwrap_or(plaintext),
        )
        .map_err(|_| Error::Crypto("sealing to the device failed".into()))?;
    let prefix = if inner.is_some() {
        pq::HYBRID_PREFIX
    } else {
        ""
    };
    Ok(format!("{prefix}{}", STANDARD.encode(sealed)))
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
    let x25519 = X25519_FILE.open_or_mint(root, app_key, X25519_LEN)?;
    let pq_seed = PQ_FILE.open_or_mint(root, app_key, pq::SEED_LEN)?;
    EnrollmentKey::from_secrets(&x25519, &pq_seed)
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

    const APP_KEY: &[u8] = &[7u8; 32];

    /// `plaintext` sealed to `key` in each form a server seals in: the
    /// X25519 box alone, then the hybrid.
    fn both_forms(key: &EnrollmentKey, plaintext: &[u8]) -> [String; 2] {
        let pq_key = key.pq_public_key_b64();
        [None, Some(pq_key.as_str())]
            .map(|pq_key| seal_to(&key.public_key_b64(), pq_key, plaintext).unwrap())
    }

    #[test]
    fn a_master_sealed_to_the_public_key_opens_and_nothing_else_does() {
        let key = EnrollmentKey::generate();
        let master = [42u8; 32];
        let [legacy, hybrid] = both_forms(&key, &master);
        assert!(!legacy.contains(':'));
        assert!(hybrid.starts_with("pq1:"));
        // The sizes `docs/server-api.md` gives: 32 + 16 around 32, and
        // 32 + 16 around 1088 + 32 + 16.
        let len = |b64: &str| STANDARD.decode(b64).unwrap().len();
        assert_eq!(len(&legacy), 80);
        assert_eq!(len(&hybrid["pq1:".len()..]), 1184);
        // One key object opens both.
        for sealed in [&legacy, &hybrid] {
            assert_eq!(&*key.unseal_master(sealed).unwrap(), &master[..]);
            let other = EnrollmentKey::generate();
            assert!(other.unseal_master(sealed).is_err(), "not this device");
        }
        for short in both_forms(&key, &[1u8; 16]) {
            assert!(key.unseal_master(&short).is_err(), "not a master");
        }
        assert!(key.unseal_master("not base64!").is_err());
        assert!(key.unseal_master("pq1:not base64!").is_err());
    }

    // A hybrid box takes both secrets: either half beside another key's other
    // half opens nothing, and the prefix, not the bytes, says which form a
    // box is.
    #[test]
    fn a_hybrid_box_needs_both_secrets() {
        let key = EnrollmentKey::generate();
        let other = EnrollmentKey::generate();
        let [legacy, hybrid] = both_forms(&key, &[42u8; 32]);
        let x25519 = Zeroizing::new(key.x25519.to_bytes());
        let seed = key.pq.to_seed();
        let mixed = |x25519: &[u8], seed: &[u8]| EnrollmentKey::from_secrets(x25519, seed).unwrap();

        assert!(mixed(&*x25519, &*seed).unseal_master(&hybrid).is_ok());
        let other_pq = mixed(&*x25519, &*other.pq.to_seed());
        assert!(
            other_pq.unseal_master(&hybrid).is_err(),
            "another ML-KEM key"
        );
        assert!(
            other_pq.unseal_master(&legacy).is_ok(),
            "which X25519 opens alone"
        );
        let other_x25519 = mixed(&other.x25519.to_bytes(), &*seed);
        assert!(
            other_x25519.unseal_master(&hybrid).is_err(),
            "another X25519 key"
        );

        let stripped = hybrid.strip_prefix("pq1:").unwrap();
        assert!(
            key.unseal_master(stripped).is_err(),
            "the inner box is no master"
        );
        assert!(
            key.unseal_master(&format!("pq1:{legacy}")).is_err(),
            "no inner box"
        );
    }

    // The proof a challenge is answered with is what it opened to, so a
    // master sent as a challenge must not open as one — the context sets the
    // two apart, and the length alone does not — and neither may a challenge
    // another server issued. In either form.
    #[test]
    fn a_challenge_opens_to_its_secret_for_its_server_alone() {
        const SERVER: &str = "https://rowel.acme.example";
        let key = EnrollmentKey::generate();
        let pq_key = key.pq_public_key_b64();
        let secret = [9u8; 32];
        for (form, pq_key) in [("legacy", None), ("hybrid", Some(pq_key.as_str()))] {
            let seal =
                |plaintext: &[u8]| seal_to(&key.public_key_b64(), pq_key, plaintext).unwrap();
            let challenge_for = |url: &str| {
                seal(
                    &[
                        crypto::ENROLL_CHALLENGE_CONTEXT,
                        url.as_bytes(),
                        &[0],
                        &secret,
                    ]
                    .concat(),
                )
            };
            let sealed = challenge_for(SERVER);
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

            for elsewhere in [
                "https://rowel.evil.example",
                "https://rowel.acme.example/x",
                "",
            ] {
                let refused = key.open_challenge(&challenge_for(elsewhere), SERVER);
                assert!(refused.is_err(), "{form}: {elsewhere:?}");
            }
            let master = seal(&[42u8; 32]);
            assert!(
                key.open_challenge(&master, SERVER).is_err(),
                "{form}: not a challenge"
            );
            let unlabelled = seal(&[SERVER.as_bytes(), &[0], &secret].concat());
            assert!(
                key.open_challenge(&unlabelled, SERVER).is_err(),
                "{form}: no context"
            );
        }
    }

    // A form this build does not know is refused for what it is, before
    // anything is tried on it.
    #[test]
    fn a_prefix_this_build_does_not_know_is_refused() {
        let key = EnrollmentKey::generate();
        let [legacy, hybrid] = both_forms(&key, &[42u8; 32]);
        for sealed in [
            format!("pq2:{legacy}"),
            hybrid.replacen("pq1:", "PQ1:", 1),
            format!(":{legacy}"),
        ] {
            for refused in [
                key.unseal_master(&sealed).err(),
                key.open_challenge(&sealed, "https://a.example").err(),
            ] {
                match refused {
                    Some(Error::Crypto(why)) => assert!(why.contains("does not read"), "{why}"),
                    other => panic!("{sealed:.8}: an unknown form is refused, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn the_secrets_round_trip_through_their_bytes() {
        let key = EnrollmentKey::generate();
        let again =
            EnrollmentKey::from_secrets(&key.x25519.to_bytes(), &*key.pq.to_seed()).unwrap();
        assert_eq!(key.public_key_b64(), again.public_key_b64());
        assert_eq!(key.pq_public_key_b64(), again.pq_public_key_b64());
        assert!(EnrollmentKey::from_secrets(&[0u8; 31], &[0u8; 64]).is_err());
        assert!(EnrollmentKey::from_secrets(&[0u8; 32], &[0u8; 63]).is_err());
    }

    // Pinned: a fingerprint is what two people compare across two screens, so
    // its derivation and its spelling must never drift between builds. The
    // ML-KEM key is not in it.
    #[test]
    fn the_fingerprint_is_pinned() {
        let key = EnrollmentKey::from_secrets(&[1u8; 32], &[2u8; 64]).unwrap();
        assert_eq!(key.fingerprint(), "1a92 f238 52dc 908d");
        assert_eq!(key.fingerprint().len(), 19);
        let other_pq = EnrollmentKey::from_secrets(&[1u8; 32], &[3u8; 64]).unwrap();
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
            crypto::seal_workspace_key(&[9u8; 32], PQ_FILE.seal_id, &[0u8; 64]).unwrap();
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
