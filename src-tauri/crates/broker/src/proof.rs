//! Proof of possession for a client key, bound to one session.
//!
//! The proof is a NaCl box from the identity key to the host's session key
//! over both session keys and the identity key. Sent to another broker it is
//! good only there: the app's session key differs. A broker that relays the
//! app's session key to the client gets a proof the app accepts only on a
//! session whose client key is the client's own, which the broker cannot
//! read or speak on.
//!
//! A key minted before proofs has no private half. Its holder sends a MAC
//! under it over the same session and the new identity ([`legacy_proof`]),
//! so the old key never goes on the wire.

use base64::{engine::general_purpose::STANDARD, Engine};
use crypto_box::{aead::Aead, Nonce, PublicKey, SalsaBox, SecretKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::protocol::NONCE_LEN;

const PROOF_LABEL: &[u8] = b"rowel client key proof v1";
const LEGACY_LABEL: &[u8] = b"rowel legacy client key v1";
const KEY_LEN: usize = 32;

/// A client's identification key pair.
pub struct Identity {
    secret: SecretKey,
}

impl Default for Identity {
    fn default() -> Self {
        Self::generate()
    }
}

impl Identity {
    pub fn generate() -> Self {
        Self {
            secret: SecretKey::generate(&mut rand::rngs::OsRng),
        }
    }

    pub fn from_secret(secret: &str) -> Option<Self> {
        let raw = Zeroizing::new(STANDARD.decode(secret).ok()?);
        let raw: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(raw.as_slice().try_into().ok()?);
        Some(Self {
            secret: SecretKey::from(*raw),
        })
    }

    pub fn secret(&self) -> Zeroizing<String> {
        let raw = Zeroizing::new(self.secret.to_bytes());
        Zeroizing::new(STANDARD.encode(raw.as_slice()))
    }

    pub fn public_key(&self) -> String {
        STANDARD.encode(self.secret.public_key().as_bytes())
    }

    /// `None` when either session key is not a key.
    pub fn prove(&self, client_session: &str, host_session: &str) -> Option<String> {
        let host = public_key(host_session)?;
        let transcript = transcript(
            PROOF_LABEL,
            client_session,
            host_session,
            &self.public_key(),
        )?;
        let nonce: [u8; NONCE_LEN] = rand::random();
        let sealed = SalsaBox::new(&host, &self.secret)
            .encrypt(Nonce::from_slice(&nonce), transcript.as_slice())
            .ok()?;
        let mut proof = nonce.to_vec();
        proof.extend(sealed);
        Some(STANDARD.encode(proof))
    }
}

/// The host's half of [`Identity::prove`].
pub fn holds(host_secret: &SecretKey, client_session: &str, identity: &str, proof: &str) -> bool {
    let host_session = STANDARD.encode(host_secret.public_key().as_bytes());
    let opened = (|| {
        let identity_key = public_key(identity)?;
        let expected = transcript(PROOF_LABEL, client_session, &host_session, identity)?;
        let raw = STANDARD.decode(proof).ok()?;
        let (nonce, sealed) = raw.split_at_checked(NONCE_LEN)?;
        let plain = SalsaBox::new(&identity_key, host_secret)
            .decrypt(Nonce::from_slice(nonce), sealed)
            .ok()?;
        Some(plain == expected)
    })();
    opened == Some(true)
}

pub fn legacy_proof(
    legacy: &str,
    client_session: &str,
    host_session: &str,
    identity: &str,
) -> Option<String> {
    let mac = legacy_mac(legacy, client_session, host_session, identity)?;
    Some(STANDARD.encode(mac.finalize().into_bytes()))
}

pub fn legacy_holds(
    legacy: &str,
    client_session: &str,
    host_session: &str,
    identity: &str,
    proof: &str,
) -> bool {
    let Some(mac) = legacy_mac(legacy, client_session, host_session, identity) else {
        return false;
    };
    STANDARD
        .decode(proof)
        .is_ok_and(|proof| mac.verify_slice(&proof).is_ok())
}

/// Keyed by the key as the record spells it, not its decoded bytes: the
/// string is what both sides hold and compare everywhere else.
fn legacy_mac(
    legacy: &str,
    client_session: &str,
    host_session: &str,
    identity: &str,
) -> Option<Hmac<Sha256>> {
    if legacy.is_empty() {
        return None;
    }
    let transcript = transcript(LEGACY_LABEL, client_session, host_session, identity)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(legacy.as_bytes()).ok()?;
    mac.update(&transcript);
    Some(mac)
}

/// Fixed-length parts, so no two transcripts read the same.
fn transcript(
    label: &[u8],
    client_session: &str,
    host_session: &str,
    identity: &str,
) -> Option<Vec<u8>> {
    let mut transcript = label.to_vec();
    for key in [client_session, host_session, identity] {
        transcript.extend(raw_key(key)?);
    }
    Some(transcript)
}

/// Whether `key` reads as a key: what a host checks of one it is about to
/// file a client under.
pub fn is_key(key: &str) -> bool {
    raw_key(key).is_some()
}

fn raw_key(key: &str) -> Option<[u8; KEY_LEN]> {
    STANDARD.decode(key).ok()?.try_into().ok()
}

fn public_key(key: &str) -> Option<PublicKey> {
    raw_key(key).map(PublicKey::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Session {
        secret: SecretKey,
    }

    impl Session {
        fn new() -> Self {
            Self {
                secret: SecretKey::generate(&mut rand::rngs::OsRng),
            }
        }
        fn public_key(&self) -> String {
            STANDARD.encode(self.secret.public_key().as_bytes())
        }
    }

    #[test]
    fn a_proof_holds_for_its_own_session_and_identity() {
        let (identity, client, host) = (Identity::generate(), Session::new(), Session::new());
        let proof = identity
            .prove(&client.public_key(), &host.public_key())
            .unwrap();
        assert!(holds(
            &host.secret,
            &client.public_key(),
            &identity.public_key(),
            &proof
        ));
    }

    #[test]
    fn a_proof_made_for_one_host_does_not_hold_at_another() {
        let (identity, client) = (Identity::generate(), Session::new());
        let (rogue, app) = (Session::new(), Session::new());
        let proof = identity
            .prove(&client.public_key(), &rogue.public_key())
            .unwrap();
        assert!(!holds(
            &app.secret,
            &client.public_key(),
            &identity.public_key(),
            &proof
        ));
    }

    // A relay that shows the client the app's session key.
    #[test]
    fn a_proof_does_not_hold_for_another_clients_session() {
        let (identity, client, relay, app) = (
            Identity::generate(),
            Session::new(),
            Session::new(),
            Session::new(),
        );
        let proof = identity
            .prove(&client.public_key(), &app.public_key())
            .unwrap();
        assert!(!holds(
            &app.secret,
            &relay.public_key(),
            &identity.public_key(),
            &proof
        ));
    }

    #[test]
    fn a_proof_does_not_hold_for_another_identity() {
        let (identity, other, client, host) = (
            Identity::generate(),
            Identity::generate(),
            Session::new(),
            Session::new(),
        );
        let proof = other
            .prove(&client.public_key(), &host.public_key())
            .unwrap();
        assert!(!holds(
            &host.secret,
            &client.public_key(),
            &identity.public_key(),
            &proof
        ));
    }

    #[test]
    fn what_is_not_a_proof_does_not_hold() {
        let (identity, client, host) = (Identity::generate(), Session::new(), Session::new());
        let proof = identity
            .prove(&client.public_key(), &host.public_key())
            .unwrap();
        let mut cut = STANDARD.decode(&proof).unwrap();
        cut.pop();
        for not_a_proof in [
            String::new(),
            "not base64".to_string(),
            identity.public_key(),
            STANDARD.encode(cut),
        ] {
            assert!(!holds(
                &host.secret,
                &client.public_key(),
                &identity.public_key(),
                &not_a_proof
            ));
        }
        assert!(!holds(&host.secret, &client.public_key(), "id-key", &proof));
        assert!(identity.prove("session", &host.public_key()).is_none());
    }

    #[test]
    fn an_identity_is_read_back_from_its_secret() {
        let identity = Identity::generate();
        let again = Identity::from_secret(&identity.secret()).unwrap();
        assert_eq!(again.public_key(), identity.public_key());
        assert!(Identity::from_secret("short").is_none());
        assert!(Identity::from_secret(&STANDARD.encode([7u8; 31])).is_none());
    }

    #[test]
    fn a_legacy_proof_holds_for_its_key_session_and_identity_alone() {
        let (identity, client, host) = (Identity::generate(), Session::new(), Session::new());
        let (c, h, id) = (
            client.public_key(),
            host.public_key(),
            identity.public_key(),
        );
        let proof = legacy_proof("old-key", &c, &h, &id).unwrap();
        assert!(legacy_holds("old-key", &c, &h, &id, &proof));
        assert!(!legacy_holds("another-key", &c, &h, &id, &proof));
        let other = Session::new().public_key();
        assert!(!legacy_holds("old-key", &other, &h, &id, &proof));
        assert!(!legacy_holds("old-key", &c, &other, &id, &proof));
        assert!(!legacy_holds("old-key", &c, &h, &other, &proof));
        assert!(!legacy_holds("old-key", &c, &h, &id, "old-key"));
        assert!(!legacy_holds("", &c, &h, &id, &proof));
        assert!(legacy_proof("", &c, &h, &id).is_none());
    }
}
