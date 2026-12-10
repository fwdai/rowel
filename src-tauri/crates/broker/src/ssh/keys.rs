//! The open lockbox's `ssh` items as the agent offers them: an Ed25519 or
//! ECDSA key in OpenSSH's form, opened with the item's passphrase when it
//! has one. An RSA key is not offered — RSA is not in the build — nor is a
//! key the passphrase does not open, nor one that does not read.
//!
//! What is sealed is copied out under the session lock and nothing more: a
//! key is read, and opened with its passphrase (a deliberately slow KDF),
//! with the lock let go.

use rowel_core::crypto::PayloadCipher;
use rowel_core::store::{SqliteStore, VaultStore};
use ssh_key::private::KeypairData;
use ssh_key::PrivateKey;
use zeroize::Zeroizing;

/// An `ssh` item's key and passphrase as they were sealed.
pub struct Sealed {
    pub item_id: String,
    pub title: String,
    private_key: Zeroizing<String>,
    passphrase: Option<Zeroizing<String>>,
}

/// An `ssh` item's key, opened: what the agent offers and signs with.
pub struct Opened {
    pub item_id: String,
    pub title: String,
    pub key: PrivateKey,
}

/// Every `ssh` item of the open lockbox, as it was sealed. An item that does
/// not open is passed over.
pub fn sealed_in(store: &SqliteStore, cipher: &PayloadCipher) -> Vec<Sealed> {
    let metas = match store.list() {
        Ok(metas) => metas,
        Err(e) => {
            log::warn!("ssh agent: could not list the vault: {e}");
            return Vec::new();
        }
    };
    metas
        .iter()
        .filter(|meta| meta.kind == "ssh")
        .filter_map(|meta| {
            let record = store.get(&meta.id).ok()??;
            let entry = cipher.unseal(&record.id, &record.payload).ok()?;
            Some(Sealed {
                item_id: entry.id.clone(),
                title: entry.title.clone(),
                private_key: Zeroizing::new(entry.private_key.clone().unwrap_or_default()),
                passphrase: entry
                    .passphrase
                    .clone()
                    .filter(|passphrase| !passphrase.is_empty())
                    .map(Zeroizing::new),
            })
        })
        .collect()
}

impl Sealed {
    /// The key, when the agent offers it: it reads as an OpenSSH key, opens
    /// with the item's passphrase if it is encrypted, and is Ed25519 or
    /// ECDSA.
    pub fn open(self) -> Option<Opened> {
        let key = PrivateKey::from_openssh(self.private_key.trim()).ok()?;
        let key = match (key.is_encrypted(), &self.passphrase) {
            (false, _) => key,
            (true, Some(passphrase)) => key.decrypt(passphrase.as_bytes()).ok()?,
            (true, None) => return None,
        };
        matches!(
            key.key_data(),
            KeypairData::Ed25519(_) | KeypairData::Ecdsa(_)
        )
        .then(|| Opened {
            item_id: self.item_id,
            title: self.title,
            key,
        })
    }

    /// The key's public blob, read without opening it: OpenSSH keeps a
    /// key's public half in the clear.
    pub fn public_blob(&self) -> Option<Vec<u8>> {
        let key = PrivateKey::from_openssh(self.private_key.trim()).ok()?;
        key.public_key().to_bytes().ok()
    }
}

impl Opened {
    pub fn public_blob(&self) -> Option<Vec<u8>> {
        self.key.public_key().to_bytes().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::fixtures::{ed25519, encrypted, openssh, OPENSSH_P384, OPENSSH_RSA};
    use signature::{Signer, Verifier};

    fn sealed(private_key: &str, passphrase: Option<&str>) -> Sealed {
        Sealed {
            item_id: "k".into(),
            title: "Key".into(),
            private_key: Zeroizing::new(private_key.into()),
            passphrase: passphrase.map(|p| Zeroizing::new(p.into())),
        }
    }

    // An Ed25519 key is offered as it is, an encrypted one when the item's
    // passphrase opens it, and an RSA key, a key the passphrase does not
    // open and text that is no key are not offered at all.
    #[test]
    fn what_the_agent_offers() {
        let key = ed25519(1, "");
        let locked = encrypted(&key, "hunter2");
        assert!(sealed(&openssh(&key), None).open().is_some());
        assert!(sealed(&locked, Some("hunter2")).open().is_some());
        assert!(sealed(&locked, Some("wrong")).open().is_none());
        assert!(sealed(&locked, None).open().is_none());
        assert!(sealed(OPENSSH_RSA, None).open().is_none());
        assert!(sealed("not a key", None).open().is_none());
    }

    // An ECDSA key is offered and signs, as ssh verifies a signature.
    #[test]
    fn an_ecdsa_key_signs() {
        let opened = sealed(OPENSSH_P384, None).open().unwrap();
        let signature = Signer::try_sign(&opened.key, b"data").unwrap();
        assert!(Verifier::verify(opened.key.public_key(), b"data", &signature).is_ok());
    }

    // The public half of an encrypted key reads without its passphrase, and
    // is the same key the passphrase opens.
    #[test]
    fn the_public_blob_needs_no_passphrase() {
        let locked = encrypted(&ed25519(1, ""), "hunter2");
        let blob = sealed(&locked, None).public_blob().unwrap();
        let opened = sealed(&locked, Some("hunter2")).open().unwrap();
        assert_eq!(opened.public_blob().unwrap(), blob);
    }
}
