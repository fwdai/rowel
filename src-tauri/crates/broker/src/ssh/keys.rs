//! The open lockbox's `ssh` items as the agent offers them: an Ed25519 or
//! ECDSA key in OpenSSH's form, opened with the item's passphrase when it
//! has one. An RSA key is not offered — RSA is not in the build — nor is a
//! key the passphrase does not open, nor one that does not read.
//!
//! What is sealed is copied out under the session lock and nothing more: a
//! key is read, and opened with its passphrase (a deliberately slow KDF),
//! with the lock let go.

use rowel_core::crypto::PayloadCipher;
use rowel_core::models::Entry;
use rowel_core::store::{SqliteStore, VaultStore};
use ssh_key::public::KeyData;
use ssh_key::PrivateKey;
use zeroize::Zeroizing;

/// An `ssh` item's key and passphrase as they were sealed.
pub struct Sealed {
    pub item_id: String,
    pub title: String,
    private_key: Zeroizing<String>,
    passphrase: Option<Zeroizing<String>>,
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
        .filter_map(|meta| sealed_item(store, cipher, &meta.id))
        .collect()
}

/// The `ssh` item `id` as it is sealed now, or `None` when it is gone, is no
/// longer an `ssh` item, or does not open.
pub fn sealed_item(store: &SqliteStore, cipher: &PayloadCipher, id: &str) -> Option<Sealed> {
    let record = store.get(id).ok()??;
    let entry = cipher.unseal(&record.id, &record.payload).ok()?;
    (entry.kind == "ssh").then(|| Sealed::of(&entry))
}

impl Sealed {
    fn of(entry: &Entry) -> Self {
        Self {
            item_id: entry.id.clone(),
            title: entry.title.clone(),
            private_key: Zeroizing::new(entry.private_key.clone().unwrap_or_default()),
            passphrase: entry
                .passphrase
                .clone()
                .filter(|passphrase| !passphrase.is_empty())
                .map(Zeroizing::new),
        }
    }

    /// The key's public blob when the agent offers the key, read without
    /// opening it — OpenSSH keeps a key's public half in the clear, so
    /// listing the keys costs no passphrase's key derivation: it reads as an
    /// OpenSSH key, is Ed25519 or ECDSA, and, if it is encrypted, its item
    /// keeps a passphrase to try. Whether that passphrase opens it is found
    /// out when it signs ([`Sealed::open`]).
    pub fn offered(&self) -> Option<Vec<u8>> {
        let key = PrivateKey::from_openssh(self.private_key.trim()).ok()?;
        if key.is_encrypted() && self.passphrase.is_none() {
            return None;
        }
        match key.public_key().key_data() {
            KeyData::Ed25519(_) | KeyData::Ecdsa(_) => key.public_key().to_bytes().ok(),
            _ => None,
        }
    }

    /// Whether `other` is this very key as it is sealed: the same text, under
    /// the same passphrase. What a key opened from one read of an item is
    /// held to before it signs for a later one.
    pub fn is(&self, other: &Sealed) -> bool {
        self.private_key == other.private_key && self.passphrase == other.passphrase
    }

    /// The key itself, to sign with: opened with the item's passphrase if it
    /// is encrypted, which derives a key from the passphrase and is slow by
    /// design — so never under a lock anything else waits on. `None` for a
    /// key the agent does not offer, and for a passphrase that does not open
    /// it.
    pub fn open(&self) -> Option<PrivateKey> {
        self.offered()?;
        let key = PrivateKey::from_openssh(self.private_key.trim()).ok()?;
        match (key.is_encrypted(), &self.passphrase) {
            (false, _) => Some(key),
            (true, Some(passphrase)) => key.decrypt(passphrase.as_bytes()).ok(),
            (true, None) => None,
        }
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

    // Offered without being opened: an encrypted key is, whenever its item
    // keeps a passphrase, right or wrong; only signing finds out which.
    #[test]
    fn what_the_agent_offers_and_what_it_opens() {
        let key = ed25519(1, "");
        let locked = encrypted(&key, "hunter2");
        let blob = key.public_key().to_bytes().unwrap();
        assert_eq!(sealed(&openssh(&key), None).offered(), Some(blob.clone()));
        assert_eq!(
            sealed(&locked, Some("hunter2")).offered(),
            Some(blob.clone())
        );
        assert_eq!(sealed(&locked, Some("wrong")).offered(), Some(blob));
        assert!(sealed(&locked, None).offered().is_none());
        assert!(sealed(OPENSSH_RSA, None).offered().is_none());
        assert!(sealed("not a key", None).offered().is_none());

        assert!(sealed(&openssh(&key), None).open().is_some());
        assert!(sealed(&locked, Some("hunter2")).open().is_some());
        assert!(sealed(&locked, Some("wrong")).open().is_none());
        assert!(sealed(&locked, None).open().is_none());
        assert!(sealed(OPENSSH_RSA, None).open().is_none());
    }

    #[test]
    fn an_ecdsa_key_signs() {
        let opened = sealed(OPENSSH_P384, None).open().unwrap();
        let signature = Signer::try_sign(&opened, b"data").unwrap();
        assert!(Verifier::verify(opened.public_key(), b"data", &signature).is_ok());
    }
}
