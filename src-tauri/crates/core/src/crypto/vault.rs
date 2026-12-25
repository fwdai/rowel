//! Session key material and the per-entry payload cipher.
//!
//! A vault is keyed one of two ways, resolved at unlock by the presence of the
//! KDF sidecar (`vault.kdf.json`):
//!
//! - [`VaultKey::Argon2`] — the current scheme. The master password is fed
//!   **directly** to Argon2id (no `hash_secret` pre-hash); the 32-byte output is
//!   HKDF-split into a SQLCipher key, a payload key and an attachment key.
//!   Payloads are sealed with AES-256-GCM under the payload key
//!   ([`PayloadCipher::Aead`]) — one AEAD per entry, no per-payload KDF — and
//!   attached files under the attachment key ([`AttachmentCipher`]).
//! - [`VaultKey::Legacy`] — the scheme of interim/dev DBs created before the
//!   Argon2id wiring, which have no sidecar: the old deterministic SQLCipher key
//!   and the per-field PBKDF2 [`Cryptor`] payload format. No released build
//!   wrote one, and a password unlock without a sidecar is refused
//!   ([`Error::KeyFileMissing`]). They take no attachments.

use base64::{engine::general_purpose::STANDARD, Engine};
use zeroize::Zeroizing;

use super::{
    hash_secret, hkdf_subkey, scrubbed_json, seal_aead, sqlcipher_key, unseal_aead, Cryptor,
    KEY_LEN,
};
use crate::error::{Error, Result};
use crate::models::Entry;

// HKDF `info` labels — one master key, independent subkeys.
const INFO_SQLCIPHER: &[u8] = b"sqlcipher-db-key";
const INFO_PAYLOAD: &[u8] = b"payload-aead-key";
const INFO_ATTACHMENT: &[u8] = b"attachment-aead-key";
// The gdrive/sync token blob is encrypted with a legacy `Cryptor`; give it a
// stable, install-specific secret derived from the master so the (disabled) sync
// path keeps a self-consistent cipher without holding the password.
const INFO_LEGACY_CRYPTOR: &[u8] = b"legacy-cryptor-secret";
// Seals the "deleted everywhere" marker a sync account holds in place of a
// vault's pack, so only a holder of this vault's key can write one.
const INFO_DELETE_MARKER: &[u8] = b"sync-delete-marker-key";
// Seals the list of key epochs this vault was re-keyed away from, kept on the
// device so a sync pack sealed under one of them still opens.
const INFO_RETIRED_KEYS: &[u8] = b"retired-keys-key";
// Proves to a device on the local network that this device holds this vault's
// key, in a proof bound to one connection (the app's `nearby::trust`).
const INFO_NEARBY_PROOF: &[u8] = b"nearby-proof-key";
// Tags this vault in a local network advertisement so that only its holders
// recognise it.
const INFO_NEARBY_DISCOVERY: &[u8] = b"nearby-discovery-key";
// Seals what only a holder of this vault's key may write into its recovery
// slot (`super::recovery`): the slot's code and when it was made.
const INFO_RECOVERY: &[u8] = b"recovery-slot-key";

/// The active vault key. Held by the session; scrubbed on drop.
pub enum VaultKey {
    /// Argon2id master key (32 bytes of KDF output).
    Argon2 { master: Zeroizing<Vec<u8>> },
    /// Legacy `hash_secret(password)` string bytes (sidecar-less DBs only).
    Legacy { secret: Zeroizing<Vec<u8>> },
}

impl VaultKey {
    /// Build the legacy key material for a password (the deterministic pre-Argon2
    /// scheme).
    pub fn legacy_from_password(password: &str) -> Self {
        Self::Legacy {
            secret: Zeroizing::new(hash_secret(password).into_bytes()),
        }
    }

    /// The 32-byte SQLCipher key for this vault. Zeroized when the caller drops
    /// it, so a derived copy of the key never outlives its use.
    pub fn sqlcipher_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(match self {
            Self::Argon2 { master } => hkdf_subkey(master, INFO_SQLCIPHER),
            Self::Legacy { secret } => sqlcipher_key(secret_str(secret)),
        })
    }

    /// The cipher that seals/unseals per-entry payloads for this vault.
    pub fn payload_cipher(&self) -> PayloadCipher {
        match self {
            Self::Argon2 { master } => {
                PayloadCipher::Aead(Zeroizing::new(hkdf_subkey(master, INFO_PAYLOAD)))
            }
            Self::Legacy { secret } => PayloadCipher::Legacy(Cryptor::new(secret_str(secret))),
        }
    }

    /// The cipher that seals attached files, or `None` for a legacy-keyed
    /// vault: those still open, but get no new storage scheme of their own —
    /// attaching a file there is refused rather than sealed some second way.
    pub fn attachment_cipher(&self) -> Option<AttachmentCipher> {
        match self {
            Self::Argon2 { master } => Some(AttachmentCipher(Zeroizing::new(hkdf_subkey(
                master,
                INFO_ATTACHMENT,
            )))),
            Self::Legacy { .. } => None,
        }
    }

    /// A legacy `Cryptor` for the gdrive/sync token blob (sync only).
    pub fn cryptor(&self) -> Cryptor {
        match self {
            Self::Argon2 { master } => {
                let subkey = Zeroizing::new(hkdf_subkey(master, INFO_LEGACY_CRYPTOR));
                Cryptor::new(&Zeroizing::new(STANDARD.encode(subkey.as_slice())))
            }
            Self::Legacy { secret } => Cryptor::new(secret_str(secret)),
        }
    }

    /// The AES-256-GCM key that seals and opens this vault's sync deletion
    /// marker. A subkey like the others, so a marker that opens proves its
    /// writer held this vault's key — which every device syncing the vault
    /// does, since they all open the same pack — and reveals nothing else.
    /// Derived from the legacy secret the same way for a legacy-keyed vault.
    pub fn delete_marker_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(hkdf_subkey(self.biometric_material(), INFO_DELETE_MARKER))
    }

    /// The AES-256-GCM key that seals this vault's list of retired key epochs
    /// (the app's `vault.retired.sealed`). A subkey of the *current* key, so
    /// the list is readable only by someone who already holds it: keeping the
    /// old keys does not weaken a rotation.
    pub fn retired_keys_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(hkdf_subkey(self.biometric_material(), INFO_RETIRED_KEYS))
    }

    /// The HMAC key a device proves it holds this vault's key with, to another
    /// device on the local network. A subkey like the delete marker's: every
    /// device that holds the vault derives the same one, and a proof under it
    /// reveals nothing about the key it came from.
    pub fn nearby_proof_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(hkdf_subkey(self.biometric_material(), INFO_NEARBY_PROOF))
    }

    /// The HMAC key that tags this vault in a local network advertisement, so
    /// a device holding the vault recognises it there and nobody else can.
    pub fn nearby_discovery_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(hkdf_subkey(
            self.biometric_material(),
            INFO_NEARBY_DISCOVERY,
        ))
    }

    /// The AES-256-GCM key of this vault's recovery slot (`super::recovery`):
    /// a slot that opens under it was written by a holder of this vault's key.
    /// `None` for a legacy-keyed vault, which has no slot: its key is not a
    /// master a slot could carry.
    pub fn recovery_key(&self) -> Option<Zeroizing<[u8; KEY_LEN]>> {
        match self {
            Self::Argon2 { master } => Some(Zeroizing::new(hkdf_subkey(master, INFO_RECOVERY))),
            Self::Legacy { .. } => None,
        }
    }

    /// The opaque bytes to persist in the OS secure store for biometric unlock,
    /// or to seal under the app key for another workspace (`crate::appkey`):
    /// the Argon2id master, or the legacy secret. Interpreted back by sidecar
    /// presence when they are used again ([`VaultKey::from_material`]).
    pub fn biometric_material(&self) -> &[u8] {
        match self {
            Self::Argon2 { master } => master,
            Self::Legacy { secret } => secret,
        }
    }

    /// The inverse of [`VaultKey::biometric_material`]: stored bytes read back
    /// as the key of a vault with a KDF sidecar (an Argon2id master) or without
    /// one (the legacy secret).
    pub fn from_material(material: Zeroizing<Vec<u8>>, has_sidecar: bool) -> Self {
        if has_sidecar {
            Self::Argon2 { master: material }
        } else {
            Self::Legacy { secret: material }
        }
    }
}

// The legacy secret is always UTF-8 (base64); fall back to empty on the
// impossible non-UTF-8 case rather than panic. Borrowed from the zeroizing
// storage rather than copied, so no un-scrubbed copy of the secret is made.
fn secret_str(secret: &[u8]) -> &str {
    std::str::from_utf8(secret).unwrap_or("")
}

/// Seals and unseals a single entry's payload. The stored payload is opaque
/// bytes; only this type knows the format.
///
/// A payload is bound to the row it is stored in. Every row's metadata is in
/// plaintext columns, so anyone holding the SQLCipher key could otherwise move
/// the sealed payload of one entry under another's title and host — a
/// `bank.com` row that unseals to the attacker's own credentials, say. Two
/// things stop that here, one for each generation of payload:
///
/// - Payloads sealed by this build carry the entry id as AEAD associated data,
///   so the tag itself fails under any other row.
/// - Every payload, whichever build sealed it, is checked after unsealing:
///   the id inside the (authenticated) plaintext has to be the row's id. This
///   is what protects rows sealed before the AAD existed, and it is why those
///   rows can still be read at all — [`PayloadCipher::unseal`] falls back to
///   the empty AAD they were sealed with, and the id check is what makes that
///   fallback safe rather than a way around the binding.
pub enum PayloadCipher {
    /// AES-256-GCM over the plaintext entry JSON, keyed by the payload subkey.
    Aead(Zeroizing<[u8; KEY_LEN]>),
    /// Legacy double layer: per-field `obscure` then whole-entry `encrypt_data`.
    Legacy(Cryptor),
}

impl PayloadCipher {
    /// Seal a plaintext entry into its stored payload bytes, bound to `entry.id`
    /// (which `migrate::build_record` makes the row's id).
    pub fn seal(&self, entry: &Entry) -> Result<Vec<u8>> {
        match self {
            Self::Aead(key) => seal_aead(&**key, entry.id.as_bytes(), &scrubbed_json(entry)?),
            Self::Legacy(c) => Ok(c.encrypt_data(&c.obscure(entry)?)?.into_bytes()),
        }
    }

    /// Unseal the payload stored on the row `id` back into a plaintext entry.
    /// Fails if the payload was not sealed for that row.
    pub fn unseal(&self, id: &str, payload: &[u8]) -> Result<Entry> {
        let entry: Entry = match self {
            Self::Aead(key) => {
                let plain = Zeroizing::new(match unseal_aead(&**key, id.as_bytes(), payload) {
                    Ok(plain) => plain,
                    // Sealed before payloads carried their row id. The id check
                    // below is what this fallback rests on.
                    Err(_) => unseal_aead(&**key, &[], payload)?,
                });
                serde_json::from_slice(&plain)?
            }
            Self::Legacy(c) => {
                let blob =
                    std::str::from_utf8(payload).map_err(|e| Error::Crypto(e.to_string()))?;
                let obscured: Entry = c.decrypt_data(blob)?;
                c.expose(&obscured)?
            }
        };
        if entry.id != id {
            return Err(Error::Crypto("payload belongs to another entry".into()));
        }
        Ok(entry)
    }
}

/// Seals and unseals the files attached to entries: AES-256-GCM under a subkey
/// of its own, so a file key and a payload key never coincide, with the
/// attachment's id as associated data. The id is what binds a blob to its row,
/// as [`PayloadCipher`] binds a payload: a blob moved under another row's name
/// and entry fails its tag there. There is no id inside the plaintext to check
/// instead — it is the file's own bytes — so the AAD is the whole binding, and
/// there is no AAD-less generation to fall back to.
pub struct AttachmentCipher(Zeroizing<[u8; KEY_LEN]>);

impl AttachmentCipher {
    pub fn seal(&self, id: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        seal_aead(&*self.0, id.as_bytes(), bytes)
    }

    /// The file stored on row `id`, scrubbed when the caller drops it.
    pub fn unseal(&self, id: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        unseal_aead(&*self.0, id.as_bytes(), blob).map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> Entry {
        serde_json::from_value(serde_json::json!({
            "id": "1", "type": "login", "title": "Site",
            "website": "https://ex.com/login", "username": "alice",
            "password": "s3cret", "otp": "SEED", "tags": ["work"]
        }))
        .unwrap()
    }

    fn argon2_key() -> VaultKey {
        VaultKey::Argon2 {
            master: Zeroizing::new(vec![7u8; KEY_LEN]),
        }
    }

    #[test]
    fn argon2_split_keys_are_distinct() {
        let k = argon2_key();
        let sql = k.sqlcipher_key();
        let PayloadCipher::Aead(payload) = k.payload_cipher() else {
            panic!("argon2 vault must use the AEAD payload cipher");
        };
        assert_ne!(*sql, *payload, "sqlcipher and payload subkeys must differ");
    }

    // The marker key is a subkey of its own: neither the database key nor the
    // payload key, and the same on every device that holds the vault's key.
    #[test]
    fn the_delete_marker_key_is_its_own_and_deterministic() {
        let k = argon2_key();
        let marker = k.delete_marker_key();
        let PayloadCipher::Aead(payload) = k.payload_cipher() else {
            panic!("argon2 vault must use the AEAD payload cipher");
        };
        assert_ne!(*marker, *k.sqlcipher_key());
        assert_ne!(*marker, *payload);
        assert_eq!(*marker, *argon2_key().delete_marker_key());

        let legacy = VaultKey::legacy_from_password("pw");
        assert_ne!(*legacy.delete_marker_key(), *legacy.sqlcipher_key());
        assert_ne!(*legacy.delete_marker_key(), *marker);
    }

    #[test]
    fn the_retired_keys_key_is_its_own_and_deterministic() {
        let k = argon2_key();
        let retired = k.retired_keys_key();
        assert_ne!(*retired, *k.sqlcipher_key());
        assert_ne!(*retired, *k.delete_marker_key());
        assert_eq!(*retired, *argon2_key().retired_keys_key());
    }

    // The two nearby subkeys: neither each other nor any key already in use,
    // the same on every device that holds the vault's key, and distinct for a
    // legacy-keyed vault too.
    #[test]
    fn the_nearby_keys_are_their_own_and_deterministic() {
        let k = argon2_key();
        let proof = k.nearby_proof_key();
        let discovery = k.nearby_discovery_key();
        assert_ne!(*proof, *discovery);
        for other in [
            k.sqlcipher_key(),
            k.delete_marker_key(),
            k.retired_keys_key(),
        ] {
            assert_ne!(*proof, *other);
            assert_ne!(*discovery, *other);
        }
        assert_eq!(*proof, *argon2_key().nearby_proof_key());
        assert_eq!(*discovery, *argon2_key().nearby_discovery_key());

        let legacy = VaultKey::legacy_from_password("pw");
        assert_ne!(*legacy.nearby_proof_key(), *legacy.nearby_discovery_key());
        assert_ne!(*legacy.nearby_proof_key(), *proof);
    }

    // The recovery key is a subkey of its own, and a legacy-keyed vault has
    // none, since it has no slot.
    #[test]
    fn the_recovery_key_is_its_own_and_argon2_only() {
        let k = argon2_key();
        let recovery = k.recovery_key().unwrap();
        for other in [
            k.sqlcipher_key(),
            k.delete_marker_key(),
            k.retired_keys_key(),
            k.nearby_proof_key(),
            k.nearby_discovery_key(),
        ] {
            assert_ne!(*recovery, *other);
        }
        assert_eq!(*recovery, *argon2_key().recovery_key().unwrap());
        assert!(VaultKey::legacy_from_password("pw")
            .recovery_key()
            .is_none());
    }

    #[test]
    fn aead_payload_round_trips_under_payload_key() {
        let cipher = argon2_key().payload_cipher();
        let sealed = cipher.seal(&entry()).unwrap();
        // The plaintext secret never appears in the sealed bytes.
        assert!(!sealed.windows(6).any(|w| w == b"s3cret"));
        let back = cipher.unseal("1", &sealed).unwrap();
        assert_eq!(back.password.as_deref(), Some("s3cret"));
        assert_eq!(back.otp.as_deref(), Some("SEED"));
        assert_eq!(back.username.as_deref(), Some("alice"));
    }

    // The swap an attacker holding only the SQLCipher key could make: the
    // sealed payload of one row moved under another row's plaintext metadata.
    #[test]
    fn a_payload_does_not_unseal_under_another_rows_id() {
        let cipher = argon2_key().payload_cipher();
        let sealed = cipher.seal(&entry()).unwrap();
        assert!(cipher.unseal("2", &sealed).is_err());

        let legacy = VaultKey::legacy_from_password("pw").payload_cipher();
        let sealed = legacy.seal(&entry()).unwrap();
        assert!(legacy.unseal("2", &sealed).is_err());
    }

    // Rows sealed before payloads carried their id (empty AAD) still open on
    // their own row, and still refuse to open on any other.
    #[test]
    fn a_payload_sealed_without_aad_still_binds_to_its_row() {
        let key = argon2_key();
        let PayloadCipher::Aead(payload_key) = key.payload_cipher() else {
            panic!("argon2 vault must use the AEAD payload cipher");
        };
        let sealed = seal_aead(&*payload_key, &[], &serde_json::to_vec(&entry()).unwrap()).unwrap();

        let cipher = key.payload_cipher();
        assert_eq!(cipher.unseal("1", &sealed).unwrap().id, "1");
        assert!(cipher.unseal("2", &sealed).is_err());
    }

    #[test]
    fn an_attachment_round_trips_and_its_key_is_its_own() {
        let key = argon2_key();
        let cipher = key.attachment_cipher().unwrap();
        let sealed = cipher.seal("a1", b"%PDF-1.7 secret").unwrap();
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        assert_eq!(&**cipher.unseal("a1", &sealed).unwrap(), b"%PDF-1.7 secret");

        let PayloadCipher::Aead(payload) = key.payload_cipher() else {
            panic!("argon2 vault must use the AEAD payload cipher");
        };
        assert_ne!(*cipher.0, *payload, "file and payload subkeys must differ");
        assert!(unseal_aead(&*payload, b"a1", &sealed).is_err());
    }

    // The swap the AAD exists for: a blob moved under another attachment row.
    #[test]
    fn an_attachment_does_not_unseal_under_another_rows_id() {
        let cipher = argon2_key().attachment_cipher().unwrap();
        let sealed = cipher.seal("a1", b"file").unwrap();
        assert!(cipher.unseal("a2", &sealed).is_err());
    }

    #[test]
    fn a_legacy_vault_has_no_attachment_cipher() {
        assert!(VaultKey::legacy_from_password("pw")
            .attachment_cipher()
            .is_none());
    }

    #[test]
    fn aead_reseal_uses_a_fresh_nonce() {
        let cipher = argon2_key().payload_cipher();
        assert_ne!(
            cipher.seal(&entry()).unwrap(),
            cipher.seal(&entry()).unwrap(),
            "each seal must use a fresh random nonce"
        );
    }

    #[test]
    fn wrong_payload_key_fails_to_unseal() {
        let sealed = argon2_key().payload_cipher().seal(&entry()).unwrap();
        let other = VaultKey::Argon2 {
            master: Zeroizing::new(vec![9u8; KEY_LEN]),
        };
        assert!(other.payload_cipher().unseal("1", &sealed).is_err());
    }

    // The buffer an item is sealed from holds the bytes `serde_json::to_vec`
    // writes, at its full length from the start.
    #[test]
    fn an_item_is_serialized_once_at_its_full_length() {
        let entry = entry_with_passkey();
        let json = scrubbed_json(&entry).unwrap();
        assert_eq!(*json, serde_json::to_vec(&entry).unwrap());
        assert_eq!(json.capacity(), json.len());
    }

    // Sealed by the build before items scrubbed themselves, under the key of
    // `argon2_key`: it still opens, and serializes to the bytes it held.
    #[test]
    fn a_payload_an_earlier_build_sealed_still_opens_and_round_trips() {
        const SEALED: &str =
            "7a362168581afdc9f4674c27df432d4ef8289310d2a5301ebc0c476d9c052a810ce3b4303f266c13\
             520c927ccd793e2082da44774a59d0dcf41c1695c207b74c4fece27938cdeb29b607da6c7efbc9b0\
             f8a00911862aba6dfcc4772614b12ef3cc00e76499975e7c6e5d9ce9988593afe6d39faa18aa40be\
             a9273d1439ff0750f953dde828782b9ded48a0264a7812213a1b1f0ec153c47d6c6162adb3b87ea2\
             857c4f353cf6a440fde0a879d65facd9923adc70abf3248e59471e79fd97c77485983ee31a70081e\
             8fe731b726a21070436686a369d3234f5696998cd220796cf932cb03359dc4bd779e555708293370\
             c667dd9b011f132e176f303caba6d4b8ef1aaa72e4828cd348751eb6b119cb0325dc8e886baf8d2c\
             d62d84c30737e50d6b339477196234f0e13f882651f422ae8993a80b3b02959aeea547918a9b6ee9\
             fa9d9bdd5603b27cea667a17515c4d627174ae047d6a8198ad166076fa2be45c71fb241a85277aad\
             cf9148ea43ed04a96a8aefea2a6a4c6d847275e651f039ab653eeb1dba288838678ea7f18fc55893\
             409947bf576db0c02362e518695229b3341206d81eacd896212d5aa1242ed62ccc5286758c05b8bb\
             b7a34c272323ea1ca22679783c40c9145668ab17d2a8706b10c139832708488d4b768c545939d06d\
             e1a4d650a87483b2c3061da09951dea7df113f4b9240d5be403c36cd79ac38cc0a697af82b233604\
             f6ba40707768baa788a68e27bb47f84c966963188df574c1bc576e991610b3c2abcb2efc5f0db4eb\
             b6bc230c1a5d65aded7b25be9a3cc5f496eac8eba69ba7da6a45f0eddf93a388e7c123e64269a982\
             3b4489e7626147049713b3b54ac1a6879c08f9319bd4ec8c86c3403d575391178f26144c1490fa97\
             ffb1b3291d0c37c3211f686d4dbd0017bab98ec91f6c86d119cd2923664ff9bd261062a7a70402f3\
             1914cbb8bfa462f7324e5c95fb";
        const JSON: &str = r#"{"id":"1","type":"login","title":"Site","username":"alice","password":"s3\"cret\u0007é","website":"https://a.test","websites":[{"url":"https://a.test","match":"site","since":1},{"url":"https://b.test","match":"exact"}],"otp":"SEED","note":"line\nline","tags":["work"],"passkeys":[{"credentialId":"Y3JlZDE","rpId":"a.test","userHandle":"dWgx","userName":"alice","userDisplayName":"Alice","privateKey":"cHJpdmF0ZUtleQ","counter":3}],"extra":[{"label":"PIN","value":"1234","secret":true,"hint":"h"},{"label":"L","value":"v"}],"createdAt":"2026-01-01T00:00:00.000Z","passwordHistory":[{"password":"old","replacedAt":"2026-02-01T00:00:00.000Z"}],"risk":{"score":3}}"#;
        let cipher = argon2_key().payload_cipher();

        let entry = cipher.unseal("1", &hex::decode(SEALED).unwrap()).unwrap();
        assert_eq!(serde_json::to_string(&entry).unwrap(), JSON);
        let again = cipher.unseal("1", &cipher.seal(&entry).unwrap()).unwrap();
        assert_eq!(serde_json::to_string(&again).unwrap(), JSON);
    }

    // What a newer build wrote into a payload is kept by every edit made in
    // Rust alone — unseal, change a field, seal, under this key or another
    // lockbox's — at the top level and inside a field and a website alike.
    #[test]
    fn unknown_payload_keys_survive_an_unseal_and_a_seal() {
        let written: Entry = serde_json::from_value(serde_json::json!({
            "id": "1", "type": "login", "title": "Site", "password": "pw",
            "website": "https://a.test",
            "websites": [{"url": "https://a.test", "match": "site", "since": 1}],
            "extra": [{"label": "L", "value": "v", "hint": "h"}],
            "recoveryCodes": ["a", "b"], "risk": {"score": 3}
        }))
        .unwrap();
        let from = argon2_key().payload_cipher();
        let to = VaultKey::Argon2 {
            master: Zeroizing::new(vec![9u8; KEY_LEN]),
        }
        .payload_cipher();

        let mut edited = from.unseal("1", &from.seal(&written).unwrap()).unwrap();
        edited.otp = Some("SEED".into());
        let moved = to.unseal("1", &to.seal(&edited).unwrap()).unwrap();

        let out = serde_json::to_value(&moved).unwrap();
        assert_eq!(out["recoveryCodes"], serde_json::json!(["a", "b"]));
        assert_eq!(out["risk"], serde_json::json!({"score": 3}));
        assert_eq!(out["websites"][0]["since"], 1);
        assert_eq!(out["extra"][0]["hint"], "h");
        assert_eq!(out["otp"], "SEED");
    }

    #[test]
    fn legacy_payload_round_trips() {
        let cipher = VaultKey::legacy_from_password("pw").payload_cipher();
        let sealed = cipher.seal(&entry()).unwrap();
        let back = cipher.unseal("1", &sealed).unwrap();
        assert_eq!(back.password.as_deref(), Some("s3cret"));
    }

    fn entry_with_passkey() -> Entry {
        let mut entry = entry();
        entry.passkeys = Some(vec![crate::models::Passkey {
            credential_id: "Y3JlZDE".into(),
            rp_id: "ex.com".into(),
            rp_name: Some("Example".into()),
            user_handle: "dWgx".into(),
            user_name: "alice".into(),
            user_display_name: "Alice".into(),
            private_key: "cHJpdmF0ZUtleQ".into(),
            counter: 3,
            created_at: Some("2024-01-01T00:00:00Z".into()),
        }]);
        entry
    }

    // Both payload ciphers carry passkeys through untouched — the legacy one
    // obscures only the named secret fields, so this is the check that its
    // per-field pass does not drop the new list.
    #[test]
    fn aead_payload_round_trips_passkeys() {
        let cipher = argon2_key().payload_cipher();
        let sealed = cipher.seal(&entry_with_passkey()).unwrap();
        // The private key never appears in the sealed bytes.
        let secret = b"cHJpdmF0ZUtleQ";
        assert!(!sealed.windows(secret.len()).any(|w| w == secret));
        let back = cipher.unseal("1", &sealed).unwrap();
        assert_eq!(back.passkeys, entry_with_passkey().passkeys);
    }

    #[test]
    fn legacy_payload_round_trips_passkeys() {
        let cipher = VaultKey::legacy_from_password("pw").payload_cipher();
        let sealed = cipher.seal(&entry_with_passkey()).unwrap();
        let back = cipher.unseal("1", &sealed).unwrap();
        assert_eq!(back.passkeys, entry_with_passkey().passkeys);
    }

    // The `.swftx` path: `export_entry`'s obscure + the import path's expose,
    // under a second Cryptor, must leave passkeys byte-identical.
    #[test]
    fn legacy_obscure_expose_preserves_passkeys() {
        let out = Cryptor::new("backup-password");
        let obscured = out.obscure(&entry_with_passkey()).unwrap();
        let back = out.expose(&obscured).unwrap();
        assert_eq!(back.passkeys, entry_with_passkey().passkeys);
    }
}
