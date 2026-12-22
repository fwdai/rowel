//! Versioned key-derivation primitive.
//!
//! A [`KdfParams`] descriptor names the algorithm and its parameters and is
//! meant to be stored (as a JSON string) alongside a vault — e.g. in the
//! store's `meta` table — so a derivation can be reproduced from what was
//! persisted. [`derive`] dispatches on that descriptor.
//!
//! Two algorithms are supported:
//! - **Argon2id** — the default for new vaults (memory-hard, OWASP-reasonable).
//! - **PBKDF2-HMAC-SHA512** — a configurable fallback and the shape the legacy
//!   `.swftx` vaults derive with. The byte-compatible *legacy* read path lives
//!   in [`super::Cryptor`] and is untouched by this module.
//!
//! [`KdfParams::Argon2idBound`] is Argon2id bound to one lockbox at one key
//! generation: the descriptor of every lockbox that can hold a recovery slot.
//!
//! A fourth descriptor, [`KdfParams::External`], derives nothing: it names a
//! master a Rowel Server holds for an org lockbox. It exists so the sidecar
//! and every pack header keep one shape whoever minted the key, and so the
//! generation bookkeeping of a re-key works the same for a master the server
//! rotates as for a password the user changes.
//!
//! This is a self-contained primitive: it turns password bytes into ≥32 bytes
//! of key material suitable as HKDF input. Splitting that output into the
//! SQLCipher and payload subkeys (HKDF) is done by the store integration, not
//! here. Callers own the choice of what `password` bytes to feed: for Argon2id,
//! feed the master password **directly** (no `hash_secret` pre-hash); the
//! `base64(SHA512(pw))` pre-hash survives only on the legacy `Cryptor` path.

use argon2::{Algorithm, Argon2, Params as Argon2Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Derived key length in bytes. 32 bytes is a valid HKDF input keying material
/// length; the store's HKDF step expands it into the SQLCipher + payload subkeys.
pub const KEY_LEN: usize = 32;

/// Salt length in bytes for freshly generated params. 16 bytes is the Argon2
/// minimum/recommended salt size; we use 32 for headroom.
pub const SALT_LEN: usize = 32;

// Default Argon2id cost parameters (OWASP-reasonable, 2024). Tunable: raise as
// hardware improves. `m_cost` is in KiB, so 65536 KiB = 64 MiB.
pub const DEFAULT_M_COST: u32 = 65_536; // 64 MiB
pub const DEFAULT_T_COST: u32 = 3; // iterations (time cost)
pub const DEFAULT_P_COST: u32 = 4; // parallelism (lanes)

// The most a descriptor may ask for. A descriptor is read off things this
// build did not write — a `.rowel` backup, a pack pulled from Drive, the
// sidecar on disk — and the `argon2` crate accepts costs up to `u32::MAX`,
// so without a ceiling a crafted header is a 4 TiB allocation (an abort) or a
// derivation that never returns. The ceilings are an order of magnitude past
// the defaults: room to raise the defaults as hardware improves, never room
// for a hostile file to hang the app. `MAX_M_COST` is in KiB, like `m_cost`.
pub const MAX_M_COST: u32 = 1_048_576; // 1 GiB
pub const MAX_T_COST: u32 = 64;
pub const MAX_P_COST: u32 = 64;
pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

const MAX_BOUND_FIELD_LEN: usize = 128;

const INFO_BOUND_MASTER: &[u8] = b"rowel bound master v1\0";

fn err<E: std::fmt::Display>(e: E) -> Error {
    Error::Crypto(e.to_string())
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// A self-describing KDF descriptor. Serializes to a compact JSON object tagged
/// by `algo`, e.g.
/// `{"algo":"argon2id","m_cost":65536,"t_cost":3,"p_cost":4,"salt":"<base64>"}`
/// or `{"algo":"pbkdf2-sha512","iterations":100000,"salt":"<base64>"}`.
///
/// The `salt` is stored as standard base64. Store the whole thing as a string
/// in the vault's metadata; [`derive`] reproduces the key from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "algo")]
pub enum KdfParams {
    /// Memory-hard Argon2id. Costs: `m_cost` in KiB, `t_cost` passes,
    /// `p_cost` lanes.
    #[serde(rename = "argon2id")]
    Argon2id {
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
        /// base64(salt).
        salt: String,
        /// Key generation of the lockbox this descriptor belongs to: bumped
        /// by every re-key, so a device can tell "the password changed
        /// elsewhere" (higher) from "a copy under a password this device
        /// already replaced" (lower). Written only when non-zero, so every
        /// descriptor written before the field existed keeps its exact bytes.
        #[serde(default, skip_serializing_if = "is_zero")]
        gen: u32,
    },
    /// Argon2id whose output is expanded with `lockbox`, `gen` and `nonce`
    /// ([`bind_master`]): a master good for that one lockbox at that generation.
    /// A tag of its own, so a build from before it fails to read the descriptor
    /// rather than derive the unbound key from it.
    #[serde(rename = "argon2id-bound")]
    Argon2idBound {
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
        /// base64(salt).
        salt: String,
        gen: u32,
        lockbox: String,
        /// Random and fresh for every key: binding the same key twice gives two.
        nonce: String,
    },
    /// PBKDF2-HMAC-SHA512 fallback / legacy shape.
    #[serde(rename = "pbkdf2-sha512")]
    Pbkdf2Sha512 {
        iterations: u32,
        /// base64(salt).
        salt: String,
    },
    /// A master no password derives: an org lockbox's 32 random bytes, minted
    /// by a Rowel Server and handed to each enrolled device wrapped to its
    /// enrollment key. `kid` names the key at the server, so a rotation is a
    /// new `kid` as well as the next `gen`; the generation means what
    /// Argon2id's does, and is always written, since no descriptor of this
    /// shape predates the field.
    #[serde(rename = "external")]
    External { kid: String, gen: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Succession {
    Successor,
    Earlier,
    Foreign,
}

impl KdfParams {
    /// Default Argon2id params (`m=64MiB, t=3, p=4`) with a **fresh random
    /// salt** — the descriptor to persist for a brand-new vault.
    pub fn default_argon2id() -> Self {
        Self::argon2id(
            &random_salt(),
            DEFAULT_M_COST,
            DEFAULT_T_COST,
            DEFAULT_P_COST,
        )
    }

    /// Build Argon2id params from an explicit salt and costs (used by tests and
    /// callers that must reproduce a specific derivation).
    pub fn argon2id(salt: &[u8], m_cost: u32, t_cost: u32, p_cost: u32) -> Self {
        Self::Argon2id {
            m_cost,
            t_cost,
            p_cost,
            salt: STANDARD.encode(salt),
            gen: 0,
        }
    }

    /// The descriptor of a master a Rowel Server holds under `kid`, at key
    /// generation `gen` (see [`KdfParams::External`]).
    pub fn external(kid: impl Into<String>, gen: u32) -> Self {
        Self::External {
            kid: kid.into(),
            gen,
        }
    }

    /// Whether the master is held by a server rather than derived here.
    pub fn is_external(&self) -> bool {
        matches!(self, Self::External { .. })
    }

    pub fn is_bound(&self) -> bool {
        self.lockbox().is_some()
    }

    pub fn lockbox(&self) -> Option<&str> {
        match self {
            Self::Argon2idBound { lockbox, .. } => Some(lockbox),
            _ => None,
        }
    }

    /// The key generation this descriptor carries (0 when it has none).
    pub fn gen(&self) -> u32 {
        match self {
            Self::Argon2id { gen, .. }
            | Self::Argon2idBound { gen, .. }
            | Self::External { gen, .. } => *gen,
            Self::Pbkdf2Sha512 { .. } => 0,
        }
    }

    /// This descriptor bound to `lockbox`, with no password needed: same salt and
    /// costs, a fresh nonce so no bind lands on a key a code was sealed over, and
    /// generation 1, because an unbound generation is a label anyone can edit.
    pub fn bind(&self, lockbox: &str) -> Option<Self> {
        match self {
            Self::Argon2id {
                m_cost,
                t_cost,
                p_cost,
                salt,
                ..
            } => Some(Self::Argon2idBound {
                m_cost: *m_cost,
                t_cost: *t_cost,
                p_cost: *p_cost,
                salt: salt.clone(),
                gen: 1,
                lockbox: lockbox.to_string(),
                nonce: super::random_hex_id(),
            }),
            _ => None,
        }
    }

    /// How `remote` stands to the lockbox this descriptor is current for, filed
    /// under `lockbox`. Bound keys of one lockbox are in one strict order, so two
    /// re-keys made at once settle on one key and the other can never be brought
    /// back. An unbound lockbox follows any key bound to its id; a bound one never
    /// follows an unbound header, whose generation anyone can edit.
    pub fn succession(&self, lockbox: Option<&str>, remote: &KdfParams) -> Succession {
        use std::cmp::Ordering;
        match (self.lockbox(), remote.lockbox()) {
            (Some(ours), Some(theirs)) if ours != theirs => Succession::Foreign,
            (Some(_), Some(_)) => match remote.bound_order().cmp(&self.bound_order()) {
                Ordering::Greater => Succession::Successor,
                Ordering::Less => Succession::Earlier,
                // The same key: nothing to move to.
                Ordering::Equal => Succession::Foreign,
            },
            (Some(_), None) => Succession::Earlier,
            (None, Some(theirs)) if lockbox == Some(theirs) => Succession::Successor,
            (None, Some(_)) => Succession::Foreign,
            (None, None) if remote.gen() == 0 && self.gen() == 0 => Succession::Foreign,
            (None, None) if remote.gen() >= self.gen() => Succession::Successor,
            (None, None) => Succession::Earlier,
        }
    }

    fn bound_order(&self) -> (u32, &str, &str) {
        match self {
            Self::Argon2idBound {
                gen, nonce, salt, ..
            } => (*gen, nonce, salt),
            _ => (self.gen(), "", ""),
        }
    }

    /// The descriptor for the next re-key of the same lockbox, at the
    /// generation one past this one: default Argon2id costs and a fresh salt
    /// for a password-derived key, a fresh `kid` for a server-held one, since
    /// a rotation there is a new key under a new name.
    pub fn next_generation(&self) -> Self {
        let gen = self.gen().saturating_add(1);
        if self.is_external() {
            return Self::external(super::random_hex_id(), gen);
        }
        let salt = STANDARD.encode(random_salt());
        match self.lockbox() {
            Some(lockbox) => Self::Argon2idBound {
                m_cost: DEFAULT_M_COST,
                t_cost: DEFAULT_T_COST,
                p_cost: DEFAULT_P_COST,
                salt,
                gen,
                lockbox: lockbox.to_string(),
                nonce: super::random_hex_id(),
            },
            None => Self::Argon2id {
                m_cost: DEFAULT_M_COST,
                t_cost: DEFAULT_T_COST,
                p_cost: DEFAULT_P_COST,
                salt,
                gen,
            },
        }
    }

    /// Build PBKDF2-HMAC-SHA512 params from an explicit salt and iteration count.
    pub fn pbkdf2_sha512(salt: &[u8], iterations: u32) -> Self {
        Self::Pbkdf2Sha512 {
            iterations,
            salt: STANDARD.encode(salt),
        }
    }

    /// The `algo` tag as stored (`"argon2id"` / `"argon2id-bound"` /
    /// `"pbkdf2-sha512"` / `"external"`).
    pub fn algo(&self) -> &'static str {
        match self {
            Self::Argon2id { .. } => "argon2id",
            Self::Argon2idBound { .. } => "argon2id-bound",
            Self::Pbkdf2Sha512 { .. } => "pbkdf2-sha512",
            Self::External { .. } => "external",
        }
    }

    /// Serialize to a compact JSON string suitable for the `meta` table.
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// Parse from the JSON string produced by [`to_json`](Self::to_json).
    ///
    /// Bounds-checked on the way in (see [`KdfParams::validate`]): every
    /// descriptor this parses came off disk or off the network, and refusing it
    /// here keeps an absurd one out of every path that would derive from it.
    pub fn from_json(s: &str) -> Result<Self> {
        let params: Self = serde_json::from_str(s)?;
        params.validate()?;
        Ok(params)
    }

    /// Refuse costs outside what this build is prepared to pay. Zero and
    /// below-minimum values are left to the primitives, which reject them
    /// with their own message; this is the ceiling they do not have. An
    /// external descriptor costs nothing to hold, so there is nothing to
    /// bound.
    pub fn validate(&self) -> Result<()> {
        if let Self::Argon2idBound { lockbox, nonce, .. } = self {
            let sized = |field: &str| !field.is_empty() && field.len() <= MAX_BOUND_FIELD_LEN;
            if !sized(lockbox) || !sized(nonce) {
                return Err(Error::Crypto(
                    "a bound key descriptor names no lockbox, or carries no nonce".into(),
                ));
            }
        }
        let too_costly = match self {
            Self::Argon2id {
                m_cost,
                t_cost,
                p_cost,
                ..
            }
            | Self::Argon2idBound {
                m_cost,
                t_cost,
                p_cost,
                ..
            } => *m_cost > MAX_M_COST || *t_cost > MAX_T_COST || *p_cost > MAX_P_COST,
            Self::Pbkdf2Sha512 { iterations, .. } => *iterations > MAX_PBKDF2_ITERATIONS,
            Self::External { .. } => false,
        };
        if too_costly {
            return Err(Error::Crypto(
                "key derivation parameters exceed the supported bounds".into(),
            ));
        }
        Ok(())
    }

    fn decoded_salt(salt: &str) -> Result<Vec<u8>> {
        STANDARD.decode(salt).map_err(err)
    }
}

/// Parsed equality: a header respaced or reordered still names the same key.
pub fn same_descriptor(a: &str, b: &str) -> bool {
    a == b
        || matches!(
            (KdfParams::from_json(a), KdfParams::from_json(b)),
            (Ok(a), Ok(b)) if a == b
        )
}

/// Generate `SALT_LEN` cryptographically-random bytes.
pub fn random_salt() -> Vec<u8> {
    let mut salt = vec![0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

/// Derive `KEY_LEN` bytes of key material from `password` per `params`.
///
/// The output is zeroized on drop. `password` is treated as opaque input bytes:
/// callers feed the master password directly for Argon2id.
///
/// Refuses an [`KdfParams::External`] descriptor: no password derives that
/// master, and every path that asks for one (an unlock, a restore, a join)
/// has to go to the server that holds it instead.
pub fn derive(password: &[u8], params: &KdfParams) -> Result<Zeroizing<Vec<u8>>> {
    // Checked here as well as at parse time: a descriptor can be built in
    // code, and this is the one place the cost is actually paid.
    params.validate()?;
    let mut out = Zeroizing::new(vec![0u8; KEY_LEN]);
    match params {
        KdfParams::External { .. } => {
            return Err(Error::Crypto(
                "this lockbox's key is held by a Rowel Server, not derived from a password".into(),
            ));
        }
        KdfParams::Argon2id {
            m_cost,
            t_cost,
            p_cost,
            salt,
            ..
        } => argon2id_into(password, salt, *m_cost, *t_cost, *p_cost, &mut out)?,
        KdfParams::Argon2idBound {
            m_cost,
            t_cost,
            p_cost,
            salt,
            ..
        } => {
            argon2id_into(password, salt, *m_cost, *t_cost, *p_cost, &mut out)?;
            return bind_master(&out, params);
        }
        KdfParams::Pbkdf2Sha512 { iterations, salt } => {
            let salt = KdfParams::decoded_salt(salt)?;
            let iters = NonZeroU32::new(*iterations)
                .ok_or_else(|| Error::Crypto("pbkdf2 iterations must be > 0".into()))?;
            // Matches the legacy Cryptor's PBKDF2-HMAC-SHA512, so a fallback
            // descriptor reproduces the same key path (minus the pre-hash,
            // which is the caller's choice of `password` bytes).
            ring::pbkdf2::derive(
                ring::pbkdf2::PBKDF2_HMAC_SHA512,
                iters,
                &salt,
                password,
                &mut out,
            );
        }
    }
    Ok(out)
}

fn argon2id_into(
    password: &[u8],
    salt: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    out: &mut [u8],
) -> Result<()> {
    let salt = KdfParams::decoded_salt(salt)?;
    let params = Argon2Params::new(m_cost, t_cost, p_cost, Some(KEY_LEN)).map_err(err)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, &salt, out)
        .map_err(err)
}

/// The master `bound` names, from the Argon2id output `unbound`: HKDF over the
/// lockbox id, generation and nonce, so it reveals nothing about `unbound`.
pub fn bind_master(unbound: &[u8], bound: &KdfParams) -> Result<Zeroizing<Vec<u8>>> {
    let KdfParams::Argon2idBound {
        gen,
        lockbox,
        nonce,
        ..
    } = bound
    else {
        return Err(Error::Crypto(
            "only a bound key descriptor names a bound master".into(),
        ));
    };
    bound.validate()?;
    // Length-prefixed, so no two descriptors encode to the same bytes.
    let mut info = Vec::with_capacity(INFO_BOUND_MASTER.len() + 12 + lockbox.len() + nonce.len());
    info.extend_from_slice(INFO_BOUND_MASTER);
    info.extend_from_slice(&(lockbox.len() as u32).to_le_bytes());
    info.extend_from_slice(lockbox.as_bytes());
    info.extend_from_slice(&gen.to_le_bytes());
    info.extend_from_slice(&(nonce.len() as u32).to_le_bytes());
    info.extend_from_slice(nonce.as_bytes());
    let master = Zeroizing::new(super::hkdf_subkey(unbound, &info));
    Ok(Zeroizing::new(master.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT_A: &[u8] = b"0123456789abcdef0123456789abcdef";
    const SALT_B: &[u8] = b"fedcba9876543210fedcba9876543210";

    fn argon(salt: &[u8]) -> KdfParams {
        // Low cost so the test suite stays fast; production uses the defaults.
        KdfParams::argon2id(salt, 256, 1, 1)
    }

    #[test]
    fn argon2id_is_deterministic() {
        let p = argon(SALT_A);
        let a = derive(b"correct horse", &p).unwrap();
        let b = derive(b"correct horse", &p).unwrap();
        assert_eq!(&*a, &*b);
        assert_eq!(a.len(), KEY_LEN);
    }

    #[test]
    fn argon2id_salt_changes_key() {
        let a = derive(b"pw", &argon(SALT_A)).unwrap();
        let b = derive(b"pw", &argon(SALT_B)).unwrap();
        assert_ne!(&*a, &*b);
    }

    #[test]
    fn argon2id_password_changes_key() {
        let p = argon(SALT_A);
        let a = derive(b"pw-one", &p).unwrap();
        let b = derive(b"pw-two", &p).unwrap();
        assert_ne!(&*a, &*b);
    }

    #[test]
    fn argon2id_cost_change_changes_key() {
        let a = derive(b"pw", &KdfParams::argon2id(SALT_A, 256, 1, 1)).unwrap();
        let b = derive(b"pw", &KdfParams::argon2id(SALT_A, 256, 2, 1)).unwrap();
        assert_ne!(&*a, &*b, "changing t_cost must change the derived key");
    }

    #[test]
    fn pbkdf2_is_deterministic() {
        let p = KdfParams::pbkdf2_sha512(SALT_A, 1000);
        let a = derive(b"pw", &p).unwrap();
        let b = derive(b"pw", &p).unwrap();
        assert_eq!(&*a, &*b);
        assert_eq!(a.len(), KEY_LEN);
    }

    #[test]
    fn pbkdf2_iterations_change_key() {
        let a = derive(b"pw", &KdfParams::pbkdf2_sha512(SALT_A, 1000)).unwrap();
        let b = derive(b"pw", &KdfParams::pbkdf2_sha512(SALT_A, 2000)).unwrap();
        assert_ne!(&*a, &*b);
    }

    #[test]
    fn dispatch_distinguishes_algos() {
        // Same password + same salt, different algorithm → different key.
        let argon = derive(b"pw", &KdfParams::argon2id(SALT_A, 256, 1, 1)).unwrap();
        let pbkdf2 = derive(b"pw", &KdfParams::pbkdf2_sha512(SALT_A, 1000)).unwrap();
        assert_ne!(&*argon, &*pbkdf2);
    }

    #[test]
    fn serde_round_trip_argon2id() {
        let p = KdfParams::argon2id(SALT_A, DEFAULT_M_COST, DEFAULT_T_COST, DEFAULT_P_COST);
        let json = p.to_json().unwrap();
        assert!(json.contains("\"algo\":\"argon2id\""));
        let back = KdfParams::from_json(&json).unwrap();
        assert_eq!(p, back);
        // The reconstructed descriptor derives the same key.
        assert_eq!(
            &*derive(b"pw", &p).unwrap(),
            &*derive(b"pw", &back).unwrap()
        );
    }

    #[test]
    fn serde_round_trip_pbkdf2() {
        let p = KdfParams::pbkdf2_sha512(SALT_A, 100_000);
        let json = p.to_json().unwrap();
        assert!(json.contains("\"algo\":\"pbkdf2-sha512\""));
        let back = KdfParams::from_json(&json).unwrap();
        assert_eq!(p, back);
    }

    // Every descriptor written before `gen` existed must keep its exact bytes
    // through a parse and re-serialize, or every synced device would read its
    // own sidecar as "a different install".
    #[test]
    fn gen_round_trips_byte_for_byte_and_is_absent_when_zero() {
        let legacy = format!(
            r#"{{"algo":"argon2id","m_cost":65536,"t_cost":3,"p_cost":4,"salt":"{}"}}"#,
            STANDARD.encode(SALT_A)
        );
        let parsed = KdfParams::from_json(&legacy).unwrap();
        assert_eq!(parsed.gen(), 0);
        assert_eq!(parsed.to_json().unwrap(), legacy);
        assert!(!KdfParams::default_argon2id()
            .to_json()
            .unwrap()
            .contains("gen"));

        let bumped = parsed.next_generation();
        let json = bumped.to_json().unwrap();
        assert!(json.ends_with(r#","gen":1}"#), "{json}");
        let back = KdfParams::from_json(&json).unwrap();
        assert_eq!(back, bumped);
        assert_eq!(back.to_json().unwrap(), json);

        let pbkdf2 = KdfParams::pbkdf2_sha512(SALT_A, 1000).to_json().unwrap();
        assert_eq!(
            KdfParams::from_json(&pbkdf2).unwrap().to_json().unwrap(),
            pbkdf2
        );
    }

    #[test]
    fn next_generation_bumps_and_resalts() {
        let first = KdfParams::argon2id(SALT_A, 256, 1, 1);
        let second = first.next_generation();
        let third = second.next_generation();
        assert_eq!((second.gen(), third.gen()), (1, 2));
        match (&first, &second) {
            (KdfParams::Argon2id { salt: a, .. }, KdfParams::Argon2id { salt: b, .. }) => {
                assert_ne!(a, b)
            }
            _ => panic!("next_generation must be Argon2id"),
        }
        assert!(second.validate().is_ok());
        assert_eq!(
            KdfParams::pbkdf2_sha512(SALT_A, 1).next_generation().gen(),
            1
        );
    }

    // The server's descriptor is stored verbatim on every device and compared
    // as a string by the sync engine, so a parse and re-serialize has to give
    // the exact bytes back — generation zero included, which Argon2id omits.
    #[test]
    fn external_round_trips_byte_for_byte_with_its_generation() {
        for (json, gen) in [
            (r#"{"algo":"external","kid":"0123abcd","gen":0}"#, 0),
            (r#"{"algo":"external","kid":"0123abcd","gen":4}"#, 4),
        ] {
            let parsed = KdfParams::from_json(json).unwrap();
            assert_eq!(parsed, KdfParams::external("0123abcd", gen));
            assert!(parsed.is_external());
            assert_eq!(parsed.algo(), "external");
            assert_eq!(parsed.gen(), gen);
            assert_eq!(parsed.to_json().unwrap(), json);
        }
        assert!(!KdfParams::argon2id(SALT_A, 256, 1, 1).is_external());
    }

    // No password derives a server-held master: asking is an error that says
    // where the key is, never a key.
    #[test]
    fn external_refuses_to_derive() {
        match derive(b"pw", &KdfParams::external("kid", 1)) {
            Err(Error::Crypto(why)) => assert!(why.contains("Rowel Server"), "{why}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    // A rotation at the server is a new key under a new name at the next
    // generation, as a password change is a new salt at the next one.
    #[test]
    fn external_next_generation_bumps_gen_and_changes_kid() {
        let first = KdfParams::external("k1", 2);
        let second = first.next_generation();
        match &second {
            KdfParams::External { kid, gen } => {
                assert_ne!(kid, "k1");
                assert_eq!(kid.len(), 32, "a fresh 16-byte hex id");
                assert_eq!(*gen, 3);
            }
            other => panic!("next_generation must stay external, got {other:?}"),
        }
        assert!(second.validate().is_ok());
        assert_ne!(second.next_generation(), second);
    }

    // The generation is not an input to the derivation: a descriptor that
    // differs only by `gen` derives the same key (older builds ignore it).
    #[test]
    fn gen_does_not_change_the_derived_key() {
        let base = KdfParams::argon2id(SALT_A, 256, 1, 1);
        let mut later = base.clone();
        if let KdfParams::Argon2id { gen, .. } = &mut later {
            *gen = 7;
        }
        assert_eq!(
            &*derive(b"pw", &base).unwrap(),
            &*derive(b"pw", &later).unwrap()
        );
    }

    fn bound(salt: &[u8], gen: u32, lockbox: &str) -> KdfParams {
        bound_under(salt, gen, lockbox, "n0")
    }

    fn bound_under(salt: &[u8], gen: u32, lockbox: &str, nonce: &str) -> KdfParams {
        KdfParams::Argon2idBound {
            m_cost: 256,
            t_cost: 1,
            p_cost: 1,
            salt: STANDARD.encode(salt),
            gen,
            lockbox: lockbox.into(),
            nonce: nonce.into(),
        }
    }

    #[test]
    fn a_bound_master_is_its_lockbox_generation_and_nonce_alone() {
        let key = |params: &KdfParams| derive(b"pw", params).unwrap();
        let ours = key(&bound(SALT_A, 3, "a1b2"));
        assert_eq!(&*ours, &*key(&bound(SALT_A, 3, "a1b2")));
        assert_ne!(&*ours, &*key(&bound(SALT_A, 4, "a1b2")), "a generation");
        assert_ne!(&*ours, &*key(&bound(SALT_A, 3, "a1b3")), "a lockbox");
        assert_ne!(&*ours, &*key(&bound(SALT_B, 3, "a1b2")), "a salt");
        assert_ne!(
            &*ours,
            &*key(&bound_under(SALT_A, 3, "a1b2", "n1")),
            "a nonce"
        );
        assert_ne!(&*ours, &*key(&argon(SALT_A)), "the unbound key");
        assert_ne!(
            &*key(&bound(SALT_A, 0x31, "a")),
            &*key(&bound(SALT_A, 0, "a1"))
        );
        assert_ne!(
            &*key(&bound_under(SALT_A, 1, "a", "bc")),
            &*key(&bound_under(SALT_A, 1, "ab", "c"))
        );
    }

    #[test]
    fn binding_keeps_the_salt_and_needs_no_password() {
        let unbound = argon(SALT_A).next_generation();
        let master = derive(b"pw", &unbound).unwrap();
        let bound = unbound.bind("a1b2").unwrap();
        assert_eq!(bound.lockbox(), Some("a1b2"));
        assert!(bound.is_bound() && !unbound.is_bound());
        assert!(bound.validate().is_ok());
        let salt = |params: &KdfParams| serde_json::to_value(params).unwrap()["salt"].clone();
        assert_eq!(salt(&bound), salt(&unbound));
        assert_eq!(
            &*bind_master(&master, &bound).unwrap(),
            &*derive(b"pw", &bound).unwrap()
        );
        assert!(bind_master(&master, &unbound).is_err(), "not a bound one");
        assert!(bound.bind("a1b2").is_none(), "bound already");
        assert!(KdfParams::external("kid", 1).bind("a1b2").is_none());
        assert!(KdfParams::pbkdf2_sha512(SALT_A, 1).bind("a1b2").is_none());
    }

    #[test]
    fn binding_the_same_descriptor_again_is_another_key() {
        let unbound = argon(SALT_A);
        let master = derive(b"pw", &unbound).unwrap();
        let (first, second) = (unbound.bind("a1b2").unwrap(), unbound.bind("a1b2").unwrap());
        assert_ne!(first, second);
        assert_ne!(
            &*bind_master(&master, &first).unwrap(),
            &*bind_master(&master, &second).unwrap()
        );
    }

    #[test]
    fn a_bound_lockbox_counts_its_generations_from_its_first_bound_key() {
        let mut inflated = argon(SALT_A);
        if let KdfParams::Argon2id { gen, .. } = &mut inflated {
            *gen = u32::MAX;
        }
        for unbound in [argon(SALT_A), inflated] {
            let first = unbound.bind("a1b2").unwrap();
            assert_eq!(first.gen(), 1);
            let second = first.next_generation();
            assert_eq!(second.gen(), 2);
            assert_eq!(
                first.succession(Some("a1b2"), &second),
                Succession::Successor
            );
            assert_eq!(second.succession(Some("a1b2"), &first), Succession::Earlier);
        }
    }

    #[test]
    fn a_bound_descriptor_round_trips_and_stays_bound_through_a_rekey() {
        let first = bound(SALT_A, 0, "a1b2");
        let json = first.to_json().unwrap();
        assert!(json.starts_with(r#"{"algo":"argon2id-bound","#), "{json}");
        assert!(
            json.ends_with(r#","gen":0,"lockbox":"a1b2","nonce":"n0"}"#),
            "{json}"
        );
        let back = KdfParams::from_json(&json).unwrap();
        assert_eq!(back, first);
        assert_eq!(back.to_json().unwrap(), json);
        assert_eq!(first.algo(), "argon2id-bound");

        let second = first.next_generation();
        assert_eq!((second.gen(), second.lockbox()), (1, Some("a1b2")));
        match (&first, &second) {
            (
                KdfParams::Argon2idBound {
                    salt: salt_a,
                    nonce: nonce_a,
                    ..
                },
                KdfParams::Argon2idBound {
                    salt: salt_b,
                    nonce: nonce_b,
                    ..
                },
            ) => assert!(salt_a != salt_b && nonce_a != nonce_b),
            _ => panic!("a bound descriptor stays bound"),
        }
        assert!(second.validate().is_ok());
    }

    #[test]
    fn a_bound_descriptor_names_a_lockbox_carries_a_nonce_and_keeps_to_the_ceiling() {
        let long = "a".repeat(MAX_BOUND_FIELD_LEN + 1);
        for refused in [
            bound(SALT_A, 1, ""),
            bound(SALT_A, 1, &long),
            bound_under(SALT_A, 1, "a1b2", ""),
            bound_under(SALT_A, 1, "a1b2", &long),
        ] {
            assert!(refused.validate().is_err());
            assert!(derive(b"pw", &refused).is_err());
        }
        let header = |m_cost: u32, rest: &str| {
            format!(
                r#"{{"algo":"argon2id-bound","m_cost":{m_cost},"t_cost":3,"p_cost":4,"salt":"{}","gen":1{rest}}}"#,
                STANDARD.encode(SALT_A)
            )
        };
        let whole = r#","lockbox":"a1b2","nonce":"n0""#;
        assert!(KdfParams::from_json(&header(256, whole)).is_ok());
        assert!(KdfParams::from_json(&header(u32::MAX, whole)).is_err());
        assert!(KdfParams::from_json(&header(256, r#","lockbox":"a1b2""#)).is_err());
        assert!(KdfParams::from_json(&header(256, r#","nonce":"n0""#)).is_err());
    }

    #[test]
    fn a_bound_lockbox_follows_only_a_later_bound_key_of_its_own() {
        use Succession::*;
        let ours = bound(SALT_A, 2, "a1b2");
        let stands = |remote: &KdfParams| ours.succession(Some("a1b2"), remote);
        assert_eq!(stands(&bound(SALT_B, 3, "a1b2")), Successor);
        assert_eq!(stands(&bound(SALT_B, 1, "a1b2")), Earlier);
        assert_eq!(stands(&bound(SALT_B, 3, "ffff")), Foreign);
        assert_eq!(stands(&ours), Foreign, "its own key, written another way");

        let mut relabelled = argon(SALT_B);
        if let KdfParams::Argon2id { gen, .. } = &mut relabelled {
            *gen = u32::MAX;
        }
        assert_eq!(stands(&relabelled), Earlier);
        assert_eq!(stands(&argon(SALT_B)), Earlier);
        assert_eq!(stands(&KdfParams::pbkdf2_sha512(SALT_B, 1)), Earlier);
    }

    #[test]
    fn two_bound_keys_at_one_generation_stand_one_way_on_every_device() {
        use Succession::*;
        let a = bound_under(SALT_A, 2, "a1b2", "n1");
        let b = bound_under(SALT_B, 2, "a1b2", "n2");
        assert_eq!(a.succession(Some("a1b2"), &b), Successor);
        assert_eq!(b.succession(Some("a1b2"), &a), Earlier);
        let c = bound_under(SALT_A, 2, "a1b2", "n2");
        assert_ne!(
            b.succession(Some("a1b2"), &c),
            c.succession(Some("a1b2"), &b)
        );
        let next = bound_under(SALT_A, 3, "a1b2", "n0");
        assert_eq!(b.succession(Some("a1b2"), &next), Successor);
        assert_eq!(next.succession(Some("a1b2"), &b), Earlier);

        let (x, y) = (a.next_generation(), a.next_generation());
        let stands = (x.succession(None, &y), y.succession(None, &x));
        assert!(matches!(
            stands,
            (Successor, Earlier) | (Earlier, Successor)
        ));
    }

    #[test]
    fn an_unbound_lockbox_follows_every_bound_key_of_its_own_id() {
        use Succession::*;
        let ours = argon(SALT_A).next_generation();
        let theirs = ours.bind("a1b2").unwrap();
        assert_eq!(ours.succession(Some("a1b2"), &theirs), Successor);
        assert_eq!(ours.succession(Some("ffff"), &theirs), Foreign);
        assert_eq!(ours.succession(None, &theirs), Foreign);
        let mut later = ours.next_generation().next_generation();
        assert_eq!(later.succession(Some("a1b2"), &theirs), Successor);
        if let KdfParams::Argon2id { gen, .. } = &mut later {
            *gen = u32::MAX;
        }
        assert_eq!(later.succession(Some("a1b2"), &theirs), Successor);
        assert_eq!(theirs.succession(Some("a1b2"), &later), Earlier);
    }

    #[test]
    fn two_unbound_descriptors_are_told_apart_by_generation_as_before() {
        use Succession::*;
        let gen0 = argon(SALT_A);
        let gen1 = gen0.next_generation();
        let gen2 = gen1.next_generation();
        assert_eq!(gen0.succession(None, &argon(SALT_B)), Foreign);
        assert_eq!(gen0.succession(Some("a1b2"), &gen1), Successor);
        assert_eq!(gen1.succession(None, &gen2), Successor);
        assert_eq!(gen1.succession(None, &gen0.next_generation()), Successor);
        assert_eq!(gen2.succession(None, &gen1), Earlier);
        assert_eq!(gen1.succession(None, &gen0), Earlier);
        let org = KdfParams::external("k1", 2);
        assert_eq!(org.succession(None, &org.next_generation()), Successor);
        assert_eq!(org.succession(None, &KdfParams::external("k0", 1)), Earlier);
    }

    #[test]
    fn a_descriptor_written_another_way_is_the_same_one() {
        for params in [argon(SALT_A).next_generation(), bound(SALT_A, 2, "a1b2")] {
            let json = params.to_json().unwrap();
            let respaced = json.replacen('{', "{ ", 1);
            assert_ne!(json, respaced);
            assert!(same_descriptor(&json, &json) && same_descriptor(&json, &respaced));
            let other = params.next_generation().to_json().unwrap();
            assert!(!same_descriptor(&json, &other));
        }
        assert!(same_descriptor("not json", "not json"));
        assert!(!same_descriptor("not json", "not  json"));
    }

    #[test]
    fn default_argon2id_uses_owasp_params_and_fresh_salt() {
        let a = KdfParams::default_argon2id();
        let b = KdfParams::default_argon2id();
        match (&a, &b) {
            (
                KdfParams::Argon2id {
                    m_cost,
                    t_cost,
                    p_cost,
                    salt: salt_a,
                    gen,
                },
                KdfParams::Argon2id { salt: salt_b, .. },
            ) => {
                assert_eq!((*m_cost, *t_cost, *p_cost), (65_536, 3, 4));
                assert_eq!(*gen, 0, "a fresh vault starts at generation 0");
                assert_ne!(salt_a, salt_b, "each call must generate a fresh salt");
            }
            _ => panic!("default_argon2id must be Argon2id"),
        }
    }

    // A descriptor is untrusted input: a header asking for terabytes of memory
    // or a derivation that runs for hours must be refused, not attempted.
    #[test]
    fn costs_past_the_ceiling_are_refused() {
        let huge_memory = KdfParams::argon2id(SALT_A, u32::MAX, 1, 1);
        assert!(derive(b"pw", &huge_memory).is_err());
        let endless = KdfParams::argon2id(SALT_A, 256, u32::MAX, 1);
        assert!(derive(b"pw", &endless).is_err());
        let too_wide = KdfParams::argon2id(SALT_A, 256, 1, MAX_P_COST + 1);
        assert!(derive(b"pw", &too_wide).is_err());
        let forever = KdfParams::pbkdf2_sha512(SALT_A, u32::MAX);
        assert!(derive(b"pw", &forever).is_err());

        // Refused at parse time too, so a hostile file never reaches `derive`.
        let json = format!(
            r#"{{"algo":"argon2id","m_cost":{},"t_cost":3,"p_cost":4,"salt":"{}"}}"#,
            u32::MAX,
            STANDARD.encode(SALT_A)
        );
        assert!(KdfParams::from_json(&json).is_err());
    }

    // The ceilings sit well above the defaults, so no vault this app writes
    // can ever fail its own check.
    #[test]
    fn the_defaults_are_within_the_ceiling() {
        assert!(KdfParams::default_argon2id().validate().is_ok());
        assert!(
            KdfParams::argon2id(SALT_A, MAX_M_COST, MAX_T_COST, MAX_P_COST)
                .validate()
                .is_ok()
        );
        assert!(KdfParams::pbkdf2_sha512(SALT_A, MAX_PBKDF2_ITERATIONS)
            .validate()
            .is_ok());
    }

    #[test]
    fn random_salt_has_expected_len_and_varies() {
        let a = random_salt();
        let b = random_salt();
        assert_eq!(a.len(), SALT_LEN);
        assert_ne!(a, b);
    }

    #[test]
    fn algo_tag() {
        assert_eq!(KdfParams::default_argon2id().algo(), "argon2id");
        assert_eq!(
            KdfParams::default_argon2id().bind("a1b2").unwrap().algo(),
            "argon2id-bound"
        );
        assert_eq!(KdfParams::pbkdf2_sha512(SALT_A, 1).algo(), "pbkdf2-sha512");
    }

    // Known-answer vector for Argon2id (RustCrypto `argon2` v0.5, Version::V0x13).
    // Pins output length 32 with the low-cost params above so a crate/param/
    // version regression is caught. Salt = SALT_A ("0123...").
    #[test]
    fn argon2id_known_answer() {
        let key = derive(b"password", &KdfParams::argon2id(SALT_A, 256, 1, 1)).unwrap();
        assert_eq!(hex::encode(&*key), KNOWN_ARGON2ID_HEX);
    }

    const KNOWN_ARGON2ID_HEX: &str =
        "5e08debc30c12c81d0d281980d6e5b29afead8f827714dd1d239f45996d415cb";
}
