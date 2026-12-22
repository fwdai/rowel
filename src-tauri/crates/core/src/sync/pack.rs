//! The `.rowel` pack — the single-file sync exchange artifact.
//!
//! Byte layout, format 1:
//!
//! ```text
//! "SWSY"  | format | kdf_len  | kdf params JSON | snapshot
//! 4 bytes | u8     | u32 (LE) | kdf_len bytes   | rest of file
//! ```
//!
//! Format 2 adds an extensions block after the descriptor:
//!
//! ```text
//! "SWSY" | 2 | kdf_len | kdf params JSON | ext_len  | extensions JSON | snapshot
//!                                          u32 (LE)   ext_len bytes
//! ```
//!
//! The extensions are a JSON object with one key, `recovery`: the lockbox's
//! recovery slot (`crypto::recovery`). A pack with no slot under an unbound
//! descriptor is written as format 1, byte for byte what a build without
//! extensions writes; one under a bound descriptor is always format 2.
//! Extensions this build cannot read in full, another key or a slot of a later
//! version, are refused like a later format: a device re-packs what it pulled
//! from what it holds, so reading around what it does not know would write the
//! account back without it.
//!
//! The header is plaintext **by design**. KDF parameters are not secret (the
//! `.kdbx` header carries the same thing in the clear), and they are precisely
//! what a fresh install must read *before* it can derive a key — a chicken/egg
//! the header exists to break. A recovery slot is ciphertext, and authentic only
//! once it verifies under the lockbox's key: whoever can write the account can
//! write a header. Everything after the header is the SQLCipher snapshot,
//! ciphertext end to end, so nothing else leaks: no titles, no hosts, not even
//! the entry count.
//!
//! There is no compression layer. The body is ciphertext, which does not
//! compress, so a codec would only add a failure mode and a decode cost.
//!
//! This module is deliberately pure — paths and bytes, no `AppHandle`, no Tauri
//! types — so the Drive provider can reuse it and the tests can drive it
//! directly.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::Scratch;
use crate::crypto::recovery::RecoverySlot;
use crate::crypto::KdfParams;
use crate::store::SqliteStore;

/// The most a pack may be when pulled from Drive. A vault is metadata plus
/// sealed payloads whose biggest members are 1 MiB env files, so a real pack is
/// megabytes; the cap is there so a file that is not a real pack cannot be
/// buffered whole before `unpack` gets to refuse it.
pub const MAX_PACK_BYTES: usize = 256 * 1024 * 1024;

/// The most a [`pack_empty`] may be: it holds a schema and no rows, so this is
/// room for the schema to grow many times over.
pub const MAX_EMPTY_PACK_BYTES: usize = 1024 * 1024;

// The format tag, not the product name: every pack ever written carries it, so
// changing it would make this build refuse files it wrote itself.
const MAGIC: &[u8; 4] = b"SWSY";
const FORMAT_V1: u8 = 1;
const FORMAT_V2: u8 = 2;
const LEN_FIELD: usize = 4;
const HEADER_LEN: usize = MAGIC.len() + 1 + LEN_FIELD;

// A KDF descriptor is a ~150-byte JSON object, the extensions a few hundred
// bytes. The cap turns a corrupt or hostile length field into an error instead
// of a multi-gigabyte allocation.
const MAX_KDF_LEN: usize = 64 * 1024;
const MAX_EXT_LEN: usize = 64 * 1024;

// The snapshot has no length field — it is "the rest of the file" — so a
// half-finished upload still parses structurally. This is the one cheap check
// that catches it: a SQLite database is always a whole number of pages, and 512
// is the smallest page size SQLite supports, so any real database body is a
// multiple of it. Catching truncation *here* matters because at open time every
// failure looks like a wrong key, and telling a user their master password is
// wrong when the download was short is the misdiagnosis this app cannot afford.
const SQLITE_MIN_PAGE: usize = 512;

/// Why a `.rowel` pack could not be read. Messages are user-safe: they can be
/// surfaced verbatim without naming offsets, paths, or key material.
#[derive(Debug, thiserror::Error)]
pub enum PackError {
    #[error("not a {} sync file", crate::app::APP_NAME)]
    BadMagic,

    // Kept apart from the corruption cases so a format past this build's reads
    // as "update the app", never as "your remote vault is damaged".
    #[error("sync file was written by a newer version of the app")]
    UnknownVersion(u8),

    #[error("sync file is truncated")]
    Truncated,

    #[error("sync file header is implausibly large")]
    KdfTooLarge(usize),

    #[error("sync file has an unreadable key descriptor")]
    BadKdf,

    #[error("sync file header is implausibly large")]
    ExtensionsTooLarge(usize),

    #[error("sync file has an unreadable header")]
    BadExtensions,

    #[error("sync file contains no vault data")]
    EmptySnapshot,

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Store(String),
}

pub type Result<T> = std::result::Result<T, PackError>;

impl From<PackError> for crate::error::Error {
    fn from(e: PackError) -> Self {
        crate::error::Error::Other(e.to_string())
    }
}

/// A parsed `.rowel` pack: its plaintext KDF descriptor, the recovery slot its
/// header carries, and the encrypted database snapshot that follows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpacked {
    pub kdf_params_json: String,
    /// As the header has it, unverified: `None` for a pack with no slot.
    pub recovery: Option<RecoverySlot>,
    pub snapshot: Vec<u8>,
}

// The extensions block, as it is written and as it is read.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Extensions<S> {
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery: Option<S>,
}

/// Wrap a SQLCipher snapshot in the pack header: magic, the format byte, the
/// length of the KDF descriptor, the descriptor, the extensions block when
/// there is a `recovery` slot to carry or the descriptor is bound (so an older
/// build refuses the pack as a newer format's), and then the snapshot.
pub fn pack(kdf_params_json: &str, recovery: Option<&RecoverySlot>, snapshot: &[u8]) -> Vec<u8> {
    let kdf = kdf_params_json.as_bytes();
    let bound = KdfParams::from_json(kdf_params_json).is_ok_and(|params| params.is_bound());
    // A slot is a struct of strings and a number: nothing in it can fail to
    // serialize.
    let ext = (bound || recovery.is_some())
        .then(|| serde_json::to_vec(&Extensions { recovery }).expect("a recovery slot serializes"));
    let ext_len = ext.as_ref().map_or(0, |ext| LEN_FIELD + ext.len());
    let mut out = Vec::with_capacity(HEADER_LEN + kdf.len() + ext_len + snapshot.len());
    out.extend_from_slice(MAGIC);
    out.push(if ext.is_some() { FORMAT_V2 } else { FORMAT_V1 });
    out.extend_from_slice(&(kdf.len() as u32).to_le_bytes());
    out.extend_from_slice(kdf);
    if let Some(ext) = ext {
        out.extend_from_slice(&(ext.len() as u32).to_le_bytes());
        out.extend_from_slice(&ext);
    }
    out.extend_from_slice(snapshot);
    out
}

/// Parse a `.rowel` pack.
///
/// Every field is validated before it is trusted, because the input is a file
/// pulled from a remote drive: it can be truncated by a failed upload, replaced
/// by an unrelated file, or written by a build that does not exist yet. Any of
/// those must produce an error, never a panic and never a partial read.
pub fn unpack(bytes: &[u8]) -> Result<Unpacked> {
    if bytes.get(..MAGIC.len()).is_some_and(|m| m != MAGIC) {
        return Err(PackError::BadMagic);
    }
    let header = bytes.get(..HEADER_LEN).ok_or(PackError::Truncated)?;

    let format = header[MAGIC.len()];
    if format != FORMAT_V1 && format != FORMAT_V2 {
        return Err(PackError::UnknownVersion(format));
    }

    let kdf_len = length_at(bytes, MAGIC.len() + 1)?;
    if kdf_len > MAX_KDF_LEN {
        return Err(PackError::KdfTooLarge(kdf_len));
    }
    // Capped above, so this addition cannot overflow.
    let kdf_end = HEADER_LEN + kdf_len;

    let kdf = bytes.get(HEADER_LEN..kdf_end).ok_or(PackError::Truncated)?;
    let kdf_params_json = std::str::from_utf8(kdf)
        .map_err(|_| PackError::BadKdf)?
        .to_owned();
    // Parsed, not just stored: a descriptor this build cannot derive from is
    // worthless later, and failing here keeps the bad file out of the restore
    // path entirely.
    let params = KdfParams::from_json(&kdf_params_json).map_err(|_| PackError::BadKdf)?;
    // No build writes a bound descriptor into a format 1 pack (`pack`).
    if format == FORMAT_V1 && params.is_bound() {
        return Err(PackError::BadKdf);
    }

    let (recovery, header_end) = if format == FORMAT_V2 {
        let ext_len = length_at(bytes, kdf_end)?;
        if ext_len > MAX_EXT_LEN {
            return Err(PackError::ExtensionsTooLarge(ext_len));
        }
        // Both capped, so neither can overflow.
        let ext_start = kdf_end + LEN_FIELD;
        let ext_end = ext_start + ext_len;
        let ext = bytes.get(ext_start..ext_end).ok_or(PackError::Truncated)?;
        // Not JSON at all is a damaged file; JSON this build cannot read in
        // full is a later build's.
        let ext: serde_json::Value =
            serde_json::from_slice(ext).map_err(|_| PackError::BadExtensions)?;
        let ext: Extensions<RecoverySlot> =
            serde_json::from_value(ext).map_err(|_| PackError::UnknownVersion(format))?;
        (ext.recovery, ext_end)
    } else {
        (None, kdf_end)
    };

    let snapshot = &bytes[header_end..];
    if snapshot.is_empty() {
        return Err(PackError::EmptySnapshot);
    }
    if !snapshot.len().is_multiple_of(SQLITE_MIN_PAGE) {
        return Err(PackError::Truncated);
    }

    Ok(Unpacked {
        kdf_params_json,
        recovery,
        snapshot: snapshot.to_vec(),
    })
}

// The little-endian length field at `at`, or `Truncated` when the file ends
// first.
fn length_at(bytes: &[u8], at: usize) -> Result<usize> {
    let field = bytes.get(at..at + LEN_FIELD).ok_or(PackError::Truncated)?;
    Ok(u32::from_le_bytes(field.try_into().expect("four bytes")) as usize)
}

/// Pack a live store: take a consistent snapshot through the online-backup API
/// into `scratch_dir`, then wrap it, with the lockbox's `recovery` slot in the
/// header when it has one.
///
/// The snapshot has to land on disk first — SQLite's backup API writes to a
/// file, not a buffer — but it is SQLCipher ciphertext from the first byte, so
/// an interrupted cleanup leaks nothing beyond a stray encrypted blob. It is
/// still always removed, on the error paths too, via the [`Scratch`] guard.
pub fn pack_store(
    store: &SqliteStore,
    key: &[u8],
    kdf_params_json: &str,
    recovery: Option<&RecoverySlot>,
    scratch_dir: &Path,
) -> Result<Vec<u8>> {
    let scratch = Scratch::new(scratch_dir, "pack")?;

    store
        .snapshot_to(scratch.path(), key)
        .map_err(|e| PackError::Store(e.to_string()))?;

    let snapshot = fs::read(scratch.path())?;
    if snapshot.is_empty() {
        return Err(PackError::EmptySnapshot);
    }
    Ok(pack(kdf_params_json, recovery, &snapshot))
}

/// A pack of an empty vault under `key` and `kdf_params_json`: what another
/// device proves a password against, with nothing of the vault in it — no
/// recovery slot either.
pub fn pack_empty(key: &[u8], kdf_params_json: &str, scratch_dir: &Path) -> Result<Vec<u8>> {
    let scratch = Scratch::new(scratch_dir, "empty")?;
    let empty =
        SqliteStore::open(scratch.path(), key).map_err(|e| PackError::Store(e.to_string()))?;
    pack_store(&empty, key, kdf_params_json, None, scratch_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::VaultStore;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const KEY: &[u8] = &[0x33; 32];

    fn kdf_json() -> String {
        KdfParams::argon2id(b"salt-0123456789012345", 256, 1, 1)
            .to_json()
            .unwrap()
    }

    fn tmp_dir() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rowel-pack-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn record(id: &str, payload: &[u8]) -> crate::store::Record {
        crate::store::Record {
            id: id.into(),
            kind: "login".into(),
            title: "Example".into(),
            tags: "[]".into(),
            url_host: "example.com".into(),
            created_at: 100,
            updated_at: 200,
            deleted_at: None,
            payload: payload.to_vec(),
            card_brand: None,
            favorite: false,
            has_passkey: false,
            file_name: None,
            var_count: None,
            username: None,
            doc_type: None,
            doc_country: None,
            url_hosts: None,
            template: None,
        }
    }

    #[test]
    fn an_empty_pack_opens_under_its_key_alone_and_holds_nothing() {
        let dir = tmp_dir();
        let packed = pack_empty(KEY, &kdf_json(), &dir).unwrap();
        assert!(packed.len() <= MAX_EMPTY_PACK_BYTES);
        let unpacked = unpack(&packed).unwrap();
        assert_eq!(unpacked.kdf_params_json, kdf_json());

        let read = |key| crate::sync::snapshot::read(&unpacked.snapshot, key, &dir);
        let opened = read(KEY).unwrap();
        assert!(opened.records.is_empty() && opened.attachments.is_empty());
        assert!(opened.audit.is_empty() && opened.name.is_none());
        assert!(read(&[0x44; 32]).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "no scratch left");
    }

    fn seeded_store(dir: &Path) -> SqliteStore {
        let store = SqliteStore::open(&dir.join("vault.db"), KEY).unwrap();
        store
            .import(&[record("1", b"one"), record("2", b"two")])
            .unwrap();
        store
    }

    // A stand-in database body: page-aligned, as any real snapshot is.
    fn body() -> Vec<u8> {
        (0..2 * SQLITE_MIN_PAGE).map(|i| (i * 31) as u8).collect()
    }

    // A slot for the header, under a key of its own.
    fn slot() -> RecoverySlot {
        let key = crate::crypto::VaultKey::Argon2 {
            master: zeroize::Zeroizing::new(vec![0x5a; 32]),
        };
        let code = crate::crypto::recovery::RecoveryCode::generate();
        RecoverySlot::seal(&key, &code, 1_700_000_000_000).unwrap()
    }

    #[test]
    fn header_round_trips() {
        let json = kdf_json();
        let snapshot = body();

        let got = unpack(&pack(&json, None, &snapshot)).unwrap();
        assert_eq!(got.kdf_params_json, json);
        assert_eq!(got.recovery, None);
        assert_eq!(got.snapshot, snapshot);
    }

    // A pack with no slot is the format every build before the extensions
    // wrote, byte for byte, so nothing changes for a lockbox without a slot.
    #[test]
    fn a_pack_with_no_slot_is_format_1_byte_for_byte() {
        let json = kdf_json();
        let mut expected = b"SWSY\x01".to_vec();
        expected.extend_from_slice(&(json.len() as u32).to_le_bytes());
        expected.extend_from_slice(json.as_bytes());
        expected.extend_from_slice(&body());

        assert_eq!(pack(&json, None, &body()), expected);
    }

    #[test]
    fn a_slot_travels_in_a_format_2_header() {
        let (json, slot) = (kdf_json(), slot());
        let packed = pack(&json, Some(&slot), &body());
        assert_eq!(packed[MAGIC.len()], FORMAT_V2);

        let got = unpack(&packed).unwrap();
        assert_eq!(got.kdf_params_json, json);
        assert_eq!(got.recovery, Some(slot.clone()));
        assert_eq!(got.snapshot, body());

        let dir = tmp_dir();
        let source = seeded_store(&dir);
        let bytes = pack_store(&source, KEY, &json, Some(&slot), &dir.join("scratch")).unwrap();
        assert_eq!(unpack(&bytes).unwrap().recovery, Some(slot));
    }

    // A pack with the extensions block, its contents chosen by the test.
    fn with_extensions(ext: &[u8]) -> Vec<u8> {
        let json = kdf_json();
        let mut bytes = b"SWSY\x02".to_vec();
        bytes.extend_from_slice(&(json.len() as u32).to_le_bytes());
        bytes.extend_from_slice(json.as_bytes());
        bytes.extend_from_slice(&(ext.len() as u32).to_le_bytes());
        bytes.extend_from_slice(ext);
        bytes.extend_from_slice(&body());
        bytes
    }

    // Extensions this build cannot read in full are a later build's, as a
    // later format is: read around, they would be gone from the next pack this
    // device writes.
    #[test]
    fn extensions_this_build_cannot_read_in_full_say_update_the_app() {
        let slot = serde_json::to_string(&slot()).unwrap();
        let later_slot = slot.replace(r#""v":1"#, r#""v":2"#);
        for ext in [
            format!(r#"{{"recovery":{slot},"later":[1,2]}}"#),
            r#"{"later":{"x":1}}"#.to_string(),
            format!(r#"{{"recovery":{later_slot}}}"#),
            r#"{"recovery":"not a slot"}"#.to_string(),
            "[1,2]".to_string(),
            "null".to_string(),
        ] {
            assert!(
                matches!(
                    unpack(&with_extensions(ext.as_bytes())),
                    Err(PackError::UnknownVersion(FORMAT_V2))
                ),
                "{ext}"
            );
        }
        let got = unpack(&with_extensions(
            format!(r#"{{"recovery":{slot}}}"#).as_bytes(),
        ));
        assert!(got.unwrap().recovery.is_some());
        assert_eq!(unpack(&with_extensions(b"{}")).unwrap().recovery, None);
    }

    fn bound_kdf_json() -> String {
        KdfParams::default_argon2id()
            .bind("0123456789abcdef")
            .unwrap()
            .to_json()
            .unwrap()
    }

    #[test]
    fn a_pack_under_a_bound_descriptor_is_format_2_with_or_without_a_slot() {
        let json = bound_kdf_json();
        for recovery in [None, Some(slot())] {
            let packed = pack(&json, recovery.as_ref(), &body());
            assert_eq!(packed[MAGIC.len()], FORMAT_V2);

            let got = unpack(&packed).unwrap();
            assert_eq!(got.kdf_params_json, json);
            assert_eq!(got.recovery, recovery);
            assert_eq!(got.snapshot, body());
        }
    }

    #[test]
    fn a_format_1_pack_under_a_bound_descriptor_is_refused() {
        let json = bound_kdf_json();
        let mut bytes = b"SWSY\x01".to_vec();
        bytes.extend_from_slice(&(json.len() as u32).to_le_bytes());
        bytes.extend_from_slice(json.as_bytes());
        bytes.extend_from_slice(&body());
        assert!(matches!(unpack(&bytes), Err(PackError::BadKdf)));
    }

    #[test]
    fn extensions_that_are_not_json_are_a_damaged_file() {
        for ext in [&b"not json"[..], b"{\"recovery\":", b""] {
            assert!(matches!(
                unpack(&with_extensions(ext)),
                Err(PackError::BadExtensions)
            ));
        }
    }

    #[test]
    fn an_extensions_length_beyond_the_cap_is_refused_before_allocating() {
        let mut bytes = pack(&kdf_json(), Some(&slot()), &body());
        let at = HEADER_LEN + kdf_json().len();
        bytes[at..at + LEN_FIELD].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            unpack(&bytes),
            Err(PackError::ExtensionsTooLarge(_))
        ));
        // Under the cap, but longer than the file.
        bytes[at..at + LEN_FIELD].copy_from_slice(&(MAX_EXT_LEN as u32).to_le_bytes());
        assert!(matches!(unpack(&bytes), Err(PackError::Truncated)));
    }

    #[test]
    fn pack_store_round_trips_through_a_reopened_snapshot() {
        let dir = tmp_dir();
        let source = seeded_store(&dir);
        let scratch = dir.join("scratch");

        let bytes = pack_store(&source, KEY, &kdf_json(), None, &scratch).unwrap();
        let unpacked = unpack(&bytes).unwrap();
        assert_eq!(unpacked.kdf_params_json, kdf_json());

        let restored_path = tmp_dir().join("restored.db");
        fs::write(&restored_path, &unpacked.snapshot).unwrap();
        let restored = SqliteStore::open(&restored_path, KEY).unwrap();

        assert_eq!(
            restored.state_digest().unwrap(),
            source.state_digest().unwrap()
        );
        assert_eq!(restored.get("1").unwrap().unwrap().payload, b"one");

        // The scratch snapshot is cleaned up, siblings included.
        assert!(fs::read_dir(&scratch).unwrap().next().is_none());
    }

    #[test]
    fn pack_store_errors_cleanly_when_the_scratch_dir_cannot_be_created() {
        let dir = tmp_dir();
        let store = seeded_store(&dir);
        // A file where the scratch directory should be.
        let scratch = dir.join("occupied");
        fs::write(&scratch, b"not a directory").unwrap();

        assert!(matches!(
            pack_store(&store, KEY, &kdf_json(), None, &scratch),
            Err(PackError::Io(_))
        ));
    }

    // Every prefix of a valid file, byte by byte, with and without the
    // extensions block. Anything cut inside the header, the descriptor or the
    // extensions is structurally impossible and must be refused; a cut inside
    // the body is caught by the page-alignment check unless it happens to land
    // exactly on a page boundary, which is the one case the format cannot see
    // (there is no body length field) and the SQLCipher open rejects instead.
    #[test]
    fn truncation_at_every_length_errors_without_panicking() {
        for full in [
            pack(&kdf_json(), None, &body()),
            pack(&kdf_json(), Some(&slot()), &body()),
        ] {
            let body_start = full.len() - body().len();

            for len in 0..full.len() {
                let result = unpack(&full[..len]);
                let page_aligned_body =
                    len > body_start && (len - body_start).is_multiple_of(SQLITE_MIN_PAGE);
                assert_eq!(
                    result.is_err(),
                    !page_aligned_body,
                    "a {len}-byte prefix was classified wrongly"
                );
            }
            assert!(unpack(&full).is_ok());
        }
    }

    #[test]
    fn a_body_that_is_not_a_whole_number_of_pages_is_refused() {
        let mut short = pack(&kdf_json(), None, &body());
        short.truncate(short.len() - 1);
        assert!(matches!(unpack(&short), Err(PackError::Truncated)));
    }

    #[test]
    fn garbage_of_every_length_errors_without_panicking() {
        let garbage: Vec<u8> = (0u16..=1024).map(|b| b.wrapping_mul(37) as u8).collect();
        for len in 0..garbage.len() {
            assert!(unpack(&garbage[..len]).is_err());
        }
    }

    #[test]
    fn wrong_magic_is_not_reported_as_corruption() {
        let mut bytes = pack(&kdf_json(), None, b"snapshot");
        bytes[0] = b'X';
        assert!(matches!(unpack(&bytes), Err(PackError::BadMagic)));
    }

    #[test]
    fn unknown_format_version_is_its_own_error() {
        for format in [0, 3, u8::MAX] {
            let mut bytes = pack(&kdf_json(), None, b"snapshot");
            bytes[MAGIC.len()] = format;
            assert!(matches!(
                unpack(&bytes),
                Err(PackError::UnknownVersion(f)) if f == format
            ));
        }
    }

    #[test]
    fn kdf_length_beyond_the_cap_is_refused_before_allocating() {
        let mut bytes = pack(&kdf_json(), None, b"snapshot");
        bytes[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(unpack(&bytes), Err(PackError::KdfTooLarge(_))));
    }

    #[test]
    fn kdf_length_past_the_buffer_reads_as_truncated() {
        let mut bytes = pack(&kdf_json(), None, b"snapshot");
        // Under the cap, but longer than what the file actually holds.
        bytes[5..9].copy_from_slice(&(MAX_KDF_LEN as u32 - 1).to_le_bytes());
        assert!(matches!(unpack(&bytes), Err(PackError::Truncated)));
    }

    #[test]
    fn a_header_with_no_snapshot_is_refused() {
        for recovery in [None, Some(&slot())] {
            assert!(matches!(
                unpack(&pack(&kdf_json(), recovery, b"")),
                Err(PackError::EmptySnapshot)
            ));
        }
    }

    #[test]
    fn an_unparseable_kdf_descriptor_is_refused() {
        assert!(matches!(
            unpack(&pack("{\"algo\":\"rot13\"}", None, b"snapshot")),
            Err(PackError::BadKdf)
        ));
        assert!(matches!(
            unpack(&pack("not json at all", None, b"snapshot")),
            Err(PackError::BadKdf)
        ));
    }
}
