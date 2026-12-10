//! Self-contained vault storage engine. Depends only on `std`, `rusqlite`,
//! `serde`, and its own error type — never on the app's commands/state/models
//! or Tauri — so the whole layer can be swapped behind [`VaultStore`].
//!
//! The store persists an **opaque** `payload: Vec<u8>`: it never inspects or
//! encrypts it (the caller applies its own AEAD). The only crypto here is
//! SQLCipher at-rest, keyed by a byte key injected at [`SqliteStore::open`].

mod hash;
mod sqlite;

// Migration glue lives in-module but deliberately references the app's crypto —
// it is the boundary adapter, not part of the pure trait.
pub mod migrate;
// The vault id in `meta`: same boundary status as `migrate` (it mints ids with
// the app's crypto).
pub mod identity;

#[cfg(test)]
mod history_tests;
#[cfg(test)]
mod tests;

pub use hash::{audit_fingerprint, record_hash, state_digest, vault_digest};
pub use sqlite::{
    create_private_dir, ImageCache, SameItem, SqliteStore, StoreTx, SYNC_META_PREFIX, VERSIONS_KEPT,
};

use std::time::{SystemTime, UNIX_EPOCH};

/// Storage error. Small and self-owned so the module stays decoupled; the app
/// boundary maps it into the application error type.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    // The DB was stamped by a build with more migrations than this one knows.
    // Kept distinct so the app boundary can say "update the app" instead of
    // the catch-all "wrong password".
    #[error("vault schema is newer than this app version")]
    SchemaNewer,

    // The key does not decrypt this database. Kept distinct from the I/O and
    // corruption failures an open can also hit, so only this one is allowed to
    // reach the user as "wrong password" (and to count against the lockout).
    #[error("cannot open database: wrong key")]
    WrongKey,

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// A full stored row: queryable metadata plus the opaque encrypted payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub tags: String,
    pub url_host: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
    pub payload: Vec<u8>,
    /// Card network slug derived from the number at save time ("visa", …);
    /// None for non-cards and for rows saved before the column existed.
    pub card_brand: Option<String>,
    /// Starred by the user. A column rather than a payload field so listings can
    /// filter and pin on it without decrypting anything; [`VaultStore::set_favorite`]
    /// is its only writer outside a sync merge.
    pub favorite: bool,
    /// Whether the entry carries at least one passkey, derived from the payload
    /// at save time (see `migrate::derived_has_passkey`) so a listing can mark
    /// the row without unsealing it. Unlike `favorite` this is not user state:
    /// it is a projection of the payload, so every write recomputes it.
    pub has_passkey: bool,
    /// What an `env` entry's file was called (`.env.production`) and how many
    /// variables it holds, both derived from the payload at save time so the
    /// list can subtitle the row without unsealing it. `None` on every other
    /// kind, on env rows saved before the columns existed, and — for the name
    /// alone — on a pasted file that never had one.
    pub file_name: Option<String>,
    pub var_count: Option<i64>,
    /// A login's username, derived from the payload at save time. `Some` for
    /// every stamped login (`""` when it has none), `None` otherwise.
    pub username: Option<String>,
    /// An identity's document type (`passport`, …) and issuing country as an
    /// ISO 3166-1 alpha-3 code, derived from the payload at save time so the
    /// list can draw a passport's cover. `doc_type` is `Some` for every stamped
    /// identity (`""` when it has none); `doc_country` only when the country is
    /// a code. Both `None` on every other kind.
    pub doc_type: Option<String>,
    pub doc_country: Option<String>,
    /// The hosts of every website of a login, first website first, as a JSON
    /// array of strings, each cut from its URL as `url_host` is (and the
    /// passkey's rpId when the login has no website, as there). Derived at
    /// save time for a candidate pass over the rows that need not unseal
    /// them. `Some` for every stamped login, `None` otherwise.
    pub url_hosts: Option<String>,
    /// A `custom` item's template id, derived at save time so the list can
    /// draw its icon. `Some` for every custom item (`""` when it has none),
    /// `None` on every other kind.
    pub template: Option<String>,
}

/// A row's metadata without its payload (what listings need).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryMeta {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub tags: String,
    pub url_host: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
    pub card_brand: Option<String>,
    pub favorite: bool,
    pub has_passkey: bool,
    pub file_name: Option<String>,
    pub var_count: Option<i64>,
    pub username: Option<String>,
    pub doc_type: Option<String>,
    pub doc_country: Option<String>,
    pub url_hosts: Option<String>,
    pub template: Option<String>,
    /// Whether this device holds a past version of the entry (see
    /// [`SqliteStore::versions`]). Not a column: worked out by the read.
    pub has_history: bool,
}

/// A past version of an entry: what its row's payload held before a write
/// replaced it with something else, sealed exactly as it was stored. Kept on
/// the device that held it, never synced (see [`SqliteStore::versions`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryVersion {
    /// The version's own id, unique within the database.
    pub id: i64,
    pub entry_id: String,
    /// When the write that replaced it landed here, in ms since the epoch.
    pub replaced_at: i64,
    pub payload: Vec<u8>,
}

/// A past version without its payload: what a list of them shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionMeta {
    pub id: i64,
    pub replaced_at: i64,
}

/// A file attached to an entry, without the file: what the entry's list of
/// attachments shows. Name, type and size sit in plaintext columns like an
/// entry's title — protected at rest by SQLCipher, readable without unsealing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentMeta {
    pub id: String,
    pub entry_id: String,
    pub name: String,
    pub mime: Option<String>,
    /// The file's length in bytes, before sealing.
    pub size: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
}

/// A full attachment row: the metadata plus the **opaque** sealed file. Like
/// [`Record::payload`], the store never inspects or encrypts `blob`; the caller
/// seals it (see `crypto::AttachmentCipher`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub meta: AttachmentMeta,
    pub blob: Vec<u8>,
}

/// One row of the `audit` table: what an agent, a person or a policy did
/// with the lockbox's secrets, chained per writer. `prev_hash` is the same
/// writer's previous row's `hash` (zeros for its first), and `hash` is over
/// the row without itself, so a removed or altered row is detectable. Rows
/// are insert-only: the store offers no update, and the one delete is
/// retention ([`SqliteStore::audit_prune`]), which takes an aged prefix of
/// each chain and nothing else. Between vaults they merge as a union. Plain
/// data here: what the columns hold, nothing else (`rowel_broker::audit`
/// writes and verifies them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub id: String,
    pub writer_id: String,
    pub seq: i64,
    pub ts_ms: i64,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub actor_name: Option<String>,
    pub run_id: Option<String>,
    pub acting_for: Option<String>,
    pub grant_id: Option<String>,
    pub item_id: Option<String>,
    pub target: Option<String>,
    pub mode: Option<String>,
    pub approval: Option<String>,
    pub approver: Option<String>,
    pub event: String,
    pub detail: Option<String>,
}

/// What retention took off one writer's chain ([`SqliteStore::audit_prune`]):
/// the `seq` and `hash` of the newest row that went. The writer's next row
/// chains from these exactly as it would have had the row stayed, so a peer
/// still holding the reclaimed rows reads one unbroken chain — and a chain
/// reclaimed whole does not start over at `seq` 1 under a `(writer_id, seq)`
/// the old rows already hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCut {
    pub writer_id: String,
    pub seq: i64,
    pub hash: [u8; 32],
}

/// The swappable storage contract. Any backend behind this interface is a drop-in.
pub trait VaultStore: Send {
    /// Read a `meta` value (schema_version, kdf, salt, …). Values are caller-owned.
    fn meta_get(&self, key: &str) -> Result<Option<String>>;
    /// Write a `meta` value.
    fn meta_set(&self, key: &str, value: &str) -> Result<()>;
    /// Write several `meta` values as one step: either every pair lands or none
    /// of them does. Values that only mean anything together — a value and the
    /// stamp it was set at — must not be split across two writes, or a failure
    /// between them leaves the pair disagreeing (see [`identity::set_vault_name`]).
    fn meta_set_many(&self, pairs: &[(&str, &str)]) -> Result<()>;
    /// List live entries' metadata (excludes tombstones).
    fn list(&self) -> Result<Vec<EntryMeta>>;
    /// List tombstoned entries' metadata — what the Trash shows. Excludes rows
    /// already purged (see [`VaultStore::purge`]), newest deletion first.
    fn list_deleted(&self) -> Result<Vec<EntryMeta>>;
    /// Fetch one live record with its payload (`None` if missing or tombstoned).
    fn get(&self, id: &str) -> Result<Option<Record>>;
    /// Insert or update a record, stamping `updated_at` to now. What it
    /// replaces is kept as a past version unless the payload's bytes are the
    /// same; [`VaultStore::save`] is for a writer that can unseal.
    fn upsert(&self, rec: &Record) -> Result<()>;
    /// [`VaultStore::upsert`], with `same` telling a write that only re-seals
    /// the item it replaces from one that changes it: only the second keeps
    /// what it replaced as a past version. A backend that keeps no versions
    /// has nothing to tell apart, and upserts.
    fn save(&self, rec: &Record, same: SameItem<'_>) -> Result<()> {
        let _ = same;
        self.upsert(rec)
    }
    /// Tombstone a record (`deleted_at = now`); the row is kept for sync.
    fn delete(&self, id: &str) -> Result<()>;
    /// Un-tombstone a record (`deleted_at = NULL`), stamping `updated_at` so the
    /// restore wins the sync merge against the tombstone peers still hold.
    fn restore(&self, id: &str) -> Result<()>;
    /// Discard a tombstoned record's contents for good.
    fn purge(&self, id: &str) -> Result<()>;
    /// Star or unstar a **live** record, stamping `updated_at`; a tombstone has
    /// no star to set, so it is left alone.
    fn set_favorite(&self, id: &str, favorite: bool) -> Result<()>;
    /// Every record including tombstones, with timestamps intact (for sync).
    fn export_for_sync(&self) -> Result<Vec<Record>>;
    /// Bulk-write records in one transaction, preserving their timestamps (sync in).
    fn import(&self, recs: &[Record]) -> Result<()>;

    // Attachments follow their entry: [`VaultStore::delete`] tombstones an
    // entry's attachments with it, [`VaultStore::restore`] brings back the ones
    // that delete took, and [`VaultStore::purge`] purges them.

    /// Live attachments of one entry, metadata only, oldest first.
    fn list_attachments(&self, entry_id: &str) -> Result<Vec<AttachmentMeta>>;
    /// One live attachment with its sealed blob (`None` if missing or removed).
    fn get_attachment(&self, id: &str) -> Result<Option<Attachment>>;
    /// Add an attachment, stamping `created_at` and `updated_at` to now.
    fn insert_attachment(&self, att: &Attachment) -> Result<()>;
    /// Remove one attachment for good: tombstone it and discard its blob.
    fn remove_attachment(&self, id: &str) -> Result<()>;
    /// Every attachment row including tombstones, timestamps intact (for sync).
    fn export_attachments_for_sync(&self) -> Result<Vec<Attachment>>;
    /// Bulk-write attachment rows in one transaction, timestamps preserved.
    fn import_attachments(&self, atts: &[Attachment]) -> Result<()>;
    /// The bytes of every file the vault still holds — archived ones too,
    /// since they ride every pack until purged. What the vault budget counts.
    fn attachment_bytes(&self) -> Result<u64>;
}

/// Milliseconds since the Unix epoch.
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
