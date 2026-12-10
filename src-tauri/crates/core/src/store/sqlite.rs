//! SQLite + SQLCipher backend for [`VaultStore`]. A single `Mutex<Connection>`
//! guards a WAL-mode, whole-file-encrypted database. No pool, no async, no ORM.

use std::collections::HashSet;
use std::fs;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use rusqlite::{params, Connection, OptionalExtension, Row, Statement};
use zeroize::Zeroizing;

use super::hash::{attachment_hash, audit_fingerprint, derived_rank, record_hash, vault_digest};
use super::{
    now_ms, Attachment, AttachmentMeta, AuditCut, AuditRecord, EntryMeta, EntryVersion, Record,
    Result, StoreError, VaultStore, VersionMeta,
};

// Ordered schema migrations, versioned via SQLite's `user_version` pragma. This
// is the DDL history — append (never edit) a statement for each future schema
// change (Phase 2 KDF columns, Phase 3 sync columns). The `meta` k/v table holds
// APP data (KDF descriptor, biometric flag, settings), not schema versioning.
//
// `migrate` runs every migration in `list` past the database's `version` and
// stamps the new one, all in one transaction: a step that fails leaves the
// schema and its version exactly where they were.
fn migrate(conn: &mut Connection, version: i64, list: &[&str]) -> rusqlite::Result<()> {
    // A negative version is no version this build ever stamped: refuse it.
    let done = usize::try_from(version)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(0, version))?;
    let Some(pending) = list.get(done..).filter(|p| !p.is_empty()) else {
        return Ok(());
    };
    let tx = conn.transaction()?;
    for sql in pending {
        tx.execute_batch(sql)?;
    }
    tx.pragma_update(None, "user_version", list.len() as i64)?;
    tx.commit()
}

// After running all migrations, `user_version` equals the list length. A DB
// above that was written by a newer build — refuse with a dedicated error
// instead of letting the failure masquerade as a wrong key (see `open`).
fn schema_version() -> i64 {
    migration_list().len() as i64
}

/// The `meta` key a database says its reader floor under: the lowest schema
/// version whose build reads everything sync carries out of it exactly as it
/// is held here. Every open of a vault leaves it at what the build opening it
/// works out ([`keep_floor`]), so a snapshot taken of one always carries its
/// build's floor. A snapshot from a build that kept none has no key, and its
/// floor is its `user_version`.
const META_READER_FLOOR: &str = "reader_floor";

/// The reader floor of a database at this build's schema (see
/// [`META_READER_FLOOR`]): the last migration that changed a table sync
/// carries. Worked out from the migrations themselves, so adding one needs no
/// bookkeeping: an index or a cache leaves the floor where it was, and older
/// builds keep syncing; anything else raises it to the new version.
fn reader_floor() -> i64 {
    static FLOOR: OnceLock<i64> = OnceLock::new();
    // A list that will not replay says nothing about what older builds can
    // read, so it claims nothing: the floor is the schema version itself.
    *FLOOR.get_or_init(|| floor_of(&migration_list()).unwrap_or_else(|_| schema_version()))
}

// Replays `list` on an empty in-memory database, watching the carried tables:
// the floor is the last step after which they look different. What it cannot
// see is a migration that rewrites rows and leaves every definition as it
// was; one that older builds must not read has to change the pack's format
// (`sync::pack`) to keep them out.
fn floor_of(list: &[&str]) -> rusqlite::Result<i64> {
    let conn = Connection::open_in_memory()?;
    let mut floor = 0;
    let mut shape = carried_shape(&conn)?;
    for (done, sql) in list.iter().enumerate() {
        conn.execute_batch(sql)?;
        let next = carried_shape(&conn)?;
        if next != shape {
            floor = done as i64 + 1;
            shape = next;
        }
    }
    Ok(floor)
}

// Every table and its definition, the device-local ones aside: they are this
// device's own and never read out of a snapshot. Any other table counts as
// carried, so one this function has never heard of raises the floor rather
// than slipping past older builds unread. Indexes are not tables and are not
// in here: they change how a row is found, never what it is.
fn carried_shape(conn: &Connection) -> rusqlite::Result<Vec<(String, Option<String>)>> {
    let local = device_local_tables();
    let mut stmt =
        conn.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'table' ORDER BY name")?;
    let tables = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))?;
    tables
        .filter(|table| !matches!(table, Ok((name, _)) if local.contains(&name.as_str())))
        .collect()
}

/// The table of items' past versions (see `migration_list`).
const VERSIONS: &str = "entry_versions";

/// How many past versions an item keeps: an edit past that drops the oldest.
pub const VERSIONS_KEPT: usize = 10;

// The tables only this device reads: the image caches, and the past versions
// of items. Sync never merges them and no other device reads them out of a
// snapshot, so a change to one does not raise the reader floor.
fn device_local_tables() -> [&'static str; 3] {
    let [favicons, emblems] = ImageCache::ALL.map(|cache| cache.table().0);
    [favicons, emblems, VERSIONS]
}

// Leave the vault carrying this build's floor. Checked on every open rather
// than written by the migration alone, so it is right whatever brought the
// vault to this schema: a build from before floors, or one that worked the
// floor out differently. A read when it already is, which is nearly always.
fn keep_floor(conn: &Connection) -> rusqlite::Result<()> {
    let floor = reader_floor();
    if stamped_floor(conn, schema_version())? != Some(floor) {
        conn.execute(META_UPSERT, params![META_READER_FLOOR, floor.to_string()])?;
    }
    Ok(())
}

// The floor a database carries, when it carries one that makes sense: a floor
// is the number of a migration that ran, so one outside `1..=version` is no
// floor at all.
fn stamped_floor(conn: &Connection, version: i64) -> rusqlite::Result<Option<i64>> {
    let stamped: Option<Option<String>> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            [META_READER_FLOOR],
            |r| r.get(0),
        )
        .optional()?;
    Ok(stamped
        .flatten()
        .and_then(|floor| floor.parse().ok())
        .filter(|floor| (1..=version).contains(floor)))
}

fn migration_list() -> Vec<&'static str> {
    vec![
        "CREATE TABLE meta (
           key   TEXT PRIMARY KEY,
           value TEXT
         );
         CREATE TABLE entries (
           id         TEXT PRIMARY KEY,
           kind       TEXT,
           title      TEXT,
           tags       TEXT,
           url_host   TEXT,
           created_at INTEGER,
           updated_at INTEGER,
           deleted_at INTEGER,
           payload    BLOB
         );",
        // Card network slug ("visa", …), derived from the number at save time
        // so listings show brand marks without touching the payload. NULL =
        // not yet derived (backfilled once on unlock).
        "ALTER TABLE entries ADD COLUMN card_brand TEXT;",
        // The user's star. Pre-existing rows default to unstarred, which is the
        // truth for every vault written before this column existed.
        "ALTER TABLE entries ADD COLUMN favorite INTEGER NOT NULL DEFAULT 0;",
        // Whether the entry holds a passkey, derived from the payload at save
        // time so the list can mark the row without unsealing it. Pre-existing
        // rows default to 0 and are corrected by a one-time unlock backfill —
        // there is no NULL here to mark the derivation as pending, since 0 is
        // also the truth for every entry that simply has no passkey.
        "ALTER TABLE entries ADD COLUMN has_passkey INTEGER NOT NULL DEFAULT 0;",
        // An env file's name and variable count, derived from the payload at
        // save time so the list can subtitle the row without unsealing it. Both
        // nullable like `card_brand`: NULL `var_count` = not yet derived
        // (backfilled once on unlock). NULL `file_name` is also simply the truth
        // for a pasted file, so the count is the marker the backfill reads.
        "ALTER TABLE entries ADD COLUMN file_name TEXT;
             ALTER TABLE entries ADD COLUMN var_count INTEGER;",
        // The website-favicon cache. It used to be loose files named after the
        // host under the app-data dir, which put the vault's host list — live
        // and deleted — in the clear beside the encrypted database, where any
        // file-level backup picked it up. In here it gets what the rest of the
        // metadata gets: SQLCipher at rest. `uri` NULL is a recorded miss (the
        // host has no icon), which is why the presence of the row and the
        // presence of an icon are two different questions; `fetched_at` is what
        // ages a miss out.
        "CREATE TABLE favicons (
           host       TEXT PRIMARY KEY,
           uri        TEXT,
           fetched_at INTEGER NOT NULL
         );",
        // A login's username. NULL = not yet derived (backfilled on unlock).
        "ALTER TABLE entries ADD COLUMN username TEXT;",
        // Files attached to entries, a row each beside the entry rather than
        // inside its payload: an entry is sealed and revealed whole, and a file
        // must never travel that way. `name`, `mime` and `size` are metadata
        // like an entry's title; `blob` is the file sealed by the caller. Rows
        // tombstone and purge the way entry rows do, so sync can carry both.
        "CREATE TABLE attachments (
           id         TEXT PRIMARY KEY,
           entry_id   TEXT NOT NULL,
           name       TEXT,
           mime       TEXT,
           size       INTEGER NOT NULL,
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL,
           deleted_at INTEGER,
           blob       BLOB
         );
         CREATE INDEX attachments_entry ON attachments (entry_id);",
        // An ID document's type and issuing country, derived from the payload
        // at save time so the list can draw a passport's cover without
        // unsealing it. Neither is a secret: a passport says what it is and who
        // issued it on its cover. NULL `doc_type` = not yet derived (backfilled
        // on unlock); NULL `doc_country` is also simply the truth for a document
        // whose country is not an ISO code, so the type is the marker.
        "ALTER TABLE entries ADD COLUMN doc_type TEXT;
             ALTER TABLE entries ADD COLUMN doc_country TEXT;",
        // The coat of arms a passport's cover is stamped with, by ISO alpha-3
        // country, fetched once and kept like a favicon (see `favicons` above):
        // in here, which countries the vault's passports are from is SQLCipher
        // at rest rather than a set of file names beside it.
        "CREATE TABLE emblems (
           country    TEXT PRIMARY KEY,
           uri        TEXT,
           fetched_at INTEGER NOT NULL
         );",
        // What agents, people and policy did with the lockbox's secrets: one
        // row per decision and per use, inside the lockbox so it syncs and
        // restores with it. Each writer (a device, a server) keeps its own
        // hash chain — `prev_hash` is that writer's previous row's `hash`,
        // found by `(writer_id, seq - 1)` — so devices never break each
        // other's chains and no `meta` head is needed. Insert-only.
        "CREATE TABLE audit (
           id          TEXT PRIMARY KEY,
           writer_id   TEXT NOT NULL,
           seq         INTEGER NOT NULL,
           ts_ms       INTEGER NOT NULL,
           prev_hash   BLOB NOT NULL,
           hash        BLOB NOT NULL,
           actor_kind  TEXT NOT NULL,
           actor_id    TEXT,
           actor_name  TEXT,
           run_id      TEXT,
           acting_for  TEXT,
           grant_id    TEXT,
           item_id     TEXT,
           target      TEXT,
           mode        TEXT,
           approval    TEXT,
           approver    TEXT,
           event       TEXT NOT NULL,
           detail      TEXT,
           UNIQUE (writer_id, seq)
         );
         CREATE INDEX audit_ts ON audit(ts_ms);",
        // The log merges as a union of rows, and a row is its `(id, hash)` —
        // what the vault digest reads of it. `UNIQUE (writer_id, seq)` made a
        // forked chain's second row unstorable, so two devices each holding
        // one side of a fork never held the same set, digested differently
        // forever, and pushed on every run. Without it both sides of a fork
        // are kept on every device and `verify` names it; a local write is
        // still refused a taken `seq` (`SqliteStore::audit_insert`).
        "CREATE TABLE audit_rows (
           id          TEXT NOT NULL,
           writer_id   TEXT NOT NULL,
           seq         INTEGER NOT NULL,
           ts_ms       INTEGER NOT NULL,
           prev_hash   BLOB NOT NULL,
           hash        BLOB NOT NULL,
           actor_kind  TEXT NOT NULL,
           actor_id    TEXT,
           actor_name  TEXT,
           run_id      TEXT,
           acting_for  TEXT,
           grant_id    TEXT,
           item_id     TEXT,
           target      TEXT,
           mode        TEXT,
           approval    TEXT,
           approver    TEXT,
           event       TEXT NOT NULL,
           detail      TEXT,
           PRIMARY KEY (id, hash)
         );
         INSERT INTO audit_rows SELECT * FROM audit;
         DROP TABLE audit;
         ALTER TABLE audit_rows RENAME TO audit;
         CREATE INDEX audit_ts ON audit(ts_ms);
         CREATE INDEX audit_chain ON audit(writer_id, seq);",
        // A row is its whole contents (`hash::audit_fingerprint`), not its
        // `(id, hash)`: a row altered behind an unchanged chain hash keyed
        // the same as the original, so a peer's merge dropped it as already
        // held and the digests agreed over different rows. Content identity
        // cannot be a stored column (a row edited in place would keep a stale
        // one), so the table carries no key of its own: the merge computes
        // fingerprints and inserts what it does not hold.
        "CREATE TABLE audit_rows (
           id          TEXT NOT NULL,
           writer_id   TEXT NOT NULL,
           seq         INTEGER NOT NULL,
           ts_ms       INTEGER NOT NULL,
           prev_hash   BLOB NOT NULL,
           hash        BLOB NOT NULL,
           actor_kind  TEXT NOT NULL,
           actor_id    TEXT,
           actor_name  TEXT,
           run_id      TEXT,
           acting_for  TEXT,
           grant_id    TEXT,
           item_id     TEXT,
           target      TEXT,
           mode        TEXT,
           approval    TEXT,
           approver    TEXT,
           event       TEXT NOT NULL,
           detail      TEXT
         );
         INSERT INTO audit_rows SELECT * FROM audit;
         DROP TABLE audit;
         ALTER TABLE audit_rows RENAME TO audit;
         CREATE INDEX audit_ts ON audit(ts_ms);
         CREATE INDEX audit_chain ON audit(writer_id, seq);",
        // The log's recent rows are read one event at a time, each under its
        // own cap (`audit_recent`), so a rare event is found by its own
        // entries rather than by walking every row of the window.
        "CREATE INDEX audit_event_ts ON audit(event, ts_ms);",
        // The hosts of every website of a login (a JSON array, `url_host`
        // being the first's) and a custom item's template id, derived from
        // the payload at save time: the first for a candidate pass over the
        // rows that unseals none, the second so the list can draw a custom
        // item's icon. NULL = not yet derived (backfilled on unlock), as for
        // `username`.
        "ALTER TABLE entries ADD COLUMN url_hosts TEXT;
             ALTER TABLE entries ADD COLUMN template TEXT;",
        // An item's past versions, on this device alone: what its row's
        // payload held before an edit or a sync merge replaced it, as it was
        // stored — sealed, bound to the item's id, under the lockbox key. Never
        // merged and emptied from every pack (`SqliteStore::snapshot_for_pack`),
        // so the reader floor stays where it was. `id` is the rowid, which a
        // VACUUM keeps.
        "CREATE TABLE entry_versions (
           id          INTEGER PRIMARY KEY,
           entry_id    TEXT NOT NULL,
           replaced_at INTEGER NOT NULL,
           payload     BLOB NOT NULL
         );
         CREATE INDEX entry_versions_entry ON entry_versions (entry_id, replaced_at);",
    ]
}

/// The image caches the vault keeps, all one shape — a key, the image as a
/// `data:` URI or NULL for a recorded miss, and when it was fetched — and read
/// and written by the same rules (see [`SqliteStore::get_image`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageCache {
    /// Website favicons, by host.
    Favicons,
    /// Passport-cover emblems, by ISO 3166-1 alpha-3 country, beside one
    /// `@set` row: the version of the website's set they were fetched under.
    Emblems,
}

impl ImageCache {
    const ALL: [ImageCache; 2] = [ImageCache::Favicons, ImageCache::Emblems];

    // The table and its key column. Fixed strings, never input, which is what
    // makes splicing them into the SQL safe.
    fn table(self) -> (&'static str, &'static str) {
        match self {
            ImageCache::Favicons => ("favicons", "host"),
            ImageCache::Emblems => ("emblems", "country"),
        }
    }
}

// New columns are appended last so pre-existing column indexes stay put.
const COLS: &str = "id, kind, title, tags, url_host, created_at, updated_at, deleted_at, payload, card_brand, favorite, has_passkey, file_name, var_count, username, doc_type, doc_country, url_hosts, template";
// The last is not a column: whether the item has a past version on this device.
const META_COLS: &str = "id, kind, title, tags, url_host, created_at, updated_at, deleted_at, card_brand, favorite, has_passkey, file_name, var_count, username, doc_type, doc_country, url_hosts, template, EXISTS (SELECT 1 FROM entry_versions v WHERE v.entry_id = entries.id)";

const ATT_META_COLS: &str = "id, entry_id, name, mime, size, created_at, updated_at, deleted_at";
const ATT_COLS: &str = "id, entry_id, name, mime, size, created_at, updated_at, deleted_at, blob";

const META_UPSERT: &str = "INSERT INTO meta (key, value) VALUES (?1, ?2)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value";

/// Namespace for every device-local sync bookkeeping key in `meta` (the dirty
/// flag, and the last-sync state the engine records). Grouped under one prefix
/// so a restore can scrub the lot without enumerating them — a snapshot carries
/// the *source* device's bookkeeping, which is meaningless on the target.
pub const SYNC_META_PREFIX: &str = "sync_";

pub struct SqliteStore {
    path: PathBuf,
    opened: Opened,
    inner: Mutex<Inner>,
}

/// What a database is opened as, which decides what a schema newer than this
/// build's means for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opened {
    /// The device's own vault, read and written in full: any newer schema is
    /// refused.
    Vault,
    /// A snapshot another device packed, opened to read out what sync carries
    /// and then thrown away: a newer schema is fine as long as its reader
    /// floor is not past this build (see [`META_READER_FLOOR`]).
    Snapshot,
}

/// The connection, and what stands in for it while the store is parked.
///
/// Parked ([`SqliteStore::park`]) means no connection is kept between uses:
/// each use opens one and closes it as it finishes. iOS ends a suspended
/// process that holds a lock on a file in a shared container (its
/// `0xdead10cc`), and an idle WAL connection holds one on the `-shm` for as
/// long as it exists — so the app parks its store when it goes to the
/// background, and every lock is gone before the process is suspended. The
/// key is kept only while there is no connection to hold it: from a park
/// until a connection is kept again ([`SqliteStore::unpark`] and the next use).
struct Inner {
    conn: Option<Connection>,
    parked: bool,
    key: Option<Zeroizing<Vec<u8>>>,
}

/// The connection for one use: the kept one, or — while parked — one opened
/// for this use alone, closed when the guard drops.
///
/// Fields drop in the order written, and the order matters: the temporary
/// connection closes *before* the mutex is let go, so anyone who then takes
/// the mutex — the background's parking, above all — finds the file lock
/// already gone, and "parked" means what it says the moment it returns.
struct Conn<'a> {
    temp: Option<Connection>,
    inner: MutexGuard<'a, Inner>,
}

impl Deref for Conn<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.temp
            .as_ref()
            .or(self.inner.conn.as_ref())
            .expect("a Conn holds a kept or a temporary connection")
    }
}

impl DerefMut for Conn<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        self.temp
            .as_mut()
            .or(self.inner.conn.as_mut())
            .expect("a Conn holds a kept or a temporary connection")
    }
}

/// Whether two sealed payloads of the item `id` hold the same item — `(id,
/// held, next)` — said by a writer that can unseal them (`migrate::same_item`):
/// the store cannot, and every seal draws a fresh nonce, so their bytes differ
/// even when nothing else does. A write that only re-seals what it replaces
/// keeps no past version of it.
pub type SameItem<'a> = &'a dyn Fn(&str, &[u8], &[u8]) -> bool;

// The judge of a writer that cannot unseal: equal bytes alone are the same.
fn by_bytes(_: &str, _: &[u8], _: &[u8]) -> bool {
    false
}

/// The writes that may go into [`SqliteStore::commit_with_audit`]'s
/// transaction, beside its audit row: only these, each the same SQL as the
/// store's own method of that name, run on the transaction's connection —
/// the store's lock is already held, and taking it again would deadlock.
pub struct StoreTx<'c>(&'c Connection);

impl StoreTx<'_> {
    /// [`VaultStore::upsert`], inside the transaction.
    pub fn upsert(&self, rec: &Record) -> Result<()> {
        upsert_on(self.0, rec, &by_bytes)
    }

    /// [`VaultStore::save`], inside the transaction.
    pub fn save(&self, rec: &Record, same: SameItem<'_>) -> Result<()> {
        upsert_on(self.0, rec, same)
    }

    /// [`VaultStore::meta_set`], inside the transaction.
    pub fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        meta_set_on(self.0, key, value)
    }
}

impl SqliteStore {
    /// Open (creating if absent) an encrypted DB at `path`, keyed by the raw
    /// `key` bytes. The key is used directly (no passphrase KDF); the caller
    /// derives it. Opening an existing DB with the wrong key fails here.
    pub fn open(path: &Path, key: &[u8]) -> Result<Self> {
        Self::open_as(path, key, Opened::Vault)
    }

    /// Open a snapshot another device packed, to read out what sync carries.
    /// As [`Self::open`], except that a schema newer than this build's is
    /// refused only when it changed one of the tables read here: a build that
    /// added an index or a cache since still syncs with this one.
    pub fn open_snapshot(path: &Path, key: &[u8]) -> Result<Self> {
        Self::open_as(path, key, Opened::Snapshot)
    }

    fn open_as(path: &Path, key: &[u8], opened: Opened) -> Result<Self> {
        if let Some(parent) = path.parent() {
            create_private_dir(parent)?;
        }
        // Before SQLite touches the path, so the file — and on Unix the
        // `-wal`/`-shm` it will create beside it — is never on disk under the
        // umask's mode.
        restrict(path)?;
        let conn = connect(path, key, opened)?;
        #[cfg(windows)]
        restrict_siblings(path);
        Ok(Self {
            path: path.to_path_buf(),
            opened,
            inner: Mutex::new(Inner {
                conn: Some(conn),
                parked: false,
                key: None,
            }),
        })
    }

    /// Keep no connection between uses, from now until [`Self::unpark`]: the
    /// one held is closed, and each use until then opens one of its own and
    /// closes it again (see [`Inner`]). `key` is what opens them — the same
    /// raw key the store was opened with. Parking a parked store only renews
    /// the key.
    pub fn park(&self, key: &[u8]) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.parked = true;
        inner.key = Some(Zeroizing::new(key.to_vec()));
        // Closing the connection is what releases the file locks; the next
        // use opens one of its own.
        inner.conn = None;
    }

    /// Keep a connection again: the next use opens one and holds it, and the
    /// key kept for the parked uses goes with it. A no-op on a store that is
    /// not parked.
    pub fn unpark(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.parked = false;
    }

    /// Whether the store is parked (see [`Self::park`]).
    pub fn is_parked(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).parked
    }

    /// The connection for one use. Kept, this is the held one; parked, one
    /// opened here and closed when the guard drops; unparked and not yet
    /// reopened, one opened here and kept from now on.
    fn lock(&self) -> Result<Conn<'_>> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.conn.is_some() {
            return Ok(Conn { inner, temp: None });
        }
        let key = inner.key.as_ref().ok_or_else(|| {
            StoreError::Other("the store holds no connection and no key to open one".into())
        })?;
        let conn = connect(&self.path, key, self.opened)?;
        if inner.parked {
            return Ok(Conn {
                inner,
                temp: Some(conn),
            });
        }
        inner.conn = Some(conn);
        inner.key = None;
        Ok(Conn { inner, temp: None })
    }
}

/// One keyed, configured, migrated connection to the database at `path`.
/// The whole of an open past the directory and file modes, and what a parked
/// store does for each use.
fn connect(path: &Path, key: &[u8], opened: Opened) -> Result<Connection> {
    connect_as(path, key, opened, &migration_list())
}

// `connect` by the build whose migrations are `list`: this build's, except in
// a test that opens a database as an older build would.
fn connect_as(path: &Path, key: &[u8], opened: Opened, list: &[&str]) -> Result<Connection> {
    let schema = list.len() as i64;
    let existed = path.metadata().map(|m| m.len() > 0).unwrap_or(false);
    let mut conn = Connection::open(path)?;
    // Raw-key pragma: the hex bytes are the key, not a passphrase. Must run
    // before any other pragma that touches the (encrypted) file.
    conn.execute_batch(&key_pragma("key", key))?;
    // On desktop, cipher_memory_security has SQLCipher overwrite every
    // allocation SQLite makes when it is freed, so the decrypted pages the
    // cache held (plaintext metadata) do not linger in freed memory after a
    // lock closes the store. It also asks the system to lock that memory
    // against swap, which is not to be relied on: a lock is held on whole
    // pages and is not counted, so a free unlocks whatever shares its page.
    // The setting is process-wide and cannot be turned off again. A phone
    // leaves it off: its cost has not been measured there.
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    conn.execute_batch("PRAGMA cipher_memory_security = ON;")?;
    // Connection hygiene: WAL for crash-safe per-row writes; NORMAL is the
    // durable/fast pairing for WAL; temp_store=MEMORY keeps sort/temp data
    // (plaintext metadata) off disk; busy_timeout absorbs the brief lock a
    // second connection (e.g. a snapshot) can hold; secure_delete zeroes
    // what a DELETE or a shrinking UPDATE frees, so a purged payload's
    // ciphertext does not sit in a free page until that page is reused —
    // which is what "delete forever" has to mean to anyone who later gets
    // the database key. No foreign_keys pragma: the schema has no
    // relations. SQLCipher has no such default pragmas.
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA busy_timeout = 5000;
             PRAGMA secure_delete = ON;",
    )
    .map_err(|e| wrong_key_or(existed, e))?;

    // Force key verification on an existing DB (a wrong key errors only on
    // read). Same mapping as above: only SQLCipher's "not a database" is the
    // key's fault; a busy lock or an I/O error here keeps its own cause.
    if existed {
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(|e| wrong_key_or(existed, e))?;
    }

    // A vault stamped by a newer build must surface as "update the app",
    // never as a key failure — for a password manager, a fake "wrong
    // password" is the worst possible misdiagnosis.
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version > schema {
        // A snapshot is only read out, so what it needs of this build is the
        // tables sync carries, as this build knows them. One with no floor is
        // from a build that kept none, and is held to its version.
        let floor = match opened {
            Opened::Vault => None,
            Opened::Snapshot => stamped_floor(&conn, version)?,
        };
        if !floor.is_some_and(|floor| floor <= schema) {
            return Err(StoreError::SchemaNewer);
        }
    }

    // Apply pending schema migrations on the decrypted DB (tracked via
    // `user_version`; idempotent — a no-op once the DB is at the latest, or
    // past it).
    migrate(&mut conn, version, list).map_err(|e| StoreError::Other(e.to_string()))?;
    // A snapshot keeps the floor of the build that packed it: it is that
    // build's schema the floor speaks for, and the copy is thrown away.
    if opened == Opened::Vault {
        keep_floor(&conn)?;
    }
    Ok(conn)
}

impl SqliteStore {
    /// Write a consistent, still-encrypted snapshot of the live DB to `dest`
    /// using SQLite's online-backup API. Unlike `fs::copy` of a WAL-mode file,
    /// this reads *through* the connection, so it always captures committed WAL
    /// frames a plain copy could miss (or tear). `dest` is keyed with the same
    /// `key`, so the snapshot is as encrypted as the source — never a plaintext
    /// leak — and reopens as a normal store.
    pub fn snapshot_to(&self, dest: &Path, key: &[u8]) -> Result<()> {
        restrict(dest)?;
        let mut dst = Connection::open(dest)?;
        dst.execute_batch(&key_pragma("key", key))?;
        let src = self.lock()?;
        let backup = rusqlite::backup::Backup::new(&src, &mut dst)?;
        backup.run_to_completion(100, std::time::Duration::from_millis(50), None)?;
        Ok(())
    }

    /// [`Self::snapshot_to`] for a pack, which leaves this device: the copy is
    /// emptied of items' past versions, which stay here, and compacted when it
    /// held any, so not a page of them is in it. The copy is a scratch file of
    /// the caller's; the store's own database is not touched.
    pub fn snapshot_for_pack(&self, dest: &Path, key: &[u8]) -> Result<()> {
        self.snapshot_to(dest, key)?;
        let copy = Connection::open(dest)?;
        copy.execute_batch(&key_pragma("key", key))?;
        if copy.execute(&format!("DELETE FROM {VERSIONS}"), [])? > 0 {
            copy.execute_batch("VACUUM;")?;
        }
        Ok(())
    }

    /// Re-encrypt the whole database in place under `new_key` (SQLCipher
    /// `PRAGMA rekey`). The open connection stays valid and keyed with the new
    /// key afterwards. Used by change-master-password after the payloads have
    /// been re-encrypted under the new app key.
    pub fn rekey(&self, new_key: &[u8]) -> Result<()> {
        let mut conn = self.lock()?;
        conn.execute_batch(&key_pragma("rekey", new_key))?;
        // A parked store opens each use with the key it was parked with; the
        // one the file takes from here on is this one.
        if conn.inner.key.is_some() {
            conn.inner.key = Some(Zeroizing::new(new_key.to_vec()));
        }
        // `PRAGMA rekey` is an ordinary write transaction that rewrites every
        // page, so in WAL mode the re-encrypted pages land in `vault.db-wal`
        // and the main file still opens under the OLD password until something
        // checkpoints. A password change must not leave old-key pages behind in
        // either file, so fold the WAL back and truncate it here — and *check*
        // that it happened. A checkpoint this one cannot complete would leave
        // old-key pages behind while the caller went on to record the new KDF
        // params and drop its rollback snapshot, so the failure is propagated
        // and the caller (see `auth::rekey`) restores the pre-change vault.
        checkpoint_truncate(&conn)?;
        Ok(())
    }

    /// Test seam: stamp the DB as if a future build had migrated it further,
    /// through a change to what sync carries: its reader floor is `version`
    /// too, as that build's migration would have left it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_user_version(&self, version: i64) -> Result<()> {
        self.lock()?
            .execute_batch(&format!("PRAGMA user_version = {version}"))?;
        self.set_reader_floor(Some(version))
    }

    /// Test seam: the reader floor the DB carries, or none at all, as a build
    /// from before floors left it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_reader_floor(&self, floor: Option<i64>) -> Result<()> {
        let conn = self.lock()?;
        match floor {
            Some(floor) => conn.execute(META_UPSERT, params![META_READER_FLOOR, floor.to_string()]),
            None => conn.execute("DELETE FROM meta WHERE key = ?1", [META_READER_FLOOR]),
        }?;
        Ok(())
    }

    /// Test seam: make every audit row fail to write, so a test can watch
    /// what a host does when its log will not take a row.
    #[cfg(any(test, feature = "test-support"))]
    pub fn refuse_audit_writes(&self) -> Result<()> {
        self.lock()?.execute_batch(
            "CREATE TRIGGER refuse_audit BEFORE INSERT ON audit
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        )?;
        Ok(())
    }

    /// Test seam: take back [`Self::refuse_audit_writes`], so a test can
    /// watch the same request go through once the log takes rows again.
    #[cfg(any(test, feature = "test-support"))]
    pub fn allow_audit_writes(&self) -> Result<()> {
        self.lock()?
            .execute_batch("DROP TRIGGER IF EXISTS refuse_audit;")?;
        Ok(())
    }

    /// Fetch one row's metadata by id **including tombstones**, unlike
    /// [`VaultStore::list`] which hides them. Save, restore, favorite and purge
    /// all report back the row they just wrote, and restore and purge act on
    /// rows the live read cannot see. None of them wants the payload, so this
    /// does not read it: the whole point of a metadata projection is that
    /// reporting a write never decrypts anything.
    pub fn row_meta(&self, id: &str) -> Result<Option<EntryMeta>> {
        let conn = self.lock()?;
        let sql = format!("SELECT {META_COLS} FROM entries WHERE id = ?1");
        Ok(conn.query_row(&sql, params![id], row_to_meta).optional()?)
    }

    /// Set the derived card-network slug without stamping `updated_at` — it is
    /// derived metadata, not a user edit (used by the one-time unlock backfill).
    pub fn set_card_brand(&self, id: &str, brand: &str) -> Result<()> {
        self.lock()?.execute(
            "UPDATE entries SET card_brand = ?1 WHERE id = ?2",
            params![brand, id],
        )?;
        Ok(())
    }

    /// Set the derived passkey flag without stamping `updated_at`, for the same
    /// reason [`SqliteStore::set_card_brand`] does not: it is a projection of
    /// the payload the row already holds, not a user edit.
    pub fn set_has_passkey(&self, id: &str, has_passkey: bool) -> Result<()> {
        self.lock()?.execute(
            "UPDATE entries SET has_passkey = ?1 WHERE id = ?2",
            params![has_passkey, id],
        )?;
        Ok(())
    }

    /// Stamp an env row's derived file name and variable count without touching
    /// `updated_at`, for the same reason [`SqliteStore::set_card_brand`] does
    /// not: the payload already holds them, this only writes them down.
    pub fn set_env_meta(&self, id: &str, file_name: Option<&str>, var_count: i64) -> Result<()> {
        self.lock()?.execute(
            "UPDATE entries SET file_name = ?1, var_count = ?2 WHERE id = ?3",
            params![file_name, var_count, id],
        )?;
        Ok(())
    }

    /// Stamp an identity row's derived document type and country without
    /// touching `updated_at`, for the same reason [`SqliteStore::set_card_brand`]
    /// does not.
    pub fn set_doc_meta(&self, id: &str, doc_type: &str, doc_country: Option<&str>) -> Result<()> {
        self.lock()?.execute(
            "UPDATE entries SET doc_type = ?1, doc_country = ?2 WHERE id = ?3",
            params![doc_type, doc_country, id],
        )?;
        Ok(())
    }

    /// Stamp a login row's derived username without touching `updated_at`.
    pub fn set_username(&self, id: &str, username: &str) -> Result<()> {
        self.lock()?.execute(
            "UPDATE entries SET username = ?1 WHERE id = ?2",
            params![username, id],
        )?;
        Ok(())
    }

    /// Stamp a login row's derived website hosts without touching
    /// `updated_at`.
    pub fn set_url_hosts(&self, id: &str, url_hosts: &str) -> Result<()> {
        self.lock()?.execute(
            "UPDATE entries SET url_hosts = ?1 WHERE id = ?2",
            params![url_hosts, id],
        )?;
        Ok(())
    }

    /// Take the live item `id` out for good in one transaction: archived and
    /// emptied together, as [`VaultStore::delete`] and then
    /// [`VaultStore::purge`] would leave it, with its files. For a caller
    /// that must not be left between the two — an item that has moved to
    /// another lockbox — where either both are written or the item is still
    /// here as it was. Its past versions go with it, as in a purge.
    pub fn delete_for_good(&self, id: &str) -> Result<()> {
        let now = now_ms();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        archive_row(&tx, id, now)?;
        empty_row(&tx, id, now)?;
        reconcile_attachments(&tx)?;
        tx.commit()?;
        drop_wal_history(&conn);
        Ok(())
    }

    /// Merge foreign records into the vault, last-writer-wins per id, in one
    /// transaction. Returns how many rows were written.
    ///
    /// A record wins when its `updated_at` is strictly newer, or — on an exact
    /// timestamp tie — when more of its derived columns are stamped (see
    /// [`derived_rank`]), or failing that when its [`record_hash`] sorts higher
    /// bytewise. That tie-break is the whole reason this is not a plain "newer
    /// or keep local":
    /// "keep local" is not commutative, so on a tie two devices each keep their
    /// own row, every sync sees a difference, and they ping-pong pushes forever
    /// without ever converging. Ordering by content hash makes the merge a true
    /// join — idempotent, commutative, associative — so both sides
    /// independently pick the same winner and the vaults converge. Equal
    /// timestamp *and* equal hash is the same content, so nothing is written.
    ///
    /// Tombstones take part like any other row (they are looked up, and they
    /// can win or lose), which is what makes "deleted on one device" and
    /// "edited on another" resolve by time rather than by which side ran first.
    ///
    /// The one exception is a purged shell (see [`VaultStore::purge`]), which is
    /// **absorbing**: it beats every incoming row and no incoming row can leave
    /// it. Under plain last-writer-wins a peer that edited the entry *after* the
    /// purge would hand the sealed payload straight back, so "Delete forever"
    /// would not be forever. Making the shell the top of the lattice keeps the
    /// merge a join — idempotent, commutative, associative — while making the
    /// purge final: both sides of a conflict land on the shell.
    ///
    /// Winners are written verbatim: no timestamp is stamped here, or the
    /// merged row would immediately look newer than its source everywhere else.
    ///
    /// A winner that replaces what this device held with something else keeps
    /// the loser as a past version, here alone (see [`Self::versions`]): the
    /// edit last-writer-wins would otherwise have dropped without a trace. A
    /// row under the same `updated_at` is the same edit, re-sealed or
    /// re-derived, and keeps none. Equal bytes are all this one can tell apart;
    /// [`Self::merge_judged`] takes a judge that can unseal.
    pub fn merge_records(&self, recs: &[Record]) -> Result<usize> {
        self.merge(recs, &[], &[])
    }

    /// [`SqliteStore::merge_records`] for attachment rows, by the same order:
    /// last writer wins on `updated_at`, the content hash breaks a tie, and a
    /// purged shell (tombstoned, blob discarded) is absorbing — so a file
    /// removed on one device never comes back from another, whatever its stamp.
    /// Returns how many rows were written.
    pub fn merge_attachments(&self, atts: &[Attachment]) -> Result<usize> {
        self.merge(&[], atts, &[])
    }

    /// A pulled snapshot merged in one transaction: the entries, then the
    /// attachments, each by its own order, then every attachment brought into
    /// line with its entry (see [`reconcile_attachments`]), then the audit
    /// rows as a union (see [`merge_audit_rows`]). Neither row merge looks at
    /// the other table; the reconcile is what keeps a file from outliving its
    /// entry, whichever device purged or archived it first.
    ///
    /// Returns how many entry and attachment rows were written, the reconcile's
    /// included — and **not** the audit rows: the figure is what tells the
    /// frontend its entry list changed (`SyncOutcome.merged`), and a log row
    /// arriving changes nothing it shows.
    pub fn merge(
        &self,
        recs: &[Record],
        atts: &[Attachment],
        audit: &[AuditRecord],
    ) -> Result<usize> {
        self.merge_with(recs, atts, audit, &by_bytes, false)
    }

    /// [`Self::merge`] by a merger that can unseal: `same` tells an entry row
    /// that only re-seals what it replaces from one that changes it (see
    /// [`Self::merge_records`] for what the second keeps).
    pub fn merge_judged(
        &self,
        recs: &[Record],
        atts: &[Attachment],
        audit: &[AuditRecord],
        same: SameItem<'_>,
    ) -> Result<usize> {
        self.merge_with(recs, atts, audit, same, true)
    }

    // `judged`: `same` unseals, so it and not the stamp says whether a row is
    // another edit (see `keep_replaced`).
    fn merge_with(
        &self,
        recs: &[Record],
        atts: &[Attachment],
        audit: &[AuditRecord],
        same: SameItem<'_>,
        judged: bool,
    ) -> Result<usize> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let changed = merge_entry_rows(&tx, recs, same, judged)?
            + merge_attachment_rows(&tx, atts)?
            + reconcile_attachments(&tx)?;
        merge_audit_rows(&tx, audit)?;
        tx.commit()?;
        Ok(changed)
    }

    /// Fingerprint of everything sync carries — entries, attachments and the
    /// audit log, tombstones included. Two vaults hold the same state exactly
    /// when their digests match, which is the sync engine's push decision:
    /// push when the digests differ, full stop.
    pub fn state_digest(&self) -> Result<[u8; 32]> {
        let records = self.export_for_sync()?;
        let conn = self.lock()?;
        let atts: Vec<(AttachmentMeta, usize)> = {
            let mut stmt = conn.prepare(&attachment_states())?;
            let rows = stmt.query_map([], row_to_attachment_state)?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        // Every log row whole: the digest reads each one's contents.
        let audit = all_audit_rows(&conn)?;
        Ok(vault_digest(
            &records,
            atts.iter().map(|(meta, len)| (meta, *len)),
            &audit,
        ))
    }

    /// How many live entries the vault holds: what the list shows, so the
    /// same filter as `list`, and every tombstone (archived or purged) left out.
    pub fn count_live(&self) -> Result<u32> {
        Ok(self.lock()?.query_row(
            "SELECT count(*) FROM entries WHERE deleted_at IS NULL",
            [],
            |r| r.get(0),
        )?)
    }

    /// Delete every `meta` row whose key starts with `prefix`, returning how
    /// many were removed.
    ///
    /// Matched with `substr`, not `LIKE`: `_` is a LIKE wildcard, so the literal
    /// prefix `sync_` would also match `syncX…` — a silent over-delete.
    pub fn meta_delete_prefix(&self, prefix: &str) -> Result<usize> {
        Ok(self.lock()?.execute(
            "DELETE FROM meta WHERE substr(key, 1, length(?1)) = ?1",
            params![prefix],
        )?)
    }

    /// Hard-delete tombstones deleted before `cutoff_ms`, returning the number
    /// of rows reclaimed.
    ///
    /// Tombstones cannot be kept forever, and dropping one is not free: a device
    /// that has been offline since before the cutoff still holds the row as
    /// live, sees no tombstone to tell it otherwise, and re-pushes it as a new
    /// record — the entry resurrects. A ~90-day cutoff is the trade: only a
    /// device dormant for a full quarter can resurrect anything, and the vault
    /// does not grow without bound. Deciding *when* to call this (never before
    /// the tombstone has been pushed at least once, or the delete is lost
    /// instead of propagated) belongs to the sync engine, not the store.
    ///
    /// Attachment tombstones go by the same cutoff, and so do attachments whose
    /// entry no longer exists at all: with the entry reclaimed there is nothing
    /// left to list them under. The past versions of a reclaimed entry go with
    /// it. Only entries are counted in the result.
    pub fn purge_tombstones_before(&self, cutoff_ms: i64) -> Result<usize> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let reclaimed = tx.execute(
            "DELETE FROM entries WHERE deleted_at IS NOT NULL AND deleted_at < ?1",
            params![cutoff_ms],
        )?;
        let files = tx.execute(
            "DELETE FROM attachments
             WHERE (deleted_at IS NOT NULL AND deleted_at < ?1)
                OR entry_id NOT IN (SELECT id FROM entries)",
            params![cutoff_ms],
        )?;
        let versions = tx.execute(
            "DELETE FROM entry_versions WHERE entry_id NOT IN (SELECT id FROM entries)",
            [],
        )?;
        tx.commit()?;
        if reclaimed + files + versions > 0 {
            drop_wal_history(&conn);
        }
        Ok(reclaimed)
    }

    /// [`VaultStore::save`] for a write that forgets what the item held: no
    /// version is kept of what it replaces, and every past version of the item
    /// goes, in the same transaction. Clearing a login's password history is
    /// one, since each version still holds the passwords it had.
    pub fn save_forgetting_versions(&self, rec: &Record) -> Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        upsert_on(&tx, rec, &|_, _, _| true)?;
        tx.execute(
            "DELETE FROM entry_versions WHERE entry_id = ?1",
            params![rec.id],
        )?;
        tx.commit()?;
        drop_wal_history(&conn);
        Ok(())
    }

    /// The past versions of item `entry_id` this device holds, newest first,
    /// without their payloads.
    pub fn versions(&self, entry_id: &str) -> Result<Vec<VersionMeta>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, replaced_at FROM entry_versions WHERE entry_id = ?1
             ORDER BY replaced_at DESC, id DESC",
        )?;
        let rows = stmt.query_map(params![entry_id], |r| {
            Ok(VersionMeta {
                id: r.get(0)?,
                replaced_at: r.get(1)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// One past version of item `entry_id`, with its sealed payload: `None`
    /// when the item has no version `id`.
    pub fn version(&self, entry_id: &str, id: i64) -> Result<Option<EntryVersion>> {
        Ok(self
            .lock()?
            .query_row(
                &format!(
                    "SELECT {VERSION_COLS} FROM entry_versions WHERE entry_id = ?1 AND id = ?2"
                ),
                params![entry_id, id],
                row_to_version,
            )
            .optional()?)
    }

    /// Every past version of every item, with its sealed payload: what a
    /// re-key re-seals.
    pub fn all_versions(&self) -> Result<Vec<EntryVersion>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {VERSION_COLS} FROM entry_versions ORDER BY id"
        ))?;
        let rows = stmt.query_map([], row_to_version)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Write each version's payload over the one stored under its `id`, in one
    /// transaction: a re-key's re-seal, which leaves the rest of each row as
    /// it was.
    pub fn reseal_versions(&self, versions: &[EntryVersion]) -> Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        {
            let mut write = tx.prepare("UPDATE entry_versions SET payload = ?1 WHERE id = ?2")?;
            for version in versions {
                write.execute(params![version.payload, version.id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The cached image for `key` in `cache`, if the cache still answers for it:
    ///
    /// - `None` — nothing usable. Either the key was never looked up, or the
    ///   only thing recorded is a miss older than `miss_ttl_ms`, which is due
    ///   to be retried.
    /// - `Some(None)` — a fresh miss: the key was looked up and has no image.
    /// - `Some(Some(uri))` — the cached image.
    ///
    /// A hit never ages out: an icon that was right once stays rendered, and
    /// re-fetching every site's artwork on a timer would be a periodic
    /// broadcast of the vault's host list. Only misses expire, so a site that
    /// gains an icon (or was offline when we asked) is asked again. The TTL is
    /// the caller's policy, not the store's.
    pub fn get_image(
        &self,
        cache: ImageCache,
        key: &str,
        miss_ttl_ms: i64,
    ) -> Result<Option<Option<String>>> {
        let (table, column) = cache.table();
        let row: Option<(Option<String>, i64)> = self
            .lock()?
            .query_row(
                &format!("SELECT uri, fetched_at FROM {table} WHERE {column} = ?1"),
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(match row {
            Some((Some(uri), _)) => Some(Some(uri)),
            Some((None, fetched_at)) => {
                (now_ms().saturating_sub(fetched_at) < miss_ttl_ms).then_some(None)
            }
            None => None,
        })
    }

    /// Forget everything `cache` holds, hits and misses alike.
    pub fn clear_images(&self, cache: ImageCache) -> Result<()> {
        let (table, _) = cache.table();
        self.lock()?.execute(&format!("DELETE FROM {table}"), [])?;
        Ok(())
    }

    /// Record the lookup for `key` in `cache`: its image, or `None` for "has
    /// none". Re-stamps `fetched_at`, so a repeated miss restarts its TTL rather
    /// than being retried on every launch once the first one aged out.
    pub fn put_image(&self, cache: ImageCache, key: &str, uri: Option<&str>) -> Result<()> {
        let (table, column) = cache.table();
        self.lock()?.execute(
            &format!(
                "INSERT INTO {table} ({column}, uri, fetched_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT({column}) DO UPDATE SET uri = excluded.uri, fetched_at = excluded.fetched_at"
            ),
            params![key, uri, now_ms()],
        )?;
        Ok(())
    }

    /// Append one audit row. The row is the writer's to chain (`seq`,
    /// `prev_hash`, `hash` come filled in); a second row for the same
    /// `(writer_id, seq)` is refused, which is what makes a race between two
    /// writers of one chain a loud failure rather than a fork. Only a merge
    /// stores a fork, when the other side arrives from a peer.
    pub fn audit_insert(&self, rec: &AuditRecord) -> Result<()> {
        audit_insert_on(&*self.lock()?, rec)
    }

    /// Apply `write` and append the audit row `row` in one transaction, under
    /// one hold of the connection: both are kept or neither is. For a write a
    /// release stands on — a passkey stored, a standing rule — whose row is
    /// the record of it: a row that will not go in rolls the write back, so
    /// the vault never holds what the log does not.
    ///
    /// `row` comes chained (see [`Self::audit_insert`]): its `seq` and
    /// `prev_hash` were read from the chain's newest row before this call, and
    /// stay right only while nobody else extends the chain in between — which
    /// every host guarantees by holding its session lock across both. A row
    /// whose `seq` was taken meanwhile is refused here, and the write with it.
    pub fn commit_with_audit<T>(
        &self,
        row: &AuditRecord,
        write: impl FnOnce(&StoreTx<'_>) -> Result<T>,
    ) -> Result<T> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        // Returning early drops the transaction uncommitted, which rolls back
        // whatever `write` had done.
        let written = write(&StoreTx(&tx))?;
        audit_insert_on(&tx, row)?;
        tx.commit()?;
        Ok(written)
    }

    /// The newest row of one writer's chain — its `seq` and `hash`, which is
    /// what the next row chains from — or `None` for a writer with no rows.
    /// Of a fork at the top, the side every device picks the same way.
    pub fn audit_last(&self, writer_id: &str) -> Result<Option<(i64, [u8; 32])>> {
        Ok(self
            .lock()?
            .query_row(
                "SELECT seq, hash FROM audit WHERE writer_id = ?1
                 ORDER BY seq DESC, id, hash LIMIT 1",
                params![writer_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// One writer's whole chain, in `seq` order — both sides of a fork side by
    /// side, in the order every device reads them: what verification walks.
    pub fn audit_rows(&self, writer_id: &str) -> Result<Vec<AuditRecord>> {
        let conn = self.lock()?;
        let sql =
            format!("SELECT {AUDIT_COLS} FROM audit WHERE writer_id = ?1 ORDER BY seq, id, hash");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![writer_id], row_to_audit)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// The rows of one writer's chain past `after_seq`, in the order
    /// [`SqliteStore::audit_rows`] reads them: what a copy that already holds
    /// the chain up to `after_seq` is missing, without reading it all again.
    pub fn audit_after(&self, writer_id: &str, after_seq: i64) -> Result<Vec<AuditRecord>> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {AUDIT_COLS} FROM audit WHERE writer_id = ?1 AND seq > ?2 ORDER BY seq, id, hash"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![writer_id, after_seq], row_to_audit)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// Rows stamped at or after `since_ts_ms` whose event is one of `events`,
    /// newest first, at most `limit` of them: what an activity panel shows.
    /// The events are chosen before the limit is applied, so a busy week's
    /// other rows cannot crowd out the ones asked for.
    pub fn audit_recent(
        &self,
        since_ts_ms: i64,
        events: &[&str],
        limit: u32,
    ) -> Result<Vec<AuditRecord>> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let wanted = (3..3 + events.len())
            .map(|n| format!("?{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {AUDIT_COLS} FROM audit WHERE ts_ms >= ?1 AND event IN ({wanted})
             ORDER BY ts_ms DESC, writer_id, seq DESC LIMIT ?2"
        );
        let mut args: Vec<&dyn rusqlite::ToSql> = vec![&since_ts_ms, &limit];
        args.extend(events.iter().map(|e| e as &dyn rusqlite::ToSql));
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(args.as_slice(), row_to_audit)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// Every row of every writer, chain by chain in `seq` order: what a pulled
    /// pack is read out as, and what two synced vaults must agree on.
    pub fn audit_all(&self) -> Result<Vec<AuditRecord>> {
        let conn = self.lock()?;
        Ok(all_audit_rows(&conn)?)
    }

    /// Reclaim every writer's aged rows, in one transaction, returning for
    /// each writer that lost rows the newest row it lost (see [`AuditCut`]),
    /// in `writer_id` order — empty when nothing was that old.
    ///
    /// What goes of each chain is its leading run of rows stamped before
    /// `before_ts_ms`, up to the first younger one: a prefix, so the rest
    /// still verifies from where it begins, and never a row younger than the
    /// cutoff. One row's stamp cannot take what lies below it — a clock that
    /// stepped back, or a row with an old stamp arriving through sync, waits
    /// until the rows before it have aged too, rather than carrying a month
    /// of history away with it on every device.
    ///
    /// Every writer's chain, not only this device's. Vaults merge their logs as
    /// a union, so a device that reclaimed its own rows alone would be handed
    /// them back by any peer that still held them, and the set would never
    /// settle; with every device reclaiming every chain's aged prefix, the set
    /// converges once each peer has pushed. Which writer notes the cut in its
    /// chain (`pruned_through`) is the caller's business — only a chain's own
    /// writer can — and so is when to call this, like the tombstone purge.
    pub fn audit_prune(&self, before_ts_ms: i64) -> Result<Vec<AuditCut>> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let cuts: Vec<AuditCut> = {
            // Per writer, the newest row below its first young one (all of
            // it when none is young), in one pass over the table — of a fork
            // at that `seq`, the side `audit_last` would pick.
            let mut stmt = tx.prepare(
                "WITH young AS (
                   SELECT writer_id, MIN(seq) AS first FROM audit
                   WHERE ts_ms >= ?1 GROUP BY writer_id
                 ),
                 cut AS (
                   SELECT a.writer_id, MAX(a.seq) AS seq FROM audit AS a
                   LEFT JOIN young AS y ON y.writer_id = a.writer_id
                   WHERE y.first IS NULL OR a.seq < y.first
                   GROUP BY a.writer_id
                 )
                 SELECT a.writer_id, a.seq, a.hash FROM audit AS a
                 JOIN cut ON cut.writer_id = a.writer_id AND cut.seq = a.seq
                 ORDER BY a.writer_id, a.id, a.hash",
            )?;
            let rows = stmt.query_map(params![before_ts_ms], |r| {
                Ok(AuditCut {
                    writer_id: r.get(0)?,
                    seq: r.get(1)?,
                    hash: r.get(2)?,
                })
            })?;
            let mut cuts: Vec<AuditCut> = rows.collect::<rusqlite::Result<_>>()?;
            cuts.dedup_by(|later, first| later.writer_id == first.writer_id);
            cuts
        };
        for cut in &cuts {
            tx.execute(
                "DELETE FROM audit WHERE writer_id = ?1 AND seq <= ?2",
                params![cut.writer_id, cut.seq],
            )?;
        }
        tx.commit()?;
        Ok(cuts)
    }

    /// Test seam: put the DB back the way the build before the favicon cache
    /// left it — no `favicons` table, no columns added since, stamped at the
    /// version that preceded it — so a test can watch the migrations land on an
    /// existing vault. Keep in step with `migration_list`.
    #[cfg(test)]
    pub(crate) fn drop_favicons_for_test(&self) -> Result<()> {
        let previous = schema_version() - 11;
        self.lock()?.execute_batch(&format!(
            "DROP TABLE entry_versions;
             ALTER TABLE entries DROP COLUMN url_hosts;
             ALTER TABLE entries DROP COLUMN template;
             DROP TABLE audit;
             DROP TABLE emblems;
             ALTER TABLE entries DROP COLUMN doc_type;
             ALTER TABLE entries DROP COLUMN doc_country;
             DROP TABLE attachments;
             ALTER TABLE entries DROP COLUMN username;
             DROP TABLE favicons;
             PRAGMA user_version = {previous};"
        ))?;
        Ok(())
    }

    /// Test seam: make writing one `meta` key fail, so a test can watch a batch
    /// that trips over it take the keys written before it back down.
    #[cfg(test)]
    pub(crate) fn refuse_meta_key_for_test(&self, key: &str) -> Result<()> {
        self.lock()?.execute_batch(&format!(
            "CREATE TRIGGER refuse_meta BEFORE INSERT ON meta WHEN NEW.key = '{key}'
             BEGIN SELECT RAISE(ABORT, 'refused'); END;"
        ))?;
        Ok(())
    }

    /// Test seam: make every write to `attachments` fail, so a test can watch
    /// a write that spans both tables take the entry back down with it.
    #[cfg(test)]
    pub(crate) fn refuse_attachment_writes_for_test(&self) -> Result<()> {
        self.lock()?.execute_batch(
            "CREATE TRIGGER refuse_attachments BEFORE UPDATE ON attachments
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        )?;
        Ok(())
    }

    /// Test seam: the current value of an integer pragma.
    #[cfg(test)]
    pub(crate) fn pragma_i64(&self, name: &str) -> Result<i64> {
        Ok(self
            .lock()?
            .query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))?)
    }
}

/// Fold the WAL back into the main file and truncate it. `secure_delete`
/// zeroes freed content inside a page, but the page's *previous* image is
/// still a frame in the WAL until a checkpoint overwrites it, so a purge
/// checkpoints as well. Best effort: a snapshot connection holding a read
/// lock makes the checkpoint partial, and the next one finishes the job.
fn drop_wal_history(conn: &Connection) {
    let _ = checkpoint_truncate(conn);
}

/// The same checkpoint, but verified. `PRAGMA wal_checkpoint` reports a
/// blocked or partial checkpoint in its result row rather than as a statement
/// error, so running it with `execute_batch` succeeds even when nothing was
/// folded back. The row is (busy, log, checkpointed): `busy = 1` means another
/// connection's lock stopped it, and `log != checkpointed` means only part of
/// the WAL made it into the main file. `log = -1` is "not in WAL mode" — there
/// is no write-ahead log to fold, which is a complete checkpoint by definition.
fn checkpoint_truncate(conn: &Connection) -> Result<()> {
    let (busy, log, checkpointed): (i64, i64, i64) =
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    if busy != 0 || (log >= 0 && log != checkpointed) {
        return Err(StoreError::Other(format!(
            "WAL checkpoint did not complete (busy={busy}, log={log}, \
             checkpointed={checkpointed}); the write-ahead log may still hold \
             pages of the previous database"
        )));
    }
    Ok(())
}

// What a write of `next` over `held`, the row as it stood, does to the item's
// past versions — the one place they are kept, whichever write it is: a save, a
// merge or an import. A write that replaces the item's content with other
// content keeps what it replaced, and the oldest past `VERSIONS_KEPT` goes; a
// purge shell takes every one.
//
// `edit` says the write may be another edit whatever its stamp: a save, which
// is stamped now, and a merge whose `same` unseals, since two devices can save
// different edits in one millisecond and the merge then puts one over the
// other. Without it a row written as it came is another edit only under another
// `updated_at`: a re-seal the writer cannot tell from a change (a re-key) and a
// backfill keep the stamp they had. `same` tells a re-seal from a change where
// the bytes cannot, and is asked last: it unseals both.
fn keep_replaced(
    conn: &Connection,
    held: Option<&Record>,
    next: &Record,
    edit: bool,
    same: SameItem<'_>,
) -> rusqlite::Result<()> {
    if is_purged(next) {
        conn.execute(
            "DELETE FROM entry_versions WHERE entry_id = ?1",
            params![next.id],
        )?;
        return Ok(());
    }
    let Some(held) = held else {
        return Ok(());
    };
    let replaced = !held.payload.is_empty()
        && !next.payload.is_empty()
        && held.payload != next.payload
        && (edit || held.updated_at != next.updated_at)
        && !same(&next.id, &held.payload, &next.payload);
    if replaced {
        conn.execute(
            "INSERT INTO entry_versions (entry_id, replaced_at, payload) VALUES (?1, ?2, ?3)",
            params![next.id, now_ms(), held.payload],
        )?;
        conn.execute(
            "DELETE FROM entry_versions WHERE entry_id = ?1 AND id NOT IN (
               SELECT id FROM entry_versions WHERE entry_id = ?1
               ORDER BY replaced_at DESC, id DESC LIMIT ?2)",
            params![next.id, VERSIONS_KEPT as i64],
        )?;
    }
    Ok(())
}

// The row stored under `id`, tombstones included.
fn held_row(conn: &Connection, id: &str) -> rusqlite::Result<Option<Record>> {
    conn.prepare_cached(&format!("SELECT {COLS} FROM entries WHERE id = ?1"))?
        .query_row(params![id], row_to_record)
        .optional()
}

// The SQL of `upsert`, `meta_set` and `audit_insert`, over a connection the
// caller already holds: the store's methods run them on their own hold of
// it, `commit_with_audit` on its transaction's. A caller of `upsert_on` holds
// a transaction, so the version it keeps goes in with the row or not at all.

fn upsert_on(conn: &Connection, rec: &Record, same: SameItem<'_>) -> Result<()> {
    keep_replaced(conn, held_row(conn, &rec.id)?.as_ref(), rec, true, same)?;
    let now = now_ms();
    // created_at is set only on insert; updated_at is always stamped to now.
    // `favorite` is deliberately absent from the update set: the star is not
    // part of the entry the editor round-trips, so an ordinary save must
    // leave whatever `set_favorite` last wrote alone. `has_passkey` is the
    // opposite case and IS updated: it is derived from the payload being
    // written, so a save that drops the last passkey has to clear it.
    conn.execute(
        &format!(
            "INSERT INTO entries ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)
             ON CONFLICT(id) DO UPDATE SET
               kind=excluded.kind, title=excluded.title, tags=excluded.tags,
               url_host=excluded.url_host, updated_at=excluded.updated_at,
               deleted_at=excluded.deleted_at, payload=excluded.payload,
               card_brand=excluded.card_brand, has_passkey=excluded.has_passkey,
               file_name=excluded.file_name, var_count=excluded.var_count,
               username=excluded.username, doc_type=excluded.doc_type,
               doc_country=excluded.doc_country, url_hosts=excluded.url_hosts,
               template=excluded.template"
        ),
        params![
            rec.id,
            rec.kind,
            rec.title,
            rec.tags,
            rec.url_host,
            if rec.created_at == 0 {
                now
            } else {
                rec.created_at
            },
            now,
            rec.deleted_at,
            rec.payload,
            rec.card_brand,
            rec.favorite,
            rec.has_passkey,
            rec.file_name,
            rec.var_count,
            rec.username,
            rec.doc_type,
            rec.doc_country,
            rec.url_hosts,
            rec.template,
        ],
    )?;
    Ok(())
}

fn meta_set_on(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(META_UPSERT, params![key, value])?;
    Ok(())
}

fn audit_insert_on(conn: &Connection, rec: &AuditRecord) -> Result<()> {
    let written = conn.execute(
        &format!(
            "INSERT INTO audit ({AUDIT_COLS})
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                    ?17, ?18, ?19
             WHERE NOT EXISTS (SELECT 1 FROM audit WHERE writer_id = ?2 AND seq = ?3)"
        ),
        audit_params(rec),
    )?;
    if written == 0 {
        return Err(StoreError::Other(format!(
            "audit: {} already holds seq {}",
            rec.writer_id, rec.seq
        )));
    }
    Ok(())
}

impl VaultStore for SqliteStore {
    fn meta_get(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .lock()?
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        meta_set_on(&*self.lock()?, key, value)
    }

    fn meta_set_many(&self, pairs: &[(&str, &str)]) -> Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        {
            let mut write = tx.prepare(META_UPSERT)?;
            for (key, value) in pairs {
                write.execute(params![key, value])?;
            }
        }
        // Returning early above drops the transaction unread, which rolls back
        // whatever of the batch had already been written.
        tx.commit()?;
        Ok(())
    }

    fn list(&self) -> Result<Vec<EntryMeta>> {
        let conn = self.lock()?;
        let sql = format!("SELECT {META_COLS} FROM entries WHERE deleted_at IS NULL ORDER BY id");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_to_meta)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn list_deleted(&self) -> Result<Vec<EntryMeta>> {
        let conn = self.lock()?;
        // A purged row keeps its tombstone (sync needs it) but has no payload
        // left, so an empty payload is exactly "already permanently deleted".
        let sql = format!(
            "SELECT {META_COLS} FROM entries
             WHERE deleted_at IS NOT NULL AND length(payload) > 0
             ORDER BY deleted_at DESC, id"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_to_meta)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn get(&self, id: &str) -> Result<Option<Record>> {
        let conn = self.lock()?;
        let sql = format!("SELECT {COLS} FROM entries WHERE id = ?1 AND deleted_at IS NULL");
        Ok(conn
            .query_row(&sql, params![id], row_to_record)
            .optional()?)
    }

    fn upsert(&self, rec: &Record) -> Result<()> {
        self.save(rec, &by_bytes)
    }

    fn save(&self, rec: &Record, same: SameItem<'_>) -> Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        upsert_on(&tx, rec, same)?;
        tx.commit()?;
        Ok(())
    }

    // The entry's live attachments go with it, in the same step: the reconcile
    // archives them at the entry's new `deleted_at`.
    fn delete(&self, id: &str) -> Result<()> {
        let now = now_ms();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        archive_row(&tx, id, now)?;
        reconcile_attachments(&tx)?;
        tx.commit()?;
        Ok(())
    }

    // Brings back every file the entry still holds — archived with it here, or
    // on a peer at some other instant — and none removed on their own, which
    // are blob-less shells (see `remove_attachment`). The reconcile does it,
    // so an entry a merge brings back live gets its files back the same way.
    fn restore(&self, id: &str) -> Result<()> {
        let now = now_ms();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE entries SET deleted_at = NULL, updated_at = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        reconcile_attachments(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Discard a tombstoned record's contents for good.
    ///
    /// A bare `DELETE` would not survive sync: every push is the whole state and
    /// [`SqliteStore::merge_records`] re-inserts any id it does not already hold,
    /// so a peer still carrying the tombstone would hand the row — sealed payload
    /// included — straight back on the next merge. Emptying the row in place
    /// instead makes the purge *win* that merge, which destroys the payload on
    /// every device rather than only this one. What is left is a content-free
    /// tombstone, reclaimed later by [`SqliteStore::purge_tombstones_before`]
    /// like any other.
    ///
    /// The stamped `updated_at` is not what makes the purge win — that shell is
    /// absorbing in [`SqliteStore::merge_records`], so a peer's *newer* edit of
    /// the same id cannot resurrect it either. The stamp only keeps the row
    /// ordered sensibly for anything else reading timestamps.
    ///
    /// The entry's attachments are emptied the same way, in the same
    /// transaction, into shells [`SqliteStore::merge_attachments`] holds
    /// absorbing too (see [`reconcile_attachments`]), and its past versions
    /// are deleted.
    fn purge(&self, id: &str) -> Result<()> {
        let now = now_ms();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let purged = empty_row(&tx, id, now)?;
        let files = reconcile_attachments(&tx)?;
        tx.commit()?;
        // The old payload is zeroed in place by `secure_delete`; this drops the
        // WAL frame that still holds the page as it was before the update.
        if purged + files > 0 {
            drop_wal_history(&conn);
        }
        Ok(())
    }

    fn set_favorite(&self, id: &str, favorite: bool) -> Result<()> {
        // `updated_at` moves because the sync merge is last-writer-wins on it: a
        // star that left the clock alone would lose to (or coin-flip against, via
        // the hash tie-break) every peer's copy and silently revert.
        let now = now_ms();
        // Tombstones are excluded like they are in `purge`: a trashed entry has
        // no star to set, and the `updated_at` bump would hand a deleted row a
        // fresh stamp for the sync merge to carry around.
        self.lock()?.execute(
            "UPDATE entries SET favorite = ?1, updated_at = ?2
             WHERE id = ?3 AND deleted_at IS NULL",
            params![favorite, now, id],
        )?;
        Ok(())
    }

    fn export_for_sync(&self) -> Result<Vec<Record>> {
        let conn = self.lock()?;
        let sql = format!("SELECT {COLS} FROM entries ORDER BY id");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], row_to_record)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn import(&self, recs: &[Record]) -> Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        {
            // Bulk sync-in: timestamps are preserved verbatim (no stamping), and
            // every incoming row clobbers unconditionally — unlike merge_records,
            // this is a user restoring a file, not a peer proposing changes.
            // A re-key's re-seal comes through here too, under the stamps the
            // rows had, and so keeps no past version.
            let mut stmt = tx.prepare(&verbatim_upsert())?;
            for r in recs {
                keep_replaced(&tx, held_row(&tx, &r.id)?.as_ref(), r, false, &by_bytes)?;
                exec_record(&mut stmt, r)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn list_attachments(&self, entry_id: &str) -> Result<Vec<AttachmentMeta>> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {ATT_META_COLS} FROM attachments
             WHERE entry_id = ?1 AND deleted_at IS NULL AND {LIVE_PARENT}
             ORDER BY created_at, id"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![entry_id], row_to_attachment_meta)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn get_attachment(&self, id: &str) -> Result<Option<Attachment>> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {ATT_COLS} FROM attachments
             WHERE id = ?1 AND deleted_at IS NULL AND {LIVE_PARENT}"
        );
        Ok(conn
            .query_row(&sql, params![id], row_to_attachment)
            .optional()?)
    }

    fn insert_attachment(&self, att: &Attachment) -> Result<()> {
        let now = now_ms();
        let m = &att.meta;
        self.lock()?.execute(
            &format!("INSERT INTO attachments ({ATT_COLS}) VALUES (?1,?2,?3,?4,?5,?6,?6,NULL,?7)"),
            params![m.id, m.entry_id, m.name, m.mime, m.size, now, att.blob],
        )?;
        Ok(())
    }

    // Straight to the purged shell rather than an ordinary tombstone: nothing
    // brings a single removed file back, so there is no reason to keep it, and
    // the shell is what the merge refuses to let any peer overwrite.
    fn remove_attachment(&self, id: &str) -> Result<()> {
        let now = now_ms();
        let conn = self.lock()?;
        let removed = conn.execute(
            &format!(
                "{} WHERE id = ?2 AND {NOT_PURGED}",
                purge_attachments_at("?1")
            ),
            params![now, id],
        )?;
        if removed > 0 {
            drop_wal_history(&conn);
        }
        Ok(())
    }

    fn export_attachments_for_sync(&self) -> Result<Vec<Attachment>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(&format!("SELECT {ATT_COLS} FROM attachments ORDER BY id"))?;
        let rows = stmt.query_map([], row_to_attachment)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn import_attachments(&self, atts: &[Attachment]) -> Result<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(&verbatim_attachment_upsert())?;
            for a in atts {
                exec_attachment(&mut stmt, a)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn attachment_bytes(&self) -> Result<u64> {
        let bytes: i64 = self.lock()?.query_row(
            "SELECT COALESCE(SUM(size), 0) FROM attachments WHERE length(blob) > 0",
            [],
            |r| r.get(0),
        )?;
        Ok(bytes.max(0) as u64)
    }
}

// Discarding an attachment: the blob and everything that described the file go,
// the tombstone stays for sync. `at` is the stamp, an SQL expression; callers
// add the `WHERE`.
fn purge_attachments_at(at: &str) -> String {
    format!(
        "UPDATE attachments
         SET blob = x'', name = '', mime = NULL, size = 0,
             deleted_at = COALESCE(deleted_at, {at}), updated_at = {at}"
    )
}
// Not already a purged shell, so a second purge does not re-stamp one.
const NOT_PURGED: &str = "(deleted_at IS NULL OR length(blob) > 0)";
// The attachment's entry is there and live: what listing or saving one needs,
// over and above the attachment's own tombstone.
const LIVE_PARENT: &str = "EXISTS (SELECT 1 FROM entries e
     WHERE e.id = attachments.entry_id AND e.deleted_at IS NULL)";

/// Bring every attachment into line with its entry. A file's state is its
/// entry's: a file that still holds its bytes is live under a live entry and
/// archived under an archived one, and a removed file is a blob-less shell
/// whatever its entry does (`remove_attachment` empties it on the spot, so a
/// tombstone that still has a blob can only ever be an archive).
///
/// - live entry: a file with its blob is live — brought back if it was
///   archived, by this device's delete or on a peer at some other instant, so
///   no file is ever left hidden under an entry that is on screen;
/// - archived entry (tombstoned, payload kept): a live file is tombstoned at
///   the entry's own `deleted_at`, as `delete` would have; one already
///   archived, at whatever instant, is left as it is;
/// - purged or missing entry: the file is a purged shell, stamped with the
///   entry shell's `updated_at` (its own, when there is no entry at all).
///
/// The stamps come from the rows alone, so every device that runs this on the
/// same rows writes the same thing and the merge stays a join. It runs inside
/// every write that moves an entry or can leave the two tables out of step —
/// a delete, a restore, a merge, a purge — so a file a peer added before it
/// heard of the purge, one archived on a peer at an instant this device's
/// archive never saw, or one a crash left behind, is caught by the next one.
/// Returns how many rows it wrote.
fn reconcile_attachments(conn: &Connection) -> rusqlite::Result<usize> {
    let back = conn.execute(
        &format!(
            "UPDATE attachments
             SET deleted_at = NULL,
                 updated_at = (SELECT e.updated_at FROM entries e
                               WHERE e.id = attachments.entry_id)
             WHERE deleted_at IS NOT NULL AND length(blob) > 0 AND {LIVE_PARENT}"
        ),
        [],
    )?;
    let gone = conn.execute(
        &format!(
            "{} WHERE {NOT_PURGED} AND NOT EXISTS (SELECT 1 FROM entries e
                 WHERE e.id = attachments.entry_id
                   AND (e.deleted_at IS NULL OR length(e.payload) > 0))",
            purge_attachments_at(
                "COALESCE((SELECT e.updated_at FROM entries e
                           WHERE e.id = attachments.entry_id), attachments.updated_at)"
            )
        ),
        [],
    )?;
    // What is left live under an entry that is not live is under an archived
    // one: the step above took every other kind.
    let archived = conn.execute(
        &format!(
            "UPDATE attachments
             SET deleted_at = (SELECT e.deleted_at FROM entries e
                               WHERE e.id = attachments.entry_id),
                 updated_at = (SELECT e.deleted_at FROM entries e
                               WHERE e.id = attachments.entry_id)
             WHERE deleted_at IS NULL AND NOT {LIVE_PARENT}"
        ),
        [],
    )?;
    Ok(back + gone + archived)
}

// Archive the row `id`: the tombstone a delete leaves, stamped `now`.
fn archive_row(tx: &Connection, id: &str, now: i64) -> rusqlite::Result<usize> {
    tx.execute(
        "UPDATE entries SET deleted_at = ?1, updated_at = ?1 WHERE id = ?2",
        params![now, id],
    )
}

// Empty the archived row `id` to the shell a purge leaves, stamped `now`: no
// payload, no list metadata and none of its past versions. A row that is not
// archived is left as it is, its versions with it. Returns how many rows
// changed.
fn empty_row(tx: &Connection, id: &str, now: i64) -> rusqlite::Result<usize> {
    let emptied = tx.execute(
        "UPDATE entries
         SET payload = x'', title = '', tags = '[]', url_host = '',
             card_brand = NULL, favorite = 0, has_passkey = 0,
             file_name = NULL, var_count = NULL, username = NULL,
             doc_type = NULL, doc_country = NULL, url_hosts = NULL,
             template = NULL, updated_at = ?1
         WHERE id = ?2 AND deleted_at IS NOT NULL",
        params![now, id],
    )?;
    if emptied == 0 {
        return Ok(0);
    }
    let versions = tx.execute(
        "DELETE FROM entry_versions WHERE entry_id = ?1",
        params![id],
    )?;
    Ok(emptied + versions)
}

// Merge `recs` into the entry table; see `SqliteStore::merge_records`.
fn merge_entry_rows(
    tx: &Connection,
    recs: &[Record],
    same: SameItem<'_>,
    judged: bool,
) -> rusqlite::Result<usize> {
    // Tombstones must be visible here, so this reads the raw row rather than
    // going through `get` (which hides them).
    let mut write = tx.prepare(&verbatim_upsert())?;
    let mut changed = 0usize;
    for incoming in recs {
        let local = held_row(tx, &incoming.id)?;
        let wins = match &local {
            None => true,
            // Absorbing in both directions, so the two devices agree: a purge
            // cannot be undone, and it always propagates.
            Some(local) if is_purged(local) => false,
            Some(_) if is_purged(incoming) => true,
            Some(local) => rank(incoming) > rank(local),
        };
        if wins {
            keep_replaced(tx, local.as_ref(), incoming, judged, same)?;
            exec_record(&mut write, incoming)?;
            changed += 1;
        }
    }
    Ok(changed)
}

// Merge `atts` into the attachment table; see `SqliteStore::merge_attachments`.
fn merge_attachment_rows(tx: &Connection, atts: &[Attachment]) -> rusqlite::Result<usize> {
    // The local side by its blob's length, never the blob itself: that is all
    // the order looks at (see `attachment_hash`).
    let mut find = tx.prepare(&format!("{} WHERE id = ?1", attachment_states()))?;
    let mut write = tx.prepare(&verbatim_attachment_upsert())?;
    let mut changed = 0usize;
    for incoming in atts {
        let local = find
            .query_row(params![incoming.meta.id], row_to_attachment_state)
            .optional()?;
        let theirs = (&incoming.meta, incoming.blob.len());
        let wins = match &local {
            None => true,
            Some((meta, len)) if is_purged_attachment(meta, *len) => false,
            Some(_) if is_purged_attachment(theirs.0, theirs.1) => true,
            Some((meta, len)) => attachment_rank(theirs.0, theirs.1) > attachment_rank(meta, *len),
        };
        if wins {
            exec_attachment(&mut write, incoming)?;
            changed += 1;
        }
    }
    Ok(changed)
}

// Take `audit` into the log as a union: a row this vault already holds is left
// exactly as it is. The log is insert-only — no row is ever updated or
// tombstoned, here or anywhere — so a union is the whole of the merge. A row
// is its whole contents ([`audit_fingerprint`], computed here from both sides'
// columns, never trusted from either): the same contents seen twice land once,
// and anything else is kept beside what this device holds, never instead of
// it — a second row at a writer's `seq` (a forked chain), or a copy of a known
// row altered behind its unchanged `hash`. So every device ends up holding the
// same rows to the byte, the digest (which reads them whole) agrees only then,
// and verification names the fork or the alteration the same way everywhere.
// Returns nothing: these rows are not what `SqliteStore::merge` counts.
fn merge_audit_rows(tx: &Connection, audit: &[AuditRecord]) -> rusqlite::Result<()> {
    let mut held: HashSet<[u8; 32]> = all_audit_rows(tx)?.iter().map(audit_fingerprint).collect();
    let mut write = tx.prepare(&format!(
        "INSERT INTO audit ({AUDIT_COLS})
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                 ?17, ?18, ?19)"
    ))?;
    for rec in audit {
        if held.insert(audit_fingerprint(rec)) {
            write.execute(audit_params(rec))?;
        }
    }
    Ok(())
}

// Every row of every writer, chain by chain in `seq` order.
fn all_audit_rows(conn: &Connection) -> rusqlite::Result<Vec<AuditRecord>> {
    let sql = format!("SELECT {AUDIT_COLS} FROM audit ORDER BY writer_id, seq, id, hash");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], row_to_audit)?;
    rows.collect()
}

fn verbatim_attachment_upsert() -> String {
    format!(
        "INSERT INTO attachments ({ATT_COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(id) DO UPDATE SET
           entry_id=excluded.entry_id, name=excluded.name, mime=excluded.mime,
           size=excluded.size, created_at=excluded.created_at,
           updated_at=excluded.updated_at, deleted_at=excluded.deleted_at,
           blob=excluded.blob"
    )
}

fn exec_attachment(stmt: &mut Statement, a: &Attachment) -> rusqlite::Result<usize> {
    let m = &a.meta;
    stmt.execute(params![
        m.id,
        m.entry_id,
        m.name,
        m.mime,
        m.size,
        m.created_at,
        m.updated_at,
        m.deleted_at,
        a.blob,
    ])
}

fn attachment_rank(meta: &AttachmentMeta, blob_len: usize) -> (i64, [u8; 32]) {
    (meta.updated_at, attachment_hash(meta, blob_len))
}

// Tombstoned and blob-free: what `remove_attachment` and an entry purge leave.
fn is_purged_attachment(meta: &AttachmentMeta, blob_len: usize) -> bool {
    meta.deleted_at.is_some() && blob_len == 0
}

// A row's metadata and its blob's length: what the merge and the digest read.
fn attachment_states() -> String {
    format!("SELECT {ATT_META_COLS}, COALESCE(length(blob), 0) FROM attachments")
}

fn row_to_attachment_state(row: &Row) -> rusqlite::Result<(AttachmentMeta, usize)> {
    Ok((row_to_attachment_meta(row)?, row.get::<_, i64>(8)? as usize))
}

fn row_to_attachment_meta(row: &Row) -> rusqlite::Result<AttachmentMeta> {
    Ok(AttachmentMeta {
        id: row.get(0)?,
        entry_id: row.get(1)?,
        name: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
        mime: row.get(3)?,
        size: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
        deleted_at: row.get(7)?,
    })
}

fn row_to_attachment(row: &Row) -> rusqlite::Result<Attachment> {
    Ok(Attachment {
        meta: row_to_attachment_meta(row)?,
        blob: row.get::<_, Option<Vec<u8>>>(8)?.unwrap_or_default(),
    })
}

// One full-row write that keeps the record's own timestamps — the shape both
// sync-in paths (import, merge_records) need.
fn verbatim_upsert() -> String {
    format!(
        "INSERT INTO entries ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)
         ON CONFLICT(id) DO UPDATE SET
           kind=excluded.kind, title=excluded.title, tags=excluded.tags,
           url_host=excluded.url_host, created_at=excluded.created_at,
           updated_at=excluded.updated_at, deleted_at=excluded.deleted_at,
           payload=excluded.payload, card_brand=excluded.card_brand,
           favorite=excluded.favorite, has_passkey=excluded.has_passkey,
           file_name=excluded.file_name, var_count=excluded.var_count,
           username=excluded.username, doc_type=excluded.doc_type,
           doc_country=excluded.doc_country, url_hosts=excluded.url_hosts,
           template=excluded.template"
    )
}

// The total order the merge picks winners by; see `merge_records`.
fn rank(r: &Record) -> (i64, u8, [u8; 32]) {
    (r.updated_at, derived_rank(r), record_hash(r))
}

// A row [`VaultStore::purge`] has emptied. An ordinary tombstone keeps its
// payload (`delete` only stamps `deleted_at`), so "tombstoned and content-free"
// is exactly "permanently deleted" — the same test `list_deleted` filters on.
fn is_purged(rec: &Record) -> bool {
    rec.deleted_at.is_some() && rec.payload.is_empty()
}

fn exec_record(stmt: &mut Statement, r: &Record) -> rusqlite::Result<usize> {
    stmt.execute(params![
        r.id,
        r.kind,
        r.title,
        r.tags,
        r.url_host,
        r.created_at,
        r.updated_at,
        r.deleted_at,
        r.payload,
        r.card_brand,
        r.favorite,
        r.has_passkey,
        r.file_name,
        r.var_count,
        r.username,
        r.doc_type,
        r.doc_country,
        r.url_hosts,
        r.template,
    ])
}

fn row_to_record(row: &Row) -> rusqlite::Result<Record> {
    Ok(Record {
        id: row.get(0)?,
        kind: row.get(1)?,
        title: row.get(2)?,
        tags: row.get(3)?,
        url_host: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
        deleted_at: row.get(7)?,
        payload: row.get(8)?,
        card_brand: row.get(9)?,
        favorite: row.get(10)?,
        has_passkey: row.get(11)?,
        file_name: row.get(12)?,
        var_count: row.get(13)?,
        username: row.get(14)?,
        doc_type: row.get(15)?,
        doc_country: row.get(16)?,
        url_hosts: row.get(17)?,
        template: row.get(18)?,
    })
}

const AUDIT_COLS: &str = "id, writer_id, seq, ts_ms, prev_hash, hash, actor_kind, actor_id, \
                          actor_name, run_id, acting_for, grant_id, item_id, target, mode, \
                          approval, approver, event, detail";

// A row's columns in `AUDIT_COLS` order, as both the insert and the merge bind
// them.
fn audit_params(rec: &AuditRecord) -> [&dyn rusqlite::ToSql; 19] {
    [
        &rec.id,
        &rec.writer_id,
        &rec.seq,
        &rec.ts_ms,
        &rec.prev_hash,
        &rec.hash,
        &rec.actor_kind,
        &rec.actor_id,
        &rec.actor_name,
        &rec.run_id,
        &rec.acting_for,
        &rec.grant_id,
        &rec.item_id,
        &rec.target,
        &rec.mode,
        &rec.approval,
        &rec.approver,
        &rec.event,
        &rec.detail,
    ]
}

fn row_to_audit(row: &Row) -> rusqlite::Result<AuditRecord> {
    Ok(AuditRecord {
        id: row.get(0)?,
        writer_id: row.get(1)?,
        seq: row.get(2)?,
        ts_ms: row.get(3)?,
        prev_hash: row.get(4)?,
        hash: row.get(5)?,
        actor_kind: row.get(6)?,
        actor_id: row.get(7)?,
        actor_name: row.get(8)?,
        run_id: row.get(9)?,
        acting_for: row.get(10)?,
        grant_id: row.get(11)?,
        item_id: row.get(12)?,
        target: row.get(13)?,
        mode: row.get(14)?,
        approval: row.get(15)?,
        approver: row.get(16)?,
        event: row.get(17)?,
        detail: row.get(18)?,
    })
}

const VERSION_COLS: &str = "id, entry_id, replaced_at, payload";

fn row_to_version(row: &Row) -> rusqlite::Result<EntryVersion> {
    Ok(EntryVersion {
        id: row.get(0)?,
        entry_id: row.get(1)?,
        replaced_at: row.get(2)?,
        payload: row.get(3)?,
    })
}

fn row_to_meta(row: &Row) -> rusqlite::Result<EntryMeta> {
    Ok(EntryMeta {
        id: row.get(0)?,
        kind: row.get(1)?,
        title: row.get(2)?,
        tags: row.get(3)?,
        url_host: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
        deleted_at: row.get(7)?,
        card_brand: row.get(8)?,
        favorite: row.get(9)?,
        has_passkey: row.get(10)?,
        file_name: row.get(11)?,
        var_count: row.get(12)?,
        username: row.get(13)?,
        doc_type: row.get(14)?,
        doc_country: row.get(15)?,
        url_hosts: row.get(16)?,
        template: row.get(17)?,
        has_history: row.get(18)?,
    })
}

// SQLCipher cannot tell a wrongly-keyed file from a corrupt one: both come back
// as SQLITE_NOTADB from the first read of the header. On a database that
// already existed, a key we chose ourselves is by far the likelier cause, so it
// is named as such — and on a fresh file the header is ours, so it is not.
// Every other failure keeps its own error and stays out of "wrong password".
fn wrong_key_or(existed: bool, e: rusqlite::Error) -> StoreError {
    let not_a_db = matches!(
        &e,
        rusqlite::Error::SqliteFailure(err, _) if err.code == rusqlite::ErrorCode::NotADatabase
    );
    if existed && not_a_db {
        StoreError::WrongKey
    } else {
        StoreError::Sqlite(e)
    }
}

// `PRAGMA key` / `PRAGMA rekey` with the raw key spelled as hex. The statement
// *is* the key in another alphabet, so it is zeroized when dropped rather than
// left on the heap for the allocator to hand out later — as is the hex it is
// assembled from.
fn key_pragma(pragma: &str, key: &[u8]) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut hex = Zeroizing::new(String::with_capacity(key.len() * 2));
    for byte in key {
        // Writing into a `String` cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    Zeroizing::new(format!("PRAGMA {pragma} = \"x'{}'\";", *hex))
}

// Make the database file owner-only *before* SQLite opens it. A path with
// nothing at it is created empty — which SQLite reads as a new database — with
// the mode, or on Windows the owner-only DACL, already in force; a file that
// exists is tightened in place. On Unix the `-wal` and `-shm` siblings need
// nothing of their own: SQLite creates them with the main file's
// permissions. On Windows it creates them under the folder's, and
// `restrict_siblings` narrows them once the open has made them.
//
// A portable copy on Windows is left under its folder's permissions
// (`portable`), and SQLite creates the file itself.
//
// This replaces a `chmod` that used to run after the open and the migrations,
// by which point the file (and, in WAL mode, its log) had already spent the
// whole open under the umask's mode.
fn restrict(path: &Path) -> Result<()> {
    #[cfg(windows)]
    if portable() {
        return Ok(());
    }
    match crate::owner_only::create_new(path) {
        Ok(_created) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            tighten(path);
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

// An existing file, best effort: a vault that cannot be narrowed still opens.
#[cfg(unix)]
fn tighten(path: &Path) {
    set_mode(path, 0o600);
}

#[cfg(windows)]
fn tighten(path: &Path) {
    if let Err(e) = crate::owner_only::restrict(path) {
        log::warn!("{} keeps the folder's permissions: {e}", path.display());
    }
}

// Whether this is a portable copy, whose drive is carried from one machine
// to the next. The DACL names the account that made the file, which another
// machine does not have: a database under it would open nowhere else. What
// protects a portable vault is its encryption.
#[cfg(windows)]
fn portable() -> bool {
    crate::layout::portable_root().is_some()
}

// The `-wal` and `-shm` beside the database at `path`, as SQLite left them
// after an open: there while a connection is, and gone after the last one
// closes, so each open narrows its own.
#[cfg(windows)]
fn restrict_siblings(path: &Path) {
    if portable() {
        return;
    }
    for suffix in ["-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let sibling = Path::new(&name);
        if sibling.exists() {
            tighten(sibling);
        }
    }
}

/// Create `path` (and its parents) as a directory only the current user may
/// enter. The vault directory and every workspace directory are made this way.
pub fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    set_mode(path, 0o700);
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

// `migrate` is private and takes its list as an argument, so its rollback can
// be driven here with a list that fails partway.
#[cfg(test)]
mod migrate_tests {
    use super::*;

    // What `migrate` promises: a step that fails takes the steps that ran
    // before it in the same call back out, and the version stays where it was.
    #[test]
    fn a_failed_migration_leaves_the_schema_and_its_version_untouched() {
        let dir = std::env::temp_dir().join(format!("rowel-migrate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("plain.db");
        let first = "CREATE TABLE a (x);";
        {
            let mut conn = Connection::open(&path).unwrap();
            migrate(&mut conn, 0, &[first]).unwrap();
            // The second step succeeds; the third fails on the table the first made.
            let failing = [first, "CREATE TABLE b (y);", first];
            assert!(migrate(&mut conn, 1, &failing).is_err());
        }

        let conn = Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 1);
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(tables, ["a"]);
    }

    const CARRIED: &str = "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE entries (id TEXT PRIMARY KEY, payload BLOB);";

    // What lets an older build keep syncing with a newer one: a migration
    // that changes nothing sync carries leaves the floor where it was. The
    // device-local tables are the image caches and items' past versions.
    #[test]
    fn an_index_or_a_device_local_table_leaves_the_reader_floor_alone() {
        let list = [
            CARRIED,
            "CREATE INDEX entries_payload ON entries (payload);",
            "CREATE TABLE favicons (host TEXT PRIMARY KEY, uri TEXT);",
            "ALTER TABLE favicons ADD COLUMN fetched_at INTEGER;",
            "CREATE TABLE entry_versions (id INTEGER PRIMARY KEY, payload BLOB);",
        ];
        assert_eq!(floor_of(&list).unwrap(), 1);
    }

    // And what stops one that would read the vault wrong: a new column, a new
    // table, or a table rebuilt under its old name each raise it.
    #[test]
    fn a_change_to_what_sync_carries_raises_the_reader_floor() {
        let column = "ALTER TABLE entries ADD COLUMN favorite INTEGER NOT NULL DEFAULT 0;";
        let table = "CREATE TABLE attachments (id TEXT PRIMARY KEY, blob BLOB);";
        let rebuilt = "CREATE TABLE rebuilt (id TEXT, payload BLOB);
             INSERT INTO rebuilt SELECT * FROM entries;
             DROP TABLE entries;
             ALTER TABLE rebuilt RENAME TO entries;";
        let index = "CREATE INDEX entries_payload ON entries (payload);";

        assert_eq!(floor_of(&[CARRIED, column]).unwrap(), 2);
        assert_eq!(floor_of(&[CARRIED, index, table]).unwrap(), 3);
        assert_eq!(floor_of(&[CARRIED, rebuilt, index]).unwrap(), 2);
    }

    // The real list replays, so the floor is worked out rather than fallen
    // back on, and a fresh vault carries it. It never goes down: the columns
    // for a login's websites and a custom item's template were migration 15.
    #[test]
    fn a_vault_carries_the_floor_its_migrations_work_out_to() {
        let floor = floor_of(&migration_list()).unwrap();
        assert!((15..=schema_version()).contains(&floor), "floor {floor}");
        assert_eq!(reader_floor(), floor);

        let dir = std::env::temp_dir().join(format!("rowel-floor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = SqliteStore::open(&dir.join("vault.db"), &[0x11; 32]).unwrap();
        let conn = store.lock().unwrap();
        assert_eq!(stamped_floor(&conn, schema_version()).unwrap(), Some(floor));
    }

    // No migration runs on a vault already at this schema, and it still ends
    // up with the floor: one a build from before floors left without any, or
    // one carrying a floor this build does not work out to.
    #[test]
    fn opening_a_vault_already_at_this_schema_gives_it_the_floor() {
        let dir = std::env::temp_dir().join(format!("rowel-keep-floor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.db");
        let key = [0x11; 32];

        for left in [None, Some(1)] {
            SqliteStore::open(&path, &key)
                .unwrap()
                .set_reader_floor(left)
                .unwrap();

            let store = SqliteStore::open(&path, &key).unwrap();
            let conn = store.lock().unwrap();
            assert_eq!(
                stamped_floor(&conn, schema_version()).unwrap(),
                Some(reader_floor())
            );
        }
    }

    // The columns for a login's websites and a custom item's template are
    // something sync carries, so the migration adding them is the floor:
    // nothing older reads a vault from here on.
    #[test]
    fn the_website_hosts_and_template_columns_raise_the_floor_to_their_migration() {
        let list = migration_list();
        let at = list
            .iter()
            .position(|sql| sql.contains("ADD COLUMN url_hosts"))
            .expect("the migration that adds url_hosts")
            + 1;
        assert_eq!(floor_of(&list[..at]).unwrap(), at as i64);
        assert!(floor_of(&list[..at - 1]).unwrap() < at as i64);
        assert!(reader_floor() >= at as i64);
    }

    // Items' past versions are this device's own, so the migration adding
    // their table leaves the floor where the website columns put it: at 15,
    // one below this schema.
    #[test]
    fn the_item_history_table_leaves_the_floor_at_15() {
        let list = migration_list();
        let at = list
            .iter()
            .position(|sql| sql.contains("CREATE TABLE entry_versions"))
            .expect("the migration that adds entry_versions")
            + 1;
        assert_eq!(at, 16);
        assert_eq!(floor_of(&list[..at - 1]).unwrap(), 15);
        assert_eq!(floor_of(&list[..at]).unwrap(), 15);
        assert_eq!(reader_floor(), 15);
    }

    // A build from before the floor, handed a snapshot this build packed, is
    // told the vault needs a newer version — the same refusal an older phone
    // gets from any newer build that changed what sync carries — rather than
    // reading the rows without the columns it does not have. A build at the
    // floor, one migration behind this one, reads it: what it lacks is the
    // history table, which no snapshot is read for.
    #[test]
    fn a_build_before_the_floor_refuses_this_builds_snapshot_and_one_at_it_reads_it() {
        let dir = std::env::temp_dir().join(format!("rowel-older-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let key = [0x11; 32];
        let store = SqliteStore::open(&dir.join("vault.db"), &key).unwrap();
        let list = migration_list();
        let floor = reader_floor() as usize;
        let copy = |name: &str| {
            let snapshot = dir.join(name);
            store.snapshot_to(&snapshot, &key).unwrap();
            snapshot
        };

        assert!(matches!(
            connect_as(
                &copy("before.db"),
                &key,
                Opened::Snapshot,
                &list[..floor - 1]
            ),
            Err(StoreError::SchemaNewer)
        ));
        assert_eq!(floor, list.len() - 1);
        assert!(connect_as(&copy("at.db"), &key, Opened::Snapshot, &list[..floor]).is_ok());
        assert!(SqliteStore::open_snapshot(&copy("this.db"), &key).is_ok());
    }

    // A read of one event's recent rows goes by the index that leads with
    // the event, so its cost is that event's rows in the window, not the
    // window's.
    #[test]
    fn a_recent_read_of_one_event_goes_by_the_event_index() {
        let dir = std::env::temp_dir().join(format!("rowel-audit-index-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = SqliteStore::open(&dir.join("vault.db"), &[0x11; 32]).unwrap();
        let conn = store.lock().unwrap();
        let plan: Vec<String> = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN SELECT {AUDIT_COLS} FROM audit WHERE ts_ms >= ?1 AND event IN (?3)
                 ORDER BY ts_ms DESC, writer_id, seq DESC LIMIT ?2"
            ))
            .unwrap()
            .query_map(rusqlite::params![0, 10, "exposed"], |r| r.get(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            plan.iter().any(|step| step.contains("audit_event_ts")),
            "{plan:?}"
        );
    }
}

// Lives here rather than in `store::tests` because it drives a second raw
// connection at the same key, which needs this module's private helpers.
#[cfg(test)]
mod checkpoint_tests {
    use super::*;

    const KEY: &[u8] = &[0x11; 32];

    /// A checkpoint that cannot complete must fail the rekey, not be swallowed:
    /// the caller records the new KDF params and drops its rollback snapshot on
    /// success, so a silent partial checkpoint would leave a vault whose main
    /// file still opens under the previous password.
    #[test]
    fn rekey_fails_when_the_checkpoint_cannot_complete() {
        let dir = std::env::temp_dir().join(format!("rowel-checkpoint-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        create_private_dir(&dir).unwrap();
        let path = dir.join("vault.db");
        let store = SqliteStore::open(&path, KEY).unwrap();
        store.meta_set("k", "v").unwrap();
        // Report the blocked checkpoint at once instead of sitting out the
        // connection's five-second busy timeout first.
        store
            .lock()
            .unwrap()
            .execute_batch("PRAGMA busy_timeout = 0;")
            .unwrap();

        // A second connection parked in a read transaction: in WAL mode its
        // read-mark keeps the log from being reset, so the TRUNCATE checkpoint
        // reports itself busy instead of erroring out.
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch(&key_pragma("key", KEY)).unwrap();
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM meta;")
            .unwrap();

        let err = store.rekey(&[0x22; 32]).unwrap_err();
        assert!(
            err.to_string().contains("WAL checkpoint did not complete"),
            "expected a checkpoint failure, got: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

// Parking: no connection held between uses, and every use still works.
#[cfg(test)]
mod park_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const KEY: &[u8] = &[0x33; 32];

    fn tmp_db() -> std::path::PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rowel-park-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        create_private_dir(&dir).unwrap();
        dir.join("vault.db")
    }

    // SQLite removes the `-shm` when the last connection to a WAL database
    // closes, so its absence is the observable for "no connection, and so no
    // lock, is held".
    fn shm(path: &Path) -> std::path::PathBuf {
        let mut name = path.file_name().unwrap().to_os_string();
        name.push("-shm");
        path.with_file_name(name)
    }

    #[test]
    fn a_parked_store_holds_no_connection_between_uses_and_still_works() {
        let path = tmp_db();
        let store = SqliteStore::open(&path, KEY).unwrap();
        store.meta_set("before", "1").unwrap();
        assert!(shm(&path).exists(), "an open WAL connection has its -shm");

        store.park(KEY);
        assert!(store.is_parked());
        assert!(!shm(&path).exists(), "parking closed the connection");

        // Reads and writes work while parked, each on a connection of its own
        // that is closed again as it finishes.
        assert_eq!(store.meta_get("before").unwrap().as_deref(), Some("1"));
        assert!(!shm(&path).exists());
        store.meta_set("during", "2").unwrap();
        store.meta_set_many(&[("a", "x"), ("b", "y")]).unwrap();
        assert!(!shm(&path).exists());
        assert_eq!(store.meta_get("during").unwrap().as_deref(), Some("2"));
        assert_eq!(store.meta_get("b").unwrap().as_deref(), Some("y"));

        // Unparked, the next use opens a connection and keeps it.
        store.unpark();
        assert!(!store.is_parked());
        assert_eq!(store.meta_get("a").unwrap().as_deref(), Some("x"));
        assert!(shm(&path).exists(), "a kept connection is back");
        assert_eq!(store.meta_get("before").unwrap().as_deref(), Some("1"));
    }

    // The store as it was: unparking one that was never parked, and parking
    // one twice, leave it working and hold nothing they should not.
    #[test]
    fn unparking_an_open_store_and_parking_twice_are_harmless() {
        let path = tmp_db();
        let store = SqliteStore::open(&path, KEY).unwrap();
        store.unpark();
        store.meta_set("k", "v").unwrap();
        assert!(shm(&path).exists());

        store.park(KEY);
        store.park(KEY);
        assert!(!shm(&path).exists());
        assert_eq!(store.meta_get("k").unwrap().as_deref(), Some("v"));
        assert!(!shm(&path).exists());
    }

    // A password change while parked: the uses after it open with the key the
    // file now takes, not the one it was parked with.
    #[test]
    fn a_rekey_while_parked_carries_the_new_key_into_the_next_use() {
        let path = tmp_db();
        let store = SqliteStore::open(&path, KEY).unwrap();
        store.meta_set("k", "v").unwrap();
        store.park(KEY);

        let new_key = &[0x44; 32];
        store.rekey(new_key).unwrap();
        assert_eq!(store.meta_get("k").unwrap().as_deref(), Some("v"));
        assert!(!shm(&path).exists());

        // And the file really is under the new key.
        drop(store);
        assert!(matches!(
            SqliteStore::open(&path, KEY).err(),
            Some(StoreError::WrongKey)
        ));
        let reopened = SqliteStore::open(&path, new_key).unwrap();
        assert_eq!(reopened.meta_get("k").unwrap().as_deref(), Some("v"));
    }
}

// On desktop, SQLite's memory is locked and wiped from the first open on.
#[cfg(all(test, not(any(target_os = "ios", target_os = "android"))))]
mod memory_tests {
    use super::*;

    #[test]
    fn an_open_store_has_sqlcipher_lock_and_wipe_sqlites_memory() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("vault.db"), &[0x66; 32]).unwrap();
        let on: String = store
            .lock()
            .unwrap()
            .query_row("PRAGMA cipher_memory_security", [], |r| r.get(0))
            .unwrap();
        assert_eq!(on, "1");
    }
}

// The database's DACL on Windows, where SQLite's own files are made without
// one.
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use crate::owner_only::dacl::assert_owner_only;

    const KEY: &[u8] = &[0x55; 32];

    #[test]
    fn a_new_database_and_the_files_beside_it_are_the_users_and_systems_alone() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("vault.db"), KEY).unwrap();
        store.meta_set("k", "v").unwrap();
        for file in ["vault.db", "vault.db-wal", "vault.db-shm"] {
            assert_owner_only(&dir.path().join(file));
        }
    }

    // One an older build left under the folder's permissions is narrowed
    // when it is opened, and opens as before.
    #[test]
    fn an_existing_database_is_narrowed_when_it_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(&key_pragma("key", KEY)).unwrap();
            conn.execute_batch("CREATE TABLE t (x);").unwrap();
        }

        let store = SqliteStore::open(&path, KEY).unwrap();
        store.meta_set("k", "v").unwrap();
        for file in ["vault.db", "vault.db-wal", "vault.db-shm"] {
            assert_owner_only(&dir.path().join(file));
        }
        drop(store);
        let reopened = SqliteStore::open(&path, KEY).unwrap();
        assert_eq!(reopened.meta_get("k").unwrap().as_deref(), Some("v"));
    }
}
