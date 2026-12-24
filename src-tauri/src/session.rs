//! The unlocked vault: the in-memory session, and the vault-opening helpers
//! every command reaches for.

use std::path::Path;

use tauri::{AppHandle, Manager};

use crate::crypto::{self, Cryptor, KdfParams, PayloadCipher, VaultKey};
use crate::error::{Error, Result};
use crate::events;
use crate::keyslots::HeldKey;
use crate::models::EntryMetaDto;
use crate::mutex::Mutex;
use crate::state::AppState;
use crate::storage;
use crate::store::{EntryMeta, Record, SqliteStore, StoreError, VaultStore};

/// Which session the vault is in.
///
/// Advanced every time the key changes hands — an unlock, a lock, a password
/// change, a workspace switch, a whole-vault operation taking the store out —
/// so work prepared against one session can tell, at the moment it writes,
/// that the session it was prepared for is no longer the one in front of it.
/// The alternative, holding the session mutex from preparation to write, is
/// what stalled every single-row command behind an import or a rekey.
///
/// The webview compares it too: unlock results and `vault:locked` carry it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Epoch(u64);

impl From<Epoch> for u64 {
    fn from(epoch: Epoch) -> u64 {
        epoch.0
    }
}

/// The key and store, out of the session for a whole-vault operation (a
/// password change, a workspace being created beside it).
///
/// While a lease is out the session reads as locked to every other command
/// and as *live* to the auto-lock (`Session::is_live`), so a blur still arms
/// the timer and a lock still ends the session. Handing the lease back —
/// [`Session::restore`] as it was, or [`Session::adopt`] as what it became —
/// only succeeds if nothing ended the session in between; otherwise the vault
/// stays as the lock left it and the key is dropped, not re-installed.
pub struct Lease {
    pub key: VaultKey,
    pub store: SqliteStore,
    sync_configured: bool,
    claim: Claim,
}

/// Proof that a lease was taken from a particular session, kept by the
/// operation while the key and store themselves are away being worked on.
pub struct Claim {
    epoch: Epoch,
}

/// Taken before an open's slow part (derive, prompt, restore); the open is
/// refused if a lock landed since, even one that found nothing to seal.
#[derive(Clone, Copy, Debug)]
pub struct Ticket {
    epoch: Epoch,
}

impl Lease {
    /// The key and store to work on, and the claim to hand the result back with.
    pub fn split(self) -> (VaultKey, SqliteStore, bool, Claim) {
        (self.key, self.store, self.sync_configured, self.claim)
    }
}

// In-memory session. The vault key never leaves Rust; the frontend only ever
// receives non-secret entry metadata for the list and one decrypted entry at a
// time (reveal). The open, encrypted store handle lives here, not a decrypted
// vault: the session keeps no unsealed item, and each operation unseals what it
// needs for as long as it runs, which for the Health audit is every item, one
// at a time.
//
// The key and store are private on purpose: the only way to take them out of a
// live session is a [`Lease`], which is what lets a lock that lands while they
// are away win over the operation that took them.
#[derive(Default)]
pub struct Session {
    // The active vault key (Argon2id master or legacy secret), in the locked
    // region (`crate::keyslots`), in the slot the keyring holds the same
    // workspace's key in. Freed and wiped with its last holder.
    key: Option<Resident>,
    // The open SQLCipher store. Dropped (connection closed) on lock.
    store: Option<SqliteStore>,
    pub sync_configured: bool,
    epoch: u64,
    // A lease is out. Reads as locked to commands, as live to the auto-lock.
    held_out: bool,
    // iOS: the app is in the background, and the store is to hold no
    // connection between uses (`set_background`). About the app, not the
    // session: a lock and an unlock leave it as it is.
    backgrounded: bool,
}

/// The session's key at rest: its material in a locked slot, and which kind
/// of key that material is. A [`VaultKey`] is made from it for each use and
/// scrubbed after.
struct Resident {
    material: HeldKey,
    argon2: bool,
}

impl Resident {
    fn hold(key: VaultKey) -> Self {
        Self {
            material: HeldKey::new(key.biometric_material()),
            argon2: matches!(key, VaultKey::Argon2 { .. }),
        }
    }

    fn key(&self) -> Result<VaultKey> {
        Ok(VaultKey::from_material(
            self.material.material()?,
            self.argon2,
        ))
    }
}

#[cfg(all(test, desktop))]
impl Session {
    pub fn held_for_test(&self) -> Option<&HeldKey> {
        self.key.as_ref().map(|resident| &resident.material)
    }
}

impl Session {
    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    /// Unlocked, or held out by an operation that means to hand it back: there
    /// is a session to lock. What the auto-lock asks, so a blur during a rekey
    /// still arms the timer, and a timer that fires still ends the session the
    /// rekey would otherwise have restored past its timeout.
    pub fn is_live(&self) -> bool {
        self.key.is_some() || self.held_out
    }

    /// A lease is out: the key and store are away with a whole-vault
    /// operation, to be handed back (`adopt`, `restore`). What the iOS
    /// background asks, since a store that is away cannot be parked until it
    /// comes back. Only iOS has a caller (`background`).
    #[cfg_attr(not(target_os = "ios"), allow(dead_code))]
    pub fn is_held_out(&self) -> bool {
        self.held_out
    }

    pub fn epoch(&self) -> Epoch {
        Epoch(self.epoch)
    }

    // The key is changing hands: whatever was prepared against the old session
    // is stale, and any lease out is orphaned.
    fn advance(&mut self) {
        self.epoch += 1;
        self.held_out = false;
    }

    // The held vault key, or fail if locked: a copy out of the locked region
    // for the caller's one operation, scrubbed when it drops.
    pub fn key(&self) -> Result<VaultKey> {
        self.key.as_ref().ok_or(Error::Locked)?.key()
    }

    // The per-entry payload cipher for this session, or fail if locked.
    pub fn payload_cipher(&self) -> Result<PayloadCipher> {
        Ok(self.key()?.payload_cipher())
    }

    // The legacy Cryptor. Live: it seals the Drive token file, the shares this
    // vault publishes, and the `.swftx` backups it reads.
    pub fn cryptor(&self) -> Result<Cryptor> {
        Ok(self.key()?.cryptor())
    }

    // Borrow the open store, or fail if locked.
    pub fn store(&self) -> Result<&SqliteStore> {
        self.store.as_ref().ok_or(Error::Locked)
    }

    /// The open store, provided this is still the session `epoch` was read
    /// from. What a write that was prepared outside the lock — records sealed
    /// under a cipher captured earlier — asks for: a password change that
    /// landed in between re-keyed the vault, and rows sealed under the old key
    /// would be accepted by the new store and never open again.
    pub fn store_at(&self, epoch: Epoch) -> Result<&SqliteStore> {
        if self.epoch() != epoch {
            return Err(Error::StaleSession);
        }
        self.store()
    }

    pub fn ticket(&self) -> Ticket {
        Ticket {
            epoch: self.epoch(),
        }
    }

    /// Installs the key and store unless the session moved since `ticket`.
    #[must_use]
    fn open(
        &mut self,
        ticket: Ticket,
        key: VaultKey,
        store: SqliteStore,
        sync_configured: bool,
    ) -> Option<Epoch> {
        if self.epoch() != ticket.epoch {
            return None;
        }
        self.install(key, store, sync_configured);
        Some(self.epoch())
    }

    #[cfg(test)]
    pub fn set(&mut self, key: VaultKey, store: SqliteStore, sync_configured: bool) {
        self.install(key, store, sync_configured);
    }

    fn install(&mut self, key: VaultKey, store: SqliteStore, sync_configured: bool) {
        self.advance();
        self.key = Some(Resident::hold(key));
        self.store = Some(store);
        self.sync_configured = sync_configured;
        self.place();
    }

    /// iOS: the app went to the background (`on`) or came back. In the
    /// background the store keeps no connection between uses
    /// (`SqliteStore::park`), so a suspended process holds no lock on a file
    /// in the App Group container — which iOS ends it for (`0xdead10cc`),
    /// and would again whenever the AutoFill extension opened the vault
    /// behind it. The key stays: the vault is as unlocked as it was, and the
    /// auto-lock's clock is what ends that. A store that arrives while
    /// backgrounded — an unlock finishing as the user swipes away, a lease
    /// coming back — is parked as it arrives (`place`).
    ///
    /// Only iOS has a caller (`background`); the rule itself is platform-free
    /// and tested on every one.
    #[cfg_attr(not(target_os = "ios"), allow(dead_code))]
    pub fn set_background(&mut self, on: bool) {
        self.backgrounded = on;
        self.place();
    }

    // The held store, parked or not as the background state says.
    fn place(&self) {
        let (Some(key), Some(store)) = (&self.key, &self.store) else {
            return;
        };
        if self.backgrounded {
            // Parking needs the key: if the region will not unseal, the store
            // stays open as it was.
            let Ok(key) = key.key() else {
                return;
            };
            store.park(&*key.sqlcipher_key());
        } else {
            store.unpark();
        }
    }

    // Drop the in-memory key and close the store. Every lock path ends here,
    // including one that lands while a lease is out: the lease then has nothing
    // to come back to.
    fn clear(&mut self) {
        self.advance();
        self.key = None;
        self.store = None;
        self.sync_configured = false;
    }

    #[cfg(test)]
    pub fn clear_for_test(&mut self) {
        self.clear();
    }

    /// Take the key and store out for a whole-vault operation. Fails if locked.
    pub fn take_out(&mut self) -> Result<Lease> {
        let key = self.key.as_ref().ok_or(Error::Locked)?.key()?;
        self.key = None;
        let store = self.store.take().ok_or(Error::Locked)?;
        let sync_configured = self.sync_configured;
        self.advance();
        self.held_out = true;
        Ok(Lease {
            key,
            store,
            sync_configured,
            claim: Claim {
                epoch: self.epoch(),
            },
        })
    }

    /// Install `key` and `store` as the continuation of the session `claim` was
    /// taken from — a rekeyed vault, or a new one created beside it. Only if
    /// nothing ended that session in between: a lock that landed while the
    /// lease was out wins, the material is dropped here, and the vault stays
    /// locked. Returns whether it was adopted.
    pub fn adopt(
        &mut self,
        claim: Claim,
        key: VaultKey,
        store: SqliteStore,
        sync_configured: bool,
    ) -> bool {
        if !self.held_out || self.epoch() != claim.epoch {
            return false;
        }
        self.held_out = false;
        self.key = Some(Resident::hold(key));
        self.store = Some(store);
        self.sync_configured = sync_configured;
        self.place();
        true
    }

    /// Put a lease back exactly as it was taken, under the same rule as `adopt`.
    pub fn restore(&mut self, lease: Lease) -> bool {
        let (key, store, sync_configured, claim) = lease.split();
        self.adopt(claim, key, store, sync_configured)
    }
}

/// End the session and say so, if there is one to end.
///
/// Sealing the vault and announcing it are one act: the `lock` command, the
/// inactivity auto-lock, the tray, the E2E reset and a failed rekey's rollback
/// all end here, and a workspace switch emits the same event once its paths
/// have moved. So `vault:locked` is the one signal the frontend reacts to.
/// Before this, only the auto-lock announced itself and each of the others left
/// the webview to guess it had happened — which is how the same "drop
/// everything and show the lock screen" ended up written three times over
/// there.
///
/// The check and the clear happen under one guard. Checked first and cleared
/// later, an idle timer coming due in the gap between an unlock's check and
/// its open would clear the session that unlock had just opened and send the
/// user straight back to the lock screen. Returns whether anything was sealed;
/// a vault already locked has nothing to announce.
pub fn lock(app: &AppHandle) -> bool {
    end(app, false, |_| true)
}

/// [`lock`], announced even with nothing to seal: the user asked for the lock screen.
pub fn lock_on_request(app: &AppHandle) {
    end(app, true, |_| true);
}

/// A lock decided earlier (an idle deadline, a long absence): seals only if
/// `still` holds under the guard, and otherwise leaves no trace.
pub fn lock_if(app: &AppHandle, still: impl FnOnce(&Session) -> bool) -> bool {
    let state = app.state::<AppState>();
    end(app, false, |session| {
        lock_applies(session, &state.keyring, still)
    })
}

/// `still` is always asked, so what it consumes (a blur) is consumed either way.
pub(crate) fn lock_applies(
    session: &Session,
    keyring: &Mutex<crate::appkey::Keyring>,
    still: impl FnOnce(&Session) -> bool,
) -> bool {
    let holds = still(session);
    let open = session.is_live() || !keyring.lock().is_empty();
    holds && open
}

fn end(app: &AppHandle, announce: bool, applies: impl FnOnce(&Session) -> bool) -> bool {
    let workspace = crate::workspace::active_id(app);
    let state = app.state::<AppState>();
    let (sealed, ended) = {
        let mut session = state.session.lock();
        if !applies(&session) {
            return false;
        }
        let sealed = seal_in(&mut session, &state.keyring);
        let ended = (sealed.live || sealed.held).then(|| announce_ended(app));
        (sealed, ended)
    };
    if let Some(count) = sealed.count {
        crate::workspace::record_item_count(app, &workspace, count);
    }
    let was_open = ended.is_some();
    // The epoch read under the sealing guard; a later read could be a newer open's.
    if was_open || announce {
        events::vault_locked(app, sealed.epoch);
    }
    // Last, with the vault sealed and the lock screen told: the clipboard is
    // reached through its plugin's lock, the one on this path that is not ours
    // and that a panic under it closes.
    if let Some(ended) = ended {
        ended.finish(app);
    }
    was_open
}

#[must_use]
pub fn open(
    app: &AppHandle,
    ticket: Ticket,
    key: VaultKey,
    store: SqliteStore,
    sync_configured: bool,
) -> Option<Epoch> {
    let state = app.state::<AppState>();
    let mut session = state.session.lock();
    let opened = session.open(ticket, key, store, sync_configured)?;
    announce_opened(app);
    Some(opened)
}

/// A created or restored workspace takes over the leased session. The lease
/// is what makes it a continuation — a lock that landed while it was out
/// wins (`Session::adopt`) — but the lockbox open is another one, so it is
/// told as a switch tells it: the end of the session the lease was taken
/// from, then the open of this one. What belonged to the lockbox left goes
/// with it — its agent grants and switches, the extensions' sign-ins under
/// them — and none of it is carried into the new one. A rekey of the same
/// vault hands its lease back with `Session::adopt` alone: the lockbox open
/// is still the one that was, and what it holds stays.
#[must_use]
pub fn continue_lease(
    app: &AppHandle,
    claim: Claim,
    key: VaultKey,
    store: SqliteStore,
    sync_configured: bool,
) -> Option<Epoch> {
    let state = app.state::<AppState>();
    let (opened, ended) = {
        let mut session = state.session.lock();
        if !session.adopt(claim, key, store, sync_configured) {
            return None;
        }
        let ended = announce_ended(app);
        announce_opened(app);
        (session.epoch(), ended)
    };
    ended.finish(app);
    Some(opened)
}

/// Ends the session under the caller's guard; the caller finishes the [`Ended`].
pub fn end_in(app: &AppHandle, session: &mut Session) -> Ended {
    session.clear();
    announce_ended(app)
}

/// `vault:locked` for an end not made by [`lock`]. Only under `begin_step`, so
/// no open can land between that end and the epoch read here.
pub fn announce_locked(app: &AppHandle) {
    let epoch = app.state::<AppState>().session.lock().epoch();
    events::vault_locked(app, epoch);
}

pub fn locked_meanwhile() -> Error {
    log::info!("the vault was locked while it was being opened; it stays locked");
    Error::Locked
}

struct Sealed {
    live: bool,
    held: bool,
    count: Option<u32>,
    epoch: Epoch,
}

fn seal_in(session: &mut Session, keyring: &Mutex<crate::appkey::Keyring>) -> Sealed {
    let live = session.is_live();
    // The size the vault is left at, for the lock screen to show while it is
    // sealed — read while the store is still open, recorded once the session
    // guard is let go (the registry's lock is taken before it, never inside).
    // A store out on a lease has nothing to count, and keeps its last one.
    let count = session
        .store()
        .ok()
        .and_then(|store| store.count_live().ok());
    // Even with nothing open: the advanced epoch refuses an unlock still deriving.
    session.clear();
    // The app-level unlock ends with every lock, whichever workspace was open
    // — and whether or not one was: a ring kept across a switch to a workspace
    // it did not hold (`workspace_select`) is a vault open at this level with
    // no session behind it, and a lock has to end that too.
    //
    // Cleared under the session guard, not after it. Everything that puts a
    // key into the ring, or opens a vault from one, takes the session lock
    // first and reads the ring under it (`appkey`, `workspace_select`) — so
    // this either runs wholly before such a step, which then finds the ring
    // empty and stands down, or wholly after it, which it then ends.
    let held = keyring.lock().clear();
    Sealed {
        live,
        held,
        count,
        epoch: session.epoch(),
    }
}

#[cfg(test)]
fn seal(state: &AppState) -> Sealed {
    seal_in(&mut state.session.lock(), &state.keyring)
}

// Called under the session guard that made the change, so announcements keep
// its order. Memory only, and nothing here may take the session lock. Every
// lock the end of a session takes is a `crate::mutex::Mutex` or recovers from
// poison itself, so a panic elsewhere cannot leave a session that will not
// end — all but the clipboard plugin's, which `end` leaves for last.
fn announce_opened(app: &AppHandle) {
    app.state::<crate::grants::PathGrants>().session_opened();
    crate::exchange::session_opened();
    crate::autolock::arm(app);
    // Android's temp files go with every session open and end (`picked`). On
    // open, what was picked or photographed before it has been read already.
    crate::picked::wipe(app);
    #[cfg(desktop)]
    {
        crate::browser::server::hub(app).notify_unlocked();
        crate::org::approvals::start(app);
        crate::nearby::session_opened(app);
        crate::backup::check_soon(app);
    }
}

fn announce_ended(app: &AppHandle) -> Ended {
    app.state::<crate::grants::PathGrants>().session_ended();
    // A recovery code shown and not yet confirmed goes with the session.
    app.state::<AppState>().recovery_kit.lock().clear();
    crate::exchange::session_ended();
    crate::picked::wipe(app);
    crate::autolock::disarm(app);
    #[cfg(desktop)]
    {
        crate::browser::server::hub(app).notify_locked();
        crate::browser::beside::session_ended(app);
        crate::org::approvals::stop();
        crate::agents::clear(app);
        crate::nearby::session_ended(app);
    }
    Ended {
        copies: crate::commands::clipboard::copies(app),
    }
}

/// The clipboard clear, too slow for the guard: run after it, limited to the
/// copies made before the end.
#[must_use]
pub struct Ended {
    copies: u64,
}

impl Ended {
    pub fn finish(self, app: &AppHandle) {
        crate::commands::clipboard::clear_on_lock(app, self.copies);
    }
}

// Defined in the core, where the passkey store needs it too; the commands
// reach it here.
pub use crate::error::store_err;

// Resolve the vault key for `password`: Argon2id when the KDF sidecar is present
// (the current scheme), or the legacy deterministic key when a DB exists without
// a sidecar (interim/dev vaults created before this wiring). Feeds the password
// **directly** to Argon2id — no `hash_secret` pre-hash on this path.
pub fn derive_key(app: &AppHandle, password: &str) -> Result<VaultKey> {
    match storage::read_kdf_sidecar(app)? {
        Some(json) => {
            let params = KdfParams::from_json(&json)?;
            Ok(VaultKey::Argon2 {
                master: crypto::derive(password.as_bytes(), &params)?,
            })
        }
        None => Ok(VaultKey::legacy_from_password(password)),
    }
}

// Open the existing store with `key` and return its handle + entry metadata.
// Only the store's own key-verification failure is reported as a wrong
// password.
pub fn open_with_key(app: &AppHandle, key: &VaultKey) -> Result<(SqliteStore, Vec<EntryMetaDto>)> {
    // An open fails for reasons that have nothing to do with the key — an I/O
    // error, a truncated file, a lock that outlasts `busy_timeout`, a
    // permissions problem — and `unlock` throttles on `InvalidPassword`. Saying
    // "wrong password" to someone whose disk is failing both misdiagnoses it
    // and locks them out for guessing right, so each cause keeps its own name.
    let store =
        SqliteStore::open(&storage::db_path(app)?, &*key.sqlcipher_key()).map_err(|e| match e {
            StoreError::WrongKey => Error::InvalidPassword,
            StoreError::SchemaNewer => Error::VaultTooNew,
            e => Error::Other(format!("could not open the vault: {e}")),
        })?;
    backfill_derived_columns(&store, key);
    let metas = list_metas(&store)?;
    // Every open lands here — password, biometrics, a switch the ring allows —
    // so the lock screen knows the size of any vault opened on this device.
    // No lock held: this runs on the opening thread, ahead of the session.
    crate::workspace::record_item_count(app, &crate::workspace::active_id(app), metas.len() as u32);
    Ok((store, metas))
}

// Open a second connection to the live database, keyed the same way, for one
// long read.
//
// The session's own store may not be borrowed for the length of a pack: a pack
// copies the whole database page by page, and holding the session mutex for that
// blocks every command that only wants a single row — which is what made
// `reveal_entry` stall behind a sync. SQLCipher is happy with a second reader
// (the database is in WAL mode), so the pack reads through one of its own and
// the guard is released the moment this returns.
//
// The caller took the key from the session under the lock, so the connection is
// keyed to the vault as it was at that instant; a re-key landing afterwards
// fails this connection's reads rather than producing a snapshot nobody can
// open.
pub fn open_snapshot_source(app: &AppHandle, key: &[u8]) -> Result<SqliteStore> {
    SqliteStore::open(&storage::db_path(app)?, key).map_err(store_err)
}

// Derivation for the metadata columns added after a row was written: unseal each
// candidate once and stamp what its payload says. Best-effort — a failure just
// leaves the row for the next unlock.
//
// `card_brand` is a candidate while NULL, so that work stops for good once every
// card is stamped. `has_passkey` has no such marker of its own — the column is
// NOT NULL DEFAULT 0, and 0 is also the truth for every login that simply has no
// passkey — so it goes by `url_hosts`, a later column: every build that stamps
// the hosts also derives the flag, and a row from a build that did neither,
// a peer's included, arrives with its hosts NULL. The flag is therefore written
// first, and the hosts are left NULL when that write fails.
//
// A build before that order wrote the two independently, so a row it stamped
// can have its hosts and not its flag. Until `META_PASSKEY_FLAGS` is set, every
// login without the flag is read once more whatever its hosts say.
//
// An env row's `file_name` and `var_count` follow the `card_brand` shape: the
// count is `Some` for every stamped env entry, so a NULL count is the marker,
// and a file that simply has no name stays NULL there without re-running.
// A login's `username` and `url_hosts` follow the same shape, and so does an
// identity's `doc_type` and `doc_country`, with the type as the marker. A
// custom item's `template` needs none: no row of that kind predates the column.
// The derived columns a row's marker says are still to be stamped. A row with
// none is not unsealed at unlock.
struct Unstamped {
    brand: bool,
    env: bool,
    username: bool,
    hosts: bool,
    doc: bool,
}

impl Unstamped {
    fn of(meta: &EntryMeta) -> Self {
        Self {
            brand: meta.kind == "card" && meta.card_brand.is_none(),
            env: meta.kind == "env" && meta.var_count.is_none(),
            username: meta.kind == "login" && meta.username.is_none(),
            hosts: meta.kind == "login" && meta.url_hosts.is_none(),
            doc: meta.kind == "identity" && meta.doc_type.is_none(),
        }
    }

    fn any(&self) -> bool {
        self.brand || self.env || self.username || self.hosts || self.doc
    }
}

/// Set once a pass has found every login's passkey flag in step with its
/// payload: from then on a stamped `url_hosts` says the flag was derived too.
const META_PASSKEY_FLAGS: &str = "passkey_flags_derived";

pub(crate) fn backfill_derived_columns(store: &SqliteStore, key: &VaultKey) {
    let Ok(metas) = store.list() else { return };
    let cipher = key.payload_cipher();
    let recheck_flags = !matches!(store.meta_get(META_PASSKEY_FLAGS), Ok(Some(_)));
    let mut flags_in_step = true;
    for meta in metas {
        let unstamped = Unstamped::of(&meta);
        let recheck = recheck_flags && meta.kind == "login" && !meta.has_passkey;
        if !unstamped.any() && !recheck {
            continue;
        }
        let Unstamped {
            brand: brand_missing,
            env: env_unstamped,
            username: username_unstamped,
            hosts: hosts_unstamped,
            doc: doc_unstamped,
        } = unstamped;
        let Ok(Some(record)) = store.get(&meta.id) else {
            continue;
        };
        let Ok(entry) = cipher.unseal(&record.id, &record.payload) else {
            continue;
        };
        if brand_missing {
            if let Some(brand) = crate::store::migrate::derived_card_brand(&entry) {
                let _ = store.set_card_brand(&meta.id, &brand);
            }
        }
        // Only ever raised here: a stale `true` cannot survive, since every
        // `upsert` recomputes the flag from the payload it is writing.
        let flagged = !(hosts_unstamped || recheck)
            || meta.has_passkey
            || !crate::store::migrate::derived_has_passkey(&entry)
            || store.set_has_passkey(&meta.id, true).is_ok();
        flags_in_step &= flagged;
        if env_unstamped {
            if let Some(count) = crate::store::migrate::derived_var_count(&entry) {
                let name = crate::store::migrate::derived_file_name(&entry);
                let _ = store.set_env_meta(&meta.id, name.as_deref(), count);
            }
        }
        if username_unstamped {
            if let Some(username) = crate::store::migrate::derived_username(&entry) {
                let _ = store.set_username(&meta.id, &username);
            }
        }
        if hosts_unstamped && flagged {
            if let Some(hosts) = crate::store::migrate::derived_url_hosts(&entry) {
                let _ = store.set_url_hosts(&meta.id, &hosts);
            }
        }
        if doc_unstamped {
            if let Some(doc_type) = crate::store::migrate::derived_doc_type(&entry) {
                let country = crate::store::migrate::derived_doc_country(&entry);
                let _ = store.set_doc_meta(&meta.id, &doc_type, country.as_deref());
            }
        }
    }
    if recheck_flags && flags_in_step {
        let _ = store.meta_set(META_PASSKEY_FLAGS, "1");
    }
}

// Password unlock (run inside spawn_blocking): derive the key, then open + list.
// Fresh-start default: a legacy `vault.swftx` is never migrated here — importing
// one is an explicit, off-thread action (see `import_swftx`).
pub fn unlock_with_password(
    app: &AppHandle,
    password: &str,
) -> Result<(VaultKey, SqliteStore, Vec<EntryMetaDto>)> {
    let key = derive_key(app, password)?;
    let (store, metas) = open_with_key(app, &key)?;
    Ok((key, store, metas))
}

// Create a brand-new Argon2id-keyed vault: fresh params -> write the sidecar
// (authoritative) -> derive the master -> create the encrypted DB keyed with the
// SQLCipher subkey -> record the KDF descriptor in `meta` too (for reference).
pub fn create_vault(app: &AppHandle, password: &str) -> Result<(VaultKey, SqliteStore)> {
    let sidecar = storage::kdf_sidecar_path(app)?;
    create_vault_at(&sidecar, &storage::db_path(app)?, password, false)
}

// The same on the paths given. `bound` for a lockbox made in a vault with a
// recovery kit.
pub(crate) fn create_vault_at(
    sidecar: &Path,
    db: &Path,
    password: &str,
    bound: bool,
) -> Result<(VaultKey, SqliteStore)> {
    // Born with an identity: what names this vault's pack on Drive, wherever
    // it is later synced from (`store::identity`).
    let vault_id = crypto::random_hex_id();
    let params = KdfParams::default_argon2id();
    let params = if bound {
        params.bind(&vault_id).unwrap_or(params)
    } else {
        params
    };
    // Sidecar first: a DB must never exist without the descriptor needed to open it.
    storage::atomic_write_file(sidecar, &params.to_json()?)?;
    let key = VaultKey::Argon2 {
        master: crypto::derive(password.as_bytes(), &params)?,
    };
    let store = SqliteStore::open(db, &*key.sqlcipher_key()).map_err(store_err)?;
    record_kdf_meta(&store, &params)?;
    crate::store::identity::adopt_vault_id(&store, &vault_id).map_err(store_err)?;
    Ok((key, store))
}

// Mirror the KDF descriptor into `meta` (the sidecar stays authoritative for
// opening; `meta` is reference/integrity only).
pub fn record_kdf_meta(store: &SqliteStore, params: &KdfParams) -> Result<()> {
    store.meta_set("kdf", params.algo()).map_err(store_err)?;
    store
        .meta_set("kdf_params", &params.to_json()?)
        .map_err(store_err)?;
    Ok(())
}

// Look one row's metadata up by id (used by the commands that must report back
// the row they just wrote). Tombstones are visible here: restore and purge both
// need to read a row the live `get` hides.
pub fn meta_dto_of(store: &SqliteStore, id: &str) -> Result<EntryMetaDto> {
    store
        .row_meta(id)
        .map_err(store_err)?
        .map(|m| EntryMetaDto::from(&m))
        .ok_or(Error::NotFound)
}

pub fn list_metas(store: &SqliteStore) -> Result<Vec<EntryMetaDto>> {
    Ok(metas(store.list().map_err(store_err)?))
}

// Tombstoned entries' metadata — what the Trash lists.
pub fn list_deleted_metas(store: &SqliteStore) -> Result<Vec<EntryMetaDto>> {
    Ok(metas(store.list_deleted().map_err(store_err)?))
}

fn metas(rows: Vec<EntryMeta>) -> Vec<EntryMetaDto> {
    rows.iter().map(EntryMetaDto::from).collect()
}

// All live records (payloads included, tombstones excluded).
pub fn live_records(store: &SqliteStore) -> Result<Vec<Record>> {
    Ok(store
        .export_for_sync()
        .map_err(store_err)?
        .into_iter()
        .filter(|r| r.deleted_at.is_none())
        .collect())
}

/// Where the session guard may not be held — asserted on the source itself.
///
/// The rule this module exists for: [`Session`]'s mutex is held around memory
/// only, never across a KDF, a pack, a network call or a modal prompt. Every
/// command in this app shares that one lock, so a guard alive across any of them
/// stalls all of them — that is what made `reveal_entry` queue behind a sync's
/// VACUUM and behind Argon2id on an export.
///
/// Nothing in the type system says so: a guard is just a value, and holding one
/// too long is a shape, not an error. So these are tripwires rather than proofs.
/// They read the source of the four functions that had it wrong and assert the
/// order their statements are in, so re-introducing the old shape fails the
/// build with the reason attached.
#[cfg(test)]
pub(crate) mod lock_scope {
    // Everything above the test module: the fakes below it borrow nothing from
    // the real session and would only confuse the search.
    pub(crate) fn production(source: &str) -> &str {
        match source.find("#[cfg(test)]\nmod ") {
            Some(at) => &source[..at],
            None => source,
        }
    }

    // The brace-matched body of the function `signature` introduces, with
    // full-line comments dropped so prose about a lock never reads as one.
    pub(crate) fn body_of(source: &str, signature: &str) -> String {
        let source = production(source);
        let start = source
            .find(signature)
            .unwrap_or_else(|| panic!("`{signature}` is gone — keep this guard in step with it"));
        let open = start + source[start..].find('{').expect("a function has a body");
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in source[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        source[open..=end.expect("balanced braces")]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    // Where `needle` occurs in `body`, or a failure naming what went missing.
    fn at(body: &str, needle: &str) -> usize {
        body.find(needle)
            .unwrap_or_else(|| panic!("`{needle}` is gone — keep this guard in step with the code"))
    }

    #[test]
    fn the_sync_pack_does_not_borrow_the_session_store() {
        let engine = include_str!("sync/engine.rs");
        // The trailing brace tells the implementation apart from the trait
        // method it implements, which is a declaration and has no body.
        // The first such body is `SessionVault`'s: `WorkspaceVault`'s, further
        // down, has no session to borrow.
        let pack = body_of(
            engine,
            "fn pack(&self, reclaim: Reclaim) -> Result<Vec<u8>> {",
        );
        at(&pack, "self.keys.pack(");
        // The whole-database copy is what `PackKeys::pack` is.
        at(
            &body_of(
                engine,
                "fn pack(&self, source: &SqliteStore) -> Result<Vec<u8>>",
            ),
            "pack_store",
        );
        assert!(
            !pack.contains("with_store") && !pack.contains("with_session"),
            "the pack copies the whole database; it must not run inside the \
             session guard — take the lock for the reclaim and again for the \
             key re-check instead"
        );

        // ...and the step that *does* take the lock stays short.
        let reclaim = body_of(engine, "fn reclaim_and_open(&self, reclaim: Reclaim)");
        at(&reclaim, "with_store");
        assert!(
            !reclaim.contains("pack_store"),
            "the reclaim runs under the guard, so the pack may not move into it"
        );
    }

    #[test]
    fn every_open_takes_its_ticket_before_the_slow_part() {
        let auth = include_str!("commands/auth.rs");
        let opens = [
            (body_of(auth, "pub async fn unlock("), "unlock_off_thread("),
            (
                body_of(auth, "pub async fn unlock_biometric("),
                ".retrieve(",
            ),
            (
                body_of(
                    include_str!("commands/workspace.rs"),
                    "pub async fn workspace_select(",
                ),
                "open_off_thread(",
            ),
        ];
        for (body, slow) in &opens {
            assert!(
                at(body, ".ticket()") < at(body, slow),
                "the ticket is taken before `{slow}`, which a lock can land during"
            );
            let squeezed: String = body.split_whitespace().collect();
            at(&squeezed, "session::open(&app,ticket,");
        }

        let setup = include_str!("commands/setup.rs");
        for (signature, slow) in [
            ("pub async fn setup_restore_from_account(", "download("),
            ("pub async fn setup_restore_from_file(", "blocking("),
            ("pub async fn setup_restore_from_legacy(", "blocking("),
            ("pub async fn setup_create(", "create_off_thread("),
        ] {
            let body = body_of(setup, signature);
            assert!(
                at(&body, ".ticket()") < at(&body, slow),
                "{signature}: the ticket is taken before `{slow}`"
            );
            // Whitespace dropped: rustfmt may split the call across lines.
            let squeezed: String = body.split_whitespace().collect();
            at(&squeezed, "adopt(&app,&state,ticket,");
        }
        let adopt: String = body_of(setup, "fn adopt(").split_whitespace().collect();
        at(&adopt, "session::open(app,ticket,");
    }

    #[test]
    fn every_change_of_session_is_told_under_its_guard() {
        let source = include_str!("session.rs");
        for (signature, change, told) in [
            ("\npub fn open(", "session.open(", "announce_opened(app)"),
            (
                "\npub fn continue_lease(",
                "session.adopt(",
                "announce_opened(app)",
            ),
            ("\npub fn end_in(", "session.clear()", "announce_ended(app)"),
            ("\nfn end(", "seal_in(&mut session", "announce_ended(app)"),
        ] {
            let body = body_of(source, signature);
            assert!(
                at(&body, change) < at(&body, told),
                "{signature}: the change is told after it is made"
            );
            assert!(
                !body.contains("drop(session)"),
                "{signature}: and before its guard is let go"
            );
        }
        let end = body_of(source, "\nfn end(");
        assert!(at(&end, "announce_ended(app)") < at(&end, "ended.finish(app)"));
        // The clipboard goes through a lock that is not ours: the lock screen
        // is told before it is tried.
        assert!(at(&end, "events::vault_locked(") < at(&end, "ended.finish(app)"));

        // A lease that comes back as another lockbox is a switch: the
        // lockbox it was taken from is told it ended — its agent grants and
        // switches with it — before the new one is told it opened, and the
        // clipboard is cleared once the guard is let go.
        let lease = body_of(source, "\npub fn continue_lease(");
        assert!(at(&lease, "session.adopt(") < at(&lease, "announce_ended(app)"));
        assert!(at(&lease, "announce_ended(app)") < at(&lease, "announce_opened(app)"));
        assert!(at(&lease, "announce_opened(app)") < at(&lease, "ended.finish(app)"));

        // What another app hands over is offered to the open session and goes
        // with it. The exchange is told of every open and every end, in the
        // two places all of them pass through, and works out the rest under
        // its own lock: nothing here reads what it holds, so nothing can be
        // read at one moment and acted on at another.
        let opened = body_of(source, "\nfn announce_opened(");
        assert!(opened.contains("crate::exchange::session_opened()"));
        let ended = body_of(source, "\nfn announce_ended(");
        assert!(ended.contains("crate::exchange::session_ended()"));
        for signature in ["\nfn end(", "\npub fn end_in("] {
            assert!(!body_of(source, signature).contains("exchange::"));
        }

        let touch = body_of(include_str!("autolock.rs"), "pub fn touch(");
        assert!(at(&touch, "session.lock()") < at(&touch, "arm(app)"));
        let restart = body_of(include_str!("org/approvals.rs"), "fn restart(");
        assert!(at(&restart, "session.lock()") < at(&restart, "stop()"));
        assert!(at(&restart, "stop()") < at(&restart, "start(app)"));
    }

    #[test]
    fn a_lock_decided_earlier_is_asked_again_under_the_guard() {
        let autolock = include_str!("autolock.rs");
        let idle = body_of(autolock, "fn idle(");
        at(&idle, "session::lock_if(");
        assert!(!idle.contains("session::lock("));
        at(&body_of(autolock, "pub fn arm("), "idle(&app, arming)");
        let events = body_of(autolock, "pub fn handle_event(");
        at(&events, "session::lock_if(");
        assert!(!events.contains("session::lock(") && !events.contains(" lock(app)"));
    }

    #[test]
    fn a_password_change_derives_and_re_keys_outside_the_guard() {
        let change = body_of(
            include_str!("commands/auth.rs"),
            "pub async fn change_master_password(",
        );
        assert!(
            !change.contains("session.lock()"),
            "the change itself takes no session lock"
        );
        assert!(
            at(&change, "prove_session_password") < at(&change, "rekey_vault("),
            "the proof's Argon2id derive belongs before the lock is taken"
        );
        let vault = body_of(
            include_str!("commands/auth.rs"),
            "pub(crate) async fn rekey_vault(",
        );
        assert!(
            !vault.contains("session.lock()"),
            "the re-key of every lockbox takes no session lock of its own"
        );
        assert!(
            at(&vault, "derive_new") < at(&vault, "rekey_open_workspace"),
            "the new key's Argon2id derive belongs before the lock is taken"
        );
        let body = body_of(
            include_str!("commands/auth.rs"),
            "pub(crate) async fn rekey_open_workspace(",
        );
        assert!(
            at(&body, "session.lock()") < at(&body, "blocking("),
            "the lock is taken to check the key and take the store out, and \
             released before the saga runs"
        );
        assert!(
            at(&body, "blocking(") < at(&body, "auth::rekey"),
            "the rekey saga runs on the blocking pool, not on a worker"
        );
    }

    // The proof the three commands below start with: its derive comes before
    // its one look at the session, which is the comparison and nothing else.
    #[test]
    fn the_session_password_proof_derives_outside_the_guard() {
        let password = include_str!("commands/vault_password.rs");
        let core = body_of(password, "fn prove_in(");
        assert!(
            at(&core, "derive_in") < at(&core, "is_session_key("),
            "Argon2id belongs before the session is asked"
        );
        let proof = body_of(password, "pub(crate) async fn prove_session_password(");
        assert!(
            at(&proof, "blocking(") < at(&proof, "session.lock()"),
            "the proof runs on the blocking pool, and locks the session only to compare"
        );
    }

    #[test]
    fn the_vault_export_derives_and_packs_outside_the_guard() {
        let body = body_of(
            include_str!("commands/vault.rs"),
            "pub async fn export_vault(",
        );
        assert!(
            at(&body, "prove_session_password") < at(&body, "session.lock()"),
            "the export's Argon2id derive belongs before the lock is taken"
        );
        assert!(
            at(&body, "session.lock()") < at(&body, "pack_open("),
            "the lock is taken to check the key and open a connection of the \
             pack's own"
        );
        assert!(
            at(&body, "pack_open(") < at(&body, "blocking(pack)"),
            "the pack itself runs after the lock is released"
        );
        assert!(
            at(&body, "backup_target(") < at(&body, "prove_session_password"),
            "a lockbox this device cannot save is refused before any Argon2id derive"
        );
        assert!(
            at(&body, "save_export(") < at(&body, "record_saved("),
            "a backup is recorded only once the dialog has had its say"
        );
    }

    // What both a manual and an automatic backup pack the open lockbox with:
    // the connection is opened under the guard, and the copy is the work
    // handed back, run by the caller once the guard is gone.
    #[test]
    fn the_open_lockbox_is_packed_by_work_handed_back_from_the_guard() {
        let vault = include_str!("commands/vault.rs");
        let open = body_of(vault, "pub(crate) fn pack_open(");
        assert!(
            at(&open, "open_snapshot_source") < at(&open, "move ||"),
            "the pack's own connection is opened while the caller holds the guard"
        );
        assert!(
            at(&open, "move ||") < at(&open, "pack_store"),
            "the whole-database copy is handed back, not run under the guard"
        );
        #[cfg(desktop)]
        {
            let run = body_of(include_str!("backup.rs"), "fn run(app: &AppHandle)");
            assert!(
                at(&run, "pack_open(") < at(&run, "let packed = pack();"),
                "an automatic backup runs the pack once its guard block has ended"
            );
        }
    }

    #[test]
    fn the_entry_export_unseals_from_a_cipher_clone() {
        let import = include_str!("commands/import.rs");
        // The helper takes an owned cipher, which is what lets the unseal leave
        // the guard's scope with the records.
        assert!(
            production(import).contains(
                "fn to_imported(\n    records: &[Record],\n    cipher: &PayloadCipher,\n)"
            ),
            "the export helper must take a cipher, not a session or a guard"
        );

        let body = body_of(import, "pub async fn export_entries(");
        assert!(
            at(&body, "prove_session_password") < at(&body, "session.lock()"),
            "the password's Argon2id derive belongs before the lock is taken"
        );
        // The unseal's own hop, as against the derive's before the lock.
        let unseal = "let (bytes, ext) = super::blocking(";
        assert!(
            at(&body, "session.lock()") < at(&body, unseal),
            "the rows and the cipher come out under the lock; the unseal does not"
        );
        assert!(
            at(&body, unseal) < at(&body, "to_imported"),
            "unsealing every entry is a pass over the whole vault — off the worker"
        );
    }
}

// The rule every whole-vault operation relies on: a lock that lands while the
// key is out wins, and a write prepared against an earlier session is refused.
#[cfg(test)]
mod epoch_tests {
    use super::*;

    fn key(password: &str) -> VaultKey {
        VaultKey::legacy_from_password(password)
    }

    fn store_in(dir: &tempfile::TempDir, key: &VaultKey) -> SqliteStore {
        SqliteStore::open(&dir.path().join("vault.db"), &*key.sqlcipher_key()).unwrap()
    }

    fn unlocked(dir: &tempfile::TempDir) -> Session {
        let key = key("first");
        let store = store_in(dir, &key);
        let mut session = Session::default();
        session.set(key, store, true);
        session
    }

    #[test]
    fn an_undisturbed_lease_comes_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = unlocked(&dir);
        let before = session.epoch();

        let lease = session.take_out().unwrap();
        assert!(
            !session.is_unlocked(),
            "reads as locked while the key is out"
        );
        assert!(session.is_live(), "but as live to the auto-lock");
        assert!(matches!(session.store(), Err(Error::Locked)));

        assert!(session.restore(lease));
        assert!(session.is_unlocked());
        assert!(session.sync_configured, "restored as it was");
        assert_ne!(
            session.epoch(),
            before,
            "taking the key out is a change of hands"
        );
    }

    // iOS: the background parks the store that is held, and the one that
    // arrives while it lasts; the foreground unparks what is held.
    #[test]
    fn the_background_parks_the_store_held_and_the_store_that_arrives() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = unlocked(&dir);
        assert!(!session.store().unwrap().is_parked());

        session.set_background(true);
        assert!(session.store().unwrap().is_parked());
        assert!(session.is_unlocked(), "the key stays");
        // Uses go on working while parked.
        assert!(session.store().unwrap().count_live().is_ok());

        session.set_background(false);
        assert!(!session.store().unwrap().is_parked());

        // An unlock that lands in the background.
        session.clear();
        session.set_background(true);
        let key = key("first");
        let store = store_in(&dir, &key);
        session.set(key, store, true);
        assert!(session.store().unwrap().is_parked());

        // A lease that comes back in the background stays parked; one that
        // comes back in the foreground is unparked.
        let lease = session.take_out().unwrap();
        assert!(session.restore(lease));
        assert!(session.store().unwrap().is_parked());
        session.set_background(false);
        let lease = session.take_out().unwrap();
        assert!(session.restore(lease));
        assert!(!session.store().unwrap().is_parked());
    }

    #[test]
    fn a_lock_while_the_key_is_out_wins() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = unlocked(&dir);
        let lease = session.take_out().unwrap();

        // The user, or the auto-lock, ends the session meanwhile.
        session.clear();
        assert!(!session.is_live());

        assert!(!session.restore(lease), "nothing to come back to");
        assert!(!session.is_unlocked());
        assert!(!session.is_live());
    }

    #[test]
    fn a_rekeyed_vault_continues_the_session_only_if_it_is_still_there() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = unlocked(&dir);
        let (_, store, sync_configured, claim) = session.take_out().unwrap().split();
        let rekeyed = key("second");

        assert!(session.adopt(claim, rekeyed, store, sync_configured));
        assert_eq!(
            session.key().unwrap().sqlcipher_key(),
            key("second").sqlcipher_key()
        );

        let (_, store, sync_configured, claim) = session.take_out().unwrap().split();
        session.clear();
        assert!(!session.adopt(claim, key("third"), store, sync_configured));
        assert!(!session.is_unlocked());
    }

    #[test]
    fn a_write_prepared_against_an_earlier_session_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = unlocked(&dir);
        let prepared = session.epoch();
        assert!(session.store_at(prepared).is_ok());

        // A password change: the key goes out and a new one comes back.
        let (_, store, sync_configured, claim) = session.take_out().unwrap().split();
        session.adopt(claim, key("second"), store, sync_configured);

        assert!(matches!(
            session.store_at(prepared),
            Err(Error::StaleSession)
        ));
        assert!(session.store_at(session.epoch()).is_ok());

        // A lock and a fresh unlock are a new session too. (A different vault:
        // the file above is still keyed with "first", and SQLCipher will not
        // open it under another key.)
        let prepared = session.epoch();
        session.clear();
        let other = tempfile::tempdir().unwrap();
        let key = key("first");
        let store = store_in(&other, &key);
        session.set(key, store, false);
        assert!(matches!(
            session.store_at(prepared),
            Err(Error::StaleSession)
        ));
    }

    // The point of the locked region: the session and the ring hold one copy
    // of a workspace's key between them, in locked memory, and a lock frees it.
    #[cfg(desktop)]
    #[test]
    fn the_session_and_the_ring_hold_one_locked_copy_of_a_key() {
        crate::keyslots::reserve();
        if !crate::keyslots::is_reserved() {
            eprintln!("skipped: this system will not lock memory");
            return;
        }
        let state = AppState::default();
        let dir = tempfile::tempdir().unwrap();
        let key = key("shared");
        let store = store_in(&dir, &key);
        let material = key.biometric_material().to_vec();
        state.keyring.lock().insert("w1", &material);
        state.session.lock().set(key, store, false);

        let ring = state.keyring.lock().held_for_test("w1").unwrap();
        let session = state.session.lock();
        let held = session.held_for_test().unwrap();
        assert!(
            held.is_locked(),
            "the session's key is in the locked region"
        );
        assert!(held.shares(&ring), "and in the slot the ring's copy is in");
        assert_eq!(session.key().unwrap().biometric_material(), &material[..]);
        drop(session);
        drop(ring);

        let sealed = seal(&state);
        assert!(sealed.live && sealed.held);
        assert!(state.session.lock().held_for_test().is_none());
        assert!(state.keyring.lock().held_for_test("w1").is_none());
    }

    #[test]
    fn an_undisturbed_unlock_opens() {
        let state = AppState::default();
        let ticket = state.session.lock().ticket();

        let dir = tempfile::tempdir().unwrap();
        let key = key("first");
        let store = store_in(&dir, &key);

        assert!(state
            .session
            .lock()
            .open(ticket, key, store, false)
            .is_some());
        assert!(state.session.lock().is_unlocked());
    }

    // The OS locks while the key is still being derived.
    #[test]
    fn a_lock_while_an_unlock_derives_wins_with_nothing_open() {
        let state = AppState::default();
        let ticket = state.session.lock().ticket();

        let sealed = seal(&state);
        assert!(!sealed.live && !sealed.held, "nothing was open to seal");

        let dir = tempfile::tempdir().unwrap();
        let key = key("first");
        let store = store_in(&dir, &key);
        let mut session = state.session.lock();
        assert!(session.open(ticket, key, store, false).is_none());
        assert!(!session.is_live(), "the vault stays as the lock left it");
    }

    // The bug this guards against: a request panicked while it held the
    // session lock, which poisoned it, and every lock of the vault after that
    // panicked on the poison — the key stayed in memory until the app quit.
    #[test]
    fn a_panic_under_the_session_and_the_ring_does_not_stop_a_lock() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::default();
        let key = key("first");
        let store = store_in(&dir, &key);
        state.session.lock().set(key, store, false);
        state.keyring.lock().insert("w1", b"material");

        let request = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _session = state.session.lock();
                    let _ring = state.keyring.lock();
                    panic!("a request failed under both");
                })
                .join()
        });
        assert!(request.is_err());

        let sealed = seal(&state);
        assert!(sealed.live && sealed.held);
        assert!(!state.session.lock().is_live());
        assert!(state.keyring.lock().is_empty());
    }

    #[test]
    fn a_lock_while_a_switch_opens_wins_over_the_ring_it_opened_from() {
        let state = AppState::default();
        state.keyring.lock().insert("w2", b"material");
        let ticket = state.session.lock().ticket();

        let sealed = seal(&state);
        assert!(sealed.held && !sealed.live);
        assert!(state.keyring.lock().is_empty());

        let dir = tempfile::tempdir().unwrap();
        let key = key("first");
        let store = store_in(&dir, &key);
        assert!(state
            .session
            .lock()
            .open(ticket, key, store, false)
            .is_none());
    }

    #[test]
    fn a_ticket_taken_after_a_lock_opens() {
        let state = AppState::default();
        seal(&state);
        let ticket = state.session.lock().ticket();

        let dir = tempfile::tempdir().unwrap();
        let key = key("first");
        let store = store_in(&dir, &key);
        assert!(state
            .session
            .lock()
            .open(ticket, key, store, false)
            .is_some());
    }

    // The order `enterMain` relies on to turn away stale results.
    #[test]
    fn a_lock_is_numbered_between_the_session_before_it_and_the_one_after() {
        let state = AppState::default();
        let open = |dir: &tempfile::TempDir| {
            let key = key("first");
            let store = store_in(dir, &key);
            let mut session = state.session.lock();
            let ticket = session.ticket();
            session.open(ticket, key, store, false).unwrap()
        };

        let before = tempfile::tempdir().unwrap();
        let opened_before = open(&before);
        let lock = seal(&state).epoch;
        let after = tempfile::tempdir().unwrap();
        let opened_after = open(&after);

        assert!(lock > opened_before, "a result the lock overtook is older");
        assert!(opened_after > lock, "a result opened since is newer");
    }
}

#[cfg(test)]
mod backfill_tests {
    use super::*;
    use crate::models::Entry;
    use crate::store::{migrate, Record};

    // A login written before the hosts column existed is stamped from its
    // payload on the next unlock, every website's host, without its
    // `updated_at` moving: a backfill is not an edit.
    #[test]
    fn an_unstamped_login_gets_its_website_hosts_on_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let key = VaultKey::legacy_from_password("pw");
        let store = SqliteStore::open(&dir.path().join("vault.db"), &*key.sqlcipher_key()).unwrap();
        let entry: Entry = serde_json::from_value(serde_json::json!({
            "id": "l1", "type": "login", "title": "Site",
            "website": "https://a.test",
            "websites": [
                {"url": "https://a.test", "match": "site"},
                {"url": "https://b.test", "match": "exact"}
            ],
            "updatedAt": "2026-01-01T00:00:00Z"
        }))
        .unwrap();
        let payload = key.payload_cipher().seal(&entry).unwrap();
        let record = Record {
            url_hosts: None,
            ..migrate::build_record(&entry, payload).unwrap()
        };
        store.import(&[record]).unwrap();
        let before = store.get("l1").unwrap().unwrap().updated_at;

        backfill_derived_columns(&store, &key);

        let row = store.get("l1").unwrap().unwrap();
        assert_eq!(row.url_hosts.as_deref(), Some(r#"["a.test","b.test"]"#));
        assert_eq!(row.updated_at, before);
    }

    // A login whose payload holds a passkey its row does not say it has, with
    // the hosts column as given, in a vault no unlock has backfilled yet.
    fn unflagged_passkey_login(
        url_hosts: Option<&str>,
    ) -> (tempfile::TempDir, SqliteStore, VaultKey, Record) {
        let dir = tempfile::tempdir().unwrap();
        let key = VaultKey::legacy_from_password("pw");
        let store = SqliteStore::open(&dir.path().join("vault.db"), &*key.sqlcipher_key()).unwrap();
        let entry: Entry = serde_json::from_value(serde_json::json!({
            "id": "l1", "type": "login", "title": "Site",
            "website": "https://a.test",
            "passkeys": [{
                "credentialId": "Y3JlZDE", "rpId": "a.test", "userHandle": "dWgx",
                "userName": "alice", "userDisplayName": "Alice",
                "privateKey": "cHJpdmF0ZUtleQ", "counter": 0
            }]
        }))
        .unwrap();
        let payload = key.payload_cipher().seal(&entry).unwrap();
        let record = Record {
            has_passkey: false,
            url_hosts: url_hosts.map(Into::into),
            ..migrate::build_record(&entry, payload).unwrap()
        };
        store.import(std::slice::from_ref(&record)).unwrap();
        (dir, store, key, record)
    }

    #[test]
    fn an_unstamped_login_with_a_passkey_is_flagged_on_unlock() {
        let (_dir, store, key, _) = unflagged_passkey_login(None);
        backfill_derived_columns(&store, &key);
        let row = store.get("l1").unwrap().unwrap();
        assert!(row.has_passkey);
        assert_eq!(row.url_hosts.as_deref(), Some(r#"["a.test"]"#));
    }

    // A stamped login is not unsealed again, or no unlock would ever be done
    // with the logins that have no passkey: with its hosts stamped and no flag,
    // which is every such login, the row is not a candidate.
    #[test]
    fn a_stamped_login_is_not_unsealed_on_unlock() {
        let (_dir, store, _, _) = unflagged_passkey_login(Some(r#"["a.test"]"#));
        let row = store.list().unwrap().remove(0);
        assert!(!row.has_passkey);
        assert!(!Unstamped::of(&row).any());
    }

    #[test]
    fn an_unstamped_login_is_unsealed_on_unlock() {
        let (_dir, store, _, _) = unflagged_passkey_login(Some(r#"["a.test"]"#));
        let row = EntryMeta {
            url_hosts: None,
            ..store.list().unwrap().remove(0)
        };
        assert!(Unstamped::of(&row).any());
    }

    // A build that wrote the flag and the hosts independently could stamp the
    // hosts and fail the flag. The first unlock on this one reads such a row
    // once more; after it, stamped hosts are taken at their word, so the same
    // row planted again is left as it is.
    #[test]
    fn a_login_stamped_without_its_flag_is_repaired_once() {
        let (_dir, store, key, stale) = unflagged_passkey_login(Some(r#"["a.test"]"#));
        backfill_derived_columns(&store, &key);
        assert!(store.get("l1").unwrap().unwrap().has_passkey);

        store.import(&[stale]).unwrap();
        backfill_derived_columns(&store, &key);
        assert!(!store.get("l1").unwrap().unwrap().has_passkey);
    }
}
