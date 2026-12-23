//! Creating, restoring, switching, renaming and deleting workspaces.
//!
//! Only one workspace's database is ever open, so every command here starts by
//! clearing the session: switching *is* closing what is open and pointing the
//! paths somewhere else. The app, though, is open at its own level
//! (`crate::appkey`): one unlock holds every workspace's key, so a switch to a
//! workspace the ring holds opens the next database itself and hands back an
//! unlock's result. Only a switch to one it does not hold — a workspace that
//! has never been opened with its password on this device — ends as every
//! switch used to, announcing itself as the lock it is (`vault:locked`), which
//! is what re-probes `app_status` on the frontend and lands on that
//! workspace's lock screen. Creating one ends unlocked and has nothing to
//! announce.
//!
//! A workspace can also arrive from Drive rather than be made here. That flow
//! borrows onboarding's keyless connect (`commands::setup`) wholesale — the
//! tokens it leaves pending, the probe, the events — and differs only in where
//! the restored vault lands and in what has to be put back when it fails. Or
//! it arrives from the account the open workspace already syncs to, with no
//! sign-in at all: every device connected to an account is meant to hold every
//! vault in it, so the account's other vaults are offered after each sync
//! (`sync::publish_remote_vaults`) and restored with the open workspace's own
//! tokens. A workspace *made* on a connected device inherits the account the
//! same way, and syncs to it as a vault of its own.
//!
//! Or it arrives from a `.rowel` backup the user chose: the same restore, with
//! the pack read off disk on the terms onboarding reads one
//! (`setup_restore_from_file`) instead of downloaded, and no account to keep.

use std::fs;
use std::path::{Path, PathBuf};

use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::appkey;
use crate::auth;
use crate::crypto::{KdfParams, VaultKey};
use crate::error::{Error, Result};
use crate::grants::{self, PathGrants, Purpose};
use crate::models::{EntryMetaDto, UnlockResult};
use crate::secure_store::KeyStore;
use crate::session::{list_metas, store_err, Lease};
use crate::state::AppState;
use crate::storage;
use crate::store::{identity, SqliteStore, StoreError};
use crate::sync::{self, restore};
use crate::workspace::{self, Registry, Workspace};

use super::blocking;
use super::setup::{self, begin_step, create_off_thread};
use super::vault_password::{
    prove_lockbox_password, require_vault_password, verify_master_password,
};

/// Close whatever is open and make `id` the workspace the app addresses.
///
/// With the target's key in the ring — the app-level unlock — its database is
/// opened here and the result is an unlock's, for the frontend to enter with.
/// Without one, the switch ends on that workspace's lock screen as it always
/// did, and `None` says so; the `vault:locked` it emits is what lands there.
///
/// A relaunch comes back to the workspace chosen: the choice is recorded in
/// the registry, not just in memory.
#[tauri::command]
pub async fn workspace_select(
    id: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<UnlockResult>> {
    // The step a create holds while its Argon2 runs, and a master-password
    // change while it rewrites the sidecar: both write through the paths, so
    // neither may see them move underneath. Held to the end, so no second
    // switch lands while the open below is in flight.
    let _step = begin_step(&state)?;
    let root = storage::root_dir(&app)?;

    let (material, ended, ticket) = {
        // Read under the lock too: every writer of the registry holds it, so
        // what is saved below is a change to the current file, never to a
        // stale copy.
        let _paths = state.workspace_lock.lock().unwrap();
        let mut registry = Registry::load(&root);
        if !registry.contains(&id) {
            return Err(Error::NotFound);
        }
        guard_sync_idle(&state)?;

        // Persist first: a save that fails leaves the session open and the
        // paths where they were, so a rejected switch changes nothing. Nothing
        // to record when the choice did not change, which on a single-workspace
        // install is the only case there is — so selecting the primary never
        // conjures a registry file for a user who has no second vault.
        if registry.active != id {
            // The workspace being left keeps its size on the lock screen, as a
            // lock would have recorded it: this switch clears the session
            // itself rather than going through one. Saved with the choice, in
            // the one write. Nothing to count from the lock screen, where the
            // lock already did.
            let leaving = state
                .session
                .lock()
                .unwrap()
                .store()
                .ok()
                .map(|s| s.count_live());
            if let Some(Ok(count)) = leaving {
                let left = registry.active.clone();
                workspace::count_into(&mut registry, &left, count);
            }
            registry.active = id.clone();
            registry.save(&root)?;
        }

        // Together, and in this order: a session outliving the switch would
        // hold one workspace's key against another's database. The ring is
        // untouched — the open workspace's key stays in it, which is what
        // lets a switch back open it without a prompt. All under one guard, so a
        // lock lands before this or refuses the open below.
        let (material, ended, ticket) = {
            let mut session = state.session.lock().unwrap();
            let material = state.keyring.lock().unwrap().get(&id);
            let ended = crate::session::end_in(&app, &mut session);
            (material, ended, session.ticket())
        };
        *state.active_workspace.lock().unwrap() = id.clone();
        (material, ended, ticket)
    };
    ended.finish(&app);
    // Sync is per workspace, and what the frontend is holding belongs to the one
    // that just closed. Said now rather than left to the re-probe or the entry
    // below, so no frame shows another vault's "last synced" or another
    // vault's error.
    super::sync::switched(&app);

    let Some(material) = material else {
        return Ok(land_on_lock_screen(&app));
    };
    // The rollback every unlock runs first, for the one open that never passes
    // through an unlock: a password change re-keys every workspace that shares
    // the password, so a crash during one can leave *this* workspace's database
    // and descriptor disagreeing, and the ring's key opens neither of them
    // until the pre-change pair is back. Before the descriptor below is read,
    // since recovery decides whether there is one. Under the step held above,
    // as `auth::unlock` runs it under its own, so a change still in flight is
    // never read as an interrupted one.
    if let Err(e) = auth::recover_interrupted_rekey_in(&workspace::dir_of(&root, &id)) {
        log::warn!("could not roll back an interrupted password change for workspace {id}: {e}");
        return Ok(land_on_lock_screen(&app));
    }
    let key = VaultKey::from_material(material, storage::kdf_sidecar_path(&app)?.exists());
    let (key, store, entries) = match super::auth::open_off_thread(&app, key).await {
        Ok(opened) => opened,
        Err(e) => {
            // The key the ring held does not open this vault — its password
            // was changed somewhere the ring never heard of. It is dropped,
            // and the switch ends where it always used to: on the lock screen,
            // where the password that does open it also puts it back in the
            // ring (`auth::unlock`).
            log::warn!("workspace {id} did not open with the key held for it: {e}");
            state.keyring.lock().unwrap().remove(&id);
            return Ok(land_on_lock_screen(&app));
        }
    };
    let sync_configured = storage::sync_configured(&app);
    // A lock since the ticket already said `vault:locked` (it ended the ring).
    let Some(opened) = crate::session::open(&app, ticket, key, store, sync_configured) else {
        log::info!("vault locked during the switch; workspace {id} stays locked");
        return Ok(None);
    };
    // As after any unlock: iOS gets this vault's logins, and a vault named before
    // names lived inside it takes the registry's label.
    crate::credential_identities::publish(&app);
    super::auth::seed_vault_name(&app, &state);
    Ok(Some(UnlockResult {
        entries,
        sync_configured,
        session: opened.into(),
    }))
}

/// The switch that has no key to open its target with: announced like any
/// other lock, so the frontend takes the one path it takes for all of them.
/// After the repoint rather than inside the clear (`session::lock`): the
/// reaction re-probes `app_status`, which must find the new workspace already
/// active.
///
/// The ring stays. The app is still open at its own level — the picker on the
/// lock screen can come straight back to a workspace the ring holds, and a
/// password typed for this one is enough to seal its key under the app key
/// (`auth::unlock`). It goes back on the idle clock for it, since the session
/// that kept it there has ended.
fn land_on_lock_screen(app: &AppHandle) -> Option<UnlockResult> {
    crate::autolock::touch(app);
    crate::session::announce_locked(app);
    None
}

/// Refuse to move the paths while a sync flow is using them. The caller holds
/// `workspace_lock`, which is also what every flow raises its flag under — so
/// what this reads cannot change between the check and the move.
///
/// A consent flow keeps the cryptor of the vault that started it, and a run
/// writes its scratch and tokens through the *active* workspace's paths — so a
/// switch mid-flight would seal one workspace's account under another's
/// directory, and the next sync from there would publish into the wrong pack.
fn guard_sync_idle(state: &AppState) -> Result<()> {
    if super::sync::claim_held(state) {
        return Err(Error::SyncBusy);
    }
    guard_sync_flows_idle(state)
}

/// The rest of [`guard_sync_idle`], for a caller that took the run claim itself
/// rather than checking it ([`workspace_delete`]): reading `syncing` would only
/// find that caller's own hold, and what is left to refuse are the flows the
/// claim does not cover.
///
/// The active workspace's run state is the only one that can have a flow in it:
/// starting one takes the lock this caller is holding.
fn guard_sync_flows_idle(state: &AppState) -> Result<()> {
    let busy = state.sync_run(|run| run.pending || run.in_progress);
    #[cfg(mobile)]
    let busy = busy || state.pending_auth.lock().unwrap().is_some();
    if busy {
        return Err(Error::SyncBusy);
    }
    Ok(())
}

/// Load, change and save the registry as one step under the workspace lock, so
/// two writers can never each save a copy that lacks the other's change — a
/// rename landing beside a create would otherwise drop the new workspace from
/// the file and leave its vault with no way back to it after a relaunch.
pub(crate) fn update_registry<T>(
    state: &AppState,
    root: &Path,
    change: impl FnOnce(&mut Registry) -> Result<T>,
) -> Result<T> {
    let _paths = state.workspace_lock.lock().unwrap();
    let mut registry = Registry::load(root);
    let out = change(&mut registry)?;
    registry.save(root)?;
    Ok(out)
}

/// Put back what `workspace_create` took out: the session that was open and
/// the workspace the paths pointed at. Under the lock, as one step, for the
/// same reason they came out as one. The session only goes back if nothing
/// locked it while the lease was out (`Session::restore`); the paths go back
/// regardless, since they are what a later unlock resolves through.
fn restore(state: &AppState, active: String, previous: Lease) {
    let _paths = state.workspace_lock.lock().unwrap();
    *state.active_workspace.lock().unwrap() = active;
    state.session.lock().unwrap().restore(previous);
}

/// Create a workspace under the device's master password and leave it unlocked.
///
/// One master password for the device: `password` has to be the primary's, so
/// that the vault opens on another device under the same password
/// (`commands::autojoin`) and so that a password change can carry every
/// workspace along. Proved against the app key the ring holds, which costs the
/// Argon2id run and nothing else; a wrong one is `InvalidPassword`.
///
/// The new vault is empty, so the result needs no listing — it is what the
/// caller of a first unlock expects, with nothing in it yet.
///
/// It is given the account the user's own lockboxes sync through, when there
/// is one ([`users_account`]), whichever lockbox is open: the
/// tokens are sealed under the new key, and the vault is given its id here so
/// that its first sync addresses a pack of its own rather than being turned
/// away as a nameless vault beside the account's others (`sync::plan_vault_id`).
/// That first sync — run by the frontend's `enterMain`, as after the first
/// run's create — is what creates the pack, and what puts the new vault in
/// front of every other device on the account. A workspace made on a device
/// where no lockbox of the user's syncs is exactly what it was: local, sync
/// off.
#[tauri::command]
pub async fn workspace_create(
    name: String,
    password: Zeroizing<String>,
    color: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UnlockResult> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err(Error::WorkspaceNameRequired);
    }
    let color = tile_color(color);
    if password.is_empty() {
        return Err(Error::WorkspacePasswordRequired);
    }
    // The same exclusion first-run setup takes: this writes a KDF sidecar and a
    // database, and two of those interleaving would pair one with the other's.
    // Also what keeps `workspace_select` out until the vault below exists.
    let _step = begin_step(&state)?;

    let root = storage::root_dir(&app)?;
    let app_key = verify_master_password(&app, &root, &state, password.clone()).await?;
    // Only a bound key can be given the vault's kit.
    let kit = crate::recovery::primary_kit(&root, &app_key).is_some();
    let id = crate::crypto::random_hex_id();

    // The open session comes out on a lease and the paths move as one step
    // under the lock, so no command sees one workspace's key beside another's
    // directory. The session is kept rather than dropped: a failure puts it
    // back exactly as it was, and the frontend — which only changes screens on
    // success — is still looking at a vault that is still open. A lock that
    // lands while the lease is out wins over both outcomes (`Session::adopt`).
    //
    // The account is read in the same step, before the paths move: the token
    // file resolves through the active workspace, and after the repoint that
    // is the new, empty one.
    let (previous_active, previous, inherited) = {
        let _paths = state.workspace_lock.lock().unwrap();
        guard_sync_idle(&state)?;
        let inherited = users_account(&app, &state, &root)?;
        let lease = state.session.lock().unwrap().take_out()?;
        let active = std::mem::replace(&mut *state.active_workspace.lock().unwrap(), id.clone());
        (active, lease, inherited)
    };

    let created = match create_vault_in(&app, &root, &id, password, kit, inherited.as_ref()).await {
        Ok(created) => created,
        Err(e) => {
            // Leave no trace of a workspace that never opened: the user is put
            // back exactly where they pressed the button, free to try again.
            discard(&root, &id);
            restore(&state, previous_active, previous);
            return Err(e);
        }
    };
    let (key, store, vault_id) = created;

    // Registry last: an entry is recorded only once there is a vault behind it,
    // so a failure anywhere above has nothing on record to undo. If this write
    // fails the vault goes too — a database no registry names would otherwise
    // be one with no way back to it.
    let recorded = update_registry(&state, &root, |registry| {
        registry.workspaces.push(Workspace {
            id: id.clone(),
            name: Some(name),
            // A vault that will sync is recorded by its id now, as a restored
            // one is: its pack exists after the first run, and the record is
            // what turns a restore of that pack away. A local vault has no id
            // and no pack, so there is nothing to record.
            vault_id: vault_id.clone(),
            item_count: None,
            color,
            agents: false,
            server: None,
            fill_when_not_open: true,
        });
        registry.active = id.clone();
        Ok(())
    });
    if let Err(e) = recorded {
        // The store closes before its files are removed.
        drop(store);
        discard(&root, &id);
        restore(&state, previous_active, previous);
        return Err(e);
    }

    let material = Zeroizing::new(key.biometric_material().to_vec());
    // Before the session opens, so a lock that landed meanwhile does not leave
    // it without the kit, and its first sync carries it.
    appkey::fill_kit_gap(&root, &app_key, &id, &material);

    // The new vault continues the session the previous one was taken from. If
    // that session was locked while the vault was being created, it stays
    // locked: the workspace exists and is recorded, and the next unlock opens
    // it, but it does not open itself behind a lock the user asked for.
    let syncing = inherited.is_some();
    let (_, _, _, claim) = previous.split();
    let Some(opened) = crate::session::continue_lease(&app, claim, key, store, syncing) else {
        return Err(Error::Locked);
    };
    // An empty vault: what iOS suggests is emptied with it.
    crate::credential_identities::publish(&app);
    // And open at the app level: sealed under the app key, which the check
    // above proved is in the ring.
    appkey::adopt_or_log(&app, &id, &material);
    Ok(UnlockResult {
        entries: vec![],
        sync_configured: syncing,
        session: opened.into(),
    })
}

/// Where a lockbox made now would sync, or `None` when it would stay on this
/// device: the provider of the account [`workspace_create`] would give it
/// ([`users_account`]), resolved by the same read so the form can say it
/// ahead of the press and never name an account a create would pass over.
#[tauri::command]
pub fn workspace_create_destination(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<sync::Provider>> {
    let root = storage::root_dir(&app)?;
    let _paths = state.workspace_lock.lock().unwrap();
    Ok(users_account(&app, &state, &root)?.map(|tokens| tokens.provider))
}

/// The account a lockbox the user makes is given: where their own lockboxes
/// sync, which is not a question about whichever lockbox is open. The open
/// one's when it has one ([`open_account`]); otherwise that of the first other
/// lockbox of theirs that has one, the primary before the rest
/// ([`account_beside`]). So a lockbox made with an org lockbox in front, or
/// one that stays on this device, lands where the user's others are, and one
/// made on a device where nothing of theirs syncs is local, sync off.
///
/// The caller holds `workspace_lock`.
fn users_account(app: &AppHandle, state: &AppState, root: &Path) -> Result<Option<sync::Tokens>> {
    if let Some((tokens, _)) = open_account(app, state)? {
        return Ok(Some(tokens));
    }
    let active = state.active_workspace.lock().unwrap().clone();
    // The ring under the session guard, as everything that opens a lockbox
    // from it reads it: a lock lands wholly before this or wholly after.
    let _session = state.session.lock().unwrap();
    let ring = state.keyring.lock().unwrap();
    let registry = Registry::load(root);
    Ok(account_beside(root, &registry, &active, |id| ring.get(id)))
}

/// The account of the first lockbox in `registry` other than `active` that
/// syncs through one of the user's own (`sync::account_in`), the primary
/// before the rest. `key_of` is the ring: a lockbox it holds no key for is
/// passed over, as one that syncs nowhere and an org lockbox are.
fn account_beside(
    root: &Path,
    registry: &Registry,
    active: &str,
    key_of: impl Fn(&str) -> Option<Zeroizing<Vec<u8>>>,
) -> Option<sync::Tokens> {
    let (primary, rest): (Vec<_>, Vec<_>) = registry
        .workspaces
        .iter()
        .filter(|workspace| workspace.id != active)
        .partition(|workspace| workspace.id == workspace::PRIMARY_ID);
    primary.into_iter().chain(rest).find_map(|workspace| {
        let dir = workspace::dir_of(root, &workspace.id);
        // Asked of the name first: no key is spent on a lockbox with no
        // account to read.
        storage::sync_provider_in(&dir).filter(|provider| !provider.holds_keys())?;
        let has_sidecar = dir.join(storage::KDF_SIDECAR_FILE).exists();
        let key = VaultKey::from_material(key_of(&workspace.id)?, has_sidecar);
        sync::account_in(&dir, &key.cryptor())
    })
}

/// The open workspace's own account, with the connection generation it was
/// read under: `None` when it has none — it syncs nowhere, or it is an org
/// lockbox, whose server is no account of the user's (`sync::current_account`)
/// — and an error when it has one that cannot be read. Read under the
/// caller's `workspace_lock`, through the paths
/// as they stand. The generation is read in the same step as the tokens
/// (`sync::current_account`), so a caller that writes refreshed tokens back can
/// never be handed dropped credentials under a generation that still passes.
///
/// The two are told apart on purpose. A workspace whose session says it syncs
/// but whose token file will not unseal or parse is damaged, not local: going
/// ahead would make a workspace that quietly lacks the account the user was
/// promised (or, for a restore, fail later for a less honest reason).
fn open_account(app: &AppHandle, state: &AppState) -> Result<Option<(sync::Tokens, u64)>> {
    let session = state.session.lock().unwrap();
    let cryptor = session.cryptor()?;
    if !session.sync_configured {
        return Ok(None);
    }
    drop(session);
    let provider = sync::sealed_provider(app);
    if provider.holds_keys() {
        return Ok(None);
    }
    sync::current_account(app, &cryptor)
        .map(Some)
        .ok_or_else(|| Error::Other(account_unreadable_error(provider)))
}

// Surfaced verbatim in the form, so it has to read as a sentence. The provider
// is the token file's name's to say: the file itself is what would not read.
fn account_unreadable_error(provider: sync::Provider) -> String {
    format!(
        "this workspace's {} could not be read; disconnect and connect it again, then retry",
        provider.account_phrase()
    )
}

// Surfaced verbatim in the form, so it has to read as a sentence.
fn disconnected_mid_restore_error(provider: sync::Provider) -> String {
    format!(
        "{} was disconnected while the vault was downloading; connect again and retry",
        provider.subject()
    )
}

/// Connect an account for a workspace that does not exist yet.
///
/// Onboarding's connect, reached from Settings instead of from the first run:
/// the tokens are held in memory rather than sealed, because the vault they
/// belong to is still a pack in the account. Exactly the same events report
/// it, so the picker the first run draws is the picker this draws.
///
/// The frontend always sends `provider`; it is an `Option` only because a Tauri
/// argument can be omitted only when it is one, and `None` means Google Drive.
/// `login` is the WebDAV form's answer, and only a WebDAV connect sends one.
#[cfg(desktop)]
#[tauri::command]
pub fn workspace_connect(
    app: AppHandle,
    provider: Option<sync::Provider>,
    login: Option<sync::providers::webdav::Login>,
) -> Result<()> {
    setup::connect_pending(&app, provider.unwrap_or_default(), login)
}

/// The mobile twin of [`workspace_connect`].
#[cfg(mobile)]
#[tauri::command]
pub fn workspace_connect(
    app: AppHandle,
    state: State<'_, AppState>,
    provider: Option<sync::Provider>,
    login: Option<sync::providers::webdav::Login>,
) -> Result<()> {
    setup::connect_pending(&app, &state, provider.unwrap_or_default(), login)
}

/// Add a workspace by restoring one of the connected account's vaults into it.
///
/// The second device's way in to everything onboarding could not reach: a fresh
/// install restores exactly one vault, and every other vault on the same
/// account stayed unreachable until this. Step for step it is
/// [`workspace_create`] with the empty vault swapped for a downloaded pack —
/// the same step lock, the same lease and repoint under `workspace_lock`, the
/// same registry-last ordering, the same unwinding — plus the two things
/// onboarding does after a restore of its own (`commands::setup::adopt`): the
/// vault id taken off the file name, and the pending tokens sealed under the
/// key the restore just derived.
///
/// A wrong password costs nothing but the typing. It surfaces as
/// [`Error::InvalidPassword`] from the pack's own SQLCipher open, the new
/// directory is removed, the workspace the user was in comes back exactly as it
/// was, and the account stays pending — so the retry is one press away.
#[tauri::command]
pub async fn workspace_restore_from_pending(
    name: String,
    password: Zeroizing<String>,
    file_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UnlockResult> {
    let tokens = setup::peek_pending(&state)?;
    let source = Source::Account {
        file_id,
        tokens,
        account: Account::Pending,
    };
    restore_workspace(&app, &state, name, password, source).await
}

/// Add a workspace by restoring one of the vaults the open workspace's account
/// holds and this device does not — the ones every sync run reports
/// (`sync::publish_remote_vaults`).
///
/// [`workspace_restore_from_pending`] with the sign-in taken out: the tokens are
/// the open workspace's own, read off its token file, and a copy is sealed
/// under the restored vault's key exactly as a pending account would be. The
/// device ends up with one account in two workspaces, which is what an account
/// connected once is meant to reach. A workspace that does not sync has no
/// account to restore from and is refused before anything is downloaded; so
/// is an org lockbox, whose server holds no vault of the user's.
#[tauri::command]
pub async fn workspace_restore_from_account(
    name: String,
    password: Zeroizing<String>,
    file_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UnlockResult> {
    // Under the lock, as `workspace_create` reads it: the token file resolves
    // through the active workspace, which must not move underneath.
    let (tokens, generation) = {
        let _paths = state.workspace_lock.lock().unwrap();
        open_account(&app, &state)?.ok_or(Error::SyncNotConfigured)?
    };
    let source = Source::Account {
        file_id,
        tokens,
        account: Account::Open { generation },
    };
    restore_workspace(&app, &state, name, password, source).await
}

/// Add a workspace by restoring a `.rowel` backup the user chose.
///
/// [`workspace_restore_from_pending`] with the pack read off disk instead of
/// downloaded: the backup `export_vault` wrote, which onboarding restores as a
/// fresh install's vault (`setup_restore_from_file`), restored here as a
/// workspace beside the open one — the same step lock, lease, unwinding,
/// registry-last ordering and vault-password rule. The file is read on
/// onboarding's terms ([`read_backup`]): `path` has to be one the user chose,
/// and the grant is held across a mistyped password and spent by the restore
/// that installs it.
///
/// No account comes with a file, so the workspace arrives connected to none and
/// syncs nowhere until the user connects it. A backup of a vault this device
/// already holds is refused as [`Error::VaultAlreadyOpen`] once the pack has
/// opened, which is the first moment it says which vault it is.
#[tauri::command]
pub async fn workspace_restore_from_file(
    name: String,
    password: Zeroizing<String>,
    path: String,
    app: AppHandle,
    state: State<'_, AppState>,
    grants: State<'_, PathGrants>,
) -> Result<UnlockResult> {
    let source = Source::File {
        path: PathBuf::from(path),
        grants: &grants,
    };
    restore_workspace(&app, &state, name, password, source).await
}

/// Whose tokens a restore from an account runs on: a pending account has to be
/// kept current through the download and dropped once it is sealed inside the
/// new workspace; the open workspace's account is its own to keep, and its
/// token file follows the refresh — if the connection is still the one the
/// tokens were read under, which is what `generation` names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Account {
    Pending,
    Open { generation: u64 },
}

/// Where the pack a restore installs comes from, which is the one thing that
/// differs between the restores.
enum Source<'a> {
    /// The pack `file_id` in an account, fetched with `tokens`. The restored
    /// workspace keeps the account: a copy of the tokens is sealed under its
    /// key.
    Account {
        file_id: String,
        tokens: sync::Tokens,
        account: Account,
    },
    /// A `.rowel` backup at `path`, which has to be a file the user chose
    /// (`grants`). It comes with no account.
    File {
        path: PathBuf,
        grants: &'a PathGrants,
    },
}

impl Source<'_> {
    /// What is asked of the vault once its pack has opened into `restored`,
    /// answering to `vault_id`: whether this device already holds it.
    ///
    /// Only of a backup file. A file says which vault it is at this moment and
    /// no sooner, so every way of recognising its source is tried here: the
    /// ids of the lockboxes on the device ([`guard_restored_vault`]) and their
    /// key descriptors ([`guard_backup_source`]).
    ///
    /// A pack in an account is asked nothing more. It was asked before its
    /// download, under the id the account files it by (`fetch`), which is all
    /// there is to know of it; and the checks a file needs can refuse over a
    /// lockbox that has nothing to do with the restore — one the app cannot
    /// read — which must not stand between a user and the vault their account
    /// holds.
    fn guard_opened(
        &self,
        state: &AppState,
        previous: &Lease,
        previous_active: &str,
        root: &Path,
        restored: &Path,
        vault_id: &str,
    ) -> Result<()> {
        match self {
            Source::Account { .. } => Ok(()),
            Source::File { .. } => {
                // Both checks read lockboxes that no unlock opened for this
                // restore: their descriptors, and for some their databases.
                // So each is first put back as an interrupted password change
                // left it, as every opener of a lockbox outside an unlock does
                // (`auth::recover_interrupted_rekey_in`): a descriptor on its
                // way to a new key is not the one the backup was taken under,
                // and would let the backup in beside its own source. Under the
                // setup step the restore holds. The open lockbox is left
                // alone: it passed through this when it was opened.
                for held in Registry::load(root).workspaces {
                    if held.id != previous_active {
                        auth::recover_interrupted_rekey_in(&workspace::dir_of(root, &held.id))?;
                    }
                }
                guard_restored_vault(state, previous, previous_active, root, vault_id)?;
                guard_backup_source(root, restored)
            }
        }
    }

    /// The pack's bytes, and the vault id an account files it under — `None`
    /// for a backup file, whose id is inside the encrypted snapshot.
    ///
    /// A pack in an account is refused before the download if this device
    /// already holds its vault: a restore that will be turned away should not
    /// cost the user the wait for a whole vault over the network. A file has no
    /// name to be asked about by; it is asked once it has opened
    /// ([`guard_restored_vault`]).
    async fn fetch(
        &mut self,
        app: &AppHandle,
        state: &AppState,
        root: &Path,
    ) -> Result<(Vec<u8>, Option<String>)> {
        match self {
            Source::Account {
                file_id,
                tokens,
                account,
            } => {
                let (bytes, vault_id) = setup::download(app, tokens, file_id, |vault_id| {
                    guard_other_vault(state, root, vault_id)
                })
                .await?;
                // Whatever the refresh produced has to be kept, for the reason
                // onboarding keeps it: Google rotates refresh tokens, and a
                // mistyped master password has to leave a retry that works. A
                // pending account lives in memory; the open workspace's lives
                // in its token file, which has to follow too — left on the old
                // copy, its next run could find the refresh token retired while
                // only the restored workspace held the live one. That write
                // happens in the same step as the lease.
                if *account == Account::Pending {
                    setup::replace_pending_tokens(state, tokens.clone())?;
                }
                Ok((bytes, Some(vault_id)))
            }
            Source::File { path, grants } => Ok((read_backup(path, grants).await?, None)),
        }
    }

    /// The account the restored workspace arrives connected to, if any.
    fn tokens(&self) -> Option<&sync::Tokens> {
        match self {
            Source::Account { tokens, .. } => Some(tokens),
            Source::File { .. } => None,
        }
    }

    /// Let go of what the restore came from, once the pack is installed — open
    /// or closed. A pending account is sealed inside the new workspace now, and
    /// keeping the in-memory copy would let a later restore adopt it silently;
    /// a backup file has been read for what it was chosen for, and the next
    /// read of it needs the user's say again. The open workspace's account is
    /// its own, and stays.
    fn spend(&self, state: &AppState) {
        match self {
            Source::Account {
                account: Account::Pending,
                ..
            } => {
                setup::take_pending(state);
            }
            Source::Account {
                account: Account::Open { .. },
                ..
            } => {}
            Source::File { path, grants } => {
                grants.take(path, Purpose::Backup);
            }
        }
    }
}

/// The backup at `path`, read on the terms onboarding reads one
/// (`setup_restore_from_file`): only a path the user chose — picked, dropped or
/// opened with the app (see `grants`) — and only a regular file
/// (`storage::read_regular_file_capped`), capped where a download is
/// (`pack::MAX_PACK_BYTES`) so that a file which is not a pack is never
/// buffered whole before the pack's own checks (`pack::unpack`) refuse it.
///
/// The grant is checked, not spent: a mistyped password reads the file again,
/// and the restore that installs it spends it ([`Source::spend`]).
async fn read_backup(path: &Path, grants: &PathGrants) -> Result<Vec<u8>> {
    if !grants.holds(path, Purpose::Backup) {
        return Err(grants::not_chosen());
    }
    // Off the command thread: a backup is the whole vault, and a large one on
    // a slow disk must not stall the async runtime.
    let path = path.to_path_buf();
    blocking(move || storage::read_regular_file_capped(&path, sync::pack::MAX_PACK_BYTES as u64))
        .await
}

/// Turn the pack `source` holds into a workspace, unlocked with `password`.
///
/// `name` is optional: left blank, the workspace takes the name the vault
/// carries inside its pack (see [`crate::store::identity`]), which is the name
/// the user gave it on the device they already have it on. A typed one is a
/// rename, and travels back out the same way.
async fn restore_workspace(
    app: &AppHandle,
    state: &AppState,
    name: String,
    password: Zeroizing<String>,
    mut source: Source<'_>,
) -> Result<UnlockResult> {
    let name = name.trim().to_string();
    if password.is_empty() {
        return Err(Error::WorkspacePasswordRequired);
    }
    // The same exclusion `workspace_create` takes, and for the same files. It
    // is also what keeps a second restore out while this one runs, so a backup
    // file's grant checked by the fetch is still here to spend at the end.
    let _step = begin_step(state)?;

    let root = storage::root_dir(app)?;
    let id = crate::crypto::random_hex_id();

    // The fetch runs *before* the paths move. It is the slow half — a listing,
    // a token refresh and a whole vault over the network, or a whole vault off
    // disk — and the session of the workspace the user is looking at would
    // otherwise be held out for all of it, taking a vault away that they never
    // asked to leave.
    //
    // An account's connection generation came with its tokens, read as one
    // step with them, as every refresh that will be written back reads it: a
    // disconnect landing anywhere from that read to the write below must not
    // have its delete undone by the write.
    let (bytes, filed_as) = source.fetch(app, state, &root).await?;

    // As `workspace_create` takes them, and for the same reasons: one step
    // under the lock, the session kept rather than dropped so a failure can put
    // it back, and a lock landing meanwhile winning over both outcomes.
    //
    // For the open workspace's account this step is also where a disconnect is
    // shut out for good. `sync_disconnect` needs the session's key, so once the
    // lease is out none can run until the restore ends — and one that landed
    // before it is caught by the generation check made *after* the lease: the
    // write-back and the check happen with the lock held, and nothing in
    // between can undo them. Sealing tokens the user had just dropped into a
    // new workspace would bring the account back under another name.
    let (previous_active, previous) = {
        let _paths = state.workspace_lock.lock().unwrap();
        guard_sync_idle(state)?;
        if let Source::Account {
            tokens,
            account: Account::Open { generation },
            ..
        } = &source
        {
            let cryptor = state.session.lock().unwrap().cryptor()?;
            if !sync::persist_tokens_if_current(app, &cryptor, tokens, *generation)? {
                return Err(Error::Other(disconnected_mid_restore_error(
                    tokens.provider,
                )));
            }
        }
        let lease = state.session.lock().unwrap().take_out()?;
        if let Source::Account {
            tokens,
            account: Account::Open { generation },
            ..
        } = &source
        {
            if sync::connection_generation(app) != *generation {
                // The paths have not moved yet, so the session goes straight back.
                state.session.lock().unwrap().restore(lease);
                return Err(Error::Other(disconnected_mid_restore_error(
                    tokens.provider,
                )));
            }
        }
        let active = std::mem::replace(&mut *state.active_workspace.lock().unwrap(), id.clone());
        (active, lease)
    };

    // Kept past the restore: it is proved against the vault password once the
    // pack has opened, and then tried against the account's *other* vaults —
    // the ones it opens too are added beside this one (`commands::autojoin`,
    // which has nothing to try for a workspace that came with no account).
    let join = password.clone();
    let restored = restore_vault_in(app, &root, &id, bytes, password, filed_as, source.tokens())
        .await
        .and_then(|(key, store, entries, vault_id)| {
            // A backup file says which vault it is only now, once its pack has
            // opened; one this device already holds is turned away here, and
            // unwound below like any other failed restore.
            source.guard_opened(
                state,
                &previous,
                &previous_active,
                &root,
                &workspace::dir_of(&root, &id),
                &vault_id,
            )?;
            let name = settle_name(&store, name, &vault_id)?;
            Ok((key, store, entries, name, vault_id))
        });
    let (key, store, entries, name, vault_id) = match restored {
        Ok(restored) => restored,
        Err(e) => {
            // Leave no trace of a workspace that never opened — the token file
            // the restore may have written goes with the directory.
            discard(&root, &id);
            restore(state, previous_active, previous);
            return Err(e);
        }
    };

    // One vault password (`commands::vault_password`): the pack opened with the
    // password typed, and only the vault password gets a lockbox sealed under
    // the app key. Any other installs it closed, for the user to move over.
    match require_vault_password(app, &root, state, &id, join.clone()).await {
        Ok(_) => {}
        Err(Error::VaultPasswordRequired { .. }) => {
            drop(store);
            let workspace = Workspace {
                id: id.clone(),
                name: Some(name),
                vault_id: Some(vault_id),
                item_count: None,
                color: None,
                agents: false,
                server: None,
                fill_when_not_open: true,
            };
            return install_closed(state, &root, workspace, previous_active, previous, &source);
        }
        Err(e) => {
            drop(store);
            discard(&root, &id);
            restore(state, previous_active, previous);
            return Err(e);
        }
    }

    // Registry last, for the reason `workspace_create` records it last: an
    // entry only once there is a vault behind it.
    let recorded = update_registry(state, &root, |registry| {
        registry.workspaces.push(Workspace {
            id: id.clone(),
            name: Some(name),
            // Known now: the record that turns away a second restore of the
            // same vault is made with the first, not left to a sync that
            // follows — and a workspace restored from a file has no sync to
            // follow until it is connected.
            vault_id: Some(vault_id.clone()),
            item_count: None,
            color: None,
            agents: false,
            server: None,
            fill_when_not_open: true,
        });
        registry.active = id.clone();
        Ok(())
    });
    if let Err(e) = recorded {
        // The store closes before its files are removed.
        drop(store);
        discard(&root, &id);
        restore(state, previous_active, previous);
        return Err(e);
    }

    // The workspace exists now: an account it came with is sealed under the key
    // above, and the registry names the vault it is in. What the restore came
    // from is let go of here — *before* the adopt below, because a lock that
    // wins there is not a failure of the restore, and must not leave a pending
    // account or a file's grant standing as if it were.
    source.spend(state);

    // The restored vault continues the session the previous one was taken from,
    // connected if it came with an account. A lock that landed while the lease
    // was out still wins — the workspace exists and is recorded, and the next
    // unlock opens it.
    let syncing = source.tokens().is_some();
    let material = Zeroizing::new(key.biometric_material().to_vec());
    let (_, _, _, claim) = previous.split();
    let Some(opened) = crate::session::continue_lease(app, claim, key, store, syncing) else {
        return Err(Error::Locked);
    };
    crate::credential_identities::publish(app);
    appkey::adopt_or_log(app, &id, &material);
    super::autojoin::with_password(app, join);
    Ok(UnlockResult {
        entries,
        sync_configured: syncing,
        session: opened.into(),
    })
}

/// The end of a restore whose pack opened with a password that is not the vault
/// password: the lockbox is kept — recorded in the registry, any account it
/// came with sealed inside it — but closed and not sealed under the app key,
/// and the workspace the user was in comes back as it was. The refusal names
/// the lockbox, so the frontend can ask for the vault password and move it over
/// (`workspace_adopt_vault_password`) without fetching it again.
///
/// A registry that will not take it is a failed restore like any other: the
/// files go, and its error is the answer.
fn install_closed(
    state: &AppState,
    root: &Path,
    workspace: Workspace,
    previous_active: String,
    previous: Lease,
    source: &Source<'_>,
) -> Result<UnlockResult> {
    let id = workspace.id.clone();
    let recorded = update_registry(state, root, |registry| {
        registry.workspaces.push(workspace);
        Ok(())
    });
    restore(state, previous_active, previous);
    if let Err(e) = recorded {
        discard(root, &id);
        return Err(e);
    }
    // Installed, closed or not: what it came from is let go of, as after any
    // restore.
    source.spend(state);
    Err(Error::VaultPasswordRequired { workspace_id: id })
}

/// Give a workspace a (new) label. Ids never change; only this does.
///
/// The name goes into the vault as well as into the registry, so it travels in
/// the pack and reaches the user's other devices (see [`crate::store::identity`]
/// and `sync::engine`). Only the active workspace is unlocked, though, and only
/// an unlocked vault can be written to: renaming any other one is still a
/// rename — the list draws from the registry — it just does not reach Drive
/// until that vault is next opened, which is where `commands::auth` seeds it.
#[tauri::command]
pub fn workspace_rename(
    id: String,
    name: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<()> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err(Error::WorkspaceNameRequired);
    }

    let root = storage::root_dir(&app)?;

    // The vault is the source of truth — it is the copy that travels — and the
    // registry mirrors it, through the very same call a pulled rename mirrors
    // with, so the two paths cannot drift apart. A workspace whose vault is not
    // open has no truth to write: the registry is its only copy, and its
    // failures stay the caller's as they always were.
    if !name_the_open_vault(&state, &root, &id, &name, auth::now_ms())? {
        return update_registry(&state, &root, |registry| {
            let workspace = registry
                .workspaces
                .iter_mut()
                .find(|w| w.id == id)
                .ok_or(Error::NotFound)?;
            workspace.name = Some(name);
            Ok(())
        });
    }

    // The same request an entry save makes: the new name is a change to the
    // vault, and it reaches the account the way every other one does.
    super::sync::request_run_if_ready(&app, &state);
    Ok(())
}

/// Give a workspace a tile colour, or clear it with `None` (or an empty key).
///
/// Registry only, unlike a rename: the colour is this device's to choose (see
/// [`Workspace::color`]), so there is no vault to write and nothing to sync, and
/// a locked workspace is recoloured exactly as the open one is.
#[tauri::command]
pub fn workspace_set_color(
    id: String,
    color: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<()> {
    let root = storage::root_dir(&app)?;
    update_registry(&state, &root, |registry| {
        registry.recolor(&id, tile_color(color))
    })
}

/// Let agents use items in workspace `id`, or stop. A registry field, written
/// under its lock like the colour (`Workspace::agents`), so there is no vault
/// to write and a locked workspace is switched exactly as the open one is.
/// What a change does to the grants up and the ask on screen is the write's
/// own business (`workspace::set_agents` → `agents::change_access`).
#[tauri::command]
pub fn workspace_set_agents(id: String, enabled: bool, app: AppHandle) -> Result<()> {
    workspace::set_agents(&app, &id, enabled)
}

/// Offer workspace `id`'s logins to the browser extension and iOS AutoFill
/// while another lockbox is open, or stop. A registry field written under its
/// lock like the colour (`Workspace::fill_when_not_open`): the browser host
/// reads the registry on every fill, so the next one follows it, and iOS is
/// handed its suggestions afresh.
#[tauri::command]
pub fn workspace_set_fill(
    id: String,
    enabled: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<()> {
    let root = storage::root_dir(&app)?;
    update_registry(&state, &root, |registry| {
        let workspace = registry
            .workspaces
            .iter_mut()
            .find(|w| w.id == id)
            .ok_or(Error::NotFound)?;
        workspace.fill_when_not_open = enabled;
        Ok(())
    })?;
    crate::credential_identities::publish(&app);
    Ok(())
}

/// A palette key as the frontend sent it: trimmed, and `None` when blank.
fn tile_color(color: Option<String>) -> Option<String> {
    color
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
}

/// Write the name into the open vault's `meta` — stamped, so another device can
/// tell which of two renames came last — and mirror it into the registry, as
/// one step. `false` when `id` is not the workspace that is open: a locked one
/// keeps its name in the registry alone, and the caller writes that.
///
/// `workspace_lock` and then the session: together, and in this order, as
/// `workspace_select` takes them. A sync run takes the session lock per
/// operation rather than for its length (`sync::engine::SessionVault`), so any
/// interval between these two writes is one a run can slip into — reading the
/// vault's new name and publishing a rename this command is about to reject, or
/// adopting a newer name from another device for the undo below to clobber.
/// Leaving no interval is what makes the undo safe without a compare: the pair
/// goes back under the very guard that replaced it, before anything else can
/// have read it. The registry's save is one small atomic file write, which is
/// short enough to hold the session across.
fn name_the_open_vault(
    state: &AppState,
    root: &Path,
    id: &str,
    name: &str,
    now_ms: i64,
) -> Result<bool> {
    let _paths = state.workspace_lock.lock().unwrap();
    if *state.active_workspace.lock().unwrap() != id {
        return Ok(false);
    }
    let session = state.session.lock().unwrap();
    let Ok(store) = session.store() else {
        return Ok(false);
    };
    let (previous, previous_ms) = identity::vault_name(store).map_err(store_err)?;
    // Derived from the name it replaces, not from this device's clock alone:
    // see [`identity::rename_stamp`]. The pair was read a line ago and is
    // written back under the same guard, so it is the stamp this rename has to
    // beat.
    let at_ms = identity::rename_stamp(previous_ms, now_ms);
    identity::set_vault_name(store, name, at_ms).map_err(store_err)?;

    // A rename is one action. Telling the user it failed while the vault keeps
    // the new name — and publishes it to every other device on the next run —
    // is the worst of both, so a mirror that will not take it puts the vault
    // back the way it was. Rolling back rather than succeeding quietly because
    // the registry is what the header and the workspace list read: a name only
    // the vault holds is a rename the user cannot see here. Best effort, since
    // the rename is already failing; an empty name is how a vault that had none
    // is put back to having none.
    if let Err(e) = workspace::record_vault_name_locked(root, id, name) {
        let previous = previous.as_deref().unwrap_or("");
        if let Err(e) = identity::set_vault_name(store, previous, previous_ms) {
            log::warn!("could not put the vault's previous name back: {e}");
        }
        return Err(e);
    }
    Ok(true)
}

/// Remove a workspace's vault from this device, and — with `everywhere` — from
/// the Google account it syncs to as well.
///
/// Local by default: whatever the vault has on Drive is left where it is, so
/// the account still holds it and another device — or this one, later — can
/// restore it as a workspace again. `password` is the target's own master
/// password, proved against the target's own files rather than against the
/// session, because the workspace being deleted is usually a locked one whose
/// key is nowhere in memory.
///
/// `everywhere` adds one step in front of all of that: the vault's pack is
/// removed from Drive and a marker left in its place ([`sync::delete_pack`]),
/// which is what has the account's other devices stop syncing it instead of
/// uploading their copy back. It runs *before* anything local is touched, so a
/// network failure leaves the workspace here and the user with something to
/// retry from — the tokens are sealed under this vault's key, and deleting it
/// first would take the only way back to the account with it.
///
/// Deleting the primary is the case that moves files: the root is its
/// directory, so the first surviving workspace is promoted into it and takes
/// `PRIMARY_ID` (see [`Registry::without`]). The biometric enrollment goes with
/// it — the one keychain item held the app key, which was the deleted vault's
/// — and so does every other workspace's copy of its key sealed under that
/// app key: the promoted vault's key is the app key now, and the ring reseals
/// what it holds under it (`crate::appkey`); the rest are stale, and the next
/// unlock of each writes a fresh one.
///
/// Ends like a switch whenever the workspace the paths point at is the one
/// going away or the one being promoted: same guards, same `vault:locked`, so
/// the frontend lands on the survivor's lock screen by the one path it takes
/// for every lock.
#[tauri::command]
pub async fn workspace_delete(
    id: String,
    password: Zeroizing<String>,
    everywhere: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<()> {
    if password.is_empty() {
        return Err(Error::WorkspacePasswordRequired);
    }
    // The same exclusion a create, a restore and a password change take: those
    // write the very files this removes, and a switch may not move the paths
    // while the promotion below is rewriting where they point.
    let _step = begin_step(&state)?;
    let root = storage::root_dir(&app)?;

    // Asked before the derive, so the only refusals the user can do nothing
    // about cost them no Argon2id wait.
    workspace::deletion_of(&root, &Registry::load(&root), &id)?;

    // Under the target's own failed-attempt backoff, exactly as `unlock` runs
    // under the open workspace's. This command proves a password on demand and
    // takes no session, so it is reachable from the lock screen — without this
    // it would be a way to guess a workspace's master password at full speed
    // while the unlock beside it escalates.
    //
    // On the target's own files, whether it is the open workspace or a locked
    // one. The key comes back rather than being thrown away: a "delete
    // everywhere" has to unseal that workspace's own token file with it, and
    // deriving a second time would be another Argon2id wait for nothing.
    let dir = workspace::dir_of(&root, &id);
    let key = prove_lockbox_password(&dir, password).await?;

    // One exclusion over the whole delete, network included, and the same one a
    // run takes: a run starting beside the Drive work below could read the pack
    // gone before its marker was written and upload this vault straight back, or
    // push into the middle of the local deletion. Taken after the derive, so an
    // Argon2id wait costs sync nothing, and held to the end of the function —
    // every exit path releases it (`RunClaim`).
    let _claim = super::sync::claim_or_busy(&state)?;

    // The network, before a single local file moves: what it fails to do, the
    // user can try again, and only while the workspace is still here to try it
    // from.
    if everywhere {
        delete_remote_pack(&app, &root, &id, &dir, &key).await?;
    }

    // Everything from here is one step under the lock, as a switch is: the
    // registry is re-read inside it (a rename could have landed while the
    // derive ran), the session ends before its files move, and the paths and
    // the file on disk change together.
    let (ended, was_primary, applied) = {
        let _paths = state.workspace_lock.lock().unwrap();
        let registry = Registry::load(&root);
        let deletion = workspace::deletion_of(&root, &registry, &id)?;
        // The claim above is this delete's own, so only the flows beside it are
        // asked about here.
        guard_sync_flows_idle(&state)?;

        // The open workspace is left open unless this delete disturbs it: it is
        // the one going away, or the one whose directory is about to become the
        // root. Either way its store has to close before the files move.
        let active = state.active_workspace.lock().unwrap().clone();
        let ends_session = active == id || deletion.promoted.as_deref() == Some(active.as_str());
        let ended =
            ends_session.then(|| crate::session::end_in(&app, &mut state.session.lock().unwrap()));

        // Staged, so that whichever step a failure lands on, what is left is
        // either the old layout or a record that can be finished without the
        // password (`workspace::apply_deletion`). Nothing is removed until the
        // registry that no longer names this workspace is on disk — the
        // opposite order to a create, which records the registry last for the
        // same reason: a file set nothing names is one the user has no way to
        // reach, and no way to prove a password against either.
        let applied = workspace::apply_deletion(&root, &id, &deletion);
        if applied.is_ok() {
            *state.active_workspace.lock().unwrap() = deletion.registry.active.clone();
            // The ring: the deleted workspace's key goes, and a promotion
            // makes the promoted vault's key the app key, with every sidecar
            // resealed under it.
            appkey::forget(&app, &id, deletion.promoted.as_deref());
        }
        (ended, deletion.promoted.is_some(), applied)
    };

    // Off the lock, because a keychain delete is a blocking call into the OS.
    // The enrollment held the app key, which was the deleted primary's, so the
    // stored bytes open nothing; the marker file went with the primary's other
    // files above. Best effort, like every other unenroll on a path the user
    // cannot retry: an item we could not reach is overwritten by the next
    // enrollment.
    if was_primary && applied.is_ok() {
        let _ = blocking(|| crate::secure_store::Platform.delete()).await;
    }

    // What iOS suggests may name the vault just deleted — or, after a
    // promotion, rows by a workspace id that has moved. Replaced whole by the
    // vault still open, or removed when none is.
    if applied.is_ok() {
        if state.session.lock().unwrap().is_unlocked() {
            crate::credential_identities::publish(&app);
        } else {
            crate::credential_identities::clear();
        }
    }

    // Said exactly as `workspace_select` says it, and in the same order: the
    // session is over, the sync status the frontend holds belongs to a
    // workspace it is no longer looking at, and the lock is announced last so
    // the re-probe it triggers finds the new active workspace already in place.
    // Said for a failed delete too: the session was closed before the files
    // moved, so a vault the user was in is locked whether or not the delete
    // went through, and the frontend has to hear it either way.
    if let Some(ended) = ended {
        ended.finish(&app);
        super::sync::switched(&app);
        crate::session::announce_locked(&app);
    }
    applied
}

// Take the vault of workspace `id` out of the account it syncs to.
//
// Both facts this needs are readable without opening the workspace, which is
// the point: the vault id is the registry's copy (`Workspace::vault_id`, put
// there by the runs that settled it), and the tokens are that workspace's own
// sealed file, unsealed with the key the password just proved.
//
// A workspace with no vault id has no pack up there — it never synced, or never
// finished a first run — and one with no token file at all never connected an
// account: both have nothing to delete and nothing to mark. A token file that
// is there but cannot be read is neither, and fails the delete instead: the
// pack may well be live, and going on would destroy the workspace the retry
// would have to come from (`sync::read_tokens_in`).
async fn delete_remote_pack(
    app: &AppHandle,
    root: &Path,
    id: &str,
    dir: &Path,
    key: &VaultKey,
) -> Result<()> {
    let vault_id = Registry::load(root)
        .workspaces
        .into_iter()
        .find(|w| w.id == id)
        .and_then(|w| w.vault_id);
    let Some(vault_id) = vault_id else {
        return Ok(());
    };
    let Some(tokens) = sync::read_tokens_in(dir, &key.cryptor())? else {
        return Ok(());
    };
    sync::delete_pack(
        &sync::pending_store(app, tokens),
        &vault_id,
        &*key.delete_marker_key(),
    )
    .await
}

// Prove `password` opens the vault in `dir`, and hand back the key that did it.
//
// The same proof an unlock makes, on a path instead of on the app's: read that
// workspace's own descriptor, derive, and let SQLCipher answer. It has to work
// on a locked workspace — whose key is nowhere in memory — so there is nothing
// to compare against the session the way `change_master_password` does.
//
// Argon2id: run it off the main thread.
pub(crate) fn verify_password_in(dir: &Path, password: &str) -> Result<VaultKey> {
    let key = derive_in(dir, password)?;

    // The same split `session::open_with_key` draws: only the store's own key
    // check is a wrong password. A failing disk must not be reported as one.
    SqliteStore::open(&dir.join(storage::DB_FILE), &*key.sqlcipher_key()).map_err(|e| match e {
        StoreError::WrongKey => Error::InvalidPassword,
        StoreError::SchemaNewer => Error::VaultTooNew,
        e => Error::Other(format!("could not open the vault: {e}")),
    })?;
    Ok(key)
}

// The key `password` derives to for the vault in `dir`, as `session::derive_key`
// derives one for the active workspace: Argon2id under the descriptor beside
// the database, or the legacy scheme for a vault written before the sidecar
// existed. Nothing is opened; whether it is the right key is the caller's
// question.
pub(crate) fn derive_in(dir: &Path, password: &str) -> Result<VaultKey> {
    let sidecar = dir.join(storage::KDF_SIDECAR_FILE);
    if sidecar.exists() {
        let params = KdfParams::from_json(&fs::read_to_string(sidecar)?)?;
        Ok(VaultKey::Argon2 {
            master: crate::crypto::derive(password.as_bytes(), &params)?,
        })
    } else {
        Ok(VaultKey::legacy_from_password(password))
    }
}

// Argon2id + creating the encrypted DB, off the command thread. The directory
// comes first: `create_vault` writes the KDF sidecar before SQLCipher opens
// anything, and the sidecar must land in the new workspace, not beside it.
//
// With an account to inherit, the vault is also connected here, so a failure
// leaves the caller one `discard` from a clean slate. The vault id is returned
// for the registry; `None` is a local vault, which has no pack to record.
async fn create_vault_in(
    app: &AppHandle,
    root: &Path,
    id: &str,
    password: Zeroizing<String>,
    bound: bool,
    inherited: Option<&sync::Tokens>,
) -> Result<(VaultKey, SqliteStore, Option<String>)> {
    let dir = workspace::dir_of(root, id);
    crate::store::create_private_dir(&dir)?;
    let (key, store) = create_off_thread(app, password, bound).await?;
    let Some(tokens) = inherited else {
        return Ok((key, store, None));
    };
    // The id before the tokens, as every other stamp-and-seal here orders them:
    // nothing is sealed under a key a failure would then discard.
    let vault_id = crate::auth::settled_vault_id(&store)?;
    sync::persist_tokens(app, &key.cryptor(), tokens)?;
    Ok((key, store, Some(vault_id)))
}

// Everything that turns the chosen pack into a workspace on this device, off
// the command thread: Argon2id, a SQLCipher open and three file writes are all
// blocking work. The vault id the workspace answers to comes back with it (see
// [`install_pack`]).
//
// `restore_with` is handed the new workspace's paths outright, since its core runs
// without an `AppHandle`. The token file of a pack that came with an account is
// not: `persist_tokens` resolves through whichever workspace is active, which is
// why the paths are repointed before this runs — that is what puts the account
// inside the new workspace rather than beside the old one's.
async fn restore_vault_in(
    app: &AppHandle,
    root: &Path,
    id: &str,
    bytes: Vec<u8>,
    password: Zeroizing<String>,
    filed_as: Option<String>,
    tokens: Option<&sync::Tokens>,
) -> Result<(VaultKey, SqliteStore, Vec<EntryMetaDto>, String)> {
    let dir = workspace::dir_of(root, id);
    crate::store::create_private_dir(&dir)?;

    let app = app.clone();
    let tokens = tokens.cloned();
    super::blocking(move || {
        let (key, store, entries, vault_id) =
            install_pack(&dir, &bytes, &password, filed_as.as_deref())?;
        // The listing before the tokens, as `adopt` orders them: nothing is
        // sealed under a key that a failure would then discard.
        if let Some(tokens) = tokens {
            sync::persist_tokens(&app, &key.cryptor(), &tokens)?;
        }
        Ok((key, store, entries, vault_id))
    })
    .await
}

// The pack in `bytes` restored into `dir` under `password` and made the vault
// it is, with its listing for the unlock result. Blocking.
//
// Which vault that is depends on where the pack came from. One filed in an
// account answers to the id its file name gives it (`filed_as`), which is how
// the account addresses it and is authoritative over whatever the snapshot
// carries — the same stamp onboarding applies, for the same reason
// (`commands::setup::adopt`). A backup file is filed under nothing: it is the
// vault it answers to ([`answers_to`]) — the id its snapshot carries, or for
// one from before vaults carried ids, the id its key descriptor derives. That
// one is written into the vault, so the registry records it, a second restore
// of the same backup derives the same id and is turned away, and the lockbox
// can sync beside an account's other vaults, which one with no id never could
// (`sync::plan_vault_id`).
fn install_pack(
    dir: &Path,
    bytes: &[u8],
    password: &str,
    filed_as: Option<&str>,
) -> Result<(VaultKey, SqliteStore, Vec<EntryMetaDto>, String)> {
    let (key, store) = restore::restore_with(
        &dir.join(storage::DB_FILE),
        &dir.join(storage::KDF_SIDECAR_FILE),
        bytes,
        restore::Secret::Password(password),
        filed_as,
    )?;
    let vault_id = match filed_as {
        Some(vault_id) => vault_id.to_string(),
        // `restore_with` wrote the pack's descriptor before it opened anything,
        // so a restored vault always answers to an id.
        None => answers_to(&store, dir)?
            .ok_or_else(|| Error::Other("the restored vault has no key descriptor".into()))?,
    };
    identity::adopt_vault_id(&store, &vault_id).map_err(store_err)?;
    let entries = list_metas(&store)?;
    Ok((key, store, entries, vault_id))
}

// The vault id the vault in `dir`, open as `store`, answers to for the
// duplicate checks: the one in its database, or — for a vault from before ids,
// which has none — the one its key descriptor derives
// ([`descriptor_vault_id`]), which is also the id a backup of it is restored
// under, so the two are known for one vault. The descriptor is the pack's
// header verbatim, kept byte for byte by a restore and by every backup taken
// at the same password, and it carries the vault's random salt. A vault with
// neither has no descriptor, so it predates them and was never backed up
// (`export_vault` needs one): it answers to nothing.
fn answers_to(store: &SqliteStore, dir: &Path) -> Result<Option<String>> {
    if let Some(vault_id) = identity::vault_id(store).map_err(store_err)? {
        return Ok(Some(vault_id));
    }
    descriptor_id_in(dir)
}

// The id the key descriptor of the vault in `dir` derives
// ([`descriptor_vault_id`]), or `None` for a vault with no descriptor. Read
// from the sidecar, which is plaintext: no key is needed to ask a lockbox this.
fn descriptor_id_in(dir: &Path) -> Result<Option<String>> {
    match fs::read_to_string(dir.join(storage::KDF_SIDECAR_FILE)) {
        Ok(descriptor) => Ok(Some(descriptor_vault_id(&descriptor))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

// A vault id for a key descriptor: the lockbox a bound one names, or else its
// domain-separated SHA-256, cut to the 16 bytes of hex a minted id has
// (`crypto::random_hex_id`). Nothing is disclosed by it — the descriptor sits
// in plaintext at the head of every pack and backup of the vault — and its
// salt keeps two vaults' ids apart.
fn descriptor_vault_id(descriptor: &str) -> String {
    use sha2::{Digest, Sha256};
    if let Some(lockbox) = KdfParams::from_json(descriptor)
        .ok()
        .as_ref()
        .and_then(KdfParams::lockbox)
    {
        return lockbox.to_string();
    }
    let digest = Sha256::new()
        .chain_update(b"rowel vault id from a key descriptor\0")
        .chain_update(descriptor.as_bytes())
        .finalize();
    hex::encode(&digest[..16])
}

// What the restored workspace is called.
//
// A `typed` name is a rename: stamped into the vault's `meta` exactly as
// `workspace_rename` stamps one, so the next sync carries it to the user's
// other devices. A blank one takes the name the pack already carries — the one
// the user gave the vault wherever they made it — and a pack from before names
// travelled carries none, so it falls back to the short-id label every added
// vault starts under.
fn settle_name(store: &SqliteStore, typed: String, vault_id: &str) -> Result<String> {
    let (packed, packed_ms) = identity::vault_name(store).map_err(store_err)?;
    if !typed.is_empty() {
        // Over the stamp the pack carries, not this device's clock alone (see
        // [`identity::rename_stamp`]): the sync that runs straight after the
        // restore would otherwise hand the packed name back and skip the push,
        // and the name the user typed here would be gone before they saw it.
        let at_ms = identity::rename_stamp(packed_ms, auth::now_ms());
        identity::set_vault_name(store, &typed, at_ms).map_err(store_err)?;
        return Ok(typed);
    }
    Ok(packed.unwrap_or_else(|| super::autojoin::label(vault_id)))
}

/// Refuse a pack this device would end up holding twice.
///
/// Restoring a vault beside itself would leave two workspaces syncing one pack,
/// each merging over the other — a duplicate the user has no way to tell apart
/// afterwards, since the two would look identical.
///
/// Two places know which vault a workspace holds. The open one is asked live,
/// from the id in its own database. Every other workspace is locked and its
/// database unreadable, so those are asked through the registry, which records
/// each workspace's vault id as its syncs settle it (`Workspace::vault_id`).
/// A workspace that never synced has no record there — and no pack on Drive to
/// be restored from, so nothing is missed by that.
pub(crate) fn guard_other_vault(state: &AppState, root: &Path, vault_id: &str) -> Result<()> {
    let session = state.session.lock().unwrap();
    // Locked, or held out by another whole-vault operation: nothing to compare
    // against live, and the lease below is what will turn that away.
    let open = match session.store() {
        Ok(store) => identity::vault_id(store).map_err(store_err)?,
        Err(_) => None,
    };
    drop(session);

    let active = state.active_workspace.lock().unwrap().clone();
    refuse_held(open.as_deref(), &active, root, vault_id)
}

/// [`guard_other_vault`] once the pack has opened, which is the first moment a
/// backup file says which vault it is: its id is inside the encrypted snapshot,
/// where a pack in an account carries one in its file name.
///
/// By then the open workspace's session is out on `previous` and the paths
/// point at the new workspace, so the open workspace — `previous_active` — is
/// asked live through the store the lease holds, and every other one through
/// the registry, exactly as `guard_other_vault` asks them. For a backup file
/// only ([`Source::guard_opened`]): a pack from an account was asked the same
/// before its download, under the id it is stamped with.
///
/// The registry is not enough for a file. A locked workspace that never synced
/// has no vault id there — for an account that misses nothing, since no pack of
/// it exists to restore, but a file can be a backup of one. So each workspace
/// the registry has no id for is asked in its own database, opened with the key
/// the app holds for it ([`unrecorded_vault_id`]). One that cannot be asked is
/// not taken as different: it could be the very vault in the backup, and the
/// restore is refused until it has been opened here once — the open that puts
/// its key in the ring. The ids read this way are not written to the registry:
/// nothing here holds its lock, and its other readers only ever look for a
/// vault an account holds, which one that never synced is not.
fn guard_restored_vault(
    state: &AppState,
    previous: &Lease,
    previous_active: &str,
    root: &Path,
    vault_id: &str,
) -> Result<()> {
    let open = answers_to(&previous.store, &workspace::dir_of(root, previous_active))?;
    refuse_held(open.as_deref(), previous_active, root, vault_id)?;

    for unrecorded in Registry::load(root)
        .workspaces
        .into_iter()
        .filter(|w| w.id != previous_active && w.vault_id.is_none())
    {
        match unrecorded_vault_id(state, root, &unrecorded.id) {
            Unrecorded::Holds(held) if held == vault_id => return Err(Error::VaultAlreadyOpen),
            Unrecorded::Holds(_) | Unrecorded::Empty => {}
            Unrecorded::Unreadable => {
                return Err(Error::Other(unchecked_lockbox_error(&unrecorded)));
            }
        }
    }
    Ok(())
}

/// A backup's source recognised by its key descriptor, beside the ids
/// [`guard_restored_vault`] compares: the vault restored into `restored` is
/// refused when any workspace on this device was sealed under the same
/// descriptor, whatever id either answers to.
///
/// An id alone does not tie a backup to its source. A vault from before ids is
/// backed up with none, and is given one — minted, unrelated to its descriptor
/// — by its first sync; the backup taken before that still derives its id from
/// the descriptor, and the two no longer match. The descriptor does not move
/// with the id: it carries the vault's random salt, the backup's header is the
/// source's sidecar byte for byte, and a restore writes it back out unchanged,
/// so the source and every backup taken at the same password share it and no
/// other vault does. It is plaintext in both places, so every workspace is
/// asked, the open one and the locked ones alike, with no key.
///
/// What it cannot see is a source whose password changed after the backup was
/// taken: a re-key writes a new descriptor. That one is left to its id, unless
/// its key is bound, which names its lockbox.
///
/// For a backup file only ([`Source::guard_opened`]). A pack in an account is
/// filed under an id of its own, asked about before its download; two packs an
/// account holds of one forked vault share a descriptor by design of that
/// fork, and restoring the second beside the first stays the account's
/// business.
fn guard_backup_source(root: &Path, restored: &Path) -> Result<()> {
    let Some(sealed_under) = descriptor_id_in(restored)? else {
        return Ok(());
    };
    for held in Registry::load(root).workspaces {
        let dir = workspace::dir_of(root, &held.id);
        if dir != restored && descriptor_id_in(&dir)?.as_deref() == Some(&sealed_under) {
            return Err(Error::VaultAlreadyOpen);
        }
    }
    Ok(())
}

/// What a workspace the registry records no vault id for turned out to hold.
enum Unrecorded {
    /// Its database answers to this id ([`answers_to`]).
    Holds(String),
    /// No database at all, or one with neither an id nor a descriptor: no
    /// vault that was ever backed up.
    Empty,
    /// A database the app holds no key for, or one the key it holds does not
    /// open (its password changed elsewhere, a re-key interrupted): whichever
    /// vault it is, nothing here can tell.
    Unreadable,
}

// The vault id lockbox `id` answers to, read from its own database with the
// key the ring holds for it, as a switch to it opens it (`workspace_select`):
// what the registry does not record, for a lockbox that is not the open one. A
// database file that is missing or empty is not opened at all — opening one
// would create it — and holds no vault.
fn unrecorded_vault_id(state: &AppState, root: &Path, id: &str) -> Unrecorded {
    let dir = workspace::dir_of(root, id);
    let db = dir.join(storage::DB_FILE);
    if !db.metadata().is_ok_and(|m| m.len() > 0) {
        return Unrecorded::Empty;
    }
    let Some(material) = state.keyring.lock().unwrap().get(id) else {
        return Unrecorded::Unreadable;
    };
    let key = VaultKey::from_material(material, dir.join(storage::KDF_SIDECAR_FILE).exists());
    let read = SqliteStore::open(&db, &*key.sqlcipher_key())
        .map_err(store_err)
        .and_then(|store| answers_to(&store, &dir));
    match read {
        Ok(Some(held)) => Unrecorded::Holds(held),
        Ok(None) => Unrecorded::Empty,
        Err(e) => {
            log::warn!("lockbox {id} could not be read for a restore's duplicate check: {e}");
            Unrecorded::Unreadable
        }
    }
}

// Surfaced verbatim in the form, so it has to read as a sentence. Opening the
// lockbox is the remedy: its password puts its key in the ring, and the retry
// can read it.
fn unchecked_lockbox_error(lockbox: &Workspace) -> String {
    let which = match (&lockbox.name, lockbox.id == workspace::PRIMARY_ID) {
        (Some(name), _) => format!("the lockbox \"{name}\""),
        (None, true) => "the primary lockbox".to_string(),
        (None, false) => "one of the lockboxes".to_string(),
    };
    format!(
        "this backup cannot be checked against {which} on this device until that lockbox has \
         been opened here; open it once, then retry"
    )
}

// The refusal both guards make: `vault_id` is the open workspace's own — `open`,
// read from its database — or recorded in the registry against any workspace
// other than `active`, the open one, whose record the live read stands in for.
fn refuse_held(open: Option<&str>, active: &str, root: &Path, vault_id: &str) -> Result<()> {
    if open == Some(vault_id) || Registry::load(root).holder_of(vault_id, active).is_some() {
        return Err(Error::VaultAlreadyOpen);
    }
    Ok(())
}

// Undo everything `create_vault_in` or `restore_vault_in` may have written.
// Removing the directory is what takes the restored workspace's token file with
// it — the one file of the set that is not named here.
pub(crate) fn discard(root: &Path, id: &str) {
    let dir = workspace::dir_of(root, id);
    storage::remove_db_files(&dir.join(storage::DB_FILE));
    let _ = fs::remove_file(dir.join(storage::KDF_SIDECAR_FILE));
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{identity, VaultStore};
    use crate::workspace::PRIMARY_ID;
    use std::sync::atomic::Ordering;

    fn store() -> SqliteStore {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "rowel-workspace-restore-{}-{}.db",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        SqliteStore::open(&path, &[9u8; 32]).unwrap()
    }

    // What `workspace_create` and `workspace_set_color` record: the key the
    // frontend sent, trimmed, and nothing at all for a blank one.
    #[test]
    fn a_tile_color_is_trimmed_and_blank_is_none() {
        assert_eq!(tile_color(Some(" rose ".into())).as_deref(), Some("rose"));
        assert_eq!(tile_color(Some("   ".into())), None);
        assert_eq!(tile_color(None), None);
    }

    fn listed(id: &str, server: Option<&str>) -> Workspace {
        Workspace {
            id: id.into(),
            name: None,
            vault_id: None,
            item_count: None,
            color: None,
            agents: false,
            server: server.map(String::from),
            fill_when_not_open: true,
        }
    }

    // The key material the ring would hold for lockbox `id`.
    fn ring_key(id: &str) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(vec![id.len() as u8; 32])
    }

    // Lockbox `id` under `root` as it is on disk: its key descriptor, and the
    // account it syncs through when it has one, sealed under its key.
    fn lockbox_on_disk(root: &Path, id: &str, kdf: &KdfParams, provider: Option<sync::Provider>) {
        let dir = workspace::dir_of(root, id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(storage::KDF_SIDECAR_FILE), kdf.to_json().unwrap()).unwrap();
        let Some(provider) = provider else {
            return;
        };
        let tokens = sync::Tokens {
            provider,
            access_token: Some("token".into()),
            account: Some("https://rowel.acme.example".into()),
            ..Default::default()
        };
        let key = VaultKey::from_material(ring_key(id), true);
        sync::persist_tokens_in(&dir, &key.cryptor(), &tokens).unwrap();
    }

    // A lockbox the user makes goes where their own lockboxes sync, whichever
    // lockbox is open: with an org lockbox in front that is another lockbox's
    // account, the primary's before the rest, and never the company's server.
    #[test]
    fn a_new_lockbox_is_given_the_users_own_account_and_never_a_server() {
        use sync::Provider;
        let root = tmp_root();
        let own = KdfParams::default_argon2id();
        let org = KdfParams::external("kid-1", 1);
        let url = "https://rowel.acme.example";
        lockbox_on_disk(&root, PRIMARY_ID, &own, Some(Provider::Dropbox));
        lockbox_on_disk(&root, "family", &own, Some(Provider::GoogleDrive));
        lockbox_on_disk(&root, "notes", &own, None);
        lockbox_on_disk(&root, "acme", &org, Some(Provider::RowelServer));
        lockbox_on_disk(&root, "acme-2", &org, Some(Provider::RowelServer));
        let registry = Registry {
            active: "acme".into(),
            workspaces: vec![
                listed("acme-2", Some(url)),
                listed("notes", None),
                listed("family", None),
                listed(PRIMARY_ID, None),
                listed("acme", Some(url)),
            ],
        };
        let ring = |id: &str| Some(ring_key(id));
        let found = |active: &str, key_of: &dyn Fn(&str) -> Option<Zeroizing<Vec<u8>>>| {
            account_beside(&root, &registry, active, key_of).map(|tokens| tokens.provider)
        };

        // The primary's first, though the registry lists it last.
        assert_eq!(found("acme", &ring), Some(Provider::Dropbox));
        // Not the open lockbox's own, which the caller has already asked.
        assert_eq!(found(PRIMARY_ID, &ring), Some(Provider::GoogleDrive));
        // One the ring holds no key for is passed over.
        let without_primary = |id: &str| (id != PRIMARY_ID).then(|| ring_key(id));
        assert_eq!(found("acme", &without_primary), Some(Provider::GoogleDrive));
        // And with nothing of the user's syncing, there is none: the other
        // org lockbox's server is not one.
        let orgs_only = |id: &str| id.starts_with("acme").then(|| ring_key(id));
        assert_eq!(found("acme", &orgs_only), None);
    }

    // A key of the right shape; nothing here derives or opens anything with it.
    fn key() -> VaultKey {
        VaultKey::Argon2 {
            master: Zeroizing::new(vec![0u8; 32]),
        }
    }

    fn open_with(store: SqliteStore) -> AppState {
        let state = AppState::default();
        state.session.lock().unwrap().set(key(), store, false);
        state
    }

    // A data dir with no registry file: one primary, nothing recorded.
    fn tmp_root() -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rowel-workspace-guard-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // The collision seen live: the vault the user is looking at as they pick
    // which pack to restore.
    #[test]
    fn the_open_workspaces_own_vault_is_refused() {
        let store = store();
        identity::adopt_vault_id(&store, "a1b2").unwrap();

        assert!(matches!(
            guard_other_vault(&open_with(store), &tmp_root(), "a1b2"),
            Err(Error::VaultAlreadyOpen)
        ));
    }

    // Every other pack on the account is exactly what this flow is for.
    #[test]
    fn another_vault_on_the_same_account_is_allowed() {
        let store = store();
        identity::adopt_vault_id(&store, "a1b2").unwrap();

        assert!(guard_other_vault(&open_with(store), &tmp_root(), "cafe").is_ok());
    }

    // A vault created before ids existed answers to no pack, so it cannot be
    // the one being restored.
    #[test]
    fn a_vault_with_no_id_collides_with_nothing() {
        assert!(guard_other_vault(&open_with(store()), &tmp_root(), "a1b2").is_ok());
    }

    // The collision seen through the registry: a workspace that is locked, and
    // whose vault id a sync recorded — the one the live check cannot reach.
    #[test]
    fn a_locked_workspaces_recorded_vault_is_refused() {
        let root = tmp_root();
        Registry {
            active: PRIMARY_ID.into(),
            workspaces: vec![
                Workspace {
                    id: PRIMARY_ID.into(),
                    name: None,
                    vault_id: None,
                    item_count: None,
                    color: None,
                    agents: false,
                    server: None,
                    fill_when_not_open: true,
                },
                Workspace {
                    id: "b2c3".into(),
                    name: Some("Work".into()),
                    vault_id: Some("cafe".into()),
                    item_count: None,
                    color: None,
                    agents: false,
                    server: None,
                    fill_when_not_open: true,
                },
            ],
        }
        .save(&root)
        .unwrap();

        // Asked from the open primary, which holds another vault entirely.
        let store = store();
        identity::adopt_vault_id(&store, "a1b2").unwrap();
        let state = open_with(store);
        assert!(matches!(
            guard_other_vault(&state, &root, "cafe"),
            Err(Error::VaultAlreadyOpen)
        ));
        // A pack nobody here holds is still fine.
        assert!(guard_other_vault(&state, &root, "beef").is_ok());
    }

    // A locked session has nothing to compare against live, and the registry
    // records nothing for this pack. The lease the restore takes next is what
    // turns the locked session away, and it says `Locked` when it does.
    #[test]
    fn a_locked_workspace_is_left_to_the_lease_to_refuse() {
        assert!(guard_other_vault(&AppState::default(), &tmp_root(), "a1b2").is_ok());
    }

    // A "data dir" that is a file: the registry reads as the default single
    // workspace, and saving it cannot create anything beneath.
    fn unwritable_root() -> std::path::PathBuf {
        let path = tmp_root().join("not-a-directory");
        fs::write(&path, "").unwrap();
        path
    }

    // The rename the user asked for, in both copies, in one step.
    #[test]
    fn naming_the_open_vault_writes_the_registry_with_it() {
        let root = tmp_root();
        let state = open_with(store());

        assert!(name_the_open_vault(&state, &root, PRIMARY_ID, "Home", 20).unwrap());
        let session = state.session.lock().unwrap();
        assert_eq!(
            identity::vault_name(session.store().unwrap()).unwrap(),
            (Some("Home".into()), 20)
        );
        assert_eq!(
            Registry::load(&root).workspaces[0].name.as_deref(),
            Some("Home")
        );
    }

    // The vault holds a name stamped by a device whose clock runs ahead of this
    // one. Stamped `now` the rename would read as the older of the two, and the
    // next pull would hand the old name straight back; it has to outrank what it
    // replaces instead.
    #[test]
    fn a_rename_outranks_a_name_stamped_by_a_faster_clock() {
        let root = tmp_root();
        let store = store();
        identity::set_vault_name(&store, "Work", 5_000).unwrap();
        let state = open_with(store);

        assert!(name_the_open_vault(&state, &root, PRIMARY_ID, "Home", 20).unwrap());
        let session = state.session.lock().unwrap();
        let (name, at_ms) = identity::vault_name(session.store().unwrap()).unwrap();
        assert_eq!(name.as_deref(), Some("Home"));
        assert!(identity::name_wins(
            (name.as_deref(), at_ms),
            (Some("Work"), 5_000)
        ));
    }

    // The rollback, which is only safe because the mirror and the undo happen
    // under the one session guard: no sync run can have seen "Home", so putting
    // "Work" back cannot overwrite a name adopted in between.
    #[test]
    fn a_registry_that_will_not_take_the_name_puts_the_vaults_name_back() {
        let store = store();
        identity::set_vault_name(&store, "Work", 10).unwrap();
        let state = open_with(store);

        assert!(name_the_open_vault(&state, &unwritable_root(), PRIMARY_ID, "Home", 20).is_err());
        let session = state.session.lock().unwrap();
        assert_eq!(
            identity::vault_name(session.store().unwrap()).unwrap(),
            (Some("Work".into()), 10)
        );
    }

    // A vault that had no name is put back to having none, not to an empty one.
    #[test]
    fn an_unnamed_vault_is_put_back_unnamed() {
        let state = open_with(store());

        assert!(name_the_open_vault(&state, &unwritable_root(), PRIMARY_ID, "Home", 20).is_err());
        let session = state.session.lock().unwrap();
        assert_eq!(
            identity::vault_name(session.store().unwrap()).unwrap(),
            (None, 0)
        );
    }

    // Any workspace but the open one — and the open one while it is locked —
    // has no vault to write to, and is left to the registry alone.
    #[test]
    fn only_the_open_workspace_has_a_vault_to_name() {
        let root = tmp_root();
        assert!(!name_the_open_vault(&open_with(store()), &root, "b2c3", "Home", 20).unwrap());
        assert!(!name_the_open_vault(&AppState::default(), &root, PRIMARY_ID, "Home", 20).unwrap());
    }

    // The proof a delete asks for, on files rather than on the session — which
    // is what lets it be asked of a locked workspace.
    #[test]
    fn a_password_is_proved_against_the_workspaces_own_files() {
        let root = tmp_root();
        let dir = workspace::dir_of(&root, "a1b2");
        crate::store::create_private_dir(&dir).unwrap();
        let params = crate::crypto::KdfParams::argon2id(b"salt-0123456789012345", 256, 1, 1);
        storage::atomic_write_file(
            &dir.join(storage::KDF_SIDECAR_FILE),
            &params.to_json().unwrap(),
        )
        .unwrap();
        let key = VaultKey::Argon2 {
            master: crate::crypto::derive(b"right-password", &params).unwrap(),
        };
        drop(SqliteStore::open(&dir.join(storage::DB_FILE), &*key.sqlcipher_key()).unwrap());

        assert!(verify_password_in(&dir, "right-password").is_ok());
        assert!(matches!(
            verify_password_in(&dir, "wrong-password"),
            Err(Error::InvalidPassword)
        ));
    }

    // A restore whose pack opened with a password other than the vault's: the
    // lockbox is recorded but stays closed, the workspace the user was in comes
    // back as it was, and the refusal names the lockbox to move.
    #[test]
    fn a_lockbox_off_the_vault_password_is_installed_closed() {
        let root = tmp_root();
        let state = open_with(store());
        let previous = state.session.lock().unwrap().take_out().unwrap();
        *state.active_workspace.lock().unwrap() = "c3d4".into();
        let workspace = Workspace {
            id: "c3d4".into(),
            name: Some("Work".into()),
            vault_id: Some("cafe".into()),
            item_count: None,
            color: None,
            agents: false,
            server: None,
            fill_when_not_open: true,
        };

        let refused = install_closed(
            &state,
            &root,
            workspace,
            PRIMARY_ID.into(),
            previous,
            &Source::Account {
                file_id: "drive-file-1".into(),
                tokens: sync::Tokens::default(),
                account: Account::Open { generation: 0 },
            },
        );

        assert!(matches!(
            refused,
            Err(Error::VaultPasswordRequired { workspace_id }) if workspace_id == "c3d4"
        ));
        let registry = Registry::load(&root);
        assert!(registry.contains("c3d4"));
        assert_eq!(registry.active, PRIMARY_ID, "not the one the app opens");
        assert_eq!(*state.active_workspace.lock().unwrap(), PRIMARY_ID);
        assert!(state.session.lock().unwrap().is_unlocked());
    }

    const BACKUP_PASSWORD: &str = "correct horse battery staple";

    // A lockbox in `dir` as this device keeps one — its descriptor beside its
    // database, one entry, named "Work", carrying `vault_id` when it has one —
    // under a salt of its own and costs cheap enough to derive in a test; and a
    // `.rowel` of it, as `export_vault` writes one. Its key comes back for the
    // ring.
    fn lockbox_in(dir: &Path, vault_id: Option<&str>) -> (VaultKey, PathBuf) {
        crate::store::create_private_dir(dir).unwrap();
        let params = KdfParams::argon2id(&crate::crypto::random_id_bytes(), 256, 1, 1);
        let descriptor = params.to_json().unwrap();
        storage::atomic_write_file(&dir.join(storage::KDF_SIDECAR_FILE), &descriptor).unwrap();
        let key = VaultKey::Argon2 {
            master: crate::crypto::derive(BACKUP_PASSWORD.as_bytes(), &params).unwrap(),
        };
        let source = SqliteStore::open(&dir.join(storage::DB_FILE), &*key.sqlcipher_key()).unwrap();
        if let Some(vault_id) = vault_id {
            identity::adopt_vault_id(&source, vault_id).unwrap();
        }
        identity::set_vault_name(&source, "Work", 1_700_000_000_000).unwrap();
        source.upsert(&entry("e1")).unwrap();
        let elsewhere = tmp_root();
        let bytes = sync::pack::pack_store(
            &source,
            &*key.sqlcipher_key(),
            &descriptor,
            None,
            &elsewhere.join("scratch"),
        )
        .unwrap();
        let backup = elsewhere.join("Rowel backup 2026-11-23.rowel");
        fs::write(&backup, bytes).unwrap();
        (key, backup)
    }

    // A backup of a vault kept on no device here.
    fn backup_of(vault_id: Option<&str>) -> PathBuf {
        lockbox_in(&tmp_root().join("elsewhere"), vault_id).1
    }

    fn lockbox(id: &str, name: Option<&str>, vault_id: Option<&str>) -> Workspace {
        Workspace {
            id: id.into(),
            name: name.map(Into::into),
            vault_id: vault_id.map(Into::into),
            item_count: None,
            color: None,
            agents: false,
            server: None,
            fill_when_not_open: true,
        }
    }

    fn record(root: &Path, workspaces: Vec<Workspace>) {
        Registry {
            active: PRIMARY_ID.into(),
            workspaces,
        }
        .save(root)
        .unwrap();
    }

    fn entry(id: &str) -> crate::store::Record {
        crate::store::Record {
            id: id.into(),
            kind: "login".into(),
            title: "Example".into(),
            tags: "[]".into(),
            url_host: "example.com".into(),
            created_at: 100,
            updated_at: 200,
            deleted_at: None,
            payload: b"sealed".to_vec(),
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

    // The open primary, holding vault `vault_id`.
    fn open_vault(vault_id: &str) -> AppState {
        let store = store();
        identity::adopt_vault_id(&store, vault_id).unwrap();
        open_with(store)
    }

    fn chosen(path: &Path) -> PathGrants {
        let grants = PathGrants::default();
        grants.grant(path, Purpose::Backup);
        grants
    }

    fn read(path: &Path, grants: &PathGrants) -> Result<Vec<u8>> {
        tauri::async_runtime::block_on(read_backup(path, grants))
    }

    // The restore's lease and repoint, as `restore_workspace` takes them: the
    // open session out, the paths on the new workspace `id`.
    fn lease_for(state: &AppState, id: &str) -> (String, Lease) {
        let lease = state.session.lock().unwrap().take_out().unwrap();
        let active = std::mem::replace(&mut *state.active_workspace.lock().unwrap(), id.into());
        (active, lease)
    }

    // The new workspace's directory, as `restore_vault_in` makes it.
    fn new_dir(root: &Path, id: &str) -> PathBuf {
        let dir = workspace::dir_of(root, id);
        crate::store::create_private_dir(&dir).unwrap();
        dir
    }

    // The steps a file restore takes up to the vault-password check, in its
    // order: read the chosen file, take the lease, install the pack, ask
    // whether this device already holds it, settle the name. The lockbox it
    // leaves opens with the backup's password beside the open one, and is the
    // vault the backup was taken from.
    #[test]
    fn a_backup_restores_as_a_second_lockbox_that_opens() {
        let root = tmp_root();
        let state = open_vault("a1b2");
        let backup = backup_of(Some("cafe"));
        let grants = chosen(&backup);

        let bytes = read(&backup, &grants).unwrap();
        let (previous_active, previous) = lease_for(&state, "c3d4");
        let dir = new_dir(&root, "c3d4");
        let (_, store, entries, vault_id) =
            install_pack(&dir, &bytes, BACKUP_PASSWORD, None).unwrap();
        guard_restored_vault(&state, &previous, &previous_active, &root, &vault_id).unwrap();
        let name = settle_name(&store, String::new(), &vault_id).unwrap();
        drop(store);

        assert_eq!(vault_id, "cafe", "the vault the backup was taken from");
        assert_eq!(name, "Work", "under the name it carries");
        assert_eq!(entries.len(), 1);
        let key = verify_password_in(&dir, BACKUP_PASSWORD).unwrap();
        let reopened = SqliteStore::open(&dir.join(storage::DB_FILE), &*key.sqlcipher_key());
        assert_eq!(
            identity::vault_id(&reopened.unwrap()).unwrap().as_deref(),
            Some("cafe")
        );
        // Beside the open lockbox, not over it: the lease still holds that one,
        // as it was.
        assert_eq!(
            identity::vault_id(&previous.store).unwrap().as_deref(),
            Some("a1b2")
        );
    }

    // A wrong password writes nothing that outlives the unwinding, and the
    // lockbox the user was in comes back open. The grant stays, so the retry
    // reads the same file without asking for it again.
    #[test]
    fn a_wrong_backup_password_leaves_nothing_behind_and_the_session_intact() {
        let root = tmp_root();
        let state = open_vault("a1b2");
        let backup = backup_of(Some("cafe"));
        let grants = chosen(&backup);

        let bytes = read(&backup, &grants).unwrap();
        let (previous_active, previous) = lease_for(&state, "c3d4");
        let dir = new_dir(&root, "c3d4");
        let refused = install_pack(&dir, &bytes, "not the password", None).map(drop);
        assert!(matches!(refused, Err(Error::InvalidPassword)));
        discard(&root, "c3d4");
        restore(&state, previous_active, previous);

        assert!(!dir.exists());
        assert!(!Registry::load(&root).contains("c3d4"));
        assert!(state.session.lock().unwrap().is_unlocked());
        assert_eq!(*state.active_workspace.lock().unwrap(), PRIMARY_ID);
        assert!(grants.holds(&backup, Purpose::Backup));
        assert!(read(&backup, &grants).is_ok());
    }

    // The webview's word is not a choice: a path nobody granted, or one granted
    // for another reader, is refused before a byte of it is read.
    #[test]
    fn a_backup_nobody_chose_is_refused() {
        let backup = backup_of(Some("cafe"));
        let grants = PathGrants::default();
        assert!(matches!(read(&backup, &grants), Err(Error::Unsupported(_))));

        grants.grant(&backup, Purpose::Import);
        assert!(matches!(read(&backup, &grants), Err(Error::Unsupported(_))));
        assert!(
            grants.holds(&backup, Purpose::Import),
            "the other choice is left alone"
        );
    }

    // Chosen, but not a file: only a regular one is read.
    #[test]
    fn only_a_regular_file_is_read_as_a_backup() {
        let dir = tmp_root();
        assert!(read(&dir, &chosen(&dir)).is_err());
    }

    // The open lockbox's own vault: the user backed up the lockbox they are
    // looking at. Refused once the pack opens, and unwound like any failure.
    #[test]
    fn a_backup_of_the_open_lockbox_is_refused_and_leaves_nothing() {
        let root = tmp_root();
        let state = open_vault("cafe");
        let backup = backup_of(Some("cafe"));
        let grants = chosen(&backup);

        let bytes = read(&backup, &grants).unwrap();
        let (previous_active, previous) = lease_for(&state, "c3d4");
        let dir = new_dir(&root, "c3d4");
        let (_, store, _, vault_id) = install_pack(&dir, &bytes, BACKUP_PASSWORD, None).unwrap();
        let refused = guard_restored_vault(&state, &previous, &previous_active, &root, &vault_id);
        assert!(matches!(refused, Err(Error::VaultAlreadyOpen)));
        drop(store);
        discard(&root, "c3d4");
        restore(&state, previous_active, previous);

        assert!(!dir.exists());
        assert!(state.session.lock().unwrap().is_unlocked());
        assert_eq!(*state.active_workspace.lock().unwrap(), PRIMARY_ID);
    }

    // A locked lockbox the registry records as holding the vault is refused the
    // same way — the record the live read cannot reach.
    #[test]
    fn a_backup_of_a_locked_lockbox_recorded_here_is_refused() {
        let root = tmp_root();
        Registry {
            active: PRIMARY_ID.into(),
            workspaces: vec![
                Workspace {
                    id: PRIMARY_ID.into(),
                    name: None,
                    vault_id: Some("a1b2".into()),
                    item_count: None,
                    color: None,
                    agents: false,
                    server: None,
                    fill_when_not_open: true,
                },
                Workspace {
                    id: "b2c3".into(),
                    name: Some("Work".into()),
                    vault_id: Some("beef".into()),
                    item_count: None,
                    color: None,
                    agents: false,
                    server: None,
                    fill_when_not_open: true,
                },
            ],
        }
        .save(&root)
        .unwrap();
        let state = open_vault("a1b2");
        let (previous_active, previous) = lease_for(&state, "c3d4");

        assert!(matches!(
            guard_restored_vault(&state, &previous, &previous_active, &root, "beef"),
            Err(Error::VaultAlreadyOpen)
        ));
        assert!(matches!(
            guard_restored_vault(&state, &previous, &previous_active, &root, "a1b2"),
            Err(Error::VaultAlreadyOpen)
        ));
        assert!(guard_restored_vault(&state, &previous, &previous_active, &root, "f00d").is_ok());
    }

    // A backup made before vaults carried ids answers to the id its key
    // descriptor derives: the same for every restore of it, another for
    // another vault's, and written into the vault for the registry to record.
    #[test]
    fn a_backup_with_no_vault_id_answers_to_its_descriptor() {
        let root = tmp_root();
        let bytes = fs::read(backup_of(None)).unwrap();

        let (_, store, _, vault_id) =
            install_pack(&new_dir(&root, "c3d4"), &bytes, BACKUP_PASSWORD, None).unwrap();
        let (_, _, _, again) =
            install_pack(&new_dir(&root, "d4e5"), &bytes, BACKUP_PASSWORD, None).unwrap();
        let other = fs::read(backup_of(None)).unwrap();
        let (_, _, _, another) =
            install_pack(&new_dir(&root, "e5f6"), &other, BACKUP_PASSWORD, None).unwrap();

        assert_eq!(vault_id.len(), 32);
        assert!(vault_id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            identity::vault_id(&store).unwrap().as_deref(),
            Some(&*vault_id)
        );
        assert_eq!(again, vault_id);
        assert_ne!(another, vault_id);
    }

    // The case the registry cannot answer: a locked lockbox that never synced,
    // so it has no id on record, backed up and then restored beside itself. Its
    // own database, opened with the key the app holds for it, says which vault
    // it is; the restore is refused and unwound, and nothing of it is left.
    #[test]
    fn a_backup_of_a_locked_lockbox_that_never_synced_is_refused_and_leaves_nothing() {
        let root = tmp_root();
        let (key, backup) = lockbox_in(&workspace::dir_of(&root, "b2c3"), Some("cafe"));
        record(
            &root,
            vec![
                lockbox(PRIMARY_ID, None, None),
                lockbox("b2c3", Some("Work"), None),
            ],
        );
        let state = open_vault("a1b2");
        state
            .keyring
            .lock()
            .unwrap()
            .insert("b2c3", key.biometric_material());
        let grants = chosen(&backup);

        let bytes = read(&backup, &grants).unwrap();
        let (previous_active, previous) = lease_for(&state, "c3d4");
        let dir = new_dir(&root, "c3d4");
        let (_, store, _, vault_id) = install_pack(&dir, &bytes, BACKUP_PASSWORD, None).unwrap();
        let refused = guard_restored_vault(&state, &previous, &previous_active, &root, &vault_id);
        assert!(matches!(refused, Err(Error::VaultAlreadyOpen)));
        // Another vault would have gone through: the lockbox was read, not
        // merely suspected.
        assert!(guard_restored_vault(&state, &previous, &previous_active, &root, "f00d").is_ok());
        drop(store);
        discard(&root, "c3d4");
        restore(&state, previous_active, previous);

        assert!(!dir.exists());
        assert!(state.session.lock().unwrap().is_unlocked());
        assert_eq!(*state.active_workspace.lock().unwrap(), PRIMARY_ID);
        let registry = Registry::load(&root);
        assert!(!registry.contains("c3d4"));
        // The lockbox it was taken from is as it was, and its record too.
        assert_eq!(registry.workspaces[1].vault_id, None);
        assert!(verify_password_in(&workspace::dir_of(&root, "b2c3"), BACKUP_PASSWORD).is_ok());
    }

    // A lockbox with no id on record that the app holds no key for — or a key
    // that does not open it — cannot say which vault it is, so it could be the
    // one in the backup: the restore is refused, naming it, until it has been
    // opened here. A registry entry with no database behind it holds no vault,
    // and never stands in the way.
    #[test]
    fn a_lockbox_the_app_cannot_read_holds_the_restore_until_it_is_opened() {
        let root = tmp_root();
        let (key, _) = lockbox_in(&workspace::dir_of(&root, "b2c3"), Some("beef"));
        record(
            &root,
            vec![
                lockbox(PRIMARY_ID, None, None),
                lockbox("b2c3", Some("Work"), None),
                lockbox("d4e5", Some("Gone"), None),
            ],
        );
        let state = open_vault("a1b2");
        let (previous_active, previous) = lease_for(&state, "c3d4");
        let guard = || guard_restored_vault(&state, &previous, &previous_active, &root, "cafe");

        let refused = guard();
        assert!(
            matches!(&refused, Err(Error::Other(message)) if message.contains("the lockbox \"Work\"")),
            "{refused:?}"
        );

        let (stale, _) = lockbox_in(&tmp_root(), Some("beef"));
        state
            .keyring
            .lock()
            .unwrap()
            .insert("b2c3", stale.biometric_material());
        assert!(matches!(guard(), Err(Error::Other(_))));

        state
            .keyring
            .lock()
            .unwrap()
            .insert("b2c3", key.biometric_material());
        assert!(guard().is_ok());
    }

    // What a backup file has to be asked once it opens is not asked of an
    // account's pack: a lockbox the app cannot read refuses a file restore, and
    // has no say over the vault an account holds, which was asked by its id
    // before the download.
    #[test]
    fn a_lockbox_the_app_cannot_read_does_not_hold_up_a_restore_from_an_account() {
        let root = tmp_root();
        let _ = lockbox_in(&workspace::dir_of(&root, "b2c3"), Some("beef"));
        record(
            &root,
            vec![
                lockbox(PRIMARY_ID, None, None),
                lockbox("b2c3", Some("Work"), None),
            ],
        );
        let state = open_vault("a1b2");
        let (previous_active, previous) = lease_for(&state, "c3d4");
        let restored = new_dir(&root, "c3d4");
        let guard = |source: &Source<'_>| {
            source.guard_opened(
                &state,
                &previous,
                &previous_active,
                &root,
                &restored,
                "cafe",
            )
        };

        let account = Source::Account {
            file_id: "f1".into(),
            tokens: sync::Tokens {
                provider: sync::Provider::GoogleDrive,
                access_token: Some("access".into()),
                refresh_token: Some("refresh".into()),
                expires_at: Some(4_102_444_800),
                account: None,
                ..Default::default()
            },
            account: Account::Pending,
        };
        assert!(guard(&account).is_ok());

        let grants = PathGrants::default();
        let file = Source::File {
            path: root.join("backup.rowel"),
            grants: &grants,
        };
        assert!(matches!(guard(&file), Err(Error::Other(_))));
    }

    // A password change that crashed on the backup's source left that lockbox's
    // descriptor on the way to a new key. Read as it stood, it is not the one
    // the backup was taken under, and the backup would pass as another vault's:
    // the lockbox is rolled back before the checks read it.
    #[test]
    fn a_source_caught_mid_password_change_is_rolled_back_before_it_is_compared() {
        let root = tmp_root();
        let source_dir = workspace::dir_of(&root, "b2c3");
        let (_, backup) = lockbox_in(&source_dir, None);
        record(
            &root,
            vec![
                lockbox(PRIMARY_ID, None, None),
                lockbox(
                    "b2c3",
                    Some("Work"),
                    Some("0123456789abcdef0123456789abcdef"),
                ),
            ],
        );
        fs::copy(
            source_dir.join(storage::DB_FILE),
            source_dir.join(storage::DB_REKEY_BACKUP_FILE),
        )
        .unwrap();
        fs::copy(
            source_dir.join(storage::KDF_SIDECAR_FILE),
            source_dir.join(storage::KDF_SIDECAR_REKEY_BACKUP_FILE),
        )
        .unwrap();
        fs::write(source_dir.join(storage::KDF_SIDECAR_FILE), "new-params").unwrap();
        let state = open_vault("a1b2");

        let grants = chosen(&backup);
        let bytes = read(&backup, &grants).unwrap();
        let (previous_active, previous) = lease_for(&state, "c3d4");
        let dir = new_dir(&root, "c3d4");
        let (_, store, _, vault_id) = install_pack(&dir, &bytes, BACKUP_PASSWORD, None).unwrap();

        let file = Source::File {
            path: backup.clone(),
            grants: &grants,
        };
        assert!(matches!(
            file.guard_opened(&state, &previous, &previous_active, &root, &dir, &vault_id),
            Err(Error::VaultAlreadyOpen)
        ));
        assert!(!source_dir.join(storage::DB_REKEY_BACKUP_FILE).exists());
        drop(store);
    }

    // The first restore of a backup with no vault id recorded the id its
    // descriptor derives; the second derives the same one and is turned away.
    #[test]
    fn the_same_backup_with_no_vault_id_is_refused_the_second_time() {
        let root = tmp_root();
        let backup = backup_of(None);
        let grants = chosen(&backup);
        let bytes = read(&backup, &grants).unwrap();
        let (_, first, _, first_id) =
            install_pack(&new_dir(&root, "c3d4"), &bytes, BACKUP_PASSWORD, None).unwrap();
        drop(first);
        record(
            &root,
            vec![
                lockbox(PRIMARY_ID, None, None),
                lockbox("c3d4", Some("Work"), Some(&first_id)),
            ],
        );
        let state = open_vault("a1b2");

        let (previous_active, previous) = lease_for(&state, "d4e5");
        let dir = new_dir(&root, "d4e5");
        let (_, store, _, vault_id) = install_pack(&dir, &bytes, BACKUP_PASSWORD, None).unwrap();

        assert_eq!(vault_id, first_id);
        assert!(matches!(
            guard_restored_vault(&state, &previous, &previous_active, &root, &vault_id),
            Err(Error::VaultAlreadyOpen)
        ));
        drop(store);
        discard(&root, "d4e5");
        restore(&state, previous_active, previous);
        assert!(!dir.exists());
    }

    // A lockbox here from before vaults carried ids, never synced, backed up:
    // the backup derives its id from the descriptor, and the lockbox — read
    // with its key — answers to the same one.
    #[test]
    fn a_backup_of_a_lockbox_here_with_no_vault_id_is_refused() {
        let root = tmp_root();
        let (key, backup) = lockbox_in(&workspace::dir_of(&root, "b2c3"), None);
        record(
            &root,
            vec![
                lockbox(PRIMARY_ID, None, None),
                lockbox("b2c3", Some("Work"), None),
            ],
        );
        let state = open_vault("a1b2");
        state
            .keyring
            .lock()
            .unwrap()
            .insert("b2c3", key.biometric_material());

        let bytes = read(&backup, &chosen(&backup)).unwrap();
        let (previous_active, previous) = lease_for(&state, "c3d4");
        let (_, _, _, vault_id) =
            install_pack(&new_dir(&root, "c3d4"), &bytes, BACKUP_PASSWORD, None).unwrap();

        assert!(matches!(
            guard_restored_vault(&state, &previous, &previous_active, &root, &vault_id),
            Err(Error::VaultAlreadyOpen)
        ));
    }

    // A lockbox from before ids was backed up, then given a minted id by its
    // first sync. The backup still derives its id from the descriptor, which
    // no longer matches the lockbox's; the descriptor itself still does.
    #[test]
    fn an_older_backup_is_refused_beside_its_source_once_the_source_has_an_id() {
        let root = tmp_root();
        let source_dir = workspace::dir_of(&root, "b2c3");
        let (key, backup) = lockbox_in(&source_dir, None);
        let minted = "0123456789abcdef0123456789abcdef";
        {
            let store =
                SqliteStore::open(&source_dir.join(storage::DB_FILE), &*key.sqlcipher_key())
                    .unwrap();
            identity::adopt_vault_id(&store, minted).unwrap();
        }
        record(
            &root,
            vec![
                lockbox(PRIMARY_ID, None, None),
                lockbox("b2c3", Some("Work"), Some(minted)),
            ],
        );
        let state = open_vault("a1b2");

        let bytes = read(&backup, &chosen(&backup)).unwrap();
        let (previous_active, previous) = lease_for(&state, "c3d4");
        let dir = new_dir(&root, "c3d4");
        let (_, store, _, vault_id) = install_pack(&dir, &bytes, BACKUP_PASSWORD, None).unwrap();

        // The ids alone let it through: that is the gap the descriptor closes.
        assert_ne!(vault_id, minted);
        assert!(
            guard_restored_vault(&state, &previous, &previous_active, &root, &vault_id).is_ok()
        );
        assert!(matches!(
            guard_backup_source(&root, &dir),
            Err(Error::VaultAlreadyOpen)
        ));
        drop(store);
        discard(&root, "c3d4");
        restore(&state, previous_active, previous);
        assert!(!dir.exists());
    }

    // Another vault's backup shares no descriptor with anything here, and a
    // restored lockbox is not turned away by its own.
    #[test]
    fn a_backup_of_no_lockbox_here_passes_the_descriptor_check() {
        let root = tmp_root();
        let _ = lockbox_in(&workspace::dir_of(&root, "b2c3"), None);
        record(
            &root,
            vec![
                lockbox(PRIMARY_ID, None, None),
                lockbox("b2c3", Some("Work"), None),
            ],
        );

        let backup = backup_of(None);
        let bytes = read(&backup, &chosen(&backup)).unwrap();
        let dir = new_dir(&root, "c3d4");
        let _installed = install_pack(&dir, &bytes, BACKUP_PASSWORD, None).unwrap();

        assert!(guard_backup_source(&root, &dir).is_ok());
    }

    // A pack from an account answers to the id its file name gives it, over
    // whatever its snapshot carries — as it always has.
    #[test]
    fn a_pack_from_an_account_answers_to_its_file_name() {
        let root = tmp_root();
        let bytes = fs::read(backup_of(Some("cafe"))).unwrap();
        let dir = new_dir(&root, "c3d4");

        let (_, store, _, vault_id) =
            install_pack(&dir, &bytes, BACKUP_PASSWORD, Some("9f3c1a2b")).unwrap();

        assert_eq!(vault_id, "9f3c1a2b");
        assert_eq!(
            identity::vault_id(&store).unwrap().as_deref(),
            Some("9f3c1a2b")
        );
    }

    #[test]
    fn a_pack_under_a_bound_key_is_the_lockbox_the_key_is_bound_to() {
        let root = tmp_root();
        let first = KdfParams::argon2id(&[7; 32], 256, 1, 1)
            .bind("cafe")
            .unwrap();
        let key = VaultKey::Argon2 {
            master: crate::crypto::derive(BACKUP_PASSWORD.as_bytes(), &first).unwrap(),
        };
        let bytes = sync::pack::pack_empty(
            &*key.sqlcipher_key(),
            &first.to_json().unwrap(),
            &tmp_root().join("scratch"),
        )
        .unwrap();

        let misfiled = new_dir(&root, "c3d4");
        assert!(install_pack(&misfiled, &bytes, BACKUP_PASSWORD, Some("beef")).is_err());
        assert_eq!(fs::read_dir(&misfiled).unwrap().count(), 0);

        let dir = new_dir(&root, "d4e5");
        let (_, store, _, vault_id) = install_pack(&dir, &bytes, BACKUP_PASSWORD, None).unwrap();
        assert_eq!(vault_id, "cafe");
        assert_eq!(identity::vault_id(&store).unwrap().as_deref(), Some("cafe"));
        assert!(guard_backup_source(&root, &dir).is_ok());

        let source = new_dir(&root, "b2c3");
        fs::write(
            source.join(storage::KDF_SIDECAR_FILE),
            first.next_generation().to_json().unwrap(),
        )
        .unwrap();
        record(&root, vec![lockbox("b2c3", Some("Work"), None)]);
        assert!(matches!(
            guard_backup_source(&root, &dir),
            Err(Error::VaultAlreadyOpen)
        ));
    }

    // Installed, open or closed, the file has done what it was chosen for: its
    // grant is spent, and reading it again needs the user's say.
    #[test]
    fn a_lockbox_restored_closed_from_a_backup_spends_its_grant() {
        let root = tmp_root();
        let state = open_vault("a1b2");
        let backup = backup_of(Some("cafe"));
        let grants = chosen(&backup);
        let (previous_active, previous) = lease_for(&state, "c3d4");
        let workspace = Workspace {
            id: "c3d4".into(),
            name: Some("Work".into()),
            vault_id: Some("cafe".into()),
            item_count: None,
            color: None,
            agents: false,
            server: None,
            fill_when_not_open: true,
        };
        let source = Source::File {
            path: backup.clone(),
            grants: &grants,
        };

        let refused = install_closed(&state, &root, workspace, previous_active, previous, &source);

        assert!(matches!(refused, Err(Error::VaultPasswordRequired { .. })));
        assert!(Registry::load(&root).contains("c3d4"));
        assert!(!grants.holds(&backup, Purpose::Backup));
        assert!(matches!(read(&backup, &grants), Err(Error::Unsupported(_))));
    }

    // The proof a delete and a move ask of a lockbox, under its own backoff: a
    // wrong password counts, the right one clears what the wrong ones left.
    #[test]
    fn a_lockbox_password_is_proved_under_its_own_backoff() {
        let root = tmp_root();
        let dir = workspace::dir_of(&root, "a1b2");
        crate::store::create_private_dir(&dir).unwrap();
        let params = crate::crypto::KdfParams::argon2id(b"salt-0123456789012345", 256, 1, 1);
        storage::atomic_write_file(
            &dir.join(storage::KDF_SIDECAR_FILE),
            &params.to_json().unwrap(),
        )
        .unwrap();
        let key = VaultKey::Argon2 {
            master: crate::crypto::derive(b"right-password", &params).unwrap(),
        };
        drop(SqliteStore::open(&dir.join(storage::DB_FILE), &*key.sqlcipher_key()).unwrap());

        let prove = |password: &str| {
            tauri::async_runtime::block_on(prove_lockbox_password(
                &dir,
                Zeroizing::new(password.to_string()),
            ))
        };
        assert!(matches!(prove("wrong"), Err(Error::InvalidPassword)));
        assert_ne!(
            auth::LockoutState::load_in(&dir).unwrap(),
            auth::LockoutState::default()
        );
        assert!(prove("right-password").is_ok());
        assert_eq!(
            auth::LockoutState::load_in(&dir).unwrap(),
            auth::LockoutState::default()
        );
    }

    // Leaving the field blank is what most restores will do: the vault already
    // has a name, and it is the one the user knows it by.
    #[test]
    fn a_blank_name_takes_the_one_the_pack_carries() {
        let store = store();
        identity::set_vault_name(&store, "Work", 1_700_000_000_000).unwrap();

        assert_eq!(
            settle_name(&store, String::new(), "9f3c1a2b").unwrap(),
            "Work"
        );
        // Untouched: nothing was renamed, so nothing new is owed to the account.
        assert_eq!(
            identity::vault_name(&store).unwrap(),
            (Some("Work".into()), 1_700_000_000_000)
        );
    }

    // A pack written before names travelled carries none.
    #[test]
    fn a_blank_name_over_a_nameless_pack_falls_back_to_the_label() {
        assert_eq!(
            settle_name(&store(), String::new(), "9f3c1a2b").unwrap(),
            "Lockbox 9f3c1a"
        );
    }

    // A typed name overrides the pack's, and goes into the vault stamped — so
    // the next sync carries it to every other device.
    #[test]
    fn a_typed_name_wins_and_is_written_into_the_vault() {
        let store = store();
        identity::set_vault_name(&store, "Work", 1).unwrap();

        assert_eq!(
            settle_name(&store, "Home".into(), "9f3c1a2b").unwrap(),
            "Home"
        );
        let (name, at_ms) = identity::vault_name(&store).unwrap();
        assert_eq!(name.as_deref(), Some("Home"));
        assert!(at_ms > 1);
    }

    // The pack was named by a device whose clock runs ahead of this one. Stamped
    // `now`, the typed name would read as the older of the two: the sync that
    // follows the restore would put the packed name back and skip the upload,
    // because both sides would then agree — losing the override in silence.
    #[test]
    fn a_typed_name_outranks_a_pack_stamped_in_the_future() {
        let store = store();
        // Far enough ahead that no real clock reaches it during the test.
        let packed_ms = auth::now_ms() + 60 * 60 * 1000;
        identity::set_vault_name(&store, "Work", packed_ms).unwrap();

        assert_eq!(
            settle_name(&store, "Home".into(), "9f3c1a2b").unwrap(),
            "Home"
        );
        let (name, at_ms) = identity::vault_name(&store).unwrap();
        assert_eq!(name.as_deref(), Some("Home"));
        assert!(identity::name_wins(
            (name.as_deref(), at_ms),
            (Some("Work"), packed_ms)
        ));
    }
}
