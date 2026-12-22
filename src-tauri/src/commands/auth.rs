//! Unlocking, locking, the biometric enrollment and the master-password change.
//!
//! Thin entry points: the backoff and the rekey saga live in [`crate::auth`],
//! the vault-opening helpers in [`crate::session`]. What is left here is the
//! part that has to touch the session — and every one of these commands is
//! `async` so that the work behind it can go to the blocking pool, because a
//! non-async command body runs on the IPC (main) thread.

use crate::auth::{self, LockoutState};
use crate::crypto::{KdfParams, VaultKey};
use crate::error::{Error, Result};
use crate::models::{EntryMetaDto, UnlockResult};
use crate::recovery::Minted;
use crate::secure_store::{self, GateMode, KeyStore};
use crate::session::{open_with_key, unlock_with_password};
use crate::state::AppState;
use crate::store::SqliteStore;
use crate::workspace::PRIMARY_ID;
use crate::{appkey, biometrics, crypto, storage};
use serde::Serialize;
use std::path::Path;
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use super::blocking;

// Unlock with the master password: read the KDF sidecar, derive the key, open the
// existing store, and return the entry metadata list. The Argon2id derive + the
// SQLCipher open both run on a blocking thread so the UI is never stalled; unlock
// never migrates anything.
//
// Wrapped with the failed-unlock backoff (T-AUTH-3): a standing lockout is
// enforced *before* deriving anything (so a locked-out caller never pays the
// Argon2id cost), and a wrong password updates the lockout sidecar afterwards.
//
// The password arrives as `Zeroizing<String>`: deserialized straight into a
// buffer that is scrubbed when it drops, so the plaintext does not outlive the
// derive on whatever heap block the allocator gave it.
#[tauri::command]
pub async fn unlock(
    password: Zeroizing<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UnlockResult> {
    // Held for the whole unlock, like `change_master_password` holds it for the
    // whole change. Without it an unlock could land while a change is still
    // re-keying (an auto-lock during a long change ends the session but not the
    // saga), and the recovery below would read that change's snapshot as an
    // interrupted one and copy it over a database the saga still has open.
    let _step = super::setup::begin_step(&state)?;
    // Before the derive, so a lock during it refuses the open.
    let ticket = state.session.lock().unwrap().ticket();
    // Before the lockout check and before anything reads the sidecar: a crash
    // during a password change can leave the DB and the sidecar disagreeing, and
    // the rollback has to land before either is consulted.
    auth::recover_interrupted_rekey(&app, &state)?;
    // An org lockbox has no password: its master is the one its server handed
    // this device, held in the ring once the main lockbox is open. Said before
    // the backoff is consulted, since a password typed here is not a guess at
    // anything, and before Argon2id would fail on a descriptor it cannot run.
    if let Some(holder) = crate::org::lockboxes::held_by_server(&app)? {
        return Err(Error::Other(format!(
            "this lockbox's key is held by {holder}; unlock your main lockbox and it opens with it"
        )));
    }

    let lockout = LockoutState::load(&app)?;
    let now = auth::now_ms();
    if let Some(refusal) = auth::locked_out(lockout, now) {
        return Err(refusal);
    }

    // Two more copies of the password, each used only once the unlock has
    // succeeded. One tries it against the account's other vaults
    // (`commands::autojoin`) — only for a vault that syncs, since a local vault
    // has no account to look in. The other, for a workspace that is not the
    // primary, proves it is the vault password: the one password the app keeps
    // (`commands::vault_password`), and what opens the app at its own level.
    let join = storage::sync_configured(&app).then(|| password.clone());
    let active = crate::workspace::active_id(&app);
    let vault = (active != PRIMARY_ID).then(|| password.clone());

    match unlock_off_thread(&app, password).await {
        Ok((key, store, entries)) => {
            if lockout != LockoutState::default() {
                if let Err(e) = LockoutState::default().save(&app) {
                    log::warn!("failed to reset lockout sidecar: {e}");
                }
            }
            // A lockbox beside the primary opens only with the vault password.
            // One that opened with a password of its own stays closed — its
            // store goes with this frame — until the user moves it over. The
            // proof that it is the vault password records itself; the primary
            // opening is that proof already, and is recorded here.
            let app_key = match vault {
                Some(password) => {
                    let root = storage::root_dir(&app)?;
                    let proved = super::vault_password::require_vault_password(
                        &app, &root, &state, &active, password,
                    )
                    .await;
                    Some(proved?)
                }
                None => {
                    crate::auth::record_password_proof(&app);
                    None
                }
            };
            let sync_configured = storage::sync_configured(&app);
            let material = Zeroizing::new(key.biometric_material().to_vec());
            let Some(opened) = crate::session::open(&app, ticket, key, store, sync_configured)
            else {
                return Err(crate::session::locked_meanwhile());
            };
            // And iOS suggests this vault's logins from here on.
            crate::credential_identities::publish(&app);
            seed_vault_name(&app, &state);
            // The app-level unlock: the primary's key opens every workspace
            // sealed under it; another workspace's key — proved above to be
            // the vault password's — joins the ring and is sealed under the
            // app key that proof produced.
            if let Some(app_key) = &app_key {
                appkey::open_all(&app, app_key);
            }
            appkey::adopt_or_log(&app, &active, &material);
            if let Some(password) = join {
                super::autojoin::with_password(&app, password);
            }
            Ok(UnlockResult {
                entries,
                sync_configured,
                session: opened.into(),
            })
        }
        Err(Error::InvalidPassword) => {
            let (updated, refusal) = auth::penalize(lockout, now);
            if let Err(e) = updated.save(&app) {
                log::warn!("failed to persist lockout sidecar: {e}");
            }
            Err(refusal)
        }
        Err(e) => Err(e),
    }
}

// A vault named before the name lived inside it: copy the registry's label into
// `meta` so the first sync publishes it instead of leaving the user's other
// devices unnamed. A workspace with no label keeps none — the frontend goes on
// showing its translated default.
//
// Stamped `MIGRATED_NAME_MS`, never `now`: the label predates stamps entirely,
// so it says nothing about when the user chose it. Stamping it now would let a
// device that upgrades late in a rollout outrank a rename another device has
// already published — the migrated label must lose to every real rename, and
// win only against a vault nobody has named.
//
// Best effort, and the registry is read before the session lock is taken, since
// that is the order every other reader of the two takes them in.
pub(crate) fn seed_vault_name(app: &AppHandle, state: &AppState) {
    let Some(name) = crate::workspace::active_name(app) else {
        return;
    };
    let session = state.session.lock().unwrap();
    let Ok(store) = session.store() else {
        return;
    };
    if !matches!(crate::store::identity::vault_name(store), Ok((None, _))) {
        return;
    }
    if let Err(e) = crate::store::identity::set_vault_name(
        store,
        &name,
        crate::store::identity::MIGRATED_NAME_MS,
    ) {
        log::warn!("could not seed the vault name from the registry: {e}");
    }
}

// Run the Argon2id derive + SQLCipher open (both CPU-bound) on a blocking thread.
async fn unlock_off_thread(
    app: &AppHandle,
    password: Zeroizing<String>,
) -> Result<(VaultKey, SqliteStore, Vec<EntryMetaDto>)> {
    let app = app.clone();
    blocking(move || unlock_with_password(&app, &password)).await
}

// Open the store for an already-resolved key (the biometric path, and a
// switch to a workspace the ring holds) off the UI thread.
pub(crate) async fn open_off_thread(
    app: &AppHandle,
    key: VaultKey,
) -> Result<(VaultKey, SqliteStore, Vec<EntryMetaDto>)> {
    let app = app.clone();
    blocking(move || {
        let (store, entries) = open_with_key(&app, &key)?;
        Ok((key, store, entries))
    })
    .await
}

// Clear the in-memory key and close the store, and emit `vault:locked` with it
// — the frontend reacts to the event, not to this promise (see `session::lock`).
// Announced even when there was nothing left to seal: the user asked for the
// lock screen, and a webview that somehow still shows the vault gets it.
#[tauri::command]
pub fn lock(app: AppHandle) -> Result<()> {
    crate::session::lock_on_request(&app);
    Ok(())
}

// The user is at the keyboard: restart the inactivity clock. The webview sends
// this throttled off its own input events (`useActivityPing`), once on mount
// and then at most every few seconds while the user is active; the auto-lock
// comes due that long after the last one. Cheap and side-effect free on a
// locked vault, so it needs no guard.
#[tauri::command]
pub fn touch_activity(app: AppHandle) -> Result<()> {
    crate::autolock::touch(&app);
    Ok(())
}

// Unlock from a locked start using the biometric-gated key in the OS secure
// store. Retrieving the key triggers the biometric prompt; the sidecar decides
// how to interpret the stored bytes (Argon2id master vs legacy secret). The
// store then opens off the UI thread. No migration on unlock.
//
// The stored key is the app key — the primary's. It opens the primary
// directly, and any other workspace through the copy of that workspace's key
// sealed under it (`crate::appkey`); a workspace with no such copy is not
// offered this unlock (`commands::app::snapshot`).
//
// The answer says too whether to invite the master password typed once: on a
// device with no typed proof of it on record, biometric unlock never gives way
// to it (`auth::reentry_due`), and this is the one unlock that can leave it so.
#[tauri::command]
pub async fn unlock_biometric(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<BiometricUnlock> {
    // Same two reasons as in `unlock`: no unlock while a change is re-keying,
    // and an interrupted change rolled back before the sidecar decides how to
    // read the stored material.
    let _step = super::setup::begin_step(&state)?;
    let ticket = state.session.lock().unwrap().ticket();
    auth::recover_interrupted_rekey(&app, &state)?;

    let Some(marker) = storage::biometric_marker(&app) else {
        return Err(Error::Other("biometric unlock is not enabled".into()));
    };
    // Every so often the master password is asked for instead, so it is not
    // forgotten behind the biometric. Before the keychain is read, so a refused
    // unlock puts up no biometric sheet.
    if let Some(days) = auth::password_due(&app) {
        return Err(Error::PasswordReentryDue { days });
    }
    // Read through the gate enrollment recorded, never a re-probed one: trying
    // the other mode on failure would either downgrade an OS-enforced gate to an
    // app-enforced one behind the user's back, or just miss.
    //
    // On the blocking pool, like the open two lines below: the retrieve puts a
    // system biometric sheet on screen and waits for it on a channel, so it
    // parks its thread for as long as the user takes to answer.
    let mode = GateMode::from_marker(&marker);
    let material = match blocking(move || secure_store::Platform.retrieve(mode)).await {
        Ok(k) => k,
        Err(e) => {
            if unenroll_on(&e) {
                let _ = storage::set_biometric_marker(&app, None);
            }
            return Err(e);
        }
    };
    // A sidecar means the stored bytes are an Argon2id master; without one they
    // are the legacy secret string (a pre-sidecar dev vault). The primary's
    // sidecar, since the stored bytes are the primary's key.
    let root = storage::root_dir(&app)?;
    let app_key = VaultKey::from_material(material, root.join(storage::KDF_SIDECAR_FILE).exists());
    let app_material = Zeroizing::new(app_key.biometric_material().to_vec());
    let active = crate::workspace::active_id(&app);
    let key = if active == PRIMARY_ID {
        app_key
    } else {
        appkey::unwrap_key(&app, &active, &app_material).ok_or_else(|| {
            Error::Other("biometric unlock is not enabled for this lockbox".into())
        })?
    };
    let (key, store, entries) = open_off_thread(&app, key).await?;
    let sync_configured = storage::sync_configured(&app);
    let Some(opened) = crate::session::open(&app, ticket, key, store, sync_configured) else {
        return Err(crate::session::locked_meanwhile());
    };
    // As in `unlock`: iOS is handed its logins, and a vault named before names
    // lived inside it takes the registry's label.
    crate::credential_identities::publish(&app);
    seed_vault_name(&app, &state);
    // The app key opens the app: every workspace sealed under it joins the ring.
    appkey::open_all(&app, &app_material);
    Ok(BiometricUnlock {
        unlocked: UnlockResult {
            entries,
            sync_configured,
            session: opened.into(),
        },
        confirm_password: auth::proved_at(&app).is_none(),
    })
}

/// What a biometric unlock answers: the unlock as every other one answers it,
/// and `confirmPassword` when the webview should invite the master password
/// typed once. Left out when it should not.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BiometricUnlock {
    #[serde(flatten)]
    unlocked: UnlockResult,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    confirm_password: bool,
}

// Whether a failed biometric retrieve means the enrollment itself is gone and
// the marker should be cleared.
//
// Only [`Error::NotFound`] qualifies: the keychain item is provably absent (the
// OS invalidated it because the enrolled fingerprints changed, or the user
// removed it), so keeping the marker would leave a Touch ID button that can
// never work. Every other failure — a build that lost its code-signing
// entitlement, a cancelled prompt, a transient keychain error — leaves the key
// sitting in the keychain intact, so un-enrolling would turn a temporary
// problem into a permanent one and force the user to re-enroll for nothing.
fn unenroll_on(err: &Error) -> bool {
    matches!(err, Error::NotFound)
}

// Opt in: store the app key in the OS secure store, biometry-gated. From any
// workspace, since the one key opens them all — it just has to be known, which
// it is once the primary has been opened this session. Returns the gate that
// enrollment settled on — recorded here and honoured verbatim by every later
// retrieval.
#[tauri::command]
pub async fn enable_biometric(app: AppHandle, state: State<'_, AppState>) -> Result<String> {
    if !secure_store::is_supported() || !biometrics::is_available() {
        return Err(Error::Other("biometrics not available".into()));
    }
    // Copied out from under the guard, because the write below is a blocking
    // call into the OS keychain (and a gated one on macOS) — precisely what the
    // session lock may not be held across. `Zeroizing` so the copy is scrubbed.
    let material = app_key_material(&app, &state)?;
    let mode = blocking(move || secure_store::Platform.store(&material)).await?;
    storage::set_biometric_marker(&app, Some(mode.as_marker()))?;
    Ok(mode.as_marker().to_string())
}

// Opt out: delete the stored key (in every mode) and clear the marker.
#[tauri::command]
pub async fn disable_biometric(app: AppHandle) -> Result<()> {
    blocking(move || secure_store::Platform.delete()).await?;
    storage::set_biometric_marker(&app, None)?;
    Ok(())
}

// The master password typed once in an unlocked app, for nothing but the
// record: a device that unlocks by biometrics alone has no typed proof yet,
// and until it has one biometric unlock never asks for the password. Proved as
// the master password whichever lockbox is open — against the primary's
// descriptor and under the primary's backoff, which is also what records it
// (`verify_master_password`). The open lockbox's own password would not do: an
// org lockbox has none, and one a password change left behind is on the old.
// Under the setup step, as every proof of a password is.
#[tauri::command]
pub async fn confirm_master_password(
    password: Zeroizing<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<()> {
    let _step = super::setup::begin_step(&state)?;
    let root = storage::root_dir(&app)?;
    super::vault_password::verify_master_password(&app, &root, &state, password).await?;
    Ok(())
}

/// The fewest characters a master password is set at. The webview holds a
/// chosen one to the same length and to a strength score as well
/// (`services/masterPassword.ts`); this is the half that does not depend on it.
pub(crate) const MIN_PASSWORD_CHARS: usize = 12;

/// Refuse a master password being *set* — a new vault, a change — shorter than
/// [`MIN_PASSWORD_CHARS`]. Counted in UTF-16 units, as the webview counts it,
/// so the two never disagree about one at the edge. Never asked of a password
/// that opens or proves a vault: one made under an older, shorter rule still
/// opens.
pub(crate) fn require_new_password(password: &str) -> Result<()> {
    if password.encode_utf16().count() < MIN_PASSWORD_CHARS {
        return Err(Error::PasswordTooShort {
            min: MIN_PASSWORD_CHARS,
        });
    }
    Ok(())
}

// The app key's opaque bytes, as a scrubbed copy the blocking pool can own:
// from the ring once the primary has been opened this session, or from the
// session itself when the primary is what is open. A workspace opened on its
// own password, with the primary still closed, has no app key to store — the
// launch probe says so first (`can_enroll`), so this is the backstop.
fn app_key_material(app: &AppHandle, state: &State<'_, AppState>) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(material) = state.keyring.lock().unwrap().app_key() {
        return Ok(material);
    }
    if crate::workspace::is_primary(app) {
        let session = state.session.lock().unwrap();
        return Ok(Zeroizing::new(session.key()?.biometric_material().to_vec()));
    }
    Err(Error::PrimaryWorkspaceOnly)
}

// Re-derive a fresh Argon2id key (new salt), re-seal every payload under the new
// payload key, re-key the encrypted DB and rewrite the sidecar. Requires an
// unlocked session. The saga itself is [`crate::auth::rekey`]; this is the part
// that has to touch the session.
//
// And then the same for every *other* workspace on this device that shares the
// password ([`rekey_beside`]): the device has one master password, so a change
// that stopped at the open workspace would leave the others restorable on
// another device only under the password the user has just replaced. The ids of
// the ones that kept their old password come back, so the frontend can say that
// the change did not reach all of them.
//
// Nothing expensive happens under the session lock. Both Argon2id derives run
// before it is taken, and the saga runs on the blocking pool with the store
// *out* of the session — so for its duration every other command reads the
// session as `Error::Locked` rather than waiting behind a mutex held across a
// whole-vault re-seal. The frontend has no window to observe that in: it awaits
// this command and does not poll while it is in flight.
#[tauri::command]
pub async fn change_master_password(
    current: Zeroizing<String>,
    new: Zeroizing<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<String>> {
    // Before the current password is proved, so a new one that is refused
    // costs no attempt against the backoff.
    require_new_password(&new)?;
    // This rewrites the KDF sidecar and the database through the workspace
    // paths, so it holds the same step a workspace switch has to take first —
    // and that every unlock takes, so no unlock can run recovery against the
    // snapshot this change is about to publish. Held for the workspaces beside
    // the open one too: they are re-keyed through their own paths, and a switch
    // landing between two of them would move the open workspace out from under
    // the session this one is still holding.
    let step = super::setup::begin_step(&state)?;
    let root = storage::root_dir(&app)?;
    // The master password is the main lockbox's; an org lockbox's key is its
    // server's, and a change made from inside one would have nothing to
    // re-key. The workspaces beside it are reached from the main lockbox.
    if let Some(holder) = crate::org::lockboxes::held_by_server(&app)? {
        return Err(Error::Other(format!(
            "this lockbox's key is held by {holder}; change the master password from your main \
             lockbox"
        )));
    }

    // Bring the account up to date under the password being replaced, so the
    // fewest edits are left for another device to push under it afterwards —
    // which still works (the retired key covers it), only later. Offline is
    // logged and the change goes ahead. The run's claim is held until the
    // change is done: a scheduled run would only fail against a session whose
    // store is out for the saga.
    let sync_claim = super::sync::sync_before_rekey(&app).await;

    // The password itself is needed again once the open workspace is done:
    // every other workspace derives it against its own descriptor, so the key
    // derived here is no use to it.
    let current_beside = Beside::Password(current.clone());

    // The current password is proved first, under the backoff an unlock
    // keeps.
    let current_key = super::vault_password::prove_session_password(&app, &step, current).await?;
    rekey_vault(
        &app,
        &state,
        &root,
        current_key,
        current_beside,
        new,
        sync_claim,
    )
    .await
}

/// What proves the key of a lockbox beside the open one when the ring does
/// not hold it: the password being replaced, derived against the lockbox's
/// own descriptor, or — in a recovery — the code, opening the lockbox's own
/// kit.
pub(crate) enum Beside {
    Password(Zeroizing<String>),
    Code(crate::crypto::recovery::RecoveryCode),
}

/// Every lockbox on this device put on the password `new`, from the open one
/// whose session is under `current_key`: what a password change, a kit
/// replaced or removed and a recovery all are. Each is a re-key, so each ends
/// the vault's recovery kit (`recovery::end`) — a kit is only ever made again
/// by its own flow, which the session is let start without the password typed
/// a second time, over the keys this made. The ids of the lockboxes left on
/// another password come back.
///
/// The caller holds the setup step, and `sync_claim` from the run it made
/// before the change; the account's pack is still under the epoch just
/// retired when this ends, so the run asked for here opens it with the retired
/// key, merges, and pushes it under the new one.
///
/// Deriving the new key needs only the app handle and the password, so it
/// happens off the session entirely — and off the main thread, since Argon2id
/// is the single most expensive thing this app does.
pub(crate) async fn rekey_vault(
    app: &AppHandle,
    state: &AppState,
    root: &Path,
    current_key: VaultKey,
    beside: Beside,
    new: Zeroizing<String>,
    sync_claim: Option<super::sync::RunClaim>,
) -> Result<Vec<String>> {
    let new_beside = new.clone();
    let (new_key, params) = derive_new(app, new).await?;
    let descriptor = params.to_json()?;
    let active = rekey_open_workspace(app, state, current_key, new_key, descriptor.clone())
        .await?
        .workspace_id;

    let (unchanged, mut minted) = rekey_beside(app, state, root, &active, beside, new_beside).await;
    minted.insert(active, descriptor);

    if let Ok(epoch) = super::unlocked_epoch(state) {
        state.recovery_kit.lock().unwrap().grant(epoch, minted);
    }
    crate::events::recovery_changed(app);
    drop(sync_claim);
    super::sync::request_run_if_ready(app, state);
    Ok(unchanged)
}

/// Re-key the open workspace from the session's key to `new_key`, writing
/// `params_json` verbatim as its descriptor: the session-facing half of a
/// password change, shared by `change_master_password` and
/// `commands::sync::sync_adopt_password`. Returns the workspace's id.
///
/// `current_key` must reproduce the session's key — the proof of the current
/// password for a change, the key captured before the pack was fetched for an
/// adopt — or nothing is touched (`InvalidPassword`).
///
/// Nothing expensive happens under the session lock: the saga runs on the
/// blocking pool with the store *out* of the session, and comes back in once
/// the change is on disk (or rolled back). Then the ring takes the new key,
/// the token file is re-sealed under it, and — for the primary — the
/// biometric enrollment is re-stored. The caller holds the setup step.
///
/// The sealed copy beside a non-primary workspace's database follows the
/// re-key whether or not the session survived it (`appkey::rekeyed`), and a
/// copy that cannot be written is the error, returned once everything else
/// is done: the change itself is committed by then, and the caller is told
/// that the next unlock will not have the new key rather than told nothing.
pub(crate) async fn rekey_open_workspace(
    app: &AppHandle,
    state: &AppState,
    current_key: VaultKey,
    new_key: VaultKey,
    params_json: String,
) -> Result<Rekeyed> {
    // Read before the saga, so the sealed copy can be written under it even
    // when a lock clears the ring while the database is being re-keyed: a
    // lock does not change the app key.
    let app_key = state.keyring.lock().unwrap().app_key();
    // Resolved before anything is taken out of the session, so a path that
    // cannot be resolved leaves the vault open and unchanged.
    let (paths, workspace_id) = auth::RekeyPaths::resolve_with_id(app, state)?;

    // Take the key and store out on a lease for the duration. A lock that lands
    // while they are away — the user's, or the auto-lock's, which sees the
    // vault as live throughout — ends the session, and `adopt` below refuses
    // to put the vault back on top of it.
    let lease = {
        let mut session = state.session.lock().unwrap();
        // `current_key` has to be the key this session is open under.
        super::vault::prove_password(&session, &current_key)?;
        session.take_out()?
    };
    let (old_key, store, sync_configured, claim) = lease.split();
    // The Drive token is sealed under the *old* key and has to be re-sealed
    // after the change; the key itself is about to be moved into the saga.
    let old_cryptor = old_key.cryptor();

    let id = workspace_id.clone();
    let rekeyed = blocking(move || {
        Ok(auth::rekey(
            store,
            old_key,
            new_key,
            &params_json,
            &paths,
            &id,
        ))
    })
    .await?;

    let (new_key, store) = match rekeyed {
        Ok(changed) => changed,
        Err(rollback) => {
            match rollback.restored {
                // Back as it was — unless a lock landed meanwhile, in which
                // case the vault stays locked and the reopened store is dropped.
                Some((key, store)) => {
                    state
                        .session
                        .lock()
                        .unwrap()
                        .adopt(claim, key, store, sync_configured);
                }
                // Even the rollback could not reopen the vault: there is no
                // session to hand back, so it ends, and the webview is told
                // rather than left looking at a vault that is no longer open.
                None => {
                    crate::session::lock(app);
                }
            }
            return Err(rollback.error);
        }
    };

    // Both taken before the key is handed to the session, so what follows needs
    // no second lock to read them back.
    let primary = workspace_id == PRIMARY_ID;
    let new_material = Zeroizing::new(new_key.biometric_material().to_vec());
    let new_cryptor = new_key.cryptor();

    // Adopt the new key + store as the continuation of the session the lease
    // came from. Refused when a lock landed while the saga ran: the change is
    // on disk either way and the next unlock takes the new password, but the
    // vault stays locked rather than reopening behind the user's back.
    let adopted = state
        .session
        .lock()
        .unwrap()
        .adopt(claim, new_key, store, sync_configured);
    if !adopted {
        log::info!(
            "vault locked during the password change; the new key waits for the next unlock"
        );
    }

    // The ring held the old key: it takes the new one, and for the primary
    // everything that hangs off its key follows (`primary_rekeyed`). Done
    // here rather than after the workspaces beside it, which can take an
    // Argon2id run apiece: the biometric item is stale from the moment the
    // primary's database is re-keyed, and the shorter that window the better.
    // A lock that won while the saga ran has cleared the ring, and neither
    // writes to it — but another workspace's sealed copy is still written,
    // under the app key read before the saga, since the database is on the new
    // key regardless.
    let sealed = if primary {
        primary_rekeyed(app, new_material).await;
        Ok(appkey::Adoption::Sealed)
    } else {
        appkey::rekeyed(app, &workspace_id, app_key, &new_material)
    };

    // Re-encrypt the Drive token file under the new key if present (sync parity).
    // After the adopt and best-effort on purpose: the password change is already
    // committed on disk, so failing out here would strand the session held-out
    // with no `vault:locked` event and leave the biometric enrollment stale. The
    // worst case is a token the user has to reconnect.
    if let Err(e) = crate::sync::reseal_tokens(app, &old_cryptor, &new_cryptor) {
        log::warn!("could not re-seal the Drive token under the new key: {e}");
    }

    let adoption = sealed.map_err(|e| {
        Error::Other(format!(
            "the new key is in use, but could not be kept for the next unlock: {e}"
        ))
    })?;
    Ok(Rekeyed {
        workspace_id,
        adoption,
    })
}

/// What a re-key of the open workspace came to: which workspace, and whether
/// the next unlock of the main lockbox has its new key (`appkey::Adoption`).
pub(crate) struct Rekeyed {
    pub workspace_id: String,
    pub adoption: appkey::Adoption,
}

/// The primary has just been re-keyed onto `material`, the key a password
/// derives: everything that hangs off the primary's key, in the one place
/// every such re-key ends, whichever lockbox was open when it was asked for.
///
/// - The ring takes the new app key and every sidecar is resealed under it.
///   This is the one replacement of an app key made on purpose; every other
///   route into the ring refuses to overwrite one, so a slower proof of the
///   old password cannot undo it.
/// - The master password is the primary's, and a key derived from a password
///   takes the password in hand, which the app keeps nowhere: whoever re-keys
///   the primary was given it just now. That is the master password typed,
///   and is recorded as such (`auth::record_password_proof`). A bind
///   ([`bind_lockbox`]) takes none, and counts as the proof the kit it is
///   made for was begun with, earlier in the same session.
/// - The biometric item holds the app key and is stale from here on, so it is
///   stored again (`restore_enrollment`).
pub(super) async fn primary_rekeyed(app: &AppHandle, material: Zeroizing<Vec<u8>>) {
    appkey::replace_app_key(app, &material);
    crate::auth::record_password_proof(app);
    restore_enrollment(app, material).await;
}

// The biometric-stored key is the app key, and a change of the primary's key
// has just retired it: re-store the new material, or clear the enrollment if it
// cannot be written. Re-storing is a fresh enrollment, so the gate is decided
// again and the marker refreshed — a build that has since gained (or lost) its
// entitlement moves the key to the matching mode instead of leaving a
// mislabelled item. A device that never enrolled has nothing to re-store.
async fn restore_enrollment(app: &AppHandle, material: Zeroizing<Vec<u8>>) {
    if !storage::biometric_enrolled(app) {
        return;
    }
    match blocking(move || secure_store::Platform.store(&material)).await {
        Ok(mode) => {
            let _ = storage::set_biometric_marker(app, Some(mode.as_marker()));
        }
        Err(_) => {
            let _ = blocking(|| secure_store::Platform.delete()).await;
            let _ = storage::set_biometric_marker(app, None);
        }
    }
}

// Every workspace on this device but the open one, put on the new password.
//
// One vault password is the rule the rest of the app keeps — a create proves
// the typed password against the app key, and a lockbox opened or restored
// with any other is held closed until it is moved onto it
// (`commands::vault_password`) — so a change of that password has to reach
// every workspace. One the password does not open should not exist any more;
// it is logged as the error it is and left exactly as it was: the password the
// user typed is not its password, and this command is not a way to take one
// over.
//
// Each one re-keyed has its account copy re-sealed right after, under the run
// claim the change holds (`sync::run_workspace`): the change is the one action
// that touches every lockbox, so it is the one place to sync them all, and the
// user's other devices then get one "password changed" prompt for all of them
// rather than one per lockbox as each is next opened here. Best effort: a run
// that fails is logged, and the lockbox's retired key covers its next run.
//
// One workspace at a time, each on the blocking pool: an Argon2id derive and a
// whole-vault re-seal apiece, and nothing here goes faster in parallel on a
// machine whose cores Argon2id is already meant to saturate.
//
// Each workspace's saga is atomic on its own directory, so one that fails stays
// on the old password while the ones already done keep the new one. The ids of
// both kinds come back: a workspace on a password of its own is left alone on
// purpose and one that failed is left alone by accident, but the user needs the
// same thing from both — to know the new password does not open everything on
// this device. With them, the descriptors of the ones that were re-keyed.
//
// The primary goes last. Its key is the app key every other workspace's sealed
// copy is wrapped under, so replacing it once the rest are in the ring under
// their new keys reseals every sidecar in a single pass
// (`appkey::replace_app_key`) rather than once per workspace.
//
// An org lockbox is not on the password at all — its master is its server's
// (`org::lockboxes`), sealed under the app key like the rest — so it is left
// out rather than reported: the change reaches its sidecar through the
// primary's re-seal, and its key is not the user's to change.
async fn rekey_beside(
    app: &AppHandle,
    state: &AppState,
    root: &Path,
    active: &str,
    current: Beside,
    new: Zeroizing<String>,
) -> (Vec<String>, Minted) {
    let current = std::sync::Arc::new(current);
    let mut ids: Vec<String> = crate::workspace::Registry::load(root)
        .workspaces
        .into_iter()
        .map(|workspace| workspace.id)
        .filter(|id| id != active)
        .filter(|id| {
            !crate::org::lockboxes::is_org_lockbox_dir(&crate::workspace::dir_of(root, id))
        })
        .collect();
    ids.sort_by_key(|id| id == PRIMARY_ID);

    let mut unchanged = Vec::new();
    let mut minted = Minted::new();
    for id in ids {
        let dir = crate::workspace::dir_of(root, &id);
        // The ring's copy of this workspace's key, read under its own guard and
        // released before any of the work below: a whole vault's worth of it is
        // no thing to hold a mutex across. A lock that lands afterwards makes
        // the copy stale, and the writes back into the ring stand down on their
        // own (`appkey`); the change on disk is the user's either way.
        // The app key with it, for the sealed copy to be written under when a
        // lock clears the ring during the re-key (`appkey::rekeyed`).
        let (held, app_key) = {
            let ring = state.keyring.lock().unwrap();
            (ring.get(&id), ring.app_key())
        };
        let (current, new) = (current.clone(), new.clone());
        let (rekeyed, workspace_id) = (dir.clone(), id.clone());
        match blocking(move || rekey_one(&rekeyed, &workspace_id, held, &current, &new)).await {
            Ok((material, descriptor)) => {
                closed_rekeyed(app, &id, app_key, &material).await;
                super::sync::sync_rekeyed(app, &dir, &id, &material).await;
                minted.insert(id, descriptor);
            }
            Err(Error::InvalidPassword | Error::RecoveryCodeWrong | Error::NoRecoveryKit) => {
                log::error!(
                    "workspace {id} does not open with the vault password; it keeps its own"
                );
                unchanged.push(id);
            }
            Err(e) => {
                log::warn!("workspace {id} kept its old password: {e}");
                unchanged.push(id);
            }
        }
    }
    (unchanged, minted)
}

async fn closed_rekeyed(
    app: &AppHandle,
    id: &str,
    app_key: Option<Zeroizing<Vec<u8>>>,
    material: &Zeroizing<Vec<u8>>,
) {
    if id == PRIMARY_ID {
        primary_rekeyed(app, material.clone()).await;
    } else if let Err(e) = appkey::rekeyed(app, id, app_key, material) {
        // On the new key regardless: its own unlock opens it.
        log::warn!("workspace {id}'s new key could not be kept for the next unlock: {e}");
    }
}

/// Re-keys lockbox `id` onto a key bound to its own id (`auth::bound_key`), with
/// no password. `None` for a lockbox with nothing to bind. The caller holds the
/// setup step and the run claim.
pub(crate) async fn bind_lockbox(
    app: &AppHandle,
    state: &AppState,
    root: &Path,
    id: &str,
) -> Result<Option<Rebound>> {
    let dir = crate::workspace::dir_of(root, id);
    if crate::workspace::active_id(app) != id {
        let (held, app_key) = {
            let ring = state.keyring.lock().unwrap();
            (ring.get(id).ok_or(Error::Locked)?, ring.app_key())
        };
        let workspace_id = id.to_string();
        let bound = blocking(move || bind_closed(&dir, &workspace_id, held)).await?;
        if let Some((material, _)) = &bound {
            closed_rekeyed(app, id, app_key, material).await;
        }
        return Ok(bound);
    }
    let Some(kdf) = descriptor_in(&dir)? else {
        return Ok(None);
    };
    let (current_key, bound) = {
        let session = state.session.lock().unwrap();
        let key = session.key()?;
        let current = Zeroizing::new(key.biometric_material().to_vec());
        (
            VaultKey::from_material(current, true),
            auth::bound_key(session.store()?, &key, &kdf)?,
        )
    };
    let Some((new_key, params)) = bound else {
        return Ok(None);
    };
    let material = Zeroizing::new(new_key.biometric_material().to_vec());
    let descriptor = params.to_json()?;
    rekey_open_workspace(app, state, current_key, new_key, descriptor.clone()).await?;
    Ok(Some((material, descriptor)))
}

/// [`bind_lockbox`] for a lockbox that is not the open one. Blocking.
pub(crate) fn bind_closed(
    dir: &Path,
    workspace_id: &str,
    held: Zeroizing<Vec<u8>>,
) -> Result<Option<Rebound>> {
    auth::recover_interrupted_rekey_in(dir)?;
    let Some(kdf) = descriptor_in(dir)? else {
        return Ok(None);
    };
    let key = VaultKey::from_material(held, true);
    // Its own statement, so the database is closed before the re-key opens it.
    let bound = auth::bound_key(&auth::open_closed(dir, &key)?, &key, &kdf)?;
    match bound {
        Some((new_key, params)) => rekey_closed(dir, workspace_id, key, new_key, &params).map(Some),
        None => Ok(None),
    }
}

/// The key a lockbox was re-keyed onto, and the descriptor that names it.
pub(crate) type Rebound = (Zeroizing<Vec<u8>>, String);

fn descriptor_in(dir: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(dir.join(storage::KDF_SIDECAR_FILE)) {
        Ok(json) => Ok(Some(json)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

// One workspace's whole password change, on its own files: roll back a change a
// crash left half-applied, find the key that opens it, re-key it under a salt of
// its own, and re-seal its Drive token. The material it now opens under comes
// back, for the ring, with its descriptor.
//
// `held` is the ring's copy of its key, for a workspace the app already has
// open: it needs no derive at all, which is the point of the app being unlocked
// as a whole. Without one the typed password is proved against that workspace's
// own descriptor, and a password that does not open it is `InvalidPassword` —
// a workspace of its own rather than a failure.
//
// That proof stands outside the failed-attempt backoff, unlike every other one
// the app makes: the password was typed by someone who had already proved it
// against the open vault, so it is not a guess — and recording it as one would
// escalate a workspace's own lockout a little further with every password
// change the user makes.
//
// Blocking from end to end (a derive, a whole-vault re-seal, two file copies),
// so it only ever runs on the blocking pool.
//
// In a recovery `current` is the code, and a workspace the ring does not hold
// is opened with its own kit: one the code does not open is refused here, as
// one the password does not open is, and left as it was.
pub(super) fn rekey_one(
    dir: &Path,
    workspace_id: &str,
    held: Option<Zeroizing<Vec<u8>>>,
    current: &Beside,
    new: &str,
) -> Result<Rebound> {
    // Before the descriptor is read or the database opened, exactly as an
    // unlock does it: a crash during an earlier change can leave the two
    // disagreeing, and the rollback has to land before either is consulted.
    auth::recover_interrupted_rekey_in(dir)?;

    let old_key = match (held, current) {
        (Some(material), _) => {
            VaultKey::from_material(material, dir.join(storage::KDF_SIDECAR_FILE).exists())
        }
        (None, Beside::Password(current)) => super::workspace::verify_password_in(dir, current)?,
        (None, Beside::Code(code)) => {
            VaultKey::from_material(crate::recovery::open_with_code(dir, code)?, true)
        }
    };
    // Its own params, so every workspace keeps its own salt: the one thing a
    // shared password must not turn into a shared derivation. And its own
    // generation, one past the one it is leaving.
    let params = next_params(&dir.join(storage::KDF_SIDECAR_FILE))?;
    let new_key = VaultKey::Argon2 {
        master: crypto::derive(new.as_bytes(), &params)?,
    };
    rekey_closed(dir, workspace_id, old_key, new_key, &params)
}

/// Moves the lockbox in `dir` onto the vault password, bound when the vault has
/// a recovery kit. Blocking.
pub(super) fn move_onto(
    dir: &Path,
    workspace_id: &str,
    old_key: VaultKey,
    vault_password: &str,
    bound: bool,
) -> Result<Rebound> {
    let mut params = next_params(&dir.join(storage::KDF_SIDECAR_FILE))?;
    if bound {
        let vault_id = auth::settled_vault_id(&auth::open_closed(dir, &old_key)?)?;
        // One that is bound already stays as `next_params` left it.
        params = params.bind(&vault_id).unwrap_or(params);
    }
    let new_key = VaultKey::Argon2 {
        master: crypto::derive(vault_password.as_bytes(), &params)?,
    };
    rekey_closed(dir, workspace_id, old_key, new_key, &params)
}

fn rekey_closed(
    dir: &Path,
    workspace_id: &str,
    old_key: VaultKey,
    new_key: VaultKey,
    params: &KdfParams,
) -> Result<Rebound> {
    let params_json = params.to_json()?;
    let material = Zeroizing::new(new_key.biometric_material().to_vec());
    // The Drive token file is sealed under the old key and has to come out
    // sealed under the new one. Read *before* the change commits: a file that
    // is there and will not open under the key that opens the vault would
    // otherwise be found out only once the vault was on the new password, with
    // the connection lost and the change reported complete. Refused here,
    // nothing has been touched — this workspace stays on the password it had
    // and is reported as unchanged, which is true.
    let tokens = crate::sync::read_tokens_in(dir, &old_key.cryptor())?;
    let new_cryptor = new_key.cryptor();

    auth::rekey_workspace(dir, workspace_id, old_key, new_key, &params_json)?;

    // The write is best effort, after the commit, for the same reason it is on
    // the open workspace: the change is on disk and reporting a failure here
    // would undo nothing, and reporting the workspace as unchanged would be
    // false. What is left to fail is one small write into a directory the saga
    // has just rewritten a whole database in.
    if let Some(tokens) = tokens {
        if let Err(e) = crate::sync::persist_tokens_in(dir, &new_cryptor, &tokens) {
            log::warn!("could not re-seal this lockbox's Drive token under the new key: {e}");
        }
    }
    Ok((material, params_json))
}

// The new password's key, on the blocking pool and before the session lock is
// taken: under fresh params (a new salt), and nothing on disk is touched here,
// so a failure costs nothing but the error.
async fn derive_new(app: &AppHandle, new: Zeroizing<String>) -> Result<(VaultKey, KdfParams)> {
    let app = app.clone();
    blocking(move || {
        let params = next_params(&storage::kdf_sidecar_path(&app)?)?;
        let new_key = VaultKey::Argon2 {
            master: crypto::derive(new.as_bytes(), &params)?,
        };
        Ok((new_key, params))
    })
    .await
}

// The descriptor a re-key moves a vault to: a fresh salt and the generation
// after the one its sidecar names. A vault with no sidecar (a legacy/dev one)
// starts at the default.
pub(crate) fn next_params(sidecar: &Path) -> Result<KdfParams> {
    match std::fs::read_to_string(sidecar) {
        Ok(json) => Ok(KdfParams::from_json(&json)?.next_generation()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(KdfParams::default_argon2id()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_keychain_item_un_enrolls() {
        assert!(unenroll_on(&Error::NotFound));
    }

    #[test]
    fn an_unreadable_but_present_key_keeps_the_enrollment() {
        // The entitlement error the protected gate raises in an unsigned build,
        // plus the everyday failures. None of these mean the key is gone.
        for err in [
            Error::Other("this build is not entitled to read the protected keychain item".into()),
            Error::Other("biometric authentication failed".into()),
            Error::Cancelled,
            Error::Locked,
        ] {
            assert!(!unenroll_on(&err), "{err} must not clear the marker");
        }
    }

    // --- the length a master password is set at ---------------------------------

    #[test]
    fn a_new_master_password_needs_twelve_characters() {
        assert!(matches!(
            require_new_password("eleven-char"),
            Err(Error::PasswordTooShort { min: 12 })
        ));
        assert!(matches!(
            require_new_password(""),
            Err(Error::PasswordTooShort { .. })
        ));
        assert!(require_new_password("twelve-chars").is_ok());
    }

    // As the webview's `length` counts: a character outside the BMP is two,
    // an accented letter one, however many bytes it takes.
    #[test]
    fn the_length_is_counted_as_the_webview_counts_it() {
        assert!(require_new_password("🔑🔑🔑🔑🔑🔑").is_ok());
        assert!(require_new_password("ééééééééééé").is_err());
    }

    // The commands that choose a master password (a recovery code puts a
    // vault on a new one), and every other command the webview can invoke
    // with one: they open, prove or restore a vault under a password it
    // already has, re-key it under the same one (a recovery kit replaced or
    // removed), or (the E2E reset, debug builds only) make a test vault under
    // a spec's.
    const SETS_A_PASSWORD: [&str; 5] = [
        "setup_create",
        "change_master_password",
        "recover_with_code",
        "setup_restore_from_account_with_code",
        "setup_restore_from_file_with_code",
    ];
    const TAKES_A_PASSWORD: [&str; 20] = [
        "recovery_kit_begin",
        "recovery_kit_replace",
        "recovery_kit_remove",
        "unlock",
        "confirm_master_password",
        "agent_grant_respond",
        "e2e_reset",
        "export_entries",
        "export_vault",
        "import_swftx",
        "sync_adopt_password",
        "setup_restore_from_account",
        "setup_restore_from_file",
        "setup_restore_from_legacy",
        "workspace_adopt_vault_password",
        "workspace_create",
        "workspace_delete",
        "workspace_restore_from_account",
        "workspace_restore_from_file",
        "workspace_restore_from_pending",
    ];

    // Every command registered in `lib.rs`, with its module's source: a module
    // missing here fails the test rather than going unread.
    fn registered_commands() -> Vec<(&'static str, &'static str)> {
        let sources = [
            ("across", include_str!("across.rs")),
            ("activity", include_str!("activity.rs")),
            ("app", include_str!("app.rs")),
            ("attachments", include_str!("attachments.rs")),
            ("audit", include_str!("audit.rs")),
            ("auth", include_str!("auth.rs")),
            ("backup", include_str!("backup.rs")),
            ("browser", include_str!("browser.rs")),
            ("cli", include_str!("cli.rs")),
            ("clipboard", include_str!("clipboard.rs")),
            ("e2e", include_str!("e2e.rs")),
            ("env", include_str!("env.rs")),
            ("generator", include_str!("generator.rs")),
            ("import", include_str!("import.rs")),
            ("local_agents", include_str!("local_agents.rs")),
            ("org", include_str!("org.rs")),
            ("password_sync", include_str!("password_sync.rs")),
            ("plaintext", include_str!("plaintext.rs")),
            ("recovery", include_str!("recovery.rs")),
            ("setup", include_str!("setup.rs")),
            ("share", include_str!("share.rs")),
            ("sync", include_str!("sync.rs")),
            ("tools", include_str!("tools.rs")),
            ("vault", include_str!("vault.rs")),
            ("vault_password", include_str!("vault_password.rs")),
            ("workspace", include_str!("workspace.rs")),
            ("nearby", include_str!("../nearby/commands.rs")),
        ];
        let lib = include_str!("../lib.rs");
        let handler = &lib[lib.find("generate_handler![").unwrap()..];
        let handler = &handler[..handler.find("])").unwrap()];
        handler
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(|line| line.split([',', ' ']))
            .filter(|token| token.matches("::").count() == 2)
            .map(|path| {
                let parts: Vec<&str> = path.split("::").collect();
                let (module, name) = match parts[..] {
                    ["commands", module, name] => (module, name),
                    ["nearby", "commands", name] => ("nearby", name),
                    _ => panic!("`{path}`: a handler path this test cannot place"),
                };
                let source = sources
                    .iter()
                    .find(|(m, _)| *m == module)
                    .unwrap_or_else(|| panic!("commands::{module} is not in this test's sources"))
                    .1;
                (name, source)
            })
            .collect()
    }

    // Whether the command `name` in `source` takes a password: a parameter
    // named for one, or `new`.
    fn takes_a_password(source: &str, name: &str) -> bool {
        let source = crate::session::lock_scope::production(source);
        let signature = format!("fn {name}(");
        let at = source
            .find(&signature)
            .unwrap_or_else(|| panic!("no `{signature}`"))
            + signature.len();
        let params = &source[at..at + source[at..].find('{').unwrap()];
        params.split(',').any(|param| {
            let param = param.trim().split(':').next().unwrap_or_default();
            param.contains("password") || param == "new"
        })
    }

    // Held where a password is chosen, before anything else is done, and
    // nowhere a password only opens or proves a vault: one made under an
    // older, shorter rule still opens, restores and proves. Found from the
    // handler list itself, so a new command that takes a password fails here
    // until it is put on one side or the other.
    #[test]
    fn only_the_commands_that_set_a_password_hold_it_to_the_length() {
        use crate::session::lock_scope::body_of;
        let mut found = Vec::new();
        for (name, source) in registered_commands() {
            if !takes_a_password(source, name) {
                continue;
            }
            let body = body_of(source, &format!("fn {name}("));
            if SETS_A_PASSWORD.contains(&name) {
                let at = body
                    .find("require_new_password(")
                    .unwrap_or_else(|| panic!("{name} sets a password and checks its length"));
                assert!(
                    at < body.find("begin_step(").unwrap(),
                    "{name} checks it first"
                );
            } else {
                assert!(
                    TAKES_A_PASSWORD.contains(&name),
                    "{name} takes a password: does it set one, or open and prove one?"
                );
                assert!(
                    !body.contains("require_new_password"),
                    "{name} opens or proves a password; it does not set one"
                );
            }
            found.push(name);
        }
        found.sort_unstable();
        let mut expected = [SETS_A_PASSWORD.as_slice(), &TAKES_A_PASSWORD].concat();
        expected.sort_unstable();
        assert_eq!(found, expected);
    }

    // The gate is asked before the keychain is, so a biometric unlock it
    // refuses puts up no biometric sheet and reads nothing of the key.
    #[test]
    fn biometric_unlock_asks_the_gate_before_the_keychain() {
        use crate::session::lock_scope::body_of;
        let body = body_of(include_str!("auth.rs"), "pub async fn unlock_biometric(");
        let gate = body.find("auth::password_due(").expect("the gate is asked");
        let keychain = body.find(".retrieve(").expect("the keychain is read");
        assert!(gate < keychain, "the gate is asked before the keychain");
    }

    // Every production source of the app crate under `dir`, by path.
    fn sources_under(dir: &Path, found: &mut Vec<(std::path::PathBuf, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources_under(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let source = std::fs::read_to_string(&path).unwrap();
                let production = crate::session::lock_scope::production(&source).to_owned();
                found.push((path, production));
            }
        }
    }

    // The primary takes a new password from more than one command, and from
    // whichever lockbox is open at the time. What follows from it (the ring,
    // the record of the master password typed, the biometric item) is done in
    // `primary_rekeyed` and nowhere else, so a re-key that reaches the primary
    // by a new road cannot leave one of them behind: the app key is replaced
    // by that function alone.
    #[test]
    fn the_primary_takes_a_new_key_in_one_place_which_records_the_password_typed() {
        use crate::session::lock_scope::body_of;
        let body = body_of(
            include_str!("auth.rs"),
            "pub(super) async fn primary_rekeyed(",
        );
        for step in [
            "appkey::replace_app_key(",
            "record_password_proof(",
            "restore_enrollment(",
        ] {
            assert!(
                body.contains(step),
                "primary_rekeyed no longer does `{step}`"
            );
        }

        let mut sources = Vec::new();
        sources_under(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut sources,
        );
        let callers: Vec<_> = sources
            .iter()
            .filter(|(path, _)| !path.ends_with("appkey.rs"))
            .flat_map(|(path, source)| {
                source
                    .lines()
                    .filter(|line| !line.trim_start().starts_with("//"))
                    .filter(|line| line.contains("replace_app_key("))
                    .map(move |_| path.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap())
            })
            .collect();
        assert_eq!(
            callers,
            [Path::new("src/commands/auth.rs")],
            "the app key is replaced by `primary_rekeyed` alone"
        );
    }

    // --- the change a workspace beside the open one gets ------------------------

    use crate::sync::{Provider, Tokens};

    fn workspace_under(old: &VaultKey) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join(storage::DB_FILE);
        drop(SqliteStore::open(&db, &*old.sqlcipher_key()).unwrap());
        dir
    }

    fn opens_under(dir: &Path, key: &VaultKey) -> bool {
        SqliteStore::open(&dir.join(storage::DB_FILE), &*key.sqlcipher_key()).is_ok()
    }

    #[test]
    fn a_workspaces_drive_token_comes_out_under_its_new_password() {
        let old = VaultKey::legacy_from_password("old-pw");
        let dir = workspace_under(&old);
        let tokens = Tokens {
            provider: Provider::GoogleDrive,
            access_token: None,
            refresh_token: Some("refresh".into()),
            expires_at: None,
            account: None,
            ..Default::default()
        };
        crate::sync::persist_tokens_in(dir.path(), &old.cryptor(), &tokens).unwrap();

        let held = Zeroizing::new(old.biometric_material().to_vec());
        let (material, _) = rekey_one(
            dir.path(),
            "ws",
            Some(held),
            &Beside::Password(Zeroizing::new("old-pw".into())),
            "new-pw",
        )
        .unwrap();

        let new = VaultKey::from_material(material, true);
        assert!(opens_under(dir.path(), &new));
        let resealed = crate::sync::read_tokens_in(dir.path(), &new.cryptor())
            .unwrap()
            .expect("the token file is still there");
        assert_eq!(resealed.refresh_token.as_deref(), Some("refresh"));
    }

    // A token file that will not open under the key that opens the vault is
    // found before anything is changed, so the workspace keeps its password —
    // and is reported as unchanged — rather than coming out on the new one
    // with a Drive connection nothing can read.
    #[test]
    fn a_workspace_whose_drive_token_will_not_read_keeps_its_password() {
        let old = VaultKey::legacy_from_password("old-pw");
        let dir = workspace_under(&old);
        storage::write_token_file_in(dir.path(), Provider::GoogleDrive, "not a sealed token file")
            .unwrap();

        let held = Zeroizing::new(old.biometric_material().to_vec());
        assert!(rekey_one(
            dir.path(),
            "ws",
            Some(held),
            &Beside::Password(Zeroizing::new("old-pw".into())),
            "new-pw",
        )
        .is_err());

        assert!(opens_under(dir.path(), &old), "nothing was changed");
        assert!(!dir.path().join(storage::KDF_SIDECAR_FILE).exists());
        assert_eq!(
            std::fs::read_to_string(dir.path().join(Provider::GoogleDrive.token_file_name()))
                .unwrap(),
            "not a sealed token file"
        );
    }
}
