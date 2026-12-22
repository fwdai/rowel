//! The recovery kit: one code that opens the whole vault in place of a lost
//! master password (`crate::recovery`, `crypto::recovery`).
//!
//! - **Making one** is two steps. [`recovery_kit_begin`] proves the master
//!   password (or spends the grant a session gets when the password was typed
//!   moments before) and shows a fresh code, held in memory only;
//!   [`recovery_kit_confirm`] takes one group of it typed back and only then
//!   seals a kit with it into every lockbox the ring holds. A flow left half way
//!   writes no kit, and every session end drops it.
//! - **What it is sealed over** is only a key minted in the flow ([`Minted`]):
//!   whoever holds a lockbox's key reads the code out of its slot, and a key
//!   that arrived may be one an old code opens.
//! - **Replacing or removing one** re-keys every lockbox under the same
//!   password, ending the kit: the old code and any old copy of the slot open
//!   only a master the vault no longer uses. A kit is never made by re-sealing
//!   one, since whoever held the master could read its code back out of it.
//! - **Recovering** ([`recover_with_code`]) opens the vault with the code and
//!   re-keys it under a new master password in the same step, which ends the
//!   kit used.

use rand::Rng;
use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use super::auth::{bind_lockbox, open_off_thread, rekey_vault, Beside};
use super::blocking;
use super::setup::begin_step;
use crate::auth::{self, LockoutState};
use crate::crypto::recovery::{RecoveryCode, GROUPS};
use crate::crypto::VaultKey;
use crate::error::{Error, Result};
use crate::models::UnlockResult;
use crate::recovery::{self, Minted, Pending};
use crate::state::AppState;
use crate::workspace::{self, PRIMARY_ID};
use crate::{appkey, storage};

/// A code shown for the user to write down, before anything is sealed with it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KitDraft {
    /// Six groups of five, as it is printed.
    code: String,
    /// Which group (1 to 6) the user types back to confirm it.
    group: usize,
    /// The time the kit will carry, for the sheet it is written on.
    created_at: i64,
}

/// What a re-key started for the kit came to: the lockboxes left on their own
/// password (and so on their old kit), and the new code when one follows.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KitRekeyed {
    unchanged: Vec<String>,
    kit: Option<KitDraft>,
}

/// A vault opened with its recovery code, now on the new master password.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Recovered {
    unlock: UnlockResult,
    /// Lockboxes neither the ring nor the code opened, left as they were.
    unchanged: Vec<String>,
}

/// Begin a kit for the open vault, which has none: prove `password` as the
/// vault password — under the primary's backoff, as every typed proof is —
/// or, with none, spend the grant the session has from setup, a password
/// change, a kit replaced or a recovery. A vault with a lockbox some earlier
/// code may open ([`needs_fresh_keys`]) is re-keyed first. The code comes back
/// for display and stays in memory; no kit is written until
/// [`recovery_kit_confirm`].
#[tauri::command]
pub async fn recovery_kit_begin(
    password: Option<Zeroizing<String>>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<KitDraft> {
    let step = begin_step(&state)?;
    let epoch = super::unlocked_epoch(&state)?;
    let root = storage::root_dir(&app)?;
    supported(&root)?;
    let app_key = state.keyring.lock().unwrap().app_key();
    no_kit_yet(&root, app_key.as_deref().map(|key| &key[..]))?;
    let ring = state.keyring.lock().unwrap().all();
    // A grant follows a re-key or setup made moments ago; a typed password does
    // not, and a lockbox whose key its server holds takes no key from a kit.
    if password.is_some() && crate::org::lockboxes::held_by_server(&app)?.is_none() {
        super::sync::sync_before_new_key(&app, &state).await?;
    }
    let (epoch, minted) = match password {
        Some(password) if needs_fresh_keys(&root, &ring) => {
            let unchanged = rekey_in_place(&app, &state, &step, &root, password).await?;
            if !unchanged.is_empty() {
                log::warn!("lockboxes left out of the kit being made: {unchanged:?}");
            }
            regranted(&state)?
        }
        Some(password) => {
            super::vault_password::verify_master_password(&app, &root, &state, password).await?;
            (epoch, Minted::new())
        }
        None => {
            let granted = state.recovery_kit.lock().unwrap().take_grant(epoch);
            let minted = granted.ok_or_else(|| {
                Error::Other("type your master password to make a recovery kit".into())
            })?;
            (epoch, minted)
        }
    };
    Ok(begin(&state, epoch, minted))
}

// The grant a re-key has just left, with the session it was left to: a re-key
// takes the session out and puts it back an epoch on (`Session::take_out`).
// `Locked` when a lock landed during it.
fn regranted(state: &AppState) -> Result<(crate::session::Epoch, Minted)> {
    let epoch = super::unlocked_epoch(state)?;
    let granted = state.recovery_kit.lock().unwrap().take_grant(epoch);
    Ok((epoch, granted.ok_or(Error::Locked)?))
}

// The draft put back for another try, unless the session it belongs to has ended.
fn keep_waiting(state: &AppState, pending: Pending) {
    if super::unlocked_epoch(state).is_ok_and(|now| now == pending.epoch) {
        state.recovery_kit.lock().unwrap().begin(pending);
    }
}

fn needs_fresh_keys(root: &std::path::Path, ring: &[(String, Zeroizing<Vec<u8>>)]) -> bool {
    ring.iter()
        .any(|(id, _)| recovery::needs_fresh_key(&workspace::dir_of(root, id)))
}

// A vault with a kit is given another only by replacing it, which re-keys:
// a second code sealed under the same master would end neither, since the
// first still opens every copy of its slot.
fn no_kit_yet(root: &std::path::Path, app_key: Option<&[u8]>) -> Result<()> {
    if recovery::status(root, app_key).state == "kit" {
        return Err(Error::Other(
            "this vault has a recovery kit; replace it to make a new one".into(),
        ));
    }
    Ok(())
}

// A fresh code for the session `epoch`, held until it is confirmed.
fn begin(state: &AppState, epoch: crate::session::Epoch, minted: Minted) -> KitDraft {
    let code = RecoveryCode::generate();
    let group = rand::thread_rng().gen_range(0..GROUPS);
    let draft = KitDraft {
        code: code.to_text().to_string(),
        group: group + 1,
        created_at: auth::now_ms(),
    };
    state.recovery_kit.lock().unwrap().begin(Pending {
        code,
        group,
        epoch,
        minted,
    });
    draft
}

/// The user typed `group` back: when it is the group asked for, each lockbox
/// that is not on a bound key yet is put on one ([`bind_everywhere`]) and the kit
/// is sealed into every lockbox the ring holds that can have one, and each is
/// synced so the user's other devices get it. A wrong group keeps the code
/// waiting for another try, and so does a kit the main lockbox could not be
/// given: no kit was written then, and the same code can be confirmed again.
#[tauri::command]
pub async fn recovery_kit_confirm(
    group: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<()> {
    let _step = begin_step(&state)?;
    let epoch = super::unlocked_epoch(&state)?;
    // The run claim, until the kit is written: a sync run, with the account or
    // with a device nearby, is the other writer of a slot, and must not bring
    // one in between the check below and the write. Taken before the draft, so
    // a run that will not let go leaves the code waiting for another try.
    let claim = {
        let app = app.clone();
        blocking(move || Ok(super::sync::wait_for_claim(&app.state::<AppState>()))).await?
    }
    .ok_or(Error::SyncBusy)?;
    let mut pending = state
        .recovery_kit
        .lock()
        .unwrap()
        .take_pending(epoch)
        .ok_or(Error::Locked)?;
    if !pending.code.matches_group(pending.group, &group) {
        state.recovery_kit.lock().unwrap().begin(pending);
        return Err(Error::RecoveryGroupMismatch);
    }
    let root = storage::root_dir(&app)?;
    // Asked again where the kit is written, not only where it was begun: a
    // kit made on another device may have synced in while this one's code was
    // on screen. The draft is dropped with the refusal; its code seals nothing.
    let app_key = state.keyring.lock().unwrap().app_key();
    no_kit_yet(&root, app_key.as_deref().map(|key| &key[..]))?;
    let ring = bind_everywhere(&app, &state, &root, &mut pending.minted).await;
    // Binding the open lockbox moves the session an epoch on, and the draft with it.
    pending.epoch = super::unlocked_epoch(&state)?;
    let now_ms = auth::now_ms();
    // The draft goes to the blocking pool with the code and comes back with
    // it, so it is still there to put back.
    let (pending, written) = {
        let (root, ring) = (root.clone(), ring.clone());
        blocking(move || {
            let written = seal_everywhere(&root, &ring, &pending.minted, &pending.code, now_ms);
            Ok((pending, written))
        })
        .await?
    };
    if written.is_empty() {
        keep_waiting(&state, pending);
        return Err(Error::Other(
            "the recovery kit could not be written for the main lockbox".into(),
        ));
    }
    drop(claim);
    crate::events::recovery_changed(&app);
    sync_everywhere(&app, &state, &root, ring);
    Ok(())
}

async fn bind_everywhere(
    app: &AppHandle,
    state: &AppState,
    root: &std::path::Path,
    minted: &mut Minted,
) -> Vec<(String, Zeroizing<Vec<u8>>)> {
    let mut ring = state.keyring.lock().unwrap().all();
    ring.sort_by_key(|(id, _)| id != PRIMARY_ID);
    for (id, material) in &mut ring {
        if recovery::has_unbound_slot(&workspace::dir_of(root, id)) {
            log::warn!("lockbox {id} is on a key an older code may open; it is left out");
            continue;
        }
        match bind_lockbox(app, state, root, id).await {
            Ok(Some((bound, descriptor))) => {
                *material = bound;
                minted.insert(id.clone(), descriptor);
            }
            Ok(None) => {}
            Err(e) => {
                log::warn!("lockbox {id} could not be readied for the recovery kit: {e}");
                if id == PRIMARY_ID {
                    return Vec::new();
                }
            }
        }
    }
    ring
}

// The kit sealed into each lockbox of `ring` that is on a key in `minted`; the
// ids it was written for. The main lockbox first: a recovery opens the vault through
// its kit, so when it cannot be given one, none is written anywhere and
// nothing comes back. Another lockbox that cannot be written is logged and
// left out: a recovery on this device still reaches it through the ring, and
// it is given a kit when the vault's is replaced.
fn seal_everywhere(
    root: &std::path::Path,
    ring: &[(String, Zeroizing<Vec<u8>>)],
    minted: &Minted,
    code: &RecoveryCode,
    now_ms: i64,
) -> Vec<String> {
    let Some((_, primary)) = ring.iter().find(|(id, _)| id == PRIMARY_ID) else {
        return Vec::new();
    };
    if !seal_one(root, PRIMARY_ID, primary, minted, code, now_ms) {
        return Vec::new();
    }
    let mut written = vec![PRIMARY_ID.to_string()];
    for (id, material) in ring.iter().filter(|(id, _)| id != PRIMARY_ID) {
        if seal_one(root, id, material, minted, code, now_ms) {
            written.push(id.clone());
        }
    }
    written
}

// The kit sealed into lockbox `id` under `material`, when its key is one of
// `minted` and the write went through.
fn seal_one(
    root: &std::path::Path,
    id: &str,
    material: &Zeroizing<Vec<u8>>,
    minted: &Minted,
    code: &RecoveryCode,
    now_ms: i64,
) -> bool {
    let dir = workspace::dir_of(root, id);
    let Ok(kdf) = std::fs::read_to_string(dir.join(storage::KDF_SIDECAR_FILE)) else {
        return false;
    };
    if !recovery::carries(&kdf) {
        return false;
    }
    if minted.get(id) != Some(&kdf) {
        log::warn!("lockbox {id} is on a key this kit did not make; it is left out of it");
        return false;
    }
    let key = VaultKey::from_material(material.clone(), true);
    match recovery::create_kit(&recovery::path_in(&dir), &kdf, &key, code, now_ms) {
        Ok(_) => true,
        Err(e) => {
            log::warn!("lockbox {id} could not be given the recovery kit: {e}");
            false
        }
    }
}

// The open lockbox's run, asked for as after any local change, and a run of
// each lockbox beside it that syncs, one at a time under the run claim, in the
// background: the kit is on disk already, and a run that fails leaves it for
// that lockbox's next.
fn sync_everywhere(
    app: &AppHandle,
    state: &AppState,
    root: &std::path::Path,
    ring: Vec<(String, Zeroizing<Vec<u8>>)>,
) {
    super::sync::request_run_if_ready(app, state);
    let active = workspace::active_id(app);
    let beside: Vec<_> = ring
        .into_iter()
        .filter(|(id, _)| *id != active)
        .map(|(id, material)| (workspace::dir_of(root, &id), id, material))
        .filter(|(dir, _, _)| storage::token_file_in(dir).is_some())
        .collect();
    if beside.is_empty() {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let claim = {
            let app = app.clone();
            blocking(move || Ok(super::sync::wait_for_claim(&app.state::<AppState>()))).await
        };
        let Ok(Some(_claim)) = claim else {
            log::warn!("a sync run is in flight; the lockboxes beside take the kit on their next");
            return;
        };
        for (dir, id, material) in beside {
            super::sync::sync_rekeyed(&app, &dir, &id, &material).await;
        }
    });
}

/// Drop a kit being made: the code shown goes, and so does a grant not yet
/// spent ("skip for now").
#[tauri::command]
pub fn recovery_kit_cancel(state: State<'_, AppState>) {
    state.recovery_kit.lock().unwrap().clear();
}

/// Replace the vault's kit: every lockbox re-keyed under `password`, the
/// vault password it is already on, with its kit ended, then a new code begun,
/// as [`recovery_kit_begin`] would begin one.
#[tauri::command]
pub async fn recovery_kit_replace(
    password: Zeroizing<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<KitRekeyed> {
    let step = begin_step(&state)?;
    let root = storage::root_dir(&app)?;
    supported(&root)?;
    let unchanged = rekey_in_place(&app, &state, &step, &root, password).await?;
    let epoch = super::unlocked_epoch(&state)?;
    // Its own statement: `begin` takes the same lock, and a guard held to the
    // end of one that also called it would never be let go.
    let granted = state.recovery_kit.lock().unwrap().take_grant(epoch);
    let kit = granted.map(|minted| begin(&state, epoch, minted));
    Ok(KitRekeyed { unchanged, kit })
}

/// Remove the vault's kit: every lockbox re-keyed under `password`, the vault
/// password it is already on, which ends its slot, and no new kit. `NoRecoveryKit` when the main lockbox
/// holds no slot.
#[tauri::command]
pub async fn recovery_kit_remove(
    password: Zeroizing<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<KitRekeyed> {
    let step = begin_step(&state)?;
    let root = storage::root_dir(&app)?;
    if recovery::status(&root, None).state != "kit" {
        return Err(Error::NoRecoveryKit);
    }
    let unchanged = rekey_in_place(&app, &state, &step, &root, password).await?;
    state.recovery_kit.lock().unwrap().clear();
    Ok(KitRekeyed {
        unchanged,
        kit: None,
    })
}

// A password change to the password the vault already has: a fresh salt and
// the next generation for every lockbox, so a new master each, with the kit
// ended (`commands::auth::rekey_vault`). The user's other devices are asked
// for the master password once, as after any change.
//
// `password` is proved as the vault password, against the primary, whichever
// lockbox is open: every lockbox the ring holds is about to be re-keyed under
// what was typed, the primary among them, and a password that opens only the
// lockbox in front (one a change reached alone, or did not reach) would
// become the master password by being typed here. With another lockbox open
// it has to open that one too, since that is the session being re-keyed.
async fn rekey_in_place(
    app: &AppHandle,
    state: &AppState,
    step: &super::setup::SetupStep<'_>,
    root: &std::path::Path,
    password: Zeroizing<String>,
) -> Result<Vec<String>> {
    if crate::org::lockboxes::held_by_server(app)?.is_some() {
        return Err(Error::Other(
            "open your main lockbox to change its recovery kit".into(),
        ));
    }
    let sync_claim = super::sync::sync_before_rekey(app).await;
    let beside = Beside::Password(password.clone());
    let app_key =
        super::vault_password::verify_master_password(app, root, state, password.clone()).await?;
    let current_key = if workspace::is_primary(app) {
        VaultKey::from_material(app_key, true)
    } else {
        super::vault_password::prove_session_password(app, step, password.clone()).await?
    };
    rekey_vault(app, state, root, current_key, beside, password, sync_claim).await
}

/// Whether `code` is a recovery code as typed: nothing is tried with it. A
/// typo (`RecoveryCodeTypo`) is told apart from text that is not a code at
/// all (`RecoveryCodeMalformed`).
#[tauri::command]
pub fn recovery_code_check(code: Zeroizing<String>) -> Result<()> {
    RecoveryCode::parse(&code)?;
    Ok(())
}

/// Open the locked vault with its recovery code and put it on `new_password`.
///
/// The code opens the primary's kit to the app key, the same key the biometric
/// item holds, and the vault opens as a biometric unlock opens it: the open
/// lockbox from the ring, every other one sealed under the app key with it. A
/// lockbox the ring does not hold is opened with its own kit. Then every one is
/// re-keyed under `new_password` (`commands::auth::rekey_vault`), which ends
/// the kit used; the session may make a new one without the password typed
/// again. A wrong code is an AEAD failure on a 128-bit key and is no guess at
/// the password, so no backoff is consulted; a re-key that fails locks the
/// vault again, as it was, so the code still opens it for another try.
#[tauri::command]
pub async fn recover_with_code(
    code: Zeroizing<String>,
    new_password: Zeroizing<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Recovered> {
    super::auth::require_new_password(&new_password)?;
    let code = RecoveryCode::parse(&code)?;
    let step = begin_step(&state)?;
    let ticket = state.session.lock().unwrap().ticket();
    let root = storage::root_dir(&app)?;
    // As an unlock does, before anything reads a descriptor: the primary's and
    // the open lockbox's, which are not always the same.
    auth::recover_interrupted_rekey_in(&root)?;
    auth::recover_interrupted_rekey(&app, &state)?;
    // An org lockbox's key is its server's; a new password cannot be put on it.
    if crate::org::lockboxes::held_by_server(&app)?.is_some() {
        return Err(Error::Other(
            "switch to your main lockbox to recover the vault".into(),
        ));
    }

    let app_material = recovery::open_with_code(&root, &code)?;
    let active = workspace::active_id(&app);
    let key = if active == PRIMARY_ID {
        VaultKey::from_material(app_material.clone(), true)
    } else {
        match appkey::unwrap_key(&app, &active, &app_material) {
            Some(key) => key,
            None => VaultKey::from_material(
                recovery::open_with_code(&workspace::dir_of(&root, &active), &code)?,
                true,
            ),
        }
    };
    let (key, store, _) = open_off_thread(&app, key).await.map_err(|e| match e {
        Error::InvalidPassword => Error::RecoveryCodeWrong,
        e => e,
    })?;
    let sync_configured = storage::sync_configured(&app);
    let material = Zeroizing::new(key.biometric_material().to_vec());
    if crate::session::open(&app, ticket, key, store, sync_configured).is_none() {
        return Err(crate::session::locked_meanwhile());
    }
    // The way back in is the code's: whatever the lock screen counted against
    // the password is not owed any more.
    if let Err(e) = LockoutState::default().save(&app) {
        log::warn!("failed to reset lockout sidecar: {e}");
    }
    crate::credential_identities::publish(&app);
    super::auth::seed_vault_name(&app, &state);
    appkey::open_all(&app, &app_material);
    appkey::adopt_or_log(&app, &active, &material);

    let (unlock, unchanged) =
        onto_new_password(&app, &state, &step, material, code, new_password).await?;
    Ok(Recovered { unlock, unchanged })
}

/// A vault the code has just opened, as the open session under `material`,
/// put on `new_password` at once: every lockbox re-keyed, the one the ring
/// does not hold opened with its own kit, and the kit used ended
/// (`commands::auth::rekey_vault`). What comes back is the vault as the page
/// is to show it, and the lockboxes left as they were. The vault is read once
/// the re-key is done: the sync that runs before it may have merged what
/// another device changed, and a list read at the open would put the older
/// one back on the page. A re-key that fails locks the vault again, as it was,
/// so the code still opens it for another try. The caller holds the setup
/// step.
pub(crate) async fn onto_new_password(
    app: &AppHandle,
    state: &AppState,
    _step: &super::setup::SetupStep<'_>,
    material: Zeroizing<Vec<u8>>,
    code: RecoveryCode,
    new_password: Zeroizing<String>,
) -> Result<(UnlockResult, Vec<String>)> {
    let root = storage::root_dir(app)?;
    let sync_claim = super::sync::sync_before_rekey(app).await;
    let current_key = VaultKey::from_material(material, true);
    let beside = Beside::Code(code);
    match rekey_vault(
        app,
        state,
        &root,
        current_key,
        beside,
        new_password,
        sync_claim,
    )
    .await
    {
        Ok(unchanged) => Ok((opened_now(state)?, unchanged)),
        Err(e) => {
            crate::session::lock(app);
            Err(e)
        }
    }
}

// The open vault as an unlock answers with it, read from the session as it
// stands.
fn opened_now(state: &AppState) -> Result<UnlockResult> {
    let session = state.session.lock().unwrap();
    Ok(UnlockResult {
        entries: crate::session::list_metas(session.store()?)?,
        sync_configured: session.sync_configured,
        session: session.epoch().into(),
    })
}

// A vault whose primary cannot have a kit (a legacy-keyed one) is not offered
// one, and is refused here too.
fn supported(root: &std::path::Path) -> Result<()> {
    if recovery::status(root, None).state == "unsupported" {
        return Err(Error::Unsupported(
            "this vault's key scheme has no recovery kit".into(),
        ));
    }
    Ok(())
}

// The steps the commands are made of, one layer down (they need an
// `AppHandle`): real lockbox directories, the kit sealed into each, and the
// re-key a recovery runs on every lockbox beside the open one.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::auth::{bind_closed, rekey_one};
    use crate::crypto::KdfParams;
    use crate::store::SqliteStore;
    use std::path::Path;

    const NEW: &str = "a new master password";

    // Lockbox `id` of the vault in `root`: a cheap descriptor of its own, and
    // a database under the key `password` derives from it. Its key comes back,
    // as the ring would hold it.
    fn lockbox(root: &Path, id: &str, password: &str, salt: u8) -> Zeroizing<Vec<u8>> {
        let dir = workspace::dir_of(root, id);
        std::fs::create_dir_all(&dir).unwrap();
        let params = KdfParams::argon2id(&[salt; 32], 256, 1, 1);
        std::fs::write(
            dir.join(storage::KDF_SIDECAR_FILE),
            params.to_json().unwrap(),
        )
        .unwrap();
        let key = VaultKey::Argon2 {
            master: crate::crypto::derive(password.as_bytes(), &params).unwrap(),
        };
        drop(SqliteStore::open(&dir.join(storage::DB_FILE), &*key.sqlcipher_key()).unwrap());
        Zeroizing::new(key.biometric_material().to_vec())
    }

    fn bind_all(root: &Path, ring: &mut [(String, Zeroizing<Vec<u8>>)]) -> Minted {
        let mut minted = Minted::new();
        for (id, material) in ring {
            let dir = workspace::dir_of(root, id);
            if let Some((bound, descriptor)) = bind_closed(&dir, id, material.clone()).unwrap() {
                *material = bound;
                minted.insert(id.clone(), descriptor);
            }
        }
        minted
    }

    fn unlocked(dir: &Path) -> AppState {
        let state = AppState::default();
        unlocked_again(&state, dir);
        state
    }

    fn unlocked_again(state: &AppState, dir: &Path) -> crate::session::Epoch {
        let key = VaultKey::legacy_from_password("pw");
        let store = SqliteStore::open(&dir.join("vault.db"), &*key.sqlcipher_key()).unwrap();
        let mut session = state.session.lock().unwrap();
        session.set(key, store, false);
        session.epoch()
    }

    // What a re-key or a bind of the open lockbox does to the session.
    fn taken_out_and_put_back(state: &AppState) -> crate::session::Epoch {
        let mut session = state.session.lock().unwrap();
        let lease = session.take_out().unwrap();
        assert!(session.restore(lease));
        session.epoch()
    }

    #[test]
    fn a_kit_begun_after_its_re_key_belongs_to_the_session_the_re_key_left() {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked(dir.path());
        let began_in = super::super::unlocked_epoch(&state).unwrap();
        let now = taken_out_and_put_back(&state);
        let minted = Minted::from([("b1".to_string(), "kdf".to_string())]);
        state
            .recovery_kit
            .lock()
            .unwrap()
            .grant(now, minted.clone());
        let flow = || state.recovery_kit.lock().unwrap();
        assert!(flow().take_grant(began_in).is_none());

        let (epoch, granted) = regranted(&state).unwrap();
        assert!(epoch == now && granted == minted);
        begin(&state, epoch, granted);
        assert!(flow().take_pending(began_in).is_none());
        assert!(flow().take_pending(now).is_some());
        assert!(matches!(regranted(&state), Err(Error::Locked)));
    }

    #[test]
    fn a_draft_is_kept_for_another_try_only_by_the_session_it_belongs_to() {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked(dir.path());
        let began_in = super::super::unlocked_epoch(&state).unwrap();
        let flow = || state.recovery_kit.lock().unwrap();
        let draft = |epoch| {
            begin(&state, epoch, Minted::new());
            flow().take_pending(epoch).unwrap()
        };
        let now = taken_out_and_put_back(&state);
        keep_waiting(&state, draft(began_in));
        assert!(flow().take_pending(began_in).is_none() && flow().take_pending(now).is_none());
        keep_waiting(&state, draft(now));
        let pending = flow().take_pending(now).unwrap();

        state.session.lock().unwrap().clear_for_test();
        keep_waiting(&state, pending);
        assert!(flow().take_pending(now).is_none());

        let reopened = unlocked_again(&state, dir.path());
        keep_waiting(&state, draft(now));
        assert!(flow().take_pending(now).is_none() && flow().take_pending(reopened).is_none());
    }

    fn descriptor(root: &Path, id: &str) -> KdfParams {
        let sidecar = workspace::dir_of(root, id).join(storage::KDF_SIDECAR_FILE);
        KdfParams::from_json(&std::fs::read_to_string(sidecar).unwrap()).unwrap()
    }

    fn opens(dir: &Path, password: &str) -> bool {
        super::super::workspace::verify_password_in(dir, password).is_ok()
    }

    // Confirmed, the kit goes into every lockbox the ring holds that can have
    // one, under one code; an org lockbox is passed over.
    #[test]
    fn a_confirmed_kit_is_sealed_into_every_lockbox_that_can_hold_one() {
        let root = tempfile::tempdir().unwrap();
        let primary = lockbox(root.path(), PRIMARY_ID, "pw", 1);
        let beside = lockbox(root.path(), "b1", "pw", 2);
        let org = workspace::dir_of(root.path(), "0r9");
        std::fs::create_dir_all(&org).unwrap();
        std::fs::write(
            org.join(storage::KDF_SIDECAR_FILE),
            KdfParams::external("kid", 1).to_json().unwrap(),
        )
        .unwrap();
        let org_key = Zeroizing::new(vec![3; 32]);
        drop(SqliteStore::open(
            &org.join(storage::DB_FILE),
            &*VaultKey::from_material(org_key.clone(), true).sqlcipher_key(),
        ));
        let mut ring = vec![
            (PRIMARY_ID.to_string(), primary.clone()),
            ("b1".to_string(), beside.clone()),
            ("0r9".to_string(), org_key),
        ];
        let code = RecoveryCode::generate();

        let minted = bind_all(root.path(), &mut ring);
        let written = seal_everywhere(root.path(), &ring, &minted, &code, 1_000);

        assert_eq!(written, [PRIMARY_ID, "b1"]);
        for ((id, material), unbound) in ring.iter().zip([&primary, &beside]) {
            assert_ne!(material, unbound);
            let dir = workspace::dir_of(root.path(), id);
            assert_eq!(recovery::open_with_code(&dir, &code).unwrap(), *material);
        }
        assert!(!recovery::path_in(&org).exists());
        assert_eq!(
            recovery::primary_kit(root.path(), &ring[0].1).map(|(_, at)| at),
            Some(1_000)
        );
    }

    #[test]
    fn a_first_kit_binds_the_lockbox_it_is_sealed_into() {
        let root = tempfile::tempdir().unwrap();
        let unbound = lockbox(root.path(), PRIMARY_ID, "pw", 1);
        let before = descriptor(root.path(), PRIMARY_ID);
        let mut ring = [(PRIMARY_ID.to_string(), unbound.clone())];

        let minted = bind_all(root.path(), &mut ring);
        let code = RecoveryCode::generate();
        seal_everywhere(root.path(), &ring, &minted, &code, 1_000);

        let master = recovery::open_with_code(root.path(), &code).unwrap();
        assert_eq!(master, ring[0].1);
        assert_ne!(master, unbound);
        assert!(opens(root.path(), "pw"));
        let store = auth::open_closed(root.path(), &VaultKey::from_material(master, true)).unwrap();
        let id = crate::store::identity::vault_id(&store).unwrap().unwrap();
        let after = descriptor(root.path(), PRIMARY_ID);
        assert_eq!((after.lockbox(), after.gen()), (Some(id.as_str()), 1));
        let salt = |params: &KdfParams| serde_json::to_value(params).unwrap()["salt"].clone();
        assert_eq!(salt(&after), salt(&before));

        let held = ring[0].1.clone();
        assert!(bind_closed(root.path(), PRIMARY_ID, held)
            .unwrap()
            .is_none());
        assert_eq!(descriptor(root.path(), PRIMARY_ID), after);
    }

    #[test]
    fn a_legacy_lockbox_is_not_bound() {
        let root = tempfile::tempdir().unwrap();
        let key = VaultKey::legacy_from_password("pw");
        let db = root.path().join(storage::DB_FILE);
        drop(SqliteStore::open(&db, &*key.sqlcipher_key()).unwrap());
        let held = Zeroizing::new(key.biometric_material().to_vec());
        assert!(bind_closed(root.path(), PRIMARY_ID, held)
            .unwrap()
            .is_none());
        assert!(opens(root.path(), "pw"));
        assert!(!root.path().join(storage::KDF_SIDECAR_FILE).exists());
    }

    #[test]
    fn a_kit_is_not_sealed_over_a_key_its_flow_did_not_make() {
        let root = tempfile::tempdir().unwrap();
        let mut ring = vec![
            (
                PRIMARY_ID.to_string(),
                lockbox(root.path(), PRIMARY_ID, "pw", 1),
            ),
            ("b1".to_string(), lockbox(root.path(), "b1", "pw", 2)),
        ];
        assert!(!needs_fresh_keys(root.path(), &ring), "never had a kit");

        let mut minted = bind_all(root.path(), &mut ring);
        let old = RecoveryCode::generate();
        seal_everywhere(root.path(), &ring, &minted, &old, 1_000);
        assert!(needs_fresh_keys(root.path(), &ring));
        assert!(needs_fresh_keys(root.path(), &ring[1..]), "or a sibling");

        let beside = workspace::dir_of(root.path(), "b1");
        minted.remove("b1");
        let code = RecoveryCode::generate();
        let before = std::fs::read(recovery::path_in(&beside)).unwrap();
        assert_eq!(
            seal_everywhere(root.path(), &ring, &minted, &code, 2_000),
            [PRIMARY_ID]
        );
        assert_eq!(std::fs::read(recovery::path_in(&beside)).unwrap(), before);
        assert!(seal_everywhere(root.path(), &ring, &Minted::new(), &code, 3_000).is_empty());

        let current = Beside::Password(Zeroizing::new("pw".into()));
        let old_masters: Vec<_> = ring.iter().map(|(_, material)| material.clone()).collect();
        let mut minted = Minted::new();
        for (id, material) in &mut ring {
            let dir = workspace::dir_of(root.path(), id);
            let was = descriptor(root.path(), id);
            let (fresh, kdf) = rekey_one(&dir, id, Some(material.clone()), &current, "pw").unwrap();
            assert_eq!(descriptor(root.path(), id).lockbox(), was.lockbox());
            assert!(!recovery::path_in(&dir).exists());
            *material = fresh;
            minted.insert(id.clone(), kdf);
        }
        let new = RecoveryCode::generate();
        assert_eq!(
            seal_everywhere(root.path(), &ring, &minted, &new, 4_000),
            [PRIMARY_ID, "b1"]
        );
        for ((id, material), old_master) in ring.iter().zip(old_masters) {
            let dir = workspace::dir_of(root.path(), id);
            assert_ne!(*material, old_master);
            assert!(recovery::open_with_code(&dir, &old).is_err());
            assert_eq!(recovery::open_with_code(&dir, &new).unwrap(), *material);
            assert!(auth::open_closed(&dir, &VaultKey::from_material(old_master, true)).is_err());
        }
    }

    #[test]
    fn a_vault_without_a_kit_never_leaves_the_plain_descriptor() {
        let root = tempfile::tempdir().unwrap();
        let key = lockbox(root.path(), PRIMARY_ID, "pw", 1);
        let current = Beside::Password(Zeroizing::new("pw".into()));
        let (material, kdf) = rekey_one(root.path(), PRIMARY_ID, Some(key), &current, NEW).unwrap();

        assert!(kdf.starts_with(r#"{"algo":"argon2id","#), "{kdf}");
        assert_eq!(descriptor(root.path(), PRIMARY_ID).gen(), 1);
        let key = VaultKey::from_material(material, true);
        let store = auth::open_closed(root.path(), &key).unwrap();
        let bytes = crate::sync::pack::pack_store(
            &store,
            &*key.sqlcipher_key(),
            &kdf,
            None,
            &root.path().join("scratch"),
        )
        .unwrap();
        assert!(bytes.starts_with(b"SWSY\x01"), "format 1");
    }

    // A kit is begun only for a vault that has none, read with the app key
    // when the ring holds it and off the sidecar's shape when it does not.
    #[test]
    fn a_vault_with_a_kit_is_not_given_a_second_beside_it() {
        let root = tempfile::tempdir().unwrap();
        let primary = lockbox(root.path(), PRIMARY_ID, "pw", 1);
        assert!(no_kit_yet(root.path(), Some(&primary)).is_ok());
        assert!(no_kit_yet(root.path(), None).is_ok());

        let mut ring = [(PRIMARY_ID.to_string(), primary)];
        let minted = bind_all(root.path(), &mut ring);
        let primary = ring[0].1.clone();
        let code = RecoveryCode::generate();
        seal_everywhere(root.path(), &ring, &minted, &code, 1_000);
        assert!(no_kit_yet(root.path(), Some(&primary)).is_err());
        assert!(no_kit_yet(root.path(), None).is_err());

        recovery::end(&recovery::path_in(root.path())).unwrap();
        assert!(no_kit_yet(root.path(), Some(&primary)).is_ok());
    }

    // The main lockbox is given the kit first, and when it cannot be, no
    // lockbox is: a kit that does not open the vault is not left half made.
    #[test]
    fn a_kit_the_main_lockbox_cannot_take_is_written_nowhere() {
        let root = tempfile::tempdir().unwrap();
        let primary = lockbox(root.path(), PRIMARY_ID, "pw", 1);
        let beside = lockbox(root.path(), "b1", "pw", 2);
        let mut ring = vec![
            ("b1".to_string(), beside),
            (PRIMARY_ID.to_string(), primary),
        ];
        let minted = bind_all(root.path(), &mut ring);
        let code = RecoveryCode::generate();
        // A directory where the main lockbox's slot would go: its write fails.
        let slot = recovery::path_in(&workspace::dir_of(root.path(), PRIMARY_ID));
        std::fs::create_dir(&slot).unwrap();

        assert!(seal_everywhere(root.path(), &ring, &minted, &code, 1_000).is_empty());
        let beside_dir = workspace::dir_of(root.path(), "b1");
        assert!(!recovery::path_in(&beside_dir).exists());

        // The same code, once the write can go through.
        std::fs::remove_dir(&slot).unwrap();
        assert_eq!(
            seal_everywhere(root.path(), &ring, &minted, &code, 1_000),
            [PRIMARY_ID, "b1"]
        );
        assert_eq!(
            recovery::open_with_code(&beside_dir, &code).unwrap(),
            ring[0].1
        );

        // A ring that does not hold the main lockbox writes nothing either.
        let mut other = [("b2".to_string(), lockbox(root.path(), "b2", "pw", 3))];
        let minted = bind_all(root.path(), &mut other);
        assert!(seal_everywhere(root.path(), &other, &minted, &code, 1_000).is_empty());
    }

    // The recovery on a vault of three: the code opens the primary's kit to
    // the app key and the kit of a lockbox the ring does not hold; a lockbox
    // whose kit is under another code is left as it was and reported. Each
    // re-keyed lockbox opens under the new password and its kit is ended, so
    // the code opens nothing afterwards.
    #[test]
    fn a_recovery_puts_every_lockbox_the_code_opens_on_the_new_password() {
        let root = tempfile::tempdir().unwrap();
        let primary = lockbox(root.path(), PRIMARY_ID, "lost", 1);
        let beside = lockbox(root.path(), "b1", "lost", 2);
        let stranger = lockbox(root.path(), "b2", "lost", 3);
        let code = RecoveryCode::generate();
        let mut ring = vec![
            (PRIMARY_ID.to_string(), primary),
            ("b1".to_string(), beside),
            ("b2".to_string(), stranger),
        ];
        let minted = bind_all(root.path(), &mut ring);
        seal_everywhere(root.path(), &ring[..2], &minted, &code, 1_000);
        assert!(seal_one(
            root.path(),
            "b2",
            &ring[2].1,
            &minted,
            &RecoveryCode::generate(),
            1_000
        ));

        let app_key = recovery::open_with_code(root.path(), &code).unwrap();
        assert_eq!(app_key, ring[0].1);
        let current = Beside::Code(code.clone());
        let rekeyed = |id: &str, held: Option<Zeroizing<Vec<u8>>>| {
            let dir = workspace::dir_of(root.path(), id);
            rekey_one(&dir, id, held, &current, NEW)
        };
        assert!(rekeyed(PRIMARY_ID, Some(app_key)).is_ok());
        assert!(rekeyed("b1", None).is_ok());
        assert!(matches!(rekeyed("b2", None), Err(Error::RecoveryCodeWrong)));

        for id in [PRIMARY_ID, "b1"] {
            let dir = workspace::dir_of(root.path(), id);
            assert!(opens(&dir, NEW), "{id} is on the new password");
            assert!(!opens(&dir, "lost"));
            assert!(!recovery::path_in(&dir).exists(), "{id}'s kit was ended");
            assert!(matches!(
                recovery::open_with_code(&dir, &code),
                Err(Error::NoRecoveryKit)
            ));
        }
        let left = workspace::dir_of(root.path(), "b2");
        assert!(opens(&left, "lost"), "left on the password it had");
        assert!(
            recovery::load(&recovery::path_in(&left)).is_some(),
            "and on its own kit"
        );
    }

    #[test]
    fn a_kit_from_before_keys_were_bound_still_recovers_its_vault() {
        let root = tempfile::tempdir().unwrap();
        let primary = lockbox(root.path(), PRIMARY_ID, "lost", 1);
        let beside = lockbox(root.path(), "b1", "lost", 2);
        let code = RecoveryCode::generate();
        for (id, material) in [(PRIMARY_ID, &primary), ("b1", &beside)] {
            let key = VaultKey::from_material(material.clone(), true);
            let slot = crate::crypto::recovery::RecoverySlot::seal(&key, &code, 1_000).unwrap();
            let dir = workspace::dir_of(root.path(), id);
            recovery::save(&recovery::path_in(&dir), &slot).unwrap();
        }
        assert_eq!(recovery::status(root.path(), None).state, "kit");

        let app_key = recovery::open_with_code(root.path(), &code).unwrap();
        assert_eq!(app_key, primary);
        let current = Beside::Code(code.clone());
        for (id, held) in [(PRIMARY_ID, Some(app_key)), ("b1", None)] {
            let dir = workspace::dir_of(root.path(), id);
            rekey_one(&dir, id, held, &current, NEW).unwrap();
            assert!(opens(&dir, NEW) && !opens(&dir, "lost"), "{id}");
            assert!(!recovery::path_in(&dir).exists(), "{id}'s kit was ended");
        }
        assert_eq!(recovery::status(root.path(), None).state, "none");
    }

    #[test]
    fn a_code_that_is_not_one_is_told_apart_from_one_with_a_typo() {
        let text = RecoveryCode::generate().to_text();
        let check = |code: &str| recovery_code_check(Zeroizing::new(code.to_string()));
        assert!(check(&text).is_ok());
        let typo = format!(
            "{}{}",
            &text[..34],
            if text.ends_with('0') { '1' } else { '0' }
        );
        assert!(matches!(check(&typo), Err(Error::RecoveryCodeTypo)));
        assert!(matches!(
            check("not a code"),
            Err(Error::RecoveryCodeMalformed)
        ));
    }

    #[test]
    fn a_lockbox_that_joins_while_the_code_is_on_screen_is_bound_to_a_key_of_its_own() {
        use crate::store::identity;
        use crate::sync::{pack, restore};
        // Lockbox "beef" on another device: legacy pack, then its first kit.
        let other = tempfile::tempdir().unwrap();
        let mut theirs = [("b9".to_string(), lockbox(other.path(), "b9", "pw", 9))];
        let dir9 = workspace::dir_of(other.path(), "b9");
        let key9 = VaultKey::from_material(theirs[0].1.clone(), true);
        let store = auth::open_closed(&dir9, &key9).unwrap();
        identity::adopt_vault_id(&store, "beef").unwrap();
        let kdf9 = std::fs::read_to_string(dir9.join(storage::KDF_SIDECAR_FILE)).unwrap();
        let legacy_pack = pack::pack_store(
            &store,
            &*key9.sqlcipher_key(),
            &kdf9,
            None,
            &dir9.join("scratch"),
        )
        .unwrap();
        drop(store);
        let minted9 = bind_all(other.path(), &mut theirs);
        let ended = RecoveryCode::generate();
        assert!(seal_one(
            other.path(),
            "b9",
            &theirs[0].1,
            &minted9,
            &ended,
            1
        ));
        let attacker = recovery::open_with_code(&dir9, &ended).unwrap();

        // This device: a replace has re-keyed the ring and shown the new code.
        let root = tempfile::tempdir().unwrap();
        let mut ring = vec![(
            PRIMARY_ID.to_string(),
            lockbox(root.path(), PRIMARY_ID, "pw", 1),
        )];
        bind_all(root.path(), &mut ring);
        let current = Beside::Password(Zeroizing::new("pw".into()));
        let (fresh, kdf) = rekey_one(
            root.path(),
            PRIMARY_ID,
            Some(ring[0].1.clone()),
            &current,
            "pw",
        )
        .unwrap();
        ring[0].1 = fresh;
        let mut minted = Minted::from([(PRIMARY_ID.to_string(), kdf)]);
        let new = RecoveryCode::generate();

        // Auto-join lands (`autojoin::install`), with the pre-kit pack of "beef".
        let dir = workspace::dir_of(root.path(), "b1");
        std::fs::create_dir_all(&dir).unwrap();
        let (key, store) = restore::restore_with(
            &dir.join(storage::DB_FILE),
            &dir.join(storage::KDF_SIDECAR_FILE),
            &legacy_pack,
            restore::Secret::Password("pw"),
            Some("beef"),
        )
        .unwrap();
        identity::adopt_vault_id(&store, "beef").unwrap();
        drop(store);
        ring.push((
            "b1".into(),
            Zeroizing::new(key.biometric_material().to_vec()),
        ));

        minted.extend(bind_all(root.path(), &mut ring));
        seal_everywhere(root.path(), &ring, &minted, &new, 2_000);

        let slot = recovery::load(&recovery::path_in(&dir)).unwrap();
        let read = slot.read(&VaultKey::from_material(attacker, true));
        let app_key = read
            .ok()
            .and_then(|(_, code)| recovery::open_with_code(root.path(), &code).ok());
        assert!(app_key.is_none());
        assert_eq!(recovery::open_with_code(&dir, &new).unwrap(), ring[1].1);
    }
}
