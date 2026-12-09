//! The recovery kit: one code that opens the whole vault in place of a lost
//! master password (`crate::recovery`, `crypto::recovery`).
//!
//! - **Making one** is two steps. [`recovery_kit_begin`] proves the master
//!   password (or spends the grant a session gets when the password was typed
//!   moments before) and shows a fresh code, held in memory only;
//!   [`recovery_kit_confirm`] takes one group of it typed back and only then
//!   seals a kit with it into every lockbox the ring holds. A flow left half way
//!   writes nothing, and every session end drops it.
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

use super::auth::{open_off_thread, rekey_vault, Beside};
use super::blocking;
use super::setup::begin_step;
use crate::auth::{self, LockoutState};
use crate::crypto::recovery::{RecoveryCode, GROUPS};
use crate::crypto::VaultKey;
use crate::error::{Error, Result};
use crate::models::UnlockResult;
use crate::recovery::{self, Pending};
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
/// change, a kit replaced or a recovery. The code comes back for display and
/// stays in memory; nothing is written until [`recovery_kit_confirm`].
#[tauri::command]
pub async fn recovery_kit_begin(
    password: Option<Zeroizing<String>>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<KitDraft> {
    let _step = begin_step(&state)?;
    let epoch = super::unlocked_epoch(&state)?;
    let root = storage::root_dir(&app)?;
    supported(&root)?;
    let app_key = state.keyring.lock().unwrap().app_key();
    no_kit_yet(&root, app_key.as_deref().map(|key| &key[..]))?;
    match password {
        Some(password) => {
            super::vault_password::verify_master_password(&app, &root, &state, password).await?;
        }
        None => {
            if !state.recovery_kit.lock().unwrap().take_grant(epoch) {
                return Err(Error::Other(
                    "type your master password to make a recovery kit".into(),
                ));
            }
        }
    }
    Ok(begin(&state, epoch))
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
fn begin(state: &AppState, epoch: crate::session::Epoch) -> KitDraft {
    let code = RecoveryCode::generate();
    let group = rand::thread_rng().gen_range(0..GROUPS);
    let draft = KitDraft {
        code: code.to_text().to_string(),
        group: group + 1,
        created_at: auth::now_ms(),
    };
    state
        .recovery_kit
        .lock()
        .unwrap()
        .begin(Pending { code, group, epoch });
    draft
}

/// The user typed `group` back: when it is the group asked for, the kit is
/// sealed into every lockbox the ring holds that can have one, and each is
/// synced so the user's other devices get it. A wrong group keeps the code
/// waiting for another try, and so does a kit the main lockbox could not be
/// given: nothing was written then, and the same code can be confirmed again.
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
    let pending = state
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
    let ring = state.keyring.lock().unwrap().all();
    let now_ms = auth::now_ms();
    // The draft goes to the blocking pool with the code and comes back with
    // it, so it is still there to put back.
    let (pending, written) = {
        let (root, ring) = (root.clone(), ring.clone());
        blocking(move || {
            let written = seal_everywhere(&root, &ring, &pending.code, now_ms);
            Ok((pending, written))
        })
        .await?
    };
    if written.is_empty() {
        // Unless the session ended meanwhile, which drops the draft as any
        // other session end does.
        if super::unlocked_epoch(&state).is_ok_and(|now| now == epoch) {
            state.recovery_kit.lock().unwrap().begin(pending);
        }
        return Err(Error::Other(
            "the recovery kit could not be written for the main lockbox".into(),
        ));
    }
    drop(claim);
    crate::events::recovery_changed(&app);
    sync_everywhere(&app, &state, &root, ring);
    Ok(())
}

// The kit sealed into each lockbox of `ring` that can have one; the ids it
// was written for. The main lockbox first: a recovery opens the vault through
// its kit, so when it cannot be given one, none is written anywhere and
// nothing comes back. Another lockbox that cannot be written is logged and
// left out: a recovery on this device still reaches it through the ring, and
// it is given the kit the next time it joins under the vault password
// (`appkey::fill_kit_gap`) or the kit is replaced.
fn seal_everywhere(
    root: &std::path::Path,
    ring: &[(String, Zeroizing<Vec<u8>>)],
    code: &RecoveryCode,
    now_ms: i64,
) -> Vec<String> {
    let Some((_, primary)) = ring.iter().find(|(id, _)| id == PRIMARY_ID) else {
        return Vec::new();
    };
    if !seal_one(root, PRIMARY_ID, primary, code, now_ms) {
        return Vec::new();
    }
    let mut written = vec![PRIMARY_ID.to_string()];
    for (id, material) in ring.iter().filter(|(id, _)| id != PRIMARY_ID) {
        if seal_one(root, id, material, code, now_ms) {
            written.push(id.clone());
        }
    }
    written
}

// The kit sealed into lockbox `id` under `material`, when it can have one and
// the write went through.
fn seal_one(
    root: &std::path::Path,
    id: &str,
    material: &Zeroizing<Vec<u8>>,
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
    let kit = granted.then(|| begin(&state, epoch));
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
    use crate::commands::auth::rekey_one;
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
        let ring = vec![
            (PRIMARY_ID.to_string(), primary.clone()),
            ("b1".to_string(), beside.clone()),
            ("0r9".to_string(), Zeroizing::new(vec![3; 32])),
        ];
        let code = RecoveryCode::generate();

        let written = seal_everywhere(root.path(), &ring, &code, 1_000);

        assert_eq!(written, [PRIMARY_ID, "b1"]);
        for (id, material) in [(PRIMARY_ID, &primary), ("b1", &beside)] {
            let dir = workspace::dir_of(root.path(), id);
            assert_eq!(recovery::open_with_code(&dir, &code).unwrap(), *material);
        }
        assert!(!recovery::path_in(&org).exists());
        assert_eq!(
            recovery::primary_kit(root.path(), &primary).map(|(_, at)| at),
            Some(1_000)
        );
    }

    // A kit is begun only for a vault that has none, read with the app key
    // when the ring holds it and off the sidecar's shape when it does not.
    #[test]
    fn a_vault_with_a_kit_is_not_given_a_second_beside_it() {
        let root = tempfile::tempdir().unwrap();
        let primary = lockbox(root.path(), PRIMARY_ID, "pw", 1);
        assert!(no_kit_yet(root.path(), Some(&primary)).is_ok());
        assert!(no_kit_yet(root.path(), None).is_ok());

        let ring = [(PRIMARY_ID.to_string(), primary.clone())];
        seal_everywhere(root.path(), &ring, &RecoveryCode::generate(), 1_000);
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
        let ring = vec![
            ("b1".to_string(), beside.clone()),
            (PRIMARY_ID.to_string(), primary),
        ];
        let code = RecoveryCode::generate();
        // A directory where the main lockbox's slot would go: its write fails.
        let slot = recovery::path_in(&workspace::dir_of(root.path(), PRIMARY_ID));
        std::fs::create_dir(&slot).unwrap();

        assert!(seal_everywhere(root.path(), &ring, &code, 1_000).is_empty());
        let beside_dir = workspace::dir_of(root.path(), "b1");
        assert!(!recovery::path_in(&beside_dir).exists());

        // The same code, once the write can go through.
        std::fs::remove_dir(&slot).unwrap();
        assert_eq!(
            seal_everywhere(root.path(), &ring, &code, 1_000),
            [PRIMARY_ID, "b1"]
        );
        assert_eq!(
            recovery::open_with_code(&beside_dir, &code).unwrap(),
            beside
        );

        // A ring that does not hold the main lockbox writes nothing either.
        let other = lockbox(root.path(), "b2", "pw", 3);
        assert!(
            seal_everywhere(root.path(), &[("b2".to_string(), other)], &code, 1_000).is_empty()
        );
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
        let ring = vec![
            (PRIMARY_ID.to_string(), primary.clone()),
            ("b1".to_string(), beside),
        ];
        seal_everywhere(root.path(), &ring, &code, 1_000);
        assert!(seal_one(
            root.path(),
            "b2",
            &stranger,
            &RecoveryCode::generate(),
            1_000
        ));

        let app_key = recovery::open_with_code(root.path(), &code).unwrap();
        assert_eq!(app_key, primary);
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
}
