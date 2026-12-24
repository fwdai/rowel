//! The master password of a synced lockbox was changed on another device.
//!
//! The account's pack then carries a key descriptor of a later generation than
//! this device's, and every run stops with `PasswordChangedRemotely` (see
//! `sync::engine::decode_pack`). Two ways out, both explicit:
//!
//! - [`sync_adopt_password`]: the user types the new password; it is proved by
//!   opening the account's pack with it, and this device re-keys onto the
//!   account's descriptor, verbatim, through the same crash-safe saga a local
//!   change runs. Lockboxes beside it on the same password follow.
//! - [`sync_replace_remote`]: the account's copy is not one the user can (or
//!   wants to) open — a password they never set, an epoch this device has
//!   retired and lost the key of, or one it retired after already seeing the
//!   account on the current epoch — and this device's pack goes up over it.
//!
//! See `docs/password-change-sync-design.md`.

use std::fs;
use std::path::Path;

use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use super::blocking;
use crate::auth::{self, LockoutState};
use crate::crypto::{self, same_descriptor, Cryptor, KdfParams, Succession, VaultKey};
use crate::error::{Error, Result};
#[cfg(desktop)]
use crate::nearby::{
    forget_packs as forget_nearby_packs, kept_packs as nearby_packs,
    password_changed as nearby_password_changed,
};
use crate::state::AppState;
use crate::store::{identity, SqliteStore};
use crate::sync::{self, engine, pack, MarkerKey};
use crate::workspace::PRIMARY_ID;
use crate::{appkey, retired, storage};

/// Adopt the master password another device changed this lockbox to.
///
/// Proves `password` against the account's pack — derived under the pack's own
/// descriptor (bounds-checked: a hostile header cannot ask for more than the
/// ceiling) and used to open its snapshot — then re-keys the open workspace
/// onto that key with the header as its new descriptor, byte for byte, so the
/// next run's pull matches it. The epoch left behind goes into the retired
/// list, which lets this device still merge what a slower device pushes under
/// it. Every other sync-configured lockbox whose key the ring holds is brought
/// along the same way; the ids of those the password did not open come back.
///
/// A wrong password is penalized exactly like a wrong unlock: the pack bytes
/// are within an attacker's reach, so this must not be a free oracle. An open
/// lockbox with nothing to adopt does not stop the ones beside it: the
/// password is then proved by the first of them it opens, and is a wrong one
/// if it opens none and one refuses it ([`settle`]).
#[tauri::command]
pub async fn sync_adopt_password(
    password: Zeroizing<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<String>> {
    // It re-keys through the workspace paths, like a password change.
    let _step = super::setup::begin_step(&state)?;

    let lockout = LockoutState::load(&app)?;
    let now = auth::now_ms();
    if let Some(refusal) = auth::locked_out(lockout, now) {
        return Err(refusal);
    }
    let open = OpenVault::capture(&app, &state)?;

    // The run claim for the whole adopt: no run reads the account or the
    // session while the store is out for the saga. A run in flight is waited
    // for, briefly.
    let claim = {
        let app = app.clone();
        blocking(move || Ok(super::sync::wait_for_claim(&app.state::<AppState>()))).await?
    }
    .ok_or(Error::SyncBusy)?;

    let OpenVault {
        material,
        account,
        dir,
        workspace_id,
    } = open;
    let current_key = VaultKey::from_material(material, true);
    let fetched = match account {
        Ok(account) => account.packs(&app).await,
        Err(e) => Err(e),
    };
    let (packs, missing) = match with_nearby(fetched, nearby_packs(&app, &current_key)) {
        Ok(packs) if packs.is_empty() => (packs, Some(Error::NoRemoteVault)),
        Ok(packs) => (packs, None),
        Err(e) => (Vec::new(), Some(e)),
    };

    // The lockboxes beside need the password once this one is done.
    let password_beside = password.clone();
    let active = workspace_id.clone();
    let (adopt, current_key) = blocking(move || {
        let adopt = key_for_packs(&dir, &workspace_id, &current_key, &packs, &password);
        Ok((adopt, current_key))
    })
    .await?;
    let (open, unread) = match adopt {
        Ok(Some((header, new_key))) => {
            forgiven(&app, lockout);
            super::auth::rekey_open_workspace(&app, &state, current_key, new_key, header).await?;
            (true, None)
        }
        Ok(None) => (false, None),
        Err(Error::InvalidPassword) => return Err(penalized(&app, lockout, now)),
        // A pack that cannot be read leaves this lockbox as it is, and is no
        // reason to leave the ones beside it behind.
        Err(e) => (false, Some(e)),
    };
    let mut beside = adopt_beside(&app, &state, &active, password_beside).await;
    if unread.is_some() {
        beside.unchanged.push(active);
    }
    // With nothing adopted, the most telling reason is the one given: a pack
    // that could not be read, then a nearby device whose proof is not here
    // yet, then the account's own.
    let waiting = nearby_password_changed(&app).then_some(Error::NewPasswordUnavailable);
    let adopted = match settle(open, &beside, unread.or(waiting).or(missing)) {
        Err(Error::InvalidPassword) => return Err(penalized(&app, lockout, now)),
        settled => settled?,
    };
    if adopted {
        if !open {
            forgiven(&app, lockout);
        }
        forget_nearby_packs(&app);
        // The adopt ended the recovery slot of every lockbox it re-keyed, so
        // the kit the frontend shows is gone until the run below brings the
        // account's, if there is one.
        crate::events::recovery_changed(&app);
    }
    // The pull now matches this device's descriptor: it merges, and pushes
    // whatever this device had that the account has not.
    drop(claim);
    super::sync::request_run_if_ready(&app, &state);
    Ok(beside.unchanged)
}

/// Whether anything was adopted. A password that opened no lockbox and was
/// refused by one is a wrong one; with none to refuse it, `missing` is why the
/// open lockbox had no pack to adopt from.
fn settle(open: bool, beside: &Beside, missing: Option<Error>) -> Result<bool> {
    match (open || beside.adopted, beside.refused, missing) {
        (true, ..) => Ok(true),
        (false, true, _) => Err(Error::InvalidPassword),
        (false, false, Some(e)) => Err(e),
        (false, false, None) => Ok(false),
    }
}

fn penalized(app: &AppHandle, lockout: LockoutState, now: i64) -> Error {
    let (updated, refusal) = auth::penalize(lockout, now);
    if let Err(e) = updated.save(app) {
        log::warn!("failed to persist lockout sidecar: {e}");
    }
    refusal
}

fn forgiven(app: &AppHandle, lockout: LockoutState) {
    if lockout == LockoutState::default() {
        return;
    }
    if let Err(e) = LockoutState::default().save(app) {
        log::warn!("failed to reset lockout sidecar: {e}");
    }
}

/// Push this device's pack over the account's, after the user confirmed that
/// what only the account's copy holds is lost.
///
/// Offered only while the last run of the open lockbox failed with one of the
/// two errors that mean this device cannot open the account's pack:
/// `VaultUnderRetiredPassword` (an epoch this device retired and lost the key
/// of), and `PasswordChangedRemotely` — where a user who never changed the
/// password anywhere is looking at a copy that is not theirs, and needs the
/// same confirmed way out. The upload is conditional on the head revision it
/// reads, so a push another device lands meanwhile wins and this fails. A run
/// follows; the other device's next run then asks it for this password.
#[tauri::command]
pub async fn sync_replace_remote(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    // Claim and keys under the workspace lock, as `launch` takes them, so a
    // switch cannot move the token file from under the push. The eligibility
    // check sits inside the same section, after the claim: read before it, a
    // run landing in between could clear the failure it answers to, or a
    // switch could make it describe a lockbox other than the one whose keys
    // are captured below — and the push would then replace the wrong copy, or
    // one this device could have pulled first.
    let (claim, cryptor, marker_key) = {
        let _paths = state.workspace_lock.lock();
        let claim = super::sync::claim_or_busy(&state)?;
        let failed_with = state.sync_run(|run| run.error.as_ref().map(|e| e.kind));
        if !may_replace(failed_with) {
            return Err(Error::Other(
                "the account's copy can only be replaced when this device cannot open it".into(),
            ));
        }
        let session = state.session.lock();
        if !session.sync_configured {
            return Err(Error::SyncNotConfigured);
        }
        let key = session.key()?;
        (claim, key.cryptor(), key.delete_marker_key())
    };
    {
        let app = app.clone();
        blocking(move || sync::replace_remote(&app, cryptor, marker_key)).await?;
    }
    drop(claim);
    super::sync::request_run_if_ready(&app, &state);
    Ok(())
}

/// Whether a lockbox whose last run failed with the kind `failed_with` may
/// have its account copy replaced from here.
fn may_replace(failed_with: Option<&str>) -> bool {
    failed_with.is_some_and(|kind| {
        kind == Error::PasswordChangedRemotely.kind()
            || kind == Error::VaultUnderRetiredPassword.kind()
    })
}

/// What the adopt needs from the open session, read in one go.
struct OpenVault {
    material: Zeroizing<Vec<u8>>,
    /// Why there is none, on a vault that does not sync or never has.
    account: Result<Account>,
    dir: std::path::PathBuf,
    workspace_id: String,
}

struct Account {
    cryptor: Cryptor,
    marker_keys: Vec<MarkerKey>,
    vault_id: String,
}

impl Account {
    async fn packs(self, app: &AppHandle) -> Result<Vec<Vec<u8>>> {
        let app = app.clone();
        blocking(move || {
            let auth = sync::Auth::Sealed {
                app,
                cryptor: self.cryptor,
            };
            let (file, _) =
                sync::fetch_pack(sync::store_for(auth), self.vault_id, self.marker_keys)?;
            Ok(file.map(|file| file.bytes).into_iter().collect())
        })
        .await
    }
}

#[cfg(not(desktop))]
fn nearby_packs(_: &AppHandle, _: &VaultKey) -> Vec<Vec<u8>> {
    Vec::new()
}

#[cfg(not(desktop))]
fn forget_nearby_packs(_: &AppHandle) {}

#[cfg(not(desktop))]
fn nearby_password_changed(_: &AppHandle) -> bool {
    false
}

/// The account's packs, then those nearby devices handed over. An account that
/// cannot be reached is no reason to refuse a pack already here.
fn with_nearby(account: Result<Vec<Vec<u8>>>, nearby: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
    match account {
        Ok(mut packs) => {
            packs.extend(nearby);
            Ok(packs)
        }
        Err(e) if nearby.is_empty() => Err(e),
        Err(_) => Ok(nearby),
    }
}

impl OpenVault {
    fn capture(app: &AppHandle, state: &AppState) -> Result<Self> {
        let (dir, workspace_id) = {
            let _paths = state.workspace_lock.lock();
            let id = crate::workspace::active_id(app);
            (crate::workspace::dir_of(&storage::root_dir(app)?, &id), id)
        };
        let session = state.session.lock();
        let key = session.key()?;
        let account = if session.sync_configured {
            let vault_id =
                identity::vault_id(session.store()?).map_err(crate::session::store_err)?;
            // A vault that never synced has no pack to adopt a password from.
            vault_id
                .ok_or(Error::NoRemoteVault)
                .map(|vault_id| Account {
                    cryptor: key.cryptor(),
                    marker_keys: marker_keys(&dir, &key, &workspace_id),
                    vault_id,
                })
        } else {
            Err(Error::SyncNotConfigured)
        };
        Ok(Self {
            material: Zeroizing::new(key.biometric_material().to_vec()),
            account,
            dir,
            workspace_id,
        })
    }
}

/// The delete-marker keys of every epoch the lockbox in `dir` has been on.
fn marker_keys(dir: &Path, key: &VaultKey, workspace_id: &str) -> Vec<MarkerKey> {
    let retired = retired::load(dir, key, workspace_id);
    let retired = retired.iter().map(|r| r.key().delete_marker_key());
    std::iter::once(key.delete_marker_key())
        .chain(retired)
        .collect()
}

/// [`key_for_pack`] over every pack there is for one lockbox, the first with
/// something to adopt deciding. A pack that fails does not stop the next from
/// being tried; of the failures, a refused password is the one reported.
pub(crate) fn key_for_packs(
    dir: &Path,
    workspace_id: &str,
    current_key: &VaultKey,
    packs: &[Vec<u8>],
    password: &str,
) -> Result<Option<(String, VaultKey)>> {
    let mut failed = None;
    for pack in packs {
        match key_for_pack(dir, workspace_id, current_key, pack, password) {
            Ok(None) => {}
            Ok(found) => return Ok(found),
            Err(e) if matches!(failed, Some(Error::InvalidPassword)) => drop(e),
            Err(e) => failed = Some(e),
        }
    }
    failed.map_or(Ok(None), Err)
}

/// The key `password` derives under the descriptor in `pack_bytes`' header,
/// proved by opening the pack's snapshot with it, together with that header —
/// or `None` when the workspace at `dir` (on `current_key`) has nothing to
/// adopt: the header is its own descriptor, or one it has retired (the run
/// merges and re-seals that one by itself), or no later key of this lockbox
/// ([`KdfParams::succession`]), or the workspace has no descriptor at all.
///
/// `InvalidPassword` when the derived key does not open the snapshot: a typo,
/// or a copy in the account that this user never re-keyed. Blocking: an
/// Argon2id derive and a SQLCipher open.
pub(crate) fn key_for_pack(
    dir: &Path,
    workspace_id: &str,
    current_key: &VaultKey,
    pack_bytes: &[u8],
    password: &str,
) -> Result<Option<(String, VaultKey)>> {
    let Ok(sidecar) = fs::read_to_string(dir.join(storage::KDF_SIDECAR_FILE)) else {
        return Ok(None);
    };
    // An org lockbox's key is its server's, not a password's: no pack of it
    // is ever under the password being adopted, whatever its header claims,
    // and taking one would leave a password-derived lockbox syncing through
    // that server. Asked here, of the open lockbox as of one beside it.
    if KdfParams::from_json(&sidecar).is_ok_and(|params| params.is_external()) {
        return Ok(None);
    }
    let unpacked = pack::unpack(pack_bytes).map_err(engine::remote_pack_error)?;
    let header = unpacked.kdf_params_json;
    if same_descriptor(&header, &sidecar)
        || retired::load(dir, current_key, workspace_id)
            .iter()
            .any(|r| same_descriptor(&r.kdf, &header))
    {
        return Ok(None);
    }
    // Bounds-checked on the way in: a header is attacker-writable.
    let params = KdfParams::from_json(&header)?;
    let lockbox = vault_id_in(dir, current_key)?;
    if KdfParams::from_json(&sidecar)?.succession(lockbox.as_deref(), &params)
        != Succession::Successor
    {
        return Ok(None);
    }
    let key = VaultKey::Argon2 {
        master: crypto::derive(password.as_bytes(), &params)?,
    };
    match engine::records_from_snapshot(
        &unpacked.snapshot,
        &*key.sqlcipher_key(),
        &storage::sync_scratch_dir_in(dir),
    ) {
        Ok(_) => Ok(Some((header, key))),
        Err(Error::VaultTooNew) => Err(Error::VaultTooNew),
        Err(_) => Err(Error::InvalidPassword),
    }
}

/// Read from the lockbox's own database: the registry has no id for one that
/// never synced.
fn vault_id_in(dir: &Path, key: &VaultKey) -> Result<Option<String>> {
    SqliteStore::open(&dir.join(storage::DB_FILE), &*key.sqlcipher_key())
        .and_then(|store| identity::vault_id(&store))
        .map_err(crate::session::store_err)
}

/// Every other lockbox on this device that syncs and whose key the ring holds,
/// moved onto `password` if its own pack in the account is under it. Best
/// effort and one at a time, the primary last (its key is the app key, and
/// replacing it once reseals every other sidecar). A lockbox the ring does
/// not hold is on a password of its own as far as this device knows; it is
/// left to prompt when it is next opened. One whose pack the password does
/// not open, or that failed, is left alone and its id returned. Each one moved
/// is synced straight after, under the adopt's run claim
/// (`sync::run_workspace`), best effort.
async fn adopt_beside(
    app: &AppHandle,
    state: &AppState,
    active: &str,
    password: Zeroizing<String>,
) -> Beside {
    let mut beside = Beside::default();
    let Ok(root) = storage::root_dir(app) else {
        return beside;
    };
    let mut lockboxes: Vec<(String, Option<String>)> = crate::workspace::Registry::load(&root)
        .workspaces
        .into_iter()
        .filter(|w| w.id != active)
        // An org lockbox's key is its server's, not a password's: nothing in
        // its account is ever under the password being adopted.
        .filter(|w| {
            !crate::org::lockboxes::is_org_lockbox_dir(&crate::workspace::dir_of(&root, &w.id))
        })
        .map(|w| (w.id, w.vault_id))
        .collect();
    lockboxes.sort_by_key(|(id, _)| id == PRIMARY_ID);

    for (id, vault_id) in lockboxes {
        // The app key with it, for the sealed copy to be written under when a
        // lock clears the ring during the re-key (`appkey::rekeyed`).
        let (held, app_key) = {
            let ring = state.keyring.lock();
            (ring.get(&id), ring.app_key())
        };
        let Some(held) = held else {
            continue;
        };
        let dir = crate::workspace::dir_of(&root, &id);
        let (app_handle, adopting, workspace_id, password) =
            (app.clone(), dir.clone(), id.clone(), password.clone());
        let adopted = blocking(move || {
            adopt_one(
                &app_handle,
                &adopting,
                &workspace_id,
                vault_id,
                held,
                &password,
            )
        })
        .await;
        match adopted {
            Ok(None) => {}
            Ok(Some(material)) => {
                beside.adopted = true;
                if id == PRIMARY_ID {
                    super::auth::primary_rekeyed(app, material.clone()).await;
                } else if let Err(e) = appkey::rekeyed(app, &id, app_key, &material) {
                    // On the new password regardless: its own unlock opens it.
                    log::warn!("lockbox {id}'s new key could not be kept for the next unlock: {e}");
                }
                // Its edits made under the old password go up now, under the
                // new one, rather than at its next open.
                super::sync::sync_rekeyed(app, &dir, &id, &material).await;
            }
            Err(Error::InvalidPassword) => {
                log::info!("lockbox {id} is on a password of its own in the account");
                beside.refused = true;
                beside.unchanged.push(id);
            }
            Err(e) => {
                log::warn!("lockbox {id} could not take the new password: {e}");
                beside.unchanged.push(id);
            }
        }
    }
    beside
}

/// What [`adopt_beside`] came to: whether any lockbox took the password,
/// whether any refused it, and the ids of those left as they were.
#[derive(Default)]
struct Beside {
    adopted: bool,
    refused: bool,
    unchanged: Vec<String>,
}

/// One lockbox beside the open one: fetch its pack with its own account, and
/// re-key it onto the pack's descriptor if `password` opens it — the saga, then
/// its token file re-sealed under the new key. The material it now opens under
/// comes back, for the ring; `None` when it does not sync or had nothing to
/// adopt. Blocking.
fn adopt_one(
    app: &AppHandle,
    dir: &Path,
    workspace_id: &str,
    vault_id: Option<String>,
    held: Zeroizing<Vec<u8>>,
    password: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    // As an unlock would, before the descriptor is read.
    auth::recover_interrupted_rekey_in(dir)?;
    if !dir.join(storage::KDF_SIDECAR_FILE).exists() {
        return Ok(None);
    }
    let old_key = VaultKey::from_material(held, true);
    let mut tokens = sync::read_tokens_in(dir, &old_key.cryptor())?;
    let fetched = account_packs(app, dir, workspace_id, &old_key, vault_id, &mut tokens);
    let packs = with_nearby(fetched, nearby_packs(app, &old_key))?;
    let Some((header, new_key)) = key_for_packs(dir, workspace_id, &old_key, &packs, password)?
    else {
        return Ok(None);
    };
    let material = Zeroizing::new(new_key.biometric_material().to_vec());
    let new_cryptor = new_key.cryptor();
    auth::rekey_workspace(dir, workspace_id, old_key, new_key, &header)?;
    if let Some(tokens) = tokens {
        if let Err(e) = sync::persist_tokens_in(dir, &new_cryptor, &tokens) {
            log::warn!("could not re-seal this lockbox's account under the new password: {e}");
        }
    }
    Ok(Some(material))
}

/// The pack lockbox `workspace_id` has in its account, when it syncs to one.
/// A refresh during the fetch is kept in `tokens`, for whichever key the file
/// ends up sealed under.
fn account_packs(
    app: &AppHandle,
    dir: &Path,
    workspace_id: &str,
    key: &VaultKey,
    vault_id: Option<String>,
    tokens: &mut Option<sync::Tokens>,
) -> Result<Vec<Vec<u8>>> {
    let (Some(held), Some(vault_id)) = (tokens.clone(), vault_id) else {
        return Ok(Vec::new());
    };
    let marker_keys = marker_keys(dir, key, workspace_id);
    let (fetched, store) = sync::fetch_pack(sync::pending_store(app, held), vault_id, marker_keys)?;
    if let Some(refreshed) = store.into_tokens() {
        *tokens = Some(refreshed);
    }
    Ok(fetched.map(|file| file.bytes).into_iter().collect())
}

// The "two devices" acceptance test of the design, one layer below the
// commands (they need an `AppHandle`).
#[cfg(test)]
pub(crate) mod two_devices;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_that_opened_nothing_is_wrong_once_a_lockbox_refused_it() {
        let beside = |adopted, refused| Beside {
            adopted,
            refused,
            ..Beside::default()
        };
        let settled = |open, adopted, refused| settle(open, &beside(adopted, refused), None);
        assert!(matches!(settled(true, false, true), Ok(true)));
        assert!(matches!(settled(false, true, true), Ok(true)));
        assert!(matches!(
            settled(false, false, true),
            Err(Error::InvalidPassword)
        ));
        assert!(matches!(settled(false, false, false), Ok(false)));
        let missing = Some(Error::NoRemoteVault);
        let no_pack = settle(false, &beside(false, false), missing);
        assert!(matches!(no_pack, Err(Error::NoRemoteVault)));
    }

    // A server cannot move an org lockbox onto a password by serving a pack
    // under one: the lockbox's key is the server's, so there is nothing to
    // adopt, though the same pack is adopted by a lockbox of the user's own.
    // The pack is a re-key's, a generation on: only a successor of a lockbox's
    // own descriptor is adopted at all (`KdfParams::succession`).
    #[test]
    fn an_org_lockbox_adopts_no_password_whatever_its_pack_claims() {
        use crate::store::{identity, SqliteStore};
        const PASSWORD: &str = "correct horse battery staple";
        let scratch = tempfile::tempdir().unwrap();
        let mut params = KdfParams::argon2id(b"salt-adopt-0123456789012345678901", 256, 1, 1);
        if let KdfParams::Argon2id { gen, .. } = &mut params {
            *gen = 1;
        }
        let key = VaultKey::Argon2 {
            master: crypto::derive(PASSWORD.as_bytes(), &params).unwrap(),
        };
        let store =
            SqliteStore::open(&scratch.path().join("vault.db"), &*key.sqlcipher_key()).unwrap();
        identity::assign_vault_id(&store).unwrap();
        let pack = pack::pack_store(
            &store,
            &*key.sqlcipher_key(),
            &params.to_json().unwrap(),
            None,
            &scratch.path().join("scratch"),
        )
        .unwrap();

        let held = VaultKey::from_material(Zeroizing::new(vec![7u8; 32]), true);
        let adopt = |sidecar: KdfParams| {
            let lockbox = tempfile::tempdir().unwrap();
            fs::write(
                lockbox.path().join(storage::KDF_SIDECAR_FILE),
                sidecar.to_json().unwrap(),
            )
            .unwrap();
            key_for_pack(lockbox.path(), "w1", &held, &pack, PASSWORD).unwrap()
        };
        assert!(adopt(KdfParams::external("kid-1", 1)).is_none());
        let own = KdfParams::argon2id(b"salt-other-0123456789012345678901", 256, 1, 1);
        assert!(adopt(own).is_some());
    }

    #[test]
    fn the_account_copy_is_replaceable_only_from_the_two_epoch_errors() {
        assert!(may_replace(Some("passwordChangedRemotely")));
        assert!(may_replace(Some("vaultUnderRetiredPassword")));
        assert!(!may_replace(Some("vaultDeletedRemotely")));
        assert!(!may_replace(Some("other")));
        assert!(!may_replace(None));
    }
}
