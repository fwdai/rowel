//! One vault password.
//!
//! Rowel is one vault opened by one password: the primary lockbox's key is the
//! app key, and every other lockbox's key is sealed under it (`crate::appkey`),
//! so the password that opens the primary opens them all. A lockbox on a
//! password of its own is not a feature but drift — a restore or an unlock of a
//! pack sealed under another password — and the app no longer lets it in
//! quietly. Every path that opens or installs a lockbox other than the primary
//! with a typed password asks [`require_vault_password`] once that password
//! has opened it: the vault password is sealed under the app key as before;
//! any other is refused with [`Error::VaultPasswordRequired`], the lockbox is
//! left closed, and the user is asked for the vault password to move it over
//! ([`workspace_adopt_vault_password`]).

use std::path::Path;

use subtle::ConstantTimeEq;
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use super::blocking;
use super::setup::{begin_step, SetupStep};
use super::workspace::{derive_in, verify_password_in};
use crate::auth::{self, LockoutState};
use crate::crypto::VaultKey;
use crate::error::{Error, Result};
use crate::state::AppState;
use crate::workspace::{self, Registry, PRIMARY_ID};
use crate::{appkey, storage};

/// Prove `password` is the vault password — the one the primary's key derives
/// from — and hand back the app key it proves. Once the primary has been opened
/// this session its key is in the ring as the app key, and a derive with the
/// primary's own descriptor is compared against it in constant time. Before
/// that, the primary's own database is asked, and the key it proves opens the
/// app at its level from here on (`appkey::open_all`), so the next proof is the
/// cheap one.
///
/// Under the primary's own failed-attempt backoff, exactly as an unlock of it
/// and a delete of it run: this proves the primary's password on demand, and
/// without the backoff it would be a way to guess that password at full
/// Argon2id speed while the lock screen beside it escalates. A wrong password
/// is the backoff's refusal (`InvalidPassword`, or `TooManyAttempts` once it
/// escalates). A right one is recorded as the master password typed
/// (`auth::record_password_proof`), here and in [`require_vault_password`].
pub(crate) async fn verify_master_password(
    app: &AppHandle,
    root: &Path,
    state: &AppState,
    password: Zeroizing<String>,
) -> Result<Zeroizing<Vec<u8>>> {
    match check_master_password(app, root, state, password).await? {
        Proof::Proved(app_key) => Ok(app_key),
        Proof::Refused(refusal) => Err(refusal),
    }
}

/// A lockbox other than the primary — `workspace_id` — has just been opened
/// with `password`: is that the vault password? The app key when it is, for
/// the caller to seal the lockbox under. When it is not, the lockbox's own
/// password is not one the app keeps, and the answer is
/// [`Error::VaultPasswordRequired`] naming it; the caller leaves it closed.
///
/// [`verify_master_password`] underneath, backoff and all: the typed password
/// has already opened the lockbox, but a restore can bring in a pack sealed
/// under any password an attacker likes, so the comparison with the vault
/// password must not be a free oracle. A primary that is locked out refuses
/// before anything is derived, and that refusal is returned as it is — the
/// password may well be the vault password, and the user only has to wait.
pub(crate) async fn require_vault_password(
    app: &AppHandle,
    root: &Path,
    state: &AppState,
    workspace_id: &str,
    password: Zeroizing<String>,
) -> Result<Zeroizing<Vec<u8>>> {
    match check_master_password(app, root, state, password).await? {
        Proof::Proved(app_key) => Ok(app_key),
        Proof::Refused(_) => Err(Error::VaultPasswordRequired {
            workspace_id: workspace_id.to_string(),
        }),
    }
}

/// What a proof of the vault password came to, once it ran.
enum Proof {
    /// The vault password: the app key it derives.
    Proved(Zeroizing<Vec<u8>>),
    /// Not the vault password, recorded against the primary's backoff: the
    /// refusal that backoff owes the caller.
    Refused(Error),
}

async fn check_master_password(
    app: &AppHandle,
    root: &Path,
    state: &AppState,
    password: Zeroizing<String>,
) -> Result<Proof> {
    let lockout = LockoutState::load_in(root)?;
    let now = auth::now_ms();
    if let Some(refusal) = auth::locked_out(lockout, now) {
        return Err(refusal);
    }

    let dir = root.to_path_buf();
    let app_key = state.keyring.lock().app_key();
    let proved = match app_key {
        Some(app_key) => {
            let derived = blocking(move || derive_in(&dir, &password)).await?;
            let material = Zeroizing::new(derived.biometric_material().to_vec());
            bool::from(material.ct_eq(&app_key)).then_some(material)
        }
        None => match blocking(move || verify_password_in(&dir, &password)).await {
            Ok(key) => {
                let material = Zeroizing::new(key.biometric_material().to_vec());
                appkey::open_all(app, &material);
                Some(material)
            }
            Err(Error::InvalidPassword) => None,
            Err(e) => return Err(e),
        },
    };
    match proved {
        Some(app_key) => {
            reset_lockout(lockout, root);
            crate::auth::record_password_proof(app);
            Ok(Proof::Proved(app_key))
        }
        None => Ok(Proof::Refused(penalize(lockout, now, root))),
    }
}

/// Prove `password` opens the lockbox in `dir`, under that lockbox's own
/// failed-attempt backoff, and hand back the key that did it. What a delete
/// asks of its target and a move asks of the lockbox it moves: both prove a
/// password on demand, from a webview or a lock screen, so neither may be a
/// way to guess one at full speed while the unlock beside it escalates.
pub(crate) async fn prove_lockbox_password(
    dir: &Path,
    password: Zeroizing<String>,
) -> Result<VaultKey> {
    let lockout = LockoutState::load_in(dir)?;
    let now = auth::now_ms();
    if let Some(refusal) = auth::locked_out(lockout, now) {
        return Err(refusal);
    }
    // Argon2id and a SQLCipher open, so off the command thread.
    let target = dir.to_path_buf();
    match blocking(move || verify_password_in(&target, &password)).await {
        Ok(key) => {
            // Reset here rather than left to whatever follows: the caller can
            // still fail after the proof, and a proven password must not leave
            // attempts standing against it.
            reset_lockout(lockout, dir);
            Ok(key)
        }
        Err(Error::InvalidPassword) => Err(penalize(lockout, now, dir)),
        Err(e) => Err(e),
    }
}

/// Prove `password` is the open lockbox's — that the key it derives is the one
/// the session holds — under that lockbox's failed-attempt backoff, the one
/// `unlock` keeps, and hand back the key. What every prompt for the master
/// password in an unlocked app asks (an export, a password change, an agent
/// grant's step-up): the vault being open says nothing about who is typing,
/// and none of them may be a way to guess the password at full Argon2id speed
/// while the lock screen beside it escalates. A wrong password is the
/// backoff's refusal (`InvalidPassword`, or `TooManyAttempts` once it
/// escalates); a session that is not open is `Locked`, and counts as nothing.
///
/// The caller holds the setup step, as every other proof of a password does
/// (an unlock, a lockbox opened, made, moved or deleted): one step runs at a
/// time, so no two proofs read the same count and each write their own, and
/// the open lockbox cannot be switched away while this one derives against
/// its descriptor and its backoff.
///
/// The key is compared again by whoever goes on to use the session
/// ([`super::vault::prove_password`], under the guard it reads with): this
/// proof's own look at the session ends when it returns.
///
/// What it proves is the open lockbox's password. That is the master password
/// only when the open lockbox is the primary — an org lockbox has a server's
/// key, and one beside the primary can be left on an older password by a
/// change that did not reach it — so only a proof of the primary is recorded
/// as the master password typed (`auth::record_password_proof`).
pub(crate) async fn prove_session_password(
    app: &AppHandle,
    _step: &SetupStep<'_>,
    password: Zeroizing<String>,
) -> Result<VaultKey> {
    let dir = storage::workspace_dir(app)?;
    let primary = workspace::is_primary(app);
    let handle = app.clone();
    // Argon2id, so off the command thread.
    let key = blocking(move || {
        prove_in(&dir, &password, |candidate| {
            let state = handle.state::<AppState>();
            let session = state.session.lock();
            super::vault::prove_password(&session, candidate)
        })
    })
    .await?;
    if primary {
        crate::auth::record_password_proof(app);
    }
    Ok(key)
}

// `password` derived under the descriptor in `dir` and put to `is_session_key`,
// under the backoff kept in `dir`: refused before deriving while it stands,
// reset by a proof, raised by `InvalidPassword` and by nothing else.
fn prove_in(
    dir: &Path,
    password: &str,
    is_session_key: impl FnOnce(&VaultKey) -> Result<()>,
) -> Result<VaultKey> {
    let lockout = LockoutState::load_in(dir)?;
    let now = auth::now_ms();
    if let Some(refusal) = auth::locked_out(lockout, now) {
        return Err(refusal);
    }
    let candidate = derive_in(dir, password)?;
    match is_session_key(&candidate) {
        Ok(()) => {
            reset_lockout(lockout, dir);
            Ok(candidate)
        }
        Err(Error::InvalidPassword) => Err(penalize(lockout, now, dir)),
        Err(e) => Err(e),
    }
}

/// What the lockbox a move onto the vault password targets turned out to open
/// under.
enum Adoption {
    /// Its own password, as asked: the key it proved, for the re-key.
    Rekey(VaultKey),
    /// The vault password already — an earlier move went through and what came
    /// after it did not. Its key as it stands; nothing is re-keyed.
    AlreadyMoved(VaultKey),
}

/// Prove the lockbox in `dir` for a move onto the vault password, under its own
/// backoff. `lockbox_password` is tried first, so a move that has not happened
/// yet costs one derive, as before. Only when that does not open the lockbox is
/// `vault_password` derived against the lockbox's own descriptor: the caller
/// has already proved it against the primary, so it is not a guess, and if it
/// opens the lockbox the move is done and [`Adoption::AlreadyMoved`] says so
/// without a penalty. When neither opens it, the lockbox password was wrong and
/// is recorded against the backoff once, exactly as [`prove_lockbox_password`]
/// records it.
///
/// Blocking: up to two Argon2id derives and SQLCipher opens.
fn prove_for_adoption_in(
    dir: &Path,
    lockbox_password: &str,
    vault_password: &str,
) -> Result<Adoption> {
    let lockout = LockoutState::load_in(dir)?;
    let now = auth::now_ms();
    if let Some(refusal) = auth::locked_out(lockout, now) {
        return Err(refusal);
    }
    let adoption = match verify_password_in(dir, lockbox_password) {
        Ok(key) => Adoption::Rekey(key),
        Err(Error::InvalidPassword) => match verify_password_in(dir, vault_password) {
            Ok(key) => Adoption::AlreadyMoved(key),
            Err(Error::InvalidPassword) => return Err(penalize(lockout, now, dir)),
            Err(e) => return Err(e),
        },
        Err(e) => return Err(e),
    };
    reset_lockout(lockout, dir);
    Ok(adoption)
}

fn reset_lockout(lockout: LockoutState, dir: &Path) {
    if lockout != LockoutState::default() {
        if let Err(e) = LockoutState::default().save_in(dir) {
            log::warn!("failed to reset lockout sidecar: {e}");
        }
    }
}

fn penalize(lockout: LockoutState, now: i64, dir: &Path) -> Error {
    let (updated, refusal) = auth::penalize(lockout, now);
    if let Err(e) = updated.save_in(dir) {
        log::warn!("failed to persist lockout sidecar: {e}");
    }
    refusal
}

/// Move lockbox `workspace_id` onto the vault password.
///
/// The answer to [`Error::VaultPasswordRequired`]: the lockbox opens with
/// `lockbox_password` and the vault opens with `vault_password`, and from here
/// on the lockbox opens with the vault password too. Both are proved first,
/// each under its own backoff — the vault password against the app key, the
/// lockbox password against the lockbox's own files. Then the lockbox is
/// re-keyed under the vault password with a descriptor of its own (a fresh
/// salt, its generation bumped, so its other devices are asked for the new
/// password exactly as after a password change), through the same saga a
/// change runs — which keeps the epoch it leaves in its retired list — and its
/// account's token file is re-sealed under the new key. Only once that is on
/// disk is its key sealed under the app key. Its account copy is then synced
/// under the new key straight away (`sync::run_workspace`), best effort.
///
/// Idempotent once the lockbox opens under the vault password. The re-key is
/// the one step that cannot be taken back, and what the UI does next (an
/// unlock, a switch) can still fail after it; a retry then sends the lockbox
/// password that no longer opens anything. So when the lockbox password does
/// not open the lockbox, the vault password — already proved against the
/// primary — is tried against the lockbox's own descriptor, and if it opens it
/// the move is already done: nothing is re-keyed or penalized, its key is
/// sealed under the app key (a no-op when it already is) and the same sync
/// runs. Only when neither opens it is the lockbox password counted as wrong,
/// once, against the lockbox's backoff (`prove_for_adoption_in`).
///
/// The lockbox must not be the one the session has open: it is re-keyed on its
/// own files, as a password change re-keys every lockbox beside the open one.
/// Nothing the user can reach asks that — a lockbox in this state never opens
/// — so it is refused rather than handled.
#[tauri::command]
pub async fn workspace_adopt_vault_password(
    workspace_id: String,
    lockbox_password: Zeroizing<String>,
    vault_password: Zeroizing<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<()> {
    if lockbox_password.is_empty() || vault_password.is_empty() {
        return Err(Error::WorkspacePasswordRequired);
    }
    if workspace_id == PRIMARY_ID {
        return Err(Error::Other(
            "the primary lockbox already opens with the vault password".into(),
        ));
    }
    // It re-keys a lockbox's files, as a password change does, and a switch
    // must not open them halfway.
    let _step = begin_step(&state)?;
    let root = storage::root_dir(&app)?;
    if !Registry::load(&root).contains(&workspace_id) {
        return Err(Error::NotFound);
    }
    {
        let _paths = state.workspace_lock.lock();
        let open = *state.active_workspace.lock() == workspace_id && state.session.lock().is_live();
        if open {
            return Err(Error::Other(
                "this lockbox is open; lock it before moving it to the vault password".into(),
            ));
        }
    }

    let app_key = verify_master_password(&app, &root, &state, vault_password.clone()).await?;

    let dir = workspace::dir_of(&root, &workspace_id);
    // As an unlock does, before the descriptor is read: a crash during an
    // earlier change can leave the database and the descriptor disagreeing.
    {
        let dir = dir.clone();
        blocking(move || auth::recover_interrupted_rekey_in(&dir)).await?;
    }
    let adoption = {
        let (dir, vault_password) = (dir.clone(), vault_password.clone());
        blocking(move || prove_for_adoption_in(&dir, &lockbox_password, &vault_password)).await?
    };
    let material = match adoption {
        Adoption::Rekey(old_key) => {
            let (root, id, app_key) = (root.clone(), workspace_id.clone(), app_key.clone());
            blocking(move || move_in(&root, &id, old_key, &app_key, &vault_password)).await?
        }
        // Not re-keyed here, so not given the vault's kit: this device did not make
        // the key it is on.
        Adoption::AlreadyMoved(key) => {
            log::info!("lockbox {workspace_id} already opens with the vault password");
            Zeroizing::new(key.biometric_material().to_vec())
        }
    };
    // The move is made: the lockbox opens with the vault password from here
    // on, so a sealed copy that cannot be written costs the next app unlock
    // opening it by itself, and is noted rather than failing what was done.
    if let Err(e) = appkey::seal_under(&app, &workspace_id, &app_key, &material) {
        log::warn!("lockbox {workspace_id}'s key could not be kept for the next unlock: {e}");
    }

    // The account's copy, re-sealed under the vault password now rather than
    // at the lockbox's next open — best effort, as after a password change:
    // the retired key covers a run that fails here. Under the run claim, so no
    // run of the open lockbox lands beside it; a run in flight is waited for
    // briefly, and one that outlasts the wait leaves this lockbox to its next.
    let claim = {
        let app = app.clone();
        blocking(move || Ok(super::sync::wait_for_claim(&app.state::<AppState>()))).await?
    };
    match claim {
        Some(_claim) => super::sync::sync_rekeyed(&app, &dir, &workspace_id, &material).await,
        None => log::warn!("a sync run is in flight; lockbox {workspace_id} syncs on its next"),
    }
    Ok(())
}

fn move_in(
    root: &Path,
    id: &str,
    old_key: VaultKey,
    app_key: &[u8],
    vault_password: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let kit = crate::recovery::primary_kit(root, app_key).is_some();
    let dir = workspace::dir_of(root, id);
    let (material, _) = super::auth::move_onto(&dir, id, old_key, vault_password, kit)?;
    appkey::fill_kit_gap(root, app_key, id, &material);
    Ok(material)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;
    use crate::store::SqliteStore;

    // A lockbox on disk that opens with `password`, under a descriptor cheap
    // enough to derive in a test.
    fn lockbox_under(password: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let params = KdfParams::argon2id(b"salt-0123456789012345", 256, 1, 1);
        storage::atomic_write_file(
            &dir.path().join(storage::KDF_SIDECAR_FILE),
            &params.to_json().unwrap(),
        )
        .unwrap();
        let key = VaultKey::Argon2 {
            master: crate::crypto::derive(password.as_bytes(), &params).unwrap(),
        };
        drop(SqliteStore::open(&dir.path().join(storage::DB_FILE), &*key.sqlcipher_key()).unwrap());
        dir
    }

    fn lockout(dir: &Path) -> LockoutState {
        LockoutState::load_in(dir).unwrap()
    }

    // The session's key, as `prove_password` compares it.
    fn held(key: &VaultKey) -> impl Fn(&VaultKey) -> Result<()> + '_ {
        |candidate| {
            if *candidate.sqlcipher_key() == *key.sqlcipher_key() {
                Ok(())
            } else {
                Err(Error::InvalidPassword)
            }
        }
    }

    fn locked_out_for_a_while() -> LockoutState {
        let mut state = LockoutState::default();
        for _ in 0..6 {
            state = auth::penalize(state, auth::now_ms()).0;
        }
        state
    }

    // The open lockbox's password proves itself, hands back its key, and
    // clears whatever wrong tries stood against it.
    #[test]
    fn the_session_password_is_proved_and_clears_the_backoff() {
        let dir = lockbox_under("vault-pw");
        let key = derive_in(dir.path(), "vault-pw").unwrap();
        auth::penalize(LockoutState::default(), auth::now_ms())
            .0
            .save_in(dir.path())
            .unwrap();

        let proved = prove_in(dir.path(), "vault-pw", held(&key)).unwrap();

        assert_eq!(*proved.sqlcipher_key(), *key.sqlcipher_key());
        assert_eq!(lockout(dir.path()), LockoutState::default());
    }

    // Without its KDF sidecar the lockbox cannot check any password, so the
    // right one is not called wrong and what stood against the backoff stays.
    #[test]
    fn a_missing_key_file_is_no_wrong_password() {
        let dir = lockbox_under("vault-pw");
        let key = derive_in(dir.path(), "vault-pw").unwrap();
        std::fs::remove_file(dir.path().join(storage::KDF_SIDECAR_FILE)).unwrap();
        let standing = auth::penalize(LockoutState::default(), auth::now_ms()).0;
        standing.save_in(dir.path()).unwrap();

        let session = prove_in(dir.path(), "vault-pw", held(&key));
        assert!(matches!(session, Err(Error::KeyFileMissing)));
        let lockbox = tauri::async_runtime::block_on(prove_lockbox_password(
            dir.path(),
            "vault-pw".to_string().into(),
        ));
        assert!(matches!(lockbox, Err(Error::KeyFileMissing)));
        let adoption = prove_for_adoption_in(dir.path(), "vault-pw", "vault-pw");
        assert!(matches!(adoption, Err(Error::KeyFileMissing)));

        assert_eq!(lockout(dir.path()), standing);
    }

    // A wrong one is counted once each time, on the backoff an unlock reads,
    // until that backoff refuses the next before anything is derived, the
    // right password included.
    #[test]
    fn wrong_session_passwords_escalate_the_unlock_backoff() {
        let dir = lockbox_under("vault-pw");
        let key = derive_in(dir.path(), "vault-pw").unwrap();

        for _ in 0..3 {
            let refused = prove_in(dir.path(), "wrong", held(&key));
            assert!(matches!(refused, Err(Error::InvalidPassword)));
            assert_eq!(lockout(dir.path()).locked_until_ms, 0);
        }
        let fourth = prove_in(dir.path(), "wrong", held(&key));
        assert!(matches!(fourth, Err(Error::TooManyAttempts { .. })));
        let standing = lockout(dir.path());
        assert!(auth::locked_out(standing, auth::now_ms()).is_some());

        let asked = std::cell::Cell::new(false);
        let refused = prove_in(dir.path(), "vault-pw", |_| {
            asked.set(true);
            Ok(())
        });
        assert!(matches!(refused, Err(Error::TooManyAttempts { .. })));
        assert!(!asked.get(), "refused before deriving");
        assert_eq!(lockout(dir.path()), standing);
    }

    // A session that locked meanwhile says nothing about the password: the
    // error is passed on and the backoff is left as it was.
    #[test]
    fn a_locked_session_is_no_wrong_password() {
        let dir = lockbox_under("vault-pw");

        let refused = prove_in(dir.path(), "vault-pw", |_| Err(Error::Locked));

        assert!(matches!(refused, Err(Error::Locked)));
        assert_eq!(lockout(dir.path()), LockoutState::default());
    }

    // The move as it has always run: the lockbox's own password opens it, and
    // that is the key the re-key starts from.
    #[test]
    fn a_lockbox_on_its_own_password_is_re_keyed() {
        let dir = lockbox_under("lockbox-pw");

        let adoption = prove_for_adoption_in(dir.path(), "lockbox-pw", "vault-pw").unwrap();

        assert!(matches!(adoption, Adoption::Rekey(_)));
        assert_eq!(lockout(dir.path()), LockoutState::default());
    }

    #[test]
    fn a_moved_lockbox_is_bound_and_given_the_kit_only_when_the_vault_has_one() {
        use crate::crypto::recovery::RecoveryCode;
        use crate::recovery;

        for kit in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let app_key = [7u8; 32];
            let code = RecoveryCode::generate();
            if kit {
                let bound = KdfParams::argon2id(&[7; 32], 256, 1, 1)
                    .bind("main")
                    .unwrap();
                let bound = bound.to_json().unwrap();
                let key = VaultKey::from_material(Zeroizing::new(app_key.to_vec()), true);
                std::fs::write(root.path().join(storage::KDF_SIDECAR_FILE), &bound).unwrap();
                let slot = recovery::path_in(root.path());
                recovery::create_kit(&slot, &bound, &key, &code, 9).unwrap();
            }
            let dir = workspace::dir_of(root.path(), "b1");
            std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
            std::fs::rename(lockbox_under("own-pw").keep(), &dir).unwrap();
            let old_key = verify_password_in(&dir, "own-pw").unwrap();

            let material = move_in(root.path(), "b1", old_key, &app_key, "vault-pw").unwrap();

            let key = verify_password_in(&dir, "vault-pw").unwrap();
            assert_eq!(key.biometric_material(), &**material);
            let kdf = std::fs::read_to_string(dir.join(storage::KDF_SIDECAR_FILE)).unwrap();
            let params = KdfParams::from_json(&kdf).unwrap();
            if kit {
                let store = auth::open_closed(&dir, &key).unwrap();
                let vault_id = crate::store::identity::vault_id(&store).unwrap();
                assert_eq!(params.lockbox(), vault_id.as_deref());
                assert!(params.is_bound());
                assert_eq!(recovery::open_with_code(&dir, &code).unwrap(), material);
            } else {
                assert_eq!((params.algo(), params.gen()), ("argon2id", 1));
                assert!(!recovery::path_in(&dir).exists());
            }
        }
    }

    // The trap: an earlier move re-keyed the lockbox and the unlock or switch
    // after it failed, so the retry sends a lockbox password that no longer
    // opens it. The vault password does, so the move is already done — and the
    // retry is not counted against the lockbox's backoff.
    #[test]
    fn a_lockbox_already_on_the_vault_password_is_left_as_it_is() {
        let dir = lockbox_under("vault-pw");

        let adoption = prove_for_adoption_in(dir.path(), "lockbox-pw", "vault-pw").unwrap();

        assert!(matches!(adoption, Adoption::AlreadyMoved(_)));
        assert_eq!(lockout(dir.path()), LockoutState::default());
    }

    // Neither opens it: the lockbox password was wrong, and it counts once.
    #[test]
    fn a_wrong_lockbox_password_is_penalized_once() {
        let dir = lockbox_under("lockbox-pw");

        let refused = prove_for_adoption_in(dir.path(), "wrong", "vault-pw");

        assert!(matches!(refused, Err(Error::InvalidPassword)));
        let (once, _) = auth::penalize(LockoutState::default(), auth::now_ms());
        assert_eq!(lockout(dir.path()), once);
    }

    // A lockbox locked out by earlier wrong tries refuses before anything is
    // derived, whichever password would have opened it.
    #[test]
    fn a_locked_out_lockbox_refuses_before_deriving() {
        let dir = lockbox_under("vault-pw");
        let state = locked_out_for_a_while();
        state.save_in(dir.path()).unwrap();

        let refused = prove_for_adoption_in(dir.path(), "lockbox-pw", "vault-pw");

        assert!(matches!(refused, Err(Error::TooManyAttempts { .. })));
        assert_eq!(lockout(dir.path()), state);
    }
}
