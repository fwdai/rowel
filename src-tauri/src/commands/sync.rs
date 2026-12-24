//! Sync commands.
//!
//! Nothing here does the work: every command validates, starts a run, and
//! returns. The run itself lives on a thread of its own and reports through
//! `sync:status`. That split is the whole point of this rewrite — the first
//! Drive implementation drove Google's API from the command thread and froze
//! the window for the length of a round trip.
//!
//! The frontend never reconstructs sync state from a sequence of events: every
//! transition updates [`SyncRun`] and re-emits the whole [`SyncStatus`], which
//! the frontend stores as-is. One event, one shape, no order to agree on.
//!
//! Every run starts in [`start_run`], whichever command asked for it — a scheduled
//! sync, `sync_now`, or the run behind a connect. One launcher means one claim,
//! and one claim is what keeps two runs from addressing the account at the same
//! time.
//!
//! Connecting is not a run either. Every connect is keyless: the account is
//! asked what it holds first (`commands::setup::connect_pending`, the same
//! consent and probe onboarding runs), and only [`sync_adopt_pending`] seals
//! its tokens under the open vault — when the account is empty or already
//! holds this vault. An account holding other vaults is offered to restore
//! instead: every device connected to an account syncs the vaults it holds
//! rather than adding a pack beside them. The adoption is bound to the
//! workspace that started it: a switch during the probe is caught before the
//! tokens are sealed, never after.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
#[cfg(mobile)]
use std::time::Duration;

use tauri::{AppHandle, Manager, State};

use crate::crypto::Cryptor;
use crate::error::{Error, Result};
use crate::events;
use crate::models::EntryMetaDto;
use crate::session::list_metas;
#[cfg(mobile)]
use crate::state::AuthPurpose;
use crate::state::{AppState, SyncFailure, SyncRun, SyncStatus};
use crate::sync;
use crate::sync::engine::SyncOutcome;
use crate::sync::providers::webdav::Login;
use crate::sync::setup::PackInfo;
use crate::sync::SeenPack;

/// Connect a sync provider (OAuth) to the vault that is open.
///
/// Keyless, always: the account is asked what it holds before anything is
/// sealed under this vault's key. Consent and probe run on the blocking pool
/// and report on the `setup:account:*` events — the ones onboarding and Settings
/// › Workspaces listen to — and the frontend then calls [`sync_adopt_pending`],
/// which joins the account only if it is empty or already holds this vault,
/// and otherwise leaves the account's vaults to be restored. Offered only on a
/// vault that is not connected, so there is no other road to take.
///
/// Any workspace may connect: the token file resolves under the active
/// workspace's directory, and the vault's own id names the pack it syncs
/// (`Rowel/Vaults/<vault-id>.rowel`), so two workspaces share neither
/// credentials nor a file even when the user points them at the same Drive.
/// What they do share is the OAuth grant behind those credentials, which Google
/// keeps per account and client rather than per token — see [`sync_disconnect`].
///
/// A connect that cannot start (another setup step is still running) is
/// reported as status as well as rejected, so the frontend never has to turn a
/// rejected promise into state itself.
///
/// The frontend always sends `provider`; it is an `Option` only because a Tauri
/// argument can be omitted only when it is one, and `None` means Google Drive.
/// `login` is the WebDAV form's answer, and only a WebDAV connect sends one.
#[cfg(desktop)]
#[tauri::command]
pub fn sync_connect(
    app: AppHandle,
    provider: Option<sync::Provider>,
    login: Option<Login>,
) -> Result<()> {
    refuse_org_lockbox(&app)
        .and_then(|()| super::setup::connect_pending(&app, provider.unwrap_or_default(), login))
        .inspect_err(|e| failed(&app, e))
}

/// Start the consent flow and return — see [`on_redirect`] for the other half.
///
/// Nothing here waits: the browser takes the screen and the OS suspends the
/// app behind it, so there is no result to wait for. The frontend is told by
/// the `setup:account:*` events rather than by this promise, as on desktop.
///
/// Synchronous on purpose, unlike its desktop twin. It does no blocking work,
/// and on iOS running on the IPC (main) thread is what puts the opener
/// plugin's `UIApplication.open` where UIKit requires it. (Android asks no such
/// care: Tauri hands every plugin command to the activity's UI thread itself,
/// whichever thread calls.)
#[cfg(mobile)]
#[tauri::command]
pub fn sync_connect(
    app: AppHandle,
    state: State<'_, AppState>,
    provider: Option<sync::Provider>,
    login: Option<Login>,
) -> Result<()> {
    refuse_org_lockbox(&app)
        .and_then(|()| {
            super::setup::connect_pending(&app, &state, provider.unwrap_or_default(), login)
        })
        .inspect_err(|e| failed(&app, e))
}

/// An org lockbox has one place it syncs, which came with it: its company's
/// server. So the open lockbox's account is neither connected nor dropped
/// while that lockbox is one — a connect would be an account of the user's
/// for a lockbox that is not theirs, and a disconnect would leave it cut off
/// from the only place it can sync, with no connect to bring it back. Said
/// here, in the commands, so the user is told why; the write that would give
/// it such an account refuses regardless (`sync::account`).
fn refuse_org_lockbox(app: &AppHandle) -> Result<()> {
    match crate::org::lockboxes::held_by_server(app)? {
        // Surfaced verbatim, so it has to read as a sentence.
        Some(holder) => Err(Error::Other(format!(
            "this lockbox syncs through {holder} and nowhere else; to stop, remove it from this \
             device in Settings › Lockboxes"
        ))),
        None => Ok(()),
    }
}

/// Make the account a connect left pending this vault's — if the account will
/// have it.
///
/// The account is the source of truth for which vaults exist, so the decision
/// is read off the account itself, with the pending tokens: one holding no
/// pack takes this vault as its first, and one already holding this vault's
/// id takes it as another device of that vault. One holding only *other*
/// vaults refuses ([`Error::VaultNotInAccount`]) and leaves the tokens
/// pending, so the frontend can offer those vaults to restore instead of
/// adding a pack beside them (see [`may_adopt`]).
///
/// Adopting seals the tokens under the open vault's key, and the run that
/// follows creates the pack — or joins the one already there, since
/// `plan_vault_id` keeps an id the vault already has. Nothing pending is an
/// error rather than a silent success: the frontend would otherwise show
/// "Connected" over a vault with no token file.
///
/// The adoption is bound to the workspace that started it. The probe is a
/// network round trip with no lock held, and a pending account is
/// workspace-agnostic by design — onboarding and the Workspaces restore both
/// adopt one with no vault open, so `commands::workspace::guard_sync_idle`
/// does not treat it as busy and a switch may land while Google is answering.
/// The workspace id and vault id are therefore read together under
/// `workspace_lock` before the probe and checked again under it before anything
/// is written ([`still_the_same_workspace`]): sealing the tokens under whichever
/// vault happened to be open afterwards would give that vault the account, and
/// its first sync would create a second pack beside the one the user meant.
#[tauri::command]
pub async fn sync_adopt_pending(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    // Which workspace is asking, and which vault it holds, as one read under
    // the workspace lock: a switch moves both under that lock, so the pair
    // cannot straddle one. Released before the network call below.
    let (workspace, vault_id) = {
        let _paths = state.workspace_lock.lock();
        let workspace = state.active_workspace.lock().clone();
        (workspace, open_vault_id(&state)?)
    };
    // Asked of the account on a copy of the pending tokens, and with no lock
    // held: this is a network round trip (see `AppState::workspace_lock`). The
    // probe refreshes the copy in place if the access token has expired since
    // consent, which is why the copy, not the pending original, is what gets
    // sealed below.
    let (attempt, mut tokens) = super::setup::peek_pending_attempt(&state)?;
    let packs = super::setup::probe(&app, &mut tokens).await?;
    if !may_adopt(vault_id.as_deref(), &packs) {
        return Err(Error::VaultNotInAccount);
    }
    // Key, tokens and flag under the workspace lock, as one step: a switch
    // cannot land between taking this workspace's key and sealing the account
    // under it (see `commands::workspace::guard_sync_idle`).
    let run = {
        let _paths = state.workspace_lock.lock();
        // Still the workspace that asked? The tokens belonged to a connect the
        // user walked away from, so they go: a retry from the other workspace
        // would only seal them under the wrong key again. A session that merely
        // locked during the round trip is not a switch, and keeps them for a
        // retry as before (`Error::Locked` from the read).
        if !still_the_same_workspace(&state, &workspace, vault_id.as_deref())? {
            super::setup::take_pending_attempt(&state, attempt);
            return Err(Error::Other(format!(
                "the lockbox changed while {} was answering; connect again from the lockbox you want to sync",
                tokens.provider.subject()
            )));
        }
        let (cryptor, marker_key) = {
            let session = state.session.lock();
            let key = session.key()?;
            (key.cryptor(), key.delete_marker_key())
        };
        // Still the exact consent result we probed? A cancel or another connect
        // advances the attempt before it touches this lock. Holding the pending
        // guard through the local write keeps a newer report from being
        // mistaken for this account, while the post-write generation check
        // catches a cancel that arrived during the write itself.
        let mut pending = state.pending_account.lock();
        let Some(current) = pending.as_mut() else {
            return Err(Error::AccountNotConnected);
        };
        if current.attempt != attempt || super::setup::current_attempt(&state) != attempt {
            return Err(Error::AccountNotConnected);
        }
        // Keep a refresh-token rotation for a retry if the file write fails.
        current.tokens = tokens.clone();
        sync::persist_tokens(&app, &cryptor, &tokens)?;

        // Claim the first run before clearing the pending status, so a workspace
        // switch cannot land between those two busy flags. The claim is only
        // started after the connection transition below has won.
        let claim = claim_run(&state.syncing);

        // This compare-and-swap is the connection's commit point. A cancel or a
        // replacement advances the same generation before waiting for the
        // pending-token guard, so it either wins here and makes us roll the file
        // back, or arrives after this attempt is already connected. There is no
        // unowned interval between clearing `pending` and calling `connected`.
        if !super::setup::complete_attempt(&state, attempt) {
            sync::disconnect(&app)?;
            if pending
                .as_ref()
                .is_some_and(|pending| pending.attempt == attempt)
            {
                *pending = None;
            }
            return Err(Error::AccountNotConnected);
        }

        // Announce the committed connection while both the workspace and its run
        // claim are still pinned. Only then retire the pending credentials.
        connected(&app);
        *pending = None;
        claim.map(|claim| (claim, cryptor, marker_key))
    };

    if let Some((claim, cryptor, marker_key)) = run {
        spawn_run(&app, claim, cryptor, marker_key);
    }
    Ok(())
}

/// Whether the open vault, with `vault_id` if it has one, may take an account
/// holding `packs`: yes for an empty account, and for one that already holds
/// this very vault; no when the account holds only other vaults. A vault with
/// no id yet can only ever be an empty account's first.
fn may_adopt(vault_id: Option<&str>, packs: &[PackInfo]) -> bool {
    packs.is_empty() || vault_id.is_some_and(|id| packs.iter().any(|pack| pack.vault_id == id))
}

/// Is `workspace`, holding the vault with `vault_id`, still the one that is
/// open? The caller holds `workspace_lock`, so what this reads is what the
/// write that follows will address.
///
/// Both halves are checked: the same workspace re-unlocked is fine, a different
/// workspace is not, and neither is a different vault behind the same paths — a
/// restore over the workspace would be one. A locked session is neither answer
/// and is reported as such (`Error::Locked`), since the caller treats it
/// differently from a switch.
fn still_the_same_workspace(
    state: &AppState,
    workspace: &str,
    vault_id: Option<&str>,
) -> Result<bool> {
    if *state.active_workspace.lock() != workspace {
        return Ok(false);
    }
    Ok(open_vault_id(state)?.as_deref() == vault_id)
}

/// The open vault's id, under the session lock alone: it is a read off `meta`.
fn open_vault_id(state: &AppState) -> Result<Option<String>> {
    let session = state.session.lock();
    let store = session.store()?;
    crate::store::identity::vault_id(store).map_err(crate::session::store_err)
}

/// Disconnect the sync provider for the workspace that is open: its token file
/// is deleted, and nothing on this device can reconnect without fresh consent.
///
/// Local only, on purpose. Google's revocation endpoint retires the whole grant
/// for an account and OAuth client — every token this app ever got for that
/// account, in every workspace and on every device — so it is not a thing one
/// workspace can do on its own behalf, and this install cannot tell which
/// other workspaces (or other devices) share the account: their token files
/// are sealed under keys it does not hold. Signing this app out of Google is a
/// separate, explicitly global action, and one the UI does not offer yet.
#[tauri::command]
pub fn sync_disconnect(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    // Only an unlocked vault can be disconnected: the token file is its own,
    // and the paths below resolve to the workspace that is open.
    state.session.lock().cryptor()?;
    refuse_org_lockbox(&app)?;
    // `?`, and before anything below it: if the delete failed the token file —
    // and the usable refresh token in it — is still on disk, so the vault is
    // still connected. Flipping the session flag or clearing the run state here
    // would show the user a disconnected account over a live credential. A
    // token refresh awaiting Google meanwhile finds the connection generation
    // changed and skips its write-back (see `AppState::sync_generation`).
    sync::disconnect(&app)?;
    state.session.lock().sync_configured = false;
    // The timestamp goes with the connection: the next one is a new pairing,
    // and "synced 3m ago" from a previous one would be a lie about it.
    update(&app, |run| {
        run.pending = false;
        run.error = None;
        run.last_synced_at = None;
        run.seen = None;
    });
    Ok(())
}

/// Start a sync. Returns as soon as the run is scheduled; `sync:status`
/// reports the rest.
#[tauri::command]
pub fn sync_now(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    request_run_if_ready(&app, &state);
    #[cfg(desktop)]
    crate::nearby::request_run(&app);
    Ok(())
}

/// Look whether the account moved, and run only if it did: the check the
/// frontend makes while a lockbox is open — on a timer, and when the window
/// comes back — so another device's push arrives without a write here to
/// carry it.
///
/// The look is the provider's revision of this lockbox's pack, one `stat` and
/// nothing downloaded, against the one the last run here left it at
/// ([`SyncRun::seen`]). A whole run follows when the two differ, when
/// the look itself fails (so the failure is reported as a run's), and without
/// a look at all when a run is owed anyway: the last one failed, or a write
/// asked for one that has not started. Like [`sync_now`], nothing on a locked
/// or unconnected lockbox, and it returns once the look is scheduled.
///
/// Under the run claim, taken as [`launch`] takes it: no run reads the
/// account beside the look, and a switch cannot move the token file from
/// under it. A run already in flight is a fresher look than this one, so the
/// check leaves it at that.
#[tauri::command]
pub fn sync_check(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    let paths = state.workspace_lock.lock();
    {
        let session = state.session.lock();
        if !(session.is_unlocked() && session.sync_configured) {
            return Ok(());
        }
    }
    let owed = rerun_requested(&state);
    let vault_id = open_vault_id(&state).ok().flatten();
    let Some((seen, vault_id)) = state.sync_run(|run| look_for(run, owed, vault_id)) else {
        drop(paths);
        start_run(&app);
        return Ok(());
    };
    let Some(claim) = claim_run(&state.syncing) else {
        return Ok(());
    };
    let Some((cryptor, _)) = session_keys(&state) else {
        return Ok(());
    };
    drop(paths);

    let app = app.clone();
    super::detached(move || {
        let moved = sync::pack_moved(&app, cryptor, vault_id, &seen);
        drop(claim);
        match moved {
            // A write that asked while the look held the claim is answered
            // here, as a run's own release answers it.
            Ok(false) => {
                if rerun_requested(&app.state::<AppState>()) {
                    launch(&app);
                }
            }
            Ok(true) | Err(_) => start_run(&app),
        }
    });
    Ok(())
}

/// What a check compares the account's revision with, and the pack it asks
/// about — or `None` when a whole run is owed without one: the last run
/// failed or there has been none (nothing seen), a write is waiting for one
/// (`owed`), or the lockbox has no pack of its own yet (no `vault_id`).
fn look_for(run: &SyncRun, owed: bool, vault_id: Option<String>) -> Option<(String, String)> {
    if run.error.is_some() || owed {
        return None;
    }
    let seen = run.seen.as_ref()?.revision().to_string();
    Some((seen, vault_id?))
}

/// Keep syncing a vault the account says was deleted on another device: take
/// the deletion marker out of the account and start a run, which syncs with the
/// pack if it is still there and uploads this copy if it is not.
///
/// The user's answer to `VaultDeletedRemotely`, offered beside "delete it here
/// too". The marker may be a real delete or a planted one; either way the copy
/// here is intact, and putting it back is never the destructive choice. Under
/// the run's own claim, taken under the workspace lock as [`launch`] takes it,
/// so no run reads the account while the marker is going and a switch cannot
/// move the token file from under it.
#[tauri::command]
pub async fn sync_reupload(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    let (claim, cryptor, vault_id) = {
        let _paths = state.workspace_lock.lock();
        let claim = claim_or_busy(&state)?;
        let session = state.session.lock();
        if !session.sync_configured {
            return Err(Error::SyncNotConfigured);
        }
        let cryptor = session.cryptor()?;
        let vault_id = crate::store::identity::vault_id(session.store()?)
            .map_err(crate::session::store_err)?;
        (claim, cryptor, vault_id)
    };
    if let Some(vault_id) = vault_id {
        let auth = sync::Auth::Sealed {
            app: app.clone(),
            cryptor,
        };
        super::blocking(move || {
            tauri::async_runtime::block_on(sync::clear_delete_marker(
                &sync::store_for(auth),
                &vault_id,
            ))
        })
        .await?;
    }
    drop(claim);
    start_run(&app);
    Ok(())
}

/// How long a password change waits for a run already in flight before it
/// goes ahead without its own. A run's network stalls are bounded by the
/// client's own deadlines, so this is only ever reached by a run that is
/// making slow progress — and the retired key covers whatever it misses.
const PRE_REKEY_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// One run to completion before a master-password change, holding the run
/// claim for the caller to keep across the change: the claim is the lock, so a
/// run in flight is waited for rather than raced. A vault that does not sync
/// takes the claim and runs nothing. `None` when the wait ran out; the change
/// goes ahead regardless.
///
/// A failed run (offline, say) is reported on `sync:status` like any other
/// and does not stop the change: a pack another device pushes under the old
/// password afterwards still opens here, with the key the change retires.
pub(super) async fn sync_before_rekey(app: &AppHandle) -> Option<RunClaim> {
    let app = app.clone();
    super::blocking(move || {
        let state = app.state::<AppState>();
        let Some(claim) = wait_for_claim(&state) else {
            log::warn!("a sync run is still in flight; changing the password without one");
            return Ok(None);
        };
        let configured = state.session.lock().sync_configured;
        if configured {
            if let Some((cryptor, marker_key)) = session_keys(&state) {
                started(&app);
                report(&app, run_following_rotation(&app, cryptor, marker_key));
            }
        }
        Ok(Some(claim))
    })
    .await
    .ok()
    .flatten()
}

/// [`sync_before_rekey`], refusing with `PasswordChangedRemotely` when the
/// account is on a key this device has yet to follow: a key made past it would
/// stand beside the account's for one of the two to lose.
pub(super) async fn sync_before_new_key(app: &AppHandle, state: &AppState) -> Result<()> {
    let claim = sync_before_rekey(app).await;
    let behind = state.sync_run(|run| account_is_ahead(run.error.as_ref().map(|e| e.kind)));
    drop(claim);
    if behind {
        return Err(Error::PasswordChangedRemotely);
    }
    Ok(())
}

fn account_is_ahead(failed_with: Option<&str>) -> bool {
    failed_with == Some(Error::PasswordChangedRemotely.kind())
}

/// The run claim, waiting up to [`PRE_REKEY_WAIT`] for a run in flight to
/// release it: for the flows that re-key the open vault and must not have a
/// run beside them. Blocking — it sleeps between tries — so only ever called
/// on the blocking pool. `None` when the wait ran out.
pub(super) fn wait_for_claim(state: &AppState) -> Option<RunClaim> {
    wait_for_claim_within(state, PRE_REKEY_WAIT)
}

fn wait_for_claim_within(state: &AppState, wait: std::time::Duration) -> Option<RunClaim> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        if let Some(claim) = claim_whole(state) {
            return Some(claim);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Re-seal the account copy of lockbox `id` — in `dir`, not the open one —
/// under the key `material` it was just re-keyed to (`sync::run_workspace`).
/// A lockbox that does not sync has nothing to do.
///
/// Best effort, after a re-key that is already on disk: a run that fails here
/// (offline, the account unreachable) is logged and nothing else, since the
/// re-key keeps the epoch it left in the lockbox's retired list and its next
/// run merges and re-seals the account copy with it. The caller holds the run
/// claim.
pub(super) async fn sync_rekeyed(
    app: &AppHandle,
    dir: &std::path::Path,
    id: &str,
    material: &[u8],
) {
    if crate::storage::token_file_in(dir).is_none() {
        return;
    }
    let key =
        crate::crypto::VaultKey::from_material(zeroize::Zeroizing::new(material.to_vec()), true);
    let (app, dir, id) = (app.clone(), dir.to_path_buf(), id.to_string());
    let ran = super::blocking(move || {
        let outcome = sync::run_workspace(&app, &dir, &id, key);
        Ok((id, outcome))
    })
    .await;
    match ran {
        Ok((id, Ok(outcome))) => log::info!(
            "lockbox {id} synced after its re-key (pushed: {}, re-sealed: {})",
            outcome.pushed,
            outcome.rekeyed_remote
        ),
        Ok((id, Err(e))) => log::warn!("lockbox {id} did not sync after its re-key: {e}"),
        Err(e) => log::warn!("a lockbox did not sync after its re-key: {e}"),
    }
}

/// Ask for a run after a local change, on a vault that can serve one.
///
/// A locked or unconnected vault is a silent no-op rather than an error. This
/// is a routine call, not a user action: the debounced auto-sync fires on a
/// timer and can easily land just after an auto-lock, or on a vault that was
/// never connected — neither is a sync failure to put in front of the user.
pub(crate) fn request_run_if_ready(app: &AppHandle, state: &AppState) {
    let ready = {
        let session = state.session.lock();
        session.is_unlocked() && session.sync_configured
    };
    if ready {
        start_run(app);
    }
}

// --- the mobile consent flow ---
//
// A consent flow is a value with a lifecycle, not a flag. It is created by
// `start_consent`, identified by its `state` nonce, and ends in exactly one of
// four ways — the redirect it was waiting for (`on_redirect`), Google's refusal
// (also `on_redirect`), the user coming back without one (`on_resume`), or old
// age (`CONSENT_TTL`). Each end is announced to the frontend, so a `pending`
// status is always followed by one that is not.

/// How long a consent request stays redeemable. Google's own codes die well
/// inside this; it exists so a flow the OS never told us about (the app was
/// killed in the background, say) cannot be finished by a redirect from a
/// previous life.
#[cfg(mobile)]
const CONSENT_TTL: Duration = Duration::from_secs(10 * 60);

/// How long after the app comes back to the foreground a redirect may still
/// arrive for a pending flow before it is written off as abandoned. Both
/// platforms deliver the URL around the same activation, not seconds later
/// (Android hands the activity the intent before its window has focus again),
/// so this is generous.
#[cfg(mobile)]
const RESUME_GRACE: Duration = Duration::from_secs(3);

/// Open the consent page and remember what the redirect will need.
///
/// The record is stored *after* the page is opened, which cannot race: iOS
/// delivers the redirect on a later turn of the same (main) run loop, and
/// Android as a new intent once the browser has had the screen, so this call
/// has long returned by then. A flow already pending is simply replaced — its
/// nonce dies with it, so its redirect, if one ever comes, is foreign.
///
/// Crate-visible: every connect on mobile — onboarding's, Settings ›
/// Workspaces' and [`sync_connect`]'s — reaches it through
/// `commands::setup::connect_pending`, so none of them forks the bookkeeping.
///
/// No key is taken here, and so no workspace lock: the tokens the redirect
/// brings back are probed and left pending, and only [`sync_adopt_pending`]
/// seals them under a vault — under the lock, when that happens.
#[cfg(mobile)]
pub(crate) fn start_consent(
    app: &AppHandle,
    state: &AppState,
    purpose: AuthPurpose,
    provider: sync::Provider,
) -> Result<()> {
    // One consent at a time, and checked before the browser is opened for a
    // second. Replacing the pending flow would orphan it: its redirect could
    // never be matched again, and its screen would say "waiting" for good. A
    // flow the user walked away from does not block for long — `on_resume`
    // writes it off once the redirect has had its chance to arrive.
    if let Some(pending) = state.pending_auth.lock().as_ref() {
        return Err(Error::Other(format!(
            "another {} sign-in is still waiting for its answer; finish or cancel it first",
            pending.provider.account_name()
        )));
    }
    let started = sync::begin(app, provider)?;
    *state.pending_auth.lock() = Some(crate::state::PendingAuth {
        verifier: started.verifier,
        state: started.state,
        purpose,
        provider,
        started: std::time::Instant::now(),
    });
    // Every connect announces itself on the `setup:account:*` family: it is the
    // probe's answer the frontend waits for, whichever screen asked.
    events::setup_account_pending(app);
    Ok(())
}

/// The OS reopened the app with a URL. If it is the provider's answer to the
/// consent flow we have pending, finish it; if it is that provider's "the user
/// cancelled" landing (Dropbox's `db-<APP_KEY>://2/cancel`), end it as denied;
/// anything else is not ours and leaves the pending flow exactly as it was.
///
/// Registered in `lib.rs`'s `setup`. Returns immediately — the token exchange
/// is a network round trip and must not run on the URL-open callback.
#[cfg(mobile)]
pub fn on_redirect(app: &AppHandle, url: &url::Url) {
    let state = app.state::<AppState>();
    let mut slot = state.pending_auth.lock();
    let Some(pending) = slot.as_ref() else {
        return;
    };
    // Whose redirect to look for is the pending flow's to say. Matching reads
    // this build's configuration only — no I/O under the lock.
    let provider = pending.provider;
    if sync::cancel_matches(app, provider, url) {
        // A cancel that names a request names ours, or it is someone else's.
        // One that names none is taken at its word: the worst a stray one can
        // do is end a sign-in the user then starts again.
        let echoed = url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned());
        if echoed.is_some_and(|s| s != pending.state) {
            log::warn!("ignoring a cancel that does not answer the pending sign-in");
            return;
        }
        slot.take();
        drop(slot);
        fail(
            app,
            format!("{} sign-in was cancelled", provider.account_name()),
        );
        return;
    }
    if !sync::redirect_matches(app, provider, url) {
        return;
    }
    // Judge the URL against the pending request *before* consuming it, so a URL
    // that is not the answer costs the real answer nothing.
    let code = match sync::parse_redirect(url, &pending.state) {
        sync::Redirect::Foreign => {
            log::warn!("ignoring a redirect that does not answer the pending sign-in");
            return;
        }
        sync::Redirect::Denied(why) => {
            slot.take();
            drop(slot);
            fail(app, why);
            return;
        }
        sync::Redirect::Code(code) => code,
    };
    let pending = slot.take().expect("checked above");
    drop(slot);
    if pending.started.elapsed() > CONSENT_TTL {
        fail(
            app,
            format!(
                "{} sign-in took too long; try again",
                pending.provider.account_name()
            ),
        );
        return;
    }

    // Redeem the code, probe the account and leave the tokens pending — the
    // one thing every purpose does with a redirect (see `AuthPurpose`).
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        crate::commands::setup::on_consent(&app, pending.provider, &code, &pending.verifier).await;
    });
}

/// The window is back in front. If a consent flow is still pending once the
/// redirect has had its chance to arrive, the user came back without finishing
/// it — close the flow out, so the frontend is not left waiting on an answer
/// that is never coming.
///
/// Called from the window event hook (`window.rs`) when the window has focus
/// again: iOS scene activation, Android's `onWindowFocusChanged`. Android
/// also reports focus coming back from a system dialog or the notification
/// shade, which costs nothing: with no flow pending this returns at once.
#[cfg(mobile)]
pub fn on_resume(app: &AppHandle) {
    // Only ever abandon the flow that was pending *at resume*: if the user
    // starts a fresh one inside the grace period, its nonce differs and it is
    // left alone.
    let Some(nonce) = app
        .state::<AppState>()
        .pending_auth
        .lock()
        .as_ref()
        .map(|p| p.state.clone())
    else {
        return;
    };
    // The process's one re-armable timer for this, not a thread that sleeps:
    // every activation would otherwise park an OS thread for the grace period,
    // and a user flicking between apps produces a run of them. Re-arming is
    // also the behaviour we want — the latest resume is the one whose grace
    // period counts.
    let handle = app.clone();
    app.state::<AppState>()
        .consent_grace
        .arm(RESUME_GRACE, move || {
            let abandoned = {
                let state = handle.state::<AppState>();
                let mut slot = state.pending_auth.lock();
                match slot.as_ref() {
                    Some(p) if p.state == nonce => slot.take(),
                    _ => None,
                }
            };
            if let Some(abandoned) = abandoned {
                fail(
                    &handle,
                    format!(
                        "{} sign-in was cancelled",
                        abandoned.provider.account_name()
                    ),
                );
            }
        });
}

/// The consent flow ended without a connection. One place, so every ending
/// reports the same way — on the `setup:account:*` family every keyless connect
/// is started under.
#[cfg(mobile)]
fn fail(app: &AppHandle, why: String) {
    log::warn!("account setup failed: {why}");
    events::setup_account_error(app, &why);
}

// --- status ------------------------------------------------------------------

/// Change the run state and tell the frontend the whole of it. Through
/// `SyncRun::transition`, so the snapshot's sequence advances with the change
/// and a probe that read the state just before it is recognisably older.
fn update(app: &AppHandle, change: impl FnOnce(&mut SyncRun)) {
    app.state::<AppState>()
        .sync_run(|run| run.transition(change));
    events::sync_status(app, status(app));
}

/// A connect could not start, or the account could not be adopted: said as
/// status, so the row shows it next to the button that asked.
fn failed(app: &AppHandle, error: &Error) {
    log::warn!("sync connect failed: {error}");
    let failure = SyncFailure::from(error);
    update(app, |run| {
        run.pending = false;
        run.error = Some(failure);
    });
}

/// Mark the session connected and say so. The flag is session-only — what
/// actually makes a vault "configured" is the token file `write_tokens` just
/// wrote, which is what a later unlock reads.
fn connected(app: &AppHandle) {
    let state = app.state::<AppState>();
    let mut session = state.session.lock();
    // A vault that locked behind the browser has no session to flag; the tokens
    // are on disk, so the next unlock picks the connection up anyway.
    if session.is_unlocked() {
        session.sync_configured = true;
    }
    drop(session);
    update(app, |run| {
        run.pending = false;
        run.error = None;
        run.seen = None;
    });
}

/// A run is in flight. A retry after a failure reads as "syncing" rather than
/// staying red until it lands.
fn started(app: &AppHandle) {
    update(app, |run| {
        run.in_progress = true;
        run.error = None;
    });
}

/// A run ended — see [`SyncRun::finish`] for what that leaves standing.
fn finished(app: &AppHandle, error: Option<&Error>) {
    if let Some(why) = error {
        log::warn!("sync failed: {why}");
    }
    let failure = error.map(SyncFailure::from);
    update(app, |run| run.finish(failure));
}

/// The whole of sync as the frontend should see it right now.
pub(crate) fn status(app: &AppHandle) -> SyncStatus {
    let state = app.state::<AppState>();
    // The session flag only exists after an unlock; while locked, answer from
    // the persisted (non-secret) settings so e.g. the lock screen can say
    // where the vault lives.
    let session = state.session.lock();
    let configured = if session.is_unlocked() {
        session.sync_configured
    } else {
        crate::storage::sync_configured(app)
    };
    let cryptor = session.cryptor().ok();
    drop(session);
    // Which provider is the token file's name to say, locked or not; nothing
    // to say for a vault that is not connected.
    let provider = configured
        .then(|| crate::storage::sync_provider(app))
        .flatten();
    let mut status = state.sync_run(|run| run.status(configured, provider));
    // The account's own name is sealed in the token file, so it is said only
    // while the key to read it is open, and only where it is one the user
    // chose (a folder's path, a WebDAV folder's URL and user name).
    if provider.is_some_and(sync::Provider::names_its_account) {
        status.account = cryptor
            .and_then(|cryptor| sync::account::read_tokens(app, &cryptor))
            .and_then(|tokens| tokens.account_label());
    }
    status
}

/// The active workspace changed: say what sync looks like for the new one.
///
/// A transition rather than a bare emit, and that is the point: the snapshot the
/// frontend is holding describes the workspace that just locked, which may have
/// been through more transitions than the one being switched to has. Going
/// through `update` gives this one the later sequence, so it is taken rather
/// than discarded as stale (see `SYNC_SEQ`). The re-probe that `vault:locked`
/// triggers then answers with the same snapshot.
pub(crate) fn switched(app: &AppHandle) {
    update(app, |_| {});
}

// --- runs ----------------------------------------------------------------------

/// Start one run against this vault's own pack, from the live session, unless
/// one is already in flight — in which case nothing is started.
///
/// **Every** run in the process starts here, whatever asked for it — the
/// debounced auto-sync, `sync_now`, the run behind a fresh connect — because
/// the claim below is the only thing keeping two of them apart, and they must
/// be kept apart: two runs racing resolve the vault id independently, so they
/// can settle on different ids and publish a pack each, leaving one vault
/// spread across two files in the account.
///
/// A run turned away here is not lost: a sync is full-state, but the run
/// underway may already have packed before the write that asked, so the
/// request is kept as a rerun flag and honoured once that run ends
/// ([`spawn_run`]). Two runs at most per burst of writes, and nothing waits
/// for the next unlock.
///
/// The run goes to the blocking pool rather than `async_runtime::spawn`. The
/// Drive calls are driven with `block_on`, which is only legal off the async
/// runtime's own worker threads — a blocking-pool thread is not one of them —
/// and it also guarantees that no amount of network latency can reach the
/// command or main thread.
fn start_run(app: &AppHandle) {
    // The request goes up before the claim is tried, so a run releasing at
    // this very instant cannot miss it: it checks after its release, and this
    // caller raised before its attempt (see `AppState::sync_rerun`).
    request_run(&app.state::<AppState>());
    launch(app);
}

/// Claim the run and start it, or do nothing if one is in flight.
///
/// The request flag is lowered on a won claim — the run starting here packs
/// after every write that has asked so far — and left standing on a lost one,
/// for the holder to honour on its way out. This is also the rerun's entry
/// point, and the reason it is separate from [`start_run`]: a rerun that finds
/// the slot taken by a run that began after the release has nothing to add,
/// since that run also packs after the write, so it must not raise the request
/// again and buy a third run.
fn launch(app: &AppHandle) {
    let state = app.state::<AppState>();
    // Claim and key under the workspace lock, so a switch cannot land between
    // them: the run either starts against the paths it was keyed for, or finds
    // them already moved and does not start at all.
    let paths = state.workspace_lock.lock();
    let Some(claim) = claim_and_settle(&state) else {
        return;
    };

    // Cloned before the thread starts, so the run owns its credentials even if
    // the session auto-locks a moment later. Everything else it needs is taken
    // from the session per step, and a locked session simply ends the run.
    // Dropping `claim` on the way out is what releases it: a vault that locked
    // under a scheduled run must not leave sync wedged for the process. The
    // request stays lowered: with no key there is nothing to publish with, and
    // the next unlock of this vault runs a sync of its own.
    let Some((cryptor, marker_key)) = session_keys(&state) else {
        return;
    };
    drop(paths);

    spawn_run(app, claim, cryptor, marker_key);
}

/// [`sync::run`], and — when the open lockbox is an org lockbox and the run
/// found the account's pack under a later key epoch than the sidecar's,
/// which is its server having rotated the master — the key fetched from the
/// server again, the lockbox re-keyed onto it as a password change would be
/// (`commands::org`), and the run once more on the new key. Any other
/// epoch mismatch, or a rotation that cannot be followed, is the run's own
/// error. Blocking, on the run's thread, with its claim held.
fn run_following_rotation(
    app: &AppHandle,
    cryptor: Cryptor,
    marker_key: sync::MarkerKey,
) -> Result<(SyncOutcome, Option<SeenPack>)> {
    let seen = app.state::<AppState>().sync_run(|run| run.seen.clone());
    let outcome = sync::run(app, cryptor, marker_key, seen);
    if !matches!(outcome, Err(Error::PasswordChangedRemotely))
        || sync::sealed_provider(app) != sync::Provider::RowelServer
    {
        return outcome;
    }
    super::org::rotate_open_lockbox(app)?;
    let state = app.state::<AppState>();
    let Some((cryptor, marker_key)) = session_keys(&state) else {
        return Err(Error::Locked);
    };
    sync::run(app, cryptor, marker_key, None)
}

fn spawn_run(app: &AppHandle, claim: RunClaim, cryptor: Cryptor, marker_key: sync::MarkerKey) {
    let app = app.clone();
    // The open lockbox's own run: it opens no other lockbox, so a fill reads
    // those beside it rather than waiting it out.
    claim.keep_to_open_lockbox();
    super::detached(move || {
        started(&app);
        report(&app, run_following_rotation(&app, cryptor, marker_key));
        // Release first, then look: a request that found the claim held raised
        // the flag before it looked, so whichever order the two land in, one of
        // them sees the other (see `AppState::sync_rerun`). `launch` rather
        // than `start_run`: the rerun answers a request, it does not make one.
        // The request is read, not lowered: `launch` lowers it when it wins
        // the claim, and when the slot has gone to a holder that serves no
        // request (a nearby run, `claim_or_busy`) it stays raised for that
        // holder's release to find.
        drop(claim);
        if rerun_requested(&app.state::<AppState>()) {
            launch(&app);
        }
    });
}

/// Ask for a run. Recorded before any claim is tried, so the run that holds
/// the claim — if one does — finds the request when it ends.
fn request_run(state: &AppState) {
    state.sync_rerun.store(true, Ordering::SeqCst);
}

/// Claim the run, lowering the request it is about to serve; `None` leaves any
/// request standing for the holder.
fn claim_and_settle(state: &AppState) -> Option<RunClaim> {
    let claim = claim_run(&state.syncing)?;
    state.sync_rerun.store(false, Ordering::SeqCst);
    Some(claim)
}

/// Whether a run was asked for while one was in flight. Winning the claim is
/// what lowers the request ([`claim_and_settle`]), not asking.
fn rerun_requested(state: &AppState) -> bool {
    state.sync_rerun.load(Ordering::SeqCst)
}

// What a run needs from the key: the cryptor its token file is sealed under,
// and the subkey a deletion marker has to open under.
fn session_keys(state: &State<'_, AppState>) -> Option<(Cryptor, sync::MarkerKey)> {
    let session = state.session.lock();
    let key = session.key().ok()?;
    Some((key.cryptor(), key.delete_marker_key()))
}

// Announce the result, and — when the entry list may have changed — hand the
// frontend the refreshed list. Emitting the metas rather than a bare "reload"
// signal keeps the store's update in one round trip and one render.
fn report(app: &AppHandle, result: Result<(SyncOutcome, Option<SeenPack>)>) {
    match result {
        Ok((outcome, seen)) => {
            if outcome.merged > 0 {
                announce_merged(app);
            }
            if outcome.recovered {
                events::recovery_changed(app);
            }
            #[cfg(desktop)]
            if outcome.merged > 0 || outcome.renamed || outcome.recovered {
                crate::nearby::request_run(app);
            }
            update(app, |run| {
                run.finish(None);
                run.seen = seen;
            });
        }
        Err(e) => finished(app, Some(&e)),
    }
}

/// A run merged rows into the open lockbox, from the account or from a
/// nearby device: the refreshed list for the page, and iOS's logins.
pub(crate) fn announce_merged(app: &AppHandle) {
    events::vault_merged(app, entry_metas(app));
    crate::credential_identities::publish(app);
}

// The current entry list, or an empty one if the vault locked in the meantime.
fn entry_metas(app: &AppHandle) -> Vec<EntryMetaDto> {
    let state = app.state::<AppState>();
    let session = state.session.lock();
    session
        .store()
        .and_then(list_metas)
        .unwrap_or_else(|_| Vec::new())
}

/// The process's one sync run, held for as long as this guard lives.
///
/// Owns its share of the flag rather than borrowing the state, so the claim can
/// be taken on the thread that decides to run — under `workspace_lock`, before
/// anything else can be told a run is under way — and then moved onto the thread
/// that does the running.
pub(crate) struct RunClaim(Arc<AtomicU8>);

/// The run claim's flag: nobody holds it, a holder that may open any
/// lockbox's database, or the open lockbox's own run, which opens no other
/// ([`RunClaim::keep_to_open_lockbox`]).
const FREE: u8 = 0;
const HELD: u8 = 1;
const HELD_BY_OPEN_RUN: u8 = 2;

impl RunClaim {
    /// Say that this holder is the open lockbox's own run, and opens no other
    /// lockbox for as long as it holds the claim ([`read_beside`]).
    fn keep_to_open_lockbox(&self) {
        self.0.store(HELD_BY_OPEN_RUN, Ordering::SeqCst);
    }
}

/// Claim the run, or `None` if one is already in flight.
fn claim_run(syncing: &Arc<AtomicU8>) -> Option<RunClaim> {
    syncing
        .compare_exchange(FREE, HELD, Ordering::SeqCst, Ordering::SeqCst)
        .ok()
        .map(|_| RunClaim(Arc::clone(syncing)))
}

/// [`claim_run`], for a holder that may open a lockbox beside the session or
/// take one's files from under a reader — every holder but the open lockbox's
/// own run. `None` while a fill is reading those lockboxes too
/// ([`read_beside`]): the claim is raised before the readers are counted, and
/// a reader counts itself before it looks at the claim, so one of the two
/// always sees the other.
fn claim_whole(state: &AppState) -> Option<RunClaim> {
    let claim = claim_run(&state.syncing)?;
    (state.beside_reads.load(Ordering::SeqCst) == 0).then_some(claim)
}

/// The same claim, for a flow that is not a run but must not have one beside it
/// — the "delete everywhere" whose Drive work a run could otherwise look into
/// mid-flight (`commands::workspace::workspace_delete`). Refusing with
/// `SyncBusy` is what `commands::workspace::guard_sync_idle` answers when it
/// finds the flag raised, so the two agree on what a busy sync means.
///
/// Taken rather than merely checked, and held by the caller for its whole
/// length. Any rerun request raised meanwhile is left standing (unlike
/// [`claim_and_settle`]): this holder is not a run and serves nobody's request.
pub(crate) fn claim_or_busy(state: &AppState) -> Result<RunClaim> {
    claim_whole(state).ok_or(Error::SyncBusy)
}

/// Whether the run claim is held: a run is in flight, or a lockbox's database
/// is open beside the session ([`AsideClaim`]). What a switch is refused on
/// (`commands::workspace`), and what iOS's background parking waits out
/// (`crate::background`): either way a database is open that the session
/// does not hold.
pub(crate) fn claim_held(state: &AppState) -> bool {
    state.syncing.load(Ordering::SeqCst) != FREE
}

/// The run claim, held by something that is not a run and opens a lockbox's
/// database beside the session: a nearby step, a read of another lockbox.
/// Its release answers a cloud run asked for meanwhile (`AppState::sync_rerun`),
/// which takes `workspace_lock`: never dropped under it.
pub(crate) struct AsideClaim {
    _held: RunClaim,
    _then: Rerun,
}

struct Rerun(AppHandle);

impl Drop for Rerun {
    fn drop(&mut self) {
        let state = self.0.state::<AppState>();
        if rerun_requested(&state) {
            request_run_if_ready(&self.0, &state);
        }
    }
}

/// [`claim_or_busy`], as an [`AsideClaim`].
#[cfg_attr(not(desktop), allow(dead_code))]
pub(crate) fn claim_aside(app: &AppHandle) -> Result<AsideClaim> {
    let state = app.state::<AppState>();
    Ok(AsideClaim {
        _held: claim_or_busy(&state)?,
        _then: Rerun(app.clone()),
    })
}

/// How long a read or a move between lockboxes waits for a run in flight.
const ASIDE_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

/// An [`AsideClaim`], waiting up to [`ASIDE_WAIT`] for a run in flight to
/// release it; `SyncBusy` when it does not. Blocking, like [`wait_for_claim`].
pub(crate) fn wait_aside(app: &AppHandle) -> Result<AsideClaim> {
    let state = app.state::<AppState>();
    Ok(AsideClaim {
        _held: wait_for_claim_within(&state, ASIDE_WAIT).ok_or(Error::SyncBusy)?,
        _then: Rerun(app.clone()),
    })
}

/// How long a fill waits for a holder that may have another lockbox's
/// database open before it is answered without the lockboxes beside the open
/// one.
#[cfg(desktop)]
const FILL_WAIT: std::time::Duration = std::time::Duration::from_millis(300);

/// A fill's read of the lockboxes beside the session, for as long as this
/// guard lives. It takes nothing from a sync run: the open lockbox's own run
/// goes on beside it, and so does another fill. It only keeps out, and is
/// kept out by, a holder of the run claim that may open those lockboxes or
/// take their files — a move, a nearby step, a password change, a delete
/// ([`claim_whole`]).
#[cfg(desktop)]
pub(crate) struct BesideRead<'a>(&'a std::sync::atomic::AtomicUsize);

#[cfg(desktop)]
impl Drop for BesideRead<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A [`BesideRead`], waiting up to [`FILL_WAIT`] for such a holder to let go;
/// `None` when it does not, and the page is answered from the open lockbox.
/// Blocking, like [`wait_for_claim`].
#[cfg(desktop)]
pub(crate) fn read_beside(state: &AppState) -> Option<BesideRead<'_>> {
    let deadline = std::time::Instant::now() + FILL_WAIT;
    loop {
        state.beside_reads.fetch_add(1, Ordering::SeqCst);
        let read = BesideRead(&state.beside_reads);
        if state.syncing.load(Ordering::SeqCst) != HELD {
            return Some(read);
        }
        drop(read);
        if std::time::Instant::now() >= deadline {
            log::info!("a lockbox beside the open one may be in use; a fill goes without them");
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

// Releases the claim however the run ends, panics included — a wedged flag
// would disable sync for the rest of the process.
impl Drop for RunClaim {
    fn drop(&mut self) {
        self.0.store(FREE, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::PRIMARY_ID;

    #[test]
    fn only_an_account_on_a_later_key_holds_a_new_key_back() {
        assert!(account_is_ahead(Some("passwordChangedRemotely")));
        for kind in [None, Some("vaultUnderRetiredPassword"), Some("network")] {
            assert!(!account_is_ahead(kind), "{kind:?}");
        }
    }

    // A check looks only from a lockbox whose last run here succeeded and
    // left a revision to compare with; anything else is a run it owes.
    #[test]
    fn a_check_looks_only_after_a_run_that_left_a_revision() {
        let id = || Some("a1b2".to_string());
        let mut run = SyncRun::default();
        assert_eq!(look_for(&run, false, id()), None, "never synced");

        run.finish(None);
        run.seen = Some(SeenPack::at("r1"));
        assert_eq!(
            look_for(&run, false, id()),
            Some(("r1".to_string(), "a1b2".to_string()))
        );
        assert_eq!(look_for(&run, true, id()), None, "a write is waiting");
        assert_eq!(look_for(&run, false, None), None, "no pack of its own");

        run.finish(Some(SyncFailure::from(&Error::Other("offline".into()))));
        assert_eq!(look_for(&run, false, id()), None, "the last run failed");
        // Starting the next run clears the error, and that run has to pull.
        assert!(run.seen.is_none(), "nothing is left to skip a pull on");
    }

    // An import and an ordinary sync are not two flows with two flags: they
    // take the same claim, so whichever gets there first is the only one that
    // runs. Two runs at once resolve the vault id independently and can publish
    // a pack each under different ids.
    #[test]
    fn an_import_in_flight_turns_an_ordinary_run_away() {
        let state = AppState::default();

        let import = claim_run(&state.syncing).expect("nothing was running");
        assert!(
            claim_run(&state.syncing).is_none(),
            "a sync cannot start beside the import"
        );

        // However the import ended — returned, errored, or panicked — the next
        // run is free to start.
        drop(import);
        let next = claim_run(&state.syncing).expect("the import released it");
        assert!(claim_run(&state.syncing).is_none(), "and holds it in turn");
        drop(next);
        assert!(claim_run(&state.syncing).is_some());
    }

    // A fill reads the lockboxes beside the open one while the open lockbox's
    // own run is in flight, and beside another fill: neither opens them.
    #[cfg(desktop)]
    #[test]
    fn a_fill_reads_beside_the_open_lockbox_s_own_run() {
        let state = AppState::default();
        let run = claim_run(&state.syncing).expect("nothing was running");
        run.keep_to_open_lockbox();
        let fill = read_beside(&state).expect("the run opens no other lockbox");
        let another = read_beside(&state).expect("nor does another fill");
        assert!(claim_held(&state), "the run still holds the claim");
        drop((fill, another));
        drop(run);
        assert!(!claim_held(&state));
    }

    // A holder that may open another lockbox keeps a fill out: the fill gives
    // up within its moment, and the page is answered from the open lockbox.
    #[cfg(desktop)]
    #[test]
    fn a_fill_gives_up_in_a_moment_while_another_lockbox_may_be_open() {
        let state = AppState::default();
        let held = claim_or_busy(&state).expect("nothing was running");
        let started = std::time::Instant::now();
        assert!(read_beside(&state).is_none());
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        drop(held);
        assert!(read_beside(&state).is_some());
    }

    // And a fill in flight keeps such a holder out, without keeping the claim:
    // the open lockbox's own run still starts beside it, and the holder gets
    // the claim once the fill is done.
    #[cfg(desktop)]
    #[test]
    fn a_fill_in_flight_turns_away_whatever_may_open_another_lockbox() {
        let state = AppState::default();
        let fill = read_beside(&state).expect("nothing was running");
        assert!(matches!(claim_or_busy(&state), Err(Error::SyncBusy)));
        assert!(
            !claim_held(&state),
            "the refused holder left nothing raised"
        );
        let run = claim_and_settle(&state).expect("a run does not wait for a fill");
        drop(run);
        drop(fill);
        assert!(claim_or_busy(&state).is_ok());
    }

    // A write that lands while a run is in flight may have missed that run's
    // pack. Its request is not dropped: it is left for the run to honour on its
    // way out, and honoured exactly once.
    #[test]
    fn a_request_turned_away_is_kept_for_the_run_in_flight() {
        let state = AppState::default();

        // What `start_run` does: ask, then try.
        request_run(&state);
        let running = claim_and_settle(&state).expect("nothing was running");
        assert!(
            !rerun_requested(&state),
            "a run that won the claim owes nothing"
        );

        request_run(&state);
        assert!(claim_and_settle(&state).is_none(), "the claim is held");
        // Two writes during one run are one rerun, not two.
        request_run(&state);
        assert!(claim_and_settle(&state).is_none());

        drop(running);
        assert!(
            rerun_requested(&state),
            "the run in flight was asked to go again"
        );
        let _rerun = claim_and_settle(&state).expect("the claim was released");
        assert!(!rerun_requested(&state), "and only once");
    }

    // The rerun itself is an ordinary claim: it clears the request it answers,
    // so a burst of writes ends in a bounded number of runs.
    #[test]
    fn the_rerun_clears_the_request_it_answers() {
        let state = AppState::default();

        request_run(&state);
        let running = claim_and_settle(&state).unwrap();
        request_run(&state);
        assert!(claim_and_settle(&state).is_none());
        drop(running);

        assert!(rerun_requested(&state));
        let rerun = claim_and_settle(&state).expect("the claim was released");
        drop(rerun);
        assert!(!rerun_requested(&state), "nothing asked during the rerun");
    }

    // Between a run's release and its rerun's claim, another caller may take
    // the slot. That run began after the release, so after the write the rerun
    // was answering: the rerun has nothing to add and must not ask again, or
    // the newcomer would owe a third run for nothing.
    #[test]
    fn a_rerun_that_finds_the_slot_taken_does_not_ask_again() {
        let state = AppState::default();

        request_run(&state);
        let running = claim_and_settle(&state).unwrap();
        request_run(&state);
        assert!(claim_and_settle(&state).is_none());
        drop(running);
        assert!(rerun_requested(&state));

        // A concurrent `start_run` wins the released slot first…
        request_run(&state);
        let newcomer = claim_and_settle(&state).expect("the slot was free");
        // …and the rerun, which is a `launch`, only tries the claim.
        assert!(claim_and_settle(&state).is_none());

        drop(newcomer);
        assert!(!rerun_requested(&state), "the newcomer owes no third run");
    }

    fn pack(vault_id: &str) -> PackInfo {
        PackInfo {
            id: format!("drive-file-{vault_id}"),
            name: format!("{vault_id}.rowel"),
            vault_id: vault_id.into(),
            size: 0,
            modified_time: String::new(),
            provider: sync::Provider::GoogleDrive,
        }
    }

    // The account is the source of truth for which vaults exist: this vault
    // joins it only as its first vault or as a device of a vault it already
    // holds — never as a pack beside the others.
    #[test]
    fn an_empty_account_takes_the_vault_as_its_first() {
        assert!(may_adopt(Some("this-vault"), &[]));
        // A vault with no id yet has nothing to match, and still may.
        assert!(may_adopt(None, &[]));
    }

    #[test]
    fn an_account_already_holding_this_vault_takes_it_again() {
        let packs = [pack("another-vault"), pack("this-vault"), pack("a-third")];
        assert!(may_adopt(Some("this-vault"), &packs));
    }

    #[test]
    fn an_account_holding_only_other_vaults_refuses() {
        let packs = [pack("another-vault"), pack("a-third")];
        assert!(!may_adopt(Some("this-vault"), &packs));
        // Nor may an id-less vault be minted beside them.
        assert!(!may_adopt(None, &packs));
    }

    // An unlocked primary holding the vault `vault_id`, or one with no id yet.
    fn open_primary(vault_id: Option<&str>) -> AppState {
        use crate::crypto::VaultKey;
        use crate::store::SqliteStore;

        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "rowel-sync-adopt-{}-{}.db",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let store = SqliteStore::open(&path, &[9u8; 32]).unwrap();
        if let Some(id) = vault_id {
            crate::store::identity::adopt_vault_id(&store, id).unwrap();
        }
        // A key of the right shape; nothing here derives or opens anything with it.
        let key = VaultKey::Argon2 {
            master: zeroize::Zeroizing::new(vec![0u8; 32]),
        };
        let state = AppState::default();
        state.session.lock().set(key, store, false);
        state
    }

    // The round trip to Google is the one gap `guard_sync_idle` does not close:
    // the adoption must find, after it, exactly the workspace and vault it read
    // before it.
    #[test]
    fn the_same_workspace_holding_the_same_vault_is_still_it() {
        let state = open_primary(Some("a1b2"));
        assert!(still_the_same_workspace(&state, PRIMARY_ID, Some("a1b2")).unwrap());
    }

    #[test]
    fn another_workspace_is_not() {
        let state = open_primary(Some("a1b2"));
        *state.active_workspace.lock() = "b2c3".into();
        assert!(!still_the_same_workspace(&state, PRIMARY_ID, Some("a1b2")).unwrap());
    }

    // The paths did not move, but what is behind them did: a restore over the
    // same workspace, say.
    #[test]
    fn the_same_workspace_holding_another_vault_is_not() {
        let state = open_primary(Some("cafe"));
        assert!(!still_the_same_workspace(&state, PRIMARY_ID, Some("a1b2")).unwrap());
    }

    // A vault that has not synced yet has no id on either side of the probe.
    #[test]
    fn a_vault_with_no_id_yet_is_still_it() {
        let state = open_primary(None);
        assert!(still_the_same_workspace(&state, PRIMARY_ID, None).unwrap());
    }

    // Locked mid-round-trip is not a switch: the caller leaves the tokens for a
    // retry rather than dropping them.
    #[test]
    fn a_locked_session_is_neither_answer() {
        assert!(matches!(
            still_the_same_workspace(&AppState::default(), PRIMARY_ID, None),
            Err(Error::Locked)
        ));
    }
}
