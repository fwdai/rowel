//! Sync: one engine and one set of rules about vault identity, over whichever
//! cloud provider the workspace is connected to. Finds (or creates)
//! `Rowel/Vaults/` — read as `Rowel/Lockboxes/` once a later release has
//! renamed it, see [`store::pick_packs_folder`] — and the `<vault-id>.rowel`
//! pack inside it, and reads/writes that one file. Every name it uses comes
//! from [`layout`].
//!
//! Which pack is *this* vault's is settled once per run, before the engine
//! starts: see [`resolve_vault_id`].
//!
//! The id that step settles on reaches the vault's `meta` table in the middle of
//! the run it was settled for (see [`run`]), never at either end: after the
//! remote pack has been fetched, decoded and merged — until then nothing has
//! proved it is this vault's — and before anything is packed or uploaded, so
//! the account is never changed under an id this vault does not yet answer to.
//!
//! The sync algorithm lives in [`engine`], behind the [`engine::Remote`] trait
//! that [`store::PackRemote`] implements over any [`VaultStore`]. A provider is
//! an adapter under [`providers`] and nothing else; its REST calls are async
//! and are driven with `block_on`, which is safe because a run always executes
//! on its own thread (see `commands::sync`) — never on a command thread, and
//! never on a runtime worker.

// The OAuth flow and the sealed token file, generic over the provider.
pub(crate) mod account;
pub mod engine;
// Every name the account sees: folders, file names, extensions. Crate-visible
// so sharing and the backup export spell them the same way.
pub mod layout;
// The deletion marker's sealed body.
pub(crate) mod marker;
// The pack format lives in the core (see `rowel_core::sync`), so a server
// reads and writes the same bytes; it keeps the path it always had here.
pub use rowel_core::sync::pack;
mod provider;
// One directory per provider. Crate-visible: `share` reaches Drive's share
// transport through it.
pub(crate) mod providers;
pub mod restore;
// First-run onboarding's keyless view of the account. Named for the flow, not
// for `setup` below — modules and functions live in separate namespaces.
pub mod setup;
pub(crate) mod store;

use std::collections::HashSet;
use std::time::Duration;

use reqwest::Client;
use tauri::{async_runtime::block_on, AppHandle, Manager};

use crate::crypto::Cryptor;
use crate::error::{Error, Result};
use crate::session::Epoch;
use crate::state::AppState;
pub(crate) use account::{sealed_provider, Auth};
// The PKCE pair every OAuth sign-in here makes, and on desktop the loopback
// listener the redirect comes back to: the Rowel Server sign-in
// (`org::connect`) is one more of them, with a code exchange of its own.
#[cfg(desktop)]
pub(crate) use account::{bind_loopback, listen_for_code, loopback_redirect_uri};
#[cfg(any(desktop, test))]
pub(crate) use account::{challenge, gen_nonce};
use engine::{LocalVault, SessionVault, SyncOutcome};
pub(crate) use marker::MarkerKey;
pub(crate) use provider::Provider;
pub(crate) use store::{store_for, AnyStore, PackRemote, VaultStore};

/// A valid access token for the open workspace's account, refreshed if needed.
/// Crate-visible so a provider's share transport can act on the same account.
pub(crate) async fn access_token(
    client: &Client,
    app: &AppHandle,
    cryptor: &Cryptor,
) -> Result<String> {
    account::access_token(client, app, cryptor).await
}

/// The OAuth tokens for one account, as onboarding holds them: in memory, for
/// the stretch between the user approving consent and a vault key existing to
/// seal them under.
pub(crate) use account::Tokens;

/// Seal `tokens` under `cryptor` and write them where a later unlock will find
/// them — the step [`setup`] does for itself and onboarding defers.
pub(crate) fn persist_tokens(app: &AppHandle, cryptor: &Cryptor, tokens: &Tokens) -> Result<()> {
    account::write_tokens(app, cryptor, tokens)
}

/// The open lockbox's account as another lockbox of the user's may take it,
/// unsealed, with the connection generation it belongs to — `None` when it
/// has none of the user's own. What a workspace made or restored beside this
/// one is given, so that one account connected once reaches every vault on
/// the device without a second sign-in.
///
/// An org lockbox has none to give: what it syncs through is its company's
/// server ([`Provider::holds_keys`]), which is that lockbox's alone and never
/// an account of the user's.
///
/// The two are read as one step under the guard a disconnect bumps and deletes
/// under, for a caller that will refresh the tokens across round trips of its
/// own and write them back with [`persist_tokens_if_current`]. Read apart, a
/// disconnect landing between the reads would hand back the dropped
/// credentials under the generation that replaced them, and the write-back
/// would undo it. The same pairing `account::access_token` makes for the sync
/// engine's own refresh.
pub(crate) fn current_account(app: &AppHandle, cryptor: &Cryptor) -> Option<(Tokens, u64)> {
    let state = app.state::<AppState>();
    let generation = state.sync_generation.lock();
    let tokens = account::read_tokens(app, cryptor).filter(|t| !t.provider.holds_keys())?;
    Some((tokens, *generation))
}

/// [`current_account`] for a lockbox that is not the open one: the account of
/// the user's own sealed in `dir`, unsealed with that lockbox's `cryptor`.
/// `None` when it has none — it syncs nowhere, it is an org lockbox, or its
/// token file will not read, which is logged and is no reason to refuse
/// whatever asked. No generation: nothing refreshes a closed lockbox's tokens
/// from here, so there is no write-back to guard.
pub(crate) fn account_in(dir: &std::path::Path, cryptor: &Cryptor) -> Option<Tokens> {
    match account::read_tokens_in(dir, cryptor) {
        Ok(tokens) => tokens.filter(|t| !t.provider.holds_keys() && account::holds_an_account(t)),
        Err(e) => {
            log::warn!("a lockbox's account was passed over: {e}");
            None
        }
    }
}

/// [`persist_tokens`] into the workspace directory `dir` rather than the active
/// workspace's — for a vault added beside the open one while its paths stay put
/// (`commands::autojoin`), and for one re-keyed beside it by a master-password
/// change, whose tokens come out sealed under its new key.
pub(crate) fn persist_tokens_in(
    dir: &std::path::Path,
    cryptor: &Cryptor,
    tokens: &Tokens,
) -> Result<()> {
    account::write_tokens_in(dir, cryptor, tokens)
}

/// The account sealed in the workspace directory `dir`, unsealed with that
/// workspace's own key — `Ok(None)` when it has no token file at all and
/// therefore does not sync, and an error when it has one that cannot be read.
///
/// No connection generation, unlike [`current_account`]: the caller of this is
/// a delete, which spends the tokens once and never writes them back.
pub(crate) fn read_tokens_in(dir: &std::path::Path, cryptor: &Cryptor) -> Result<Option<Tokens>> {
    account::read_tokens_in(dir, cryptor)
}

/// [`persist_tokens`], unless a disconnect has ended the connection `generation`
/// names since it was read — in which case nothing is written and `false` comes
/// back. The guard every write-back of refreshed tokens takes (see
/// `AppState::sync_generation`), for a caller that refreshed the open
/// workspace's tokens across a network round trip of its own.
pub(crate) fn persist_tokens_if_current(
    app: &AppHandle,
    cryptor: &Cryptor,
    tokens: &Tokens,
    generation: u64,
) -> Result<bool> {
    account::persisted_if_current(app, cryptor, tokens, generation)
}

/// Which account connection is current — see [`AppState::sync_generation`].
/// Read before a network round trip whose refreshed tokens may be written back,
/// so [`persist_tokens_if_current`] can reject a result from a disconnected
/// account.
pub(crate) fn connection_generation(app: &AppHandle) -> u64 {
    *app.state::<AppState>().sync_generation.lock()
}

/// A store over in-memory `tokens` — consent's result, or an account a caller
/// unsealed for itself — whose refreshes stay in memory. Hand the store to
/// [`AnyStore::into_tokens`] afterwards to keep them.
pub(crate) fn pending_store(app: &AppHandle, tokens: Tokens) -> AnyStore {
    store_for(Auth::pending(app, tokens))
}

/// The desktop consent flow without the persisting: onboarding's half of
/// [`setup`], for an install that has no vault key yet. `attempt` is the setup
/// attempt the caller began; the flow gives up once it is superseded.
#[cfg(desktop)]
pub(crate) fn obtain_tokens(app: &AppHandle, provider: Provider, attempt: u64) -> Result<Tokens> {
    account::obtain_tokens(app, provider, attempt)
}

/// The connect of a provider with no consent page (iCloud): the device's own
/// account, checked and named. On desktop [`obtain_tokens`] reaches it by
/// itself; a phone's consent flow is cut in two around the browser and has to
/// take this path explicitly. Blocking, like every consent.
#[cfg(mobile)]
pub(crate) fn device_account_tokens(provider: Provider) -> Result<Tokens> {
    account::device_account_tokens(provider)
}

/// The mobile twin of [`obtain_tokens`]: redeem a code the deep-link handler
/// accepted, and hand the tokens back rather than writing them.
#[cfg(mobile)]
pub(crate) use account::exchange_for_tokens;

/// Install the aws-lc-rs rustls provider, once per process. Its key exchange
/// offers the hybrid X25519MLKEM768 first (`prefer-post-quantum`), X25519 and
/// the NIST curves after it.
///
/// reqwest is built with `rustls-no-provider`, and building a `Client` before a
/// provider is installed is a panic, not an error. Our own clients all come
/// through [`http_client`], which installs first — but on iOS and Android Tauri
/// itself builds a reqwest client during launch (the `tauri://` protocol proxies
/// the dev server through one, see `tauri/src/protocol/tauri.rs`), so `run()`
/// has to install before `tauri::Builder` ever runs. Idempotent.
pub(crate) fn install_crypto_provider() {
    static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// How long a connection may take to come up, and how long a response may go
/// silent mid-body, before the request fails. Deadlines on the *stall*, not on
/// the whole request: a pack upload on a slow link legitimately takes minutes,
/// but a peer that stops answering must not hold a run — and with it the
/// `syncing` flag, `sync_now` and every workspace switch — open until the
/// process exits. Callers that know their body is small add a whole-request
/// `timeout` on top (favicons, shares).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The builder every HTTPS client in the app starts from: provider installed
/// (see [`install_crypto_provider`] for why that comes first), deadlines set.
/// For a caller that needs one more setting — a redirect policy, a total
/// timeout — on top of the shared ones.
pub(crate) fn http_client_builder() -> reqwest::ClientBuilder {
    install_crypto_provider();
    let builder = Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT);
    #[cfg(target_os = "android")]
    let builder = builder.tls_certs_only(bundled_roots());
    builder
}

/// The roots an Android build verifies servers against: Mozilla's, compiled
/// in.
///
/// Everywhere else reqwest asks the OS, through `rustls-platform-verifier`.
/// On Android that verifier is a Kotlin class the app would have to ship
/// (from a Maven repository of its own) and hand the JVM to before the first
/// handshake, and it panics on that handshake when it has not been. Roots in
/// the binary need neither. What they give up is the device's own trust
/// store: a root Android distrusts is trusted here until the next release.
#[cfg(any(target_os = "android", test))]
fn bundled_roots() -> Vec<reqwest::Certificate> {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .filter_map(|der| reqwest::Certificate::from_der(der).ok())
        .collect()
}

/// Read a response body, failing with [`Error::FileTooLarge`] the moment it
/// exceeds `max_bytes` — before the excess is ever held in memory. The check
/// is on what arrives, not on `Content-Length`, so a body that lies about its
/// size (or sends none) is bounded the same. Crate-visible: every download in
/// the app has a cap, and this is the one loop that enforces one.
pub(crate) async fn read_capped(resp: &mut reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| Error::Other(e.to_string()))?
    {
        if body.len() + chunk.len() > max_bytes {
            return Err(Error::FileTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

// Build the shared HTTPS client.
pub(crate) fn http_client() -> Client {
    // Same failure mode as `Client::new`, which also panics: the builder only
    // fails when the TLS backend cannot be set up, and nothing in this app
    // works without it.
    http_client_builder()
        .build()
        .expect("the HTTPS client could not be built")
}

pub fn is_configured(app: &AppHandle, cryptor: &Cryptor) -> bool {
    account::is_configured(app, cryptor)
}

// The mobile consent flow, cut in two around the browser hand-off. See
// `account.rs`; the halves are joined by the deep-link handler in `lib.rs`, and
// the second half is `exchange_for_tokens` — every connect is keyless now, so
// the tokens are handed back rather than written.
#[cfg(mobile)]
pub use account::{begin, cancel_matches, parse_redirect, redirect_matches, Redirect};

/// Drop the account locally. An error means the token file is still on disk
/// and the account is therefore still connected.
pub fn disconnect(app: &AppHandle) -> Result<()> {
    account::disconnect(app)
}

/// Re-seal the stored tokens under a new vault key (a password change). A
/// missing token file is a no-op, not an error.
pub fn reseal_tokens(app: &AppHandle, old: &Cryptor, new: &Cryptor) -> Result<()> {
    account::reseal_tokens(app, old, new)
}

/// The account's pack as a run left it, with everything that has to still hold
/// for the next run to start from there: the lockbox, the session (which ends
/// with every lock, switch, restore and password change) and the account
/// connection.
#[derive(Clone)]
pub struct SeenPack {
    level: engine::Level,
    of: SeenBy,
}

#[derive(Clone, PartialEq, Eq)]
struct SeenBy {
    vault_id: String,
    session: Epoch,
    connection: u64,
}

impl SeenPack {
    /// The pack's revision, for a check to compare the account's against.
    pub fn revision(&self) -> &str {
        self.level.revision()
    }

    #[cfg(test)]
    pub(crate) fn at(revision: &str) -> Self {
        Self {
            level: engine::Level::for_test(revision),
            of: SeenBy {
                vault_id: "a1b2".into(),
                session: crate::session::Session::default().epoch(),
                connection: 0,
            },
        }
    }

    fn level_for(self, by: &SeenBy) -> Option<engine::Level> {
        (self.of == *by).then_some(self.level)
    }
}

/// One full sync against the workspace's account, starting from where the last
/// one left the account's pack (`seen`) when that still stands; what this one
/// leaves comes back with its outcome. Blocking: call it on a dedicated
/// thread. `marker_key` is the open vault's
/// [`VaultKey::delete_marker_key`](crate::crypto::VaultKey::delete_marker_key),
/// which a deletion marker has to open under for the run to honour it.
pub fn run(
    app: &AppHandle,
    cryptor: Cryptor,
    marker_key: MarkerKey,
    seen: Option<SeenPack>,
) -> Result<(SyncOutcome, Option<SeenPack>)> {
    if !is_configured(app, &cryptor) {
        return Err(Error::SyncNotConfigured);
    }
    // Read before the account is, so a disconnect landing mid-run leaves what
    // this run saw under a connection that is over.
    let connection = connection_generation(app);
    // One store for the whole run: the resolution below and every pull and push
    // after it share its folder lookups.
    let store = store_for(Auth::Sealed {
        app: app.clone(),
        cryptor,
    });
    let provider = store.provider();
    let local = SessionVault::capture(app, provider, audit_writer_id(app))?;
    // Which pack in the account is this vault's, decided before a byte is
    // pulled. A failure here is a sync failure like any other: addressing the
    // wrong pack — or a second one — is the one mistake the merge cannot undo.
    let resolved = block_on(resolve_vault_id(&store, &local))?;
    let mut marker_keys = vec![marker_key];
    marker_keys.extend(local.retired_marker_keys());
    let remote = PackRemote::new(store, resolved.id.clone(), marker_keys);
    let by = SeenBy {
        vault_id: resolved.id.clone(),
        session: local.epoch(),
        connection,
    };
    let mut level = seen.and_then(|seen| seen.level_for(&by));

    // The id is written from inside the run, at the one moment that satisfies
    // both of the things this ordering has to guarantee (see [`engine::sync`],
    // which decides when that moment is):
    //
    // * Nothing before the pull has been fetched, decoded and merged: a run
    //   that cannot reach or read the pack it was pointed at leaves this vault
    //   answering to the id it already had.
    // * Nothing after the first push. Written afterwards, a vault that locked
    //   between the upload and the write would have changed Drive without
    //   changing itself: an id-less vault would have published `<new-id>.rowel`
    //   and would mint a *different* id on its next run.
    //
    // A `settle` that fails therefore aborts the run before anything is
    // uploaded, and the account is left as the run found it.
    //
    // Because the write lands before `pack()`, the first pack a freshly named
    // vault pushes already names its own id inside `meta`. The file name names
    // it too, which is what addresses it on Drive, and a restore still takes
    // the id from there (`restore::adopt_vault_id_from_name`) — belt and braces
    // for packs written before this ordering existed.
    let outcome = engine::sync_from(&remote, &local, now_ms(), &mut level, || {
        if resolved.persist {
            local.adopt_vault_id(&resolved.id)?;
        }
        // The registry's copy, for a Drive restore to check against once this
        // workspace is locked (`workspace::record_vault_id`). Best effort: the
        // vault's own record above is the one that addresses the pack, and a
        // registry the next run will write again is not worth failing this one.
        if let Err(e) = crate::workspace::record_vault_id(app, &resolved.id) {
            log::warn!("could not record the vault id in the registry: {e}");
        }
        Ok(())
    })?;

    if outcome.renamed {
        mirror_name(app, &crate::workspace::active_id(app), &local);
    }
    // A Rowel Server's other lockboxes are not packs a password restores: they
    // are added from the server's own Settings section, with the key it hands
    // this device (`commands::org`), so they are not offered as vaults here.
    if !provider.holds_keys() {
        publish_remote_vaults(app, &resolved.id, resolved.packs);
    }
    sweep_shares(app);
    Ok((outcome, level.map(|level| SeenPack { level, of: by })))
}

/// One full sync of a lockbox the session does not have open: the one in `dir`,
/// `workspace_id` in the registry, on `key`. [`run`]'s sibling, for the flows
/// that re-key lockboxes beside the open one — a password change, an adopt, a
/// move onto the vault password — so the account copy of each is re-sealed
/// under its new key at once rather than whenever it is next opened.
///
/// The account is the lockbox's own, read off its token file with `key`
/// (`SyncNotConfigured` when it has none), and its refreshes are written back
/// there. The vault id is resolved and settled exactly as [`run`] does; the
/// registry learns it, and a newer name the pull carried, under this lockbox's
/// id rather than the active one's; rows the pull merged are announced as this
/// lockbox's (`events::workspace_items_changed`), never as the open one's.
/// Nothing about the open lockbox's sync is touched: no status, no
/// remote-vault list, no share sweep. Blocking, and the caller holds the run
/// claim.
pub(crate) fn run_workspace(
    app: &AppHandle,
    dir: &std::path::Path,
    workspace_id: &str,
    key: crate::crypto::VaultKey,
) -> Result<SyncOutcome> {
    let cryptor = key.cryptor();
    let tokens = read_tokens_in(dir, &cryptor)?.ok_or(Error::SyncNotConfigured)?;
    let store = pending_store(app, tokens);
    let marker_key = key.delete_marker_key();
    let local = engine::WorkspaceVault::open(
        dir,
        workspace_id,
        key,
        store.provider(),
        audit_writer_id(app),
    )?;
    let (ran, store) = run_closed(store, &local, marker_key, now_ms());
    // Kept whether or not the run got anywhere: a rotated refresh token that
    // lived only in memory would leave the lockbox holding a retired one.
    if let Some(tokens) = store.into_tokens() {
        if let Err(e) = persist_tokens_in(dir, &cryptor, &tokens) {
            log::warn!("could not keep lockbox {workspace_id}'s refreshed account: {e}");
        }
    }
    let (outcome, vault_id) = ran?;
    if let Err(e) = crate::workspace::record_vault_id_of(app, workspace_id, &vault_id) {
        log::warn!("could not record lockbox {workspace_id}'s vault id in the registry: {e}");
    }
    if outcome.renamed {
        mirror_name(app, workspace_id, &local);
    }
    if outcome.merged > 0 {
        crate::events::workspace_items_changed(app);
    }
    Ok(outcome)
}

/// The account half of [`run_workspace`], over any store: resolve the vault
/// id, then run the engine with the marker keys of the current epoch and every
/// retired one, settling a minted id mid-run as [`run`] does. The store comes
/// back with the outcome and the id the run addressed, so the caller can keep
/// whatever refresh it made.
pub(crate) fn run_closed<S: VaultStore>(
    store: S,
    local: &engine::WorkspaceVault,
    marker_key: MarkerKey,
    now_ms: i64,
) -> (Result<(SyncOutcome, String)>, S) {
    let resolved = match block_on(resolve_vault_id(&store, local)) {
        Ok(resolved) => resolved,
        Err(e) => return (Err(e), store),
    };
    let mut marker_keys = vec![marker_key];
    marker_keys.extend(local.retired_marker_keys());
    let remote = PackRemote::new(store, resolved.id.clone(), marker_keys);
    let outcome = engine::sync(&remote, local, now_ms, || {
        if resolved.persist {
            local.adopt_vault_id(&resolved.id)?;
        }
        Ok(())
    });
    (
        outcome.map(|outcome| (outcome, resolved.id)),
        remote.into_store(),
    )
}

/// The account's pack for `vault_id`, read through `store` exactly as a run's
/// pull reads it: `None` when there is none, `VaultDeletedRemotely` when a
/// deletion marker that opens under one of `marker_keys` sits there. Blocking,
/// like [`run`]. For the flows that need the pack's header before they can
/// decide anything — adopting a password changed on another device — and so
/// cannot hand the pull to the engine.
pub(crate) fn fetch_pack(
    store: AnyStore,
    vault_id: String,
    marker_keys: Vec<MarkerKey>,
) -> Result<(Option<engine::RemoteFile>, AnyStore)> {
    use engine::Remote;
    let remote = PackRemote::new(store, vault_id, marker_keys);
    let fetched = remote.fetch();
    let store = remote.into_store();
    Ok((fetched?, store))
}

/// Whether the open workspace's account holds `vault_id`'s pack at any
/// revision but `seen`: replaced, gone, or at one the provider will not name.
/// One `stat`, nothing downloaded and no marker read — a moved pack is only a
/// reason for a whole run, which reads everything. Blocking, like [`run`].
pub(crate) fn pack_moved(
    app: &AppHandle,
    cryptor: Cryptor,
    vault_id: String,
    seen: &str,
) -> Result<bool> {
    use engine::Remote;
    if !is_configured(app, &cryptor) {
        return Err(Error::SyncNotConfigured);
    }
    let store = store_for(Auth::Sealed {
        app: app.clone(),
        cryptor,
    });
    let head = PackRemote::new(store, vault_id, Vec::new()).head_revision()?;
    Ok(head.as_deref() != Some(seen))
}

/// Push this device's pack over the account's, whatever the account holds, and
/// do nothing else: the user's explicit answer to a pack this device cannot
/// open (`PasswordChangedRemotely`, `VaultUnderRetiredPassword`). Conditional
/// on the head revision read just before, so a push another device lands in
/// between still wins and this fails. Blocking, like [`run`].
pub fn replace_remote(app: &AppHandle, cryptor: Cryptor, marker_key: MarkerKey) -> Result<()> {
    if !is_configured(app, &cryptor) {
        return Err(Error::SyncNotConfigured);
    }
    let store = store_for(Auth::Sealed {
        app: app.clone(),
        cryptor,
    });
    let local = SessionVault::capture(app, store.provider(), audit_writer_id(app))?;
    let resolved = block_on(resolve_vault_id(&store, &local))?;
    if resolved.persist {
        local.adopt_vault_id(&resolved.id)?;
    }
    let mut marker_keys = vec![marker_key];
    marker_keys.extend(local.retired_marker_keys());
    let remote = PackRemote::new(store, resolved.id, marker_keys);
    engine::replace(&remote, &local, now_ms())
}

/// A merge took a newer name for workspace `workspace_id`'s vault. The vault's
/// own copy is already written (the engine did it); this puts the name the
/// vault holds now in the registry too, which is what `app_status` reports and
/// the header and Settings list draw from, and tells the frontend to re-read
/// it. Called with the run claim held, by a cloud run and a nearby merge
/// alike, so no other run can rename the vault between the read and the write.
///
/// Best effort, like [`workspace::record_vault_id`] beside it: a registry the
/// next run will write again is not worth failing this one.
pub(crate) fn mirror_name(app: &AppHandle, workspace_id: &str, local: &dyn LocalVault) {
    let Ok((Some(name), _)) = local.name() else {
        return;
    };
    match crate::workspace::record_vault_name_of(app, workspace_id, &name) {
        Ok(()) => crate::events::workspace_renamed(app),
        Err(e) => log::warn!("could not record lockbox {workspace_id}'s name: {e}"),
    }
}

/// Tell the frontend which of the account's vaults are not on this device, so
/// Settings › Workspaces can offer to add them. Every device connected to an
/// account is meant to hold every vault in it; this is how a vault made on one
/// device shows up on the others.
///
/// Best effort, after a run that has just proved the account reachable: the
/// registry failing to load is not a sync failure, and the next run says again.
fn publish_remote_vaults(app: &AppHandle, own_id: &str, packs: Vec<setup::PackInfo>) {
    let Ok(root) = crate::storage::root_dir(app) else {
        return;
    };
    // Every vault a workspace here holds, plus this one's — which the registry
    // has just been told about, but which the packs were listed before the
    // first push created, so it is named here rather than left to that.
    let held: HashSet<String> = crate::workspace::Registry::load(&root)
        .workspaces
        .into_iter()
        .filter_map(|w| w.vault_id)
        .chain(std::iter::once(own_id.to_string()))
        .collect();
    crate::events::remote_vaults(app, remote_only(packs, &held));
}

/// The packs among `packs` that no workspace on this device holds, in the order
/// the listing gave them (newest first).
pub(crate) fn remote_only(
    packs: Vec<setup::PackInfo>,
    held: &HashSet<String>,
) -> Vec<setup::PackInfo> {
    packs
        .into_iter()
        .filter(|pack| !held.contains(&pack.vault_id))
        .collect()
}

/// Drop expired one-time shares, riding along on a run that has just proved the
/// account reachable. Best effort: a locked vault or a failed listing is not a
/// sync failure, and the next run sweeps again. A provider without shares has
/// nothing to sweep.
fn sweep_shares(app: &AppHandle) {
    // `run` moved its own cryptor into the store and `Cryptor` is not `Clone`,
    // so take a second from the session — which is also how we notice the vault
    // locked while the sync was in flight.
    let Ok(cryptor) = app.state::<AppState>().session.lock().cryptor() else {
        return;
    };
    if let Err(e) = crate::share::sweep_account(app, cryptor) {
        log::warn!("share sweep failed: {e}");
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// The audit writer whose chain a run's pack may prune: this install's id,
/// the one every row the device writes carries (`storage::install_id`).
#[cfg(desktop)]
fn audit_writer_id(app: &AppHandle) -> Option<String> {
    Some(crate::storage::install_id(app))
}

/// iOS writes no audit rows — the agent broker is desktop-only, and so is the
/// install id — so it has no chain to reclaim, and the rows it holds for other
/// devices are theirs to prune.
#[cfg(not(desktop))]
fn audit_writer_id(_app: &AppHandle) -> Option<String> {
    None
}

// --- which pack is ours -----------------------------------------------------

/// What the vault-id resolution has to do before a run can address a pack.
///
/// Split out from the account calls so the decision — the part with the first-run
/// case in it — is a pure function over two facts and can be read, and tested,
/// on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
enum VaultIdPlan {
    /// Address `<id>.rowel`. Either it is already there, or the first push
    /// creates it.
    Use(String),
    /// Mint an id: the account holds no vault yet, so this one is its first.
    Assign,
    /// A vault that has never synced, facing an account that already holds
    /// vaults. Minting here is what forked a user's data across two packs when
    /// they meant one, and a pack cannot be taken on from here either — it is
    /// sealed under its own key, which only a restore has the password for.
    Refuse,
}

/// Decide which vault id this run addresses.
///
/// `local` is the id in this vault's `meta` table and `live` the ids of the
/// packs found in the packs folder (an absent folder is simply none of them).
///
/// The rule underneath the arms: the account is the source of truth for which
/// vaults exist. A vault that already has a name keeps it; one that has none
/// gets one only when the account has nothing — every device connected to an
/// account syncs the vaults it holds rather than adding to them.
fn plan_vault_id(local: Option<&str>, live: &[&str]) -> VaultIdPlan {
    match (local, live) {
        // Its own name is the answer, whatever else the account holds.
        (Some(id), _) => VaultIdPlan::Use(id.to_string()),
        (None, []) => VaultIdPlan::Assign,
        (None, _) => VaultIdPlan::Refuse,
    }
}

// Surfaced verbatim by the sync indicator, so it has to read as a sentence.
// Ordinarily unreachable: a connect on a vault that has never synced goes
// through the account's vaults first (`commands::sync::sync_connect`) and
// restores one of them instead of syncing this vault to the account.
fn account_has_vaults_error(provider: Provider) -> String {
    format!(
        "this {} already holds a {} vault; disconnect, then connect again to \
         restore it on this device instead of syncing a second vault beside it",
        provider.account_phrase(),
        crate::app::APP_NAME
    )
}

/// The vault id a run addresses, and whether the local vault has yet to be told
/// about it.
struct Resolved {
    /// The id every file name in this run is built from.
    id: String,
    /// Whether `meta` still has to be given `id` — a minted id, as opposed to a
    /// vault that already knew its own name. Deliberately *not* written by
    /// [`resolve_vault_id`]: see [`run`], which hands the write to the engine
    /// to make mid-run, once the pull has proved the id and before any push can
    /// act on it.
    persist: bool,
    /// Every live pack the account held when the run began — the listing the
    /// decision was made from, kept for [`publish_remote_vaults`] so the run
    /// does not list the folder twice.
    packs: Vec<setup::PackInfo>,
}

/// Settle the vault id for this run, doing whatever account work
/// [`plan_vault_id`] calls for.
///
/// The *local* vault is not touched here at all — an id this function minted
/// lives in memory until the run's own pull has proved it (see [`run`]), which
/// is what keeps a failed run from leaving a vault pointed at a pack it never
/// read.
async fn resolve_vault_id(store: &impl VaultStore, local: &impl LocalVault) -> Result<Resolved> {
    // The same listing onboarding's probe makes: a missing `Rowel/` or packs
    // folder is an account nothing has ever synced to, which is the same
    // answer as an empty folder.
    let packs = setup::find_packs(store).await?;
    let live: Vec<&str> = packs.iter().map(|pack| pack.vault_id.as_str()).collect();

    let (id, persist) = match plan_vault_id(local.vault_id()?.as_deref(), &live) {
        VaultIdPlan::Use(id) => (id, false),
        VaultIdPlan::Assign => (crate::crypto::random_hex_id(), true),
        VaultIdPlan::Refuse => {
            return Err(Error::Other(account_has_vaults_error(store.provider())))
        }
    };
    Ok(Resolved { id, persist, packs })
}

/// Take this vault out of the account: a marker goes where its pack is, and the
/// pack goes, so the other devices syncing it stop rather than push it back.
///
/// Both halves matter. Deleting the pack alone would leave every other device
/// seeing an account with no pack for a vault it holds — which reads as a first
/// sync, and the next run would upload the vault straight back. The marker is
/// what [`PackRemote::fetch`](engine::Remote::fetch) recognises; it is not a
/// `.rowel` name, so no listing counts it as a vault (see
/// [`layout::deleted_marker_name`]).
///
/// The order is the invariant here, and it is the marker first. These are two
/// calls to the account with a window between them, and a run — on this device
/// or another — that looks into that window must never find "no pack, no
/// marker": that is exactly the first-sync reading that puts the pack back. A
/// marker beside a still-live pack is the half-state to prefer: the marker is
/// the account's last word on the vault, and [`PackRemote`] reads it that way
/// wherever it finds it — a fetch that sees both stops, and the create path
/// (`store::may_create_pack`) stops a run that pulled before the delete from
/// re-creating the pack after it.
///
/// The marker's body is sealed under `marker_key` (this vault's
/// [`VaultKey::delete_marker_key`](crate::crypto::VaultKey::delete_marker_key)),
/// bound to the vault id ([`marker`]); one that does not open is no marker to
/// any device. So a marker already there is kept only when it opens — another
/// device having done this — and anything else under its name (the empty
/// marker of an older build, a planted file) is overwritten with a real one.
///
/// This is the only place a pack is removed because the vault was deleted: a
/// fetch that finds a marker beside a pack stops and leaves the pack where it
/// is. The create path is two calls as well (check the marker, create the
/// pack), and a first push whose check ran before the marker landed and whose
/// create runs after the removal below would leave the account holding both.
/// So the create path checks the marker again *after* writing and removes its
/// own pack — that one object, by the handle its create returned — when one
/// is there (`PackRemote::create_pack`); a marker that lands after that
/// re-check lands before the listing below, which then finds the pack and
/// removes it. Here, and only here, the pack goes by name: by the listing, not
/// a `stat`, so a Drive account holding two of one name loses both
/// ([`store::remove_all`]).
///
/// The folders are created when the account has none (the marker's create
/// makes them). A vault whose id is settled has a pack up there or had one, and
/// leaving an unmarked empty account behind — `Rowel/` deleted by hand, say — is
/// leaving another device's ordinary push to recreate the folders and the pack.
/// A pack that is not there needs no deleting.
pub(crate) async fn delete_pack(
    store: &impl VaultStore,
    vault_id: &str,
    marker_key: &[u8],
) -> Result<()> {
    let name = layout::deleted_marker_name(vault_id);
    let sealed = marker::seal(marker_key, vault_id, now_ms())?;
    match store.stat(&name).await? {
        None => {
            store.create(&name, &sealed).await?;
        }
        Some(entry) => {
            if !marker::verified(store, &entry, &[marker_key], vault_id).await? {
                store.update(&entry, &sealed).await?;
            }
        }
    }

    store::remove_all(store, &layout::vault_file_name(vault_id)).await
}

/// Take every deletion marker for `vault_id` out of the account, whatever it
/// holds — the user's answer to "deleted on another device" when the copy
/// here is the one to keep. The next run then finds an account with this
/// vault's pack and no marker, or with neither, and syncs or re-uploads it.
pub(crate) async fn clear_delete_marker(store: &impl VaultStore, vault_id: &str) -> Result<()> {
    store::remove_all(store, &layout::deleted_marker_name(vault_id)).await
}

#[cfg(test)]
mod tests {
    use super::{
        account_has_vaults_error, clear_delete_marker, delete_pack, layout, plan_vault_id,
        remote_only, setup::PackInfo, store::fake::FakeStore, Provider, VaultIdPlan,
    };
    use super::{SeenBy, SeenPack};
    use crate::session::Session;
    use std::collections::HashSet;

    // What a run saw is the next run's to start from only for the same lockbox,
    // in the same session, over the same connection. A lock ends the session,
    // and so does the lease a password change takes the key out on.
    #[test]
    fn what_a_run_saw_is_dropped_with_its_lockbox_session_or_connection() {
        let mut session = Session::default();
        let by = |vault_id: &str, session: &Session, connection| SeenBy {
            vault_id: vault_id.into(),
            session: session.epoch(),
            connection,
        };
        let seen = SeenPack::at("r1");
        let stands = |by: &SeenBy| seen.clone().level_for(by).is_some();

        assert!(stands(&by("a1b2", &session, 0)));
        assert!(!stands(&by("c3d4", &session, 0)), "another lockbox");
        assert!(!stands(&by("a1b2", &session, 1)), "a disconnect");
        session.clear_for_test();
        assert!(!stands(&by("a1b2", &session, 0)), "a lock");

        let dir = tempfile::tempdir().unwrap();
        let key = || crate::crypto::VaultKey::Argon2 {
            master: zeroize::Zeroizing::new(vec![7; 32]),
        };
        let store =
            crate::store::SqliteStore::open(&dir.path().join("vault.db"), &*key().sqlcipher_key())
                .unwrap();
        session.set(key(), store, true);
        let seen = SeenPack {
            of: by("a1b2", &session, 0),
            ..SeenPack::at("r1")
        };
        let (_, store, configured, claim) = session.take_out().unwrap().split();
        assert!(session.adopt(claim, key(), store, configured));
        assert!(
            seen.level_for(&by("a1b2", &session, 0)).is_none(),
            "a password change"
        );
    }

    // An Android build trusts nothing else: a bundle that came out short, or
    // one rustls will not take, is a client that reaches no server.
    #[test]
    fn the_bundled_roots_all_load_and_build_a_client() {
        let roots = super::bundled_roots();
        assert!(!roots.is_empty());
        assert_eq!(roots.len(), webpki_root_certs::TLS_SERVER_ROOT_CERTS.len());
        super::install_crypto_provider();
        reqwest::Client::builder()
            .tls_certs_only(roots)
            .build()
            .expect("a client over the bundled roots");
    }

    const ID: &str = "a1b2c3";
    const OTHER: &str = "dddd";
    const KEY: [u8; crate::crypto::KEY_LEN] = [5; crate::crypto::KEY_LEN];

    fn pack(vault_id: &str) -> PackInfo {
        PackInfo {
            id: format!("file-{vault_id}"),
            name: format!("{vault_id}.rowel"),
            vault_id: vault_id.into(),
            size: 0,
            modified_time: String::new(),
            provider: Provider::GoogleDrive,
        }
    }

    // The vaults offered to add are exactly the account's packs no workspace
    // here holds — this vault's own included among the held, since its pack
    // may not have existed when the folder was listed.
    #[test]
    fn only_packs_no_workspace_here_holds_are_offered() {
        let held: HashSet<String> = [ID.to_string(), "eeee".to_string()].into();
        let offered = remote_only(
            vec![pack(OTHER), pack(ID), pack("eeee"), pack("ffff")],
            &held,
        );
        let ids: Vec<&str> = offered.iter().map(|p| p.vault_id.as_str()).collect();
        assert_eq!(ids, [OTHER, "ffff"]);
        assert!(remote_only(vec![pack(ID)], &held).is_empty());
    }

    #[test]
    fn a_vault_that_knows_its_id_simply_uses_it() {
        // Its pack is there; and if it is not, the first push creates it.
        assert_eq!(plan_vault_id(Some(ID), &[ID]), VaultIdPlan::Use(ID.into()));
        assert_eq!(plan_vault_id(Some(ID), &[]), VaultIdPlan::Use(ID.into()));
        // Another vault's pack in the folder is none of this one's business.
        assert_eq!(
            plan_vault_id(Some(ID), &[OTHER, "eeee"]),
            VaultIdPlan::Use(ID.into())
        );
    }

    // The first device: nothing up there, so this vault is the account's first.
    #[test]
    fn a_vault_that_has_never_synced_mints_an_id_into_an_empty_account() {
        assert_eq!(plan_vault_id(None, &[]), VaultIdPlan::Assign);
    }

    // Every later device: the account already says which vaults exist, and a
    // vault with no name of its own does not add to them. However many packs
    // are up there, the answer is to restore one, never to mint beside them.
    #[test]
    fn a_vault_that_has_never_synced_never_mints_beside_an_existing_vault() {
        assert_eq!(plan_vault_id(None, &[OTHER]), VaultIdPlan::Refuse);
        assert_eq!(plan_vault_id(None, &[OTHER, "eeee"]), VaultIdPlan::Refuse);
    }

    // "Delete everywhere" leaves the marker before it takes the pack: a run
    // looking in between must never find neither. The other side of the same
    // window — a first push creating the pack between these two calls — is
    // the create path's to close, by re-checking the marker after its write
    // (see `PackRemote::create_pack` and its test in `store`).
    #[tokio::test]
    async fn a_delete_marks_the_vault_before_it_removes_the_pack() {
        let store = FakeStore::default();
        store.put(&layout::vault_file_name(ID), b"pack");

        delete_pack(&store, ID, &KEY).await.unwrap();

        assert_eq!(
            *store.log.lock().unwrap(),
            [
                format!("create {}", layout::deleted_marker_name(ID)),
                format!("delete {}", layout::vault_file_name(ID)),
            ]
        );
        assert!(!store.has(&layout::vault_file_name(ID)));
        // A marker the other devices will honour: sealed for this vault.
        let marker = store.bytes(&layout::deleted_marker_name(ID)).unwrap();
        assert!(super::marker::opens(&KEY, ID, &marker));
    }

    // Another device got there first, or the pack never existed: nothing is
    // written twice and nothing fails.
    #[tokio::test]
    async fn a_delete_someone_else_already_made_changes_nothing() {
        let store = FakeStore::default();
        store.put(
            &layout::deleted_marker_name(ID),
            &super::marker::seal(&KEY, ID, 1).unwrap(),
        );

        delete_pack(&store, ID, &KEY).await.unwrap();

        assert!(store.log.lock().unwrap().is_empty());
    }

    // An empty (legacy or planted) marker is no marker: the delete writes a
    // sealed one over it, so the other devices honour this delete.
    #[tokio::test]
    async fn a_delete_seals_over_an_unverified_marker() {
        let store = FakeStore::default();
        store.put(&layout::deleted_marker_name(ID), &[]);
        store.put(&layout::vault_file_name(ID), b"pack");

        delete_pack(&store, ID, &KEY).await.unwrap();

        let marker = store.bytes(&layout::deleted_marker_name(ID)).unwrap();
        assert!(super::marker::opens(&KEY, ID, &marker));
        assert!(!store.has(&layout::vault_file_name(ID)));
    }

    // Keeping the copy here: every marker goes, the pack (if any) stays.
    #[tokio::test]
    async fn clearing_the_marker_leaves_the_pack() {
        let store = FakeStore::default();
        store.put(&layout::vault_file_name(ID), b"pack");
        store.put(&layout::deleted_marker_name(ID), &[]);
        store.put_sibling(&layout::deleted_marker_name(ID), b"two");

        clear_delete_marker(&store, ID).await.unwrap();

        assert!(!store.has(&layout::deleted_marker_name(ID)));
        assert!(store.has(&layout::vault_file_name(ID)));
    }

    // The sentence the sync indicator shows names the provider's account in the
    // words the Google copy always used.
    #[test]
    fn the_account_has_vaults_error_reads_as_it_always_did_for_google() {
        assert_eq!(
            account_has_vaults_error(Provider::GoogleDrive),
            format!(
                "this Google account already holds a {} vault; disconnect, then connect again \
                 to restore it on this device instead of syncing a second vault beside it",
                crate::app::APP_NAME
            )
        );
        assert!(account_has_vaults_error(Provider::Dropbox)
            .starts_with("this Dropbox account already holds a "));
        assert!(account_has_vaults_error(Provider::Folder)
            .starts_with("this sync folder already holds a "));
    }
}
