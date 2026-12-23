//! The account a workspace syncs through: OAuth2 with PKCE (port of
//! `gdrive/auth.js`), in two shapes, and the sealed token file it ends in.
//!
//! The flow is the same for every provider; what differs — endpoints, consent
//! parameters, the client id, the redirect a phone registers — is data, an
//! [`OAuthConfig`] per provider (see [`Provider::oauth`]). Which config a call
//! uses comes from the tokens' own [`Provider`], or, before there are tokens,
//! from the provider the caller is connecting.
//!
//! One provider has no flow at all: iCloud's account is the device's own, so
//! its connect is a check that there is one ([`device_account_tokens`]) and
//! its token file holds nothing but the name. Every rule about the file —
//! one per workspace, the generation guard, disconnect, re-seal — applies to
//! it unchanged.
//!
//! Desktop talks to a Desktop-app client: the consent URL opens in the browser
//! and a one-shot loopback listener on 127.0.0.1 captures the auth code, so the
//! whole flow is one blocking call. The listener takes whichever port the OS
//! hands it (Google allows any loopback port for a Desktop-app client; a
//! provider that does not lists the ports it registered, see
//! [`OAuthConfig::loopback_ports`]) and gives up after [`CONSENT_TIMEOUT`], so a
//! consent tab the user closes without answering cannot wedge a port — or the
//! "pending" state the frontend shows — until the app restarts.
//!
//! A phone (iOS or Android) talks to a mobile client, which is public (no
//! secret, PKCE mandatory) and is registered against a redirect URI on its own
//! URL scheme. The browser takes the screen and the app is suspended behind
//! it, so the flow has to be cut in half — [`begin`] opens the consent page,
//! [`exchange_for_tokens`] runs when the OS reopens the app with the redirect.
//! Everything between the two (the PKCE pair, the auth URL, the token
//! exchange, the token file) is shared.
//!
//! Every request carries a random `state` that the redirect has to echo back
//! ([`parse_redirect`]). On desktop that is belt-and-braces over a loopback port
//! only this process listens on; on a phone it is the whole defence — any app
//! can open a URL on our scheme, and without the nonce one could pass off a
//! stray URL as the provider's answer to a flow it never saw.
//!
//! Tokens are stored encrypted via the vault cryptor either way.

#[cfg(desktop)]
use std::io::{BufRead, BufReader, Write};
#[cfg(desktop)]
use std::net::{TcpListener, TcpStream};
#[cfg(desktop)]
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::AppHandle;
use tauri_plugin_opener::OpenerExt;
use url::Url;
use zeroize::Zeroizing;

use super::provider::Provider;
#[cfg(desktop)]
use crate::app::APP_NAME;
use crate::error::{Error, Result};
use crate::{crypto::Cryptor, storage};

/// Everything about a provider's OAuth client the shared flow cannot know.
/// One `static` per provider, next to its adapter.
pub struct OAuthConfig {
    pub provider: Provider,
    pub auth_url: &'static str,
    pub token_url: &'static str,
    /// Query pairs the consent URL needs beyond the standard ones (Google:
    /// scope, `access_type=offline`, `prompt=consent`).
    pub consent_params: &'static [(&'static str, &'static str)],
    // The desktop client, which only the loopback consent flow below reads. A
    // phone build has no loopback listener and its client comes out of
    // `mobile_client`, so these do not exist there — rather than sit unread
    // and fail that build under `-D dead-code`.
    //
    /// The loopback ports the desktop client is registered for. Empty is any
    /// port at all (Google's Desktop-app clients), and the OS picks one; a
    /// provider that matches the redirect exactly lists the ones it registered,
    /// tried in order until one binds.
    #[cfg(desktop)]
    pub loopback_ports: &'static [u16],
    /// The client id from the environment, run time first, then build time.
    #[cfg(desktop)]
    pub client_id: fn() -> Option<String>,
    /// A desktop client's (non-confidential) secret, if the provider issues
    /// one.
    #[cfg(desktop)]
    pub client_secret: fn() -> Option<String>,
    /// What a sign-in says when this build has no client for the provider.
    pub no_client: &'static str,
    /// The phone's client id and the full redirect URI it registered, both
    /// read off this build's deep-link configuration (or the environment).
    /// Whole, not a scheme plus a shared path: providers shape the URI
    /// differently.
    #[cfg(mobile)]
    pub mobile_client: fn(&AppHandle) -> Result<(String, String)>,
    /// Where the provider sends a phone back when the user cancels consent, if
    /// that is not the redirect itself (Dropbox: `db-<APP_KEY>://2/cancel`).
    /// `None` when a refusal arrives on the redirect as `?error=...` (Google).
    #[cfg(mobile)]
    pub mobile_cancel_uri: fn(&AppHandle) -> Option<String>,
}

#[cfg(desktop)]
const HOST: &str = "127.0.0.1";
#[cfg(desktop)]
const CALLBACK: &str = "/auth/callback";
/// How long the loopback listener waits for the browser to come back with an
/// answer. Long enough to read a consent screen and pick an account; short
/// enough that an abandoned tab frees the flow within the session.
#[cfg(desktop)]
const CONSENT_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// How often the listener checks the deadline and the cancel, both while
/// nothing has connected and while a connection is slow to send its request.
#[cfg(desktop)]
const ACCEPT_POLL: Duration = Duration::from_millis(100);
/// How long one connection gets to send its request line.
#[cfg(desktop)]
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// What a redirect URL turned out to be, once checked against the request that
/// is waiting for one.
#[derive(Debug, PartialEq, Eq)]
pub enum Redirect {
    /// The provider's answer to *our* request: the code to exchange.
    Code(String),
    /// The provider's answer to our request, and the answer was no (or nothing).
    Denied(String),
    /// Not an answer to our request at all: the `state` is missing or belongs
    /// to some other flow. Whatever is pending must not be touched on its
    /// account.
    Foreign,
}

/// The OAuth grant. `Debug` is hand-written below: both tokens are bearer
/// credentials for the user's cloud storage, and a derived impl would print
/// them into whatever `{:?}` they reached.
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct Tokens {
    /// Whose grant this is, and so which client refreshes it. Defaulted on
    /// read: a file sealed before providers existed has no such field, and is
    /// Google's.
    #[serde(default)]
    pub provider: Provider,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Which account, for a provider whose grant does not say: iCloud's is the
    /// device's, and a device can change its Apple ID under a workspace. The
    /// adapter refuses to sync when the account it reaches is not this one,
    /// which is what the OAuth tokens do for the other providers by being
    /// useless anywhere else. An opaque id (CloudKit's user record name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The user name a WebDAV server is signed in to with, at the folder
    /// `account` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// That user's password, sent to the server as HTTP Basic on every
    /// request and nowhere else: never to the webview, never into a log line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Zeroizing<String>>,
}

impl Tokens {
    /// The account as Settings names it (`SyncStatus::account`), for a
    /// provider whose account the user named: a folder's path, or a WebDAV
    /// folder's URL with the user name before it. Never the password.
    pub fn account_label(&self) -> Option<String> {
        let account = self.account.as_deref()?;
        Some(match (self.provider, self.user.as_deref()) {
            (Provider::WebDav, Some(user)) => format!("{user} · {account}"),
            _ => account.to_string(),
        })
    }
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Presence, never the value: that is all a log line needs to tell a
        // connected account from a bare one.
        let redacted = |token: Option<&str>| token.map(|_| "<redacted>");
        f.debug_struct("Tokens")
            .field("provider", &self.provider)
            .field("access_token", &redacted(self.access_token.as_deref()))
            .field("refresh_token", &redacted(self.refresh_token.as_deref()))
            .field("expires_at", &self.expires_at)
            .field("account", &redacted(self.account.as_deref()))
            .field("user", &redacted(self.user.as_deref()))
            .field(
                "password",
                &redacted(self.password.as_deref().map(|p| p.as_str())),
            )
            .finish()
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
}

fn other<E: std::fmt::Display>(e: E) -> Error {
    Error::Other(e.to_string())
}

// --- which client this build talks to ---

/// The OAuth client and redirect this platform uses. Resolved per call rather
/// than cached: it is three string reads, and a cache would only add a way for
/// the two halves of the mobile flow to disagree.
struct Credentials {
    client_id: String,
    redirect_uri: String,
    /// Desktop clients ship a (non-confidential) secret. A phone's client is
    /// a public client and must never send one, so this stays `None` there.
    secret: Option<String>,
}

/// The error a sign-in or refresh fails with when this build has no client for
/// `config`'s provider.
pub(crate) fn no_client(config: &OAuthConfig) -> Error {
    Error::Other(config.no_client.into())
}

#[cfg(desktop)]
impl Credentials {
    /// The client alone. The redirect is left empty because it depends on the
    /// port the consent flow's listener lands on ([`Credentials::with_loopback`]);
    /// a token refresh, the other caller, never sends one.
    fn resolve(_app: &AppHandle, config: &OAuthConfig) -> Result<Self> {
        Ok(Self {
            client_id: (config.client_id)().ok_or_else(|| no_client(config))?,
            redirect_uri: String::new(),
            secret: (config.client_secret)(),
        })
    }

    /// Address the redirect at the loopback listener bound to `port`.
    fn with_loopback(mut self, port: u16) -> Self {
        self.redirect_uri = loopback_redirect_uri(port);
        self
    }
}

#[cfg(mobile)]
impl Credentials {
    /// A phone's client is public: no secret, and the client id and redirect
    /// come from the provider's own reading of the deep-link configuration
    /// ([`OAuthConfig::mobile_client`]).
    fn resolve(app: &AppHandle, config: &OAuthConfig) -> Result<Self> {
        let (client_id, redirect_uri) = (config.mobile_client)(app)?;
        Ok(Self {
            client_id,
            redirect_uri,
            secret: None,
        })
    }
}

/// Whether a deep link is *this build's* OAuth redirect for `provider` — the
/// configured scheme and path exactly — rather than some other URL the app was
/// opened with. Says nothing about which request it answers; [`parse_redirect`]
/// does.
#[cfg(mobile)]
pub fn redirect_matches(app: &AppHandle, provider: Provider, url: &Url) -> bool {
    provider.oauth().is_some_and(|config| {
        Credentials::resolve(app, config).is_ok_and(|c| matches_redirect_uri(url, &c.redirect_uri))
    })
}

/// Whether a deep link is `provider`'s "the user cancelled" landing for this
/// build (see [`OAuthConfig::mobile_cancel_uri`]). Like [`redirect_matches`],
/// it says nothing about which request it ends; the caller decides that.
#[cfg(mobile)]
pub fn cancel_matches(app: &AppHandle, provider: Provider, url: &Url) -> bool {
    provider
        .oauth()
        .and_then(|config| (config.mobile_cancel_uri)(app))
        .is_some_and(|uri| matches_redirect_uri(url, &uri))
}

/// `provider`'s OAuth client, for a flow that cannot do without one. A
/// provider that has no sign-in of its own (iCloud) never reaches these flows
/// — [`device_account_tokens`] is its connect, and nothing refreshes a token
/// it does not hold — so this is a programming error surfaced, not a case.
fn oauth_config(provider: Provider) -> Result<&'static OAuthConfig> {
    provider.oauth().ok_or_else(|| {
        Error::Other(format!(
            "{} has no sign-in of its own",
            provider.display_name()
        ))
    })
}

/// `url` is `redirect_uri` plus, at most, a query: same scheme (schemes are
/// case-insensitive, and the `url` crate lowercases the parsed one), the same
/// host where the URI has one (Dropbox's `db-<key>://2/token`; Google's has
/// none) and the same path. A prefix match on the scheme would accept every
/// Google client's redirect, not just ours.
#[cfg(any(mobile, test))]
fn matches_redirect_uri(url: &Url, redirect_uri: &str) -> bool {
    Url::parse(redirect_uri).is_ok_and(|expected| {
        url.scheme().eq_ignore_ascii_case(expected.scheme())
            && url.host_str() == expected.host_str()
            && url.path() == expected.path()
    })
}

// --- token persistence (encrypted `auth/<provider>.swftx`) ---

/// The encrypted token file, and the connection generation that says which
/// account the tokens in it belong to.
///
/// The two move together — a disconnect deletes and bumps, a password change's
/// re-seal rewrites and bumps — and a refresh's write-back is only allowed if
/// the generation it read is still the one on the file. So they are paired
/// here, and every transition takes the generation's mutex for its whole
/// length: a bare compare would leave a gap between it and the write for a
/// disconnect to land in. On a plain path rather than an `AppHandle`, so the
/// transitions can be exercised against a scratch directory.
struct TokenFile<'a> {
    /// The workspace directory the file lives in.
    dir: std::path::PathBuf,
    /// Whose file this is, which names it ([`Provider::token_file_name`]).
    provider: Provider,
    /// `AppState::sync_generation` in the app; a bare mutex in a test.
    generation: &'a std::sync::Mutex<u64>,
}

impl<'a> TokenFile<'a> {
    fn new(
        dir: std::path::PathBuf,
        provider: Provider,
        generation: &'a std::sync::Mutex<u64>,
    ) -> Self {
        Self {
            dir,
            provider,
            generation,
        }
    }

    /// The active workspace's token file — whichever provider's it holds, at
    /// most one — and the app's connection generation. For the transitions
    /// that act on the file that is there: read, re-seal, disconnect.
    ///
    /// The provider is picked here, before any guard is held, so it is only a
    /// hint: a connect to the other provider can swap the file before the
    /// transition takes the guard. A read through a stale pick finds nothing,
    /// which is harmless; [`TokenFile::disconnect`] and [`TokenFile::reseal`]
    /// change the file, so they look again under the guard.
    fn of(app: &'a AppHandle) -> Result<Self> {
        let dir = storage::workspace_dir(app)?;
        let provider = storage::token_file_in(&dir).unwrap_or_default();
        Ok(Self::new(
            dir,
            provider,
            &app_state(app).inner().sync_generation,
        ))
    }

    /// `provider`'s token file in the active workspace, for a write: where
    /// tokens go is named by the tokens, not by whatever file was there.
    fn for_provider(app: &'a AppHandle, provider: Provider) -> Result<Self> {
        Ok(Self::new(
            storage::workspace_dir(app)?,
            provider,
            &app_state(app).inner().sync_generation,
        ))
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.join(self.provider.token_file_name())
    }

    fn read(&self, cryptor: &Cryptor) -> Option<Tokens> {
        read_sealed(&self.path(), cryptor)
    }

    /// Seal the tokens under `cryptor` and write them over this provider's
    /// file. Atomic, so a crash mid-write leaves the previous grant rather than
    /// a truncated file that reads as "not connected" — and owner-only from
    /// creation. The caller holds the generation guard.
    ///
    /// Refused for a provider that may not carry this lockbox
    /// ([`ensure_carries`]), as a connect is. A write-back resolves its
    /// directory when it lands, which can be after a switch: a refresh begun
    /// in one of the user's lockboxes must not leave its account in an org
    /// lockbox that was opened meanwhile.
    fn write(&self, cryptor: &Cryptor, tokens: &Tokens) -> Result<()> {
        ensure_carries(&self.dir, self.provider)?;
        storage::atomic_write_private(&self.path(), seal(cryptor, tokens)?.as_bytes())
    }

    /// Write a connection's tokens — a fresh consent's, not a refresh — making
    /// this provider's file the workspace's only one.
    ///
    /// Any other provider's file goes in the same step, under the guard, and
    /// *before* the write: a crash between the two leaves no connection rather
    /// than two, and the file's name is what says which provider a locked
    /// workspace syncs through. When one did go, the generation moves exactly
    /// as [`TokenFile::disconnect`] moves it — that file's connection has ended,
    /// and a refresh of it still in flight must not write it back beside this
    /// one. Replacing this provider's own file moves nothing, as it never did:
    /// the generation is what autojoin and a workspace restore read as "the
    /// account was disconnected".
    fn connect(&self, cryptor: &Cryptor, tokens: &Tokens) -> Result<()> {
        ensure_carries(&self.dir, self.provider)?;
        let sealed = seal(cryptor, tokens)?;
        let mut generation = self.generation.lock().unwrap();
        if storage::remove_other_token_files_in(&self.dir, self.provider)? {
            *generation += 1;
        }
        storage::atomic_write_private(&self.path(), sealed.as_bytes())
    }

    /// The tokens together with the generation they belong to, read as one:
    /// the pair is what a write-back is later judged against, and reading them
    /// separately would let a disconnect slip between and hand back tokens
    /// stamped with a generation that never held them.
    fn snapshot(&self, cryptor: &Cryptor) -> Result<(u64, Tokens)> {
        let generation = self.generation.lock().unwrap();
        let tokens = self.read(cryptor).ok_or(Error::SyncNotConfigured)?;
        Ok((*generation, tokens))
    }

    /// Bump the generation and delete the token file under one hold of the
    /// guard, so a refresh's write-back and a re-seal (which take the same
    /// guard) either see the old generation and finish before this runs, or
    /// see the new one and leave the file gone.
    ///
    /// Every provider's file, not just this one's: whichever was picked before
    /// the guard was taken may have been replaced by a connect to the other
    /// provider since, and "disconnected" means no token file at all. An error
    /// means a file is still on disk.
    fn disconnect(&self) -> Result<()> {
        let mut generation = self.generation.lock().unwrap();
        *generation += 1;
        for provider in Provider::ALL {
            storage::remove_if_present(&self.dir.join(provider.token_file_name()))?;
        }
        Ok(())
    }

    /// Read with `old` and write back with `new`, under the guard so a
    /// disconnect cannot land between them and have its delete undone by the
    /// write.
    ///
    /// The generation moves too, exactly as [`TokenFile::disconnect`] moves it:
    /// a sync run that captured the *old* cryptor can be awaiting a token
    /// refresh right now, and its write-back would re-seal the file under the
    /// key the change just retired — leaving credentials no later unlock could
    /// decrypt. Bumping here makes that write-back's
    /// [`TokenFile::persist_if_current`] return `Ok(false)`, so the in-flight
    /// run winds down and leaves the freshly re-sealed file alone.
    ///
    /// Which provider's file to re-seal is decided under the guard, not taken
    /// from `self`: a connect to the other provider may have replaced the file
    /// since this one was picked, and the file there now is the one the new
    /// key has to open.
    ///
    /// No file is no connection to re-seal: nothing is written and the
    /// generation stands.
    fn reseal(&self, old: &Cryptor, new: &Cryptor) -> Result<()> {
        let mut generation = self.generation.lock().unwrap();
        let Some(provider) = storage::token_file_in(&self.dir) else {
            return Ok(());
        };
        let present = Self::new(self.dir.clone(), provider, self.generation);
        let Some(tokens) = present.read(old) else {
            return Ok(());
        };
        present.write(new, &tokens)?;
        *generation += 1;
        Ok(())
    }

    /// Write the tokens if the connection they belong to is still
    /// `generation`, and say whether it was. `false` means the token file
    /// moved out from under `generation` — disconnected, or re-sealed by a
    /// password change — and nothing was written; whatever the tokens were for
    /// is the caller's to wind down.
    fn persist_if_current(
        &self,
        cryptor: &Cryptor,
        tokens: &Tokens,
        generation: u64,
    ) -> Result<bool> {
        let current = self.generation.lock().unwrap();
        if *current != generation {
            return Ok(false);
        }
        self.write(cryptor, tokens)?;
        Ok(true)
    }
}

/// `tokens` as the token file holds them: JSON, sealed under the vault key.
fn seal(cryptor: &Cryptor, tokens: &Tokens) -> Result<String> {
    cryptor.encrypt(&serde_json::to_string(tokens)?)
}

/// The tokens sealed in the file at `path`, if there are any to read. An
/// absent, empty or undecryptable file all mean the same thing — not connected
/// — so none of them is an error.
fn read_sealed(path: &std::path::Path, cryptor: &Cryptor) -> Option<Tokens> {
    let blob = storage::read_file(path).ok().filter(|b| !b.is_empty())?;
    let json = cryptor.decrypt(&blob).ok()?;
    serde_json::from_str(&json).ok()
}

pub fn read_tokens(app: &AppHandle, cryptor: &Cryptor) -> Option<Tokens> {
    TokenFile::of(app).ok()?.read(cryptor)
}

/// [`read_tokens`] from a named workspace directory rather than the active
/// workspace's — the twin of [`write_tokens_in`], for a caller acting on a
/// workspace that is very likely locked (`commands::workspace::workspace_delete`).
///
/// Strict where [`read_sealed`] shrugs: `Ok(None)` is no token file at all, and
/// every other failure is an error. That caller is about to delete the only
/// copy of these credentials, and a file it could not read is not a workspace
/// that never connected — folding the two together would leave the vault's pack
/// live on Drive and take the workspace needed to retry the delete with it.
///
/// Whichever provider's file the workspace holds is the one read: the name
/// says whose it is, before anything is unsealed.
///
/// Each file is tried by opening it, not by `Path::exists()` as the lookups
/// for a *status* do (`storage::token_file_in`): `exists` answers `false` for
/// a directory this process cannot search, and here that would read as "never
/// connected" and let the delete go ahead with the vault's pack still live.
/// Only "no such file" is absence; every other failure is an error.
pub fn read_tokens_in(dir: &std::path::Path, cryptor: &Cryptor) -> Result<Option<Tokens>> {
    for provider in Provider::ALL {
        let blob = match std::fs::read_to_string(dir.join(provider.token_file_name())) {
            Ok(blob) => blob,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        // An empty file is a write that did not finish, not an absent one: the
        // grant it was meant to hold may still be live at the provider.
        if blob.trim().is_empty() {
            return Err(Error::Other(unreadable_tokens_error(provider)));
        }
        let json = cryptor
            .decrypt(&blob)
            .map_err(|_| Error::Other(unreadable_tokens_error(provider)))?;
        let tokens = serde_json::from_str(&json)
            .map_err(|_| Error::Other(unreadable_tokens_error(provider)))?;
        return Ok(Some(tokens));
    }
    Ok(None)
}

// One message for every way the file can be there and unusable: the user can
// do the same thing about all of them, and none of them says which vault key
// or which byte was wrong.
fn unreadable_tokens_error(provider: Provider) -> String {
    format!(
        "this lockbox's saved {} could not be read",
        provider.account_phrase()
    )
}

/// Seal the tokens under `cryptor` and write them, to the file their provider
/// names — the workspace's only token file from then on
/// ([`TokenFile::connect`]).
///
/// Crate-visible because first-run onboarding holds tokens in memory long
/// before a vault key exists to seal them with, and persists them only once the
/// restore or create it is driving has produced one.
pub fn write_tokens(app: &AppHandle, cryptor: &Cryptor, tokens: &Tokens) -> Result<()> {
    TokenFile::for_provider(app, tokens.provider)?.connect(cryptor, tokens)
}

/// [`write_tokens`] into a named workspace directory rather than the active
/// workspace's, for a vault being added beside the open one. Exclusive the same
/// way ([`storage::write_token_file_in`]); no generation to move, since no
/// refresh runs against a workspace that is not the active one.
pub fn write_tokens_in(dir: &std::path::Path, cryptor: &Cryptor, tokens: &Tokens) -> Result<()> {
    ensure_carries(dir, tokens.provider)?;
    storage::write_token_file_in(dir, tokens.provider, &seal(cryptor, tokens)?)
}

/// Refuse to make `provider` the account of the lockbox in `dir` unless it may
/// carry it ([`Provider::carries`]): a Rowel Server for a lockbox whose key
/// that server holds, storage of the user's own for every other.
///
/// Asked by every write of a lockbox's account, before it touches a file —
/// the two that give it one, and the write-back of a refresh or a re-seal
/// ([`TokenFile::write`]) — so no flow that hands an account on has to know
/// the rule to keep it. The lockbox's side is its KDF sidecar, which every
/// one of them has written by then.
fn ensure_carries(dir: &std::path::Path, provider: Provider) -> Result<()> {
    let server_held = crate::workspace::is_server_held(dir);
    if provider.carries(server_held) {
        return Ok(());
    }
    // Surfaced verbatim where a connect fails, so each reads as a sentence.
    Err(Error::Other(if server_held {
        format!(
            "an org lockbox syncs through its Rowel Server and never through {}",
            provider.subject()
        )
    } else {
        format!(
            "a lockbox of your own never syncs through a {}",
            provider.display_name()
        )
    }))
}

/// Which provider the active workspace syncs through, read off its token
/// file's name — no key needed. A workspace with none reads as Google's, the
/// provider every file without a name was written for; nothing that reads
/// this gets as far as a network call without the file there anyway.
pub fn sealed_provider(app: &AppHandle) -> Provider {
    storage::workspace_dir(app)
        .ok()
        .and_then(|dir| storage::token_file_in(&dir))
        .unwrap_or_default()
}

/// Whether the open workspace has an account to sync through: a sealed file
/// holding a grant — or, for a provider whose account is the device's own
/// (iCloud), holding nothing but the provider's name, which is all there is.
pub fn is_configured(app: &AppHandle, cryptor: &Cryptor) -> bool {
    read_tokens(app, cryptor).is_some_and(|tokens| holds_an_account(&tokens))
}

/// Whether `tokens` are an account at all: a grant for a provider that signs
/// in, or merely the name of one that does not.
pub(super) fn holds_an_account(tokens: &Tokens) -> bool {
    !tokens.provider.signs_in_with_oauth()
        || tokens.access_token.is_some()
        || tokens.refresh_token.is_some()
}

/// Forget the account: the token file goes, so nothing survives to mint a new
/// access token with. Keeping the refresh token here (as the legacy client did)
/// meant the next unlock read the file back as "configured" and auto-sync
/// uploaded to an account the user had just disconnected.
///
/// Local only: the grant at Google is left alone, because revoking it would
/// retire every token for the account and client — other workspaces', other
/// devices' — and a workspace cannot know who else holds one (see
/// `commands::sync::sync_disconnect`).
///
/// A failed delete is an error, not a shrug: the refresh token is still on disk
/// and still usable, so the only honest answer is that the account is *not*
/// disconnected.
///
/// The generation and the file move together ([`TokenFile::disconnect`]), so
/// an in-flight refresh cannot put the file back.
pub fn disconnect(app: &AppHandle) -> Result<()> {
    TokenFile::of(app)?.disconnect()
}

/// Re-seal the token file under `new` — a password change moved the vault key
/// it was sealed with. See [`TokenFile::reseal`]: the connection generation
/// moves with it, so a refresh that captured the old cryptor cannot write the
/// file back under the key the change just retired.
pub fn reseal_tokens(app: &AppHandle, old: &Cryptor, new: &Cryptor) -> Result<()> {
    TokenFile::of(app)?.reseal(old, new)
}

// --- OAuth flow ---

/// One consent request in flight: the PKCE verifier the code will be redeemed
/// with, and the `state` nonce the redirect has to echo to be believed.
pub struct Started {
    pub verifier: String,
    pub state: String,
}

// Send the user to the provider's consent page, and hand back what the
// redirect will need to be recognised and redeemed.
fn open_consent(
    app: &AppHandle,
    config: &OAuthConfig,
    credentials: &Credentials,
) -> Result<Started> {
    let started = Started {
        verifier: gen_nonce(),
        state: gen_nonce(),
    };
    let url = auth_url(
        config,
        credentials,
        &challenge(&started.verifier),
        &started.state,
    )?;
    app.opener().open_url(url, None::<&str>).map_err(other)?;
    Ok(started)
}

/// Desktop: open the browser and block on the loopback listener until the
/// provider redirects to it, then exchange the code — handing the tokens back
/// rather than writing them.
///
/// Every connect is keyless: onboarding has no vault yet, and a sync connect
/// on an open vault first asks what the account holds before the tokens are
/// sealed under it (`commands::sync::sync_adopt_pending`). Blocking (the
/// loopback listener): call it off the main thread.
///
/// The flow belongs to `attempt`, the setup attempt the caller began: Cancel,
/// Go back and a new connect all move `AppState::setup_attempt` past it, and
/// the listener gives up as soon as it sees that — rather than holding its port
/// until [`CONSENT_TIMEOUT`], which for a provider with a few registered ports
/// (Dropbox) would let abandoned attempts lock out the next one.
///
/// The caller's number, not one read here: this runs on a worker thread the
/// caller scheduled, and a cancel landing before it starts would otherwise be
/// read as the live attempt and missed.
#[cfg(desktop)]
pub fn obtain_tokens(app: &AppHandle, provider: Provider, attempt: u64) -> Result<Tokens> {
    let cancelled = || superseded(&app_state(app).setup_attempt, attempt);

    // No consent page to open: the device's own account is the grant, or the
    // folder the user picks is. A cancel racing this is still honoured — the
    // caller drops a result for an attempt that is no longer current.
    let Some(config) = provider.oauth() else {
        return match provider {
            Provider::Folder => super::providers::folder::pick(app),
            _ => device_account_tokens(provider),
        };
    };
    let listener = bind_loopback(config.loopback_ports)?;
    let port = listener.local_addr()?.port();
    let credentials = Credentials::resolve(app, config)?.with_loopback(port);
    // A consent page for a dead attempt would ask the user to approve a
    // sign-in nothing is waiting for.
    if cancelled() {
        return Err(sign_in_cancelled());
    }
    let started = open_consent(app, config, &credentials)?;
    let code = listen_for_code(&listener, &started.state, provider, cancelled)?;
    let client = super::http_client();
    tauri::async_runtime::block_on(exchange_code(
        &client,
        config,
        &credentials,
        &code,
        &started.verifier,
    ))
}

/// Whether `attempt` is no longer the live setup attempt `counter` holds: a
/// cancel, a Go back or a newer connect has moved it on.
#[cfg(desktop)]
fn superseded(counter: &std::sync::atomic::AtomicU64, attempt: u64) -> bool {
    counter.load(std::sync::atomic::Ordering::SeqCst) != attempt
}

#[cfg(desktop)]
fn sign_in_cancelled() -> Error {
    Error::Other("sign-in cancelled".into())
}

/// The consent flow's listener, bound before the browser opens: the redirect
/// then names a port this process actually holds, and two attempts (or two
/// apps) can never fight over one.
///
/// On a port the OS picks, when the provider allows any; otherwise on the
/// first of its registered ports that is free — one already taken by another
/// app is skipped rather than shared.
#[cfg(desktop)]
pub(crate) fn bind_loopback(ports: &[u16]) -> Result<TcpListener> {
    if ports.is_empty() {
        return TcpListener::bind((HOST, 0)).map_err(other);
    }
    ports
        .iter()
        .find_map(|&port| TcpListener::bind((HOST, port)).ok())
        .ok_or_else(|| {
            Error::Other("every port the sign-in can return to is in use; try again".into())
        })
}

/// The "tokens" of a provider whose account is the device's own (iCloud): the
/// twin of [`obtain_tokens`] for a connect with no consent page. There is no
/// grant to hold, only *which* account this is — the device has to have one
/// at all (a workspace sealed to iCloud on a device signed out of it would
/// fail every run from then on), and the adapter holds every later run to the
/// same one ([`Tokens::account`]). Blocking (the account query is a round
/// trip to the system): call it off the main thread, on the blocking pool
/// like every consent.
pub fn device_account_tokens(provider: Provider) -> Result<Tokens> {
    let account = match provider {
        Provider::ICloud => {
            tauri::async_runtime::block_on(super::providers::icloud::check_account())?
        }
        Provider::GoogleDrive | Provider::Dropbox => {
            return Err(Error::Other(format!(
                "{} is connected by signing in, not from the device",
                provider.display_name()
            )));
        }
        Provider::Folder => {
            return Err(Error::Other(
                "a folder is connected by choosing it on this computer".into(),
            ));
        }
        Provider::WebDav => {
            return Err(Error::Other(
                "a WebDAV server is connected with its address, a user name and a password".into(),
            ));
        }
        // Its token file is written by the org lockbox flow, which knows the
        // server; the device has no account of its own to name here.
        Provider::RowelServer => {
            return Err(Error::Other(
                "a Rowel Server lockbox is connected from Settings › Lockboxes, not from the \
                 device"
                    .into(),
            ));
        }
    };
    Ok(Tokens {
        provider,
        account: Some(account),
        ..Tokens::default()
    })
}

/// Mobile, first half: open `provider`'s consent page and hand back what the
/// caller must keep until the redirect arrives.
#[cfg(mobile)]
pub fn begin(app: &AppHandle, provider: Provider) -> Result<Started> {
    let config = oauth_config(provider)?;
    open_consent(app, config, &Credentials::resolve(app, config)?)
}

/// Mobile, second half: exchange a code [`parse_redirect`] accepted, handing
/// the tokens back rather than writing them — the twin of [`obtain_tokens`].
/// Async: this runs off the URL-open callback, not on it.
#[cfg(mobile)]
pub async fn exchange_for_tokens(
    app: &AppHandle,
    provider: Provider,
    code: &str,
    verifier: &str,
) -> Result<Tokens> {
    let config = oauth_config(provider)?;
    let credentials = Credentials::resolve(app, config)?;
    exchange_code(&super::http_client(), config, &credentials, code, verifier).await
}

/// Read a redirect URL as the answer to the request identified by `state`.
///
/// The nonce is checked before anything else is believed: a URL without it, or
/// with someone else's, is [`Redirect::Foreign`] no matter what code or error
/// it carries.
pub fn parse_redirect(url: &Url, state: &str) -> Redirect {
    let mut code = None;
    let mut error = None;
    let mut echoed = None;
    for (key, value) in url.query_pairs() {
        match &*key {
            "code" => code = Some(value.into_owned()),
            "error" => error = Some(value.into_owned()),
            "state" => echoed = Some(value.into_owned()),
            _ => {}
        }
    }
    if echoed.as_deref() != Some(state) {
        return Redirect::Foreign;
    }
    match code {
        Some(code) => Redirect::Code(code),
        None => Redirect::Denied(
            error.unwrap_or_else(|| "Authorization was cancelled or failed".into()),
        ),
    }
}

// Return a valid access token, refreshing it if expired.
pub async fn access_token(client: &Client, app: &AppHandle, cryptor: &Cryptor) -> Result<String> {
    // Which connection these tokens belong to, read before they are. A refresh
    // awaits a network round trip between the read and the write-back, and no
    // lock is held across it (this codebase never holds one across a network
    // call — see `AppState::workspace_lock`), so a disconnect can delete the
    // token file in that window; the generation is what lets the write-back
    // notice.
    let (generation, mut tokens) = TokenFile::of(app)?.snapshot(cryptor)?;
    // Asked before the call, because that is what says whether the file on
    // disk is now out of date — afterwards the tokens look fresh either way.
    let refreshing = needs_refresh(&tokens);
    let token = fresh_access_token(client, app, &mut tokens).await?;
    // Skipping the write is the whole point: it would undo the disconnect that
    // deleted the file, or re-seal it under the key a password change just
    // retired. The caller still gets this token for the request it is in the
    // middle of, which is harmless — either way nothing after this refreshes
    // against the stale file again.
    if refreshing && !persisted_if_current(app, cryptor, &tokens, generation)? {
        log::info!(
            "the {} connection moved on mid-refresh; not writing the refreshed tokens back",
            tokens.provider.display_name()
        );
    }
    Ok(token)
}

/// [`TokenFile::persist_if_current`] on the active workspace's token file:
/// write the tokens if the connection they belong to is still `generation`,
/// and say whether it was.
pub(crate) fn persisted_if_current(
    app: &AppHandle,
    cryptor: &Cryptor,
    tokens: &Tokens,
    generation: u64,
) -> Result<bool> {
    TokenFile::for_provider(app, tokens.provider)?.persist_if_current(cryptor, tokens, generation)
}

/// How a store reaches its account's credentials — the two ways tokens are
/// held, as one value an adapter is built with ([`super::store_for`]).
pub enum Auth {
    /// The active workspace's sealed file: read per call, and refreshes
    /// written back if the connection generation still matches
    /// ([`access_token`]).
    Sealed { app: AppHandle, cryptor: Cryptor },
    /// Tokens held in memory — consent's result, or a workspace's file unsealed
    /// by a caller acting on it from outside: refreshed in place, and handed
    /// back afterwards ([`Auth::into_tokens`]). The app is for the refresh,
    /// which needs the platform's OAuth client.
    Pending {
        app: AppHandle,
        tokens: std::sync::Mutex<Tokens>,
    },
}

impl Auth {
    pub fn pending(app: &AppHandle, tokens: Tokens) -> Self {
        Auth::Pending {
            app: app.clone(),
            tokens: std::sync::Mutex::new(tokens),
        }
    }

    /// Whose account this is: the tokens' own say for pending ones, the token
    /// file's name for the sealed one.
    pub fn provider(&self) -> Provider {
        match self {
            Auth::Sealed { app, .. } => sealed_provider(app),
            Auth::Pending { tokens, .. } => tokens.lock().unwrap().provider,
        }
    }

    /// The app both arms carry, for an adapter whose credentials are not in
    /// the tokens at all but in the install's own sealed files (the Rowel
    /// Server's member session, `org::connections`).
    pub fn app(&self) -> &AppHandle {
        match self {
            Auth::Sealed { app, .. } | Auth::Pending { app, .. } => app,
        }
    }

    /// The account these credentials were bound to, for a provider that
    /// records one ([`Tokens::account`]); `None` for one whose grant is the
    /// binding, or for a file that predates the field.
    pub fn bound_account(&self) -> Option<String> {
        self.tokens().and_then(|t| t.account)
    }

    /// The tokens as they stand: the sealed file's, read now, or the pending
    /// copy. For an adapter whose credential is the whole record rather than
    /// an access token (a WebDAV server's user name and password).
    pub fn tokens(&self) -> Option<Tokens> {
        match self {
            Auth::Sealed { app, cryptor } => read_tokens(app, cryptor),
            Auth::Pending { tokens, .. } => Some(tokens.lock().unwrap().clone()),
        }
    }

    /// A valid access token, refreshed if needed.
    pub async fn access_token(&self, client: &Client) -> Result<String> {
        match self {
            Auth::Sealed { app, cryptor } => access_token(client, app, cryptor).await,
            Auth::Pending { app, tokens } => {
                // A copy across the round trip, put back afterwards: no lock
                // is held across a network call. One caller drives a pending
                // store at a time, so nothing else writes in between.
                let mut held = tokens.lock().unwrap().clone();
                let token = fresh_access_token(client, app, &mut held).await;
                *tokens.lock().unwrap() = held;
                token
            }
        }
    }

    /// The pending tokens as the refreshes left them; `None` for sealed ones.
    pub fn into_tokens(self) -> Option<Tokens> {
        match self {
            Auth::Sealed { .. } => None,
            Auth::Pending { tokens, .. } => Some(tokens.into_inner().unwrap()),
        }
    }
}

fn app_state(app: &AppHandle) -> tauri::State<'_, crate::state::AppState> {
    use tauri::Manager;
    app.state::<crate::state::AppState>()
}

/// A valid access token for `tokens`, refreshing them *in place* if the one
/// they hold has expired.
///
/// Where they came from and whether they are ever written back is the caller's
/// business: [`access_token`] reads and rewrites the encrypted token file,
/// while onboarding holds the only copy in memory and has nowhere to write it
/// until a vault exists.
///
/// The client refreshed against is the tokens' own provider's.
pub async fn fresh_access_token(
    client: &Client,
    app: &AppHandle,
    tokens: &mut Tokens,
) -> Result<String> {
    if needs_refresh(tokens) {
        let refresh_token = tokens
            .refresh_token
            .clone()
            .ok_or(Error::SyncNotConfigured)?;
        let config = oauth_config(tokens.provider)?;
        let fresh = refresh(
            client,
            config,
            &Credentials::resolve(app, config)?,
            &refresh_token,
        )
        .await?;
        tokens.access_token = fresh.access_token;
        tokens.expires_at = fresh.expires_at;
        // Google only re-issues a refresh token sometimes (Dropbox never
        // does); keeping the old one otherwise is what stops a refresh from
        // disconnecting the account.
        if fresh.refresh_token.is_some() {
            tokens.refresh_token = fresh.refresh_token;
        }
    }
    tokens.access_token.clone().ok_or(Error::SyncNotConfigured)
}

fn needs_refresh(tokens: &Tokens) -> bool {
    match tokens.expires_at {
        _ if tokens.access_token.is_none() => true,
        Some(expires_at) => expires_at <= chrono::Utc::now().timestamp() + 60,
        None => true,
    }
}

fn auth_url(
    config: &OAuthConfig,
    credentials: &Credentials,
    challenge: &str,
    state: &str,
) -> Result<String> {
    let mut url = Url::parse(config.auth_url).map_err(other)?;
    let mut query = url.query_pairs_mut();
    query
        .append_pair("client_id", &credentials.client_id)
        .append_pair("redirect_uri", &credentials.redirect_uri)
        .append_pair("response_type", "code");
    for (key, value) in config.consent_params {
        query.append_pair(key, value);
    }
    query
        .append_pair("state", state)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256");
    drop(query);
    Ok(url.into())
}

async fn exchange_code(
    client: &Client,
    config: &OAuthConfig,
    credentials: &Credentials,
    code: &str,
    verifier: &str,
) -> Result<Tokens> {
    let form = vec![
        ("code", code.to_string()),
        ("redirect_uri", credentials.redirect_uri.clone()),
        ("grant_type", "authorization_code".to_string()),
        ("code_verifier", verifier.to_string()),
    ];
    post_token(client, config, credentials, form).await
}

async fn refresh(
    client: &Client,
    config: &OAuthConfig,
    credentials: &Credentials,
    refresh_token: &str,
) -> Result<Tokens> {
    let form = vec![
        ("refresh_token", refresh_token.to_string()),
        ("grant_type", "refresh_token".to_string()),
    ];
    post_token(client, config, credentials, form).await
}

async fn post_token(
    client: &Client,
    config: &OAuthConfig,
    credentials: &Credentials,
    mut form: Vec<(&str, String)>,
) -> Result<Tokens> {
    form.push(("client_id", credentials.client_id.clone()));
    if let Some(secret) = &credentials.secret {
        form.push(("client_secret", secret.clone()));
    }
    let resp = client
        .post(config.token_url)
        .form(&form)
        .send()
        .await
        .map_err(other)?;
    let status = resp.status();
    let body = resp.text().await.map_err(other)?;
    if !status.is_success() {
        return Err(Error::Other(format!("OAuth token error {status}: {body}")));
    }
    let parsed: TokenResponse = serde_json::from_str(&body).map_err(other)?;
    Ok(Tokens {
        provider: config.provider,
        access_token: parsed.access_token,
        refresh_token: parsed.refresh_token,
        expires_at: parsed
            .expires_in
            .map(|s| chrono::Utc::now().timestamp() + s),
        // Named by the grant itself: a token is no use in any other account.
        account: None,
        ..Default::default()
    })
}

// --- PKCE ---

// 48 random bytes, url-safe: within the 43-128 characters PKCE allows a
// verifier, and more than enough for the `state` nonce.
/// A fresh PKCE verifier or `state` nonce: 48 random bytes, base64url.
pub(crate) fn gen_nonce() -> String {
    let mut bytes = [0u8; 48];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The S256 code challenge of `verifier`, as RFC 7636 spells it.
pub(crate) fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

// --- loopback listener (desktop) ---

/// `http://127.0.0.1:<port>/auth/callback`: the redirect a listener on `port`
/// answers at, which is what every loopback sign-in registers with its
/// authorization request.
#[cfg(desktop)]
pub(crate) fn loopback_redirect_uri(port: u16) -> String {
    format!("http://{HOST}:{port}{CALLBACK}")
}

// Block until the browser hits the callback, returning the auth code — or
// until `CONSENT_TIMEOUT` passes with no answer, which is an error like any
// other refusal and frees whatever the caller had marked pending. `cancelled`
// ends the wait early the same way: the caller has disowned the flow, and the
// listener (and its port) goes with it.
//
// `std` has no accept-with-timeout, so the listener is non-blocking and polled
// against the deadline. Browsers also open connections that are not the
// answer (a favicon request, a speculative connection that sends nothing), so
// anything that is not this request's answer — another path, or a callback
// that does not echo our `state` — is answered 404 and the wait goes on.
//
// Crate-visible for the one other loopback sign-in, the Rowel Server's
// (`org::connect`), which binds its own listener and exchanges its own code
// but waits for the redirect exactly as a provider's consent does.
#[cfg(desktop)]
pub(crate) fn listen_for_code(
    listener: &TcpListener,
    state: &str,
    provider: Provider,
    cancelled: impl Fn() -> bool,
) -> Result<String> {
    listen_for_code_until(
        listener,
        state,
        Instant::now() + CONSENT_TIMEOUT,
        provider,
        cancelled,
    )
}

#[cfg(desktop)]
fn listen_for_code_until(
    listener: &TcpListener,
    state: &str,
    deadline: Instant,
    provider: Provider,
    cancelled: impl Fn() -> bool,
) -> Result<String> {
    listener.set_nonblocking(true)?;
    loop {
        if cancelled() {
            return Err(sign_in_cancelled());
        }
        // Checked on every pass, connection or not: a local process that keeps
        // connecting without ever sending a request could otherwise hold the
        // flow open past the deadline, one read timeout at a time. The same
        // remaining time also bounds each read, so the last connection cannot
        // stretch the wait either.
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(Error::Other(format!(
                "{} sign-in took too long; try again",
                provider.account_name()
            )));
        };
        let (mut stream, _) = match listener.accept() {
            Ok(connection) => connection,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_POLL.min(remaining));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        // One connection gets `REQUEST_TIMEOUT` to send its request line, and
        // never more than what is left of the whole wait.
        let request_deadline = deadline.min(Instant::now() + REQUEST_TIMEOUT);
        let Some(request_line) = read_request_line(&stream, request_deadline, &cancelled)? else {
            continue;
        };

        // "GET /auth/callback?code=... HTTP/1.1"
        let path = request_line.split_whitespace().nth(1).unwrap_or("");
        if !path.starts_with(CALLBACK) {
            let _ = stream.write_all(NOT_FOUND.as_bytes());
            continue;
        }
        let Ok(url) = Url::parse(&format!("http://{HOST}{path}")) else {
            let _ = stream.write_all(NOT_FOUND.as_bytes());
            continue;
        };
        let code = match parse_redirect(&url, state) {
            Redirect::Code(code) => Ok(code),
            Redirect::Denied(error) => Err(Error::Other(error)),
            // Not the provider's answer to *our* request. Anything that can reach
            // this port — another local process, or a page in the same
            // browser — could otherwise end the sign-in with a bare hit on the
            // callback path, leaving the real redirect to a dead port. Treated
            // like any other unknown path: answered, and the wait goes on
            // until the real answer or the deadline.
            Redirect::Foreign => {
                let _ = stream.write_all(NOT_FOUND.as_bytes());
                continue;
            }
        };

        let _ = stream.write_all(response_html(code.as_ref().err(), provider).as_bytes());
        return code;
    }
}

// The first line of `stream`'s request, read in `ACCEPT_POLL` slices so that a
// connection sending nothing cannot hold off a cancel for a whole
// `REQUEST_TIMEOUT`: between slices the cancel and `until` are checked.
// `read_line` keeps what a timed-out slice read, so a line that arrives in
// pieces accumulates. `Ok(None)` is a connection that broke or ran out of time
// before finishing the line; the listener drops it and keeps waiting.
#[cfg(desktop)]
fn read_request_line(
    stream: &TcpStream,
    until: Instant,
    cancelled: &impl Fn() -> bool,
) -> Result<Option<String>> {
    use std::io::ErrorKind;
    // Some platforms hand the accepted socket the listener's non-blocking
    // flag; the reads below want a short timeout instead.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(ACCEPT_POLL))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        match reader.read_line(&mut line) {
            Ok(_) => return Ok(Some(line)),
            // A slice with nothing (more) to read: Unix reports it as
            // `WouldBlock`, Windows as `TimedOut`.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => return Ok(None),
        }
        if cancelled() {
            return Err(sign_in_cancelled());
        }
        if Instant::now() >= until {
            return Ok(None);
        }
    }
}

#[cfg(desktop)]
const NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

// The error shown on the page comes off the redirect's query string, so it is
// the provider's text but not ours: escaped rather than trusted.
#[cfg(desktop)]
fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(desktop)]
fn response_html(error: Option<&Error>, provider: Provider) -> String {
    let (status, body) = match error {
        None => (
            "200 OK",
            format!(
                "<h2>You've successfully connected!</h2><p>You may now close this window and return to {APP_NAME}.</p>"
            ),
        ),
        Some(error) => (
            "400 Bad Request",
            format!(
                "<h2>Failed to connect your {} account.</h2><p>{}</p>",
                provider.display_name(),
                escape_html(&error.to_string())
            ),
        ),
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n\
         <!doctype html><html><body style=\"font-family:sans-serif;text-align:center;padding:64px\">{body}</body></html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // An OAuth provider's file is an account only while it holds a grant —
    // what stops a disconnect-by-emptying from reading back as connected —
    // while iCloud's never holds one and is an account by its name alone.
    #[test]
    fn an_account_is_a_grant_or_a_provider_that_needs_none() {
        let empty = |provider| Tokens {
            provider,
            ..Tokens::default()
        };
        assert!(!holds_an_account(&empty(Provider::GoogleDrive)));
        assert!(!holds_an_account(&empty(Provider::Dropbox)));
        assert!(holds_an_account(&empty(Provider::ICloud)));
        assert!(holds_an_account(&empty(Provider::Folder)));
        assert!(holds_an_account(&Tokens {
            refresh_token: Some("r".into()),
            ..empty(Provider::Dropbox)
        }));
        assert!(holds_an_account(&Tokens {
            access_token: Some("a".into()),
            ..empty(Provider::GoogleDrive)
        }));
    }

    // The account id rides in the sealed file beside the grant, and a file
    // sealed before there was one reads back without it rather than failing.
    #[test]
    fn the_bound_account_round_trips_through_the_token_file() {
        let tokens = Tokens {
            provider: Provider::ICloud,
            account: Some("_1a2b3c".into()),
            ..Tokens::default()
        };
        let json = serde_json::to_string(&tokens).unwrap();
        assert!(json.contains("\"account\":\"_1a2b3c\""));
        assert!(!json.contains("access_token"));
        let back: Tokens = serde_json::from_str(&json).unwrap();
        assert_eq!(back.account.as_deref(), Some("_1a2b3c"));

        let old: Tokens =
            serde_json::from_str(r#"{"provider":"dropbox","refresh_token":"r"}"#).unwrap();
        assert_eq!(old.account, None);
        // Never in a log line.
        assert!(!format!("{tokens:?}").contains("_1a2b3c"));
    }

    // A WebDAV server's sign-in is the record itself: the folder's URL, the
    // user name and the password, sealed together. The label Settings shows
    // has the first two and never the third, and no other provider's file
    // gains the fields.
    #[test]
    fn a_webdav_sign_in_round_trips_and_its_password_is_shown_nowhere() {
        let tokens = Tokens {
            provider: Provider::WebDav,
            account: Some("https://cloud.example.com/dav/".into()),
            user: Some("alex".into()),
            password: Some(Zeroizing::new("hunter2".into())),
            ..Tokens::default()
        };
        let json = serde_json::to_string(&tokens).unwrap();
        assert_eq!(
            json,
            r#"{"provider":"webDav","account":"https://cloud.example.com/dav/","user":"alex","password":"hunter2"}"#
        );
        let back: Tokens = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.password.as_deref().map(|p| p.as_str()),
            Some("hunter2")
        );
        assert!(holds_an_account(&back));

        assert_eq!(
            tokens.account_label().as_deref(),
            Some("alex · https://cloud.example.com/dav/")
        );
        assert!(!format!("{tokens:?}").contains("hunter2"));
        assert!(!format!("{tokens:?}").contains("alex"));

        let folder = Tokens {
            provider: Provider::Folder,
            account: Some("/Volumes/Share".into()),
            ..Tokens::default()
        };
        assert_eq!(folder.account_label().as_deref(), Some("/Volumes/Share"));
        assert!(!serde_json::to_string(&folder).unwrap().contains("password"));
    }

    // Only a provider without a sign-in can be connected from the device; an
    // OAuth provider asked this way is a programming error, said plainly.
    #[test]
    fn oauth_providers_are_not_connected_from_the_device() {
        for provider in [Provider::GoogleDrive, Provider::Dropbox] {
            let err = device_account_tokens(provider).unwrap_err().to_string();
            assert!(err.contains(provider.display_name()), "{err}");
            assert!(oauth_config(provider).is_ok());
        }
        assert!(oauth_config(Provider::ICloud).is_err());
    }

    #[test]
    fn pkce_challenge_is_url_safe_sha256() {
        // Known RFC 7636 test vector.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn verifier_length_within_pkce_bounds() {
        let v = gen_nonce();
        assert!((43..=128).contains(&v.len()));
    }

    // The redirect follows the listener, not the other way round: whatever
    // port the OS hands out is the one Google is told to come back to.
    #[cfg(desktop)]
    #[test]
    fn the_desktop_redirect_names_the_listeners_port() {
        let credentials = Credentials {
            client_id: "1-a.apps.googleusercontent.com".into(),
            redirect_uri: String::new(),
            secret: None,
        }
        .with_loopback(51234);
        assert_eq!(
            credentials.redirect_uri,
            "http://127.0.0.1:51234/auth/callback"
        );
    }

    // An answer that never comes is an error, not a thread parked forever.
    #[cfg(desktop)]
    #[test]
    fn a_listener_nobody_connects_to_gives_up() {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        // The real deadline is minutes; the loop's shape is what this checks,
        // so run it against a deadline that has already passed.
        let started = Instant::now();
        let result =
            listen_for_code_until(&listener, "nonce", started, Provider::GoogleDrive, || false);
        assert!(result.is_err());
        assert!(started.elapsed() < CONSENT_TIMEOUT);
    }

    // A flow the user walked away from (Cancel, Go back, another connect)
    // lets go of its port at once instead of holding it until the deadline:
    // Dropbox has only a few registered ports, and abandoned attempts sitting
    // on all of them would lock out the next sign-in.
    #[cfg(desktop)]
    #[test]
    fn a_cancelled_flow_frees_its_port_before_the_deadline() {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let canceller = {
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(150));
                cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            })
        };

        let started = Instant::now();
        let result = listen_for_code_until(
            &listener,
            "nonce",
            started + CONSENT_TIMEOUT,
            Provider::Dropbox,
            || cancel.load(std::sync::atomic::Ordering::SeqCst),
        );
        canceller.join().unwrap();

        match result {
            Err(Error::Other(why)) => assert!(why.contains("cancelled"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(listener);
        // The port is free for the next attempt.
        assert!(TcpListener::bind((HOST, port)).is_ok());
    }

    // A connection that opens and then says nothing (a browser's speculative
    // preconnect) must not hold off a cancel: the request line is read in
    // short slices with the cancel checked between them, so the listener
    // lets go of its port at once rather than after a full `REQUEST_TIMEOUT`.
    #[cfg(desktop)]
    #[test]
    fn a_silent_connection_does_not_delay_a_cancel() {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        // Connected before the listener polls, so its first accept is this
        // connection and the wait is spent in the read.
        let silent = std::net::TcpStream::connect(addr).unwrap();
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let canceller = {
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(150));
                cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            })
        };

        let started = Instant::now();
        let result = listen_for_code_until(
            &listener,
            "nonce",
            started + CONSENT_TIMEOUT,
            Provider::Dropbox,
            || cancel.load(std::sync::atomic::Ordering::SeqCst),
        );
        canceller.join().unwrap();

        match result {
            Err(Error::Other(why)) => assert!(why.contains("cancelled"), "{why}"),
            other => panic!("{other:?}"),
        }
        // Well inside the 10 s a single blocking read would have taken.
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(silent);
        drop(listener);
        assert!(TcpListener::bind(addr).is_ok());
    }

    // The short read slices must not cost a request line that arrives in
    // pieces slower than one slice: what a timed-out read got is kept.
    #[cfg(desktop)]
    #[test]
    fn a_request_line_split_across_read_slices_still_arrives_whole() {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let browser = std::thread::spawn(move || {
            let mut slow = std::net::TcpStream::connect(addr).unwrap();
            slow.write_all(b"GET /auth/callback?code=4/abc").unwrap();
            std::thread::sleep(ACCEPT_POLL * 5 / 2);
            slow.write_all(b"&state=nonce HTTP/1.1\r\n\r\n").unwrap();
            let mut answer = String::new();
            std::io::Read::read_to_string(&mut slow, &mut answer).unwrap();
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        });

        let code = listen_for_code_until(
            &listener,
            "nonce",
            Instant::now() + REQUEST_TIMEOUT,
            Provider::GoogleDrive,
            || false,
        );
        browser.join().unwrap();
        assert_eq!(code.unwrap(), "4/abc");
    }

    // `connect_pending` begins its attempt and schedules the flow; a Cancel
    // can land before that thread runs. The flow is handed the caller's
    // attempt rather than reading the counter itself, so it sees the cancel on
    // its first check, before any browser opens, instead of adopting the
    // cancel's number as its own.
    #[cfg(desktop)]
    #[test]
    fn an_attempt_cancelled_before_its_flow_starts_is_already_superseded() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let counter = AtomicU64::new(0);
        let attempt = counter.fetch_add(1, Ordering::SeqCst) + 1; // begin_attempt
        assert!(!superseded(&counter, attempt));
        counter.fetch_add(1, Ordering::SeqCst); // abandon_attempt, worker not yet run
        assert!(superseded(&counter, attempt));

        let listener = TcpListener::bind((HOST, 0)).unwrap();
        let started = Instant::now();
        let result = listen_for_code_until(
            &listener,
            "nonce",
            started + CONSENT_TIMEOUT,
            Provider::Dropbox,
            || superseded(&counter, attempt),
        );
        match result {
            Err(Error::Other(why)) => assert!(why.contains("cancelled"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    // A local process that keeps connecting but never sends a request must
    // not hold the flow open: each silent connection is bounded by what is
    // left of the deadline, not by a fresh read timeout of its own.
    #[cfg(desktop)]
    #[test]
    fn silent_connections_cannot_stretch_the_deadline() {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pest = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut held = Vec::new();
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Ok(stream) = std::net::TcpStream::connect(addr) {
                        held.push(stream);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            })
        };

        let deadline = Duration::from_millis(300);
        let started = Instant::now();
        let result = listen_for_code_until(
            &listener,
            "nonce",
            started + deadline,
            Provider::GoogleDrive,
            || false,
        );
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        pest.join().unwrap();

        assert!(result.is_err());
        // Well inside one `REQUEST_TIMEOUT`: the deadline, not the per-socket
        // read timeout, is what ended the wait.
        assert!(started.elapsed() < deadline + Duration::from_secs(2));
    }

    // A hit on the callback path that is not an answer to this request must
    // not end the flow: anything on the machine can reach the loopback port,
    // and the real redirect is still on its way.
    #[cfg(desktop)]
    #[test]
    fn a_foreign_callback_leaves_the_flow_waiting() {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let browser = std::thread::spawn(move || {
            let mut stray = std::net::TcpStream::connect(addr).unwrap();
            stray
                .write_all(b"GET /auth/callback?code=stray&state=someone-elses HTTP/1.1\r\n\r\n")
                .unwrap();
            // The server closes it after the 404, which is what ends this read.
            let mut answer = String::new();
            std::io::Read::read_to_string(&mut stray, &mut answer).unwrap();
            assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");

            let mut real = std::net::TcpStream::connect(addr).unwrap();
            real.write_all(b"GET /auth/callback?code=4/abc&state=nonce HTTP/1.1\r\n\r\n")
                .unwrap();
            let mut answer = String::new();
            std::io::Read::read_to_string(&mut real, &mut answer).unwrap();
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        });

        let code = listen_for_code_until(
            &listener,
            "nonce",
            Instant::now() + REQUEST_TIMEOUT,
            Provider::GoogleDrive,
            || false,
        );
        browser.join().unwrap();
        assert_eq!(code.unwrap(), "4/abc");
    }

    // Google's error text lands in the page as text, not as markup.
    #[cfg(desktop)]
    #[test]
    fn the_failure_page_escapes_the_error() {
        let page = response_html(
            Some(&Error::Other("<script>alert('x' & \"y\")</script>".into())),
            Provider::GoogleDrive,
        );
        assert!(
            page.contains("&lt;script&gt;alert(&#39;x&#39; &amp; &quot;y&quot;)&lt;/script&gt;")
        );
        assert!(!page.contains("<script>"));
    }

    #[test]
    fn the_consent_url_carries_the_state() {
        let credentials = Credentials {
            client_id: "1-a.apps.googleusercontent.com".into(),
            redirect_uri: "com.googleusercontent.apps.1-a:/oauth2redirect".into(),
            secret: None,
        };
        let config = oauth_config(Provider::GoogleDrive).unwrap();
        let url = Url::parse(&auth_url(config, &credentials, "chal", "nonce-1").unwrap()).unwrap();
        let state = url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned());
        assert_eq!(state.as_deref(), Some("nonce-1"));
    }

    // The provider's own parameters sit where Google's always did, between the
    // standard ones and the nonce: the consent URL Google sees is unchanged.
    #[test]
    fn the_consent_url_carries_the_providers_parameters_in_place() {
        let credentials = Credentials {
            client_id: "1-a.apps.googleusercontent.com".into(),
            redirect_uri: "http://127.0.0.1:1/auth/callback".into(),
            secret: None,
        };
        let config = oauth_config(Provider::GoogleDrive).unwrap();
        let url = Url::parse(&auth_url(config, &credentials, "chal", "n").unwrap()).unwrap();
        let keys: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
        assert_eq!(
            keys,
            [
                "client_id",
                "redirect_uri",
                "response_type",
                "scope",
                "access_type",
                "prompt",
                "state",
                "code_challenge",
                "code_challenge_method",
            ]
        );
        assert!(url.as_str().starts_with(config.auth_url));
    }

    // A provider that registers fixed ports gets the first free one of them,
    // and the redirect is built from whichever that was.
    #[cfg(desktop)]
    #[test]
    fn a_registered_port_that_is_taken_is_skipped() {
        let taken = TcpListener::bind((HOST, 0)).unwrap();
        let taken_port = taken.local_addr().unwrap().port();
        let free_port = {
            let probe = TcpListener::bind((HOST, 0)).unwrap();
            probe.local_addr().unwrap().port()
        };
        let ports: &'static [u16] = Box::leak(vec![taken_port, free_port].into_boxed_slice());
        let listener = bind_loopback(ports).unwrap();
        assert_eq!(listener.local_addr().unwrap().port(), free_port);

        // Any port at all, when the provider registered none.
        assert!(bind_loopback(&[]).is_ok());
        // Every registered port taken is an error, not a port of the OS's choosing.
        assert!(bind_loopback(&[taken_port]).is_err());
    }

    #[test]
    fn only_the_exact_redirect_matches() {
        let ours = "com.googleusercontent.apps.1-a:/oauth2redirect";
        let matches = |s: &str| matches_redirect_uri(&Url::parse(s).unwrap(), ours);
        assert!(matches(
            "com.googleusercontent.apps.1-a:/oauth2redirect?code=x&state=s"
        ));
        // Schemes are case-insensitive.
        assert!(matches("COM.googleusercontent.apps.1-a:/oauth2redirect"));
        // Another Google client's scheme shares the prefix and is not ours.
        assert!(!matches(
            "com.googleusercontent.apps.2-b:/oauth2redirect?code=x"
        ));
        // Our scheme, some other path.
        assert!(!matches("com.googleusercontent.apps.1-a:/anything?code=x"));
        assert!(!matches("rowel:/oauth2redirect"));
    }

    const REDIRECT: &str = "com.googleusercontent.apps.1-a:/oauth2redirect";

    #[test]
    fn a_redirect_with_our_state_yields_its_code() {
        let url = Url::parse(&format!("{REDIRECT}?code=4/abc&scope=x&state=nonce-1")).unwrap();
        assert_eq!(
            parse_redirect(&url, "nonce-1"),
            Redirect::Code("4/abc".into())
        );
    }

    #[test]
    fn a_denied_redirect_yields_googles_error() {
        let url = Url::parse(&format!("{REDIRECT}?error=access_denied&state=nonce-1")).unwrap();
        assert_eq!(
            parse_redirect(&url, "nonce-1"),
            Redirect::Denied("access_denied".into())
        );
    }

    #[test]
    fn a_redirect_with_neither_is_a_cancellation() {
        let url = Url::parse(&format!("{REDIRECT}?state=nonce-1")).unwrap();
        match parse_redirect(&url, "nonce-1") {
            Redirect::Denied(why) => assert!(why.contains("cancelled")),
            other => panic!("{other:?}"),
        }
    }

    // The whole point of the nonce: a code — or an error — on our scheme that
    // does not echo our state is nobody's business of ours, and must not end a
    // flow that is still waiting for the real answer.
    #[test]
    fn a_redirect_with_the_wrong_or_no_state_is_foreign() {
        let wrong = Url::parse(&format!("{REDIRECT}?code=4/abc&state=someone-elses")).unwrap();
        assert_eq!(parse_redirect(&wrong, "nonce-1"), Redirect::Foreign);
        let missing = Url::parse(&format!("{REDIRECT}?code=4/abc")).unwrap();
        assert_eq!(parse_redirect(&missing, "nonce-1"), Redirect::Foreign);
        let denied = Url::parse(&format!("{REDIRECT}?error=access_denied")).unwrap();
        assert_eq!(parse_redirect(&denied, "nonce-1"), Redirect::Foreign);
    }

    // --- the token file's guarded transitions ---

    use crate::crypto::hash_secret;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    fn tmp_dir() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rowel-auth-tokens-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // A workspace directory, with the subfolder the token file lives in — as
    // `workspace::dir_of` hands one to a delete.
    fn tmp_workspace_dir() -> PathBuf {
        let dir = tmp_dir();
        let file = Provider::GoogleDrive.token_file_name();
        std::fs::create_dir_all(dir.join(file).parent().unwrap()).unwrap();
        dir
    }

    // Google's token file in a scratch workspace, under `generation`.
    fn google_file(generation: &Mutex<u64>) -> TokenFile<'_> {
        TokenFile::new(tmp_workspace_dir(), Provider::GoogleDrive, generation)
    }

    fn cryptor(password: &str) -> Cryptor {
        Cryptor::new(&hash_secret(password))
    }

    fn tokens(access: &str) -> Tokens {
        Tokens {
            provider: Provider::GoogleDrive,
            access_token: Some(access.into()),
            refresh_token: Some("refresh-1".into()),
            expires_at: Some(4_102_444_800),
            account: None,
            ..Default::default()
        }
    }

    // The re-seal a password change runs has to take the connection with it:
    // a refresh that read the file under the old key is awaiting Google right
    // now, and its write-back would seal the tokens under the key the change
    // just retired — leaving a file no later unlock could open.
    #[test]
    fn a_refresh_holding_the_old_generation_cannot_write_after_a_reseal() {
        let (old, new) = (cryptor("old-pw"), cryptor("new-pw"));
        let generation = Mutex::new(7);
        let file = google_file(&generation);
        file.write(&old, &tokens("access-1")).unwrap();

        let (held_generation, mut held) = file.snapshot(&old).unwrap();
        file.reseal(&old, &new).unwrap();
        held.access_token = Some("access-2-refreshed".into());

        assert!(!file
            .persist_if_current(&old, &held, held_generation)
            .unwrap());
        assert!(file.read(&old).is_none());
        let survivor = file.read(&new).expect("re-sealed under the new key");
        assert_eq!(survivor.access_token.as_deref(), Some("access-1"));
    }

    // The same guard against the other transition: a disconnect deleted the
    // file, and the refresh it raced must not write it back into existence.
    #[test]
    fn a_refresh_holding_the_old_generation_cannot_resurrect_a_disconnected_file() {
        let cryptor = cryptor("pw");
        let generation = Mutex::new(0);
        let file = google_file(&generation);
        file.write(&cryptor, &tokens("access-1")).unwrap();

        let (held_generation, mut held) = file.snapshot(&cryptor).unwrap();
        file.disconnect().unwrap();
        held.access_token = Some("access-2-refreshed".into());

        assert!(!file
            .persist_if_current(&cryptor, &held, held_generation)
            .unwrap());
        assert!(!file.path().exists());
    }

    // Nothing moved in the meantime, so the refreshed tokens land — otherwise
    // the guard would quietly cost every refresh its write-back.
    #[test]
    fn a_refresh_holding_the_current_generation_writes_back() {
        let cryptor = cryptor("pw");
        let generation = Mutex::new(3);
        let file = google_file(&generation);
        file.write(&cryptor, &tokens("access-1")).unwrap();

        let (held_generation, mut held) = file.snapshot(&cryptor).unwrap();
        held.access_token = Some("access-2-refreshed".into());

        assert!(file
            .persist_if_current(&cryptor, &held, held_generation)
            .unwrap());
        let written = file.read(&cryptor).unwrap();
        assert_eq!(written.access_token.as_deref(), Some("access-2-refreshed"));
    }

    // A workspace's own token file, read for a delete that is about to remove
    // it: only a file that is not there means "this workspace never connected".
    // Anything present and unusable has to stop the delete, because the grant it
    // was written from may still be live at Google and the pack it reaches still
    // up there.
    #[test]
    fn a_workspaces_tokens_tell_an_absent_file_from_an_unreadable_one() {
        let dir = tmp_workspace_dir();
        let key = cryptor("pw");
        let path = dir.join(Provider::GoogleDrive.token_file_name());

        assert!(read_tokens_in(&dir, &key).unwrap().is_none());

        write_tokens_in(&dir, &key, &tokens("access-1")).unwrap();
        let read = read_tokens_in(&dir, &key).unwrap().unwrap();
        assert_eq!(read.access_token.as_deref(), Some("access-1"));

        // A write that never finished, bytes that are not a sealed blob, and a
        // seal this vault's key does not open.
        std::fs::write(&path, "").unwrap();
        assert!(read_tokens_in(&dir, &key).is_err());
        std::fs::write(&path, "not a sealed token file").unwrap();
        assert!(read_tokens_in(&dir, &key).is_err());
        write_tokens_in(&dir, &cryptor("another-pw"), &tokens("access-1")).unwrap();
        assert!(read_tokens_in(&dir, &key).is_err());
    }

    // The one failure `Path::exists()` hides: a token directory this process
    // cannot search. Read as "never connected", the delete would go ahead and
    // leave the pack live with no workspace left to retry from; it has to be
    // an error instead. Root can search anything, so the check is skipped there.
    #[cfg(unix)]
    #[test]
    fn an_unsearchable_token_directory_is_an_error_not_an_absent_file() {
        use std::os::unix::fs::PermissionsExt;

        if std::env::var_os("USER").is_some_and(|user| user == "root") {
            return;
        }
        let dir = tmp_workspace_dir();
        let key = cryptor("pw");
        write_tokens_in(&dir, &key, &tokens("access-1")).unwrap();
        let auth = dir.join(Provider::GoogleDrive.token_file_name());
        let auth = auth.parent().unwrap();

        std::fs::set_permissions(auth, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = read_tokens_in(&dir, &key);
        // Restore before asserting, so a failure leaves nothing undeletable.
        std::fs::set_permissions(auth, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(
            result.is_err(),
            "an unsearchable directory must not read as absent"
        );
    }

    // No token file is no connection to re-seal: a password change on a vault
    // that never connected Drive is a no-op, and must not spend a generation
    // some in-flight refresh is holding.
    #[test]
    fn a_reseal_with_no_token_file_moves_nothing() {
        let (old, new) = (cryptor("old-pw"), cryptor("new-pw"));
        let generation = Mutex::new(5);
        let file = google_file(&generation);

        file.reseal(&old, &new).unwrap();

        assert_eq!(*generation.lock().unwrap(), 5);
        assert!(!file.path().exists());
    }

    // A token file sealed before providers existed names none, and is Google's:
    // an install that updates is still connected, with nothing migrated.
    #[test]
    fn a_token_file_from_before_providers_reads_as_googles() {
        let tokens: Tokens =
            serde_json::from_str(r#"{"access_token":"a","refresh_token":"r","expires_at":1}"#)
                .unwrap();
        assert_eq!(tokens.provider, Provider::GoogleDrive);
        assert_eq!(tokens.refresh_token.as_deref(), Some("r"));
    }

    // The error that names the account says whose it is, in the words the
    // Google copy always used.
    #[test]
    fn an_unreadable_token_file_names_its_provider() {
        assert_eq!(
            unreadable_tokens_error(Provider::GoogleDrive),
            "this lockbox's saved Google account could not be read"
        );
        assert_eq!(
            unreadable_tokens_error(Provider::Dropbox),
            "this lockbox's saved Dropbox account could not be read"
        );
        assert_eq!(
            unreadable_tokens_error(Provider::Folder),
            "this lockbox's saved sync folder could not be read"
        );
    }

    // --- one token file per workspace ---

    fn dropbox_tokens(access: &str) -> Tokens {
        Tokens {
            provider: Provider::Dropbox,
            ..tokens(access)
        }
    }

    // Connecting Dropbox where Google was connected ends Google's connection
    // in the same step: its file goes, and the generation moves exactly as a
    // disconnect would move it — so a Google refresh still in flight cannot
    // write its file back beside Dropbox's.
    #[test]
    fn connecting_one_provider_retires_the_others_file_and_its_refreshes() {
        let key = cryptor("pw");
        let generation = Mutex::new(4);
        let google = google_file(&generation);
        let dropbox = TokenFile::new(google.dir.clone(), Provider::Dropbox, &generation);
        google.connect(&key, &tokens("g-1")).unwrap();
        assert_eq!(*generation.lock().unwrap(), 4, "nothing was displaced");

        let (held_generation, mut held) = google.snapshot(&key).unwrap();
        dropbox.connect(&key, &dropbox_tokens("d-1")).unwrap();

        assert!(!google.path().exists());
        assert_eq!(storage::token_file_in(&google.dir), Some(Provider::Dropbox));
        assert_eq!(*generation.lock().unwrap(), 5);
        held.access_token = Some("g-2-refreshed".into());
        assert!(!google
            .persist_if_current(&key, &held, held_generation)
            .unwrap());
        assert!(!google.path().exists(), "the stale refresh wrote nothing");
        let read = read_tokens_in(&google.dir, &key).unwrap().unwrap();
        assert_eq!(read.provider, Provider::Dropbox);
        assert_eq!(read.access_token.as_deref(), Some("d-1"));
    }

    // Reconnecting the same provider replaces its file and moves nothing: the
    // generation is what autojoin and a restore read as "disconnected".
    #[test]
    fn reconnecting_the_same_provider_keeps_the_generation() {
        let key = cryptor("pw");
        let generation = Mutex::new(9);
        let file = google_file(&generation);
        file.connect(&key, &tokens("g-1")).unwrap();
        file.connect(&key, &tokens("g-2")).unwrap();
        assert_eq!(*generation.lock().unwrap(), 9);
        assert_eq!(
            file.read(&key).unwrap().access_token.as_deref(),
            Some("g-2")
        );
    }

    // `TokenFile::of` picks the provider before the guard is held. A Dropbox
    // connect landing between that pick (Google's) and the disconnect must
    // not leave Dropbox's live file behind a disconnect that says it worked.
    #[test]
    fn a_disconnect_removes_a_file_swapped_in_after_the_lookup() {
        let key = cryptor("pw");
        let generation = Mutex::new(2);
        let picked = google_file(&generation);
        picked.connect(&key, &tokens("g-1")).unwrap();

        let dropbox = TokenFile::new(picked.dir.clone(), Provider::Dropbox, &generation);
        dropbox.connect(&key, &dropbox_tokens("d-1")).unwrap();
        assert_eq!(*generation.lock().unwrap(), 3);

        picked.disconnect().unwrap();

        assert_eq!(storage::token_file_in(&picked.dir), None);
        assert_eq!(*generation.lock().unwrap(), 4, "bumped once");
    }

    // The same race against a password change: the file re-sealed is the one
    // there under the guard, so the swapped-in Dropbox file opens under the
    // new key rather than being left sealed under the retired one.
    #[test]
    fn a_reseal_acts_on_the_file_present_at_lock_time() {
        let (old, new) = (cryptor("old-pw"), cryptor("new-pw"));
        let generation = Mutex::new(0);
        let picked = google_file(&generation);
        picked.connect(&old, &tokens("g-1")).unwrap();

        let dropbox = TokenFile::new(picked.dir.clone(), Provider::Dropbox, &generation);
        dropbox.connect(&old, &dropbox_tokens("d-1")).unwrap();
        let before = *generation.lock().unwrap();

        picked.reseal(&old, &new).unwrap();

        assert!(!picked.path().exists(), "no Google file written");
        assert!(dropbox.read(&old).is_none());
        let read = dropbox.read(&new).expect("re-sealed under the new key");
        assert_eq!(read.provider, Provider::Dropbox);
        assert_eq!(read.access_token.as_deref(), Some("d-1"));
        assert_eq!(*generation.lock().unwrap(), before + 1);
    }

    // The same rule for a workspace beside the open one.
    #[test]
    fn writing_into_a_workspace_leaves_one_token_file() {
        let dir = tmp_workspace_dir();
        let key = cryptor("pw");
        write_tokens_in(&dir, &key, &tokens("g-1")).unwrap();
        write_tokens_in(&dir, &key, &dropbox_tokens("d-1")).unwrap();
        assert!(!dir.join(Provider::GoogleDrive.token_file_name()).exists());
        assert_eq!(storage::sync_provider_in(&dir), Some(Provider::Dropbox));

        write_tokens_in(&dir, &key, &tokens("g-2")).unwrap();
        assert!(!dir.join(Provider::Dropbox.token_file_name()).exists());
        assert_eq!(storage::sync_provider_in(&dir), Some(Provider::GoogleDrive));
    }

    fn server_tokens() -> Tokens {
        Tokens {
            provider: Provider::RowelServer,
            account: Some("https://rowel.acme.example".into()),
            ..Tokens::default()
        }
    }

    // A workspace directory holding the sidecar of an org lockbox.
    fn tmp_org_dir() -> PathBuf {
        let dir = tmp_workspace_dir();
        let kdf = crate::crypto::KdfParams::external("kid-1", 1)
            .to_json()
            .unwrap();
        std::fs::write(dir.join(storage::KDF_SIDECAR_FILE), kdf).unwrap();
        dir
    }

    // A lockbox of the user's own is never given a server as its account,
    // beside the open one or as the open one, and what it had stays.
    #[test]
    fn a_server_is_never_made_the_account_of_a_lockbox_of_the_users_own() {
        let dir = tmp_workspace_dir();
        let key = cryptor("pw");
        write_tokens_in(&dir, &key, &tokens("g-1")).unwrap();

        assert!(write_tokens_in(&dir, &key, &server_tokens()).is_err());
        let generation = Mutex::new(0);
        let server = TokenFile::new(dir.clone(), Provider::RowelServer, &generation);
        assert!(server.connect(&key, &server_tokens()).is_err());

        assert_eq!(storage::sync_provider_in(&dir), Some(Provider::GoogleDrive));
        assert_eq!(*generation.lock().unwrap(), 0);
    }

    // And an org lockbox is never given anything but its server.
    #[test]
    fn an_org_lockbox_is_never_given_an_account_of_the_users_own() {
        let dir = tmp_org_dir();
        let key = cryptor("pw");
        write_tokens_in(&dir, &key, &server_tokens()).unwrap();

        assert!(write_tokens_in(&dir, &key, &dropbox_tokens("d-1")).is_err());
        let generation = Mutex::new(0);
        let google = TokenFile::new(dir.clone(), Provider::GoogleDrive, &generation);
        assert!(google.connect(&key, &tokens("g-1")).is_err());

        assert_eq!(storage::sync_provider_in(&dir), Some(Provider::RowelServer));
        assert_eq!(*generation.lock().unwrap(), 0);
    }

    // A refresh's write-back lands in whichever lockbox is open by then. One
    // begun in a lockbox of the user's is not written into an org lockbox, in
    // either direction, and what the lockbox had is left as it was.
    #[test]
    fn a_write_back_is_held_to_the_rule_a_connect_is() {
        let generation = Mutex::new(0);
        let key = cryptor("pw");

        let org = tmp_org_dir();
        write_tokens_in(&org, &key, &server_tokens()).unwrap();
        let stray = TokenFile::new(org.clone(), Provider::GoogleDrive, &generation);
        assert!(stray.persist_if_current(&key, &tokens("g-1"), 0).is_err());
        assert!(!org.join(Provider::GoogleDrive.token_file_name()).exists());
        assert_eq!(storage::sync_provider_in(&org), Some(Provider::RowelServer));

        let own = tmp_workspace_dir();
        let server = TokenFile::new(own.clone(), Provider::RowelServer, &generation);
        assert!(server
            .persist_if_current(&key, &server_tokens(), 0)
            .is_err());
        assert_eq!(storage::sync_provider_in(&own), None);
    }

    // --- Dropbox's client through the shared flow ---

    // What the desktop flow sends is exactly the URI the App Console has
    // registered for that port.
    #[cfg(desktop)]
    #[test]
    fn the_desktop_redirect_is_what_dropbox_has_registered() {
        use crate::sync::providers::dropbox::oauth;
        for port in oauth::LOOPBACK_PORTS {
            let credentials = Credentials {
                client_id: "key".into(),
                redirect_uri: String::new(),
                secret: None,
            }
            .with_loopback(port);
            assert_eq!(credentials.redirect_uri, oauth::loopback_redirect_uri(port));
        }
    }

    #[test]
    fn the_dropbox_consent_url_asks_for_an_offline_grant() {
        let credentials = Credentials {
            client_id: "abc123".into(),
            redirect_uri: "http://127.0.0.1:53682/auth/callback".into(),
            secret: None,
        };
        let config = oauth_config(Provider::Dropbox).unwrap();
        let url = Url::parse(&auth_url(config, &credentials, "chal", "n").unwrap()).unwrap();
        assert!(url
            .as_str()
            .starts_with("https://www.dropbox.com/oauth2/authorize?"));
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        let has = |k: &str, v: &str| pairs.iter().any(|(pk, pv)| pk == k && pv == v);
        assert!(has("client_id", "abc123"));
        assert!(has("token_access_type", "offline"));
        assert!(has(
            "scope",
            "files.metadata.read files.content.read files.content.write"
        ));
        assert!(has("code_challenge_method", "S256"));
        assert!(has("state", "n"));
    }

    // Dropbox's redirect has a host (`2`), and the cancel landing differs from
    // it only by path: each is matched exactly, never mistaken for the other.
    #[test]
    fn the_dropbox_redirect_and_cancel_are_told_apart() {
        use crate::sync::providers::dropbox::oauth;
        let redirect = oauth::mobile_redirect_uri("abc123");
        let cancel = oauth::mobile_cancel_uri("abc123");
        let url = |s: &str| Url::parse(s).unwrap();

        let answer = url("db-abc123://2/token?code=c&state=s");
        assert!(matches_redirect_uri(&answer, &redirect));
        assert!(!matches_redirect_uri(&answer, &cancel));

        let cancelled = url("db-abc123://2/cancel");
        assert!(matches_redirect_uri(&cancelled, &cancel));
        assert!(!matches_redirect_uri(&cancelled, &redirect));

        // Another app's key, another host, another path.
        assert!(!matches_redirect_uri(
            &url("db-other://2/token?code=c"),
            &redirect
        ));
        assert!(!matches_redirect_uri(
            &url("db-abc123://3/token?code=c"),
            &redirect
        ));
        assert!(!matches_redirect_uri(
            &url("db-abc123://2/other"),
            &redirect
        ));
    }
}
