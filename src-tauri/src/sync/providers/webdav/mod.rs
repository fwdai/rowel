//! A folder on a WebDAV server (RFC 4918), as the account a lockbox syncs
//! through: Nextcloud, ownCloud, a Synology, Fastmail's files, Box and the
//! rest.
//!
//! The user names the folder by its URL and signs in with a user name and
//! password (an app password, where the server makes them). The layout under
//! the folder is every provider's:
//!
//! ```text
//! <folder URL>/
//!   Rowel/                       made when the server is connected
//!     Vaults/<vault-id>.rowel    the live pack (layout::vault_file_name)
//!     Vaults/<vault-id>.deleted  the deletion marker (layout::deleted_marker_name)
//! ```
//!
//! - **The handle** is the file's name in the packs folder, and nothing that
//!   could name a file anywhere else ([`client::plain_name`]): it round-trips
//!   through the frontend. A URL is only ever built from the folder the user
//!   named and such a name; an `href` the server sends names nothing.
//! - **The revision** is the file's entity-tag as `PROPFIND` reports it,
//!   read afresh by every `stat`. A server that reports none gives no
//!   revision.
//! - **Writes are conditional.** `create` is a `PUT` with `If-None-Match: *`,
//!   so it never replaces a file another device created. `update` is a `PUT`
//!   with `If-Match:` the strong entity-tag the run pulled, and a `412` is the
//!   stale write Dropbox's compare-and-swap refuses too. A weak tag (`W/"…"`)
//!   never matches under `If-Match`, whose comparison is strong (RFC 9110
//!   §13.1.1), so with one, or with none, the update is `If-Match: *`: the file
//!   has to be there, and what it holds is not checked. The engine's
//!   pre-flight still compares the weak tag, as it does Drive's revision.
//! - **A missing `Rowel/` or packs folder** is an account nothing has synced
//!   to, as it is in Dropbox: the probe finds nothing and a first push makes
//!   them. A folder the user named that is gone fails that push.
//! - **Sign-in** is HTTP Basic on every request, over TLS (plain HTTP only to
//!   this device). The password is in the sealed token file and in the store
//!   while one is in use; it goes nowhere else ([`client`]).

mod client;
#[cfg(test)]
mod fake;
mod login;
mod multistatus;
#[cfg(test)]
mod tests;

use std::sync::Mutex;

use tauri::async_runtime::block_on;
use url::Url;

use crate::error::{Error, Result};
use crate::sync::account::{Auth, Tokens};
use crate::sync::store::{pick_packs_folder, Created, RemoteEntry, VaultStore};
use crate::sync::{layout, Provider};
use client::{file_url, folder_url_in, listing, plain_name, Condition, Dav, Depth, Put};
use multistatus::Resource;

pub use login::Login;

// Surfaced verbatim by the sync indicator, so they read as sentences.
const NOT_BOUND: &str = "this lockbox's WebDAV connection is missing its address or sign-in; \
                         disconnect, then connect again";
const MOVED: &str =
    "the lockbox file changed on the WebDAV server during the upload; sync will retry";
const TAKEN: &str = "another device created the lockbox file on the WebDAV server while this one \
                     was writing it; sync will retry";
const GONE: &str = "the lockbox file is gone from the WebDAV server; sync will retry";
const A_FILE: &str = "this address is a file on the WebDAV server; enter the address of a folder";
const NO_FOLDER: &str = "there is no folder at this address on the WebDAV server";

/// Check what the user typed, and make `Rowel/` in the folder: the address
/// is `https://` and a folder, the server takes the user name and password,
/// and the user can write there. Nothing is kept unless every check passes;
/// what comes back is the account to probe, as a consent's tokens are.
/// Blocking: call it on the blocking pool, as every connect is.
pub fn connect(login: Login) -> Result<Tokens> {
    let root = login::folder_url(&login.url)?;
    login::check_credentials(&login.user, &login.password)?;
    let dav = Dav::new(root.clone(), &login.user, &login.password);
    block_on(claim(&dav))?;
    Ok(Tokens {
        provider: Provider::WebDav,
        account: Some(root.into()),
        user: Some(login.user),
        password: Some(login.password),
        ..Tokens::default()
    })
}

async fn claim(dav: &Dav) -> Result<()> {
    let root = dav.root();
    let found = dav
        .propfind(root, Depth::Zero)
        .await?
        .ok_or_else(|| Error::Other(NO_FOLDER.into()))?;
    if !listing(root, found)?.this.collection {
        return Err(Error::Other(A_FILE.into()));
    }
    let rowel = folder_url_in(root, layout::ROOT_FOLDER);
    dav.mkcol(&rowel).await?;
    // `Rowel/` may have been there already, which proves nothing about
    // writing: a file is written and taken away again.
    let check = file_url(
        &rowel,
        &format!(".write-check-{}", crate::crypto::random_hex_id()),
    );
    match dav.put(&check, Condition::Absent, Vec::new()).await? {
        Put::Written(_) => {
            if let Err(e) = dav.delete(&check).await {
                log::warn!("the WebDAV write check's file was left behind: {e}");
            }
            Ok(())
        }
        Put::Refused => Err(Error::Other(client::CANNOT_WRITE.into())),
    }
}

/// [`VaultStore`] over the WebDAV folder the workspace's token file names.
///
/// The packs folder is resolved once per instance (one instance per run), as
/// Dropbox's is; a file never is.
pub struct Store {
    /// The account the store was built from, handed back after a run
    /// (`AnyStore::into_tokens`); `None` for a store the tests built.
    auth: Option<Auth>,
    dav: Option<Dav>,
    packs: Mutex<Option<Url>>,
}

impl Store {
    pub fn new(auth: Auth) -> Self {
        let dav = auth.tokens().as_ref().and_then(Dav::from_tokens);
        Self {
            auth: Some(auth),
            dav,
            packs: Mutex::new(None),
        }
    }

    /// A store over `tokens` with no workspace behind it: the tests'.
    #[cfg(test)]
    pub(crate) fn over(tokens: &Tokens) -> Self {
        Self {
            auth: None,
            dav: Dav::from_tokens(tokens),
            packs: Mutex::new(None),
        }
    }

    pub fn into_auth(self) -> Option<Auth> {
        self.auth
    }

    fn dav(&self) -> Result<&Dav> {
        self.dav
            .as_ref()
            .ok_or_else(|| Error::Other(NOT_BOUND.into()))
    }

    fn cache(&self, dir: &Url) {
        *self.packs.lock().unwrap() = Some(dir.clone());
    }

    /// The packs folder under `Rowel/`, by the core's rule, or `None` when
    /// there is no `Rowel/` or no packs folder in it.
    async fn packs(&self) -> Result<Option<Url>> {
        if let Some(dir) = self.packs.lock().unwrap().clone() {
            return Ok(Some(dir));
        }
        let dav = self.dav()?;
        let rowel = folder_url_in(dav.root(), layout::ROOT_FOLDER);
        let Some(found) = dav.propfind(&rowel, Depth::One).await? else {
            return Ok(None);
        };
        let children = listing(&rowel, found)?.children;
        let found = layout::PACKS_FOLDERS
            .into_iter()
            .filter(|folder| {
                children
                    .iter()
                    .any(|(name, resource)| resource.collection && name == folder)
            })
            .map(|folder| (folder, folder.to_string()))
            .collect();
        let dir =
            pick_packs_folder(Provider::WebDav, found)?.map(|name| folder_url_in(&rowel, &name));
        if let Some(dir) = &dir {
            self.cache(dir);
        }
        Ok(dir)
    }

    /// [`Store::packs`], or `Rowel/Vaults/` made when there is none, as
    /// `store::ensure_packs_folder` settles it.
    async fn packs_for_create(&self) -> Result<Url> {
        if let Some(dir) = self.packs().await? {
            return Ok(dir);
        }
        let dav = self.dav()?;
        let rowel = folder_url_in(dav.root(), layout::ROOT_FOLDER);
        dav.mkcol(&rowel).await?;
        let dir = folder_url_in(&rowel, layout::VAULTS_FOLDER);
        dav.mkcol(&dir).await?;
        self.cache(&dir);
        Ok(dir)
    }
}

/// A handle as this adapter hands them out: a plain file name.
fn file_name(handle: &str) -> Result<&str> {
    if plain_name(handle) {
        Ok(handle)
    } else {
        Err(Error::Other(format!(
            "not a file in the WebDAV folder: {handle:?}"
        )))
    }
}

fn entry(name: String, resource: Resource) -> RemoteEntry {
    RemoteEntry {
        handle: name.clone(),
        name,
        size: resource.length,
        modified: resource.modified,
        revision: resource.etag,
    }
}

/// What an update's `PUT` is conditional on: the strong tag the run pulled,
/// or `*` (the file is there) for a weak tag or none.
fn update_condition(revision: Option<&str>) -> &str {
    match revision {
        Some(tag) if tag.starts_with('"') => tag,
        _ => "*",
    }
}

impl VaultStore for Store {
    fn provider(&self) -> Provider {
        Provider::WebDav
    }

    async fn list_vaults(&self) -> Result<Vec<RemoteEntry>> {
        let Some(dir) = self.packs().await? else {
            return Ok(Vec::new());
        };
        let Some(found) = self.dav()?.propfind(&dir, Depth::One).await? else {
            return Ok(Vec::new());
        };
        Ok(listing(&dir, found)?
            .children
            .into_iter()
            .filter(|(_, resource)| !resource.collection)
            .map(|(name, resource)| entry(name, resource))
            .collect())
    }

    async fn stat(&self, name: &str) -> Result<Option<RemoteEntry>> {
        let name = file_name(name)?;
        let Some(dir) = self.packs().await? else {
            return Ok(None);
        };
        let url = file_url(&dir, name);
        let Some(found) = self.dav()?.propfind(&url, Depth::Zero).await? else {
            return Ok(None);
        };
        let this = listing(&url, found)?.this;
        Ok((!this.collection).then(|| entry(name.to_string(), this)))
    }

    async fn read(&self, handle: &str, max_bytes: usize) -> Result<Vec<u8>> {
        let name = file_name(handle)?;
        let dir = self.packs().await?.ok_or(Error::NotFound)?;
        self.dav()?
            .get(&file_url(&dir, name), max_bytes)
            .await?
            .ok_or(Error::NotFound)
    }

    async fn create(&self, name: &str, bytes: &[u8]) -> Result<Created> {
        let name = file_name(name)?;
        let dir = self.packs_for_create().await?;
        match self
            .dav()?
            .put(&file_url(&dir, name), Condition::Absent, bytes.to_vec())
            .await?
        {
            Put::Written(revision) => Ok(Created {
                handle: name.to_string(),
                revision,
            }),
            Put::Refused => Err(Error::Other(TAKEN.into())),
        }
    }

    async fn update(&self, entry: &RemoteEntry, bytes: &[u8]) -> Result<Option<String>> {
        let name = file_name(&entry.handle)?;
        let dir = self
            .packs()
            .await?
            .ok_or_else(|| Error::Other(GONE.into()))?;
        let condition = Condition::Matches(update_condition(entry.revision.as_deref()));
        match self
            .dav()?
            .put(&file_url(&dir, name), condition, bytes.to_vec())
            .await?
        {
            Put::Written(revision) => Ok(revision),
            Put::Refused => Err(Error::Other(MOVED.into())),
        }
    }

    async fn delete(&self, handle: &str) -> Result<()> {
        let name = file_name(handle)?;
        let Some(dir) = self.packs().await? else {
            return Ok(());
        };
        self.dav()?.delete(&file_url(&dir, name)).await
    }
}
