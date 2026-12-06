//! A root-level file sealed under the app key: what the org files have in
//! common, whatever each holds. The server connections are one
//! (`connections::FILE`), and each half of this device's enrollment key is
//! another (`enrollment::KEY_FILES`).
//!
//! Sealed under the app key (`crypto::seal_workspace_key`) and bound to an id
//! of its own, so no file opens under another's name. The app key is the
//! primary's key, so a master-password change moves every one of them onto
//! the new key ([`SealedFile::reseal`]), and one left behind under a key the
//! device no longer has is moved out of the way at the next primary unlock
//! ([`SealedFile::set_aside_if_stale`]).

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto;
use crate::error::{Error, Result};
use crate::storage;

#[derive(Clone, Copy)]
pub(crate) struct SealedFile {
    /// Its name in the root.
    pub(crate) name: &'static str,
    seal_id: &'static str,
    /// What it holds, as a message names it.
    pub(crate) what: &'static str,
}

impl SealedFile {
    pub(crate) const fn new(name: &'static str, seal_id: &'static str, what: &'static str) -> Self {
        Self {
            name,
            seal_id,
            what,
        }
    }

    fn path(&self, root: &Path) -> PathBuf {
        root.join(self.name)
    }

    /// What the file holds under `app_key`, or `None` when there is no file.
    /// The wrong-key verdict passes through as it is: the one failure a
    /// caller may act on ([`Self::set_aside_if_stale`]), which wrapping it
    /// would hide.
    pub(crate) fn open(&self, root: &Path, app_key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.path(root);
        if !path.exists() {
            return Ok(None);
        }
        let sealed = std::fs::read_to_string(&path)?;
        crypto::open_workspace_key(app_key, self.seal_id, &sealed)
            .map(Some)
            .map_err(|e| match e {
                Error::SealedUnderAnotherKey => e,
                e => Error::Crypto(format!(
                    "{} cannot be opened under the app key: {e}",
                    self.what
                )),
            })
    }

    /// `contents` as the whole file, sealed under `app_key`.
    pub(crate) fn write(&self, root: &Path, app_key: &[u8], contents: &[u8]) -> Result<()> {
        let sealed = crypto::seal_workspace_key(app_key, self.seal_id, contents)?;
        storage::atomic_write_private(&self.path(root), sealed.as_bytes())
    }

    pub(crate) fn remove(&self, root: &Path) -> Result<()> {
        storage::remove_if_present(&self.path(root))
    }

    /// The file sealed under `new` instead of `old`: a master-password change
    /// replaced the app key (`appkey::replace_app_key`). Nothing to do when
    /// there is no file.
    pub(crate) fn reseal(&self, root: &Path, old: &[u8], new: &[u8]) -> Result<()> {
        match self.open(root, old)? {
            Some(contents) => self.write(root, new, &contents),
            None => Ok(()),
        }
    }

    /// The file moved aside (`storage::set_aside`), never deleted, where
    /// `app_key` — just proved to be the app key — does not open it.
    ///
    /// Moved only on the verdict that the file is whole but fails its tag
    /// under this key (`Error::SealedUnderAnotherKey`), which is what
    /// deleting the primary leaves behind. A read that fails, or a file too
    /// short or too garbled to be a sealed blob, says nothing about the key,
    /// and stays where it is. Even the verdict is not proof: to an AEAD, a
    /// blob corrupted in place fails its tag exactly as one sealed under
    /// another key does, and nothing in the file tells the two apart. So a
    /// stale file is renamed rather than removed — a wrong verdict then costs
    /// a sign-in and loses no bytes.
    pub(crate) fn set_aside_if_stale(&self, root: &Path, app_key: &[u8]) {
        let what = self.what;
        match self.open(root, app_key) {
            Ok(_) => {}
            Err(Error::SealedUnderAnotherKey) => match storage::set_aside(&self.path(root)) {
                Ok(aside) => log::warn!(
                    "{what}: sealed under an app key this device no longer has; set aside as {}",
                    aside.display()
                ),
                Err(e) => log::warn!(
                    "{what}: sealed under an app key this device no longer has, and could not be set aside: {e}"
                ),
            },
            Err(e) => log::warn!("{what}: could not be read, and left in place: {e}"),
        }
    }
}
