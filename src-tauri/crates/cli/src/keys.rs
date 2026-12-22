//! The client keys: this machine's identification as an agent and as a
//! sidecar, which are the whole credential in Tier 1 (`spec/02`). A record
//! is a key pair: the app stores the public half against a name, and the
//! private half never leaves this process — `associate` and `test-associate`
//! prove it per session (`rowel_broker::proof`). The name beside the key is
//! the one the app's dialog gave the client, which `test-associate` has to
//! repeat.
//!
//! A record from an earlier release is a public key with no private half.
//! It is given a pair on first use and keeps the old key as `legacyKey`,
//! never to send, but to show a lockbox that knows it by that key.
//!
//! There are two kinds of key because there are two kinds of client in one
//! binary (`spec/04`): `rowel mcp` is an agent and can never resolve a value;
//! `rowel run` and `rowel proxy` are sidecars and can. Each keeps its own
//! record, so the model-facing surface holds nothing that would let it
//! resolve. The sidecar is one, the CLI's own. Agents are one per platform —
//! Claude Code, Codex and Cursor each have a key, a name, rules and audit
//! rows of their own (`agent-<platform>`) — so whichever associates first
//! does not lend the others its name and its standing rules.
//!
//! The record `agent` is the one key every platform shared in the releases
//! that kept a single agent key. It is adopted, key and name, by the first
//! platform to need a record — its association and standing rules go on
//! working, for that platform — unless its name is another known platform's
//! label (the dialog's default for whoever first associated it), in which
//! case it is left for that one. Adopting marks it (`adoptedBy`) before the
//! key is written as the platform's own, so a run cut short in between
//! leaves a key only that platform can finish taking, and every other
//! platform mints its own, so each new platform is asked for once. An older
//! release reads the mark as nothing and goes on using the key.
//! Minting and adopting happen under a lock file beside the records, so two
//! first runs at once end with one key, not two.
//!
//! Where a record lives (Q9): in the OS secure store where the platform has
//! one — a generic password in the login keychain on macOS, a Credential
//! Manager entry on Windows — else a file of the user's own in the config
//! directory, readable by them alone. The store is not gated by biometrics.
//! On macOS what it adds over a file is the item's access list, under which
//! another program reading it prompts the user; Credential Manager has no
//! such list and only encrypts the entry at rest under the user's account. A
//! record written as a file by an earlier release is moved into the store
//! the first time it is read, the file left as a note saying so, and a store
//! that refuses (anything but "not there") is stood in for by the file for
//! reading that run. Nothing is written to the file where there is a store:
//! a write the store refuses is an error. A file is
//! replaced whole (`atomic_write_private`), never truncated and rewritten,
//! so a crash mid-write leaves the old record. Everything goes through one
//! [`Keys`] per record, so the tests can keep to the file backend and a
//! developer's keychain is never touched.

use std::cell::Cell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rowel_broker::actions::ClientKind;
use rowel_broker::proof::Identity;
use rowel_broker::reference::slug;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::agent::{label, KNOWN_PLATFORMS};

/// Which of the two clients a key identifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// `rowel mcp`: asks for grants, never sees a value.
    Agent,
    /// `rowel run`, `rowel proxy`, `rowel redact`, `rowel hook post`:
    /// resolves placeholders under a grant.
    Sidecar,
}

impl Role {
    /// The kind the client introduces itself as, which is what the host
    /// stores and gates the vocabulary on.
    pub fn kind(self) -> ClientKind {
        match self {
            Role::Agent => ClientKind::Agent,
            Role::Sidecar => ClientKind::Sidecar,
        }
    }

    /// The file of the role's one record: the sidecar's, and for an agent
    /// the record every platform shared before each had its own
    /// ([`agent_file`]).
    pub fn file_name(self) -> &'static str {
        match self {
            Role::Agent => "agent.json",
            Role::Sidecar => "sidecar.json",
        }
    }

    /// The word `status` and error messages call the key by.
    pub fn label(self) -> &'static str {
        match self {
            Role::Agent => "agent",
            Role::Sidecar => "sidecar",
        }
    }
}

/// The platform as its agent record names it: a slug (`reference::slug`) of
/// at most 64 characters, `cli` for one that leaves nothing — so
/// `Claude Code` and `claude-code` are one platform, and no name reaches
/// outside the config directory.
pub fn platform_id(platform: &str) -> String {
    let mut id = slug(platform);
    rowel_broker::actions::clamp(&mut id, 64);
    let id = id.trim_end_matches('-');
    if id.is_empty() { "cli" } else { id }.to_string()
}

/// The file of the agent record of `platform`: `agent-<platform id>.json`.
pub fn agent_file(platform: &str) -> String {
    format!("agent-{}.json", platform_id(platform))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientKey {
    /// The X25519 public key, base64: the public half of `secret`, once the
    /// record has one.
    pub key: String,
    /// The name the app knows this key under, once it does.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<Secret>,
    /// The key an earlier release minted, which a lockbox not yet bound to
    /// this pair still lets in whoever presents. Never sent, and kept out of
    /// `key`, which is the field an older `rowel-cli` sends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_key: Option<String>,
    /// On the record every agent shared before each platform had its own:
    /// the platform that took it over. An older release ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adopted_by: Option<String>,
}

/// Wiped on drop, and never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<secret>")
    }
}

impl ClientKey {
    /// A record with no private half, as earlier releases wrote them.
    pub fn new(key: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            name: name.into(),
            secret: None,
            legacy_key: None,
            adopted_by: None,
        }
    }

    pub fn mint(name: impl Into<String>) -> Self {
        let identity = Identity::generate();
        Self {
            key: identity.public_key(),
            secret: Some(Secret(identity.secret().to_string())),
            ..Self::new(String::new(), name)
        }
    }

    pub fn identity(&self) -> Option<Identity> {
        Identity::from_secret(&self.secret.as_ref()?.0)
    }

    fn paired(mut self) -> Self {
        let identity = Identity::generate();
        self.legacy_key = Some(std::mem::replace(&mut self.key, identity.public_key()));
        self.secret = Some(Secret(identity.secret().to_string()));
        self
    }

    /// The record under a pair minted now, keeping its name and the key an
    /// earlier release minted.
    fn renewed(self) -> Self {
        if self.secret.is_none() {
            return self.paired();
        }
        let identity = Identity::generate();
        Self {
            key: identity.public_key(),
            secret: Some(Secret(identity.secret().to_string())),
            ..self
        }
    }
}

/// The sidecar's key as a host is about to enrol it ([`Keys::enrolling`]).
#[derive(Debug)]
pub struct Enrolling {
    /// The public half of the private key the record held when it was read,
    /// if it held one: whoever proves this key is the tool that reads the
    /// record.
    pub found: Option<String>,
    /// The record as it now stands.
    pub key: ClientKey,
}

/// `<config dir>/rowel/<file>`: under `~/Library/Application Support/rowel/`
/// on macOS, `$XDG_CONFIG_HOME/rowel/` on Linux, `%APPDATA%\rowel\` on
/// Windows. The file backend's place, and where a record from before the
/// secure store is looked for.
fn config_path(file: &str) -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("rowel").join(file))
}

/// Where the file of `role`'s one record is ([`Role::file_name`]).
pub fn path_for(role: Role) -> Option<PathBuf> {
    config_path(role.file_name())
}

/// The agent platforms that may have a record, by their ids: the ones this
/// tool knows by name, whose records are looked for whatever the directory
/// says, and then every other the directory names, in order. A record
/// leaves a file beside the others — the record itself, or the note that it
/// is in the secure store, which a read puts back when it is missing
/// ([`Keys::load`]) — so the directory lists the platforms a `--platform`
/// named, and a known platform's record is found even without its note.
pub fn agent_platforms() -> Vec<String> {
    let dir = dirs::config_dir().map(|dir| dir.join("rowel"));
    agent_platforms_in(dir.as_deref())
}

fn agent_platforms_in(dir: Option<&Path>) -> Vec<String> {
    let mut named: Vec<String> = dir
        .and_then(|dir| fs::read_dir(dir).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let platform = name
                .to_str()?
                .strip_prefix("agent-")?
                .strip_suffix(".json")?;
            (!KNOWN_PLATFORMS.contains(&platform)).then(|| platform.to_string())
        })
        .collect();
    named.sort();
    let mut platforms: Vec<String> = KNOWN_PLATFORMS.iter().map(|p| p.to_string()).collect();
    platforms.extend(named);
    platforms
}

/// The file that serialises minting and adopting, beside the records.
const LOCK_FILE: &str = "keys.lock";

/// The OS secure store as the keys use it: one record per account — the
/// record's name, `sidecar`, `agent-claude-code`, `agent` — read and written
/// whole. `Ok(None)` is a store with no record; an `Err` is a store that
/// could not answer, which the file then stands in for.
pub trait SecureStore {
    fn read(&self, account: &str) -> io::Result<Option<Vec<u8>>>;
    fn write(&self, account: &str, raw: &[u8]) -> io::Result<()>;
    /// Where the record is, in words, for `status`.
    fn name(&self) -> &'static str;
}

/// The place one key record is kept: the secure store when the platform has
/// one, with the file as the record's old home and the fallback; the file
/// alone otherwise. The record's name is its file's stem, and the store's
/// account.
pub struct Keys {
    role: Role,
    file: PathBuf,
    store: Option<Box<dyn SecureStore + Send>>,
    /// Set the first time the store refuses: from then on, for this process,
    /// the file is read and written instead, and the refusal was said once.
    store_failed: Cell<bool>,
    /// For an agent platform's record: the platform, and the record every
    /// platform shared before, which it may adopt ([`Keys::load_or_mint`]).
    shared: Option<(String, Box<Keys>)>,
}

impl Keys {
    /// The record of `role` at `file`, moved into and kept in `store` when
    /// one is given.
    pub fn new(role: Role, file: PathBuf, store: Option<Box<dyn SecureStore + Send>>) -> Self {
        Self {
            role,
            file,
            store,
            store_failed: Cell::new(false),
            shared: None,
        }
    }

    /// The record of `role` in the file at `file` and nowhere else: Linux,
    /// and every test.
    pub fn in_file(role: Role, file: PathBuf) -> Self {
        Self::new(role, file, None)
    }

    /// Where this platform keeps the one record of `role` ([`path_for`]), or
    /// `None` when there is no config directory for this user.
    pub fn for_platform(role: Role) -> Option<Self> {
        let file = path_for(role)?;
        Some(Self::new(role, file, platform_store()))
    }

    /// Where this platform keeps the agent record of the agent `platform`
    /// ([`agent_file`]), which may adopt the record every agent shared
    /// before; `None` when there is no config directory for this user.
    pub fn for_agent(platform: &str) -> Option<Self> {
        let own = Self::new(
            Role::Agent,
            config_path(&agent_file(platform))?,
            platform_store(),
        );
        let shared = Self::for_platform(Role::Agent)?;
        Some(own.adopting(platform, shared))
    }

    /// This record, for the agent `platform`, adopting `shared` when it has
    /// none of its own and `shared` is free to take.
    pub fn adopting(mut self, platform: &str, shared: Keys) -> Self {
        self.shared = Some((platform_id(platform), Box::new(shared)));
        self
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// What this record goes by — `sidecar`, `agent-claude-code`, `agent`:
    /// its file's stem. Messages name the record by it, and the secure store
    /// files the record under it as the item's account. A label, never the
    /// key or anything of the user's.
    fn record_name(&self) -> String {
        self.file
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.role.label().to_string())
    }

    /// Where the record is kept, in words: the store's name, or the file's
    /// path.
    pub fn location(&self) -> String {
        match self.store() {
            Some(store) => format!("in {}", store.name()),
            None => self.file.display().to_string(),
        }
    }

    /// The record, or `None` when there is none yet. A record that is there
    /// but does not read is an error, not a missing one: minting over it
    /// would silently orphan an association the user already approved. A
    /// file left by an earlier release is moved into the store here, and a
    /// record in the store with no note beside it gets its note back.
    pub fn load(&self) -> io::Result<Option<ClientKey>> {
        let Some(store) = self.store() else {
            return load_file(&self.file);
        };
        let name = self.record_name();
        match store.read(&name) {
            Ok(Some(raw)) => {
                let key = parse(&raw, &format!("the {name} key in {}", store.name()))?;
                // The note is how the record is found without the store's
                // answer (`agent_platforms`, a store that will not read):
                // one that went missing, or never wrote, is put back.
                if !self.file.exists() {
                    self.leave_store_note(store);
                }
                Ok(Some(key))
            }
            Ok(None) => {
                if is_store_note(&self.file) {
                    return Ok(None);
                }
                let Some(key) = load_public(&self.file)? else {
                    return Ok(None);
                };
                match store.write(&name, &serde_json::to_vec_pretty(&key)?) {
                    Ok(()) => self.leave_store_note(store),
                    Err(error) => self.fall_back(error),
                }
                Ok(Some(key))
            }
            // The file says the record is in the store, which cannot be read
            // now: there is one, so minting another would orphan it.
            Err(error) if is_store_note(&self.file) => Err(io::Error::other(format!(
                "the {name} key is kept in {}, which could not be read ({error}); unlock it and try again",
                store.name()
            ))),
            Err(error) => {
                self.fall_back(error);
                load_public(&self.file)
            }
        }
    }

    /// The record — the shared one adopted, for an agent platform that has
    /// none of its own and may take it — or one minted under `name` when
    /// there is none yet. Under the lock file, so a second process doing the
    /// same at the same moment waits and then finds what the first made.
    pub fn load_or_mint(&self, name: &str) -> io::Result<ClientKey> {
        let _held = self.lock()?;
        if let Some(key) = self.load()? {
            return self.proving(key);
        }
        if let Some(key) = self.adopt()? {
            return self.proving(key);
        }
        let key = ClientKey::mint(name);
        self.save(&key)?;
        Ok(key)
    }

    /// [`Keys::load`] under the lock file. A read can move a file record
    /// into the store, and unlocked that write could land over a pair
    /// another process saved meanwhile.
    pub fn load_locked(&self) -> io::Result<Option<ClientKey>> {
        let _held = self.lock()?;
        self.load()
    }

    /// The record for a host to enrol: kept when its private half is the
    /// one whose public half the host `expected`, and otherwise replaced by
    /// a pair minted here and now, under the record's own name (`name` when
    /// there is none). A host enrols no key it merely found in the record:
    /// whoever can write the record could have put there a key of their own,
    /// and only one minted by this program is known to nobody else. Under
    /// the lock file, as every mint is.
    pub fn enrolling(&self, name: &str, expected: Option<&str>) -> io::Result<Enrolling> {
        let _held = self.lock()?;
        let record = self.load()?;
        let found = record
            .as_ref()
            .and_then(ClientKey::identity)
            .map(|identity| identity.public_key());
        let key = match record {
            Some(key) if found.is_some() && found.as_deref() == expected => key,
            record => {
                let key = record.map_or_else(|| ClientKey::mint(name), ClientKey::renewed);
                self.save(&key)?;
                key
            }
        };
        Ok(Enrolling { found, key })
    }

    /// [`Keys::load`], giving a pre-proof record its pair but minting
    /// nothing: for `status`. A shared record a platform took is left alone.
    pub fn load_proving(&self) -> io::Result<Option<ClientKey>> {
        let _held = self.lock()?;
        match self.load()? {
            Some(key) if key.adopted_by.is_none() => self.proving(key).map(Some),
            other => Ok(other),
        }
    }

    /// Gives a pre-proof record its pair. A private half that does not read
    /// is an error, not replaced: lockboxes are bound to it. The caller
    /// holds the lock file.
    fn proving(&self, key: ClientKey) -> io::Result<ClientKey> {
        if key.secret.is_none() {
            let key = key.paired();
            self.save(&key)?;
            return Ok(key);
        }
        if key.identity().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the {} key's private half does not read",
                    self.record_name()
                ),
            ));
        }
        Ok(key)
    }

    /// The shared record's key and name, made this platform's own, when the
    /// shared record is there and free to take: nobody has taken it, and its
    /// name is not another known platform's label. The shared record is
    /// marked as this platform's first, and only then is the key written as
    /// its own: a run cut short between the two leaves a key that is marked
    /// and nobody else's to take, and this platform's next run finds the
    /// mark with its own name on it and finishes. The other order could
    /// leave the key written for one platform and still free for a second.
    /// A mark that will not write is the error, and nothing is taken.
    fn adopt(&self) -> io::Result<Option<ClientKey>> {
        let Some((platform, shared)) = &self.shared else {
            return Ok(None);
        };
        let Some(mut record) = shared.load()? else {
            return Ok(None);
        };
        match &record.adopted_by {
            Some(by) if by != platform => return Ok(None),
            Some(_) => {}
            None => {
                let anothers = KNOWN_PLATFORMS
                    .iter()
                    .any(|known| known != platform && label(known) == record.name);
                if anothers {
                    return Ok(None);
                }
                record.adopted_by = Some(platform.clone());
                shared.save(&record)?;
            }
        }
        let key = ClientKey {
            adopted_by: None,
            ..record
        };
        self.save(&key)?;
        Ok(Some(key))
    }

    /// The lock file beside the record, held until the guard drops.
    fn lock(&self) -> io::Result<fs::File> {
        let dir = self
            .file
            .parent()
            .ok_or_else(|| io::Error::other("the key record has no directory"))?;
        private_dir(dir)?;
        let file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(dir.join(LOCK_FILE))?;
        file.lock()?;
        Ok(file)
    }

    /// Write the record where it lives. The file is readable by its owner
    /// alone: whoever holds the private half is this client.
    pub fn save(&self, key: &ClientKey) -> io::Result<()> {
        let raw = serde_json::to_vec_pretty(key)?;
        // Where there is a store a write never falls back to the file,
        // which any program of the user's reads unasked: a store made to
        // refuse writes would otherwise put the key there.
        let Some(store) = self.store.as_deref() else {
            return save_file(&self.file, &raw);
        };
        // A read that failed may have hidden a record: writing now could
        // replace a pair the lockboxes are bound to.
        if self.store_failed.get() {
            return Err(io::Error::other(format!(
                "the {} key was not written: {} could not be read",
                self.record_name(),
                store.name()
            )));
        }
        store.write(&self.record_name(), &raw).map_err(|error| {
            io::Error::other(format!(
                "the {} key could not be written to {} ({error})",
                self.record_name(),
                store.name()
            ))
        })?;
        self.leave_store_note(store);
        Ok(())
    }

    /// Put a note where the file was saying the record is in `store`, so a
    /// later run whose store refuses to read knows there is a record — and
    /// errs instead of minting over it — and a stale key file is gone.
    fn leave_store_note(&self, store: &(dyn SecureStore + Send)) {
        let note = format!("{STORE_NOTE} {}\n", store.name());
        if let Err(error) = save_file(&self.file, note.as_bytes()) {
            eprintln!(
                "rowel-cli: the {} key is in {} but {} could not be updated: {error}",
                self.record_name(),
                store.name(),
                self.file.display()
            );
        }
    }

    /// The store, unless it has refused once this run.
    fn store(&self) -> Option<&(dyn SecureStore + Send)> {
        if self.store_failed.get() {
            return None;
        }
        self.store.as_deref()
    }

    /// The store refused: say so once, and use the file from here on.
    fn fall_back(&self, error: io::Error) {
        if self.store_failed.replace(true) {
            return;
        }
        let name = self.store.as_ref().map_or("the secure store", |s| s.name());
        eprintln!(
            "rowel-cli: {name} could not be used for the {} key ({error}); using {} for now",
            self.record_name(),
            self.file.display()
        );
    }
}

fn parse(raw: &[u8], what: &str) -> io::Result<ClientKey> {
    serde_json::from_slice(raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{what} is not a client key record: {e}"),
        )
    })
}

/// The first words of the note [`Keys::leave_store_note`] writes.
const STORE_NOTE: &str = "rowel-cli: this key is kept in";

fn is_store_note(path: &Path) -> bool {
    fs::read(path).is_ok_and(|raw| raw.starts_with(STORE_NOTE.as_bytes()))
}

/// A key file beside a secure store, read as earlier releases wrote one: a
/// public key and a name. No release wrote a private half there, so one in
/// the file was put there by another program that kept a copy, and is not
/// taken as this client's.
fn load_public(path: &Path) -> io::Result<Option<ClientKey>> {
    Ok(load_file(path)?.map(|key| ClientKey {
        secret: None,
        legacy_key: None,
        ..key
    }))
}

/// The key file at `path`, or `None` when there is none.
fn load_file(path: &Path) -> io::Result<Option<ClientKey>> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    parse(&raw, &path.display().to_string()).map(Some)
}

/// Replace the file at `path` whole, owner-only, in a directory that is the
/// owner's alone.
fn save_file(path: &Path, raw: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        private_dir(dir)?;
    }
    rowel_core::atomic::atomic_write_private(path, raw).map_err(|e| io::Error::other(e.to_string()))
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(dir)
}

// Windows has no mode bits; a file under `%APPDATA%` is the user's by the
// profile's own ACL, which is what the owner-only mode means on Unix.
#[cfg(not(unix))]
fn private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)
}

/// The service both platforms' items are filed under; the account is the
/// record's name ([`Keys`]).
#[cfg(any(target_os = "macos", target_os = "windows"))]
const SERVICE: &str = "app.rowel.cli";

/// This platform's secure store, when it has one.
#[cfg(target_os = "macos")]
fn platform_store() -> Option<Box<dyn SecureStore + Send>> {
    Some(Box::new(keychain::Keychain))
}

#[cfg(target_os = "windows")]
fn platform_store() -> Option<Box<dyn SecureStore + Send>> {
    Some(Box::new(credential_manager::CredentialManager))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn platform_store() -> Option<Box<dyn SecureStore + Send>> {
    None
}

/// A generic password in the login keychain: no access control of ours, no
/// entitlement, no biometric gate. Reading it from another program is what
/// the keychain itself prompts for.
#[cfg(target_os = "macos")]
mod keychain {
    use std::io;

    use security_framework::passwords::{generic_password, set_generic_password, PasswordOptions};

    use super::{SecureStore, SERVICE};

    // errSecItemNotFound — no such keychain item.
    const ERR_ITEM_NOT_FOUND: i32 = -25300;

    pub struct Keychain;

    impl SecureStore for Keychain {
        fn read(&self, account: &str) -> io::Result<Option<Vec<u8>>> {
            match generic_password(PasswordOptions::new_generic_password(SERVICE, account)) {
                Ok(raw) => Ok(Some(raw)),
                Err(e) if e.code() == ERR_ITEM_NOT_FOUND => Ok(None),
                Err(e) => Err(io::Error::other(e.to_string())),
            }
        }

        fn write(&self, account: &str, raw: &[u8]) -> io::Result<()> {
            set_generic_password(SERVICE, account, raw).map_err(|e| io::Error::other(e.to_string()))
        }

        fn name(&self) -> &'static str {
            "the login keychain"
        }
    }
}

/// A Credential Manager entry, through `keyring`'s native backend, as the
/// app keeps its own.
#[cfg(target_os = "windows")]
mod credential_manager {
    use std::io;

    use keyring::{Entry, Error};

    use super::{SecureStore, SERVICE};

    pub struct CredentialManager;

    fn entry(account: &str) -> io::Result<Entry> {
        Entry::new(SERVICE, account).map_err(|e| io::Error::other(e.to_string()))
    }

    impl SecureStore for CredentialManager {
        fn read(&self, account: &str) -> io::Result<Option<Vec<u8>>> {
            match entry(account)?.get_secret() {
                Ok(raw) => Ok(Some(raw)),
                Err(Error::NoEntry) => Ok(None),
                Err(e) => Err(io::Error::other(e.to_string())),
            }
        }

        fn write(&self, account: &str, raw: &[u8]) -> io::Result<()> {
            entry(account)?
                .set_secret(raw)
                .map_err(|e| io::Error::other(e.to_string()))
        }

        fn name(&self) -> &'static str {
            "Credential Manager"
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;

    fn file_keys(dir: &Path) -> Keys {
        Keys::in_file(Role::Agent, dir.join("rowel").join("agent.json"))
    }

    #[test]
    fn a_key_is_minted_once_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let keys = file_keys(dir.path());
        assert_eq!(keys.load().unwrap(), None);

        let minted = keys.load_or_mint("Claude Code").unwrap();
        assert_eq!(minted.name, "Claude Code");
        assert!(!minted.key.is_empty());
        assert_eq!(keys.load().unwrap(), Some(minted.clone()));
        assert_eq!(keys.load_or_mint("Other").unwrap(), minted);

        let renamed = ClientKey::new(minted.key.clone(), "Claude");
        keys.save(&renamed).unwrap();
        assert_eq!(keys.load().unwrap(), Some(renamed));
        assert_eq!(keys.location(), keys.file.display().to_string());
    }

    #[test]
    fn the_two_roles_have_their_own_files_and_kinds() {
        assert_eq!(Role::Agent.file_name(), "agent.json");
        assert_eq!(Role::Sidecar.file_name(), "sidecar.json");
        assert_eq!(Role::Agent.kind(), ClientKind::Agent);
        assert_eq!(Role::Sidecar.kind(), ClientKind::Sidecar);
        if let (Some(agent), Some(sidecar)) = (path_for(Role::Agent), path_for(Role::Sidecar)) {
            assert_ne!(agent, sidecar);
            assert_eq!(agent.parent(), sidecar.parent());
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_file_and_its_directory_are_the_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::in_file(Role::Sidecar, dir.path().join("rowel").join("sidecar.json"));
        keys.load_or_mint("Rowel CLI").unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&keys.file), 0o600);
        assert_eq!(mode(keys.file.parent().unwrap()), 0o700);
    }

    #[test]
    fn a_file_that_is_not_a_key_is_an_error_not_a_missing_key() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::in_file(Role::Agent, dir.path().join("agent.json"));
        fs::write(&keys.file, b"{}").unwrap();
        let error = keys.load().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(keys.load_or_mint("Agent").is_err());
    }

    /// A secure store in memory, shared with the test, that can be told to
    /// refuse.
    #[derive(Clone, Default)]
    struct Fake {
        items: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        broken: Arc<Mutex<bool>>,
        /// Reads, and refuses every write.
        read_only: Arc<Mutex<bool>>,
    }

    impl Fake {
        fn item(&self, account: &str) -> Option<ClientKey> {
            self.items
                .lock()
                .unwrap()
                .get(account)
                .map(|raw| serde_json::from_slice(raw).unwrap())
        }
    }

    impl SecureStore for Fake {
        fn read(&self, account: &str) -> io::Result<Option<Vec<u8>>> {
            if *self.broken.lock().unwrap() {
                return Err(io::Error::other("the keychain is locked"));
            }
            Ok(self.items.lock().unwrap().get(account).cloned())
        }
        fn write(&self, account: &str, raw: &[u8]) -> io::Result<()> {
            if *self.broken.lock().unwrap() || *self.read_only.lock().unwrap() {
                return Err(io::Error::other("the keychain is locked"));
            }
            self.items
                .lock()
                .unwrap()
                .insert(account.to_string(), raw.to_vec());
            Ok(())
        }
        fn name(&self) -> &'static str {
            "the fake store"
        }
    }

    fn with_store(dir: &Path, store: &Fake) -> Keys {
        Keys::new(
            Role::Sidecar,
            dir.join("sidecar.json"),
            Some(Box::new(store.clone())),
        )
    }

    fn key(name: &str) -> ClientKey {
        ClientKey::new(format!("{name}-key"), name)
    }

    #[test]
    fn a_file_is_moved_into_an_empty_store_and_the_store_then_wins() {
        let dir = tempfile::tempdir().unwrap();
        let store = Fake::default();
        let keys = with_store(dir.path(), &store);
        assert_eq!(keys.location(), "in the fake store");
        assert_eq!(keys.load().unwrap(), None, "nothing anywhere yet");

        save_file(&keys.file, &serde_json::to_vec(&key("from-file")).unwrap()).unwrap();
        assert_eq!(keys.load().unwrap(), Some(key("from-file")));
        assert_eq!(store.item("sidecar"), Some(key("from-file")), "moved in");
        assert!(is_store_note(&keys.file), "and the file says so");

        save_file(&keys.file, &serde_json::to_vec(&key("stale-file")).unwrap()).unwrap();
        assert_eq!(
            keys.load().unwrap(),
            Some(key("from-file")),
            "the store wins over a file"
        );
        assert!(!is_store_note(&keys.file), "which is left alone by a read");

        keys.save(&key("renamed")).unwrap();
        assert_eq!(store.item("sidecar"), Some(key("renamed")));
        assert!(is_store_note(&keys.file), "a save goes to the store");
    }

    #[test]
    fn a_store_that_refuses_is_stood_in_for_by_the_file_for_the_run() {
        let dir = tempfile::tempdir().unwrap();
        let store = Fake::default();
        *store.broken.lock().unwrap() = true;
        let keys = with_store(dir.path(), &store);
        save_file(&keys.file, &serde_json::to_vec(&key("from-file")).unwrap()).unwrap();

        assert_eq!(keys.load().unwrap(), Some(key("from-file")));
        assert!(keys.file.exists(), "the file is kept");
        assert_eq!(keys.location(), keys.file.display().to_string());
        assert!(keys.save(&key("renamed")).is_err(), "read, never written");
        assert_eq!(load_file(&keys.file).unwrap(), Some(key("from-file")));

        *store.broken.lock().unwrap() = false;
        assert_eq!(
            keys.load().unwrap(),
            Some(key("from-file")),
            "still the file this run"
        );
        assert_eq!(store.item("sidecar"), None);

        let next_run = with_store(dir.path(), &store);
        assert_eq!(next_run.load().unwrap(), Some(key("from-file")));
        assert_eq!(
            store.item("sidecar"),
            Some(key("from-file")),
            "moved on the next run"
        );
        assert!(is_store_note(&next_run.file));
    }

    #[test]
    fn a_fresh_key_is_minted_straight_into_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = Fake::default();
        let keys = with_store(dir.path(), &store);
        let minted = keys.load_or_mint("Rowel CLI").unwrap();
        assert_eq!(store.item("sidecar"), Some(minted.clone()));
        assert!(is_store_note(&keys.file));

        // The store refuses on a later run: there is a key in it, so this is
        // an error, never a second identity minted into the file.
        *store.broken.lock().unwrap() = true;
        let later = with_store(dir.path(), &store);
        assert!(later.load().is_err());
        assert!(later.load_or_mint("Rowel CLI").is_err());
        assert!(is_store_note(&later.file));
        *store.broken.lock().unwrap() = false;
        assert_eq!(with_store(dir.path(), &store).load().unwrap(), Some(minted));
    }

    // A store that reads and will not write is what another program of the
    // user's can arrange; the file is what it can read.
    #[test]
    fn a_private_half_never_falls_back_to_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = Fake::default();
        let keys = with_store(dir.path(), &store);
        *store.broken.lock().unwrap() = true;
        assert!(keys.load_or_mint("Rowel CLI").is_err(), "nothing minted");
        assert!(!keys.file.exists());

        save_file(&keys.file, &serde_json::to_vec(&key("from-file")).unwrap()).unwrap();
        let later = with_store(dir.path(), &store);
        assert_eq!(later.load().unwrap(), Some(key("from-file")));
        assert!(later.load_or_mint("Rowel CLI").is_err(), "nor paired");
        assert_eq!(load_file(&later.file).unwrap(), Some(key("from-file")));

        *store.broken.lock().unwrap() = false;
        let mended = with_store(dir.path(), &store);
        let paired = mended.load_or_mint("Rowel CLI").unwrap();
        assert_eq!(store.item("sidecar"), Some(paired.clone()));
        assert!(is_store_note(&mended.file));

        *store.read_only.lock().unwrap() = true;
        let renamed = ClientKey {
            name: "Renamed".into(),
            ..paired.clone()
        };
        assert!(with_store(dir.path(), &store).save(&renamed).is_err());
        assert!(is_store_note(&mended.file), "nothing but the note");
        assert_eq!(store.item("sidecar"), Some(paired));
    }

    // The note that says "there is a record" is a plain file another
    // program can remove; with it gone, a failed read looks like no record.
    #[test]
    fn a_read_that_fails_with_no_note_does_not_overwrite_the_stored_pair() {
        let dir = tempfile::tempdir().unwrap();
        let store = Fake::default();
        let stored = with_store(dir.path(), &store)
            .load_or_mint("Rowel CLI")
            .unwrap();
        fs::remove_file(dir.path().join("sidecar.json")).unwrap();

        let keys = with_store(dir.path(), &store);
        *store.broken.lock().unwrap() = true;
        assert_eq!(keys.load().unwrap(), None);
        *store.broken.lock().unwrap() = false;
        assert!(keys.load_or_mint("Rowel CLI").is_err());
        assert_eq!(store.item("sidecar"), Some(stored));
    }

    // Adoption writes records that hold the pre-proof key and no private
    // half: those do not fall back to files either.
    #[test]
    fn an_adoption_the_store_will_not_keep_leaves_no_key_in_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = Fake::default();
        let stored = |file: &str| {
            Keys::new(
                Role::Agent,
                dir.path().join(file),
                Some(Box::new(store.clone())),
            )
        };
        stored("agent.json").save(&key("Claude at work")).unwrap();
        *store.read_only.lock().unwrap() = true;

        let codex = stored("agent-codex.json").adopting("codex", stored("agent.json"));
        assert!(codex.load_or_mint("Codex").is_err());
        for file in ["agent.json", "agent-codex.json"] {
            let raw = fs::read_to_string(dir.path().join(file)).unwrap_or_default();
            assert!(!raw.contains("Claude at work-key"), "{file}: {raw}");
        }
        assert_eq!(store.item("agent"), Some(key("Claude at work")));
    }

    // A pair in the file where the store has none was planted by whoever
    // kept a copy of it.
    #[test]
    fn a_private_half_found_in_the_file_is_not_taken_as_the_clients() {
        let dir = tempfile::tempdir().unwrap();
        let store = Fake::default();
        let keys = with_store(dir.path(), &store);
        let planted = ClientKey::mint("Rowel CLI");
        save_file(&keys.file, &serde_json::to_vec(&planted).unwrap()).unwrap();

        let own = keys.load_or_mint("Rowel CLI").unwrap();
        assert_ne!(own.key, planted.key);
        assert_ne!(own.secret, planted.secret);
        assert_eq!(store.item("sidecar"), Some(own));
        assert!(is_store_note(&keys.file));
    }

    #[test]
    fn each_agent_platform_has_a_record_of_its_own_named_safely() {
        assert_eq!(agent_file("claude-code"), "agent-claude-code.json");
        assert_eq!(agent_file("codex"), "agent-codex.json");
        assert_eq!(agent_file("Some Agent!"), "agent-some-agent.json");
        assert_eq!(agent_file("../../etc/passwd"), "agent-etc-passwd.json");
        assert_eq!(agent_file(""), "agent-cli.json");
        assert_eq!(agent_file("///"), "agent-cli.json");
        let long = agent_file(&"x".repeat(500));
        assert!(long.len() <= "agent-.json".len() + 64, "{long}");
        if let (Some(dir), Some(shared)) = (dirs::config_dir(), path_for(Role::Agent)) {
            let own = config_path(&agent_file("codex")).unwrap();
            assert_eq!(own.parent(), shared.parent());
            assert!(own.starts_with(dir));
        }
    }

    /// The agent records of `platform` and the shared one, as files in `dir`.
    /// The record `key` was before it was given its pair.
    fn unpaired(key: &ClientKey) -> ClientKey {
        ClientKey {
            key: key.legacy_key.clone().expect("a record from before"),
            secret: None,
            legacy_key: None,
            ..key.clone()
        }
    }

    fn agent_keys(dir: &Path, platform: &str) -> Keys {
        Keys::in_file(Role::Agent, dir.join(agent_file(platform)))
            .adopting(platform, Keys::in_file(Role::Agent, dir.join("agent.json")))
    }

    // The record every platform shared goes, key and name, to the first
    // platform that needs one, and is marked so; the next platform mints
    // its own — one approval for it, none for the first — and an older
    // release still reads the shared record as the key it was.
    #[test]
    fn the_shared_agent_record_is_adopted_once_and_the_next_platform_mints_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let shared = Keys::in_file(Role::Agent, dir.path().join("agent.json"));
        shared.save(&key("Claude at work")).unwrap();

        let codex = agent_keys(dir.path(), "codex")
            .load_or_mint("Codex")
            .unwrap();
        assert_eq!(
            unpaired(&codex),
            key("Claude at work"),
            "adopted, name and all"
        );
        assert!(codex.identity().is_some(), "and given a pair to prove");
        let marked = shared.load().unwrap().unwrap();
        assert_eq!(marked.adopted_by.as_deref(), Some("codex"));
        let raw = fs::read(&shared.file).unwrap();
        let before: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            before["key"], "Claude at work-key",
            "still the key to an older reader"
        );

        let cursor = agent_keys(dir.path(), "cursor")
            .load_or_mint("Cursor")
            .unwrap();
        assert_ne!(cursor.key, codex.key, "a key of its own");
        assert_eq!(cursor.name, "Cursor");
        assert_eq!(
            agent_keys(dir.path(), "codex")
                .load_or_mint("Codex")
                .unwrap(),
            codex,
            "and the adopter keeps what it took"
        );
    }

    // An adoption cut short after the mark and before the key was written
    // as the platform's own is finished by that platform's next run, and is
    // nobody else's to take meanwhile: the key never ends up two platforms'.
    #[test]
    fn an_adoption_cut_short_is_finished_by_its_platform_and_left_by_another() {
        let dir = tempfile::tempdir().unwrap();
        let shared = Keys::in_file(Role::Agent, dir.path().join("agent.json"));
        shared
            .save(&ClientKey {
                adopted_by: Some("codex".into()),
                ..key("Claude at work")
            })
            .unwrap();

        let cursor = agent_keys(dir.path(), "cursor")
            .load_or_mint("Cursor")
            .unwrap();
        assert_ne!(cursor.key, key("Claude at work").key, "not the marked key");

        let codex = agent_keys(dir.path(), "codex")
            .load_or_mint("Codex")
            .unwrap();
        assert_eq!(
            unpaired(&codex),
            key("Claude at work"),
            "its own to finish taking"
        );
        assert_eq!(
            shared.load().unwrap().unwrap().adopted_by.as_deref(),
            Some("codex")
        );
    }

    // A mark that cannot be written takes nothing: the key stays shared and
    // unwritten elsewhere, rather than one platform's with nothing saying so.
    #[cfg(unix)]
    #[test]
    fn a_mark_that_will_not_write_takes_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let held = dir.path().join("held");
        fs::create_dir(&held).unwrap();
        let shared = Keys::in_file(Role::Agent, held.join("agent.json"));
        shared.save(&key("Claude at work")).unwrap();
        fs::set_permissions(&held, fs::Permissions::from_mode(0o500)).unwrap();

        let codex = Keys::in_file(Role::Agent, dir.path().join(agent_file("codex")))
            .adopting("codex", Keys::in_file(Role::Agent, held.join("agent.json")));
        let taken = codex.load_or_mint("Codex");
        fs::set_permissions(&held, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(taken.is_err());
        assert_eq!(codex.load().unwrap(), None);
        assert_eq!(shared.load().unwrap().unwrap().adopted_by, None);
    }

    // The platforms looked for are the ones this tool knows by name, with or
    // without a file, and every other the directory names, so one named by
    // `--platform` is listed beside them.
    #[test]
    fn the_platforms_looked_for_are_the_known_ones_and_the_agent_files_in_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        for platform in ["cursor", "browser-use", "cli"] {
            Keys::in_file(Role::Agent, dir.path().join(agent_file(platform)))
                .save(&key(platform))
                .unwrap();
        }
        Keys::in_file(Role::Agent, dir.path().join("agent.json"))
            .save(&key("shared"))
            .unwrap();
        Keys::in_file(Role::Sidecar, dir.path().join("sidecar.json"))
            .save(&key("sidecar"))
            .unwrap();
        fs::write(dir.path().join(LOCK_FILE), b"").unwrap();
        assert_eq!(
            agent_platforms_in(Some(dir.path())),
            ["claude-code", "codex", "cursor", "browser-use", "cli"],
            "the known ones whatever is there, then the others in order"
        );
        let known: Vec<String> = KNOWN_PLATFORMS.iter().map(|p| p.to_string()).collect();
        assert_eq!(agent_platforms_in(Some(&dir.path().join("absent"))), known);
        assert_eq!(agent_platforms_in(None), known);
    }

    // A record in the secure store whose note is gone — it could not be
    // written, or was deleted — still reads, and the read puts the note
    // back, so the record is found by the directory again.
    #[test]
    fn a_record_in_the_store_gets_its_missing_note_back_when_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = Fake::default();
        let keys = with_store(dir.path(), &store);
        let minted = keys.load_or_mint("Rowel CLI").unwrap();
        fs::remove_file(&keys.file).unwrap();

        let later = with_store(dir.path(), &store);
        assert_eq!(later.load().unwrap(), Some(minted));
        assert!(is_store_note(&later.file));
    }

    // A shared record that still carries the dialog's default name for one
    // platform is that platform's: another one mints rather than take it.
    #[test]
    fn a_shared_record_named_for_another_platform_is_left_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let shared = Keys::in_file(Role::Agent, dir.path().join("agent.json"));
        shared.save(&key("Claude Code")).unwrap();

        let codex = agent_keys(dir.path(), "codex")
            .load_or_mint("Codex")
            .unwrap();
        assert_ne!(codex.key, "Claude Code-key");
        assert_eq!(shared.load().unwrap().unwrap().adopted_by, None);

        let claude = agent_keys(dir.path(), "claude-code")
            .load_or_mint("Claude Code")
            .unwrap();
        assert_eq!(unpaired(&claude), key("Claude Code"));
        assert_eq!(
            shared.load().unwrap().unwrap().adopted_by.as_deref(),
            Some("claude-code")
        );
    }

    // Two first runs at once end with one key: the second waits on the lock
    // and finds what the first minted.
    #[test]
    fn first_runs_at_the_same_moment_mint_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rowel").join("sidecar.json");
        let start = Arc::new(std::sync::Barrier::new(8));
        let minted: Vec<String> = (0..8)
            .map(|_| {
                let (path, start) = (path.clone(), start.clone());
                std::thread::spawn(move || {
                    let keys = Keys::in_file(Role::Sidecar, path);
                    start.wait();
                    keys.load_or_mint("Rowel CLI").unwrap().key
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert!(minted.iter().all(|key| *key == minted[0]), "{minted:?}");
    }

    // A record is replaced whole, never opened and truncated in place: a
    // file whose mode forbids writing it is still replaced, as a rename
    // replaces it, and nothing is left beside it.
    #[cfg(unix)]
    #[test]
    fn a_record_is_replaced_whole_not_rewritten_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let keys = Keys::in_file(Role::Sidecar, dir.path().join("rowel").join("sidecar.json"));
        keys.save(&key("first")).unwrap();
        fs::set_permissions(&keys.file, fs::Permissions::from_mode(0o400)).unwrap();
        keys.save(&key("second")).unwrap();
        assert_eq!(keys.load().unwrap(), Some(key("second")));
        let names: Vec<String> = fs::read_dir(keys.file.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name != LOCK_FILE)
            .collect();
        assert_eq!(names, ["sidecar.json"]);
    }

    #[test]
    fn a_store_files_each_record_under_its_own_account() {
        let dir = tempfile::tempdir().unwrap();
        let store = Fake::default();
        let codex = Keys::new(
            Role::Agent,
            dir.path().join(agent_file("codex")),
            Some(Box::new(store.clone())),
        );
        codex.save(&key("Codex")).unwrap();
        assert_eq!(store.item("agent-codex"), Some(key("Codex")));
        assert_eq!(store.item("agent"), None);
    }

    #[test]
    fn a_minted_record_is_a_pair_that_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let keys = file_keys(dir.path());
        let minted = keys.load_or_mint("Rowel CLI").unwrap();
        let identity = minted.identity().expect("a pair");
        assert_eq!(identity.public_key(), minted.key);
        assert_eq!(minted.legacy_key, None);
        let again = keys.load().unwrap().unwrap().identity().unwrap();
        assert_eq!(again.public_key(), minted.key);
        assert!(!format!("{minted:?}").contains(identity.secret().as_str()));
    }

    #[test]
    fn a_record_from_before_keys_were_proved_is_given_a_pair_and_keeps_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let keys = file_keys(dir.path());
        keys.save(&key("Rowel CLI")).unwrap();

        let paired = keys.load_or_mint("Another name").unwrap();
        assert_eq!(unpaired(&paired), key("Rowel CLI"));
        let identity = paired.identity().expect("a pair");
        assert_eq!(identity.public_key(), paired.key);
        assert_eq!(paired.legacy_key.as_deref(), Some("Rowel CLI-key"));
        assert_eq!(keys.load_or_mint("Another name").unwrap(), paired);
        assert_eq!(keys.load_proving().unwrap(), Some(paired));
    }

    #[test]
    fn reading_a_record_to_prove_it_mints_nothing_and_leaves_a_taken_record() {
        let dir = tempfile::tempdir().unwrap();
        let keys = file_keys(dir.path());
        assert_eq!(keys.load_proving().unwrap(), None);
        assert_eq!(keys.load().unwrap(), None);

        let taken = ClientKey {
            adopted_by: Some("codex".into()),
            ..key("Claude at work")
        };
        keys.save(&taken).unwrap();
        assert_eq!(keys.load_proving().unwrap(), Some(taken));

        keys.save(&key("Claude at work")).unwrap();
        assert_eq!(keys.load_locked().unwrap(), Some(key("Claude at work")));
        let paired = keys.load_proving().unwrap().unwrap();
        assert!(paired.identity().is_some());
        assert_eq!(keys.load().unwrap(), Some(paired));
    }

    #[test]
    fn a_private_half_that_does_not_read_is_an_error_not_a_new_pair() {
        let dir = tempfile::tempdir().unwrap();
        let keys = file_keys(dir.path());
        let broken = ClientKey {
            secret: Some(Secret("not a key".into())),
            ..key("Rowel CLI")
        };
        keys.save(&broken).unwrap();
        let error = keys.load_or_mint("Rowel CLI").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(keys.load().unwrap(), Some(broken));
    }
}
