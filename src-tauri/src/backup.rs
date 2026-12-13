//! Automatic backups, on the desktop. While the vault is unlocked, the open
//! lockbox is saved as a `.rowel` backup — the pack a manual backup writes
//! (`commands::vault::export_vault`), under its name with a mark of its own —
//! into a folder of the user's choosing, at most once a calendar day and only
//! when it changed since its last one. The ten newest of each lockbox's are
//! kept, and nothing else in the folder is touched. Checked when a session
//! opens and every hour while the app runs.
//!
//! What a check found is noted beside the vault (`storage::AUTO_BACKUP_FILE`):
//! when the last backup was written and what it held, or why the last try did
//! not get one into the folder. The Settings row says it; nothing is ever
//! raised as a dialog, and a failed backup stops nothing else.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, NaiveDate};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::app::APP_NAME;
use crate::commands::vault::{backup_file_name, backup_target, pack_open, BACKUP_EXTENSION};
use crate::error::{Error, Result};
use crate::settings::{self, AutoBackupSettings};
use crate::state::AppState;
use crate::workspace::{self, Registry};
use crate::{events, storage};

/// How many automatic backups of one lockbox the folder keeps.
pub const KEPT: usize = 10;

/// How often the app looks, while it runs. A backup is still made at most once
/// a calendar day; an hour is what it takes to see the day turn, which a
/// day-long sleep would see late by however long the machine slept.
const EVERY: Duration = Duration::from_secs(60 * 60);

/// How long a check waits for the setup step, and how often it asks. An
/// unlock holds the step while it opens the session and asks for the check
/// that follows from inside it, and a password change holds it for the
/// Argon2id behind the new key: both are over within seconds.
const STEP_WAIT: Duration = Duration::from_secs(30);
const STEP_POLL: Duration = Duration::from_millis(250);

/// What tells an automatic backup's name from a manual one's.
const MARK: &str = "automatic";

/// How the lockbox's automatic backups stand, as noted beside its vault.
#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Outcome {
    /// When the last one was written (RFC 3339).
    pub at: Option<String>,
    /// What that one held ([`held`]): a lockbox that still digests to it has
    /// not changed since.
    pub digest: Option<String>,
    /// The folder that one went into. Another folder has none of this
    /// lockbox's, whatever the lockbox has done since.
    pub folder: Option<String>,
    /// What this lockbox's backups carry in their names, made at its first
    /// one and kept for good ([`file_name`]). The note moves with the
    /// lockbox's files, so the tag is the lockbox's through a rename and a
    /// move between registry slots, and no other lockbox's.
    pub tag: Option<String>,
    /// Why the last try failed, until one works.
    pub failed: Option<Failure>,
}

/// Why a backup did not land.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Failure {
    /// The folder chosen is not there (a drive unplugged, a folder moved).
    FolderMissing,
    /// The folder would not take the file.
    FolderUnwritable,
    /// The lockbox could not be packed.
    Failed,
}

/// What Settings › Sync & backup shows of automatic backups: the switch, the
/// folder, and how the open lockbox's last one went.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AutoBackupStatus {
    /// Which state of things this is ([`CHANGES`]), so that of two answers
    /// the webview holds the later one, whichever arrived last.
    pub seq: u64,
    pub enabled: bool,
    /// Where they go, for the row to show: empty when no folder was chosen
    /// and the system offers no default one, until one is chosen.
    pub folder: String,
    pub last_at: Option<String>,
    pub failed: Option<Failure>,
}

/// Where backups go when no folder was chosen: a "Rowel Backups" folder in the
/// user's Documents, or in a portable copy's data folder, which travels with
/// it rather than staying on the machine it ran on. `None` on a system that
/// offers nowhere ([`default_base`]): no backup is made until a folder is
/// chosen, and nothing else about automatic backups waits on it.
pub fn default_folder(app: &AppHandle) -> Option<PathBuf> {
    let base = default_base(
        storage::portable_root(),
        app.path().document_dir().ok(),
        app.path().home_dir().ok(),
    )?;
    Some(base.join(format!("{APP_NAME} Backups")))
}

// Where the default folder is made: a portable copy's own data folder; else
// the user's Documents; else their home directory, on a system that names no
// Documents folder, as a Linux session with none configured does.
fn default_base(
    portable: Option<PathBuf>,
    documents: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    portable.or(documents).or(home)
}

// The folder backups go to, and whether it is the default one, which is made
// when it is missing. A folder the user chose is never made: one that has gone
// is said to have gone, not quietly put back somewhere it no longer belongs.
// `None` when none was chosen and the system offers no default.
fn folder_of(app: &AppHandle, config: &AutoBackupSettings) -> Option<(PathBuf, bool)> {
    match &config.folder {
        Some(folder) => Some((folder.clone(), false)),
        None => Some((default_folder(app)?, true)),
    }
}

/// Moved by every change to what [`status`] says: the settings written, a
/// try noted beside the vault. A command's answer and the event a check
/// emits are two routes for the same facts, and an answer read before a
/// backup landed can arrive after the event that announced it.
static CHANGES: AtomicU64 = AtomicU64::new(0);

/// What [`status`] says has changed.
pub fn changed() {
    CHANGES.fetch_add(1, Ordering::SeqCst);
}

/// The settings and the open lockbox's outcome, as the row shows them. The
/// number is read before the facts, so a change landing between the two
/// leaves this answer numbered below the one that announces the change.
pub fn status(app: &AppHandle) -> Result<AutoBackupStatus> {
    let seq = CHANGES.load(Ordering::SeqCst);
    let config = settings::current(app).auto_backup;
    let folder = folder_of(app, &config)
        .map(|(folder, _)| folder.to_string_lossy().into_owned())
        .unwrap_or_default();
    let outcome = read_outcome(&storage::workspace_dir(app)?);
    Ok(AutoBackupStatus {
        seq,
        enabled: config.enabled,
        folder,
        last_at: outcome.at,
        failed: outcome.failed,
    })
}

/// Look every hour, for the life of the app, on a thread of its own.
pub fn start(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(EVERY);
        check(&app);
    });
}

/// Look now, off the caller's thread: a session that has just opened, or the
/// switch just turned on. The caller may hold the session guard; the check
/// waits for it.
pub fn check_soon(app: &AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || check(&app));
}

// One check at a time: the hour and an unlock can land together.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Back the open lockbox up if it is due, and say what came of it. A check
/// that finds the switch off, the vault locked or the lockbox not due does
/// nothing.
pub fn check(app: &AppHandle) {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    // Let go however the check ends, a panic included: one that never let go
    // would turn every later check away, and backups would stop without a
    // word.
    struct Running;
    impl Drop for Running {
        fn drop(&mut self) {
            RUNNING.store(false, Ordering::SeqCst);
        }
    }
    let _running = Running;
    if let Err(e) = run(app) {
        log::info!("no automatic backup this time: {e}");
    }
}

fn run(app: &AppHandle) -> Result<()> {
    let config = settings::current(app).auto_backup;
    if !config.enabled {
        return Ok(());
    }
    let root = storage::root_dir(app)?;
    let state = app.state::<AppState>();
    let today = Local::now().date_naive();

    // The lockbox and the session read together, the registry's lock first as
    // everywhere: what is packed is the session's, under the descriptor and
    // name of the lockbox that is open. One a backup cannot be made of (an org
    // lockbox, one predating descriptors) is not due.
    //
    // Under the setup step, which a password change holds from its first
    // write to its last, and held here until the database has been copied.
    // A change finishing between the descriptor being read and the session's
    // key being taken would pair the old descriptor with the new key, in a
    // backup neither password opens. One under way during the copy has
    // sealed the items under the new key before it re-keys the database: a
    // copy of that, should the change then roll back, is a backup that opens
    // and whose items do not. The step is waited for ([`step_when_free`]):
    // the unlock that asked for this check is still holding it.
    let Some((folder, make)) = folder_of(app, &config) else {
        return Err(Error::Other(
            "no folder was chosen for backups, and this system offers no default one".into(),
        ));
    };
    let into = folder.to_string_lossy().into_owned();
    let step = step_when_free(&state)?;
    let (target, digest, tag, pack, key) = {
        let _paths = state.workspace_lock.lock().unwrap();
        let active = workspace::active_id(app);
        let target = backup_target(&root, &Registry::load(&root), &active, None, |_| true)?;
        let session = state.session.lock().unwrap();
        let state_digest = session
            .store()?
            .state_digest()
            .map_err(crate::session::store_err)?;
        let digest = held(&state_digest, &target.dir);
        let noted = read_outcome(&target.dir);
        if !due(&noted, &digest, &into, today) {
            return Ok(());
        }
        let tag = noted.tag.unwrap_or_else(new_tag);
        let key = Zeroizing::new(session.key()?.sqlcipher_key().to_vec());
        let pack = pack_open(app, &session, &target)?;
        (target, digest, tag, pack, key)
    };

    // Packed without the session guard, as a sync's pack is, so nothing
    // waits on the session for a copy of the whole database; the step is let
    // go once the copy is made. The pack is then held to the key it was made
    // under: a session that has ended or changed since writes nothing.
    let packed = pack();
    drop(step);
    {
        let session = state.session.lock().unwrap();
        if *key != *session.key()?.sqlcipher_key() {
            return Ok(());
        }
    }

    let written = match packed {
        Ok(bytes) => save_into(&folder, make, target.name.as_deref(), &tag, today, bytes),
        Err(e) => {
            log::warn!("an automatic backup could not be packed: {e}");
            Err(Failure::Failed)
        }
    };
    let at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    {
        // Noted against the lockbox that was packed, found by its descriptor
        // as a manual backup's note is (`commands::vault::record_saved`).
        let _paths = state.workspace_lock.lock().unwrap();
        if let Some(id) = workspace::sealed_under(&root, &target.sealed_under) {
            let dir = workspace::dir_of(&root, &id);
            let outcome = match written {
                Ok(_) => Outcome {
                    at: Some(at.clone()),
                    digest: Some(digest),
                    folder: Some(into),
                    tag: Some(tag),
                    failed: None,
                },
                // The tag is kept through a failure: the next try's file is
                // this lockbox's under the same name.
                Err(failure) => Outcome {
                    tag: Some(tag),
                    failed: Some(failure),
                    ..read_outcome(&dir)
                },
            };
            write_outcome(&dir, &outcome)?;
            changed();
            // An automatic backup is a backup: "last saved" counts it.
            if outcome.failed.is_none() {
                workspace::record_backup_in(&root, &id, &at)?;
            }
        }
    }
    events::auto_backup(app, &status(app)?);
    Ok(())
}

// The setup step, once whoever holds it lets go, for up to [`STEP_WAIT`]. A
// check runs on a thread of its own, so the wait holds nothing up; one that
// outlasts it makes no backup this time, and the next check looks again.
fn step_when_free(state: &AppState) -> Result<crate::commands::setup::SetupStep<'_>> {
    let until = Instant::now() + STEP_WAIT;
    loop {
        match crate::commands::setup::begin_step(state) {
            Err(Error::SetupBusy) if Instant::now() < until => std::thread::sleep(STEP_POLL),
            step => return step,
        }
    }
}

/// Whether a lockbox that digests to `digest` ([`held`]) is due an automatic
/// backup into `folder` on `today`: the folder has none of its backups yet (it
/// was only just chosen), or none was written that day and the lockbox holds
/// something the last one did not.
pub(crate) fn due(outcome: &Outcome, digest: &str, folder: &str, today: NaiveDate) -> bool {
    if outcome.folder.as_deref() != Some(folder) {
        return true;
    }
    let done_today = outcome
        .at
        .as_deref()
        .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
        .is_some_and(|at| at.with_timezone(&Local).date_naive() == today);
    !done_today && outcome.digest.as_deref() != Some(digest)
}

/// What a backup of the lockbox in `dir` would hold, as one string to compare:
/// the vault's digest (`SqliteStore::state_digest`), and its recovery slot's.
/// The slot is a sidecar the vault's digest does not cover, and a pack carries
/// it: a kit made since the last backup is a reason for another, or that kit's
/// code opens no backup there is.
fn held(state_digest: &[u8], dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = hex::encode(state_digest);
    if let Ok(slot) = fs::read(dir.join(storage::RECOVERY_SIDECAR_FILE)) {
        digest.push('+');
        digest.push_str(&hex::encode(&Sha256::digest(&slot)[..8]));
    }
    digest
}

// A lockbox's tag: eight hex characters, drawn once.
fn new_tag() -> String {
    let mut tag = crate::crypto::random_hex_id();
    tag.truncate(8);
    tag
}

/// The name of the automatic backup of `date` of the lockbox tagged `tag`: a
/// manual backup's (`backup_file_name`), with the tag and the mark. The
/// lockbox's name is in it to be read; the tag is what makes the name this
/// lockbox's alone, since two lockboxes can share a name, or come to the same
/// one once it is made safe for a file.
pub(crate) fn file_name(lockbox: Option<&str>, tag: &str, date: NaiveDate) -> String {
    let manual = backup_file_name(lockbox, &date.format("%Y-%m-%d").to_string());
    let extension = format!(".{BACKUP_EXTENSION}");
    let stem = manual.strip_suffix(&extension).unwrap_or(&manual);
    format!("{stem} {tag} {MARK}{extension}")
}

/// The day of the automatic backup called `name`, when it is one of the
/// lockbox tagged `tag`: the app's backup prefix, a day, that tag and the
/// mark, whatever name the lockbox had when it was written. What rotation goes
/// by, so a renamed lockbox's older backups are still its own, and nothing
/// else in the folder — a manual backup, another lockbox's, a file of the
/// user's — is ever taken for one.
pub(crate) fn written_on(name: &str, tag: &str) -> Option<NaiveDate> {
    let stem = name
        .strip_prefix(&format!("{APP_NAME} backup "))?
        .strip_suffix(&format!(" {tag} {MARK}.{BACKUP_EXTENSION}"))?;
    let date = stem.get(stem.len().checked_sub(10)?..)?;
    NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()
}

/// Write `bytes` into `folder` as the automatic backup of `today` of the
/// lockbox named `lockbox` and tagged `tag`, then keep its [`KEPT`] newest.
/// The default folder is made when it is missing (`make`); one the user chose
/// has to be there.
pub(crate) fn save_into(
    folder: &Path,
    make: bool,
    lockbox: Option<&str>,
    tag: &str,
    today: NaiveDate,
    bytes: Vec<u8>,
) -> std::result::Result<PathBuf, Failure> {
    if make && fs::create_dir_all(folder).is_err() {
        return Err(Failure::FolderUnwritable);
    }
    if !folder.is_dir() {
        return Err(Failure::FolderMissing);
    }
    let dest = folder.join(file_name(lockbox, tag, today));
    crate::save::write_and_scrub(&dest, bytes).map_err(|e| {
        log::warn!("an automatic backup could not be written: {e}");
        Failure::FolderUnwritable
    })?;
    rotate(folder, tag).map_err(|e| {
        log::warn!("older automatic backups could not be removed: {e}");
        Failure::FolderUnwritable
    })?;
    Ok(dest)
}

// Delete all but the newest `KEPT` automatic backups of the lockbox tagged
// `tag` in `folder`, newest by the day in the name. Files only, never through
// a link.
fn rotate(folder: &Path, tag: &str) -> std::io::Result<()> {
    let mut ours: Vec<(NaiveDate, PathBuf)> = fs::read_dir(folder)?
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| {
            let day = written_on(entry.file_name().to_str()?, tag)?;
            Some((day, entry.path()))
        })
        .collect();
    ours.sort_by_key(|(day, _)| std::cmp::Reverse(*day));
    for (_, old) in ours.into_iter().skip(KEPT) {
        fs::remove_file(old)?;
    }
    Ok(())
}

/// The outcome noted beside the vault in `dir`; none for a lockbox never
/// backed up automatically, or a note that does not read.
pub(crate) fn read_outcome(dir: &Path) -> Outcome {
    fs::read_to_string(dir.join(storage::AUTO_BACKUP_FILE))
        .ok()
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default()
}

pub(crate) fn write_outcome(dir: &Path, outcome: &Outcome) -> Result<()> {
    storage::atomic_write_file(
        &dir.join(storage::AUTO_BACKUP_FILE),
        &serde_json::to_string(outcome)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(text: &str) -> NaiveDate {
        NaiveDate::parse_from_str(text, "%Y-%m-%d").unwrap()
    }

    // Noon on `text`, local time, as an outcome's stamp.
    fn noon(text: &str) -> String {
        day(text)
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_local_timezone(Local)
            .unwrap()
            .to_rfc3339()
    }

    const FOLDER: &str = "/backups";
    const TAG: &str = "a1b2c3d4";
    const OTHER_TAG: &str = "ffff0000";

    fn done(on: &str, digest: &str) -> Outcome {
        Outcome {
            at: Some(noon(on)),
            digest: Some(digest.into()),
            folder: Some(FOLDER.into()),
            tag: Some(TAG.into()),
            failed: None,
        }
    }

    // The descriptor a backup is headed with and the key its database is
    // sealed under are read, and the database copied, under the step a
    // password change holds: taken before any of it and let go after the
    // copy, it keeps a change from landing in between, or a copy from
    // catching one half done.
    #[test]
    fn the_descriptor_and_the_key_are_read_under_the_setup_step() {
        use crate::session::lock_scope::body_of;
        let body = body_of(include_str!("backup.rs"), "fn run(");
        let step = body.find("step_when_free(").expect("run takes the step");
        let let_go = body.find("drop(step)").expect("run lets the step go");
        for read in ["backup_target(", "session.key()", "pack_open(", "pack()"] {
            let at = body
                .find(read)
                .unwrap_or_else(|| panic!("run calls {read}"));
            assert!(step < at && at < let_go, "{read} is under the step");
        }
    }

    // An unlock asks for a check while it still holds the step: the check
    // waits for it to be let go rather than giving the backup up until the
    // next hour.
    #[test]
    fn a_check_waits_for_the_setup_step_to_be_let_go() {
        let state = AppState::default();
        let held = crate::commands::setup::begin_step(&state).unwrap();
        let waited = std::thread::scope(|scope| {
            let waiting = scope.spawn(|| {
                let started = Instant::now();
                step_when_free(&state).map(|_| started.elapsed())
            });
            std::thread::sleep(STEP_POLL * 2);
            drop(held);
            waiting.join().unwrap()
        });
        assert!(waited.unwrap() >= STEP_POLL, "it waited for the step");
        assert!(
            crate::commands::setup::begin_step(&state).is_ok(),
            "and let it go"
        );
    }

    // The default folder goes in a portable copy's own data folder, else in
    // Documents, else in the home directory — a Linux session with no
    // Documents folder configured still has somewhere — and nowhere only
    // when the system offers none of them.
    #[test]
    fn the_default_folder_falls_back_from_documents_to_home() {
        let (portable, documents, home) = (
            PathBuf::from("/media/stick/Rowel"),
            PathBuf::from("/home/me/Documents"),
            PathBuf::from("/home/me"),
        );
        let all = (
            Some(portable.clone()),
            Some(documents.clone()),
            Some(home.clone()),
        );
        assert_eq!(
            default_base(all.0, all.1.clone(), all.2.clone()),
            Some(portable)
        );
        assert_eq!(default_base(None, all.1, all.2.clone()), Some(documents));
        assert_eq!(default_base(None, None, all.2), Some(home));
        assert_eq!(default_base(None, None, None), None);
    }

    // Once a day, and only for a lockbox that changed since the last one.
    #[test]
    fn a_lockbox_is_due_once_a_day_and_only_when_it_changed() {
        let today = day("2026-12-09");
        assert!(due(&Outcome::default(), "a", FOLDER, today));
        assert!(!due(&done("2026-12-09", "a"), "b", FOLDER, today));
        assert!(!due(&done("2026-12-08", "a"), "a", FOLDER, today));
        assert!(due(&done("2026-12-08", "a"), "b", FOLDER, today));
        // A failure since does not make a day's backup a second one.
        let failed = Outcome {
            failed: Some(Failure::FolderMissing),
            ..done("2026-12-09", "a")
        };
        assert!(!due(&failed, "b", FOLDER, today));
    }

    // A folder just chosen has none of the lockbox's backups: it is given
    // one, whether or not the lockbox changed or was backed up that day.
    #[test]
    fn a_newly_chosen_folder_is_due_a_backup() {
        let today = day("2026-12-09");
        assert!(due(&done("2026-12-08", "a"), "a", "/elsewhere", today));
        assert!(due(&done("2026-12-09", "a"), "a", "/elsewhere", today));
    }

    // A recovery kit made since is something the last backup does not hold,
    // though the vault digests as it did.
    #[test]
    fn a_recovery_slot_is_part_of_what_a_backup_holds() {
        let dir = tempfile::tempdir().unwrap();
        let bare = held(&[7; 32], dir.path());
        assert_eq!(bare, hex::encode([7u8; 32]));

        let slot = dir.path().join(storage::RECOVERY_SIDECAR_FILE);
        fs::write(&slot, b"one kit").unwrap();
        let with_kit = held(&[7; 32], dir.path());
        assert_ne!(with_kit, bare);
        assert_eq!(held(&[7; 32], dir.path()), with_kit);

        fs::write(&slot, b"another kit").unwrap();
        assert_ne!(held(&[7; 32], dir.path()), with_kit);
    }

    // The manual backup's name with the lockbox's tag and the mark, read back
    // by the tag, whatever the lockbox was called when it was written.
    #[test]
    fn an_automatic_backup_is_known_by_its_tag() {
        let name = file_name(Some("Work"), TAG, day("2026-12-09"));
        assert_eq!(
            name,
            "Rowel backup Work 2026-12-09 a1b2c3d4 automatic.rowel"
        );
        assert_eq!(written_on(&name, TAG), Some(day("2026-12-09")));
        let unnamed = file_name(None, TAG, day("2026-12-09"));
        assert_eq!(unnamed, "Rowel backup 2026-12-09 a1b2c3d4 automatic.rowel");
        // Renamed since, or never named: the same lockbox's.
        assert_eq!(written_on(&unnamed, TAG), Some(day("2026-12-09")));

        for other in [
            "Rowel backup Work 2026-12-09.rowel",
            "Rowel backup Work 2026-12-09 automatic.rowel",
            "Rowel backup Work 2026-12-09 a1b2c3d4 automatic.rowel.part",
            "Rowel backup Work 2026-12-09 ffff0000 automatic.rowel",
            "Rowel backup Work 2026-13-09 a1b2c3d4 automatic.rowel",
            "Rowel backup Work 2026-12-09 a1b2c3d4 automatic.ROWEL",
            "My Rowel backup Work 2026-12-09 a1b2c3d4 automatic.rowel",
        ] {
            assert_eq!(written_on(other, TAG), None, "{other}");
        }
        assert_eq!(new_tag().len(), 8);
        assert_ne!(new_tag(), new_tag());
    }

    // Two lockboxes whose names come to the same file-safe one, backed up the
    // same day into one folder, are two files.
    #[test]
    fn two_lockboxes_of_one_name_do_not_share_a_file() {
        let folder = tempfile::tempdir().unwrap();
        let today = day("2026-12-09");
        let one = save_into(
            folder.path(),
            false,
            Some("Work"),
            TAG,
            today,
            b"one".to_vec(),
        );
        let two = save_into(
            folder.path(),
            false,
            Some("Work"),
            OTHER_TAG,
            today,
            b"two".to_vec(),
        );
        let (one, two) = (one.unwrap(), two.unwrap());
        assert_ne!(one, two);
        assert_eq!(fs::read(&one).unwrap(), b"one");
        assert_eq!(fs::read(&two).unwrap(), b"two");
    }

    // Ten of a lockbox's own are kept, the oldest by day going first; a
    // manual backup, another lockbox's, a file of the user's and a folder
    // under the same name are all left where they are.
    #[test]
    fn rotation_deletes_only_the_lockboxs_own_oldest() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path();
        // Written under two names: the lockbox was renamed part way.
        let mine = |n: u32| {
            let name = if n < 6 { "Job" } else { "Work" };
            file_name(Some(name), TAG, day(&format!("2026-11-{n:02}")))
        };
        for n in 1..=11 {
            fs::write(path.join(mine(n)), b"old").unwrap();
        }
        let others = [
            "Rowel backup Work 2026-11-01.rowel".to_string(),
            file_name(Some("Home"), OTHER_TAG, day("2026-10-01")),
            file_name(Some("Work"), OTHER_TAG, day("2026-10-01")),
            file_name(None, OTHER_TAG, day("2026-10-01")),
            "notes.txt".to_string(),
        ];
        for other in &others {
            fs::write(path.join(other), b"keep").unwrap();
        }
        fs::create_dir(path.join(file_name(Some("Work"), TAG, day("2026-01-01")))).unwrap();

        let dest = save_into(
            path,
            false,
            Some("Work"),
            TAG,
            day("2026-12-09"),
            b"new".to_vec(),
        )
        .unwrap();

        assert_eq!(fs::read(&dest).unwrap(), b"new");
        let kept: Vec<String> = (1..=11)
            .map(mine)
            .filter(|name| path.join(name).exists())
            .collect();
        assert_eq!(kept.len(), KEPT - 1);
        assert!(!path.join(mine(1)).exists() && !path.join(mine(2)).exists());
        for other in &others {
            assert!(path.join(other).exists(), "{other}");
        }
        assert!(path
            .join(file_name(Some("Work"), TAG, day("2026-01-01")))
            .is_dir());
    }

    // A folder the user chose that is not there is said to be missing, and
    // nothing is made in its place; the default one is made.
    #[test]
    fn a_missing_folder_is_reported_and_the_default_one_is_made() {
        let root = tempfile::tempdir().unwrap();
        let chosen = root.path().join("unplugged");
        assert_eq!(
            save_into(&chosen, false, None, TAG, day("2026-12-09"), b"x".to_vec()),
            Err(Failure::FolderMissing)
        );
        assert!(!chosen.exists());

        let default = root.path().join("Rowel Backups");
        let dest = save_into(&default, true, None, TAG, day("2026-12-09"), b"x".to_vec()).unwrap();
        assert!(dest.starts_with(&default));
    }

    // A file standing where the folder should be is a folder that will not
    // take the backup, and the folder's own file is left alone.
    #[cfg(unix)]
    #[test]
    fn an_unwritable_folder_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("read-only");
        fs::create_dir(&folder).unwrap();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
        let result = save_into(&folder, false, None, TAG, day("2026-12-09"), b"x".to_vec());
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result, Err(Failure::FolderUnwritable));

        let blocked = root.path().join("a-file");
        fs::write(&blocked, b"mine").unwrap();
        assert_eq!(
            save_into(&blocked, true, None, TAG, day("2026-12-09"), b"x".to_vec()),
            Err(Failure::FolderUnwritable)
        );
        assert_eq!(fs::read(&blocked).unwrap(), b"mine");
    }

    // The note beside the vault reads back as written, and one that is not
    // there or does not read is no backup at all.
    #[test]
    fn the_outcome_round_trips_beside_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_outcome(dir.path()), Outcome::default());
        let outcome = Outcome {
            failed: Some(Failure::FolderUnwritable),
            ..done("2026-12-09", "abc")
        };
        write_outcome(dir.path(), &outcome).unwrap();
        assert_eq!(read_outcome(dir.path()), outcome);
        fs::write(dir.path().join(storage::AUTO_BACKUP_FILE), "not json").unwrap();
        assert_eq!(read_outcome(dir.path()), Outcome::default());
    }
}
