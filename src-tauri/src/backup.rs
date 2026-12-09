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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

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

/// What tells an automatic backup's name from a manual one's.
const MARK: &str = "automatic";

/// How the lockbox's automatic backups stand, as noted beside its vault.
#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Outcome {
    /// When the last one was written (RFC 3339).
    pub at: Option<String>,
    /// The vault's digest (`SqliteStore::state_digest`, hex) as that one held
    /// it: a vault that still digests to it has not changed since.
    pub digest: Option<String>,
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
    pub enabled: bool,
    /// Where they go, for the row to show.
    pub folder: String,
    pub last_at: Option<String>,
    pub failed: Option<Failure>,
}

/// Where backups go when no folder was chosen: a "Rowel Backups" folder in the
/// user's Documents, or in a portable copy's data folder, which travels with
/// it rather than staying on the machine it ran on.
pub fn default_folder(app: &AppHandle) -> Result<PathBuf> {
    let base = match storage::portable_root() {
        Some(root) => root,
        None => app
            .path()
            .document_dir()
            .map_err(|e| Error::Other(e.to_string()))?,
    };
    Ok(base.join(format!("{APP_NAME} Backups")))
}

// The folder backups go to, and whether it is the default one, which is made
// when it is missing. A folder the user chose is never made: one that has gone
// is said to have gone, not quietly put back somewhere it no longer belongs.
fn folder_of(app: &AppHandle, config: &AutoBackupSettings) -> Result<(PathBuf, bool)> {
    match &config.folder {
        Some(folder) => Ok((folder.clone(), false)),
        None => Ok((default_folder(app)?, true)),
    }
}

/// The settings and the open lockbox's outcome, as the row shows them.
pub fn status(app: &AppHandle) -> Result<AutoBackupStatus> {
    let config = settings::current(app).auto_backup;
    let (folder, _) = folder_of(app, &config)?;
    let outcome = read_outcome(&storage::workspace_dir(app)?);
    Ok(AutoBackupStatus {
        enabled: config.enabled,
        folder: folder.to_string_lossy().into_owned(),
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
    if let Err(e) = run(app) {
        log::info!("no automatic backup this time: {e}");
    }
    RUNNING.store(false, Ordering::SeqCst);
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
    let (target, digest, pack, key) = {
        let _paths = state.workspace_lock.lock().unwrap();
        let active = workspace::active_id(app);
        let target = backup_target(&root, &Registry::load(&root), &active, None, |_| true)?;
        let session = state.session.lock().unwrap();
        let digest = hex::encode(
            session
                .store()?
                .state_digest()
                .map_err(crate::session::store_err)?,
        );
        if !due(&read_outcome(&target.dir), &digest, today) {
            return Ok(());
        }
        let key = Zeroizing::new(session.key()?.sqlcipher_key().to_vec());
        let pack = pack_open(app, &session, &target)?;
        (target, digest, pack, key)
    };

    // Packed without the guard, as a sync's pack is, and then held to the key
    // it was made under: one a password change has left is not written, and
    // the next check backs the lockbox up under the new one.
    let packed = pack();
    {
        let session = state.session.lock().unwrap();
        if *key != *session.key()?.sqlcipher_key() {
            return Ok(());
        }
    }

    let written = match packed {
        Ok(bytes) => {
            let (folder, make) = folder_of(app, &config)?;
            save_into(&folder, make, target.name.as_deref(), today, bytes)
        }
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
                    failed: None,
                },
                Err(failure) => Outcome {
                    failed: Some(failure),
                    ..read_outcome(&dir)
                },
            };
            write_outcome(&dir, &outcome)?;
            // An automatic backup is a backup: "last saved" counts it.
            if outcome.failed.is_none() {
                workspace::record_backup_in(&root, &id, &at)?;
            }
        }
    }
    events::auto_backup(app, &status(app)?);
    Ok(())
}

/// Whether a lockbox whose vault digests to `digest` is due an automatic
/// backup on `today`: none was written that day, and it holds something the
/// last one did not.
pub(crate) fn due(outcome: &Outcome, digest: &str, today: NaiveDate) -> bool {
    let done_today = outcome
        .at
        .as_deref()
        .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
        .is_some_and(|at| at.with_timezone(&Local).date_naive() == today);
    !done_today && outcome.digest.as_deref() != Some(digest)
}

/// The name of `lockbox`'s automatic backup of `date`: a manual backup's
/// (`backup_file_name`), marked.
pub(crate) fn file_name(lockbox: Option<&str>, date: NaiveDate) -> String {
    let manual = backup_file_name(lockbox, &date.format("%Y-%m-%d").to_string());
    let extension = format!(".{BACKUP_EXTENSION}");
    let stem = manual.strip_suffix(&extension).unwrap_or(&manual);
    format!("{stem} {MARK}{extension}")
}

/// The day of `lockbox`'s automatic backup called `name`, when that is exactly
/// the name one of them has: what rotation goes by, so nothing else in the
/// folder — a manual backup, another lockbox's, a file of the user's — is ever
/// taken for one.
pub(crate) fn written_on(name: &str, lockbox: Option<&str>) -> Option<NaiveDate> {
    let stem = name.strip_suffix(&format!(" {MARK}.{BACKUP_EXTENSION}"))?;
    let date = stem.get(stem.len().checked_sub(10)?..)?;
    let date = NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
    (file_name(lockbox, date) == name).then_some(date)
}

/// Write `bytes` into `folder` as `lockbox`'s automatic backup of `today`,
/// then keep its [`KEPT`] newest. The default folder is made when it is
/// missing (`make`); one the user chose has to be there.
pub(crate) fn save_into(
    folder: &Path,
    make: bool,
    lockbox: Option<&str>,
    today: NaiveDate,
    bytes: Vec<u8>,
) -> std::result::Result<PathBuf, Failure> {
    if make && fs::create_dir_all(folder).is_err() {
        return Err(Failure::FolderUnwritable);
    }
    if !folder.is_dir() {
        return Err(Failure::FolderMissing);
    }
    let dest = folder.join(file_name(lockbox, today));
    crate::save::write_and_scrub(&dest, bytes).map_err(|e| {
        log::warn!("an automatic backup could not be written: {e}");
        Failure::FolderUnwritable
    })?;
    rotate(folder, lockbox).map_err(|e| {
        log::warn!("older automatic backups could not be removed: {e}");
        Failure::FolderUnwritable
    })?;
    Ok(dest)
}

// Delete all but the newest `KEPT` of `lockbox`'s automatic backups in
// `folder`, newest by the day in the name. Files only, never through a link.
fn rotate(folder: &Path, lockbox: Option<&str>) -> std::io::Result<()> {
    let mut ours: Vec<(NaiveDate, PathBuf)> = fs::read_dir(folder)?
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| {
            let day = written_on(entry.file_name().to_str()?, lockbox)?;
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

    fn done(on: &str, digest: &str) -> Outcome {
        Outcome {
            at: Some(noon(on)),
            digest: Some(digest.into()),
            failed: None,
        }
    }

    // Once a day, and only for a lockbox that changed since the last one.
    #[test]
    fn a_lockbox_is_due_once_a_day_and_only_when_it_changed() {
        assert!(due(&Outcome::default(), "a", day("2026-12-09")));
        assert!(!due(&done("2026-12-09", "a"), "b", day("2026-12-09")));
        assert!(!due(&done("2026-12-08", "a"), "a", day("2026-12-09")));
        assert!(due(&done("2026-12-08", "a"), "b", day("2026-12-09")));
        // A failure since does not make a day's backup a second one.
        let failed = Outcome {
            failed: Some(Failure::FolderMissing),
            ..done("2026-12-09", "a")
        };
        assert!(!due(&failed, "b", day("2026-12-09")));
    }

    // The manual backup's name, marked, and read back only from exactly that.
    #[test]
    fn an_automatic_backup_is_known_by_its_whole_name() {
        let name = file_name(Some("Work"), day("2026-12-09"));
        assert_eq!(name, "Rowel backup Work 2026-12-09 automatic.rowel");
        assert_eq!(written_on(&name, Some("Work")), Some(day("2026-12-09")));
        assert_eq!(
            file_name(None, day("2026-12-09")),
            "Rowel backup 2026-12-09 automatic.rowel"
        );

        for other in [
            "Rowel backup Work 2026-12-09.rowel",
            "Rowel backup Work 2026-12-09 automatic.rowel.part",
            "Rowel backup Home 2026-12-09 automatic.rowel",
            "Rowel backup Work 2026-13-09 automatic.rowel",
            "Rowel backup Work 2026-12-09 automatic.ROWEL",
            "My Rowel backup Work 2026-12-09 automatic.rowel",
            "Rowel backup 2026-12-09 automatic.rowel",
        ] {
            assert_eq!(written_on(other, Some("Work")), None, "{other}");
        }
        // The unnamed primary's are not a named lockbox's, and the other way.
        assert_eq!(written_on(&name, None), None);
    }

    // Ten of a lockbox's own are kept, the oldest by day going first; a
    // manual backup, another lockbox's, a file of the user's and a folder
    // under the same name are all left where they are.
    #[test]
    fn rotation_deletes_only_the_lockboxs_own_oldest() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path();
        let mine = |n: u32| file_name(Some("Work"), day(&format!("2026-11-{n:02}")));
        for n in 1..=11 {
            fs::write(path.join(mine(n)), b"old").unwrap();
        }
        let others = [
            "Rowel backup Work 2026-11-01.rowel".to_string(),
            file_name(Some("Home"), day("2026-10-01")),
            file_name(None, day("2026-10-01")),
            "notes.txt".to_string(),
        ];
        for other in &others {
            fs::write(path.join(other), b"keep").unwrap();
        }
        fs::create_dir(path.join(file_name(Some("Work"), day("2026-01-01")))).unwrap();

        let dest = save_into(
            path,
            false,
            Some("Work"),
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
            .join(file_name(Some("Work"), day("2026-01-01")))
            .is_dir());
    }

    // A folder the user chose that is not there is said to be missing, and
    // nothing is made in its place; the default one is made.
    #[test]
    fn a_missing_folder_is_reported_and_the_default_one_is_made() {
        let root = tempfile::tempdir().unwrap();
        let chosen = root.path().join("unplugged");
        assert_eq!(
            save_into(&chosen, false, None, day("2026-12-09"), b"x".to_vec()),
            Err(Failure::FolderMissing)
        );
        assert!(!chosen.exists());

        let default = root.path().join("Rowel Backups");
        let dest = save_into(&default, true, None, day("2026-12-09"), b"x".to_vec()).unwrap();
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
        let result = save_into(&folder, false, None, day("2026-12-09"), b"x".to_vec());
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result, Err(Failure::FolderUnwritable));

        let blocked = root.path().join("a-file");
        fs::write(&blocked, b"mine").unwrap();
        assert_eq!(
            save_into(&blocked, true, None, day("2026-12-09"), b"x".to_vec()),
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
