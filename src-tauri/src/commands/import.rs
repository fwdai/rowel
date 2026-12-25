//! Import/export commands — the boundary between the pure `import` parser and the
//! app's crypto/store. Parsing produces plaintext `ImportedEntry` values; writing
//! seals each with the session payload cipher (`PayloadCipher::seal` +
//! `migrate::build_record`) and writes the lot in one transaction — the same
//! seal/record convention as
//! `import_swftx`, so payload sealing is never reimplemented here.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::Serialize;
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::crypto::PayloadCipher;
use crate::error::{Error, Result};
use crate::events;
use crate::grants::{self, PathGrants, Purpose};
use crate::import::authenticator::{self, Login, Place};
use crate::import::{self, EntryKind, Format, ImportedEntry, RowError};
use crate::models::{Entry, EntryMetaDto};
use crate::save;
use crate::scan::{self, qr, Image};
use crate::session::{list_metas, live_records, store_err};
use crate::state::AppState;
use crate::storage;
use crate::store::{identity, migrate, Record, SqliteStore, VaultStore};

// Bound the input: a foreign export should never be gigabytes or millions of rows.
pub(crate) const MAX_BYTES: u64 = 25 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;

/// What the import picker offers: the files the importers read. `Format`
/// detection does not depend on it — a drop of any name is still parsed.
pub const EXTENSIONS: [&str; 4] = ["json", "csv", "1pux", "2fas"];

// How many pictures one import of an authenticator's QR codes reads. Google
// puts about ten accounts on each.
const MAX_IMAGES: usize = 32;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RowErrorDto {
    pub row: usize,
    pub message: String,
}

impl From<&RowError> for RowErrorDto {
    fn from(e: &RowError) -> Self {
        RowErrorDto {
            row: e.row,
            message: e.message.clone(),
        }
    }
}

// Preview (dry_run): `imported` is 0 and `total` is the would-be count. Real run:
// `imported` is what was written, `skipped` the rows that failed to parse,
// `duplicates` the rows dropped because the vault already held them verbatim,
// and `entries` the refreshed vault (empty on a preview, which wrote nothing).
// A preview counts duplicates too, so what it shows is what a real run does.
// `attached` are an authenticator's codes put onto logins the vault already
// held rather than written as new ones (see `import::authenticator`): counted
// apart from `imported`, previewed the same way.
// `warnings` are rows that imported but left something behind (an attachment,
// an unusable passkey): they are in `total`, never in `skipped`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub total: usize,
    pub imported: usize,
    pub attached: usize,
    pub skipped: usize,
    pub duplicates: usize,
    pub dry_run: bool,
    pub errors: Vec<RowErrorDto>,
    pub warnings: Vec<RowErrorDto>,
    pub entries: Vec<EntryMetaDto>,
}

// What one blocking pass over the file produced: the parse, plus the sealed rows
// when it was a real run (a preview seals nothing). The plaintext rows are kept
// alongside the sealed ones because the duplicate check compares plaintext, and
// it can only run later — under the session lock, where the store is.
struct Parsed {
    total: usize,
    errors: Vec<RowErrorDto>,
    warnings: Vec<RowErrorDto>,
    entries: Zeroizing<Vec<ImportedEntry>>,
    records: Vec<Record>,
    // The rows are an authenticator's codes, which may go onto logins the
    // vault already holds (`Format::attaches_codes`).
    attaches: bool,
}

// Parse a foreign export and either preview it (dry_run) or write it into the open
// vault. `format` is an explicit name or "auto" to detect by extension/content.
// `path` has to be one the user chose as an export (see `chosen`).
//
// The read, the parse and the seal loop are one hop onto the blocking pool (see
// `import`): a 25 MB export is disk I/O followed by a CPU-bound pass over every
// row, and neither belongs on the IPC thread or on an async worker.
#[tauri::command]
pub async fn import_entries(
    path: String,
    format: String,
    dry_run: bool,
    app: AppHandle,
    state: State<'_, AppState>,
    grants: State<'_, PathGrants>,
) -> Result<ImportReport> {
    let writer = writer(&state, dry_run)?;
    chosen(&grants, Path::new(&path), dry_run)?;
    let load = move || -> Result<Source> {
        let (bytes, unpacked) = read_import_file(Path::new(&path))?;
        let name = Path::new(&path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let format = resolve_format(&format, unpacked, &name, &bytes)?;
        Ok((Zeroizing::new(bytes), format))
    };
    import(load, dry_run, writer, &app, &state).await
}

/// Preview, or write into the open vault, the transfer another password manager
/// handed over through the system (see `crate::exchange`): the same pass as a
/// file's, over a document that is already in memory and is always CXF.
/// `arrival` is the transfer the webview was told of and previewed, so nothing
/// else is ever written under its counts; writing it is what lets go of it.
#[tauri::command]
pub async fn import_exchange(
    arrival: crate::exchange::Arrival,
    dry_run: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ImportReport> {
    let writer = writer(&state, dry_run)?;
    let document = crate::exchange::document(arrival)?;
    let report = import(
        move || Ok((document, Format::Cxf)),
        dry_run,
        writer,
        &app,
        &state,
    )
    .await?;
    if !dry_run {
        crate::exchange::release(arrival);
    }
    Ok(report)
}

/// Preview, or write into the open vault, the accounts an authenticator's QR
/// codes carry, read off the pictures at `paths`: Google Authenticator's
/// transfer codes, or a site's own enrolment code. Each picture has to be one
/// the user chose for this, as a file is for `import_entries` — picked as
/// `importImages` or dropped on the window. A QR code that is not such a link
/// is passed over; pictures holding none at all are `Unrecognized`.
///
/// The pictures are read on the blocking pool, decoded in memory and never
/// written anywhere; the links read off them are scrubbed once parsed.
#[tauri::command]
pub async fn import_qr_images(
    paths: Vec<String>,
    dry_run: bool,
    app: AppHandle,
    state: State<'_, AppState>,
    grants: State<'_, PathGrants>,
) -> Result<ImportReport> {
    let writer = writer(&state, dry_run)?;
    if paths.is_empty() || paths.len() > MAX_IMAGES {
        return Err(Error::Other(format!(
            "pick between 1 and {MAX_IMAGES} pictures"
        )));
    }
    // Every picture is asked for before any is spent, so a refusal leaves the
    // user's choice of the others standing.
    for path in &paths {
        chosen(&grants, Path::new(path), true)?;
    }
    if !dry_run {
        for path in &paths {
            chosen(&grants, Path::new(path), false)?;
        }
    }
    let load = move || Ok((links_in(&paths)?, Format::GoogleAuthenticator));
    import(load, dry_run, writer, &app, &state).await
}

// The `otpauth` links the QR codes in the pictures at `paths` hold, one to a
// line, as the Google Authenticator adapter reads them.
fn links_in(paths: &[String]) -> Result<Zeroizing<Vec<u8>>> {
    let mut codes = Vec::new();
    for path in paths {
        let file = scan::local_path(path);
        codes.extend(
            qr::read(Image::File(&file))?
                .into_iter()
                .filter(|code| import::is_otpauth(code.as_bytes())),
        );
    }
    if codes.is_empty() {
        return Err(Error::Unrecognized);
    }
    // Sized up front, so no outgrown copy is left behind unscrubbed.
    let mut links = Zeroizing::new(Vec::with_capacity(
        codes.iter().map(|code| code.len() + 1).sum(),
    ));
    for code in &codes {
        links.extend_from_slice(code.as_bytes());
        links.push(b'\n');
    }
    Ok(links)
}

/// The transfer from another app that is held, if one is. Asked once the
/// webview listens for `exchange:held`, for what it was not there to hear;
/// from then on every change is announced.
#[tauri::command]
pub fn exchange_held() -> crate::exchange::Held {
    crate::exchange::held()
}

/// Whether this device can be handed another app's credentials at all.
#[tauri::command]
pub fn exchange_supported() -> bool {
    crate::exchange::supported()
}

// The bytes an import parses and the adapter that reads them.
type Source = (Zeroizing<Vec<u8>>, Format);

// What a real run seals and writes with; a preview has neither.
type Writer = (Option<PayloadCipher>, Option<crate::session::Epoch>);

// Taken before any work on the source, so a locked vault is turned away at
// once instead of after parsing. A preview writes nothing and so needs no
// cipher, but it still reports what is in a file the webview named or in what
// another app sent — only an open vault may ask for that. The epoch comes with
// the cipher: the write is only accepted by the session the cipher belongs to
// (see `Session::store_at`).
fn writer(state: &AppState, dry_run: bool) -> Result<Writer> {
    let session = state.session.lock();
    Ok(match dry_run {
        true => {
            session.key()?;
            (None, None)
        }
        false => (Some(session.payload_cipher()?), Some(session.epoch())),
    })
}

// One import, whatever it reads: `load` produces the bytes and names their
// format on the blocking pool, where the parse and the seal loop follow.
async fn import(
    load: impl FnOnce() -> Result<Source> + Send + 'static,
    dry_run: bool,
    (cipher, epoch): Writer,
    app: &AppHandle,
    state: &AppState,
) -> Result<ImportReport> {
    let emitter = app.clone();
    let parsed = super::blocking(move || -> Result<Parsed> {
        let (bytes, fmt) = load()?;

        let parsed = fmt.importer().parse(&bytes);
        if parsed.encrypted {
            return Err(Error::EncryptedExport);
        }
        if parsed.entries.len() > MAX_ENTRIES {
            return Err(Error::Other("too many entries to import".into()));
        }
        let total = parsed.entries.len();
        let errors: Vec<RowErrorDto> = parsed.errors.iter().map(RowErrorDto::from).collect();
        let warnings: Vec<RowErrorDto> = parsed.warnings.iter().map(RowErrorDto::from).collect();

        // Seal every plaintext entry (seal payload + build a Record), emitting
        // progress — the same seal helper the rest of the app uses.
        let mut records = Vec::new();
        if let Some(cipher) = cipher {
            records.reserve(total);
            for (i, imported) in parsed.entries.iter().enumerate() {
                let entry = imported_to_entry(imported);
                let payload = cipher.seal(&entry)?;
                records.push(migrate::build_record(&entry, payload)?);
                events::import_progress(&emitter, i + 1, total);
            }
        }
        Ok(Parsed {
            total,
            errors,
            warnings,
            entries: parsed.entries,
            records,
            attaches: fmt.attaches_codes(),
        })
    })
    .await?;

    // The store lives behind the session mutex and is only reachable from this
    // thread, so the duplicate check and the write happen together, here.
    let session = state.session.lock();

    if dry_run {
        // The vault was open when the preview began (checked above), but the
        // parse ran outside the lock and a lock may have landed since. A
        // preview writes nothing, so a vault that closed under it is not an
        // error — there is merely nothing left to compare against, and it
        // reports no duplicates and nothing to attach to.
        let plan = match (session.store(), session.payload_cipher()) {
            (Ok(store), Ok(cipher)) => {
                Some(plan(store, &cipher, &parsed.entries, parsed.attaches)?)
            }
            _ => None,
        };
        let count = |wanted: fn(&Place) -> bool| {
            plan.as_ref()
                .map_or(0, |plan| plan.places.iter().filter(|p| wanted(p)).count())
        };
        return Ok(ImportReport {
            total: parsed.total,
            imported: 0,
            attached: count(|p| matches!(p, Place::Onto(_))),
            skipped: parsed.errors.len(),
            duplicates: count(|p| *p == Place::Held),
            dry_run: true,
            errors: parsed.errors,
            warnings: parsed.warnings,
            entries: Vec::new(),
        });
    }

    let store = match epoch {
        Some(epoch) => session.store_at(epoch)?,
        None => session.store()?,
    };
    let cipher = session.payload_cipher()?;
    let plan = plan(store, &cipher, &parsed.entries, parsed.attaches)?;
    let (imported, attached) = write(store, &cipher, parsed.records, &parsed.entries, plan)?;
    crate::credential_identities::publish(app);

    Ok(ImportReport {
        total: parsed.total,
        imported,
        attached,
        skipped: parsed.errors.len(),
        // Every parsed row was sealed, so whatever `total` neither wrote nor
        // attached was dropped as a duplicate.
        duplicates: parsed.total - imported - attached,
        dry_run: false,
        errors: parsed.errors,
        warnings: parsed.warnings,
        entries: list_metas(store)?,
    })
}

// What a run does with each parsed row — writes it (`New`), leaves it as one
// the vault already holds (`Held`), or puts its one-time code onto the login at
// that index of `logins` (`Onto`) — and those logins, unsealed.
struct Plan {
    places: Vec<Place>,
    logins: Vec<Entry>,
}

// Write the rows of a run as `plan` says, in one transaction: a crash partway
// through must leave the vault as it was, not half-imported. `records` are the
// rows as sealed, one for each of `entries`; `import` writes each record's own
// timestamps verbatim, which is what we want — `build_record` already stamped
// every row when it was sealed. A code that goes onto a login already there
// reseals that login with it, stamped now or past the stamp it holds so the
// change wins the sync race like any edit. How many rows were written new, and
// how many attached.
fn write(
    store: &SqliteStore,
    cipher: &PayloadCipher,
    records: Vec<Record>,
    entries: &[ImportedEntry],
    Plan { places, mut logins }: Plan,
) -> Result<(usize, usize)> {
    let mut writes: Vec<Record> = records
        .into_iter()
        .zip(&places)
        .filter(|(_, place)| **place == Place::New)
        .map(|(record, _)| record)
        .collect();
    let imported = writes.len();
    let now = super::vault::now();
    for (entry, place) in entries.iter().zip(&places) {
        if let Place::Onto(at) = *place {
            let login = &mut logins[at];
            login.otp = entry.otp.clone();
            login.updated_at = Some(now.clone());
            let mut record = migrate::build_record(login, cipher.seal(login)?)?;
            if let Some(held) = store.row_meta(&login.id).map_err(store_err)? {
                record.updated_at = identity::rename_stamp(held.updated_at, record.updated_at);
            }
            writes.push(record);
        }
    }
    store.import(&writes).map_err(store_err)?;
    Ok((imported, writes.len() - imported))
}

fn plan(
    store: &SqliteStore,
    cipher: &PayloadCipher,
    entries: &[ImportedEntry],
    attaches: bool,
) -> Result<Plan> {
    let duplicates = duplicate_flags(store, cipher, entries)?;
    let (places, logins) = match attaches {
        true => attach_places(store, cipher, entries)?,
        false => (vec![Place::New; entries.len()], Vec::new()),
    };
    let places = duplicates
        .into_iter()
        .zip(places)
        .map(|(duplicate, place)| if duplicate { Place::Held } else { place })
        .collect();
    Ok(Plan { places, logins })
}

// Where each of an authenticator's accounts goes among the vault's logins (see
// `authenticator::places`), and the logins it weighed. Only a login titled with
// one of the issuers, or at one of them as its website's host, could fit, so
// those are narrowed on the plaintext columns before any is unsealed — as
// `duplicate_flags` does.
fn attach_places(
    store: &SqliteStore,
    cipher: &PayloadCipher,
    entries: &[ImportedEntry],
) -> Result<(Vec<Place>, Vec<Entry>)> {
    let issuers: HashSet<String> = entries
        .iter()
        .map(|entry| authenticator::site_key(&entry.title))
        .collect();
    let mut logins = Vec::new();
    let mut hosts = Vec::new();
    for meta in store.list().map_err(store_err)? {
        let fits = |name: &str| issuers.contains(&authenticator::site_key(name));
        if meta.kind != EntryKind::Login.as_str() || !(fits(&meta.title) || fits(&meta.url_host)) {
            continue;
        }
        if let Some(record) = store.get(&meta.id).map_err(store_err)? {
            // The star lives in a column, not the payload, and the write that
            // attaches a code writes the column back as it is here.
            let mut login = cipher.unseal(&record.id, &record.payload)?;
            login.favorite = record.favorite;
            logins.push(login);
            hosts.push(meta.url_host);
        }
    }
    let views: Vec<Login<'_>> = logins
        .iter()
        .zip(&hosts)
        .map(|(login, host)| Login {
            title: &login.title,
            host,
            username: login.username.as_deref().unwrap_or_default(),
            email: login.email.as_deref().unwrap_or_default(),
            otp: login.otp.as_deref().unwrap_or_default(),
        })
        .collect();
    let places = authenticator::places(entries, &views);
    Ok((places, logins))
}

// Which adapter reads `bytes`: the one the tile named, or the one the file's
// name and content suggest under "auto". What came out of an archive is
// `export.data` alone, which only the 1Password adapter reads — so it is that
// adapter under "auto" or a 1Password choice, and under any other choice the
// file is turned away rather than read as something the user did not pick:
// every tile shares one picker, and the tile is what says which reader runs.
fn resolve_format(format: &str, unpacked: bool, name: &str, bytes: &[u8]) -> Result<Format> {
    let auto = format.eq_ignore_ascii_case("auto");
    if unpacked {
        return match Format::from_name(format) {
            _ if auto => Ok(Format::Onepux),
            Some(Format::Onepux | Format::Onepassword) => Ok(Format::Onepux),
            _ => Err(Error::Other(
                "that file is a 1Password export; import it from the 1Password tile".into(),
            )),
        };
    }
    if auto {
        return import::detect(name, bytes)
            .ok_or_else(|| Error::Other("could not detect format".into()));
    }
    Format::from_name(format).ok_or_else(|| Error::Other(format!("unknown format: {format}")))
}

// The bytes an import parses, and whether they were taken out of an archive.
// A 1Password `.1pux` is a zip with every attachment in the vault beside the
// one JSON member the import reads, so it is not read whole — a vault of a
// few documents would pass `MAX_BYTES` and be refused for files the import
// leaves behind anyway. The archive stays on disk, only `export.data` comes
// out of it (under the adapter's own cap on that member), and the attachments
// never pass through memory. Any other file is read whole, under the cap.
//
// The archive is told by its signature on the same handle that is then read,
// not by its name: the `.1pux` suffix is a convention, and a renamed one is
// the same file.
// Whether `path` is an export the user chose — picked through the import
// `pick_file` or dropped on the window (see `grants`). A preview only asks:
// the write that follows reads the same choice again. The write spends it, so
// importing the file a second time takes the user's say again.
fn chosen(grants: &PathGrants, path: &Path, dry_run: bool) -> Result<()> {
    let granted = match dry_run {
        true => grants.holds(path, Purpose::Import),
        false => grants.take(path, Purpose::Import),
    };
    if granted {
        Ok(())
    } else {
        Err(grants::not_chosen())
    }
}

fn read_import_file(path: &Path) -> Result<(Vec<u8>, bool)> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = storage::open_regular_file(path)?;
    let mut head = [0u8; 4];
    let n = file.read(&mut head)?;
    file.seek(SeekFrom::Start(0))?;
    if import::is_zip(&head[..n]) {
        let data = import::unpack_1pux(file)
            .map_err(|e| Error::Other(format!("not a 1Password export: {e}")))?;
        return Ok((data, true));
    }
    Ok((storage::read_capped(file, MAX_BYTES)?, false))
}

// Which of `entries` the vault already holds, verbatim. Re-running an import —
// after a crash, or simply by accident — must not double the vault; but a row
// that merely resembles one already there (the password has since changed) is a
// real import, so the test is equality of the whole normalized entry and
// nothing fuzzier. `ImportedEntry` carries no ids; its bookkeeping (timestamps,
// the star) is cleared on both sides first, since a foreign file rarely has
// them and the vault always does — without that, `==` would never match.
//
// Candidates are narrowed on plaintext columns first — `list` reads no payload
// — so the only rows unsealed are the handful sharing a kind and a title with
// something in the file. (The url is not part of the key: it is compared in the
// equality below anyway, and the store's host derivation is private to it.)
fn duplicate_flags(
    store: &SqliteStore,
    cipher: &PayloadCipher,
    entries: &[ImportedEntry],
) -> Result<Vec<bool>> {
    let metas = store.list().map_err(store_err)?;
    let wanted: HashSet<(&str, &str)> = entries.iter().map(dedupe_key).collect();
    let mut candidates: HashMap<(&str, &str), Zeroizing<Vec<ImportedEntry>>> = HashMap::new();
    for meta in &metas {
        let key = (meta.kind.as_str(), meta.title.as_str());
        if !wanted.contains(&key) {
            continue;
        }
        if let Some(record) = store.get(&meta.id).map_err(store_err)? {
            let stored = entry_to_imported(&cipher.unseal(&record.id, &record.payload)?);
            candidates
                .entry(key)
                .or_default()
                .extend(stored.map(without_bookkeeping));
        }
    }
    Ok(entries
        .iter()
        .map(|imported| {
            candidates.get(&dedupe_key(imported)).is_some_and(|rows| {
                rows.contains(&*Zeroizing::new(without_bookkeeping(imported.clone())))
            })
        })
        .collect())
}

// The fields that say when and how an entry was kept, not what it is.
fn without_bookkeeping(mut entry: ImportedEntry) -> ImportedEntry {
    entry.favorite = false;
    entry.created_at = None;
    entry.updated_at = None;
    entry.password_updated_at = None;
    entry
}

// The plaintext columns a duplicate must share before it is worth unsealing.
fn dedupe_key(entry: &ImportedEntry) -> (&str, &str) {
    (entry.kind.as_str(), entry.title.as_str())
}

// When a caller-chosen export destination is honoured, as a decision on its own
// so the rule can be read (and tested) without an environment around it.
const fn explicit_path_allowed(debug: bool, e2e: bool) -> bool {
    debug && e2e
}

// The same two gates `commands::e2e` applies, which cannot be borrowed from it:
// that whole module is in desktop debug builds only and this one is not, so the
// debug check has to be a `cfg!` value here rather than a missing symbol.
// `ROWEL_E2E=1` is the second gate because `tauri dev` is a debug build too, and
// a developer's own run must not expose this to a stray `invoke`.
fn e2e_enabled() -> bool {
    explicit_path_allowed(
        cfg!(debug_assertions),
        std::env::var("ROWEL_E2E").as_deref() == Ok("1"),
    )
}

// What an export did: where the file went (`None` when the dialog was
// dismissed), and how many entries it left out — a kind this build does not
// know, or a custom item in a CSV (see `exported`).
#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReport {
    pub path: Option<String>,
    pub skipped: usize,
}

// Export the open vault to a third-party format. `path` is honoured only in an
// E2E build (see below); otherwise a save dialog is shown. `format` is
// "bitwarden", "cxf" or "csv".
//
// The file is every secret in the vault in plaintext, so `password` has to be
// the master password, exactly as for the encrypted `export_vault`: an
// unlocked session is not proof that whoever is at the keyboard may carry the
// whole vault away.
#[tauri::command]
pub async fn export_entries(
    path: Option<String>,
    format: String,
    password: Zeroizing<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ExportReport> {
    // Proved before the lock is taken, as in `export_vault`, and compared
    // again under it.
    let candidate = {
        let step = super::setup::begin_step(&state)?;
        super::vault_password::prove_session_password(&app, &step, password).await?
    };

    // Under the guard: read the sealed rows and take a *copy* of the payload
    // cipher. Unsealing every one of them is a pass over the whole vault, and
    // the session lock may not be held across that — the cipher is an owned
    // value precisely so it can leave with the records.
    let (cipher, records) = {
        let session = state.session.lock();
        super::vault::prove_password(&session, &candidate)?;
        (session.payload_cipher()?, live_records(session.store()?)?)
    };
    let (records, skipped) = exported(records, &format);

    let (bytes, ext) = super::blocking(move || {
        let entries = to_imported(&records, &cipher)?;
        Ok(match format.to_lowercase().as_str() {
            "bitwarden" => (import::export::to_bitwarden_json(&entries)?, "json"),
            "cxf" | "fido" => (import::export::to_cxf_json(&entries)?, "json"),
            "csv" => (
                import::export::to_generic_csv(&entries)
                    .map_err(|e| Error::Other(e.to_string()))?,
                "csv",
            ),
            other => return Err(Error::Other(format!("unknown export format: {other}"))),
        })
    })
    .await?;

    // An explicit path skips the dialog (the E2E suite exports to a temp file),
    // which makes it a webview-reachable "write the whole plaintext vault to
    // this path" — the exfiltration route the CSP exists to close. So it is the
    // suite's alone; every other build refuses it and the user's own export
    // goes through a dialog they chose the destination in.
    let dest = match path {
        Some(p) if e2e_enabled() => {
            let dest = save::with_extension(std::path::PathBuf::from(p), ext);
            save::write_and_scrub(&dest, bytes)?;
            Some(dest)
        }
        Some(_) => {
            return Err(Error::Other(
                "explicit export paths are only available to the e2e suite".into(),
            ))
        }
        None => save::save_export(&app, &format!("rowel-export.{ext}"), "Export", bytes).await?,
    };
    Ok(ExportReport {
        path: dest.map(|p| p.to_string_lossy().into_owned()),
        skipped,
    })
}

// The records `format` writes, and how many it leaves out: one of a kind this
// build does not know, whose fields no exporter here can name, and a custom
// item in a CSV, which has no column for the fields that are all it holds.
// Told by the plaintext kind column, so a row that is not written is never
// unsealed.
fn exported(records: Vec<Record>, format: &str) -> (Vec<Record>, usize) {
    let csv = format.eq_ignore_ascii_case("csv");
    let (kept, left): (Vec<Record>, Vec<Record>) = records.into_iter().partition(|r| {
        EntryKind::parse(&r.kind).is_some_and(|kind| !csv || import::export::csv_carries(kind))
    });
    (kept, left.len())
}

// Stored records -> the plaintext rows an export is written from. Split out of
// the command so the unseal path can be tested without a Tauri app around it.
// A payload of a kind this build does not know has no row (see `exported`).
fn to_imported(
    records: &[Record],
    cipher: &PayloadCipher,
) -> Result<Zeroizing<Vec<ImportedEntry>>> {
    // In the scrubbing list from the first row, at its full size: a row that
    // fails to unseal then takes the ones before it with it scrubbed, and the
    // list never outgrows a buffer it would leave behind as it was.
    let mut rows = Zeroizing::new(Vec::with_capacity(records.len()));
    for r in records {
        // The star lives in a column, not in the sealed payload, so it is
        // re-attached here — the same move `migrate::export_entry` makes
        // for a `.swftx` backup.
        let mut entry = cipher.unseal(&r.id, &r.payload)?;
        entry.favorite = r.favorite;
        rows.extend(entry_to_imported(&entry));
    }
    Ok(rows)
}

// ImportedEntry -> a plaintext models::Entry, ready to be obscured + sealed.
fn imported_to_entry(imp: &ImportedEntry) -> Entry {
    let now = chrono::Utc::now();
    // The kind's own fields are set in the match below; everything else stays
    // at its default (None, so a field the kind does not own never serializes).
    let mut e = Entry::default();
    e.id = migrate::new_entry_id();
    e.kind = imp.kind.as_str().to_string();
    e.title = imp.title.clone();
    e.note = imp.notes.clone();
    e.tags = (!imp.tags.is_empty()).then(|| imp.tags.clone());
    // Extras belong to no kind, so they are mapped here rather than in the
    // match below. None when there are none, for the same reason.
    e.extra = (!imp.extra.is_empty()).then(|| imp.extra.clone());
    // The star and the stamps the source carried, not this moment: an entry
    // stamped "now" on the way in is a newer copy of itself and wins every
    // last-writer-wins sync race against the vault it came from. Only a
    // source that has no dates of its own — or dates it cannot have — falls
    // back to now; see `no_later_than`.
    e.favorite = imp.favorite;
    e.created_at = Some(no_later_than(imp.created_at.as_deref(), now));
    e.updated_at = Some(no_later_than(imp.updated_at.as_deref(), now));
    e.password_updated_at = imp.password_updated_at.clone();
    match imp.kind {
        EntryKind::Login => {
            e.username = imp.username.clone();
            e.password = imp.password.clone();
            // The first website, and the list only when it says more (see
            // `ImportedEntry::set_websites`).
            e.website = imp.url.clone();
            e.websites = (!imp.websites.is_empty()).then(|| imp.websites.clone());
            e.email = imp.email.clone();
            e.otp = imp.otp.clone();
            e.passkeys = (!imp.passkeys.is_empty()).then(|| imp.passkeys.clone());
            // The source's own history, newest first. Already held to the
            // vault's cap by the parser, so that the duplicate check — which
            // compares the parsed entry with the stored one — sees the same
            // list on both sides.
            e.password_history =
                (!imp.password_history.is_empty()).then(|| imp.password_history.clone());
        }
        EntryKind::Card => {
            e.number = imp.card_number.clone();
            e.month = imp.card_month.clone();
            e.year = imp.card_year.clone();
            e.cvc = imp.card_cvc.clone();
            e.name = imp.cardholder.clone();
            e.pin = imp.card_pin.clone();
        }
        EntryKind::Identity => {
            e.doc_type = imp.doc_type.clone();
            e.number = imp.doc_number.clone();
            e.country = imp.doc_country.clone();
            e.name = imp.holder_name.clone();
            e.nationality = imp.doc_nationality.clone();
            e.birth_date = imp.doc_birth_date.clone();
            e.sex = imp.doc_sex.clone();
            e.issue_date = imp.doc_issue_date.clone();
            // `expiry_date` is the slot an API key uses too, so it is only
            // written here for the kind it belongs to.
            e.expiry_date = imp.doc_expiry_date.clone();
            e.authority = imp.doc_authority.clone();
            e.personal_number = imp.doc_personal_number.clone();
            e.categories = imp.doc_categories.clone();
            e.color = imp.doc_color.clone();
        }
        EntryKind::Ssh => {
            e.private_key = imp.ssh_private_key.clone();
            e.public_key = imp.ssh_public_key.clone();
            e.fingerprint = imp.ssh_fingerprint.clone();
            e.passphrase = imp.ssh_passphrase.clone();
        }
        EntryKind::Env => {
            e.body = imp.env_body.clone();
            e.file_name = imp.env_file_name.clone();
        }
        EntryKind::ApiKey => {
            e.api_key = imp.api_key.clone();
            e.base_url = imp.url.clone();
            e.environment = imp.api_environment.clone();
            e.scopes = imp.api_scopes.clone();
            e.expiry_date = imp.api_expires.clone();
        }
        EntryKind::Custom => e.template = imp.template.clone(),
        EntryKind::Note => {}
    }
    e
}

// The stamp a source carried, kept verbatim — unless it is unreadable or lies
// in the future, when it is `now` instead. A foreign file is untrusted input,
// and sync settles a conflict purely by the greater `updated_at`
// (`SqliteStore::merge_records`): an entry that arrived dated 2099 would beat
// every edit anyone made to it afterwards, on every device, for good. The past
// is what we want to keep (see the caller); only the future is refused.
fn no_later_than(stamp: Option<&str>, now: chrono::DateTime<chrono::Utc>) -> String {
    match stamp.and_then(|s| Some((s, chrono::DateTime::parse_from_rfc3339(s).ok()?))) {
        Some((verbatim, parsed)) if parsed <= now => verbatim.to_owned(),
        _ => now.to_rfc3339(),
    }
}

// A plaintext (exposed) models::Entry -> ImportedEntry for export. `None` for a
// kind this build does not know: nothing here can say which of its fields a
// format has room for, so it is not written as something it is not.
fn entry_to_imported(e: &Entry) -> Option<ImportedEntry> {
    let kind = EntryKind::parse(&e.kind)?;
    // `number` and `name` are shared slots, so they are only read into the
    // identity columns for an identity — a card must not export as one.
    let identity = kind == EntryKind::Identity;
    let api_key = kind == EntryKind::ApiKey;
    let mut imported = ImportedEntry {
        kind,
        title: e.title.clone(),
        username: e.username.clone(),
        password: e.password.clone(),
        // An API key's site is the API it is sent to.
        url: if api_key {
            e.base_url.clone()
        } else {
            e.website.clone()
        },
        notes: e.note.clone(),
        otp: e.otp.clone(),
        tags: e.tags.clone().unwrap_or_default(),
        email: e.email.clone(),
        card_number: (!identity).then(|| e.number.clone()).flatten(),
        card_month: e.month.clone(),
        card_year: e.year.clone(),
        card_cvc: e.cvc.clone(),
        cardholder: (!identity).then(|| e.name.clone()).flatten(),
        card_pin: e.pin.clone(),
        doc_type: e.doc_type.clone(),
        doc_number: identity.then(|| e.number.clone()).flatten(),
        doc_country: e.country.clone(),
        holder_name: identity.then(|| e.name.clone()).flatten(),
        doc_nationality: e.nationality.clone(),
        doc_birth_date: e.birth_date.clone(),
        doc_sex: e.sex.clone(),
        doc_issue_date: e.issue_date.clone(),
        // The other half of the shared `expiry_date`: a passport's, read only
        // for a passport (see `api_expires` below).
        doc_expiry_date: identity.then(|| e.expiry_date.clone()).flatten(),
        doc_authority: e.authority.clone(),
        doc_personal_number: e.personal_number.clone(),
        doc_categories: e.categories.clone(),
        doc_color: e.color.clone(),
        ssh_private_key: e.private_key.clone(),
        ssh_public_key: e.public_key.clone(),
        ssh_fingerprint: e.fingerprint.clone(),
        ssh_passphrase: e.passphrase.clone(),
        env_body: e.body.clone(),
        env_file_name: e.file_name.clone(),
        api_key: e.api_key.clone(),
        api_environment: e.environment.clone(),
        api_scopes: e.scopes.clone(),
        // `expiry_date` is shared with the identity, so it is only read here
        // for an API key — a passport must not export with one.
        api_expires: api_key.then(|| e.expiry_date.clone()).flatten(),
        passkeys: e.passkeys.clone().unwrap_or_default(),
        password_history: e.password_history.clone().unwrap_or_default(),
        extra: e.extra.clone().unwrap_or_default(),
        template: e.template.clone(),
        favorite: e.favorite,
        created_at: e.created_at.clone(),
        updated_at: e.updated_at.clone(),
        password_updated_at: e.password_updated_at.clone(),
        ..Default::default()
    };
    // A login's websites in the one form an importer writes them in, so the
    // duplicate check's `==` holds between the two.
    if kind == EntryKind::Login {
        imported.set_websites(e.all_websites());
    }
    Some(imported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{self, KdfParams, VaultKey};
    use crate::models::PASSWORD_HISTORY_CAP;
    use crate::store::SqliteStore;

    #[test]
    fn an_export_nobody_chose_is_refused_and_a_preview_spends_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("export.csv");
        std::fs::write(&path, b"name,url\n").unwrap();
        let grants = PathGrants::default();

        assert!(chosen(&grants, &path, true).is_err());
        assert!(chosen(&grants, &path, false).is_err());

        // Picked as something else: still not an export the user chose.
        grants.grant(&path, Purpose::Env);
        assert!(chosen(&grants, &path, false).is_err());

        grants.grant(&path, Purpose::Import);
        chosen(&grants, &path, true).unwrap();
        chosen(&grants, &path, true).unwrap();
        chosen(&grants, &path, false).unwrap();
        assert!(chosen(&grants, &path, false).is_err(), "spent by the write");
    }

    // Cheap Argon2id params: this proves which cipher the export reads with,
    // not how expensive the KDF is.
    fn argon2_vault(path: &Path) -> (VaultKey, SqliteStore) {
        let params = KdfParams::argon2id(b"salt-for-the-export-test", 256, 1, 1);
        let key = VaultKey::Argon2 {
            master: crypto::derive(b"master-password", &params).unwrap(),
        };
        let store = SqliteStore::open(path, &*key.sqlcipher_key()).unwrap();
        (key, store)
    }

    // Both gates, not either: a release build the suite's env var happens to be
    // set in is still a release build, and a developer's `tauri dev` is still a
    // debug build.
    #[test]
    fn only_a_debug_build_running_the_suite_may_name_its_own_destination() {
        assert!(explicit_path_allowed(true, true));
        assert!(!explicit_path_allowed(true, false));
        assert!(!explicit_path_allowed(false, true));
        assert!(!explicit_path_allowed(false, false));
    }

    // The tile picks the reader. An archive's JSON goes to the 1Password
    // adapter under "auto" or that tile, and is refused under any other tile
    // rather than read as something the user did not choose; a plain file is
    // read by the tile's adapter, or detected under "auto".
    #[test]
    fn an_archive_is_read_as_1password_only_when_that_is_the_choice_or_none_was_made() {
        let data = br#"{"accounts":[]}"#;
        assert_eq!(
            resolve_format("auto", true, "x.1pux", data).unwrap(),
            Format::Onepux
        );
        assert_eq!(
            resolve_format("1password", true, "x.1pux", data).unwrap(),
            Format::Onepux
        );
        assert_eq!(
            resolve_format("1pux", true, "x.1pux", data).unwrap(),
            Format::Onepux
        );
        let err = resolve_format("bitwarden", true, "x.1pux", data).unwrap_err();
        assert!(err.to_string().contains("1Password tile"), "{err}");
        let err = resolve_format("nonsense", true, "x.1pux", data).unwrap_err();
        assert!(err.to_string().contains("1Password tile"), "{err}");

        assert_eq!(
            resolve_format("bitwarden", false, "x.json", data).unwrap(),
            Format::Bitwarden
        );
        assert_eq!(
            resolve_format("auto", false, "x.csv", b"Title,Password\nA,p\n").unwrap(),
            Format::GenericCsv
        );
        assert!(resolve_format("nonsense", false, "x.json", data).is_err());
    }

    // A `.1pux` is read for its one JSON member, however much sits beside it:
    // an archive past the cap on a whole file still imports, and what comes
    // out is `export.data` alone, read by that format whatever the file was
    // called. A plain file past the cap is still refused.
    #[test]
    fn an_archive_larger_than_the_cap_gives_up_its_export_data_alone() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("export.zip");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zip.start_file("export.data", stored).unwrap();
        zip.write_all(br#"{"accounts":[]}"#).unwrap();
        zip.start_file("files/scan.pdf", stored).unwrap();
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..(MAX_BYTES / chunk.len() as u64 + 1) {
            zip.write_all(&chunk).unwrap();
        }
        zip.finish().unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > MAX_BYTES);

        let (bytes, unpacked) = read_import_file(&path).unwrap();
        assert!(unpacked);
        assert_eq!(bytes, br#"{"accounts":[]}"#);
        let r = Format::Onepux.importer().parse(&bytes);
        assert!(r.errors.is_empty(), "{:?}", r.errors);

        let plain = dir.path().join("export.json");
        std::fs::write(&plain, vec![b' '; MAX_BYTES as usize + 1]).unwrap();
        assert!(matches!(
            read_import_file(&plain).unwrap_err(),
            Error::FileTooLarge
        ));
        let small = dir.path().join("small.csv");
        std::fs::write(&small, b"Title,Password\nA,p\n").unwrap();
        assert_eq!(
            read_import_file(&small).unwrap(),
            (b"Title,Password\nA,p\n".to_vec(), false)
        );
    }

    fn tmp_db() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rowel-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.db");
        let _ = std::fs::remove_file(&path);
        path
    }

    // Every vault this app creates seals payloads with the AEAD payload cipher,
    // so an export that reaches for the legacy cryptor reads nothing at all.
    #[test]
    fn exports_an_entry_sealed_the_way_save_entry_seals_it() {
        let path = tmp_db();
        let (key, store) = argon2_vault(&path);
        let entry: Entry = serde_json::from_value(serde_json::json!({
            "id": "1", "type": "login", "title": "Site",
            "website": "https://ex.com/login", "username": "alice", "password": "s3cret"
        }))
        .unwrap();

        let cipher = key.payload_cipher();
        let record = migrate::build_record(&entry, cipher.seal(&entry).unwrap()).unwrap();
        store.upsert(&record).unwrap();

        let records = live_records(&store).unwrap();
        let exported = to_imported(&records, &cipher).unwrap();

        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].title, "Site");
        assert_eq!(exported[0].username.as_deref(), Some("alice"));
        assert_eq!(exported[0].password.as_deref(), Some("s3cret"));

        drop(store);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    // A login's previous passwords leave in a Bitwarden export and come back in
    // on import, newest first, each with when it was replaced — and an import
    // that brings more than the vault keeps is held to the cap.
    #[test]
    fn password_history_round_trips_through_bitwarden_json() {
        let previous = |i: usize| crate::models::PasswordHistoryItem {
            password: format!("old-{i}"),
            replaced_at: format!("2026-01-{:02}T00:00:00.000Z", 20 - i),
        };
        let entry = {
            let mut entry = Entry::default();
            entry.id = "1".into();
            entry.kind = "login".into();
            entry.title = "Site".into();
            entry.password = Some("current".into());
            entry.password_history = Some((0..PASSWORD_HISTORY_CAP + 2).map(previous).collect());
            entry
        };

        let json =
            import::export::to_bitwarden_json(&[entry_to_imported(&entry).unwrap()]).unwrap();
        let written: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let item = &written["items"][0];
        assert_eq!(item["passwordHistory"][0]["password"], "old-0");
        assert_eq!(
            item["passwordHistory"][0]["lastUsedDate"],
            "2026-01-20T00:00:00.000Z"
        );

        let parsed = Format::from_name("bitwarden")
            .unwrap()
            .importer()
            .parse(&json);
        assert!(parsed.errors.is_empty());
        let back = imported_to_entry(&parsed.entries[0]);
        assert_eq!(back.password.as_deref(), Some("current"));
        assert_eq!(
            back.password_history,
            Some((0..PASSWORD_HISTORY_CAP).map(previous).collect())
        );

        // A login without any writes no member and reads back as none.
        let bare = {
            let mut entry = entry;
            entry.password_history = None;
            entry
        };
        let json = import::export::to_bitwarden_json(&[entry_to_imported(&bare).unwrap()]).unwrap();
        assert!(!String::from_utf8_lossy(&json).contains("passwordHistory"));
        let parsed = Format::from_name("bitwarden")
            .unwrap()
            .importer()
            .parse(&json);
        assert_eq!(imported_to_entry(&parsed.entries[0]).password_history, None);
    }

    fn login(password: &str) -> ImportedEntry {
        ImportedEntry {
            kind: EntryKind::Login,
            title: "Site".into(),
            username: Some("alice".into()),
            password: Some(password.into()),
            url: Some("https://ex.com".into()),
            ..Default::default()
        }
    }

    // Re-running the same import — after a crash, or by accident — must not
    // double the vault. Ids are fresh on every pass, so only the content can
    // say that a row is already there.
    #[test]
    fn a_second_import_of_the_same_rows_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (key, store) = argon2_vault(&dir.path().join("vault.db"));
        let cipher = key.payload_cipher();
        let rows = vec![
            login("s3cret"),
            ImportedEntry {
                kind: EntryKind::Note,
                title: "Note".into(),
                notes: Some("body".into()),
                ..Default::default()
            },
        ];
        let seal = |rows: &[ImportedEntry]| -> Vec<Record> {
            rows.iter()
                .map(|row| {
                    let entry = imported_to_entry(row);
                    migrate::build_record(&entry, cipher.seal(&entry).unwrap()).unwrap()
                })
                .collect()
        };

        assert_eq!(
            duplicate_flags(&store, &cipher, &rows).unwrap(),
            [false, false]
        );
        store.import(&seal(&rows)).unwrap();

        // Second pass: both rows are already there, so nothing is written.
        let flags = duplicate_flags(&store, &cipher, &rows).unwrap();
        assert_eq!(flags, [true, true]);
        let fresh: Vec<Record> = seal(&rows)
            .into_iter()
            .zip(flags)
            .filter(|(_, duplicate)| !*duplicate)
            .map(|(record, _)| record)
            .collect();
        store.import(&fresh).unwrap();
        assert_eq!(store.list().unwrap().len(), 2);
    }

    // The vault keeps ten previous passwords, so a file carrying more is held
    // to ten as it is read — and a second import of that same file has to read
    // as the row already there, not as twelve against the ten that were kept.
    #[test]
    fn a_login_with_more_history_than_the_vault_keeps_is_still_a_duplicate() {
        let dir = tempfile::tempdir().unwrap();
        let (key, store) = argon2_vault(&dir.path().join("vault.db"));
        let cipher = key.payload_cipher();
        let history: Vec<serde_json::Value> = (0..PASSWORD_HISTORY_CAP + 2)
            .map(|i| {
                serde_json::json!({
                    "lastUsedDate": format!("2026-01-{:02}T00:00:00.000Z", 20 - i),
                    "password": format!("old-{i}")
                })
            })
            .collect();
        let json = serde_json::json!({ "items": [{
            "type": 1, "name": "Site",
            "login": { "username": "alice", "password": "current",
                       "uris": [{ "uri": "https://ex.com" }] },
            "passwordHistory": history
        }] })
        .to_string();
        let parse = || {
            Format::from_name("bitwarden")
                .unwrap()
                .importer()
                .parse(json.as_bytes())
                .entries
        };

        let rows = parse();
        assert_eq!(rows[0].password_history.len(), PASSWORD_HISTORY_CAP);
        assert_eq!(duplicate_flags(&store, &cipher, &rows).unwrap(), [false]);
        let records: Vec<Record> = rows
            .iter()
            .map(|row| {
                let entry = imported_to_entry(row);
                migrate::build_record(&entry, cipher.seal(&entry).unwrap()).unwrap()
            })
            .collect();
        store.import(&records).unwrap();

        assert_eq!(duplicate_flags(&store, &cipher, &parse()).unwrap(), [true]);
    }

    // Sync picks a conflict's winner by the greater `updated_at` alone, so a
    // file dated in the future would outrank every later edit, everywhere. A
    // stamp from the past is kept as written; the future — and a stamp that is
    // not a date at all — becomes now.
    #[test]
    fn a_future_or_unreadable_stamp_is_clamped_to_now_and_a_past_one_kept() {
        let before = chrono::Utc::now();
        let mut row = login("s3cret");
        row.created_at = Some("2020-01-02T03:04:05+00:00".into());
        row.updated_at = Some("2099-01-01T00:00:00+00:00".into());
        let entry = imported_to_entry(&row);
        assert_eq!(
            entry.created_at.as_deref(),
            Some("2020-01-02T03:04:05+00:00")
        );
        let updated =
            chrono::DateTime::parse_from_rfc3339(entry.updated_at.as_deref().unwrap()).unwrap();
        assert!(
            updated >= before && updated <= chrono::Utc::now(),
            "{updated}"
        );

        row.updated_at = Some("yesterday-ish".into());
        let entry = imported_to_entry(&row);
        assert!(
            chrono::DateTime::parse_from_rfc3339(entry.updated_at.as_deref().unwrap())
                .is_ok_and(|t| t >= before)
        );
    }

    // A near match is a real import: the same account with a rotated password is
    // news, not a re-run of the file it came from.
    #[test]
    fn a_row_that_only_resembles_a_stored_one_is_not_a_duplicate() {
        let dir = tempfile::tempdir().unwrap();
        let (key, store) = argon2_vault(&dir.path().join("vault.db"));
        let cipher = key.payload_cipher();
        let entry = imported_to_entry(&login("s3cret"));
        store
            .import(&[migrate::build_record(&entry, cipher.seal(&entry).unwrap()).unwrap()])
            .unwrap();

        assert_eq!(
            duplicate_flags(&store, &cipher, &[login("rotated")]).unwrap(),
            [false]
        );
    }

    // A login on two websites is stored with its list — and one on a single
    // website with `website` alone, as before the list existed — and a second
    // import of the same Bitwarden file reads as the rows already there: the
    // entry rebuilt from the vault puts its websites in the parser's form.
    #[test]
    fn a_login_on_two_websites_is_still_a_duplicate() {
        use crate::models::{Website, MATCH_EXACT, MATCH_SITE};
        let dir = tempfile::tempdir().unwrap();
        let (key, store) = argon2_vault(&dir.path().join("vault.db"));
        let cipher = key.payload_cipher();
        let json = serde_json::json!({ "items": [{
            "type": 1, "name": "Site",
            "login": { "username": "alice", "password": "pw", "uris": [
                { "uri": "https://ex.com", "match": null },
                { "uri": "https://login.ex.com", "match": 1 }
            ] }
        }, {
            "type": 1, "name": "One",
            "login": { "username": "bob", "uris": [{ "uri": "https://one.example" }] }
        }] })
        .to_string();
        let parse = || Format::Bitwarden.importer().parse(json.as_bytes()).entries;

        let rows = parse();
        let two = imported_to_entry(&rows[0]);
        assert_eq!(two.website.as_deref(), Some("https://ex.com"));
        assert_eq!(
            two.websites,
            Some(vec![
                Website::new("https://ex.com", MATCH_SITE),
                Website::new("https://login.ex.com", MATCH_EXACT),
            ])
        );
        let one = imported_to_entry(&rows[1]);
        assert_eq!(one.website.as_deref(), Some("https://one.example"));
        assert_eq!(one.websites, None);

        assert_eq!(
            duplicate_flags(&store, &cipher, &rows).unwrap(),
            [false, false]
        );
        let records: Vec<Record> = [two, one]
            .iter()
            .map(|entry| migrate::build_record(entry, cipher.seal(entry).unwrap()).unwrap())
            .collect();
        store.import(&records).unwrap();

        assert_eq!(
            duplicate_flags(&store, &cipher, &parse()).unwrap(),
            [true, true]
        );
    }

    // An export writes what its format can hold and counts the rest: an entry
    // of a kind this build does not know is left out of every format, and a
    // custom item out of a CSV, which has no column for its fields — a
    // Bitwarden file takes it as a note. Should a payload name a kind its
    // column does not, it is still not written.
    #[test]
    fn an_export_leaves_out_what_its_format_cannot_hold_and_counts_it() {
        let dir = tempfile::tempdir().unwrap();
        let (key, store) = argon2_vault(&dir.path().join("vault.db"));
        let cipher = key.payload_cipher();
        let entries: Vec<Entry> = [
            serde_json::json!({ "id": "1", "type": "login", "title": "Site",
                "website": "https://ex.com", "password": "pw" }),
            serde_json::json!({ "id": "2", "type": "widget", "title": "From a newer build",
                "gizmo": "x" }),
            serde_json::json!({ "id": "3", "type": "custom", "title": "Bank",
                "template": "bank_account", "extra": [{ "label": "IBAN", "value": "GB33" }] }),
        ]
        .into_iter()
        .map(|v| serde_json::from_value(v).unwrap())
        .collect();
        for entry in &entries {
            store
                .upsert(&migrate::build_record(entry, cipher.seal(entry).unwrap()).unwrap())
                .unwrap();
        }
        let records = live_records(&store).unwrap();
        let titles = |rows: &[ImportedEntry]| {
            let mut titles: Vec<(String, &str)> = rows
                .iter()
                .map(|e| (e.title.clone(), e.kind.as_str()))
                .collect();
            titles.sort();
            titles
        };

        let (kept, skipped) = exported(records.clone(), "bitwarden");
        assert_eq!(skipped, 1);
        let rows = to_imported(&kept, &cipher).unwrap();
        assert_eq!(
            titles(&rows),
            [
                ("Bank".to_string(), "custom"),
                ("Site".to_string(), "login")
            ]
        );
        let json: serde_json::Value =
            serde_json::from_slice(&import::export::to_bitwarden_json(&rows).unwrap()).unwrap();
        let bank = json["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == "Bank")
            .unwrap();
        assert_eq!(bank["type"], 2);

        let (kept, skipped) = exported(records.clone(), "CSV");
        assert_eq!(skipped, 2);
        let rows = to_imported(&kept, &cipher).unwrap();
        assert_eq!(titles(&rows), [("Site".to_string(), "login")]);

        let mut odd = records.into_iter().find(|r| r.kind == "login").unwrap();
        odd.payload = cipher.seal(&entries[1]).unwrap();
        odd.id = entries[1].id.clone();
        assert!(to_imported(&[odd], &cipher).unwrap().is_empty());
    }

    // The webview reads the report by these two names, a dismissed dialog as a
    // `null` path.
    #[test]
    fn an_export_report_is_a_path_or_null_and_a_count() {
        assert_eq!(
            serde_json::to_value(ExportReport {
                path: None,
                skipped: 2
            })
            .unwrap(),
            serde_json::json!({ "path": null, "skipped": 2 })
        );
        assert_eq!(
            serde_json::to_value(ExportReport {
                path: Some("/tmp/rowel-export.csv".into()),
                skipped: 0
            })
            .unwrap(),
            serde_json::json!({ "path": "/tmp/rowel-export.csv", "skipped": 0 })
        );
    }

    // The login a code goes onto may hold a stamp from a clock running ahead;
    // the code must still beat the copy of it a peer hands back.
    #[test]
    fn an_authenticator_code_outranks_a_login_stamped_ahead() {
        let dir = tempfile::tempdir().unwrap();
        let (key, store) = argon2_vault(&dir.path().join("vault.db"));
        let cipher = key.payload_cipher();
        let existing: Entry = serde_json::from_value(serde_json::json!({
            "id": "gh", "type": "login", "title": "GitHub",
            "website": "https://github.com", "username": "octocat",
            "updatedAt": "2099-01-01T00:00:00.000Z"
        }))
        .unwrap();
        let planted = migrate::build_record(&existing, cipher.seal(&existing).unwrap()).unwrap();
        store.import(std::slice::from_ref(&planted)).unwrap();

        let file = br#"{"header":{"slots":null},"db":{"entries":[
          {"type":"totp","name":"octocat","issuer":"github.com",
           "info":{"secret":"JBSWY3DPEHPK3PXP","algo":"SHA1","digits":6,"period":30}}
        ]}}"#;
        let entries = Format::Aegis.importer().parse(file).entries;
        let sealed = imported_to_entry(&entries[0]);
        let sealed = migrate::build_record(&sealed, cipher.seal(&sealed).unwrap()).unwrap();
        let onto = plan(&store, &cipher, &entries, true).unwrap();
        assert_eq!(onto.places, [Place::Onto(0)]);
        write(&store, &cipher, vec![sealed], &entries, onto).unwrap();

        store.merge_records(&[planted]).unwrap();
        let record = store.get("gh").unwrap().unwrap();
        let kept = cipher.unseal("gh", &record.payload).unwrap();
        assert_eq!(kept.otp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    }

    // An authenticator's account goes onto the one login it fits that has no
    // code yet: the rest of that login, its star and when it was made are
    // kept, and it is stamped as edited now. An account that fits nothing is
    // a new login, and the same file imported again writes nothing.
    #[test]
    fn an_authenticator_code_goes_onto_the_login_it_belongs_to() {
        let dir = tempfile::tempdir().unwrap();
        let (key, store) = argon2_vault(&dir.path().join("vault.db"));
        let cipher = key.payload_cipher();
        let made = "2020-01-02T03:04:05.000Z";
        let existing: Entry = serde_json::from_value(serde_json::json!({
            "id": "gh", "type": "login", "title": "Work account",
            "website": "https://www.GitHub.com/login", "username": "octocat",
            "password": "s3cret", "favorite": true,
            "createdAt": made, "updatedAt": made
        }))
        .unwrap();
        store
            .import(&[migrate::build_record(&existing, cipher.seal(&existing).unwrap()).unwrap()])
            .unwrap();

        let file = br#"{"header":{"slots":null},"db":{"entries":[
          {"type":"totp","name":"octocat","issuer":"github.com",
           "info":{"secret":"JBSWY3DPEHPK3PXP","algo":"SHA1","digits":6,"period":30}},
          {"type":"totp","name":"alice","issuer":"Acme",
           "info":{"secret":"GEZDGNBVGY3TQOJQ","algo":"SHA1","digits":6,"period":30}}
        ]}}"#;
        let parsed = Format::Aegis.importer().parse(file);
        assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
        let seal = |rows: &[ImportedEntry]| -> Vec<Record> {
            rows.iter()
                .map(|row| {
                    let entry = imported_to_entry(row);
                    migrate::build_record(&entry, cipher.seal(&entry).unwrap()).unwrap()
                })
                .collect()
        };

        let first = plan(&store, &cipher, &parsed.entries, true).unwrap();
        assert_eq!(first.places, [Place::Onto(0), Place::New]);
        assert_eq!(
            write(
                &store,
                &cipher,
                seal(&parsed.entries),
                &parsed.entries,
                first
            )
            .unwrap(),
            (1, 1)
        );

        let record = store.get("gh").unwrap().unwrap();
        assert!(record.favorite);
        let kept = cipher.unseal(&record.id, &record.payload).unwrap();
        assert_eq!(kept.otp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(kept.password.as_deref(), Some("s3cret"));
        assert_eq!(kept.title, "Work account");
        assert_eq!(kept.created_at.as_deref(), Some(made));
        assert_ne!(kept.updated_at.as_deref(), Some(made));
        let titles: Vec<String> = store.list().unwrap().into_iter().map(|m| m.title).collect();
        assert_eq!(titles.len(), 2);
        assert!(titles.contains(&"Acme".to_string()));

        // Both accounts are there now: one on the login it was put onto, the
        // other as the login it became.
        let again = plan(&store, &cipher, &parsed.entries, true).unwrap();
        assert_eq!(again.places, [Place::Held, Place::Held]);
        assert_eq!(
            write(
                &store,
                &cipher,
                seal(&parsed.entries),
                &parsed.entries,
                again
            )
            .unwrap(),
            (0, 0)
        );
        assert_eq!(store.list().unwrap().len(), 2);

        // A format that is not an authenticator's never attaches.
        let plain = plan(&store, &cipher, &[login("other")], false).unwrap();
        assert_eq!(plain.places, [Place::New]);
        assert!(plain.logins.is_empty());
    }

    // A picture of `text` as a QR code, saved under `dir` as `name`.
    fn qr_picture(text: &str, dir: &Path, name: &str) -> String {
        let code = qrcode::QrCode::new(text).unwrap();
        let (modules, colors) = (code.width(), code.to_colors());
        let (scale, quiet) = (6, 4);
        let side = ((modules + 2 * quiet) * scale) as u32;
        let picture = image::GrayImage::from_fn(side, side, |x, y| {
            let (mx, my) = (x as usize / scale, y as usize / scale);
            let inside =
                (quiet..quiet + modules).contains(&mx) && (quiet..quiet + modules).contains(&my);
            let dark =
                inside && colors[(my - quiet) * modules + (mx - quiet)] == qrcode::Color::Dark;
            image::Luma([if dark { 0 } else { 255 }])
        });
        let path = dir.join(name);
        picture.save(&path).unwrap();
        path.to_string_lossy().into_owned()
    }

    // Pictures of Google Authenticator's transfer codes, and of a site's own,
    // are read together; a QR code that is no `otpauth` link is passed over,
    // and pictures with none at all are nothing recognized.
    #[test]
    fn the_links_in_pictures_of_qr_codes_are_read_together() {
        let dir = tempfile::tempdir().unwrap();
        let transfer = qr_picture(
            "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC",
            dir.path(),
            "transfer.png",
        );
        let site = qr_picture(
            "otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQ&issuer=GitHub",
            dir.path(),
            "site.png",
        );
        let other = qr_picture("https://example.com/menu", dir.path(), "menu.png");

        let links = links_in(&[transfer, other.clone(), site]).unwrap();
        let parsed = Format::GoogleAuthenticator.importer().parse(&links);
        assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
        let accounts: Vec<_> = parsed
            .entries
            .iter()
            .map(|e| (e.title.as_str(), e.username.as_deref().unwrap()))
            .collect();
        assert_eq!(
            accounts,
            [("Example", "alice@google.com"), ("GitHub", "octocat")]
        );

        assert!(matches!(links_in(&[other]), Err(Error::Unrecognized)));
    }
}
