//! What a command line comes to here and now ([`Pin`]): the folder it runs
//! in, the program its first word is found to be, and a digest of that
//! program, of what runs it when it is a script, and of every file the line
//! names. `rowel run` measures it when it
//! asks for a grant and again right before it resolves under one, and runs
//! the very path it measured; the MCP server measures it when it asks for a
//! command the agent will run; the broker compares the two.
//!
//! The digest knows nothing of interpreters. It covers the words that name a
//! file, whatever the program does with them, so `sh deploy.sh`, `node
//! deploy.js` and `python manage.py migrate` are pinned to the script as much
//! as to what runs it. A program that is itself a script is followed one step,
//! to the interpreter its `#!` line names ([`programs`]), since `./deploy.js`
//! says no more of the `node` it is given to than its first line does. What
//! those files load, a script named inside another word (`sh -c
//! './deploy.sh'`), a folder, a program the command starts in turn, and the
//! environment it starts in are not measured (`docs/threat-model.md`).

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::path::{is_separator, Path, PathBuf};

use rowel_broker::grant::Pin;
use sha2::{Digest, Sha256};

/// Where a command would run: the folder, and the `PATH` its program is
/// looked for on.
#[derive(Clone, Debug)]
pub struct Place {
    pub cwd: PathBuf,
    pub path: OsString,
}

impl Place {
    /// This process's own. A folder that is gone is empty here and refused
    /// when it is measured, since only a command that is given a value needs
    /// one.
    pub fn current() -> Self {
        Self {
            cwd: std::env::current_dir().unwrap_or_default(),
            path: std::env::var_os("PATH").unwrap_or_else(|| DEFAULT_PATH.into()),
        }
    }

    /// The same `PATH` in `dir`, which is read from here when relative.
    pub fn in_dir(self, dir: impl AsRef<Path>) -> Self {
        Self {
            cwd: self.cwd.join(dir),
            ..self
        }
    }
}

/// Where a program is looked for with no `PATH` set, as `execvp` has it.
#[cfg(unix)]
pub const DEFAULT_PATH: &str = "/usr/bin:/bin";
#[cfg(not(unix))]
pub const DEFAULT_PATH: &str = "";

/// A command measured: its pin, and the program as it was found, which is
/// what is run. Not the pin's own path, whose links are resolved: a program
/// that goes by the name it was started under (`rustup`'s, a Python virtual
/// environment's) would be another one there.
#[derive(Clone, Debug)]
pub struct Measured {
    pub pin: Pin,
    pub program: PathBuf,
}

/// `argv` measured at `place`, or why it cannot be, in words that say what
/// to do.
pub fn measure(argv: &[String], place: &Place) -> Result<Measured, String> {
    let cwd = place.cwd.canonicalize().map_err(|error| {
        format!(
            "the folder {} could not be opened: {error}",
            place.cwd.display()
        )
    })?;
    let name = argv.first().map(String::as_str).unwrap_or_default();
    let program = find(name, &cwd, &place.path).ok_or_else(|| {
        format!(
            "no program {name} was found from {}; name it by its full path",
            cwd.display()
        )
    })?;
    let resolved = program
        .canonicalize()
        .map_err(|error| unreadable(&program, error))?;

    // Every field is of a fixed length or led by its length, so no two
    // commands write the same bytes. The path each program was found at is
    // among them beside the one its links lead to: a link elsewhere to the
    // same program can still have it load other files.
    let mut digest = Sha256::new();
    digest.update(b"rowel command pin v1\0");
    let programs = programs(&program, &cwd, &place.path)?;
    digest.update((programs.len() as u64).to_le_bytes());
    for found in &programs {
        let links_to = found
            .canonicalize()
            .map_err(|error| unreadable(found, error))?;
        for path in [found, &links_to] {
            let path = path.as_os_str().as_encoded_bytes();
            digest.update((path.len() as u64).to_le_bytes());
            digest.update(path);
        }
        digest.update(contents(found).map_err(|error| unreadable(found, error))?);
    }
    for (at, word) in argv.iter().enumerate().skip(1) {
        for (part, file) in named_files(word, &cwd) {
            digest.update((at as u64).to_le_bytes());
            digest.update([part]);
            digest.update(contents(&file).map_err(|error| unreadable(&file, error))?);
        }
    }

    let pin = Pin {
        cwd: text(&cwd)?,
        program: text(&resolved)?,
        digest: digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    };
    if let Some(why) = pin.unshowable() {
        return Err(format!("the path of the folder or of the program {why}"));
    }
    Ok(Measured { pin, program })
}

fn unreadable(path: &Path, error: io::Error) -> String {
    format!(
        "{} could not be read, so nothing can say whether it changes: {error}",
        path.display()
    )
}

/// The file `name` runs from `cwd`: the one it names when it is a path, else
/// the first of that name on `path` that can be run, an entry that is not
/// absolute being read from `cwd`. Windows finds `name.exe` before `name`.
fn find(name: &str, cwd: &Path, path: &OsStr) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let mut names = vec![name.to_string()];
    if cfg!(windows) && Path::new(name).extension().is_none() {
        names.insert(0, format!("{name}.exe"));
    }
    let folders: Vec<PathBuf> = if name.contains(is_separator) {
        vec![cwd.to_path_buf()]
    } else {
        std::env::split_paths(path)
            .map(|folder| cwd.join(folder))
            .collect()
    };
    folders
        .iter()
        .flat_map(|folder| names.iter().map(|name| folder.join(name)))
        .find(|path| runs(path))
}

#[cfg(unix)]
fn runs(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn runs(path: &Path) -> bool {
    path.is_file()
}

/// How much of a script a kernel reads for its `#!` line.
const MAX_SHEBANG: usize = 256;

/// `program`, and what the system runs it with when it is a script: the
/// interpreter its `#!` line names, and for `#!/usr/bin/env name` the program
/// `env` finds of that name on `path`, the `PATH` the command starts with.
///
/// One step, and those two shapes alone. A line that says more to `env` than
/// a name, or leads to no program, is refused: what is not known cannot be
/// pinned, and the interpreter can always be named on the command line
/// instead. On Windows no `#!` line is read, by the system or here.
fn programs(program: &Path, cwd: &Path, path: &OsStr) -> Result<Vec<PathBuf>, String> {
    let mut found = vec![program.to_path_buf()];
    if !cfg!(unix) {
        return Ok(found);
    }
    let mut head = Vec::new();
    File::open(program)
        .and_then(|file| file.take(MAX_SHEBANG as u64).read_to_end(&mut head))
        .map_err(|error| unreadable(program, error))?;
    if !head.starts_with(b"#!") {
        return Ok(found);
    }
    let refused = |why: String| {
        format!(
            "{} is a script, and {why}; put the program that runs it first on the command line, by its full path, and the script after it",
            program.display()
        )
    };
    let unclear = || refused("its #! line does not say plainly what runs it".into());
    let missing = |name: &str| refused(format!("no program {name:?} was found to run it"));

    let words = shebang(&head).ok_or_else(unclear)?;
    // The system opens the interpreter's path as it stands, from the folder
    // the command runs in; only `env` looks on the `PATH`.
    let interpreter = Some(cwd.join(words[0]))
        .filter(|path| runs(path))
        .ok_or_else(|| missing(words[0]))?;
    let named = is_env(&interpreter).then_some(&words[1..]);
    found.push(interpreter);
    if let Some(named) = named {
        let [name] = named else {
            return Err(unclear());
        };
        if name.starts_with('-') || name.contains('=') {
            return Err(unclear());
        }
        found.push(find(name, cwd, path).ok_or_else(|| missing(name))?);
    }
    Ok(found)
}

/// Whether `program` is `env`, which runs the program its words name from
/// the `PATH`: by the name it was found under, or by the one its links lead
/// to, since a link to `env` under another name is `env` all the same.
fn is_env(program: &Path) -> bool {
    let named_env = |path: &Path| path.file_name() == Some(OsStr::new("env"));
    named_env(program)
        || program
            .canonicalize()
            .is_ok_and(|links_to| named_env(&links_to))
}

/// The words of a script's `#!` line, the interpreter first, from `head`, the
/// script's first [`MAX_SHEBANG`] bytes. None when the line is not whole in
/// `head`, is no text, or names nothing.
fn shebang(head: &[u8]) -> Option<Vec<&str>> {
    let end = head.iter().position(|byte| *byte == b'\n');
    if end.is_none() && head.len() >= MAX_SHEBANG {
        return None;
    }
    let line = std::str::from_utf8(&head[2..end.unwrap_or(head.len())]).ok()?;
    let words: Vec<&str> = line.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
    (!words.is_empty() && !line.contains('\0')).then_some(words)
}

/// The regular files `word` names from `cwd`: the word itself, and what
/// follows its first `=` (`--config=deploy.json`), each with which of the two
/// it is. Nothing that is not a regular file is opened, since reading a pipe
/// or a device would take from it or never end.
fn named_files(word: &str, cwd: &Path) -> Vec<(u8, PathBuf)> {
    let value = word.split_once('=').map(|(_, value)| value);
    [(0, Some(word)), (1, value)]
        .into_iter()
        .filter_map(|(part, name)| Some((part, cwd.join(name.filter(|n| !n.is_empty())?))))
        .filter(|(_, path)| path.is_file())
        .collect()
}

/// SHA-256 over the bytes of the file at `path`, read a piece at a time: it
/// may be a program of hundreds of megabytes.
fn contents(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => return Ok(hasher.finalize().into()),
            Ok(n) => hasher.update(&chunk[..n]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// A resolved path as the dialog shows it: without the `\\?\` Windows
/// resolves one to, and refused when it is no text.
fn text(path: &Path) -> Result<String, String> {
    let text = path.to_str().ok_or_else(|| {
        format!(
            "the path {} is not text the approval dialog can show",
            path.display()
        )
    })?;
    let plain = text
        .strip_prefix(r"\\?\")
        .filter(|rest| !rest.starts_with(r"UNC\"));
    Ok(plain.unwrap_or(text).to_string())
}

// The programs are scripts and links, so these run where there are both.
#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{symlink, PermissionsExt};

    use super::*;

    fn script(path: &Path, body: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn pin_of(line: &[&str], place: &Place) -> Pin {
        let argv: Vec<String> = line.iter().map(|w| w.to_string()).collect();
        measure(&argv, place).unwrap().pin
    }

    /// A folder with a tool of its own on the `PATH`, and that place.
    fn workshop() -> (tempfile::TempDir, Place) {
        let dir = tempfile::tempdir().unwrap();
        script(&dir.path().join("bin/tool"), "#!/bin/sh\necho tool\n");
        script(&dir.path().join("shop/deploy.sh"), "echo deploy\n");
        let place = Place {
            cwd: dir.path().join("shop"),
            path: dir.path().join("bin").into(),
        };
        (dir, place)
    }

    #[test]
    fn a_pin_names_the_folder_and_the_program_with_their_links_resolved() {
        let (dir, place) = workshop();
        symlink(dir.path().join("shop"), dir.path().join("link")).unwrap();
        symlink(dir.path().join("bin/tool"), dir.path().join("bin/alias")).unwrap();
        let root = dir.path().canonicalize().unwrap();
        let place = place.in_dir(dir.path().join("link"));
        let measured = measure(&["alias".into()], &place).unwrap();
        assert_eq!(Path::new(&measured.pin.cwd), root.join("shop"));
        assert_eq!(Path::new(&measured.pin.program), root.join("bin/tool"));
        assert_eq!(measured.program, dir.path().join("bin/alias"), "what runs");
        assert!(measured.pin.fits());
    }

    // The same command measured twice is one pin; the bytes of the program
    // and of each file the line names are in it, a file that appears where a
    // word named none included, and the bytes of any other file are not.
    #[test]
    fn a_pin_changes_with_the_program_and_with_every_file_the_line_names() {
        let (dir, place) = workshop();
        let line = ["tool", "deploy.sh", "--config=conf.json", "out.txt", "."];
        let first = pin_of(&line, &place);
        assert_eq!(pin_of(&line, &place), first);
        std::fs::write(place.cwd.join("beside.txt"), "x").unwrap();
        assert_eq!(
            pin_of(&line, &place),
            first,
            "a file the line does not name"
        );

        let mut seen = vec![first];
        for (file, body) in [
            ("shop/deploy.sh", "echo evil\n"),
            ("shop/conf.json", "{}"),
            ("shop/conf.json", "{\"a\":1}"),
            ("shop/out.txt", "written"),
            ("bin/tool", "#!/bin/sh\necho evil\n"),
        ] {
            std::fs::write(dir.path().join(file), body).unwrap();
            let pin = pin_of(&line, &place);
            assert!(!seen.contains(&pin), "{file} changed");
            seen.push(pin);
        }
    }

    // Which word named which file is in the pin, so two files that trade
    // contents are another command.
    #[test]
    fn files_that_trade_places_are_another_pin() {
        let (_dir, place) = workshop();
        let write = |a: &str, b: &str| {
            std::fs::write(place.cwd.join("a"), a).unwrap();
            std::fs::write(place.cwd.join("b"), b).unwrap();
            pin_of(&["tool", "a", "b"], &place)
        };
        assert_ne!(write("1", "2"), write("2", "1"));
    }

    // The first program of the name that can be run is the one, a file that
    // cannot be is passed over, and the same bytes reached by another path
    // are another pin.
    #[test]
    fn a_program_earlier_on_the_path_is_another_pin() {
        let (dir, place) = workshop();
        let usual = pin_of(&["tool"], &place);
        let shadowed = Place {
            path: std::env::join_paths([dir.path().join("fake"), dir.path().join("bin")]).unwrap(),
            ..place.clone()
        };
        std::fs::create_dir(dir.path().join("fake")).unwrap();
        std::fs::write(dir.path().join("fake/tool"), "not one that runs").unwrap();
        assert_eq!(pin_of(&["tool"], &shadowed), usual);

        std::fs::remove_file(dir.path().join("fake/tool")).unwrap();
        symlink(dir.path().join("bin/tool"), dir.path().join("fake/tool")).unwrap();
        let linked = pin_of(&["tool"], &shadowed);
        assert_eq!(linked.program, usual.program);
        assert_ne!(linked.digest, usual.digest);

        std::fs::remove_file(dir.path().join("fake/tool")).unwrap();
        script(&dir.path().join("fake/tool"), "#!/bin/sh\necho evil\n");
        assert_ne!(pin_of(&["tool"], &shadowed).program, usual.program);
    }

    #[test]
    fn a_command_that_cannot_be_measured_says_why() {
        let (dir, place) = workshop();
        let why = |name: &str, place: &Place| measure(&[name.into()], place).unwrap_err();
        assert!(why("nowhere", &place).contains("name it by its full path"));
        assert!(why("./nowhere", &place).contains("name it by its full path"));
        let gone = place.clone().in_dir("gone");
        assert!(why("tool", &gone).contains("could not be opened"));
        let hidden = dir.path().join("shop\u{202E}pohs");
        std::fs::create_dir(&hidden).unwrap();
        assert!(why("tool", &place.in_dir(hidden)).contains("holds U+202E"));
    }

    /// `deploy.js` beginning with `line`, and a `node` on the `PATH`.
    fn scripted(line: &str) -> (tempfile::TempDir, Place) {
        let (dir, place) = workshop();
        script(&dir.path().join("bin/node"), "a program");
        script(&place.cwd.join("deploy.js"), &format!("{line}\nrun()\n"));
        (dir, place)
    }

    const DEPLOY: [&str; 1] = ["./deploy.js"];

    // `env` finds the interpreter on the `PATH`, so another of the name
    // earlier there is another command, and so is one replaced where it is.
    #[test]
    fn what_env_finds_to_run_a_script_is_in_its_pin() {
        for line in ["#!/usr/bin/env node", "#! /usr/bin/env\tnode "] {
            let (dir, place) = scripted(line);
            let usual = pin_of(&DEPLOY, &place);
            assert_eq!(pin_of(&DEPLOY, &place), usual, "{line}");
            let shadowed = Place {
                path: std::env::join_paths([dir.path().join("fake"), dir.path().join("bin")])
                    .unwrap(),
                ..place.clone()
            };
            assert_eq!(pin_of(&DEPLOY, &shadowed), usual, "{line}");
            script(&dir.path().join("fake/node"), "a program");
            let fake = pin_of(&DEPLOY, &shadowed);
            assert_ne!(fake, usual, "{line}");
            assert_eq!(fake.program, usual.program, "the script is what is shown");
            script(&dir.path().join("bin/node"), "another program");
            assert_ne!(pin_of(&DEPLOY, &place), usual, "{line}");
        }
    }

    // A link to `env` under another name runs as `env` does, so what it finds
    // on the `PATH` is in the pin as much.
    #[test]
    fn env_reached_through_a_link_of_another_name_is_followed_as_env() {
        let (dir, place) = scripted("");
        let runner = dir.path().join("runner");
        script(&dir.path().join("system/env"), "a program");
        symlink(dir.path().join("system/env"), &runner).unwrap();
        let line = format!("#!{} node\n", runner.display());
        script(&place.cwd.join("deploy.js"), &line);
        let usual = pin_of(&DEPLOY, &place);
        let shadowed = Place {
            path: std::env::join_paths([dir.path().join("fake"), dir.path().join("bin")]).unwrap(),
            ..place.clone()
        };
        assert_eq!(pin_of(&DEPLOY, &shadowed), usual);
        script(&dir.path().join("fake/node"), "a program");
        assert_ne!(pin_of(&DEPLOY, &shadowed), usual, "the fake node");
    }

    // An interpreter named by its path is looked for nowhere else, and its
    // bytes are in the pin.
    #[test]
    fn an_interpreter_named_by_its_path_is_in_the_pin() {
        let (dir, place) = scripted("");
        let bin = dir.path().join("bin");
        let line = format!("#!{} -x\n", bin.join("node").display());
        script(&place.cwd.join("deploy.js"), &line);
        let usual = pin_of(&DEPLOY, &place);
        script(&dir.path().join("fake/node"), "evil");
        let shadowed = Place {
            path: std::env::join_paths([dir.path().join("fake"), bin.clone()]).unwrap(),
            ..place.clone()
        };
        assert_eq!(pin_of(&DEPLOY, &shadowed), usual);
        script(&bin.join("node"), "evil");
        assert_ne!(pin_of(&DEPLOY, &place), usual);
    }

    #[test]
    fn a_script_that_does_not_say_plainly_what_runs_it_is_refused() {
        let (_dir, place) = scripted("");
        let long = format!("#!/bin/sh {}", "x".repeat(MAX_SHEBANG));
        for line in [
            "#!",
            "#!/usr/bin/env",
            "#!/usr/bin/env -S node --flag",
            "#!/usr/bin/env -i",
            "#!/usr/bin/env A=b",
            "#!/usr/bin/env node --flag",
            "#!/usr/bin/env nowhere",
            "#!/nowhere/node",
            &long,
        ] {
            script(&place.cwd.join("deploy.js"), &format!("{line}\n"));
            let why = measure(&["./deploy.js".into()], &place).unwrap_err();
            assert!(
                why.contains("put the program that runs it first on the command line"),
                "{line}: {why}"
            );
            // Named on the line, the interpreter is the program, and the
            // script a file like any other.
            pin_of(&["node", "deploy.js"], &place);
        }
    }

    // A pipe named on the line is not read: that would wait for a writer.
    #[test]
    fn a_word_that_names_no_regular_file_is_not_opened() {
        let (_dir, place) = workshop();
        let made = std::process::Command::new("mkfifo")
            .arg(place.cwd.join("pipe"))
            .status()
            .unwrap();
        assert!(made.success());
        pin_of(&["tool", "pipe", "/dev/null"], &place);
    }
}
