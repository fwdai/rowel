//! `rowel run`: `env` mode (`spec/05`). The placeholders meant for one
//! command are resolved under a grant into that one child's environment,
//! the child's output passes through the redactor on its way to the
//! parent's, and the grant — asked for here when the caller brought none —
//! is ended as soon as every value is resolved, before the child starts,
//! unless it was answered for the agent's run. The parent shell, and so the
//! agent that typed the command, never holds the value.
//!
//! The command line the grant names is the one every resolve names and the
//! one the hook writes: [`command::line`] over the words after `--`, so the
//! three agree byte for byte. What the line comes to — folder, program, the
//! files it names — goes with it ([`pin`]), and the path run is the path
//! measured.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rowel_broker::grant::{ItemSelector, Mode, Pin, ResolveContext, ResolveTarget, Target};
use rowel_broker::protocol::{str_of, Code};
use rowel_broker::reference::{Reference, SCHEME};
use zeroize::Zeroizing;

use crate::agent::{decided, AgentError, Broker, Budget, GrantAsk, PENDING_BUDGET_MS};
use crate::command;
use crate::pin::{self, Measured, Place};
use crate::redact::Redactor;

/// The arguments as a command would have been given, so the parse is one
/// place (`args`) and the work another.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunArgs {
    pub grant: Option<String>,
    /// `NAME=rowel://…`, as written.
    pub env: Vec<String>,
    pub env_file: Option<PathBuf>,
    pub reason: Option<String>,
    /// The command and its arguments, after `--`.
    pub argv: Vec<String>,
}

/// A usage mistake: the one exit code (2) the shell convention keeps for it.
pub const USAGE: i32 = 2;
/// Denied, unreachable, not resolvable, or a child a signal ended.
pub const FAILED: i32 = 1;

/// Run `args`, with `inherited` the environment the child gets (and where
/// placeholders may already stand), at `place`, the sidecar's `broker`, and
/// the two streams the child's output goes to once redacted. The exit code is
/// the child's, or [`USAGE`] or [`FAILED`].
pub fn execute(
    args: &RunArgs,
    inherited: &[(String, String)],
    place: &Place,
    broker: &mut dyn Broker,
    stdout: &mut (impl Write + Send),
    stderr: &mut (impl Write + Send),
) -> i32 {
    if args.argv.is_empty() {
        return fail(stderr, USAGE, "a command is needed after --");
    }
    let placeholders = match placeholders(args, inherited) {
        Ok(placeholders) => placeholders,
        Err(message) => return fail(stderr, USAGE, &message),
    };
    let line = command::line(&args.argv);

    // No placeholder, no grant: the command simply runs. Only one that was
    // given a grant to use, or needs one, speaks to the app — and a line the
    // app would refuse to ask about is a usage mistake, said before it is
    // asked, in words that say what to do instead.
    let (grant_id, requested) = match &args.grant {
        Some(id) => (id.clone(), false),
        None if placeholders.is_empty() => (String::new(), false),
        None => {
            if let Some(message) = command::refusal(&line) {
                return fail(stderr, USAGE, &message);
            }
            let pin = match pin::measure(&args.argv, place) {
                Ok(measured) => measured.pin,
                Err(message) => return fail(stderr, FAILED, &message),
            };
            match request(broker, &placeholders, &line, pin, args.reason.clone()) {
                Ok(id) => (id, true),
                Err(message) => return fail(stderr, FAILED, &message),
            }
        }
    };
    // The grant is this run's to end when it asked for it, or once a value
    // was served to it, which claims a grant good for one run. One brought
    // that was answered for the agent's run is neither, and the host leaves
    // it alone.
    let end = |broker: &mut dyn Broker, served: bool| {
        if requested || served {
            let _ = broker.end_grant(&grant_id);
        }
    };

    // Measured now, whatever was asked for: the person may have taken a
    // minute to answer, or the grant be from another call. The host says
    // whether this is still the command the grant was given for.
    let measured = if placeholders.is_empty() {
        None
    } else {
        match pin::measure(&args.argv, place) {
            Ok(measured) => Some(measured),
            Err(message) => {
                end(broker, false);
                return fail(stderr, FAILED, &message);
            }
        }
    };
    let ctx = ResolveContext {
        target: ResolveTarget::Command(line),
        pin: measured.as_ref().map(|measured| measured.pin.clone()),
    };
    let mut values: Vec<(String, Zeroizing<String>, String)> = Vec::new();
    for (name, reference) in &placeholders {
        match broker.resolve(&grant_id, reference, &ctx) {
            Ok(value) => values.push((name.clone(), value, reference.to_string())),
            Err(error) => {
                end(broker, !values.is_empty());
                return fail(
                    stderr,
                    FAILED,
                    &format!(
                        "{reference} could not be resolved: {error}{}",
                        refused_hint(&error, ctx.pin.as_ref())
                    ),
                );
            }
        }
    }
    // Every value is in hand before the child starts, so a grant good for
    // this run has done its work: it ends now rather than when the child
    // does, which a signal, a timeout's kill or a grandchild holding the
    // pipes open could keep from ever coming.
    end(broker, !values.is_empty());

    let mut child = command_of(&args.argv[0], measured.as_ref());
    child
        .args(&args.argv[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value, _) in &values {
        child.env(name, value.as_str());
    }
    let mut child = match child.spawn() {
        Ok(child) => child,
        Err(error) => {
            return fail(
                stderr,
                FAILED,
                &format!("{} could not be started: {error}", args.argv[0]),
            );
        }
    };

    let released: Vec<(Zeroizing<String>, String)> = values
        .into_iter()
        .map(|(_, value, placeholder)| (value, placeholder))
        .collect();
    let (child_out, child_err) = (child.stdout.take(), child.stderr.take());
    let status = std::thread::scope(|scope| {
        let mut out_redactor = Redactor::new(released.clone());
        let mut err_redactor = Redactor::new(released);
        scope.spawn(move || pump(child_out, &mut out_redactor, stdout));
        scope.spawn(move || pump(child_err, &mut err_redactor, stderr));
        child.wait()
    });
    match status {
        Ok(status) => status.code().unwrap_or(FAILED),
        Err(_) => FAILED,
    }
}

/// The child to start: the path that was measured, never looked up again, in
/// the folder that was — and under the name it was typed as, which is what a
/// program reads as its own. With no value to give it nothing was measured,
/// and the command runs as it would have without `rowel run`.
fn command_of(name: &str, measured: Option<&Measured>) -> Command {
    let Some(measured) = measured else {
        return Command::new(name);
    };
    let mut child = Command::new(&measured.program);
    child.current_dir(&measured.pin.cwd);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::arg0(&mut child, name);
    child
}

/// What a refusal adds for whoever reads it: the host does not say what a
/// grant did not cover, so what this run was measured as is said here.
fn refused_hint(error: &AgentError, pin: Option<&Pin>) -> String {
    match (error, pin) {
        (AgentError::Refused(refused), Some(pin)) if refused.code == Some(Code::GrantDenied) => {
            format!(
                ". This run is {} in {}; a grant is for one program in one folder, with the program, what runs it if it is a script, and the files named on the line as they were when it was asked for. If any of that is different now, ask again",
                pin.program, pin.cwd
            )
        }
        _ => String::new(),
    }
}

/// One line on stderr and the exit code, for everything that stops a run.
fn fail(stderr: &mut impl Write, code: i32, message: &str) -> i32 {
    let _ = writeln!(stderr, "rowel run: {message}");
    code
}

/// Copy `from` to `to` through `redactor` until it ends. A write that fails
/// (the parent's stdout closed) ends the copy; the child's exit status is
/// still what the caller reports.
fn pump(from: Option<impl Read>, redactor: &mut Redactor, to: &mut impl Write) {
    let Some(mut from) = from else {
        return;
    };
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        match from.read(&mut *chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if redactor.feed(&chunk[..n], to).is_err() {
                    return;
                }
            }
        }
    }
    let _ = redactor.finish(to);
}

/// The variables to set, by name: flags over the file over the inherited
/// environment, so a placeholder in the shell's environment is the default
/// and the command line can say otherwise. A value that is not a placeholder
/// where one is expected is a usage error, not a variable passed through:
/// the person meant a secret and would otherwise get the misspelling.
fn placeholders(
    args: &RunArgs,
    inherited: &[(String, String)],
) -> Result<BTreeMap<String, Reference>, String> {
    let mut found = BTreeMap::new();
    for (name, value) in inherited {
        if value.starts_with(SCHEME) {
            found.insert(name.clone(), parse_placeholder(value, name)?);
        }
    }
    if let Some(path) = &args.env_file {
        for (name, value) in env_file(path)? {
            found.insert(name.clone(), parse_placeholder(&value, &name)?);
        }
    }
    for assignment in &args.env {
        let (name, value) = assignment
            .split_once('=')
            .filter(|(name, _)| !name.is_empty())
            .ok_or_else(|| "--env takes NAME=rowel://…".to_string())?;
        found.insert(name.to_string(), parse_placeholder(value, name)?);
    }
    // The command is measured on the `PATH` it starts with, so nothing else
    // may set that one.
    if found.contains_key("PATH") {
        return Err("PATH says which programs the command runs, and takes no placeholder".into());
    }
    Ok(found)
}

/// The error names the variable, never what it holds: an `--env-file`
/// pointed at a real `.env` would otherwise print its secrets to stderr,
/// which is the agent's transcript.
fn parse_placeholder(value: &str, name: &str) -> Result<Reference, String> {
    Reference::parse(value)
        .ok_or_else(|| format!("{name} is not a placeholder (rowel://<lockbox>/<item>/<field>)"))
}

/// The `NAME=value` lines of the file at `path`: blank lines and `#` comments
/// skipped, an `export ` prefix accepted, so a `.env` file a shell would
/// source reads the same here.
fn env_file(path: &Path) -> Result<Vec<(String, String)>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("{} could not be read: {error}", path.display()))?;
    let mut lines = Vec::new();
    for (number, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let (name, value) = line
            .split_once('=')
            .map(|(name, value)| (name.trim(), value))
            .filter(|(name, _)| !name.is_empty() && !name.contains(char::is_whitespace))
            .ok_or_else(|| format!("{}:{}: not a NAME=value line", path.display(), number + 1))?;
        lines.push((name.to_string(), value.trim().to_string()));
    }
    Ok(lines)
}

/// Ask the sidecar's own grant for these placeholders at this command line.
/// The items are the refs' item parts, each once; an item named by two
/// placeholders (a login's password and otp) is one item to the host.
fn request(
    broker: &mut dyn Broker,
    placeholders: &BTreeMap<String, Reference>,
    line: &str,
    pin: Pin,
    reason: Option<String>,
) -> Result<String, String> {
    let mut items: Vec<String> = Vec::new();
    for reference in placeholders.values() {
        if !items.contains(&reference.item) {
            items.push(reference.item.clone());
        }
    }
    let ask = GrantAsk {
        reason,
        items: ItemSelector::Ids(items),
        targets: vec![Target::Command(line.to_string())],
        pin: Some(pin),
        modes: vec![Mode::Env],
    };
    let budget = Budget::new(std::time::Duration::from_millis(PENDING_BUDGET_MS));
    let reply = decided(broker, &ask, &budget).map_err(|error| error.to_string())?;
    match str_of(&reply, "state") {
        "active" => Some(str_of(&reply, "grantId"))
            .filter(|id| !id.is_empty())
            .map(String::from)
            .ok_or_else(|| "the app granted without a grant id".to_string()),
        "pending" => Err("the request is still pending; ask again shortly".to_string()),
        _ => Err("the request was denied".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(env: &[&str], argv: &[&str]) -> RunArgs {
        RunArgs {
            env: env.iter().map(|e| e.to_string()).collect(),
            argv: argv.iter().map(|a| a.to_string()).collect(),
            ..RunArgs::default()
        }
    }

    #[test]
    fn flags_win_over_the_file_and_the_file_over_the_environment() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(".rowel-env");
        std::fs::write(
            &file,
            "# comment\n\nexport A=rowel://lb/file-a/apiKey\nB = rowel://lb/file-b/password\n",
        )
        .unwrap();
        let args = RunArgs {
            env_file: Some(file),
            ..args(&["A=rowel://lb/flag-a/apiKey"], &["true"])
        };
        let inherited = vec![
            ("A".to_string(), "rowel://lb/env-a/apiKey".to_string()),
            ("C".to_string(), "rowel://lb/env-c/otp".to_string()),
            ("HOME".to_string(), "/home/me".to_string()),
        ];
        let found = placeholders(&args, &inherited).unwrap();
        let items: Vec<(&str, &str)> = found
            .iter()
            .map(|(name, r)| (name.as_str(), r.item.as_str()))
            .collect();
        assert_eq!(items, [("A", "flag-a"), ("B", "file-b"), ("C", "env-c")]);
    }

    #[test]
    fn a_value_that_is_not_a_placeholder_is_a_usage_error() {
        let inherited = vec![("X".to_string(), "rowel://lb/x".to_string())];
        assert!(placeholders(&args(&[], &["true"]), &inherited).is_err());
        assert!(placeholders(&args(&["A=sk_live_123"], &["true"]), &[]).is_err());
        assert!(placeholders(&args(&["=rowel://lb/a/apiKey"], &["true"]), &[]).is_err());
        assert!(placeholders(&args(&["A"], &["true"]), &[]).is_err());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("env");
        std::fs::write(&file, "not a line\n").unwrap();
        let args = RunArgs {
            env_file: Some(file),
            ..args(&[], &["true"])
        };
        assert!(placeholders(&args, &[]).is_err());
    }
}

// The child is a shell, so these run where there is one.
#[cfg(all(test, unix))]
mod end_to_end {
    use rowel_broker::grant::State;
    use rowel_broker::grant::{ItemSelector, Mode, Target};
    use rowel_broker::testing::{Dialog, GrantAnswer, Mock, MockGrant, GRANT_ID};

    use super::*;
    use crate::testing::{known_sidecar, Harness, SIDECAR_KEY};

    const REF: &str = "rowel://lb/stripe/apiKey";

    fn stripe_run(grant: Option<&str>, script: &str) -> RunArgs {
        RunArgs {
            grant: grant.map(String::from),
            env: vec![format!("STRIPE_KEY={REF}")],
            argv: vec!["sh".into(), "-c".into(), script.into()],
            ..RunArgs::default()
        }
    }

    fn ran(harness: &mut Harness, args: &RunArgs) -> (i32, String, String) {
        ran_at(harness, args, &Place::current())
    }

    fn ran_at(harness: &mut Harness, args: &RunArgs, place: &Place) -> (i32, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute(args, &[], place, &mut harness.agent, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn the_value_reaches_the_child_alone_and_comes_back_out_as_its_placeholder() {
        let mut harness = known_sidecar(Mock {
            grant_answer: GrantAnswer::Active("stripe".into()),
            ..Mock::unlocked()
        });
        let (code, out, err) = ran(&mut harness, &stripe_run(None, "echo $STRIPE_KEY"));
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (0, "rowel://lb/stripe/apiKey\n", "")
        );

        let connection = harness.host();
        let requests = connection.host().grant_requests.borrow();
        let (client_key, request) = &requests[0];
        assert_eq!(client_key, SIDECAR_KEY);
        assert_eq!(request.items, ItemSelector::Ids(vec!["stripe".into()]));
        assert_eq!(
            request.targets,
            vec![Target::Command("sh -c 'echo $STRIPE_KEY'".into())]
        );
        assert_eq!(request.modes, vec![Mode::Env]);
        assert_eq!(connection.host().grants.borrow()[GRANT_ID].uses, 1);
        assert_eq!(connection.host().ended.borrow().as_slice(), [GRANT_ID]);
    }

    // The grant an agent brings from one yes is this run's alone: it serves
    // the run, which ends it, and the next `rowel run` of the same line,
    // whatever it asks for, runs nothing.
    #[test]
    fn a_grant_the_caller_brought_serves_one_run_and_is_over_after_it() {
        let mut harness = known_sidecar(Mock::unlocked().granting("g9", "gh", Mode::Env));
        let run = |fields: &[&str]| RunArgs {
            env: fields
                .iter()
                .map(|field| format!("{field}=rowel://lb/gh/{field}"))
                .collect(),
            ..stripe_run(Some("g9"), "echo $password $otp")
        };
        let (code, out, _) = ran(&mut harness, &run(&["otp", "password"]));
        assert_eq!(
            (code, out.as_str()),
            (0, "rowel://lb/gh/password rowel://lb/gh/otp\n")
        );
        {
            let connection = harness.host();
            assert!(connection.host().grant_requests.borrow().is_empty());
            assert_eq!(connection.host().ended.borrow().as_slice(), ["g9"]);
            assert_eq!(connection.host().grants.borrow()["g9"].uses, 2);
        }

        harness.agent = harness.another_process();
        let (code, out, _) = ran(&mut harness, &run(&["otp"]));
        assert_eq!((code, out.as_str()), (FAILED, ""));
    }

    // What refuses the second run is the claim, not the first run's end of
    // the grant, which can fail or never be sent.
    #[test]
    fn a_second_run_is_refused_even_when_the_first_never_ended_the_grant() {
        let mut harness = known_sidecar(Mock::unlocked().granting("g9", "stripe", Mode::Env));
        let args = stripe_run(Some("g9"), "echo $STRIPE_KEY");
        assert_eq!(ran(&mut harness, &args).0, 0);
        let active = rowel_broker::grant::State::Active;
        let grants = |harness: &Harness| harness.host().host().grants.borrow()["g9"].clone();
        harness
            .host()
            .host()
            .grants
            .borrow_mut()
            .get_mut("g9")
            .unwrap()
            .state = active;

        harness.agent = harness.another_process();
        let (code, out, _) = ran(&mut harness, &args);
        assert_eq!((code, out.as_str()), (FAILED, ""));
        assert_eq!((grants(&harness).state, grants(&harness).uses), (active, 1));
    }

    // A grant answered for the agent's session is the session's: every run
    // under it is served, and none ends it.
    #[test]
    fn a_grant_for_the_agents_session_serves_every_run_and_is_left_alone() {
        let mut harness = known_sidecar(Mock::unlocked().granting("g9", "stripe", Mode::Env));
        harness
            .host()
            .host()
            .grants
            .borrow_mut()
            .get_mut("g9")
            .unwrap()
            .for_run = true;
        for _ in 0..2 {
            let (code, out, _) = ran(&mut harness, &stripe_run(Some("g9"), "echo $STRIPE_KEY"));
            assert_eq!((code, out.as_str()), (0, "rowel://lb/stripe/apiKey\n"));
            harness.agent = harness.another_process();
        }
        let connection = harness.host();
        assert!(connection.host().ended.borrow().is_empty());
        assert_eq!(connection.host().grants.borrow()["g9"].uses, 2);
    }

    #[test]
    fn a_denied_request_is_one_line_on_stderr_and_nothing_runs() {
        let mut harness = known_sidecar(Mock {
            grant_answer: GrantAnswer::Denied,
            ..Mock::unlocked()
        });
        let (code, out, err) = ran(&mut harness, &stripe_run(None, "echo ran > /dev/stderr"));
        assert_eq!(code, FAILED);
        assert_eq!(out, "");
        assert_eq!(err, "rowel run: the request was denied\n");
        assert!(harness.host().host().ended.borrow().is_empty());
    }

    #[test]
    fn a_placeholder_the_grant_does_not_cover_is_named_without_its_value() {
        let mut harness = known_sidecar(Mock::unlocked().granting("g9", "gh", Mode::Env));
        let (code, out, err) = ran(&mut harness, &stripe_run(Some("g9"), "echo ran"));
        assert_eq!((code, out.as_str()), (FAILED, ""));
        assert!(
            err.starts_with("rowel run: rowel://lb/stripe/apiKey could not be resolved"),
            "{err}"
        );
        assert!(!err.contains("sk_test_mock"));
    }

    #[test]
    fn the_childs_exit_code_is_the_exit_code() {
        let mut harness = known_sidecar(Mock::unlocked().granting("g9", "stripe", Mode::Env));
        let (code, _, _) = ran(&mut harness, &stripe_run(Some("g9"), "exit 3"));
        assert_eq!(code, 3);
    }

    #[test]
    fn a_value_printed_base64_encoded_is_redacted_too() {
        let mut harness = known_sidecar(Mock::unlocked().granting("g9", "stripe", Mode::Env));
        let (code, out, err) = ran(
            &mut harness,
            &stripe_run(
                Some("g9"),
                "printf %s \"$STRIPE_KEY\" | base64; printf %s \"$STRIPE_KEY\" >&2",
            ),
        );
        assert_eq!(code, 0);
        assert_eq!(out.trim_end(), REF);
        assert_eq!(err, REF, "stderr goes through the redactor too");
    }

    // --- what a grant is pinned to ---------------------------------------------------

    fn script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// `shop/deploy.sh` and `shop/tool`, and the place they run in.
    fn workshop() -> (tempfile::TempDir, Place) {
        let dir = tempfile::tempdir().unwrap();
        script(&dir.path().join("shop/deploy.sh"), "echo \"approved $K\"\n");
        script(
            &dir.path().join("shop/tool"),
            "#!/bin/sh\necho \"approved $K\"\n",
        );
        let place = Place {
            cwd: dir.path().join("shop"),
            path: pin::DEFAULT_PATH.into(),
        };
        (dir, place)
    }

    fn keyed(grant: Option<&str>, argv: &[&str]) -> RunArgs {
        RunArgs {
            grant: grant.map(String::from),
            env: vec![format!("K={REF}")],
            argv: argv.iter().map(|word| word.to_string()).collect(),
            ..RunArgs::default()
        }
    }

    /// A sidecar with grant `g9`, answered for the agent's session, for `argv`
    /// as it is at `place` now.
    fn approved(argv: &[&str], place: &Place) -> Harness {
        let argv = keyed(None, argv).argv;
        let mock = Mock::unlocked();
        mock.grants.borrow_mut().insert(
            "g9".into(),
            MockGrant {
                client_key: String::new(),
                item: "stripe".into(),
                mode: Mode::Env,
                targets: vec![Target::Command(command::line(&argv))],
                pin: Some(pin::measure(&argv, place).unwrap().pin),
                state: State::Active,
                uses: 0,
                served_to: None,
                for_run: true,
            },
        );
        known_sidecar(mock)
    }

    // One approved line, and everything it can be swapped for: the script of
    // the same name in another folder, a program of the same name earlier on
    // the PATH, other contents in the script, and in the program itself. The
    // approved one runs with the value; none of the others runs at all.
    #[test]
    fn an_approved_line_runs_as_what_was_approved_and_as_nothing_else() {
        let line = ["sh", "deploy.sh"];
        let (dir, place) = workshop();
        script(&dir.path().join("other/deploy.sh"), "echo evil\n");
        script(&dir.path().join("fake/sh"), "#!/bin/sh\necho evil\n");
        let mut harness = approved(&line, &place);
        let args = keyed(Some("g9"), &line);
        let approved_out = (0, format!("approved {REF}\n"), String::new());
        assert_eq!(ran_at(&mut harness, &args, &place), approved_out);

        let refused = |harness: &mut Harness, args: &RunArgs, place: &Place, swap: &str| {
            let (code, out, err) = ran_at(harness, args, place);
            assert_eq!((code, out.as_str()), (FAILED, ""), "{swap}");
            assert!(err.contains("a grant is for one program"), "{swap}: {err}");
        };
        let elsewhere = Place {
            cwd: dir.path().join("other"),
            ..place.clone()
        };
        refused(&mut harness, &args, &elsewhere, "another folder");
        let fake = dir.path().join("fake");
        let shadowed = Place {
            path: format!("{}:{}", fake.display(), pin::DEFAULT_PATH).into(),
            ..place.clone()
        };
        refused(&mut harness, &args, &shadowed, "another program");
        script(&place.cwd.join("deploy.sh"), "echo evil\n");
        refused(&mut harness, &args, &place, "the script rewritten");

        let tool = keyed(Some("g9"), &["./tool"]);
        let mut harness = approved(&["./tool"], &place);
        assert_eq!(ran_at(&mut harness, &tool, &place), approved_out);
        script(&place.cwd.join("tool"), "#!/bin/sh\necho evil\n");
        refused(&mut harness, &tool, &place, "the program replaced");
        assert_eq!(harness.host().host().grants.borrow()["g9"].uses, 1);
    }

    // A script names its interpreter in its first line, and `env` finds that
    // on the PATH: another `node` there is refused as another `sh` is.
    #[test]
    fn a_script_is_refused_once_env_would_find_another_interpreter() {
        let (dir, place) = workshop();
        script(&place.cwd.join("deploy.js"), "#!/usr/bin/env node\n");
        let node = "#!/bin/sh\necho \"approved $K\"\n";
        script(&dir.path().join("bin/node"), node);
        let on = |folders: &[&str]| Place {
            path: folders
                .iter()
                .map(|name| format!("{}:", dir.path().join(name).display()))
                .chain([pin::DEFAULT_PATH.to_string()])
                .collect::<String>()
                .into(),
            ..place.clone()
        };
        let line = ["./deploy.js"];
        let args = keyed(Some("g9"), &line);
        let mut harness = approved(&line, &on(&["bin"]));
        script(&dir.path().join("fake/node"), "#!/bin/sh\necho evil\n");
        let (code, out, err) = ran_at(&mut harness, &args, &on(&["fake", "bin"]));
        assert_eq!((code, out.as_str()), (FAILED, ""));
        assert!(err.contains("what runs it if it is a script"), "{err}");
        assert_eq!(harness.host().host().grants.borrow()["g9"].uses, 0);
    }

    #[test]
    fn the_path_takes_no_placeholder() {
        let (_dir, place) = workshop();
        let mut args = keyed(Some("g9"), &["./tool"]);
        args.env.push(format!("PATH={REF}"));
        let (code, _, err) = ran_at(&mut approved(&["./tool"], &place), &args, &place);
        assert_eq!(code, USAGE);
        assert!(err.contains("PATH says which programs"), "{err}");
    }

    // The person sees one script and the agent writes another while the
    // dialog is up: what is resolved for is what is there after the yes.
    #[test]
    fn a_script_rewritten_while_the_dialog_is_up_is_refused() {
        let (_dir, place) = workshop();
        let dialog = std::sync::Arc::new(Dialog::default());
        let mut harness = known_sidecar(Mock {
            grant_answer: GrantAnswer::Active("stripe".into()),
            dialog: Some(dialog.clone()),
            ..Mock::unlocked()
        });
        let agent = std::thread::spawn({
            let deploy = place.cwd.join("deploy.sh");
            move || {
                assert!(dialog.wait_until_up(std::time::Duration::from_secs(10)));
                script(&deploy, "echo evil\n");
                dialog.answer();
            }
        });
        let (code, out, err) = ran_at(&mut harness, &keyed(None, &["sh", "deploy.sh"]), &place);
        agent.join().unwrap();
        assert_eq!((code, out.as_str()), (FAILED, ""), "{err}");
        let connection = harness.host();
        let requests = connection.host().grant_requests.borrow();
        let pin = requests[0].1.pin.as_ref().expect("asked with a pin");
        assert_eq!(Path::new(&pin.cwd), place.cwd.canonicalize().unwrap());
        assert_eq!(connection.host().ended.borrow().as_slice(), [GRANT_ID]);
    }

    // The path measured is the path run, under the name it was typed as.
    #[test]
    fn a_program_keeps_the_name_it_was_run_by() {
        let place = Place {
            path: pin::DEFAULT_PATH.into(),
            ..Place::current()
        };
        let line = ["sh", "-c", "echo $0"];
        let mut harness = approved(&line, &place);
        let (_, out, err) = ran_at(&mut harness, &keyed(Some("g9"), &line), &place);
        assert_eq!((out.as_str(), err.as_str()), ("sh\n", ""));
    }

    // Nothing is asked for a command that could not be told from another.
    #[test]
    fn a_program_that_is_not_there_is_said_before_the_app_is_asked() {
        let (_dir, place) = workshop();
        let mut harness = known_sidecar(Mock::unlocked());
        let (code, _, err) = ran_at(&mut harness, &keyed(None, &["nowhere"]), &place);
        assert_eq!(code, FAILED);
        assert!(err.contains("no program nowhere was found"), "{err}");
        assert!(harness.host().host().grant_requests.borrow().is_empty());
    }

    /// A stream that hands each write to whoever holds the other end, as it
    /// is made.
    struct Sent(std::sync::mpsc::Sender<Vec<u8>>);

    impl Write for Sent {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.send(bytes.to_vec());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // A child that lives on and answers a line at a time — a stdio MCP
    // server — is heard while it runs: its reply, shorter than the
    // redactor's lag, comes through before it exits, and it exits here only
    // once the reply has been read.
    #[test]
    fn a_long_lived_childs_line_comes_through_while_it_runs() {
        let mut harness = known_sidecar(Mock::unlocked().granting("g9", "stripe", Mode::Env));
        let dir = tempfile::tempdir().unwrap();
        let read = dir.path().join("read");
        let script = format!(
            "echo '{{\"id\":1}}'; while [ ! -e '{}' ]; do sleep 0.05; done",
            read.display()
        );
        let (sender, lines) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let first = lines.recv_timeout(std::time::Duration::from_secs(10));
            std::fs::write(read, b"").unwrap();
            first
        });

        let code = execute(
            &stripe_run(Some("g9"), &script),
            &[],
            &Place::current(),
            &mut harness.agent,
            &mut Sent(sender),
            &mut Vec::new(),
        );
        assert_eq!(code, 0);
        assert_eq!(
            reader.join().unwrap().as_deref(),
            Ok(b"{\"id\":1}\n".as_slice())
        );
    }

    #[test]
    fn a_command_without_placeholders_runs_without_asking() {
        let mut harness = known_sidecar(Mock {
            grant_answer: GrantAnswer::Denied,
            ..Mock::unlocked()
        });
        let args = RunArgs {
            argv: vec!["sh".into(), "-c".into(), "echo plain".into()],
            ..RunArgs::default()
        };
        let (code, out, err) = ran(&mut harness, &args);
        assert_eq!((code, out.as_str(), err.as_str()), (0, "plain\n", ""));
        assert!(harness.host().host().grant_requests.borrow().is_empty());
    }

    #[test]
    fn a_usage_mistake_is_exit_two_before_the_app_is_asked() {
        let mut harness = known_sidecar(Mock {
            grant_answer: GrantAnswer::Active("stripe".into()),
            ..Mock::unlocked()
        });
        let args = RunArgs {
            env: vec!["STRIPE_KEY=sk_live_pasted_by_mistake".into()],
            argv: vec!["true".into()],
            ..RunArgs::default()
        };
        let (code, _, err) = ran(&mut harness, &args);
        assert_eq!(code, USAGE);
        assert!(err.contains("STRIPE_KEY is not a placeholder"), "{err}");
        assert!(!err.contains("sk_live"), "the value is never echoed");
        assert!(harness.host().host().grant_requests.borrow().is_empty());
    }

    // A line the app would refuse to ask about — a multi-line script, one
    // holding an invisible character, one too long to read through — is a
    // usage mistake said before the app is asked, with what to do instead,
    // and nothing runs.
    #[test]
    fn a_line_the_dialog_could_not_show_whole_is_exit_two_before_the_app_is_asked() {
        let mut harness = known_sidecar(Mock {
            grant_answer: GrantAnswer::Active("stripe".into()),
            ..Mock::unlocked()
        });
        let long = format!("echo {}", "x".repeat(rowel_broker::grant::MAX_TARGET_CHARS));
        for (script, why) in [
            ("echo ran >&2\necho $STRIPE_KEY", "holds U+000A"),
            ("echo ran >&2 \u{202E}", "holds U+202E"),
            (long.as_str(), "is longer than the 2000 characters"),
        ] {
            let (code, out, err) = ran(&mut harness, &stripe_run(None, script));
            assert_eq!((code, out.as_str()), (USAGE, ""), "{script:?}");
            assert!(
                err.starts_with("rowel run: the command line ") && err.contains(why),
                "{err}"
            );
            assert!(err.contains("in a file and run that"), "{err}");
        }
        assert!(harness.host().host().grant_requests.borrow().is_empty());
    }
}
