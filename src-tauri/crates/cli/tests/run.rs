//! `rowel run` as the built binary, stopped the way an MCP client stops the
//! stdio server it launched: a command with no placeholder runs without the
//! app, so nothing else is needed.

#![cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};

// SIGTERM to `rowel run` reaches the command it runs, which stops as it
// chooses to, and `rowel run` exits as the command did: nothing outlives the
// run.
#[test]
fn sigterm_to_the_run_ends_the_command_and_the_run_exits_as_it_did() {
    let mut run = Command::new(env!("CARGO_BIN_EXE_rowel-cli"))
        .args([
            "run",
            "--",
            "sh",
            "-c",
            "trap 'echo stopped; exit 7' TERM; echo ready; while :; do sleep 0.1; done",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(run.stdout.take().unwrap());
    let mut ready = String::new();
    out.read_line(&mut ready).unwrap();
    assert_eq!(ready, "ready\n");

    assert_eq!(unsafe { libc::kill(run.id() as i32, libc::SIGTERM) }, 0);
    assert_eq!(run.wait().unwrap().code(), Some(7));
    let mut rest = String::new();
    out.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, "stopped\n");
}
