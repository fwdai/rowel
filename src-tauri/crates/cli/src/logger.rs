//! The one logger this binary installs. The crates it links — the broker,
//! the core, the headless broker — report what goes wrong through the `log`
//! macros; here each record becomes one line on stderr, `<program>:
//! <message>`, the shape of the lines the commands print themselves
//! (`rowel serve: lockbox … unlocked`), with no timestamp: a terminal and
//! the journal add their own. stdout is never written: it carries `mcp`'s
//! JSON-RPC, `native-host`'s frames, the redacted output of `run` and
//! `redact`, `hook`'s answer and `status`.
//!
//! `ROWEL_LOG` sets the level for this workspace's crates. Another crate's
//! records get through at `warn` and above only, whatever the level: below
//! that a dependency logs what it sends and receives (a WebSocket's
//! handshake and frames, an HTTP connection's bytes), which is not this
//! tool's to print.

use std::io::{self, Write};

use log::{LevelFilter, Log, Metadata, Record};

/// The variable that sets the level: `error`, `warn`, `info`, `debug` or
/// `off`, in any case.
pub const VARIABLE: &str = "ROWEL_LOG";

/// Install the logger for the rest of the process: `program` begins every
/// line, and the level is the one `ROWEL_LOG` names, else `default`. A value
/// that names no level is said once on stderr and otherwise ignored, so a
/// typo in a unit file never keeps the tool from running. Only the first
/// call installs.
pub fn install(program: &'static str, default: LevelFilter) {
    let setting = std::env::var(VARIABLE).unwrap_or_default();
    let setting = setting.trim();
    let named = setting.parse::<LevelFilter>().ok();
    let level = named.unwrap_or(default);
    if log::set_logger(Box::leak(Box::new(Logger { program, level }))).is_err() {
        return;
    }
    log::set_max_level(level);
    if named.is_none() && !setting.is_empty() {
        log::warn!(
            "{VARIABLE}='{setting}' is not a level (error, warn, info, debug or off); logging at {}",
            level.as_str().to_ascii_lowercase()
        );
    }
}

/// Lines for one program at one level, into any writer: stderr once
/// installed, a buffer in a test.
struct Logger {
    program: &'static str,
    level: LevelFilter,
}

impl Logger {
    /// `record` as one line on `out` when the level lets it through,
    /// formatted first and written whole. One line whatever the message
    /// holds: a record may carry a client's own words — an id, a name — and
    /// a line break or any other control character in them is written as
    /// its escape (`\n`, `\u{1b}`), so nothing a client sends reads as a
    /// line of the program's own or moves the terminal's cursor. A write
    /// that fails is dropped: a log line is never worth a panic.
    fn log_to(&self, record: &Record, out: &mut impl Write) {
        if self.enabled(record.metadata()) {
            let mut line = format!("{}: ", self.program);
            for c in record.args().to_string().chars() {
                if c.is_control() {
                    line.extend(c.escape_default());
                } else {
                    line.push(c);
                }
            }
            line.push('\n');
            let _ = out.write_all(line.as_bytes());
        }
    }
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        let ceiling = if metadata.target().starts_with("rowel_") {
            self.level
        } else {
            self.level.min(LevelFilter::Warn)
        };
        metadata.level() <= ceiling
    }

    fn log(&self, record: &Record) {
        self.log_to(record, &mut io::stderr().lock());
    }

    fn flush(&self) {}
}

#[cfg(test)]
mod tests {
    use log::Level;

    use super::*;

    /// What a logger for `rowel serve` at `level` writes for one record.
    fn written(level: LevelFilter, record: Level, target: &str, message: &str) -> String {
        let logger = Logger {
            program: "rowel serve",
            level,
        };
        let mut out = Vec::new();
        logger.log_to(
            &Record::builder()
                .args(format_args!("{message}"))
                .level(record)
                .target(target)
                .build(),
            &mut out,
        );
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_record_is_one_line_under_the_programs_name() {
        assert_eq!(
            written(
                LevelFilter::Info,
                Level::Info,
                "rowel_serve::host",
                "config reloaded"
            ),
            "rowel serve: config reloaded\n"
        );
        assert_eq!(
            written(
                LevelFilter::Info,
                Level::Warn,
                "rowel_broker::agents::audit",
                "agents: could not write the audit row"
            ),
            "rowel serve: agents: could not write the audit row\n"
        );
    }

    // A message is one line whatever a client put in it: a line break
    // would read as a second record under the program's name, and an
    // escape sequence would be the terminal's to obey.
    #[test]
    fn a_control_character_in_a_message_is_written_as_its_escape() {
        let forged = "no grant g1\nrowel serve: config reloaded\r\x1b[2Kok\ttab";
        assert_eq!(
            written(
                LevelFilter::Debug,
                Level::Debug,
                "rowel_broker::agents",
                forged
            ),
            "rowel serve: no grant g1\\nrowel serve: config reloaded\\r\\u{1b}[2Kok\\ttab\n"
        );
    }

    #[test]
    fn the_level_lets_through_what_is_at_least_as_severe() {
        use LevelFilter::{Debug, Info, Off, Warn};
        for (level, record, shown) in [
            (Warn, Level::Info, false),
            (Warn, Level::Warn, true),
            (Warn, Level::Error, true),
            (Info, Level::Debug, false),
            (Debug, Level::Debug, true),
            (Off, Level::Error, false),
        ] {
            let line = written(level, record, "rowel_broker::server", "x");
            assert_eq!(!line.is_empty(), shown, "{record} at {level}");
        }
    }

    #[test]
    fn another_crates_records_stop_at_warn() {
        use LevelFilter::{Error, Trace};
        for (level, record, target, shown) in [
            (Trace, Level::Trace, "tungstenite::protocol", false),
            (Trace, Level::Debug, "reqwest::connect", false),
            (Trace, Level::Warn, "rustls_platform_verifier", true),
            (Error, Level::Warn, "reqwest::connect", false),
            (Trace, Level::Trace, "rowel_serve::listen", true),
        ] {
            let line = written(level, record, target, "x");
            assert_eq!(!line.is_empty(), shown, "{record} from {target} at {level}");
        }
    }
}
