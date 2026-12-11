//! A `.env` file's text, read line by line as the broker reads an env item's
//! body (`rowel_broker::lockbox`): what a check reports of a file, and the
//! file a move leaves in its place.

use rowel_broker::lockbox::{env_assignment, env_value, env_value_runs_on, env_var};
use rowel_broker::reference::{Field, Reference};

use crate::commands::env::is_name;

/// What a check makes of a `.env`'s text.
#[derive(Debug, PartialEq)]
pub struct Vars {
    /// The variables that hold a value worth moving on any line, each once,
    /// in the order they first hold one. Any line, and not only a variable's
    /// last: a value a later assignment empties or replaces is in the file in
    /// plain text all the same. Empty for a file with none, which is not a
    /// finding.
    pub names: Vec<String>,
    /// Whether every line is one `rowel run` could be served: a `NAME=value`
    /// with its value on that line. A file with any other line is not moved.
    pub movable: bool,
}

/// A value worth moving: something, and not already a placeholder.
fn is_secret(value: &str) -> bool {
    !value.is_empty() && Reference::parse(value).is_none()
}

/// What a check reports of `text`. Nothing after a value that runs over
/// several lines is read: a line of a private key that ends in `==` has the
/// shape of an assignment, and a name is shown to the user.
pub fn read(text: &str) -> Vars {
    let mut vars = Vars {
        names: Vec::new(),
        movable: true,
    };
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = env_assignment(line).filter(|(name, _)| is_name(name)) else {
            vars.movable = false;
            continue;
        };
        let runs_on = env_value_runs_on(value);
        if (runs_on || is_secret(&env_value(value))) && !vars.names.iter().any(|held| held == name)
        {
            vars.names.push(name.to_string());
        }
        if runs_on {
            vars.movable = false;
            break;
        }
    }
    vars
}

/// The placeholder for variable `name` of the item `item` in `lockbox`.
pub fn placeholder(lockbox: &str, item: &str, name: &str) -> String {
    Reference {
        lockbox: lockbox.to_string(),
        item: item.to_string(),
        field: Field::Body(name.to_string()),
    }
    .to_string()
}

/// The file a moved `.env` leaves in its place, for `rowel run --env-file`:
/// one `NAME=<placeholder>` line for each variable `text` sets, in the order
/// they first appear, and nothing else. The comments, the order of the lines
/// and every value are in the item, which holds `text` whole.
///
/// A variable is read as the broker serves it, by its last assignment. One
/// that is already a placeholder keeps it. One the file ends by emptying is
/// left out: `rowel run` takes nothing after an `=` but a placeholder, and
/// the broker has nothing to serve for an empty value, so the variable is
/// unset where the file set it to nothing.
///
/// For text [`read`] found movable.
pub fn placeholders(text: &str, lockbox: &str, item: &str) -> String {
    let mut names: Vec<&str> = Vec::new();
    for (name, _) in text.lines().filter_map(env_assignment) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
        .into_iter()
        .filter_map(|name| {
            let value = env_var(text, name).filter(|value| !value.is_empty())?;
            let value = match Reference::parse(&value) {
                Some(_) => value,
                None => placeholder(lockbox, item, name),
            };
            Some(format!("{name}={value}\n"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "# Database\n\
                        DATABASE_URL=postgres://u:p@db/app\n\
                        export DB_POOL = \"10\" # per worker\n\
                        \n\
                        STRIPE_KEY='sk_live_1 # not a comment'\n\
                        EMPTY=\n\
                        SHARED=rowel://work/shared/apiKey\n";

    fn names(text: &str) -> Vec<String> {
        read(text).names
    }

    #[test]
    fn the_names_that_hold_a_value_are_reported_once_in_order() {
        assert_eq!(
            read(FILE),
            Vars {
                names: vec!["DATABASE_URL".into(), "DB_POOL".into(), "STRIPE_KEY".into()],
                movable: true
            }
        );
        assert_eq!(names("A=1\nB=2\nA=3\n"), ["A", "B"]);
    }

    #[test]
    fn a_file_of_placeholders_and_empty_values_holds_nothing() {
        assert!(
            names("# all done\nA=rowel://lb/x/body.A\nexport B=\"rowel://lb/x/body.B\"\nC=\n")
                .is_empty()
        );
        assert!(names("").is_empty());
        assert!(names("# just a comment\n").is_empty());
    }

    // A value a later line empties or replaces is in the file all the same.
    #[test]
    fn a_value_shadowed_by_a_later_assignment_is_still_held() {
        assert_eq!(names("A=secret\nA=\n"), ["A"]);
        assert_eq!(names("A=secret\nA=rowel://lb/y/apiKey\n"), ["A"]);
    }

    #[test]
    fn each_variable_becomes_one_line_and_nothing_else_stays() {
        assert_eq!(
            placeholders(FILE, "work", "api"),
            "DATABASE_URL=rowel://work/api/body.DATABASE_URL\n\
             DB_POOL=rowel://work/api/body.DB_POOL\n\
             STRIPE_KEY=rowel://work/api/body.STRIPE_KEY\n\
             SHARED=rowel://work/shared/apiKey\n"
        );
        assert_eq!(
            placeholders("A=1\r\n\r\nB=2 # two", "lb", "x"),
            "A=rowel://lb/x/body.A\nB=rowel://lb/x/body.B\n"
        );
    }

    // A variable is its last assignment: emptied there it is left unset, a
    // placeholder there it keeps that placeholder, and an earlier value goes
    // with the lines the file had.
    #[test]
    fn a_variable_is_written_as_its_last_assignment() {
        assert_eq!(
            placeholders("A=secret # old\nB=2\nexport A=\n", "lb", "x"),
            "B=rowel://lb/x/body.B\n"
        );
        assert_eq!(
            placeholders("A=\nA=secret\n", "lb", "x"),
            "A=rowel://lb/x/body.A\n"
        );
        assert_eq!(
            placeholders("A=secret\nB=2\nA=\"rowel://lb/y/apiKey\"\n", "lb", "x"),
            "A=rowel://lb/y/apiKey\nB=rowel://lb/x/body.B\n"
        );
    }

    // What a move writes is what the broker resolves, every variable a
    // placeholder for its own name, and what `rowel run --env-file` takes:
    // every line a `NAME=` and a bare placeholder (`crates/cli/src/run.rs`,
    // `env_file`). Nothing of it is a finding any more.
    #[test]
    fn the_written_file_reads_back_as_placeholders() {
        let written = placeholders(FILE, "work", "api");
        for name in names(FILE) {
            let value = env_var(&written, &name).unwrap();
            assert_eq!(value, placeholder("work", "api", &name));
        }
        assert!(names(&written).is_empty());
        for line in written.lines() {
            let (_, value) = line.split_once('=').unwrap();
            assert!(Reference::parse(value).is_some(), "{line}");
        }
    }

    // A base64 line that ends in `==` has the shape of an assignment: a name
    // and the value `=`. After a quote that runs on it is part of that value,
    // and is not handed on as a name.
    #[test]
    fn nothing_after_a_value_over_several_lines_is_read() {
        let text = "FIRST=1\n\
                    KEY=\"-----BEGIN EC PRIVATE KEY-----\n\
                    exshahHW4zNCaPYxnO2qqYy4QgndVyNq2Gf16w==\n\
                    -----END EC PRIVATE KEY-----\"\n\
                    AFTER=1\n";
        for text in [text.to_string(), text.replace('"', "'")] {
            assert_eq!(
                read(&text),
                Vars {
                    names: vec!["FIRST".into(), "KEY".into()],
                    movable: false
                }
            );
        }
    }

    // A line that is no assignment keeps the file from moving, and the
    // variables around it are reported all the same.
    #[test]
    fn a_line_that_is_no_assignment_keeps_the_file_from_moving() {
        for text in ["A=1\nnot a line\nB=2\n", "A=1\n1BAD=2\nB=2\n"] {
            assert_eq!(
                read(text),
                Vars {
                    names: vec!["A".into(), "B".into()],
                    movable: false
                },
                "{text}"
            );
        }
        // A quote a backslash stands before closes nothing.
        assert!(!read("A=\"open\\\"\nB=1\n").movable);
    }
}
