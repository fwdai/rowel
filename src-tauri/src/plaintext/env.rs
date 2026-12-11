//! A `.env` file's text as `rowel run --env-file` reads it and the broker
//! resolves a `body.NAME` out of it (`rowel_broker::lockbox::env_var`): one
//! `NAME=value` to a line, an `export ` prefix allowed, blank lines and `#`
//! comments between, and the last assignment of a name the one that counts.
//! What a check reports of a file — the variables that hold a value — and the
//! file rewritten with each of those values its placeholder.
//! The text is taken without a byte order mark (`read_text`), which nothing
//! that reads these lines sees past: a line led by one is no assignment here
//! either, and a file holding it is not rewritten.

use std::collections::HashSet;

use rowel_broker::lockbox::{closing_double, env_var};
use rowel_broker::reference::{Field, Reference};

/// One line of the file, without its line ending.
enum Line<'a> {
    /// Blank, or a `#` comment.
    Kept,
    /// `NAME=value`: `head` is the line through the `=`, as written, and
    /// `value` the rest of it.
    Assignment {
        head: &'a str,
        name: &'a str,
        value: &'a str,
    },
    /// `NAME="…` with no closing quote: a value that runs over the lines
    /// after it, up to the one that holds `quote`, which the broker would
    /// read the first line of and no more.
    Opens { name: &'a str, quote: char },
    /// Anything else: part of a value carried over from the line before, or
    /// no env line at all.
    Other,
}

fn line(text: &str) -> Line<'_> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Line::Kept;
    }
    let body = trimmed
        .strip_prefix("export ")
        .map_or(trimmed, str::trim_start);
    let Some((name, _)) = body.split_once('=') else {
        return Line::Other;
    };
    let name = name.trim();
    if !is_name(name) {
        return Line::Other;
    }
    // Nothing before `body` can hold an `=`: it is whitespace and `export `.
    let Some(eq) = text.find('=') else {
        return Line::Other;
    };
    let (head, value) = text.split_at(eq + 1);
    if let Some(quote) = unclosed_quote(value.trim()) {
        return Line::Opens { name, quote };
    }
    Line::Assignment { head, name, value }
}

/// `[A-Za-z_][A-Za-z0-9_]*`, what the env kind takes a name to be.
fn is_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Where the value `quote` opened closes in `rest`, the text after that
/// quote, as the broker reads one: a double quote at the first with no
/// backslash before it, a single quote at the next one.
fn closes(rest: &str, quote: char) -> Option<usize> {
    match quote {
        '"' => closing_double(rest),
        _ => rest.find(quote),
    }
}

/// The quote `value` opens and does not close on its line.
fn unclosed_quote(value: &str) -> Option<char> {
    let mut chars = value.chars();
    match chars.next() {
        Some(quote @ ('"' | '\'')) => closes(chars.as_str(), quote).is_none().then_some(quote),
        _ => None,
    }
}

/// What the assignment on `text` holds, read as the broker reads a value:
/// unquoted, and without a comment after it.
fn value_of(text: &str, name: &str) -> String {
    env_var(text, name).unwrap_or_default()
}

/// A value worth moving: something, and not already a placeholder.
fn is_secret(value: &str) -> bool {
    !value.is_empty() && Reference::parse(value).is_none()
}

/// The `# …` after a value on its line, as the broker leaves it off: past the
/// closing quote of a quoted value, or from a whitespace-led `#` in a bare
/// one.
fn trailing_comment(value: &str) -> Option<&str> {
    let value = value.trim();
    let rest = match value.chars().next() {
        Some(quote @ ('"' | '\'')) => {
            let inner = &value[1..];
            &inner[closes(inner, quote)? + 1..]
        }
        _ => {
            let at = [" #", "\t#"]
                .iter()
                .filter_map(|comment| value.find(comment))
                .min()?;
            &value[at..]
        }
    };
    let rest = rest.trim();
    rest.starts_with('#').then_some(rest)
}

/// What a check reports of `text`: the variables with a value worth moving on
/// any line, each once, in the order they first hold one. Any line, and not
/// only a variable's last: a value a later assignment empties or replaces is
/// in the file in plain text all the same. Empty for a file with none — every
/// value empty or already a placeholder — which is not a finding.
///
/// The lines of a value that runs over several are part of that value, up to
/// the one that closes its quote, and none of them is read as an assignment:
/// a name is shown to the user, and a line of a private key that ends in
/// `==` would otherwise be taken for one.
pub fn held(text: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut open: Option<char> = None;
    for raw in text.lines() {
        if let Some(quote) = open {
            if closes(raw, quote).is_some() {
                open = None;
            }
            continue;
        }
        let name = match line(raw) {
            Line::Assignment { name, .. } if is_secret(&value_of(raw, name)) => name,
            Line::Opens { name, quote } => {
                open = Some(quote);
                name
            }
            _ => continue,
        };
        if !names.iter().any(|held| held == name) {
            names.push(name.to_string());
        }
    }
    names
}

/// The variables of `text` whose last assignment is empty: what the file sets
/// to nothing, whatever an earlier line gave them, and what [`rewrite`]
/// leaves unset.
fn emptied(text: &str) -> HashSet<&str> {
    let mut emptied = HashSet::new();
    for raw in text.lines() {
        if let Line::Assignment { name, .. } = line(raw) {
            if value_of(raw, name).is_empty() {
                emptied.insert(name);
            } else {
                emptied.remove(name);
            }
        }
    }
    emptied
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

/// `text` as `rowel run --env-file` will take it: each value worth moving set
/// to its placeholder, and the rest as it was — comments, blank lines, the
/// order, the line endings and an `export ` prefix.
/// `rowel run` takes nothing after an `=` but a bare placeholder, so a
/// comment after a value is moved onto a line of its own above it, a value
/// that is already a placeholder loses any quotes around it, and an empty
/// assignment is kept as a comment, which leaves the variable unset.
///
/// A variable whose last assignment is empty is left unset altogether: every
/// earlier assignment of it becomes a comment too, without the value it held.
/// Left as a placeholder it would name a variable the item's text ends by
/// emptying, which the broker has nothing to serve for, and `rowel run`
/// would fail where the file as it was set the variable to nothing.
///
/// `None` when a line is one `rowel run` would not read (a value carried over
/// several lines): rewritten, its other lines would still hold part of the
/// secret.
pub fn rewrite(text: &str, lockbox: &str, item: &str) -> Option<String> {
    let emptied = emptied(text);
    let mut out = String::with_capacity(text.len());
    for raw in text.split_inclusive('\n') {
        let content = raw.trim_end_matches(['\n', '\r']);
        let ending = &raw[content.len()..];
        let (head, name, value) = match line(content) {
            Line::Kept => {
                out.push_str(content);
                out.push_str(ending);
                continue;
            }
            Line::Opens { .. } | Line::Other => return None,
            Line::Assignment { head, name, value } => (head, name, value),
        };
        let indent = &content[..content.len() - content.trim_start().len()];
        let held = value_of(content, name);
        if held.is_empty() {
            out.push_str(indent);
            out.push_str("# ");
            out.push_str(content.trim_start());
            out.push_str(ending);
            continue;
        }
        if emptied.contains(name) {
            out.push_str(indent);
            out.push_str("# ");
            out.push_str(head.trim_start());
            if let Some(comment) = trailing_comment(value) {
                out.push(' ');
                out.push_str(comment);
            }
            out.push_str(ending);
            continue;
        }
        if let Some(comment) = trailing_comment(value) {
            out.push_str(indent);
            out.push_str(comment);
            out.push_str(if ending.is_empty() { "\n" } else { ending });
        }
        out.push_str(head);
        out.push_str(&value[..value.len() - value.trim_start().len()]);
        match Reference::parse(&held) {
            Some(_) => out.push_str(&held),
            None => out.push_str(&placeholder(lockbox, item, name)),
        }
        out.push_str(ending);
    }
    Some(out)
}

/// What the move sheet shows of `rewritten`, the text [`rewrite`] gave, for
/// each of `names`: the assignment `rowel run` will read, which is the
/// variable's last and may be a placeholder that was there before, or the
/// variable commented out when the file leaves it unset.
pub fn preview(rewritten: &str, names: &[String]) -> Vec<String> {
    names
        .iter()
        .map(|name| match env_var(rewritten, name) {
            Some(value) => format!("{name}={value}"),
            None => format!("# {name}="),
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

    #[test]
    fn the_names_that_hold_a_value_are_reported_once_in_order() {
        assert_eq!(held(FILE), ["DATABASE_URL", "DB_POOL", "STRIPE_KEY"]);
        assert_eq!(held("A=1\nB=2\nA=3\n"), ["A", "B"]);
    }

    #[test]
    fn a_file_of_placeholders_and_empty_values_holds_nothing() {
        assert!(
            held("# all done\nA=rowel://lb/x/body.A\nexport B=\"rowel://lb/x/body.B\"\nC=\n")
                .is_empty()
        );
        assert!(held("").is_empty());
        assert!(held("# just a comment\n").is_empty());
    }

    #[test]
    fn each_value_becomes_its_placeholder_and_the_rest_stays() {
        assert_eq!(
            rewrite(FILE, "work", "api").unwrap(),
            "# Database\n\
             DATABASE_URL=rowel://work/api/body.DATABASE_URL\n\
             # per worker\n\
             export DB_POOL = rowel://work/api/body.DB_POOL\n\
             \n\
             STRIPE_KEY=rowel://work/api/body.STRIPE_KEY\n\
             # EMPTY=\n\
             SHARED=rowel://work/shared/apiKey\n"
        );
    }

    // `\r\n` stays `\r\n`, and a last line with no ending gets none.
    #[test]
    fn line_endings_are_kept() {
        assert_eq!(
            rewrite("A=1\r\n\r\nB=2 # two", "lb", "x").unwrap(),
            "A=rowel://lb/x/body.A\r\n\r\n# two\nB=rowel://lb/x/body.B"
        );
    }

    // Nothing that reads the file sees past a byte order mark, so text that
    // still has one is not rewritten into a file whose first variable is lost.
    #[test]
    fn text_led_by_a_byte_order_mark_is_not_rewritten() {
        assert_eq!(rewrite("\u{feff}A=1\nB=2\n", "lb", "x"), None);
        assert_eq!(held("\u{feff}A=1\nB=2\n"), ["B"]);
    }

    // `A` ends empty, so nothing is to serve for it: the file leaves it
    // unset, and the value its first assignment held goes with the line.
    #[test]
    fn a_variable_emptied_by_its_last_assignment_is_left_unset() {
        let text = "A=secret # old\nB=2\nexport A=\n";
        assert_eq!(held(text), ["A", "B"]);
        assert_eq!(emptied(text), HashSet::from(["A"]));
        let rewritten = rewrite(text, "lb", "x").unwrap();
        assert_eq!(
            rewritten,
            "# A= # old\nB=rowel://lb/x/body.B\n# export A=\n"
        );
        assert_eq!(env_var(&rewritten, "A"), None);
        assert!(!rewritten.contains("secret"));

        // Emptied first and set after, it holds its last value.
        assert!(emptied("A=\nA=secret\n").is_empty());
        assert_eq!(held("A=\nA=secret\n"), ["A"]);
        assert_eq!(
            rewrite("A=\nA=secret\n", "lb", "x").unwrap(),
            "# A=\nA=rowel://lb/x/body.A\n"
        );
    }

    // A value a later line empties or replaces is in the file all the same:
    // the file is still one to move, on its own, and the rewrite takes the
    // value out.
    #[test]
    fn a_value_shadowed_by_a_later_assignment_is_still_held_and_taken_out() {
        for text in ["A=secret\nA=\n", "A=secret\nA=rowel://lb/y/apiKey\n"] {
            assert_eq!(held(text), ["A"], "{text}");
            let rewritten = rewrite(text, "lb", "x").unwrap();
            assert!(!rewritten.contains("secret"), "{rewritten}");
            assert!(held(&rewritten).is_empty(), "{rewritten}");
        }
        assert_eq!(
            rewrite("A=secret\nA=\n", "lb", "x").unwrap(),
            "# A=\n# A=\n"
        );
        assert_eq!(
            rewrite("A=secret\nA=rowel://lb/y/apiKey\n", "lb", "x").unwrap(),
            "A=rowel://lb/x/body.A\nA=rowel://lb/y/apiKey\n"
        );
    }

    // The sheet names what the command will read: a placeholder that was
    // already the variable's last assignment, not the one the moved value
    // above it was given.
    #[test]
    fn the_preview_shows_each_variable_as_its_last_assignment() {
        let text = "A=secret\nB=2\nA=rowel://work/other/apiKey\n";
        let rewritten = rewrite(text, "lb", "x").unwrap();
        assert_eq!(
            preview(&rewritten, &held(text)),
            ["A=rowel://work/other/apiKey", "B=rowel://lb/x/body.B"]
        );

        let text = "A=secret\nB=2\nA=\n";
        let rewritten = rewrite(text, "lb", "x").unwrap();
        assert_eq!(
            preview(&rewritten, &held(text)),
            ["# A=", "B=rowel://lb/x/body.B"]
        );
    }

    // A moved value is served as the file gave it to whatever loaded it: a
    // double-quoted value with its escapes read, as dotenv and the env editor
    // read them, closed at its own quote and not at one in a comment after
    // it.
    #[test]
    fn a_double_quoted_value_is_served_with_its_escapes_read() {
        let text = "KEY=\"line one\\nline two\"\n\
                    SAID=\"she said \\\"hi\\\"\" # as \"quoted\"\n\
                    PATH_=\"C:\\\\dir\\tmp\"\n\
                    RAW='a\\nb'\n";
        assert_eq!(value_of(text, "KEY"), "line one\nline two");
        assert_eq!(value_of(text, "SAID"), "she said \"hi\"");
        assert_eq!(value_of(text, "PATH_"), "C:\\dir\\tmp");
        assert_eq!(value_of(text, "RAW"), "a\\nb");
        assert_eq!(held(text), ["KEY", "SAID", "PATH_", "RAW"]);
        assert_eq!(
            rewrite(text, "lb", "x").unwrap(),
            "KEY=rowel://lb/x/body.KEY\n\
             # as \"quoted\"\n\
             SAID=rowel://lb/x/body.SAID\n\
             PATH_=rowel://lb/x/body.PATH_\n\
             RAW=rowel://lb/x/body.RAW\n"
        );
        // A quote a backslash stands before does not close the value, so the
        // line opens one that runs on.
        assert_eq!(rewrite("A=\"open\\\"\nB=1\n", "lb", "x"), None);
    }

    // A single-quoted value ends at the next single quote: an apostrophe in
    // the comment after it is part of the comment, which is kept.
    #[test]
    fn an_apostrophe_in_a_comment_does_not_reach_into_the_value() {
        let text = "A='secret' # don't change\nB='x' # it's 'fine'\n";
        assert_eq!(value_of(text, "A"), "secret");
        assert_eq!(value_of(text, "B"), "x");
        assert_eq!(
            rewrite(text, "lb", "x").unwrap(),
            "# don't change\nA=rowel://lb/x/body.A\n# it's 'fine'\nB=rowel://lb/x/body.B\n"
        );
    }

    #[test]
    fn a_placeholder_already_there_is_written_bare() {
        assert_eq!(
            rewrite(
                "export B=\"rowel://lb/y/body.B\" # done\nC=rowel://lb/y/apiKey\n",
                "lb",
                "x"
            )
            .unwrap(),
            "# done\nexport B=rowel://lb/y/body.B\nC=rowel://lb/y/apiKey\n"
        );
    }

    // What the rewrite writes is what the broker resolves, every value a
    // placeholder for its own name, and what `rowel run --env-file` takes:
    // past blank lines and `#` comments, every line a `NAME=` and a bare
    // placeholder (`crates/cli/src/run.rs`, `env_file`).
    #[test]
    fn the_rewritten_file_reads_back_as_placeholders() {
        let rewritten = rewrite(FILE, "work", "api").unwrap();
        for name in held(FILE) {
            let value = env_var(&rewritten, &name).unwrap();
            assert_eq!(value, placeholder("work", "api", &name));
        }
        assert!(held(&rewritten).is_empty());
        for line in rewritten.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line = line.strip_prefix("export ").unwrap_or(line);
            let (_, value) = line.split_once('=').unwrap();
            assert!(Reference::parse(value.trim()).is_some(), "{line}");
        }
    }

    // A base64 line that ends in `==` has the shape of an assignment: a name
    // and the value `=`. Inside a quoted value it is part of that value, and
    // is not handed on as a name; what follows the closing quote is read as
    // before.
    #[test]
    fn a_line_inside_a_quoted_value_is_not_read_as_an_assignment() {
        let text = "KEY=\"-----BEGIN EC PRIVATE KEY-----\n\
                    MIIBaAIBAQQgxPJRvO9\n\
                    exshahHW4zNCaPYxnO2qqYy4QgndVyNq2Gf16w==\n\
                    -----END EC PRIVATE KEY-----\"\n\
                    AFTER=1\n";
        assert_eq!(held(text), ["KEY", "AFTER"]);
        assert_eq!(held(&text.replace('"', "'")), ["KEY", "AFTER"]);
        // The same line on its own is an assignment, as any reader of the
        // file takes it.
        assert_eq!(
            held("exshahHW4zNCaPYxnO2qqYy4QgndVyNq2Gf16w==\n"),
            ["exshahHW4zNCaPYxnO2qqYy4QgndVyNq2Gf16w"]
        );
    }

    #[test]
    fn a_value_over_several_lines_cannot_be_rewritten() {
        let pem =
            "KEY=\"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----\"\n";
        assert_eq!(held(pem), ["KEY"]);
        assert_eq!(rewrite(pem, "lb", "x"), None);
        assert_eq!(rewrite("A=1\nnot a line\n", "lb", "x"), None);
        assert_eq!(rewrite("A=1\n1BAD=2\n", "lb", "x"), None);
    }
}
