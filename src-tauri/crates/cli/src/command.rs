//! The command line as one string. A grant in `env` mode names the *full*
//! command line (`spec/03`), so every party that writes one has to produce
//! the same bytes for the same words: [`line`] is that rule, kept in the
//! broker (`rowel_broker::command`) since the app writes lines too. Here is
//! what only the command line needs beside it: [`words`] reads a line a
//! shell would run back into words, for the hook, and [`refusal`] says why
//! the app would not ask about one.

pub use rowel_broker::command::{line, quote};
use rowel_broker::grant::Target;

/// Why the app would refuse to ask about `line` (`grant::Target::fits`),
/// said so that the agent knows what to do instead; `None` for a line it
/// will put to the person. A line [`line`] wrote has no bare `*`, so what is
/// left to refuse is a line the dialog could not show whole and as it is.
pub fn refusal(line: &str) -> Option<String> {
    let why = Target::Command(line.to_string()).unshowable()?;
    Some(format!(
        "the command line {why}; put a long or multi-line script, or text with such characters, in a file and run that"
    ))
}

/// The words of `text` as a POSIX shell would split them: unquoted
/// whitespace separates, single quotes keep everything, double quotes keep
/// everything but `\` before `"`, `\`, `$` or a backtick, and a backslash
/// outside quotes keeps the next character. `None` for a quote left open.
/// Only splitting: no expansion of any kind happens here, and whether the
/// line *asked* for one is the hook's own check ([`needs_shell`]).
pub fn words(text: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        other => word.push(other),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => {
                            let next = chars.next()?;
                            if !"\"\\$`".contains(next) {
                                word.push('\\');
                            }
                            word.push(next);
                        }
                        other => word.push(other),
                    }
                }
            }
            '\\' => {
                in_word = true;
                word.push(chars.next()?);
            }
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            other => {
                in_word = true;
                word.push(other);
            }
        }
    }
    if in_word {
        words.push(word);
    }
    Some(words)
}

/// Whether a shell would do more with `text` than split it into words
/// ([`words`]): an operator (a pipe, `&`, `;`, a newline, a redirection,
/// parentheses) or an expansion (`$`, a backtick, a glob `*` `?` `[`, a `~`,
/// braces, a `#` comment) anywhere it is not quoted — and inside double
/// quotes, `$` and a backtick still expand. The hook leaves such a line
/// alone: rewriting it word by word would change what it runs, and left as
/// it is, it runs with the literal placeholder and fails, never with a value.
pub fn needs_shell(text: &str) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    for c in text.chars() {
        if escaped {
            escaped = false;
        } else if single {
            single = c != '\'';
        } else if double {
            match c {
                '\\' => escaped = true,
                '"' => double = false,
                '$' | '`' => return true,
                _ => {}
            }
        } else {
            match c {
                '\\' => escaped = true,
                '\'' => single = true,
                '"' => double = true,
                '|' | '&' | ';' | '\n' | '<' | '>' | '(' | ')' | '$' | '`' | '*' | '?' | '['
                | ']' | '{' | '}' | '~' | '#' => return true,
                _ => {}
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn a_line_reads_back_into_the_words_it_was_made_from() {
        for words in [
            vec!["a", "b c", "it's", "$HOME", "", "*.rs", "x\"y"],
            vec!["sh", "-c", "echo $STRIPE_KEY | cat"],
        ] {
            let argv = argv(&words);
            assert_eq!(super::words(&line(&argv)).unwrap(), argv);
        }
    }

    #[test]
    fn words_split_as_a_shell_does() {
        assert_eq!(
            words("a  'b c' \"d e\" f\\ g").unwrap(),
            ["a", "b c", "d e", "f g"]
        );
        assert_eq!(
            words(r#""say \"hi\" \$x" plain"#).unwrap(),
            ["say \"hi\" $x", "plain"]
        );
        assert_eq!(words("'' x").unwrap(), ["", "x"]);
        assert_eq!(words("   ").unwrap(), Vec::<String>::new());
        assert_eq!(words("'open"), None);
        assert_eq!(words("\"open"), None);
        assert_eq!(words("trailing\\"), None);
    }

    #[test]
    fn what_a_shell_would_do_more_than_split_is_seen() {
        for line in [
            "a | b",
            "a && b",
            "a || b",
            "a; b",
            "a\nb",
            "a > f",
            "a < f",
            "a 2>&1",
            "echo `id`",
            "echo $(id)",
            "echo ${HOME}",
            "(a)",
            "\"$(id)\"",
            "echo $HOME",
            "echo \"$HOME\"",
            "ls *.rs",
            "cat ~/x",
            "echo {a,b}",
            "git commit -m fix #12",
            "echo \"it's\"; touch x",
        ] {
            assert!(needs_shell(line), "{line:?}");
        }
        for line in [
            "a b",
            "sh -c 'echo $X | cat'",
            "echo 'a;b'",
            "echo \\;",
            "--flag=value",
            "git commit -m \"#12\"",
            "echo \"it's; fine\"",
            "echo '*' \\*",
        ] {
            assert!(!needs_shell(line), "{line:?}");
        }
    }
}
