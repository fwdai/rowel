//! The command line as one string. A grant in `env` mode names the *full*
//! command line (`spec/03`), so every party that writes one — `rowel run`
//! asking for the grant and resolving under it, the hook rewriting a tool
//! call, `rowel_request_secret` telling the agent what to ask for, the app
//! writing a standing rule for a command it set up — has to produce the same
//! bytes for the same words. [`line`] is that rule.

/// The words joined by one space, each quoted by [`quote`].
pub fn line(argv: &[String]) -> String {
    argv.iter()
        .map(|word| quote(word))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `word` as a shell reads it back: bare when nothing in it means anything
/// to a shell, else in single quotes, with an embedded quote written `'\''`.
/// Single quotes are chosen because inside them nothing is special, so the
/// rule has one case and a line is readable in the grant dialog.
pub fn quote(word: &str) -> String {
    let plain = !word.is_empty()
        && !word
            .chars()
            .any(|c| c.is_whitespace() || "'\"$`\\*?|&;<>()#{}[]~".contains(c));
    if plain {
        return word.to_string();
    }
    let mut quoted = String::with_capacity(word.len() + 2);
    quoted.push('\'');
    for c in word.chars() {
        if c == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(c);
        }
    }
    quoted.push('\'');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn plain_words_stay_bare_and_the_rest_are_single_quoted() {
        assert_eq!(
            line(&argv(&["stripe", "balance", "retrieve", "--live"])),
            "stripe balance retrieve --live"
        );
        assert_eq!(
            line(&argv(&["sh", "-c", "echo $STRIPE_KEY"])),
            "sh -c 'echo $STRIPE_KEY'"
        );
        assert_eq!(quote("it's"), "'it'\\''s'");
        assert_eq!(quote(""), "''");
        assert_eq!(quote("a b"), "'a b'");
        assert_eq!(quote("path/to/file.txt"), "path/to/file.txt");
        assert_eq!(quote("--flag=value"), "--flag=value");
        for special in [
            "*", "?", "a|b", "a&b", "a;b", "<", ">", "(", ")", "`x`", "\\", "\"q\"", "#12",
            "{a,b}", "[x]", "~/x",
        ] {
            assert!(quote(special).starts_with('\''), "{special}");
        }
    }
}
