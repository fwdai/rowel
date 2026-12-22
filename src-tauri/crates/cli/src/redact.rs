//! The redactor: a stream with every released value replaced by its
//! placeholder (`spec/05` "Redaction"). The sidecar knows which values it
//! resolved, so whatever the child prints, or the proxy relays, passes
//! through here before the agent reads it. It is a safety net, not a
//! guarantee (Q16): the exact bytes and the obvious encodings are caught — a
//! value a program base64s, percent-encodes or JSON-escapes still reads as
//! the value — and anything transformed otherwise passes.
//!
//! The matcher streams at a constant lag: a chunk is scanned, and its tail
//! too short to hold the longest needle is always carried to the next chunk,
//! whatever it is, so a value split across two reads is still
//! caught and the moment a byte is released says nothing about the values.
//! The cost is that output trails the input by up to that many bytes until
//! more output comes or the stream ends. Nothing flushes the tail on a timer
//! either: a program that prints a value slowly would have it printed in
//! pieces, each too short to match.
//!
//! One exception settles more: when no needle holds a newline byte, no match
//! can span one, so everything up to the last newline read is decided and
//! released. A line-delimited protocol — a stdio MCP server's JSON-RPC, a
//! server-sent event — then reaches its reader a whole line at a time instead
//! of waiting for the next line to push it out. A value that holds a newline
//! keeps the constant lag for the whole stream.

use std::io::{self, Read, Write};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rowel_broker::grant::{ResolveContext, ResolveTarget};
use rowel_broker::reference::Reference;
use zeroize::Zeroizing;

use crate::agent::Broker;
use crate::authority::authority;
use crate::command;
use crate::pin::{self, Place};

/// A value shorter than this is not matched at all: a needle of a few bytes
/// would redact ordinary text — a short password that is also a word — and
/// turn output to noise.
pub const MIN_LEN: usize = 6;

/// RFC 3986: everything but the unreserved characters is percent-encoded.
pub(crate) const RESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

struct Needle {
    bytes: Zeroizing<Vec<u8>>,
    placeholder: usize,
}

pub struct Redactor {
    needles: Vec<Needle>,
    placeholders: Vec<String>,
    longest: usize,
    /// Whether some needle holds a newline byte, so that a match could span
    /// one and a newline settles nothing.
    multiline: bool,
    /// The tail of the last chunk, shorter than the longest needle, not yet
    /// decided. It may hold part of a value, so it is wiped like one.
    carry: Zeroizing<Vec<u8>>,
}

impl Redactor {
    /// Over `values`, each with the text to print in its place. Every value
    /// of [`MIN_LEN`] bytes or more is matched as itself and in standard and
    /// URL-safe base64 (padded and not), percent-encoded and JSON-escaped,
    /// when those differ from it.
    pub fn new(values: Vec<(Zeroizing<String>, String)>) -> Self {
        let mut redactor = Self {
            needles: Vec::new(),
            placeholders: Vec::new(),
            longest: 0,
            multiline: false,
            carry: Zeroizing::new(Vec::new()),
        };
        for (value, placeholder) in values {
            if value.len() < MIN_LEN {
                continue;
            }
            let index = redactor.placeholders.len();
            redactor.placeholders.push(placeholder);
            for form in encodings(&value) {
                redactor.add(form, index);
            }
        }
        redactor
    }

    fn add(&mut self, bytes: Zeroizing<Vec<u8>>, placeholder: usize) {
        if self.needles.iter().any(|n| *n.bytes == *bytes) {
            return;
        }
        self.longest = self.longest.max(bytes.len());
        self.multiline |= bytes.contains(&b'\n');
        self.needles.push(Needle { bytes, placeholder });
    }

    /// Whether there is anything to redact: a redactor over nothing copies.
    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    /// Scan `chunk` after what was carried over, writing out everything that
    /// is settled: text before a match and the placeholder for a match, up
    /// to the tail too short to hold the longest needle — or through the
    /// last newline, when that is further and no needle holds one.
    pub fn feed(&mut self, chunk: &[u8], out: &mut impl Write) -> io::Result<()> {
        if self.is_empty() {
            out.write_all(chunk)?;
            return out.flush();
        }
        let mut buffer = Zeroizing::new(Vec::with_capacity(self.carry.len() + chunk.len()));
        buffer.extend_from_slice(&self.carry);
        buffer.extend_from_slice(chunk);
        self.carry.clear();
        let done = self.write_redacted(&buffer, out, false)?;
        self.carry.extend_from_slice(&buffer[done..]);
        out.flush()
    }

    /// Write out what was carried, redacted: the stream has ended, so nothing
    /// in it can grow into a longer match any more.
    pub fn finish(&mut self, out: &mut impl Write) -> io::Result<()> {
        let carried = std::mem::take(&mut self.carry);
        self.write_redacted(&carried, out, true)?;
        out.flush()
    }

    /// Write `buffer` with every needle replaced, left to right, the longest
    /// where several start at one place, and return how much of it was
    /// written. Short of the stream's `end`, a place is decided only once
    /// the longest needle's length of bytes stands after it, whatever those
    /// bytes are, and the shorter tail is carried to the next chunk. Holding
    /// back only what could still grow into a needle would release a byte
    /// the moment it ruled one out, and how soon output appeared would then
    /// tell whoever writes the input whether their guess is a prefix of the
    /// value — a secret recovered a byte at a time. At a constant lag, what
    /// is written and when depends on the values only through a whole match.
    ///
    /// When no needle holds a newline, every place before the buffer's last
    /// newline is decided too: a match starting there would have to end
    /// before the newline, inside the buffer. How far that releases depends
    /// on where the input put its newline, never on the values, since a
    /// guess cut short by a newline is no prefix of anything a needle can
    /// still grow into.
    fn write_redacted(&self, buffer: &[u8], out: &mut impl Write, end: bool) -> io::Result<usize> {
        let settled = if self.multiline {
            0
        } else {
            buffer
                .iter()
                .rposition(|&byte| byte == b'\n')
                .map_or(0, |at| at + 1)
        };
        let (mut at, mut written) = (0, 0);
        while at < buffer.len() {
            let hay = &buffer[at..];
            if !end && at >= settled && hay.len() < self.longest {
                break;
            }
            match self
                .needles
                .iter()
                .filter(|n| hay.starts_with(&n.bytes))
                .max_by_key(|n| n.bytes.len())
            {
                Some(needle) => {
                    out.write_all(&buffer[written..at])?;
                    out.write_all(self.placeholders[needle.placeholder].as_bytes())?;
                    at += needle.bytes.len();
                    written = at;
                }
                None => at += 1,
            }
        }
        out.write_all(&buffer[written..at])?;
        Ok(at)
    }
}

/// `rowel redact`: the redactor as a filter, stdin to stdout. Its values come
/// the only legitimate way, by resolving placeholders under a grant at the
/// place the grant names; with no placeholder it copies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedactArgs {
    pub grant: Option<String>,
    /// `rowel://…`, as written.
    pub refs: Vec<String>,
    /// The command line the values went to, for an `env` grant.
    pub command: Option<String>,
    /// The request the values went in, for a `header` grant.
    pub http: Option<HttpTarget>,
}

/// `--http <METHOD> <host/path>`: one concrete request, never a query string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpTarget {
    pub method: String,
    pub location: String,
}

impl HttpTarget {
    /// `host/path` as the host reads it: the host up to the first slash by
    /// the one rule (`authority`, https unless `http://` was written), the
    /// path from it (`/` when none), the method as written. A query string
    /// is refused rather than sent: it lands in logs.
    pub fn target(&self) -> Result<ResolveTarget, String> {
        let (scheme, location) = match self.location.split_once("://") {
            Some((scheme, rest)) if scheme == "https" || scheme == "http" => (scheme, rest),
            Some(_) => {
                return Err("--http takes host/path, or an https:// or http:// URL".to_string())
            }
            None => ("https", self.location.as_str()),
        };
        if location.contains(['?', '#']) {
            return Err("--http takes host/path, never a query string".to_string());
        }
        let (host, path) = match location.split_once('/') {
            Some((host, path)) => (host, format!("/{path}")),
            None => (location, "/".to_string()),
        };
        if host.is_empty() || self.method.is_empty() {
            return Err("--http takes METHOD host/path".to_string());
        }
        Ok(ResolveTarget::Http {
            host: authority(scheme, host),
            path,
            method: self.method.clone(),
        })
    }
}

/// Resolve `args.refs` under the grant and copy `input` to `output` through
/// the redactor. Exit 2 for a placeholder or target that does not read, 1
/// for a placeholder the host would not resolve, else 0.
pub fn execute(
    args: &RedactArgs,
    broker: &mut dyn Broker,
    mut input: impl Read,
    output: &mut impl Write,
    stderr: &mut impl Write,
) -> i32 {
    let mut released = Vec::new();
    if !args.refs.is_empty() {
        let target = match (&args.command, &args.http) {
            (Some(line), _) => ResolveTarget::Command(line.clone()),
            (None, Some(http)) => match http.target() {
                Ok(target) => target,
                Err(message) => {
                    let _ = writeln!(stderr, "rowel redact: {message}");
                    return 2;
                }
            },
            (None, None) => {
                let _ = writeln!(stderr, "rowel redact: --ref needs --command or --http");
                return 2;
            }
        };
        let grant = args.grant.as_deref().unwrap_or_default();
        // Measured where this runs, which has to be where the command ran:
        // the host compares it with what the grant was given for. A line
        // that cannot be measured is still the host's to refuse.
        let pin = args
            .command
            .as_deref()
            .and_then(command::words)
            .and_then(|argv| pin::measure(&argv, &Place::current()).ok())
            .map(|measured| measured.pin);
        let ctx = ResolveContext { target, pin };
        for (n, text) in args.refs.iter().enumerate() {
            // Named by position, never echoed: a value pasted where a
            // placeholder belongs would land on stderr.
            let Some(reference) = Reference::parse(text) else {
                let _ = writeln!(
                    stderr,
                    "rowel redact: --ref #{} is not a placeholder",
                    n + 1
                );
                return 2;
            };
            match broker.resolve(grant, &reference, &ctx) {
                Ok(value) => released.push((value, text.clone())),
                Err(error) => {
                    let _ = writeln!(
                        stderr,
                        "rowel redact: {text} could not be resolved: {error}"
                    );
                    return 1;
                }
            }
        }
    }
    let mut redactor = Redactor::new(released);
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        match input.read(&mut *chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Err(error) = redactor.feed(&chunk[..n], output) {
                    let _ = writeln!(stderr, "rowel redact: {error}");
                    return 1;
                }
            }
            Err(error) => {
                let _ = writeln!(stderr, "rowel redact: {error}");
                return 1;
            }
        }
    }
    if let Err(error) = redactor.finish(output) {
        let _ = writeln!(stderr, "rowel redact: {error}");
        return 1;
    }
    0
}

/// `value` as an `application/x-www-form-urlencoded` field carries it: like
/// percent-encoding, but a space is `+`. What the proxy writes into a form
/// body, and so one of the forms the redactor must know.
pub fn form_encoded(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// `value` as a JSON string carries it between its quotes: escaped, without
/// the one pair of quotes that wraps it — exactly one, so a value that
/// itself starts or ends with `"` keeps its escaped quote (`\"`). What the
/// proxy writes into a JSON body, and so one of the forms the redactor must
/// know.
pub fn json_escaped(value: &str) -> String {
    let quoted = Zeroizing::new(serde_json::to_string(value).unwrap_or_default());
    quoted
        .get(1..quoted.len().saturating_sub(1))
        .unwrap_or_default()
        .to_string()
}

/// The forms of `value` a program may print it in, the value itself first.
fn encodings(value: &str) -> Vec<Zeroizing<Vec<u8>>> {
    let bytes = value.as_bytes();
    let mut forms = vec![Zeroizing::new(bytes.to_vec())];
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        forms.push(Zeroizing::new(engine.encode(bytes).into_bytes()));
    }
    forms.push(Zeroizing::new(
        utf8_percent_encode(value, RESERVED)
            .to_string()
            .into_bytes(),
    ));
    forms.push(Zeroizing::new(form_encoded(value).into_bytes()));
    forms.push(Zeroizing::new(json_escaped(value).into_bytes()));
    forms
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor(values: &[(&str, &str)]) -> Redactor {
        Redactor::new(
            values
                .iter()
                .map(|(v, p)| (Zeroizing::new(v.to_string()), p.to_string()))
                .collect(),
        )
    }

    fn through(redactor: &mut Redactor, chunks: &[&[u8]]) -> String {
        let mut out = Vec::new();
        for chunk in chunks {
            redactor.feed(chunk, &mut out).unwrap();
        }
        redactor.finish(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    // Not shaped like any real provider's key: a push carrying one is refused.
    const KEY: &str = "mock-value-the-redactor-must-catch";
    const REF: &str = "rowel://lb/stripe/apiKey";

    #[test]
    fn the_exact_value_is_replaced_by_its_placeholder() {
        let mut r = redactor(&[(KEY, REF)]);
        assert_eq!(
            through(&mut r, &[format!("key={KEY}\n").as_bytes()]),
            format!("key={REF}\n")
        );
        assert_eq!(
            through(&mut r, &[format!("{KEY}{KEY}").as_bytes()]),
            format!("{REF}{REF}")
        );
    }

    #[test]
    fn each_encoding_of_the_value_is_caught() {
        let value = "p@ss/w+rd \"quoted\" \\ end";
        let mut r = redactor(&[(value, "<secret>")]);
        let forms = [
            STANDARD.encode(value),
            STANDARD_NO_PAD.encode(value),
            URL_SAFE.encode(value),
            URL_SAFE_NO_PAD.encode(value),
            utf8_percent_encode(value, RESERVED).to_string(),
            form_encoded(value),
            json_escaped(value),
        ];
        assert_eq!(forms[4], "p%40ss%2Fw%2Brd%20%22quoted%22%20%5C%20end");
        assert_eq!(forms[5], "p%40ss%2Fw%2Brd+%22quoted%22+%5C+end");
        assert_eq!(forms[6], "p@ss/w+rd \\\"quoted\\\" \\\\ end");
        for form in &forms {
            assert_eq!(
                through(&mut r, &[format!("[{form}]").as_bytes()]),
                "[<secret>]",
                "{form}"
            );
        }
    }

    // A value that starts or ends with a quote keeps its escaped quote in its
    // JSON form: the form is the value inside a JSON string, so it is caught
    // inside the document the proxy wrote, and an `ends\` is never its form.
    #[test]
    fn a_value_with_quotes_at_its_ends_is_caught_in_its_json_form() {
        for value in ["value-ends\"", "\"starts-value", "\"both-ends\""] {
            assert_eq!(
                json_escaped(value),
                serde_json::to_string(value).unwrap()[1..]
                    .strip_suffix('"')
                    .unwrap()
            );
            let mut r = redactor(&[(value, "<secret>")]);
            let document = serde_json::json!({ "key": value }).to_string();
            assert_eq!(
                through(&mut r, &[document.as_bytes()]),
                r#"{"key":"<secret>"}"#,
                "{value}"
            );
        }
        assert_eq!(json_escaped("ends\""), "ends\\\"");
    }

    // Two released values where one holds the other — a token and the
    // `user:token` pair, a password and the URL around it: wherever a chunk
    // ends, the longer one is replaced whole and no part of it is printed.
    #[test]
    fn a_value_inside_a_longer_one_never_lets_the_longer_one_through() {
        let password = "s3cr3t-pw";
        let url = "postgres://admin:s3cr3t-pw@db.internal/app";
        let pair = "s3cr3t-pw:extra-tail";
        let text = format!("a {url} b {pair} c {password} d");
        let expected = "a <url> b <pair> c <pw> d";
        for split in 0..=text.len() {
            let mut r = redactor(&[(password, "<pw>"), (url, "<url>"), (pair, "<pair>")]);
            let (head, tail) = text.as_bytes().split_at(split);
            assert_eq!(through(&mut r, &[head, tail]), expected, "split at {split}");
        }
        // A stream that ends inside the longer value still redacts the
        // shorter one it holds.
        let mut r = redactor(&[(password, "<pw>"), (pair, "<pair>")]);
        assert_eq!(through(&mut r, &[b"x s3cr3t-pw:ext"]), "x <pw>:ext");
    }

    #[test]
    fn a_value_split_across_two_chunks_is_still_caught() {
        let mut r = redactor(&[(KEY, REF)]);
        let (head, tail) = KEY.split_at(10);
        let out = through(&mut r, &[b"a ", head.as_bytes(), tail.as_bytes(), b" z"]);
        assert_eq!(out, format!("a {REF} z"));

        let mut r = redactor(&[(KEY, REF)]);
        let one_by_one: Vec<&[u8]> = KEY.as_bytes().chunks(1).collect();
        assert_eq!(through(&mut r, &one_by_one), REF);
    }

    #[test]
    fn two_values_each_get_their_own_placeholder() {
        let mut r = redactor(&[("hunter2!", "rowel://lb/gh/password"), (KEY, REF)]);
        assert_eq!(
            through(&mut r, &[format!("{KEY} and hunter2!").as_bytes()]),
            format!("{REF} and rowel://lb/gh/password")
        );
    }

    /// What `feed` writes for `input`, before `finish`.
    fn fed(redactor: &mut Redactor, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        redactor.feed(input, &mut out).unwrap();
        out
    }

    // Whoever writes the input learns nothing from how much comes out: a
    // guess that is a prefix of the value and one that is not, of the same
    // length, release the same bytes, at every length up to the value's.
    #[test]
    fn how_much_is_released_does_not_depend_on_a_partial_match() {
        let longest = redactor(&[(KEY, REF)]).longest;
        let padding = "x".repeat(longest);
        for len in 1..KEY.len() {
            let prefix = format!("{padding}{}", &KEY[..len]);
            let other = format!("{padding}{}", "z".repeat(len));
            let from_prefix = fed(&mut redactor(&[(KEY, REF)]), prefix.as_bytes());
            let from_other = fed(&mut redactor(&[(KEY, REF)]), other.as_bytes());
            assert_eq!(from_prefix.len(), from_other.len(), "at {len}");
            assert_eq!(from_prefix.len(), prefix.len() + 1 - longest, "at {len}");
        }
    }

    // A guess fed a byte at a time shows nothing either: each byte that
    // comes out is the one a full window before it, the same for any input.
    #[test]
    fn output_trails_the_input_by_a_constant_window() {
        let mut r = redactor(&[(KEY, REF)]);
        let longest = r.longest;
        let input = format!("{}{}", "y".repeat(longest), &KEY[..KEY.len() - 1]);
        let mut out = Vec::new();
        for (n, byte) in input.bytes().enumerate() {
            r.feed(&[byte], &mut out).unwrap();
            assert_eq!(out.len(), (n + 2).saturating_sub(longest), "after {n}");
        }
        r.finish(&mut out).unwrap();
        assert_eq!(out, input.as_bytes(), "the end decides the rest");
    }

    // A line-delimited reply — a stdio MCP server's JSON-RPC — is shorter
    // than the lag, and nothing follows it until the client answers: no
    // needle holds a newline, so the line goes out whole as soon as its
    // newline is read, redacted, and only what follows it is held.
    #[test]
    fn a_line_is_released_whole_when_no_value_holds_a_newline() {
        let mut r = redactor(&[(KEY, REF)]);
        let reply = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
        assert!(reply.len() < r.longest);
        assert_eq!(
            fed(&mut r, format!("{reply}\n").as_bytes()),
            format!("{reply}\n").as_bytes()
        );

        let line = format!("{{\"key\":\"{KEY}\"}}\n");
        assert_eq!(
            fed(&mut r, format!("{line}{{\"next").as_bytes()),
            format!("{{\"key\":\"{REF}\"}}\n").as_bytes()
        );
        let mut out = Vec::new();
        r.finish(&mut out).unwrap();
        assert_eq!(out, b"{\"next", "what follows the newline waited");
    }

    // A value split across two reads is still caught when a newline comes
    // between the reads elsewhere: the first read releases through its own
    // newline and holds the start of the value, the second finishes it.
    #[test]
    fn a_value_split_across_reads_around_a_newline_is_still_caught() {
        let mut r = redactor(&[(KEY, REF)]);
        let (head, tail) = KEY.split_at(10);
        assert_eq!(fed(&mut r, format!("one\nkey={head}").as_bytes()), b"one\n");
        assert_eq!(
            fed(&mut r, format!("{tail} two\n").as_bytes()),
            format!("key={REF} two\n").as_bytes()
        );
    }

    // A newline settles nothing about a guess either: a prefix of the value
    // and another guess of its length, each cut short by a newline, release
    // the same bytes.
    #[test]
    fn a_newline_releases_the_same_after_a_prefix_as_after_any_guess() {
        for len in 1..KEY.len() {
            let prefix = format!("{}\nrest", &KEY[..len]);
            let other = format!("{}\nrest", "z".repeat(len));
            let from_prefix = fed(&mut redactor(&[(KEY, REF)]), prefix.as_bytes());
            let from_other = fed(&mut redactor(&[(KEY, REF)]), other.as_bytes());
            assert_eq!(from_prefix.len(), from_other.len(), "at {len}");
            assert_eq!(from_prefix.len(), len + 1, "at {len}");
        }
    }

    // A value that holds a newline could be matched across one, so a newline
    // settles nothing and the constant lag stands for the whole stream: the
    // value is caught across the reads it spans and its lines are never
    // printed on their own.
    #[test]
    fn a_value_that_holds_a_newline_keeps_the_constant_lag() {
        let pem = "-----BEGIN KEY-----\nmock-line-one\nmock-line-two\n-----END KEY-----";
        let mut r = redactor(&[(pem, "<pem>")]);
        assert_eq!(fed(&mut r, b"short\n"), b"", "held, newline or not");

        let text = format!("a {pem} b\n");
        for split in 0..=text.len() {
            let mut r = redactor(&[(pem, "<pem>")]);
            let (head, tail) = text.as_bytes().split_at(split);
            assert_eq!(
                through(&mut r, &[head, tail]),
                "a <pem> b\n",
                "split at {split}"
            );
        }
    }

    #[test]
    fn a_value_under_the_minimum_length_is_not_matched() {
        let mut r = redactor(&[("abc", "<short>"), ("abcdef", "<six>")]);
        assert_eq!(through(&mut r, &[b"abc abcdef abc"]), "abc <six> abc");
        assert!(redactor(&[("12345", "<five>")]).is_empty());
    }

    #[test]
    fn a_redactor_over_nothing_copies() {
        let mut r = redactor(&[]);
        assert_eq!(
            through(&mut r, &[b"anything ", b"at all"]),
            "anything at all"
        );
    }

    #[test]
    fn an_http_target_is_the_host_the_path_and_the_method() {
        let target = |method: &str, location: &str| {
            HttpTarget {
                method: method.into(),
                location: location.into(),
            }
            .target()
        };
        assert_eq!(
            target("GET", "api.stripe.com/v1/balance"),
            Ok(ResolveTarget::Http {
                host: "api.stripe.com".into(),
                path: "/v1/balance".into(),
                method: "GET".into()
            })
        );
        assert_eq!(
            target("POST", "https://api.stripe.com"),
            Ok(ResolveTarget::Http {
                host: "api.stripe.com".into(),
                path: "/".into(),
                method: "POST".into()
            })
        );
        assert_eq!(
            target("GET", "http://localhost:3000/x"),
            Ok(ResolveTarget::Http {
                host: "localhost:3000".into(),
                path: "/x".into(),
                method: "GET".into()
            })
        );
        assert_eq!(
            target("GET", "API.stripe.com:443/v1"),
            Ok(ResolveTarget::Http {
                host: "api.stripe.com".into(),
                path: "/v1".into(),
                method: "GET".into()
            })
        );
        assert!(target("GET", "api.stripe.com/v1?key=1").is_err());
        assert!(target("GET", "ftp://api.stripe.com/v1").is_err());
        assert!(target("GET", "/v1").is_err());
        assert!(target("", "api.stripe.com/v1").is_err());
    }
}
