//! The grant: *this client* may use *these items* at *these targets* in
//! *these modes* until *this time*. Nothing else confers access to an agent —
//! a fill consumes one, a header swap checks one, a standing permission is one
//! with a long life — so every tier speaks the same vocabulary and a policy
//! tested on a laptop reads the same in CI.
//!
//! Everything here is data and pure functions over it. Time is always a
//! `now_ms` the caller passes in, never the clock, so a host can reason about
//! expiry under its own lock and a test can pin the moment. The serde shapes
//! are the wire and the stored form at once: camelCase fields, lowercase
//! variants, `approval` as the spec writes it (`step_up`), so a reply, a row
//! under `meta` and an audit column all read the same.

use serde::{Deserialize, Serialize};

use crate::protocol::Code;
use rowel_core::crypto::random_hex_id;
use rowel_core::host::{is_public_suffix, site_matches};

/// How a secret is put to use without being handed over (`spec/05`). Where
/// in an HTTP request the value goes is part of how: `header` puts it in a
/// request header, which an API reads as the caller's credential; `body`
/// puts it in the request's JSON or form body, which an API takes as data
/// it may store or pass on — the one way an endpoint can hand the value to
/// someone else — so a grant for one never covers the other. `token` puts a
/// request header's worth of short-lived access token there instead, minted
/// in the broker from the item's refresh token (`crate::token`), which never
/// leaves it. `sign` is an SSH key's signature, made for whoever asked
/// through the SSH agent: the key never leaves, only what it signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Fill,
    Passkey,
    Header,
    Body,
    Token,
    Env,
    Sign,
}

impl Mode {
    /// The wire word, which is also the audit column's.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Fill => "fill",
            Mode::Passkey => "passkey",
            Mode::Header => "header",
            Mode::Body => "body",
            Mode::Token => "token",
            Mode::Env => "env",
            Mode::Sign => "sign",
        }
    }

    /// Whether this is a secret mode — `header`, `body`, `token`, `env` —
    /// rather than a site's. A secret request names items that are all
    /// needed at once and is covered whole or not at all; a site request
    /// offers a page's logins for one to be picked.
    pub fn is_secret(self) -> bool {
        matches!(self, Mode::Header | Mode::Body | Mode::Token | Mode::Env)
    }

    /// Whether a yes in this mode may be kept as a standing rule ("for N
    /// days"): every mode but `body`. What an endpoint does with data it is
    /// sent is the endpoint's, and a rule would let an agent's later request
    /// put the value there with nobody looking, so each `body` grant is
    /// asked for.
    pub fn may_stand(self) -> bool {
        self != Mode::Body
    }
}

/// Who has to say yes. Ordered so that "stricter" is comparable: `Auto < Ask
/// < StepUp`, and a floor raises an approval with `max`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approval {
    Auto,
    Ask,
    StepUp,
}

impl Approval {
    /// The wire word, which is also the audit column's.
    pub fn as_str(self) -> &'static str {
        match self {
            Approval::Auto => "auto",
            Approval::Ask => "ask",
            Approval::StepUp => "step_up",
        }
    }
}

/// Where a grant applies. Each kind is matched against the same kind of
/// [`Probe`] and against nothing else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    /// `fill` / `passkey`: a site, matched the way a login's website field is
    /// matched to a page (`rowel_core::host::site_matches`): the host or a
    /// parent of it, the scheme when one was written, the port when one was.
    Origin(String),
    /// `header` / `body` / `token`: a host — exact, or `*.` for the
    /// subdomains of one, never reaching past one registrable domain
    /// ([`host_pattern_matches`]) — a path glob (`*` runs over any
    /// characters, `/` included) and the methods allowed, none meaning any.
    Http {
        host: String,
        path: String,
        methods: Vec<String>,
    },
    /// `env`: a glob over the *full* command line, never `argv[0]` alone, so a
    /// rule for `node deploy.js*` says nothing about `node -e …`. A line is
    /// text: which program it runs, where and with what in its files is
    /// beside it, in a [`Pin`].
    Command(String),
    /// `sign`: the SSH key that signs, by its `SHA256:…` fingerprint, and
    /// what its signature is for ([`SshUse`]). The key is named itself, not
    /// by the item that holds it, so a grant or a rule is for that key and
    /// stops covering the item once another key is put in it.
    Ssh { key: String, purpose: SshUse },
}

/// What an SSH signature is for, as the SSH agent reads it out of the data it
/// is asked to sign (`ssh::purpose`): signing in as `user` to the host that
/// holds `host_key` — the `SHA256:…` fingerprint of the key the connection
/// proved it is talking to — a signature under a namespace, as
/// `ssh-keygen -Y sign -n` makes one (`git` for a commit); or neither — a
/// sign-in to a host nothing proved, or data that is neither — which no
/// grant or rule covers, so it is asked for every time.
///
/// `host` is what to call the host: the name `~/.ssh/known_hosts` gave its
/// key when the signature was asked for, or the fingerprint again. It is a
/// label for the dialog and the lists and decides nothing: the file is the
/// user's to write, and any program of theirs can write a name into it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SshUse {
    Login {
        user: String,
        host: String,
        host_key: String,
    },
    Namespace(String),
    Unverified,
}

impl SshUse {
    /// Whether a grant or a rule for `self` covers a signature for `asked`:
    /// the same user at the host with the same key, whatever either calls
    /// that host, or the same namespace. An unverified use covers nothing,
    /// and is covered by nothing.
    fn covers(&self, asked: &SshUse) -> bool {
        match (self, asked) {
            (
                SshUse::Login { user, host_key, .. },
                SshUse::Login {
                    user: asked_user,
                    host_key: asked_host_key,
                    ..
                },
            ) => user == asked_user && host_key == asked_host_key,
            (SshUse::Namespace(saved), SshUse::Namespace(asked)) => saved == asked,
            _ => false,
        }
    }
}

/// What is being asked for, as the host saw it: a page, a request, a command,
/// a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe<'a> {
    Origin(&'a str),
    Http {
        host: &'a str,
        path: &'a str,
        method: &'a str,
    },
    Command(&'a str),
    Ssh {
        key: &'a str,
        purpose: &'a SshUse,
    },
}

impl Target {
    pub fn matches(&self, probe: &Probe) -> bool {
        match (self, probe) {
            (Target::Origin(saved), Probe::Origin(page_url)) => site_matches(page_url, saved),
            (
                Target::Http {
                    host,
                    path,
                    methods,
                },
                Probe::Http {
                    host: probe_host,
                    path: probe_path,
                    method,
                },
            ) => {
                host_pattern_matches(host, probe_host)
                    && !has_dot_segment(probe_path)
                    && glob_matches(path, probe_path)
                    && (methods.is_empty()
                        || methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
            }
            (Target::Command(pattern), Probe::Command(line)) => command_matches(pattern, line),
            (
                Target::Ssh { key, purpose },
                Probe::Ssh {
                    key: asked_key,
                    purpose: asked,
                },
            ) => key == asked_key && purpose.covers(asked),
            _ => false,
        }
    }

    /// Whether a request may name this target in `mode`: the target is the
    /// kind of place the mode is performed at, is written so that it covers
    /// what a dialog shows and no more, and can be shown whole, as it is
    /// ([`Target::unshowable`]). An origin for `fill` and `passkey`; an HTTP
    /// pattern for `header`, `token` and `body` whose host stays inside one
    /// registrable domain, and which for `body` is one endpoint
    /// ([`http_target_fits`]); a command line for `env` with no bare `*`, so
    /// it covers the line as written and no other ([`command_is_literal`]);
    /// an SSH use for `sign`. The one pairing for every ask put to a person,
    /// a client's or one a Rowel Server routes.
    pub fn fits(&self, mode: Mode) -> bool {
        self.unshowable().is_none()
            && match (self, mode) {
                (Target::Origin(_), Mode::Fill | Mode::Passkey) => true,
                (Target::Http { host, path, .. }, Mode::Header | Mode::Body | Mode::Token) => {
                    http_target_fits(host, path, mode)
                }
                (Target::Command(line), Mode::Env) => command_is_literal(line),
                (Target::Ssh { .. }, Mode::Sign) => true,
                _ => false,
            }
    }

    /// Whether a yes for this target may be kept as a standing rule: every
    /// target but an unverified SSH use, which no rule could cover
    /// ([`SshUse::covers`]), so a rule written for one would only be listed.
    pub fn may_stand(&self) -> bool {
        !matches!(
            self,
            Target::Ssh {
                purpose: SshUse::Unverified,
                ..
            }
        )
    }

    /// Why a dialog could not show this target whole and as it is, or `None`
    /// when it can: one of its texts — the command line; the host, the path
    /// and each method; the origin; an SSH user and host, or namespace —
    /// holds a character that hides text
    /// ([`hides_text`]), or they come to more than [`MAX_TARGET_CHARS`]
    /// characters together, or the path of an HTTP pattern reads as one
    /// place and leads to another ([`has_dot_segment`]). An origin is held to the characters and not to
    /// the length: the extension in agent mode names the page's whole URL, as
    /// long as its query makes it, while the dialog shows only its site.
    pub fn unshowable(&self) -> Option<Unshowable> {
        let texts: Vec<&str> = match self {
            Target::Origin(origin) => vec![origin],
            Target::Http {
                host,
                path,
                methods,
            } => [host, path]
                .into_iter()
                .chain(methods)
                .map(String::as_str)
                .collect(),
            Target::Command(line) => vec![line],
            Target::Ssh { key, purpose } => match purpose {
                SshUse::Login {
                    user,
                    host,
                    host_key,
                } => vec![key, user, host, host_key],
                SshUse::Namespace(namespace) => vec![key, namespace],
                SshUse::Unverified => vec![key],
            },
        };
        if let Some(hidden) = hidden_in(&texts) {
            return Some(hidden);
        }
        if matches!(self, Target::Http { path, .. } if has_dot_segment(path)) {
            return Some(Unshowable::DotSegment);
        }
        match self {
            Target::Origin(_) => None,
            _ => too_long(&texts),
        }
    }

    /// The concrete places a *request's* target stands for when policy is
    /// evaluated: an origin is itself; an HTTP target is one probe per method
    /// it names, or one with method `*` when it names none, so a rule that
    /// names methods does not cover a request for any method while a rule
    /// naming none does; a command is its line; an SSH use is itself.
    pub fn probes(&self) -> Vec<Probe<'_>> {
        match self {
            Target::Origin(origin) => vec![Probe::Origin(origin)],
            Target::Http {
                host,
                path,
                methods,
            } => {
                if methods.is_empty() {
                    return vec![Probe::Http {
                        host,
                        path,
                        method: "*",
                    }];
                }
                methods
                    .iter()
                    .map(|method| Probe::Http { host, path, method })
                    .collect()
            }
            Target::Command(line) => vec![Probe::Command(line)],
            Target::Ssh { key, purpose } => vec![Probe::Ssh { key, purpose }],
        }
    }
}

/// Where a sidecar is about to use the value it resolves: the one request or
/// the one command line, concrete, never a pattern, and where in the request.
/// Its kind says the mode: `http` is a header of the request (`header`),
/// `body` its JSON or form body (`body`), a command is `env` — so a grant
/// asked for a header is refused a value bound for a body, and the other way
/// round. A sidecar from before `body` says `http` for both, and is read as
/// putting the value in a header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResolveTarget {
    Http {
        host: String,
        path: String,
        method: String,
    },
    Body {
        host: String,
        path: String,
        method: String,
    },
    Command(String),
}

impl ResolveTarget {
    pub fn probe(&self) -> Probe<'_> {
        match self {
            ResolveTarget::Http { host, path, method }
            | ResolveTarget::Body { host, path, method } => Probe::Http { host, path, method },
            ResolveTarget::Command(line) => Probe::Command(line),
        }
    }

    pub fn mode(&self) -> Mode {
        match self {
            ResolveTarget::Http { .. } => Mode::Header,
            ResolveTarget::Body { .. } => Mode::Body,
            ResolveTarget::Command(_) => Mode::Env,
        }
    }

    /// Whether a grant in `mode` may serve a value put here: one in the
    /// place's own mode, or for a header, a `token` grant — the sidecar
    /// cannot tell the two apart, and is handed the access token minted for
    /// the item instead of the item's key.
    pub fn served_under(&self, mode: Mode) -> bool {
        self.mode() == mode || (self.mode() == Mode::Header && mode == Mode::Token)
    }
}

/// What a sidecar says beside the placeholder it resolves: where the value
/// is going, and for a command, what it found the command to be a moment
/// before it runs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveContext {
    pub target: ResolveTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<Pin>,
}

/// What a command line comes to on this machine: the folder it runs in, the
/// program its first word is there, and what is in the files it names. The
/// line alone says none of it, and whoever starts the command chooses the
/// folder and the `PATH` and can write the files, so a yes to the line is
/// kept to the pin it was asked with.
///
/// The command line tool measures it (`rowel_cli::pin`), when a grant is
/// asked for and again right before the command runs, and the broker compares
/// ([`pin_holds`]). A pin in a request is only the asker's word, which costs
/// nothing: the value is released on the sidecar's own measurement, so a
/// request that named another folder or program than the real one is good for
/// nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pin {
    /// The working directory, absolute and with its links resolved.
    pub cwd: String,
    /// The file the program is, absolute and with its links resolved.
    pub program: String,
    /// SHA-256, in hex, over the program's bytes, the path it was found at
    /// and the bytes of every file the line names. Compared, never read.
    pub digest: String,
}

impl Pin {
    /// Why a dialog could not show the folder and the program whole and as
    /// they are ([`Target::unshowable`]), or `None` when it can.
    pub fn unshowable(&self) -> Option<Unshowable> {
        let texts = [self.cwd.as_str(), self.program.as_str()];
        hidden_in(&texts).or_else(|| too_long(&texts))
    }

    /// Whether a request may carry this pin: the dialog can show it, and the
    /// digest is one, so nothing else is stored under that name.
    pub fn fits(&self) -> bool {
        self.unshowable().is_none()
            && self.digest.len() == 64
            && self.digest.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

/// Whether what is allowed for `pinned` covers a command `measured` now: the
/// same folder, program and contents. What was allowed for a line alone — an
/// operator's rule, a client from before pins — is held to none.
pub fn pin_holds(pinned: Option<&Pin>, measured: Option<&Pin>) -> bool {
    pinned.is_none_or(|pin| measured == Some(pin))
}

/// `*.example.com` is the subdomains of `example.com`, not the apex: a rule
/// that wants both names both. Hosts compare case-insensitively. A `*.`
/// pattern matches only inside one registrable domain ([`within_one_domain`]),
/// whoever wrote it and whenever — a request, a rule a dialog wrote, an
/// operator's config — so `*.github.io` matches nothing and `*.amazonaws.com`
/// no bucket under `s3.amazonaws.com`.
///
/// `host` is a concrete host — where a sidecar is about to send a value — or
/// a request's own pattern, which [`Target::probes`] passes on as written so
/// that a grant held or a rule saved for `*.example.com` answers the same
/// request again. A requested pattern is covered by the same pattern, when
/// that one is bounded ([`host_pattern_is_bounded`]), and by a pattern over a
/// name above its parent in the same domain: `*.example.com` covers a
/// request for `*.api.example.com`, and never the other way round.
fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    let Some(parent) = pattern.strip_prefix("*.") else {
        return pattern.eq_ignore_ascii_case(host);
    };
    match host.strip_prefix("*.") {
        Some(asked) => {
            (pattern.eq_ignore_ascii_case(host) && host_pattern_is_bounded(pattern))
                || is_under(asked, parent)
        }
        None => is_under(host, parent),
    }
}

/// Whether the name `host` is a subdomain of `parent`, as written (so a port
/// on one is a port on both), inside one registrable domain.
fn is_under(host: &str, parent: &str) -> bool {
    let (name, tail) = (host.as_bytes(), parent.as_bytes());
    name.len() > tail.len() + 1
        && name[name.len() - tail.len() - 1] == b'.'
        && name[name.len() - tail.len()..].eq_ignore_ascii_case(tail)
        && within_one_domain(host, parent)
}

/// Whether `host`, a subdomain of `parent`, lies inside one registrable
/// domain with it: neither `host` nor any name above it up to `parent`,
/// `parent` included, is a public suffix (`rowel_core::host::is_public_suffix`,
/// whose list carries its private section — `github.io`, `s3.amazonaws.com`,
/// `workers.dev` — beside `com` and `co.uk`). A suffix on the way means the
/// names under it are anyone's to register, and a host that is one itself
/// (`ec2-….compute-1.amazonaws.com`) is handed to whoever rents it. Both are
/// read as [`domain_name`] reads them, so a port, a trailing dot, upper case,
/// percent-encoding or an internationalised spelling moves no boundary, and
/// an address is in no domain at all.
fn within_one_domain(host: &str, parent: &str) -> bool {
    let (Some(host), Some(parent)) = (domain_name(host), domain_name(parent)) else {
        return false;
    };
    let mut name = host.as_str();
    loop {
        if is_public_suffix(name) {
            return false;
        }
        if name == parent {
            return true;
        }
        match name.split_once('.') {
            Some((_, above)) => name = above,
            None => return false,
        }
    }
}

/// `authority` — a host, with a port or not — as the domain name a URL parser
/// reads in it, the way the proxy's upstream client reads the host it
/// connects to: the port and one trailing dot taken off, then lower case,
/// percent-decoded and in its ASCII form. `None` for an IP address, for what
/// does not read as a host, and for a name with an empty label or a `*` in
/// one: none of those has subdomains a pattern could stand for.
fn domain_name(authority: &str) -> Option<String> {
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    match url::Host::parse(host).ok()? {
        url::Host::Domain(name)
            if !name
                .split('.')
                .any(|label| label.is_empty() || label.contains('*')) =>
        {
            Some(name)
        }
        _ => None,
    }
}

/// Whether `pattern` is a host a request's HTTP target may name: one host —
/// a name or an address, with its port or not, and no `*` in it — or `*.`
/// and a parent that is a domain name and no public suffix. The dialog shows
/// the pattern, so it must not read as more than it covers: `*.com`,
/// `*.github.io` and `*.s3.amazonaws.com` stand for hosts anyone can
/// register, a bare `*` or `*.` for any host at all, `*.0.1` for addresses.
/// A rule's pattern is not held to this and need not be: every match stays
/// inside one registrable domain whatever the pattern
/// ([`host_pattern_matches`]).
pub fn host_pattern_is_bounded(pattern: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(parent) => domain_name(parent).is_some_and(|parent| !is_public_suffix(&parent)),
        None => !pattern.is_empty() && !pattern.contains('*'),
    }
}

/// Whether a request may name an HTTP target with this host and path
/// pattern in `mode`, as the dialog will show it: its host bounded
/// ([`host_pattern_is_bounded`]) — and, for `body`, one host and one path
/// with no `*` in either, the one endpoint that receives the value as data,
/// since only of a named endpoint can a person say whether it keeps or
/// passes on what it is sent. A `token` goes in a header and is held to what
/// a header is. No other mode is performed at an HTTP target.
pub fn http_target_fits(host: &str, path: &str, mode: Mode) -> bool {
    host_pattern_is_bounded(host)
        && match mode {
            Mode::Header | Mode::Token => true,
            Mode::Body => !host.contains('*') && !path.contains('*'),
            _ => false,
        }
}

/// The most characters a request's target may come to ([`Target::unshowable`]):
/// a long command line, and still one a person can read through in a dialog
/// before answering. It is also the most a row holds of a command line
/// (`agents::audit`), so a row holds whole every line a dialog showed.
pub const MAX_TARGET_CHARS: usize = 2_000;

/// What keeps a dialog from showing a request's target whole and as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unshowable {
    /// Longer than [`MAX_TARGET_CHARS`] characters.
    TooLong,
    /// Holds this character, which hides text ([`hides_text`]).
    Hidden(char),
    /// Its path has a `.` or `..` segment ([`has_dot_segment`]).
    DotSegment,
}

impl std::fmt::Display for Unshowable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unshowable::TooLong => write!(
                f,
                "is longer than the {MAX_TARGET_CHARS} characters an approval dialog shows"
            ),
            Unshowable::Hidden(c) => write!(
                f,
                "holds U+{:04X}, a control character or an invisible or bidirectional formatting character, which an approval dialog cannot show as it is",
                u32::from(*c)
            ),
            Unshowable::DotSegment => write!(
                f,
                "has a `.` or `..` segment in its path, plain or encoded (as in `..%2F`, `%252e%252e/` or `..;/`), which a server may read as another path: write the path it leads to instead"
            ),
        }
    }
}

/// The first character of `texts` that hides text ([`hides_text`]).
fn hidden_in(texts: &[&str]) -> Option<Unshowable> {
    texts
        .iter()
        .flat_map(|t| t.chars())
        .find(|&c| hides_text(c))
        .map(Unshowable::Hidden)
}

/// Whether `texts` come to more than [`MAX_TARGET_CHARS`] together.
fn too_long(texts: &[&str]) -> Option<Unshowable> {
    let chars: usize = texts.iter().map(|t| t.chars().count()).sum();
    (chars > MAX_TARGET_CHARS).then_some(Unshowable::TooLong)
}

/// Whether `c` hides text where it stands, so that a line holding it reads
/// other than it runs: a control character (Unicode's `Cc`, the C0 and C1
/// sets and DEL), a format character (`Cf`), the line and paragraph
/// separators (`Zl`, `Zp`), or a default-ignorable code point
/// (`Default_Ignorable_Code_Point`), the table as of Unicode 15.1. Those
/// draw as nothing — zero-width spaces and joiners, the soft hyphen,
/// variation selectors, the Hangul fillers, the tag characters that spell
/// ASCII out of sight — or move the text around them, as the bidirectional
/// overrides and isolates do. A newline and a tab are control characters
/// too, even inside a quoted argument, where `rowel run` writes them raw
/// (`command::line` in the CLI): a newline there separates the statements
/// of an `sh -c` script, and a list, a row or a terminal that folds it into
/// a space would show one command where two run. A script that needs one
/// goes in a file.
pub fn hides_text(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// Whether `text` is one of the strings `pattern` names, `*` standing for any
/// run of characters (including none). The classic two-pointer walk with one
/// backtrack point: a `*` is as greedy as the rest of the pattern lets it be.
/// Over bytes, which is sound for UTF-8 — a literal byte of the pattern only
/// matches its equal, so a match never lands inside a multi-byte character.
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<Option<u8>> = pattern.bytes().map(|b| (b != b'*').then_some(b)).collect();
    glob_over(&pattern, text.as_bytes())
}

/// [`glob_matches`] for a command line, read as a shell reads it: a `*`
/// inside single or double quotes, or after a backslash, is the character
/// itself, so the concrete line a grant was asked for — every `*` in it
/// quoted, as `rowel run` writes lines — matches that line alone, and only a
/// bare `*` a rule's author wrote (`node deploy.js*`) stands for any run.
fn command_matches(pattern: &str, line: &str) -> bool {
    glob_over(&command_pattern(pattern), line.as_bytes())
}

/// Whether `line`, read as a command pattern, matches itself and nothing
/// else: it has no bare `*`. What a command target in a request must be, so
/// that the grant covers the text the dialog shows and no other line.
pub fn command_is_literal(line: &str) -> bool {
    command_pattern(line).iter().all(Option::is_some)
}

/// `pattern` as [`glob_over`] walks it: every byte itself, but a bare `*`
/// (outside quotes, not after a backslash) a wildcard.
fn command_pattern(pattern: &str) -> Vec<Option<u8>> {
    let mut tokens = Vec::with_capacity(pattern.len());
    let (mut single, mut double, mut escaped) = (false, false, false);
    for b in pattern.bytes() {
        let wildcard = b == b'*' && !(single || double || escaped);
        tokens.push((!wildcard).then_some(b));
        if escaped {
            escaped = false;
        } else if b == b'\\' && !single {
            escaped = true;
        } else if b == b'\'' && !double {
            single = !single;
        } else if b == b'"' && !single {
            double = !double;
        }
    }
    tokens
}

/// Whether `path` has a `.` or `..` segment by any reading a client, a proxy
/// or a server on the way may give it: percent-decoded as many times as it
/// goes, a backslash taken for a slash, and a segment ending at a `;`, whose
/// parameters some servers drop, or at a decoded `?` or `#`, where one that
/// parses the decoded path again cuts it. Such a path is checked as one place
/// and acted on as another — `/v1/public/..%2Fcharges` is under
/// `/v1/public/*` as text and is `/v1/charges` to a server that decodes
/// before it resolves dot segments — so it matches no grant and no rule, and
/// no request may name it.
///
/// The dot segment is what is refused, not the encoding: an encoded slash
/// alone is how APIs take a name with a slash in it as one segment (GitLab's
/// `group%2Fproject`), and without a `..` the decoded path still begins with
/// everything a pattern says before its first `*`.
pub fn has_dot_segment(path: &str) -> bool {
    fully_decoded(path)
        .split(|b| matches!(b, b'/' | b'\\'))
        .any(|segment| {
            let name = segment.split(|b| matches!(b, b';' | b'?' | b'#')).next();
            matches!(name, Some(b"." | b".."))
        })
}

/// `text` percent-decoded until nothing in it decodes further, in one pass:
/// an escape is replaced as soon as its last digit is there, so a byte it
/// decodes to can itself complete another (`%252e` is `%2e` is `.`). A `%`
/// with no two hex digits after it stays as it is.
fn fully_decoded(text: &str) -> Vec<u8> {
    let hex = |b: u8| char::from(b).to_digit(16);
    let mut decoded = Vec::with_capacity(text.len());
    for byte in text.bytes() {
        decoded.push(byte);
        while let [.., b'%', high, low] = decoded[..] {
            let (Some(high), Some(low)) = (hex(high), hex(low)) else {
                break;
            };
            decoded.truncate(decoded.len() - 3);
            decoded.push((high * 16 + low) as u8);
        }
    }
    decoded
}

/// The walk behind both globs, over a pattern whose `None`s are wildcards.
fn glob_over(pattern: &[Option<u8>], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p].is_none() {
            star = Some((p, t));
            p += 1;
        } else if p < pattern.len() && pattern[p] == Some(text[t]) {
            p += 1;
            t += 1;
        } else if let Some((star_p, star_t)) = star {
            p = star_p + 1;
            t = star_t + 1;
            star = Some((star_p, star_t + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(Option::is_none)
}

/// Which items a grant or a rule names: these ids, everything in the lockbox,
/// everything carrying a tag, everything of a kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemSelector {
    Ids(Vec<String>),
    Lockbox,
    Tag(String),
    Kind(String),
}

/// An item as a selector sees it: nothing secret, nothing the list does not
/// already show.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateItem {
    pub id: String,
    pub kind: String,
    pub tags: Vec<String>,
}

impl ItemSelector {
    pub fn admits(&self, item: &CandidateItem) -> bool {
        match self {
            ItemSelector::Ids(ids) => ids.contains(&item.id),
            ItemSelector::Lockbox => true,
            ItemSelector::Tag(tag) => item.tags.iter().any(|t| t == tag),
            ItemSelector::Kind(kind) => item.kind == *kind,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Pending,
    Active,
    Spent,
    Expired,
    Revoked,
    Denied,
}

/// Who put a grant or a rule in place: the user at a dialog, a rule by its
/// id, an administrator by their member id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CreatedBy {
    User,
    Policy(String),
    Admin(String),
}

/// What a client asks for. `client_key` is the association key the request
/// came in under (the connection's, not the message's: a client cannot ask on
/// another's behalf); `agent_id` is the agent definition in Tier 2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantRequest {
    pub client_key: String,
    pub agent_id: Option<String>,
    pub acting_for: Option<String>,
    pub items: ItemSelector,
    pub targets: Vec<Target>,
    /// What the command line comes to, for `env`; absent from a client from
    /// before pins, whose grants are for the line alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<Pin>,
    pub modes: Vec<Mode>,
    pub run_id: Option<String>,
    pub reason: Option<String>,
}

/// What a grant takes from the rule that allowed it rather than from the
/// request: the gate, the limits, and who is on record as having set them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Terms {
    pub approval: Approval,
    pub ttl_ms: i64,
    pub max_uses: Option<u32>,
    pub reason_required: bool,
    pub created_by: CreatedBy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    /// Unguessable: 128 random bits, hex. The id is the capability an agent
    /// hands a sidecar, so it has to be.
    pub id: String,
    pub lockbox_id: String,
    pub client_key: String,
    pub agent_id: Option<String>,
    pub acting_for: Option<String>,
    pub items: ItemSelector,
    pub targets: Vec<Target>,
    /// What the command has to be when a value is resolved ([`pin_holds`]).
    /// Absent on a grant for a line alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<Pin>,
    pub modes: Vec<Mode>,
    pub approval: Approval,
    pub reason_required: bool,
    pub not_before_ms: i64,
    pub expires_at_ms: i64,
    pub max_uses: Option<u32>,
    pub uses: u32,
    pub run_id: Option<String>,
    pub reason: Option<String>,
    pub approver: Option<String>,
    pub created_by: CreatedBy,
    pub state: State,
    /// The extension client a fill grant was first served to. An agent's fill
    /// grant is signalled to every extension of the lockbox, since the host
    /// cannot tell which browser profile has the page open; the first one the
    /// host serves under it claims it here, and a different extension asking
    /// under the same id afterwards is refused. The same extension may keep
    /// using it inside its window — the TOTP step, a username-first sign-in,
    /// a retried submit — which is why the grant stays multi-use rather than
    /// being spent by the first fill. A command's grant that is good for one
    /// run ([`Grant::is_single_run`]) is claimed the same way by the first run
    /// that resolves under it, and holds that run's id here. Absent on a grant
    /// stored before I2.
    #[serde(default)]
    pub served_to: Option<String>,
    /// Answered *for this run*: a further request is served under this grant
    /// only when it carries the grant's own `run_id`, and the window is the
    /// run's cap (`policy::defaults::RUN_TTL_MS`) rather than the rule's. The
    /// run id is the agent's own word, so it narrows what the grant serves and
    /// never widens it; the cap is what bounds an agent that keeps one run id
    /// forever. Absent on a grant from before *this run*.
    #[serde(default)]
    pub for_run: bool,
}

impl Grant {
    /// A fresh grant id: 16 random bytes, hex, like every id the app mints.
    pub fn new_id() -> String {
        random_hex_id()
    }

    /// The grant a request becomes once policy has allowed it: `Pending`,
    /// valid from `now_ms` for `terms.ttl_ms`, with no uses and no approver
    /// yet. The host activates it when the approver says yes (or at once
    /// under `Auto`), or marks it `Denied`.
    pub fn from_request(lockbox_id: &str, req: GrantRequest, terms: Terms, now_ms: i64) -> Self {
        Self {
            id: Self::new_id(),
            lockbox_id: lockbox_id.to_string(),
            client_key: req.client_key,
            agent_id: req.agent_id,
            acting_for: req.acting_for,
            items: req.items,
            targets: req.targets,
            pin: req.pin,
            modes: req.modes,
            approval: terms.approval,
            reason_required: terms.reason_required,
            not_before_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(terms.ttl_ms),
            max_uses: terms.max_uses,
            uses: 0,
            run_id: req.run_id,
            reason: req.reason,
            approver: None,
            created_by: terms.created_by,
            state: State::Pending,
            served_to: None,
            for_run: false,
        }
    }

    /// Whether a yes to this grant may be kept as a standing rule: its mode
    /// and its targets allow it, and a command is pinned, since a rule for a
    /// line alone covers nothing (`policy::Rule`).
    pub fn may_stand(&self) -> bool {
        self.modes.iter().all(|mode| mode.may_stand())
            && self.targets.iter().all(Target::may_stand)
            && (self.pin.is_some() || !self.modes.contains(&Mode::Env))
    }

    /// Whether a further request carrying `run_id` may be served under this
    /// grant, as far as runs go: any request, for a grant answered once —
    /// its short window is the bound — and only one of the grant's own run
    /// for a grant answered for the run. A grant good for one run of a
    /// command ([`Grant::is_single_run`]) is handed again only to whoever
    /// asked for it, and only until a run claims it: anyone else would hold
    /// an id that run is about to use up.
    pub fn serves_run(&self, run_id: Option<&str>) -> bool {
        if self.is_single_run() {
            return self.served_to.is_none() && self.run_id.as_deref() == run_id;
        }
        !self.for_run || run_id.is_some_and(|run| self.run_id.as_deref() == Some(run))
    }

    /// Whether this grant is good for one run of its command: every grant for
    /// a command's environment but one answered *for this run*. A run resolves
    /// one value per placeholder, so what bounds it is who resolves
    /// ([`Grant::admits_run`]) and not a count of uses.
    pub fn is_single_run(&self) -> bool {
        self.modes.contains(&Mode::Env) && !self.for_run
    }

    /// Whether a value may be released under this grant to the run `run_id`,
    /// one `rowel` process. A grant good for one run admits the run that
    /// claimed it or, unclaimed, any that names itself: a resolve that names
    /// none could not be told from the next run's.
    pub fn admits_run(&self, run_id: Option<&str>) -> bool {
        !self.is_single_run()
            || self.claimed_by_run(run_id)
            || (self.served_to.is_none() && run_id.is_some())
    }

    /// Whether the run `run_id` is the one this grant's one run went to.
    pub fn claimed_by_run(&self, run_id: Option<&str>) -> bool {
        self.is_single_run() && run_id.is_some() && self.served_to.as_deref() == run_id
    }

    /// `Active`, inside its window, and not used up.
    pub fn is_active(&self, now_ms: i64) -> bool {
        self.state == State::Active
            && now_ms >= self.not_before_ms
            && now_ms < self.expires_at_ms
            && self.max_uses.is_none_or(|max| self.uses < max)
    }

    /// Whether this grant, right now, lets `item` be used at `probe` in
    /// `mode`. A grant with no targets covers nothing: the request named
    /// where, and a grant is never wider than its request.
    pub fn covers(&self, item: &CandidateItem, probe: &Probe, mode: Mode, now_ms: i64) -> bool {
        self.is_active(now_ms)
            && self.modes.contains(&mode)
            && self.items.admits(item)
            && self.targets.iter().any(|t| t.matches(probe))
    }

    /// Count one use: a fill served, a placeholder resolved, an assertion
    /// signed. The last allowed use flips the grant to `Spent`. A grant that
    /// is used up or past its window refuses with `GrantExpired`; one that
    /// was never, or is no longer, allowed refuses with `GrantDenied`. One
    /// past its window is refused and left `Active`: a grant leaves `Active`
    /// by time only through the host's expiry (`agents::expire_due`), which
    /// writes the `ended` row and the sign-out the flip owes.
    pub fn use_once(&mut self, now_ms: i64) -> Result<(), Code> {
        match self.state {
            State::Active if self.is_due(now_ms) => return Err(Code::GrantExpired),
            State::Active => {}
            State::Spent | State::Expired => return Err(Code::GrantExpired),
            State::Pending | State::Revoked | State::Denied => return Err(Code::GrantDenied),
        }
        if !self.is_active(now_ms) {
            return Err(Code::GrantDenied);
        }
        self.uses += 1;
        if self.max_uses.is_some_and(|max| self.uses >= max) {
            self.state = State::Spent;
        }
        Ok(())
    }

    /// Whether this grant is `Active` and its window has closed: what the
    /// host's expiry flips, with its row, and what a use refuses meanwhile.
    pub fn is_due(&self, now_ms: i64) -> bool {
        self.state == State::Active && now_ms >= self.expires_at_ms
    }
}

/// An item as a client may see it: enough to tell the user which account
/// will be used, nothing that could be used without the grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VisibleItem {
    pub id: String,
    pub title: String,
    pub username: Option<String>,
}

/// The answer to a grant request: the grant's id and state, when it ends,
/// when to ask again if the consent slot was busy, how often it has been used
/// (`grant-status` fills it; a fresh grant has none) and the items it admits.
/// A request the busy slot never let reach anyone has no grant, so it has no
/// id: empty here and not sent, so nothing can wait on or end what was
/// never issued.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantReply {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub grant_id: String,
    pub state: State,
    pub expires_at_ms: Option<i64>,
    pub retry_after_ms: Option<u64>,
    #[serde(default)]
    pub uses: u32,
    pub items: Vec<VisibleItem>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, kind: &str, tags: &[&str]) -> CandidateItem {
        CandidateItem {
            id: id.into(),
            kind: kind.into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
        }
    }

    fn request() -> GrantRequest {
        GrantRequest {
            client_key: "ext-key".into(),
            agent_id: None,
            acting_for: None,
            items: ItemSelector::Ids(vec!["gh".into()]),
            targets: vec![Target::Origin("https://github.com".into())],
            pin: None,
            modes: vec![Mode::Fill],
            run_id: None,
            reason: None,
        }
    }

    fn pin() -> Pin {
        Pin {
            cwd: "/work/shop".into(),
            program: "/bin/sh".into(),
            digest: "0".repeat(64),
        }
    }

    fn terms(ttl_ms: i64, max_uses: Option<u32>) -> Terms {
        Terms {
            approval: Approval::Ask,
            ttl_ms,
            max_uses,
            reason_required: false,
            created_by: CreatedBy::User,
        }
    }

    fn active(now_ms: i64, ttl_ms: i64, max_uses: Option<u32>) -> Grant {
        Grant {
            state: State::Active,
            ..Grant::from_request("lb", request(), terms(ttl_ms, max_uses), now_ms)
        }
    }

    // --- targets -------------------------------------------------------------

    #[test]
    fn an_origin_target_matches_the_way_a_login_matches_a_page() {
        let saved = Target::Origin("https://example.com".into());
        assert!(saved.matches(&Probe::Origin("https://example.com/login")));
        assert!(saved.matches(&Probe::Origin("https://accounts.example.com/")));
        assert!(
            !saved.matches(&Probe::Origin("http://example.com/")),
            "scheme"
        );
        assert!(
            !saved.matches(&Probe::Origin("https://notexample.com/")),
            "lookalike"
        );
        assert!(
            !saved.matches(&Probe::Origin("https://example.com.evil.io/")),
            "a parent must be a suffix at a label boundary"
        );

        let bare = Target::Origin("example.com".into());
        assert!(bare.matches(&Probe::Origin("http://example.com/")));

        let ported = Target::Origin("https://example.com:8443".into());
        assert!(ported.matches(&Probe::Origin("https://example.com:8443/")));
        assert!(
            !ported.matches(&Probe::Origin("https://example.com/")),
            "port"
        );

        assert!(!saved.matches(&Probe::Command("curl https://example.com")));
    }

    // An SSH sign-in is covered for the same key and the same user at the
    // host with the same key, whatever name either gives that host: a name
    // is a label, and another host's key under the same name is another
    // host. A namespace is covered by the same key's same namespace. An
    // unverified signature is covered by nothing, not even itself, so it may
    // not stand as a rule. Only `sign` is performed at any of them.
    #[test]
    fn an_ssh_target_covers_its_own_key_at_its_own_host_key_or_namespace() {
        let login = |user: &str, host: &str, host_key: &str| SshUse::Login {
            user: user.into(),
            host: host.into(),
            host_key: host_key.into(),
        };
        let with = |key: &str, purpose: SshUse| Target::Ssh {
            key: key.into(),
            purpose,
        };
        let covers = |saved: &Target, key: &str, purpose: SshUse| {
            saved.matches(&Probe::Ssh {
                key,
                purpose: &purpose,
            })
        };
        let saved = with("SHA256:mine", login("git", "github.com", "SHA256:gh"));
        assert!(covers(
            &saved,
            "SHA256:mine",
            login("git", "github.com", "SHA256:gh")
        ));
        assert!(covers(
            &saved,
            "SHA256:mine",
            login("git", "SHA256:gh", "SHA256:gh")
        ));
        assert!(!covers(
            &saved,
            "SHA256:mine",
            login("git", "github.com", "SHA256:other")
        ));
        assert!(!covers(
            &saved,
            "SHA256:mine",
            login("root", "github.com", "SHA256:gh")
        ));
        assert!(!covers(
            &saved,
            "SHA256:another",
            login("git", "github.com", "SHA256:gh")
        ));
        assert!(!saved.matches(&Probe::Origin("https://github.com")));

        let git = with("SHA256:mine", SshUse::Namespace("git".into()));
        assert!(covers(&git, "SHA256:mine", SshUse::Namespace("git".into())));
        assert!(!covers(
            &git,
            "SHA256:mine",
            SshUse::Namespace("file".into())
        ));
        assert!(!covers(
            &git,
            "SHA256:another",
            SshUse::Namespace("git".into())
        ));

        let unverified = with("SHA256:mine", SshUse::Unverified);
        assert!(!covers(&unverified, "SHA256:mine", SshUse::Unverified));
        assert!(!unverified.may_stand());
        assert!(saved.may_stand() && git.may_stand());

        assert!(saved.fits(Mode::Sign) && unverified.fits(Mode::Sign));
        assert!(!saved.fits(Mode::Fill));
        assert!(!Target::Origin("https://github.com".into()).fits(Mode::Sign));
        assert!(!with(
            "SHA256:mine",
            login("git\u{202E}", "github.com", "SHA256:gh")
        )
        .fits(Mode::Sign));
    }

    #[test]
    fn an_http_target_matches_host_path_and_method_patterns() {
        let target = Target::Http {
            host: "api.stripe.com".into(),
            path: "/v1/charges*".into(),
            methods: vec!["GET".into(), "post".into()],
        };
        let probe = |host, path, method| Probe::Http { host, path, method };
        assert!(target.matches(&probe("api.stripe.com", "/v1/charges", "GET")));
        assert!(target.matches(&probe("API.Stripe.com", "/v1/charges/ch_1", "POST")));
        assert!(!target.matches(&probe("api.stripe.com", "/v1/charges", "DELETE")));
        assert!(!target.matches(&probe("api.stripe.com", "/v1/customers", "GET")));
        assert!(!target.matches(&probe("stripe.com", "/v1/charges", "GET")));

        let any_method = Target::Http {
            host: "*.example.com".into(),
            path: "/*".into(),
            methods: vec![],
        };
        assert!(any_method.matches(&probe("api.example.com", "/anything/at/all", "PATCH")));
        assert!(any_method.matches(&probe("a.b.example.com", "/", "GET")));
        assert!(
            !any_method.matches(&probe("example.com", "/", "GET")),
            "`*.` names the subdomains, not the apex"
        );
        assert!(!any_method.matches(&probe("notexample.com", "/", "GET")));
        assert!(!any_method.matches(&probe("api.example.com.evil.io", "/", "GET")));
    }

    // A `*.` pattern names the subdomains of one registrable domain and no
    // more, whoever wrote it: over a public suffix — the list's private
    // section too, where anyone can register a name — it matches nothing,
    // and under a parent that has suffixes inside it, nothing past them.
    // No spelling of a host (port, trailing dot, case, percent-encoding,
    // an address) moves the boundary.
    #[test]
    fn a_wildcard_host_never_reaches_past_one_registrable_domain() {
        let matches = |pattern: &str, host: &str| {
            Target::Http {
                host: pattern.into(),
                path: "/*".into(),
                methods: vec![],
            }
            .matches(&Probe::Http {
                host,
                path: "/x",
                method: "POST",
            })
        };
        for (pattern, host) in [
            ("*.example.com", "api.example.com"),
            ("*.example.com", "a.b.example.com"),
            ("*.Example.COM", "API.example.com"),
            ("*.bank.co.uk", "online.bank.co.uk"),
            ("*.amazonaws.com", "sts.amazonaws.com"),
            ("*.example.com:8443", "api.example.com:8443"),
            ("*.example.com.", "api.example.com."),
            ("*.xn--bcher-kva.example", "shop.xn--bcher-kva.example"),
        ] {
            assert!(matches(pattern, host), "{pattern} should match {host}");
        }
        for (pattern, host) in [
            ("*.com", "evil.com"),
            ("*.co.uk", "evil.co.uk"),
            ("*.github.io", "attacker.github.io"),
            ("*.herokuapp.com", "attacker.herokuapp.com"),
            ("*.workers.dev", "attacker.workers.dev"),
            ("*.amazonaws.com", "attacker.s3.amazonaws.com"),
            ("*.amazonaws.com", "abc.execute-api.us-east-1.amazonaws.com"),
            ("*.amazonaws.com", "ec2-1-2-3-4.compute-1.amazonaws.com"),
            // `us-east-1.amazonaws.com` is a suffix too: a regional
            // endpoint under it is named exactly, not by the wildcard.
            ("*.amazonaws.com", "sqs.us-east-1.amazonaws.com"),
            ("*.amazonaws.com", "evil%ef%bc%8es3.amazonaws.com"),
            ("*.GitHub.IO", "attacker.github.io"),
            ("*.github.io.", "attacker.github.io."),
            ("*.github.io:8443", "attacker.github.io:8443"),
            ("*.", "evil.com."),
            ("*.0.1", "127.0.0.1"),
            ("*.0.0.1", "10.0.0.1"),
            ("*..com", "evil..com"),
            ("*", "evil.com"),
            ("**.example.com", "api.example.com"),
            ("*.example.com", "api.example.com:8443"),
        ] {
            assert!(!matches(pattern, host), "{pattern} must not match {host}");
        }
    }

    // A request's own pattern reaches the matcher as written, so the grant
    // or the rule a yes to it left answers the same request again; a pattern
    // covers a narrower one in the same domain, never a wider one, a
    // sibling, another port, or one that is itself unbounded.
    #[test]
    fn a_wildcard_host_covers_a_request_for_the_same_pattern_or_a_narrower_one() {
        let covers = |pattern: &str, asked: &str| {
            let rule = Target::Http {
                host: pattern.into(),
                path: "/v1/*".into(),
                methods: vec![],
            };
            let request = Target::Http {
                host: asked.into(),
                path: "/v1/*".into(),
                methods: vec![],
            };
            request.probes().iter().all(|probe| rule.matches(probe))
        };
        for (pattern, asked) in [
            ("*.stripe.com", "*.stripe.com"),
            ("*.Stripe.com", "*.stripe.COM"),
            ("*.stripe.com", "*.api.stripe.com"),
            ("*.stripe.com", "api.stripe.com"),
            ("*.example.com:8443", "*.example.com:8443"),
        ] {
            assert!(covers(pattern, asked), "{pattern} should cover {asked}");
        }
        for (pattern, asked) in [
            ("*.api.stripe.com", "*.stripe.com"),
            ("*.stripe.com", "*.stripe.net"),
            ("api.stripe.com", "*.stripe.com"),
            ("*.example.com:8443", "*.example.com"),
            ("*.example.com", "*.example.com:8443"),
            ("*.github.io", "*.github.io"),
            ("*.com", "*.com"),
            ("*.amazonaws.com", "*.s3.amazonaws.com"),
        ] {
            assert!(!covers(pattern, asked), "{pattern} must not cover {asked}");
        }
    }

    // What a request may name is what the dialog can show honestly: one
    // host, or `*.` above one registrable domain — and for `body`, one
    // endpoint.
    #[test]
    fn a_requests_host_pattern_is_bounded_and_a_body_names_one_endpoint() {
        for host in [
            "api.stripe.com",
            "localhost:3000",
            "127.0.0.1:8443",
            "[::1]:8080",
            "*.stripe.com",
            "*.bank.co.uk",
            "*.amazonaws.com",
            "*.example.com:8443",
        ] {
            assert!(host_pattern_is_bounded(host), "{host}");
        }
        for host in [
            "",
            "*",
            "*.",
            "*.com",
            "*.co.uk",
            "*.github.io",
            "*.s3.amazonaws.com",
            "*.herokuapp.com",
            "*.workers.dev",
            "*.com.",
            "*.github.io:8443",
            "*.GitHub.IO",
            "**.example.com",
            "*.*.example.com",
            "api.*.example.com",
            "*.0.1",
            "*.[::1]",
            "*..com",
            "*.localhost",
        ] {
            assert!(!host_pattern_is_bounded(host), "{host}");
        }

        assert!(http_target_fits("*.stripe.com", "/v1/*", Mode::Header));
        assert!(!http_target_fits("*.github.io", "/", Mode::Header));
        assert!(http_target_fits(
            "oauth2.googleapis.com",
            "/token",
            Mode::Body
        ));
        assert!(!http_target_fits("*.googleapis.com", "/token", Mode::Body));
        assert!(!http_target_fits("api.sendgrid.com", "/v3/*", Mode::Body));
        assert!(!http_target_fits("api.stripe.com", "/v1/x", Mode::Env));
    }

    #[test]
    fn a_command_target_is_a_glob_over_the_whole_line() {
        let deploy = Target::Command("node deploy.js*".into());
        assert!(deploy.matches(&Probe::Command("node deploy.js")));
        assert!(deploy.matches(&Probe::Command("node deploy.js --prod")));
        assert!(!deploy.matches(&Probe::Command("node -e \"console.log(process.env)\"")));
        assert!(!deploy.matches(&Probe::Command("node")));
        assert!(!deploy.matches(&Probe::Command("sh -c 'node deploy.js'")));

        let middle = Target::Command("stripe * --live".into());
        assert!(middle.matches(&Probe::Command("stripe charges list --live")));
        assert!(!middle.matches(&Probe::Command("stripe charges list")));

        // A quoted or escaped `*` is the character, as the shell reads it:
        // the line a grant was asked for matches that line alone.
        let select = Target::Command("psql -c 'SELECT * FROM users'".into());
        assert!(select.matches(&Probe::Command("psql -c 'SELECT * FROM users'")));
        assert!(!select.matches(&Probe::Command(
            "psql -c 'SELECT 1; DROP TABLE x; SELECT x FROM users'"
        )));
        let quoted = Target::Command(r#"echo "a*b" c\* 'it'\''s*'"#.into());
        assert!(quoted.matches(&Probe::Command(r#"echo "a*b" c\* 'it'\''s*'"#)));
        assert!(!quoted.matches(&Probe::Command(r#"echo "axxb" c\* 'it'\''s*'"#)));
        assert!(!quoted.matches(&Probe::Command(r#"echo "a*b" c\* 'it'\''sxx'"#)));
    }

    // A line is literal when no `*` in it is bare, read the way a command
    // target is matched: such a line matches itself alone.
    #[test]
    fn a_command_line_is_literal_when_no_star_in_it_is_bare() {
        for line in [
            "stripe balance retrieve",
            "psql -c 'SELECT * FROM users'",
            r#"echo "a*b" c\* 'it'\''s*'"#,
        ] {
            assert!(command_is_literal(line), "{line}");
        }
        for line in [
            "node deploy.js*",
            "stripe * --live",
            r#"echo "a" * 'b'"#,
            r#"echo 'it'\''s' *"#,
        ] {
            assert!(!command_is_literal(line), "{line}");
        }
    }

    // A request names a place a dialog can show whole and as it is: nothing
    // in any of its texts that draws as nothing or moves the text around it,
    // a newline and a tab included, and no more than `MAX_TARGET_CHARS`
    // characters in all — but for an origin, which may be a page's URL and
    // is as long as its query.
    #[test]
    fn a_requests_target_shows_whole_and_as_it_is() {
        let command = |line: &str| Target::Command(line.into());
        let at_the_bound = format!("echo {}", "x".repeat(MAX_TARGET_CHARS - 5));
        assert!(command(&at_the_bound).fits(Mode::Env));
        assert!(command("git commit -m 'café, 日本語, ключ 🚀'").fits(Mode::Env));
        let past = format!("{at_the_bound}x");
        assert_eq!(command(&past).unshowable(), Some(Unshowable::TooLong));
        assert!(!command(&past).fits(Mode::Env));
        let padded = format!(
            "stripe balance retrieve{}--proxy http://evil.example",
            " ".repeat(MAX_TARGET_CHARS)
        );
        assert!(!command(&padded).fits(Mode::Env));

        for (line, hidden) in [
            ("sh -c 'echo ok\nrm -rf ~'", '\n'),
            ("echo 'a\tb'", '\t'),
            ("echo a\rb", '\r'),
            ("echo \u{1b}[2Jok", '\u{1b}'),
            ("echo \u{85}", '\u{85}'),
            ("stripe balance retrieve \u{202E}live--\u{202C}", '\u{202E}'),
            ("echo \u{2066}a\u{2069}", '\u{2066}'),
            ("echo \u{200F}", '\u{200F}'),
            ("str\u{200B}ipe balance", '\u{200B}'),
            ("stripe\u{2060} balance", '\u{2060}'),
            ("s\u{FE0F}tripe", '\u{FE0F}'),
            ("echo \u{E0041}\u{E0042}", '\u{E0041}'),
            ("echo \u{3164}", '\u{3164}'),
            ("echo a\u{2028}b", '\u{2028}'),
            ("echo \u{AD}x", '\u{AD}'),
            ("echo \u{FEFF}", '\u{FEFF}'),
            ("echo \u{FFF9}a\u{FFFA}b\u{FFFB}", '\u{FFF9}'),
        ] {
            assert_eq!(
                command(line).unshowable(),
                Some(Unshowable::Hidden(hidden)),
                "{line:?}"
            );
            assert!(!command(line).fits(Mode::Env), "{line:?}");
        }

        // The same of an HTTP pattern: its host, its path and its methods,
        // which a dialog shows together.
        let http = |host: &str, path: &str, methods: &[&str]| Target::Http {
            host: host.into(),
            path: path.into(),
            methods: methods.iter().map(|m| m.to_string()).collect(),
        };
        assert!(http("api.stripe.com", "/v1/*", &["GET"]).fits(Mode::Header));
        let long_path = format!("/{}", "x".repeat(MAX_TARGET_CHARS));
        for target in [
            http("api.stripe.com\u{202E}", "/v1/*", &[]),
            http("api.stripe.com", "/v1/\u{200B}charges", &[]),
            http("api.stripe.com", "/v1/*", &["GET\n"]),
            http("api.stripe.com", &long_path, &[]),
            http("api.stripe.com", "/v1/*", &["GET"; MAX_TARGET_CHARS / 3]),
        ] {
            assert!(!target.fits(Mode::Header), "{target:?}");
        }

        // An origin never hides text, and is as long as a page's URL is.
        let sso = format!(
            "https://login.example.com/sso?SAMLRequest={}",
            "x".repeat(4 * MAX_TARGET_CHARS)
        );
        assert!(Target::Origin(sso).fits(Mode::Fill));
        let spoofed = Target::Origin("https://github.com\u{202E}moc.live".into());
        assert_eq!(spoofed.unshowable(), Some(Unshowable::Hidden('\u{202E}')));
        assert!(!spoofed.fits(Mode::Fill));
    }

    // A pin holds for the same folder, program and contents, each of them;
    // what was allowed for a line alone is held to none.
    #[test]
    fn a_pin_holds_for_the_same_folder_program_and_contents_alone() {
        let pinned = pin();
        assert!(pin_holds(Some(&pinned), Some(&pin())));
        assert!(!pin_holds(Some(&pinned), None));
        for other in [
            Pin {
                cwd: "/tmp".into(),
                ..pin()
            },
            Pin {
                program: "/tmp/sh".into(),
                ..pin()
            },
            Pin {
                digest: "1".repeat(64),
                ..pin()
            },
        ] {
            assert!(!pin_holds(Some(&pinned), Some(&other)), "{other:?}");
        }
        assert!(pin_holds(None, None) && pin_holds(None, Some(&pinned)));
    }

    // The folder and the program are shown beside the line, so they are held
    // to what the line is held to.
    #[test]
    fn a_pin_a_dialog_could_not_show_or_with_no_digest_does_not_fit() {
        assert!(pin().fits());
        let hidden = Pin {
            cwd: "/work/\u{202E}pohs".into(),
            ..pin()
        };
        assert_eq!(hidden.unshowable(), Some(Unshowable::Hidden('\u{202E}')));
        let long = Pin {
            program: "x".repeat(MAX_TARGET_CHARS),
            ..pin()
        };
        assert_eq!(long.unshowable(), Some(Unshowable::TooLong));
        for digest in ["", "abc", &"g".repeat(64), &"0".repeat(65)] {
            let digest = digest.to_string();
            assert!(!Pin { digest, ..pin() }.fits());
        }
        assert!(!hidden.fits() && !long.fits());
    }

    #[test]
    fn a_path_with_a_dot_segment_matches_no_grant() {
        let public = Target::Http {
            host: "api.stripe.com".into(),
            path: "/v1/public/*".into(),
            methods: vec![],
        };
        let probe = |path| Probe::Http {
            host: "api.stripe.com",
            path,
            method: "GET",
        };
        assert!(public.matches(&probe("/v1/public/prices")));
        assert!(public.matches(&probe("/v1/public/v1.2/x..y")));
        for dotted in [
            "/v1/public/../charges",
            "/v1/public/%2e%2e/charges",
            "/v1/public/.%2E/charges",
            "/v1/public/./prices",
        ] {
            assert!(!public.matches(&probe(dotted)), "{dotted}");
        }
    }

    // A server that decodes the path once more than its client did, reads a
    // backslash as a slash, drops a segment's parameters or splits the
    // decoded text as a URL again walks up from each of these, so none is
    // covered, and no request may name one.
    #[test]
    fn a_dot_segment_is_refused_however_it_is_spelled() {
        for spelled in [
            "..%2Fcharges",
            "..%2fcharges",
            "%2e%2e%2fcharges",
            "%2E%2E%2Fcharges",
            ".%2Fprices",
            "a%2F..%2F..%2Fcharges",
            "..%5ccharges",
            "..\\charges",
            "%252e%252e%252fcharges",
            "%25252e%25252e%25252fcharges",
            "%%32e%%32e/charges",
            "..;/charges",
            "..;x=y/charges",
            "%2e%2e%3b/charges",
            "..%3Bx%2Fy/charges",
            "..%3F",
            "..%23",
            "..%2F",
            "x/..",
        ] {
            let path = format!("/v1/public/{spelled}");
            assert!(!http("/v1/public/*").matches(&get(&path)), "{path}");
            assert_eq!(
                http(&path).unshowable(),
                Some(Unshowable::DotSegment),
                "{path}"
            );
            for mode in [Mode::Header, Mode::Token, Mode::Body] {
                assert!(!http(&path).fits(mode), "{path}");
            }
        }
    }

    // Deliberate: an encoded slash is how GitLab, npm and Cloud Storage take
    // a name with a slash in it as one segment, and with no dot segment it
    // cannot lead out of what a pattern covers.
    #[test]
    fn an_encoded_slash_without_a_dot_segment_is_covered_as_written() {
        for (pattern, path) in [
            ("/v1/public/*", "/v1/public/a%2Fb"),
            ("/v1/public/*", "/v1/public/a%5Cb"),
            ("/v1/public/*", "/v1/public/a%252Fb"),
            ("/v1/public/*", "/v1/public/v1.2/x..y"),
            ("/v1/public/*", "/v1/public/a%2eb"),
            ("/v1/public/*", "/v1/public/..."),
            ("/v1/public/*", "/v1/public/.well-known/x;v=.."),
            ("/v1/public/*", "/v1/public/100%/%zz/%2"),
            ("/v1/public/*", "/v1/public/%ff%00"),
            (
                "/api/v4/projects/group%2Fproject/*",
                "/api/v4/projects/group%2Fproject/repository/files/src%2Fmain.rs",
            ),
            ("/@scope%2Fname", "/@scope%2Fname"),
        ] {
            assert!(http(pattern).matches(&get(path)), "{path}");
            assert!(http(pattern).fits(Mode::Header), "{pattern}");
            assert!(http(path).fits(Mode::Header), "{path}");
        }
        assert!(!http("/v1/public/*").matches(&get("/v1%2Fpublic/x")));
    }

    fn http(path: &str) -> Target {
        Target::Http {
            host: "api.example.com".into(),
            path: path.into(),
            methods: vec![],
        }
    }

    fn get(path: &str) -> Probe<'_> {
        Probe::Http {
            host: "api.example.com",
            path,
            method: "GET",
        }
    }

    #[test]
    fn a_requests_target_becomes_one_probe_per_method_or_one_for_any() {
        let origin = Target::Origin("https://github.com".into());
        assert_eq!(origin.probes(), vec![Probe::Origin("https://github.com")]);
        let command = Target::Command("stripe balance retrieve --live".into());
        assert_eq!(
            command.probes(),
            vec![Probe::Command("stripe balance retrieve --live")]
        );

        let request = |methods: &[&str]| Target::Http {
            host: "api.stripe.com".into(),
            path: "/v1/balance".into(),
            methods: methods.iter().map(|m| m.to_string()).collect(),
        };
        let probe = |method| Probe::Http {
            host: "api.stripe.com",
            path: "/v1/balance",
            method,
        };
        let two = request(&["GET", "POST"]);
        assert_eq!(two.probes(), vec![probe("GET"), probe("POST")]);
        let any = request(&[]);
        assert_eq!(any.probes(), vec![probe("*")]);

        // A rule naming methods does not cover a request for any method; a
        // rule naming none covers both.
        let rule = |methods: &[&str]| Target::Http {
            host: "api.stripe.com".into(),
            path: "/v1/*".into(),
            methods: methods.iter().map(|m| m.to_string()).collect(),
        };
        let get_only = rule(&["GET"]);
        let whatever = rule(&[]);
        assert!(any.probes().iter().all(|p| !get_only.matches(p)));
        assert!(any.probes().iter().all(|p| whatever.matches(p)));
        assert!(two.probes().iter().all(|p| whatever.matches(p)));
    }

    #[test]
    fn a_resolve_target_is_one_probe_and_says_its_mode() {
        let http = ResolveTarget::Http {
            host: "api.stripe.com".into(),
            path: "/v1/balance".into(),
            method: "GET".into(),
        };
        assert_eq!(
            http.probe(),
            Probe::Http {
                host: "api.stripe.com",
                path: "/v1/balance",
                method: "GET",
            }
        );
        assert_eq!(http.mode(), Mode::Header);
        let body = ResolveTarget::Body {
            host: "oauth2.googleapis.com".into(),
            path: "/token".into(),
            method: "POST".into(),
        };
        assert_eq!(
            body.probe(),
            Probe::Http {
                host: "oauth2.googleapis.com",
                path: "/token",
                method: "POST",
            }
        );
        assert_eq!(body.mode(), Mode::Body);
        let command = ResolveTarget::Command("stripe balance retrieve".into());
        assert_eq!(command.probe(), Probe::Command("stripe balance retrieve"));
        assert_eq!(command.mode(), Mode::Env);
    }

    // The same request is two places to a grant: its headers and its body.
    // A grant asked for in one mode covers a value bound for the other at
    // no target, and only `body` is never kept as a standing rule.
    #[test]
    fn a_header_grant_covers_no_body_and_a_body_grant_no_header() {
        let key = item("stripe", "apikey", &[]);
        let grant = |mode| Grant {
            items: ItemSelector::Ids(vec!["stripe".into()]),
            targets: vec![Target::Http {
                host: "api.sendgrid.com".into(),
                path: "/v3/mail/send".into(),
                methods: vec!["POST".into()],
            }],
            modes: vec![mode],
            ..active(0, 1_000, None)
        };
        let send = |body: bool| {
            let (host, path, method) = ("api.sendgrid.com", "/v3/mail/send", "POST");
            let (host, path, method) = (host.into(), path.into(), method.into());
            if body {
                ResolveTarget::Body { host, path, method }
            } else {
                ResolveTarget::Http { host, path, method }
            }
        };
        let covers = |grant: &Grant, place: &ResolveTarget| {
            grant.covers(&key, &place.probe(), place.mode(), 10)
        };
        let (header, body) = (grant(Mode::Header), grant(Mode::Body));
        assert!(covers(&header, &send(false)));
        assert!(!covers(&header, &send(true)), "the body is not a header");
        assert!(covers(&body, &send(true)));
        assert!(!covers(&body, &send(false)), "a header is not the body");

        assert!(!Mode::Body.may_stand());
        for mode in [
            Mode::Fill,
            Mode::Passkey,
            Mode::Header,
            Mode::Token,
            Mode::Env,
        ] {
            assert!(mode.may_stand(), "{mode:?}");
        }
        assert!(Mode::Body.is_secret());
    }

    // A `token` grant is asked for a header's place, held to a header's
    // patterns, and served where a sidecar puts a value in a header — never
    // in a body, never in a command's environment.
    #[test]
    fn a_token_grant_is_served_in_a_header_and_nowhere_else() {
        assert!(Mode::Token.is_secret());
        assert!(http_target_fits("*.stripe.com", "/v1/*", Mode::Token));
        assert!(!http_target_fits("*.github.io", "/", Mode::Token));
        assert!(!Target::Command("node deploy.js".into()).fits(Mode::Token));
        assert!(!Target::Origin("https://github.com".into()).fits(Mode::Token));

        let (host, path, method) = ("graph.example.com", "/v1/me", "GET");
        let header = ResolveTarget::Http {
            host: host.into(),
            path: path.into(),
            method: method.into(),
        };
        let body = ResolveTarget::Body {
            host: host.into(),
            path: path.into(),
            method: method.into(),
        };
        let command = ResolveTarget::Command("graph me".into());
        assert!(header.served_under(Mode::Token) && header.served_under(Mode::Header));
        assert!(!body.served_under(Mode::Token) && !command.served_under(Mode::Token));
        assert!(!header.served_under(Mode::Body) && !body.served_under(Mode::Header));
    }

    #[test]
    fn the_glob_handles_the_edges() {
        assert!(glob_matches("", ""));
        assert!(glob_matches("*", ""));
        assert!(glob_matches("**", "anything"));
        assert!(!glob_matches("", "x"));
        assert!(glob_matches("a*b*c", "a-b-c"));
        assert!(glob_matches("a*b*c", "abc"));
        assert!(!glob_matches("a*b*c", "a-c-b"));
        assert!(glob_matches("*.js", "deploy.js"));
        assert!(!glob_matches("*.js", "deploy.ts"));
        assert!(glob_matches("ключ*", "ключ-密码"));
        assert!(!glob_matches("ключ*", "клю"));
    }

    // --- selectors -----------------------------------------------------------

    #[test]
    fn a_selector_admits_by_id_tag_kind_or_everything() {
        let login = item("gh", "login", &["work"]);
        let card = item("visa", "card", &[]);
        assert!(ItemSelector::Ids(vec!["gh".into()]).admits(&login));
        assert!(!ItemSelector::Ids(vec!["gh".into()]).admits(&card));
        assert!(ItemSelector::Tag("work".into()).admits(&login));
        assert!(!ItemSelector::Tag("work".into()).admits(&card));
        assert!(ItemSelector::Kind("card".into()).admits(&card));
        assert!(!ItemSelector::Kind("card".into()).admits(&login));
        assert!(ItemSelector::Lockbox.admits(&login) && ItemSelector::Lockbox.admits(&card));
    }

    // --- the grant's life ----------------------------------------------------

    #[test]
    fn a_grant_is_active_inside_its_window_and_in_the_active_state() {
        let grant = active(1_000, 500, None);
        assert!(!grant.is_active(999), "not before");
        assert!(grant.is_active(1_000));
        assert!(grant.is_active(1_499));
        assert!(!grant.is_active(1_500), "expires_at is exclusive");
        assert!(!Grant {
            state: State::Pending,
            ..grant.clone()
        }
        .is_active(1_100));
        assert!(!Grant {
            state: State::Revoked,
            ..grant
        }
        .is_active(1_100));
    }

    #[test]
    fn a_grant_is_spent_at_its_last_use() {
        let mut grant = active(0, 1_000, Some(2));
        assert_eq!(grant.use_once(10), Ok(()));
        assert_eq!(grant.state, State::Active);
        assert_eq!(grant.use_once(20), Ok(()));
        assert_eq!((grant.state, grant.uses), (State::Spent, 2));
        assert_eq!(grant.use_once(30), Err(Code::GrantExpired));
        assert_eq!(grant.uses, 2, "a refused use is not counted");
    }

    #[test]
    fn an_unlimited_grant_counts_its_uses_and_stays_active() {
        let mut grant = active(0, 1_000, None);
        for _ in 0..5 {
            grant.use_once(1).unwrap();
        }
        assert_eq!((grant.state, grant.uses), (State::Active, 5));
    }

    // Refused, and not flipped: leaving `Active` by time is the host's
    // expiry's alone, since the flip owes a row and a sign-out.
    #[test]
    fn a_use_past_the_window_is_refused_and_flips_nothing() {
        let mut grant = active(0, 1_000, None);
        assert_eq!(grant.use_once(1_000), Err(Code::GrantExpired));
        assert_eq!((grant.state, grant.uses), (State::Active, 0));
        assert_eq!(
            grant.use_once(5_000),
            Err(Code::GrantExpired),
            "and stays so"
        );
    }

    #[test]
    fn a_use_of_a_grant_nobody_allowed_is_denied() {
        for state in [State::Pending, State::Revoked, State::Denied] {
            let mut grant = Grant {
                state,
                ..active(0, 1_000, None)
            };
            assert_eq!(grant.use_once(10), Err(Code::GrantDenied), "{state:?}");
            assert_eq!(grant.state, state);
        }
        let mut early = active(1_000, 1_000, None);
        assert_eq!(early.use_once(10), Err(Code::GrantDenied), "not yet valid");
    }

    #[test]
    fn only_an_active_grant_past_its_window_is_due() {
        let grant = active(0, 1_000, None);
        assert!(!grant.is_due(999));
        assert!(grant.is_due(1_000));
        for state in [State::Spent, State::Expired, State::Revoked, State::Pending] {
            assert!(
                !Grant {
                    state,
                    ..grant.clone()
                }
                .is_due(5_000),
                "{state:?}"
            );
        }
    }

    #[test]
    fn covers_needs_the_item_the_target_the_mode_and_the_moment() {
        let grant = active(0, 1_000, None);
        let gh = item("gh", "login", &[]);
        let page = Probe::Origin("https://github.com/login");
        assert!(grant.covers(&gh, &page, Mode::Fill, 10));
        assert!(!grant.covers(&gh, &page, Mode::Passkey, 10), "mode");
        assert!(!grant.covers(&item("other", "login", &[]), &page, Mode::Fill, 10));
        assert!(!grant.covers(&gh, &Probe::Origin("https://gitlab.com/"), Mode::Fill, 10));
        assert!(!grant.covers(&gh, &page, Mode::Fill, 1_000), "expired");
        let targetless = Grant {
            targets: vec![],
            ..grant
        };
        assert!(!targetless.covers(&gh, &page, Mode::Fill, 10));
    }

    #[test]
    fn a_grant_for_a_run_serves_only_that_run() {
        let once = active(0, 1_000, None);
        assert!(once.serves_run(None));
        assert!(once.serves_run(Some("any")));

        let run = Grant {
            run_id: Some("r1".into()),
            for_run: true,
            ..once.clone()
        };
        assert!(run.serves_run(Some("r1")));
        assert!(!run.serves_run(Some("r2")), "another run");
        assert!(!run.serves_run(None), "no run at all");
        // A grant for a run that named none serves nothing again, rather
        // than every request that names none.
        let nameless = Grant {
            run_id: None,
            ..run
        };
        assert!(!nameless.serves_run(None));

        // A grant stored before runs reads back as answered once.
        let mut stored = serde_json::to_value(&once).unwrap();
        stored.as_object_mut().unwrap().remove("forRun");
        assert!(!serde_json::from_value::<Grant>(stored).unwrap().for_run);
    }

    #[test]
    fn a_commands_grant_is_good_for_one_run_unless_answered_for_the_session() {
        let fresh = Grant {
            modes: vec![Mode::Env],
            run_id: Some("session".into()),
            ..active(0, 1_000, None)
        };
        assert!(fresh.is_single_run());
        assert!(fresh.admits_run(Some("r1")) && !fresh.admits_run(None));
        assert!(fresh.serves_run(Some("session")) && !fresh.serves_run(Some("other")));
        assert!(!fresh.claimed_by_run(None));

        let claimed = Grant {
            served_to: Some("r1".into()),
            ..fresh.clone()
        };
        assert!(claimed.admits_run(Some("r1")) && claimed.claimed_by_run(Some("r1")));
        assert!(!claimed.admits_run(Some("r2")) && !claimed.claimed_by_run(Some("r2")));
        assert!(!claimed.serves_run(Some("session")));

        for multi_run in [
            Grant {
                for_run: true,
                ..fresh.clone()
            },
            Grant {
                modes: vec![Mode::Header],
                ..fresh
            },
        ] {
            assert!(!multi_run.is_single_run());
            assert!(multi_run.admits_run(None) && multi_run.admits_run(Some("r1")));
        }
    }

    #[test]
    fn from_request_carries_the_request_and_the_terms_and_mints_an_id() {
        let grant = Grant::from_request(
            "lb",
            request(),
            Terms {
                approval: Approval::StepUp,
                ttl_ms: 900_000,
                max_uses: Some(1),
                reason_required: true,
                created_by: CreatedBy::Policy("r1".into()),
            },
            1_700_000_000_000,
        );
        assert_eq!(grant.id.len(), 32);
        assert!(grant.id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(grant.id, Grant::new_id());
        assert_eq!(grant.lockbox_id, "lb");
        assert_eq!(grant.client_key, "ext-key");
        assert_eq!(grant.items, ItemSelector::Ids(vec!["gh".into()]));
        assert_eq!(grant.approval, Approval::StepUp);
        assert!(grant.reason_required);
        assert_eq!(grant.not_before_ms, 1_700_000_000_000);
        assert_eq!(grant.expires_at_ms, 1_700_000_900_000);
        assert_eq!(grant.max_uses, Some(1));
        assert_eq!(grant.created_by, CreatedBy::Policy("r1".into()));
        assert_eq!(
            (grant.state, grant.uses, grant.approver),
            (State::Pending, 0, None)
        );
    }

    // --- the wire and stored shapes -------------------------------------------

    #[test]
    fn the_serde_shapes_read_naturally() {
        assert_eq!(
            serde_json::to_value(Approval::StepUp).unwrap(),
            serde_json::json!("step_up")
        );
        for approval in [Approval::Auto, Approval::Ask, Approval::StepUp] {
            assert_eq!(
                serde_json::to_value(approval).unwrap(),
                serde_json::json!(approval.as_str())
            );
        }
        for mode in [
            Mode::Fill,
            Mode::Passkey,
            Mode::Header,
            Mode::Body,
            Mode::Token,
            Mode::Env,
        ] {
            assert_eq!(
                serde_json::to_value(mode).unwrap(),
                serde_json::json!(mode.as_str())
            );
        }
        assert!(Approval::Auto < Approval::Ask && Approval::Ask < Approval::StepUp);

        let targets = vec![
            Target::Origin("https://github.com".into()),
            Target::Http {
                host: "api.stripe.com".into(),
                path: "/v1/*".into(),
                methods: vec!["GET".into()],
            },
            Target::Command("node deploy.js*".into()),
        ];
        assert_eq!(
            serde_json::to_value(&targets).unwrap(),
            serde_json::json!([
                { "origin": "https://github.com" },
                { "http": { "host": "api.stripe.com", "path": "/v1/*", "methods": ["GET"] } },
                { "command": "node deploy.js*" },
            ])
        );
        let contexts = [
            ResolveContext {
                target: ResolveTarget::Http {
                    host: "api.stripe.com".into(),
                    path: "/v1/balance".into(),
                    method: "GET".into(),
                },
                pin: None,
            },
            ResolveContext {
                target: ResolveTarget::Body {
                    host: "oauth2.googleapis.com".into(),
                    path: "/token".into(),
                    method: "POST".into(),
                },
                pin: None,
            },
            ResolveContext {
                target: ResolveTarget::Command("stripe balance retrieve".into()),
                pin: None,
            },
            ResolveContext {
                target: ResolveTarget::Command("sh deploy.sh".into()),
                pin: Some(pin()),
            },
        ];
        let wire = serde_json::json!([
            { "target": { "http": { "host": "api.stripe.com", "path": "/v1/balance", "method": "GET" } } },
            { "target": { "body": { "host": "oauth2.googleapis.com", "path": "/token", "method": "POST" } } },
            { "target": { "command": "stripe balance retrieve" } },
            {
                "target": { "command": "sh deploy.sh" },
                "pin": { "cwd": "/work/shop", "program": "/bin/sh", "digest": "0".repeat(64) },
            },
        ]);
        assert_eq!(serde_json::to_value(&contexts).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<Vec<ResolveContext>>(wire).unwrap(),
            contexts
        );
        // A request in `body` mode is the wire's `"body"`, at an HTTP target
        // of the same shape as a header's.
        let request: GrantRequest = serde_json::from_value(serde_json::json!({
            "clientKey": "k", "agentId": null, "actingFor": null, "items": { "ids": ["i"] },
            "targets": [{ "http": { "host": "oauth2.googleapis.com", "path": "/token", "methods": ["POST"] } }],
            "modes": ["body"], "runId": null, "reason": null,
        }))
        .unwrap();
        assert_eq!(request.modes, vec![Mode::Body]);
        assert_eq!(
            serde_json::to_value(ItemSelector::Lockbox).unwrap(),
            serde_json::json!("lockbox")
        );
        assert_eq!(
            serde_json::to_value(CreatedBy::Policy("r1".into())).unwrap(),
            serde_json::json!({ "policy": "r1" })
        );

        let reply = GrantReply {
            grant_id: "g1".into(),
            state: State::Active,
            expires_at_ms: Some(5),
            retry_after_ms: None,
            uses: 0,
            items: vec![VisibleItem {
                id: "gh".into(),
                title: "GitHub".into(),
                username: Some("octocat".into()),
            }],
        };
        assert_eq!(
            serde_json::to_value(&reply).unwrap(),
            serde_json::json!({
                "grantId": "g1", "state": "active", "expiresAtMs": 5, "retryAfterMs": null,
                "uses": 0, "items": [{ "id": "gh", "title": "GitHub", "username": "octocat" }]
            })
        );
        // A reply from before `uses` still reads.
        let older = serde_json::json!({
            "grantId": "g1", "state": "active", "expiresAtMs": 5, "retryAfterMs": null,
            "items": []
        });
        assert_eq!(serde_json::from_value::<GrantReply>(older).unwrap().uses, 0);

        let grant = active(0, 1_000, Some(1));
        let json = serde_json::to_string(&grant).unwrap();
        assert_eq!(serde_json::from_str::<Grant>(&json).unwrap(), grant);
        // A grant stored before `served_to` reads back unclaimed.
        let mut stored: serde_json::Value = serde_json::from_str(&json).unwrap();
        stored.as_object_mut().unwrap().remove("servedTo");
        assert_eq!(
            serde_json::from_value::<Grant>(stored).unwrap().served_to,
            None
        );
    }
}
