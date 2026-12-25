//! Which logins belong to a site: the one rule the browser extension host and
//! the iOS AutoFill extension both fill by.
//!
//! A login has websites, each under a match rule ([`crate::models::Website`]),
//! and a page is offered the login when one of its websites admits the page
//! by its rule ([`login_matches`]). The plaintext columns a row is listed by
//! only pick the rows worth opening ([`row_may_match`]); the sealed websites
//! decide.

use crate::models::{Entry, Website, MATCH_EXACT, MATCH_SITE};

/// The host a page URL names, lowercase, or `None` for anything that is not a
/// URL with one.
pub fn site_host(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .host_str()
        .map(str::to_ascii_lowercase)
}

/// Whether a login stored for `entry` (its `url_host` column) belongs to the
/// page at `site`: the same host, or a subdomain of it, with a leading `www.`
/// on either side not counting. `accounts.example.com` gets the login saved
/// for `example.com`; `example.com` does not get one saved for
/// `accounts.example.com`, and `notexample.com` gets neither. A login stored
/// under a public suffix — `com`, `co.uk`, whether typed or imported — is
/// served to no site beneath it: that is not a parent, it is everyone.
///
/// The column is the website field cut after its scheme and before its first
/// `/` — so a port, a query or a user name typed there stays in it — where
/// `site` is a browser's host and never carries any of those. Read back as a
/// URL, the column comes out as a bare host the way `site` does, by the one
/// parser, rather than by stripping each of those by hand.
pub fn host_matches(site: &str, entry: &str) -> bool {
    let Some(entry) = entry_host(entry) else {
        return false;
    };
    let (site, entry) = (without_www(site), without_www(&entry));
    site == entry || (site.ends_with(&format!(".{entry}")) && !is_public_suffix(entry))
}

/// Whether the page on `site` is the very host saved as `entry`, a leading
/// `www.` on either side not counting: `www.bank.com` is `bank.com`, and
/// `online.bank.com` is neither. Read as [`host_matches`] reads it.
fn host_is(site: &str, entry: &str) -> bool {
    entry_host(entry).is_some_and(|entry| without_www(site) == without_www(&entry))
}

/// `host` as every rule compares it: without its leading `www.`, which names
/// the same site with it or without. The one reading of "`www.` does not
/// count", and it reaches no further than the name's own owner does:
///
/// - One label, never a run of them. `www.www.bank.com` is a name under
///   `www.bank.com` like any other, and whoever serves it need not be the
///   site.
/// - Not off a public suffix. `www.github.io` is a name someone took under
///   `github.io`, not `github.io` with a `www.` in front.
fn without_www(host: &str) -> &str {
    match host.strip_prefix("www.") {
        Some(rest) if !is_public_suffix(rest) => rest,
        _ => host,
    }
}

/// How a website's rule compares a page's host with the saved one, or `None`
/// for a rule that admits no page: `never`, and a rule this build does not
/// know, which a newer build wrote and this one cannot honour. The one place
/// the rules are told apart.
fn host_rule(rule: &str) -> Option<fn(&str, &str) -> bool> {
    match rule {
        MATCH_SITE => Some(host_matches),
        MATCH_EXACT => Some(host_is),
        _ => None,
    }
}

/// The websites a login is matched by, first one first: its own
/// ([`Entry::all_websites`]), or — for a login with none — its first
/// passkey's rpId under the site rule, as its `url_host` column is derived.
pub fn login_websites(login: &Entry) -> Vec<Website> {
    let websites = login.all_websites();
    if !websites.is_empty() {
        return websites;
    }
    login
        .passkeys
        .iter()
        .flatten()
        .next()
        .map(|key| Website::new(key.rp_id.as_str(), MATCH_SITE))
        .into_iter()
        .collect()
}

/// Whether `login` may be offered on the page at `page_url`: one of its
/// websites ([`login_websites`]) admits the page by its rule
/// ([`website_matches`]). What decides every fill the browser extension asks
/// for; read on the sealed login, never on the plaintext columns.
pub fn login_matches(page_url: &str, login: &Entry) -> bool {
    login_websites(login)
        .iter()
        .any(|website| website_matches(page_url, website))
}

/// [`login_matches`] for a site known by its host alone (`site`, lowercase),
/// as iOS names an app's associated domain or a QuickType suggestion's: there
/// is no scheme or port to hold, so only the rule's host condition is checked.
/// Where iOS gives a page's URL, [`login_matches`] decides.
pub fn login_matches_host(site: &str, login: &Entry) -> bool {
    login_websites(login)
        .iter()
        .any(|website| admitted(site, &website.url, &website.rule).is_some())
}

/// What the `url_host` and `url_hosts` columns keep of a website: the URL cut
/// after an `http(s)://` and before its first `/`, so a port or a user name
/// typed there stays in it.
pub fn host_of(website: &str) -> String {
    let s = website.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    s.split('/').next().unwrap_or("").to_string()
}

/// The hosts of those of a login's websites ([`login_websites`]) that `keep`
/// keeps, first one first, each cut by [`host_of`], without blanks or
/// repeats. The one listing of a login's hosts: the `url_hosts` column is it
/// for every website a page could be a candidate for, and
/// [`published_hosts`] for every one a login is named under ahead of a page.
pub fn login_hosts(login: &Entry, keep: impl Fn(&Website) -> bool) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for website in login_websites(login).iter().filter(|site| keep(site)) {
        let host = host_of(&website.url);
        if !host.is_empty() && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

/// The hosts a login is published under where a site names it ahead of any
/// page (the QuickType identities iOS keeps): those of its websites under the
/// site rule, and no other. iOS offers such a name on the host and on what it
/// takes to be the same site beneath it, and a tap says which name was
/// tapped, never which page — the site rule's reach over hosts, though not its
/// scheme and port, which a name does not carry. An `exact` website published
/// this way would be filled on a subdomain, with nothing left to refuse it by.
pub fn published_hosts(login: &Entry) -> Vec<String> {
    login_hosts(login, |site| site.rule == MATCH_SITE)
}

/// Whether a login's row may hold a website for a page on `site`, by its
/// plaintext columns alone: one of `url_hosts` (every website's host, under
/// whatever rule) matches by [`host_matches`], or `url_host` does on a row
/// whose `url_hosts` is not derived yet. A first pass that opens nothing, and
/// only ever narrows: the columns are not authenticated — anyone holding the
/// SQLCipher key could rewrite them — and carry no rules, so the sealed
/// login, once open, decides ([`login_matches`]).
pub fn row_may_match(site: &str, url_hosts: Option<&str>, url_host: &str) -> bool {
    match url_hosts.and_then(|json| serde_json::from_str::<Vec<String>>(json).ok()) {
        Some(hosts) => hosts.iter().any(|host| host_matches(site, host)),
        None => host_matches(site, url_host),
    }
}

/// Whether the page at `page_url` may be offered a login on `website`, by the
/// website's rule:
///
/// - `site`: [`site_matches`] — the saved host or a subdomain of it.
/// - `exact`: the page's host is the saved host, a leading `www.` on either
///   side not counting (`www.bank.com` and `bank.com` are one host;
///   `online.bank.com` is another), with the scheme and port held as
///   [`site_matches`] holds them.
/// - `never`, or a rule this build does not know: no page.
pub fn website_matches(page_url: &str, website: &Website) -> bool {
    page_matches(page_url, &website.url, &website.rule)
}

/// Whether a login saved for `saved` (its website field, as the user typed or
/// an importer wrote it) may be served to the page at `page_url`: its host
/// matches by [`host_matches`], and the page is no weaker than what was saved.
///
/// - Asked for by an `http://` page: served only when the login was saved
///   for `http://`, since anyone on the network can serve that page. Saved
///   with no scheme (`bank.com`) is read as saved for `https://`. A page on
///   the machine itself (`localhost`, `127.0.0.1`, `::1`) is the one
///   exception.
/// - Saved with an explicit port (`https://bank.com:8443`, `bank.com:8443`,
///   `https://bank.com:443`): the page has to be on that port, with or
///   without a scheme typed, and even when it is the scheme's default.
///   Another port on the same host is another server.
/// - Saved with no port: any port on the host.
///
/// A saved value whose scheme or port does not read as one is served to no
/// page.
pub fn site_matches(page_url: &str, saved: &str) -> bool {
    page_matches(page_url, saved, MATCH_SITE)
}

/// [`site_matches`], with the host compared by `rule` ([`admitted`]).
fn page_matches(page_url: &str, saved: &str, rule: &str) -> bool {
    let Ok(page) = url::Url::parse(page_url) else {
        return false;
    };
    let Some(site) = page.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    let Some(saved) = admitted(&site, saved, rule) else {
        return false;
    };
    let plain_page = page.scheme() == "http" && !is_loopback(&page);
    if plain_page && saved.scheme.as_deref() != Some("http") {
        return false;
    }
    match saved.port {
        Some(port) => page.port_or_known_default() == Some(port),
        None => true,
    }
}

/// What `saved` (a website's URL) said, when `rule` admits a page on `site` (a
/// bare host, lowercase) by its host. The host half of every fill decision,
/// whichever surface asks: a caller that knows the page's scheme and port
/// holds them against what comes back ([`page_matches`]), and one that knows
/// only the host has decided ([`login_matches_host`]).
fn admitted<'a>(site: &str, saved: &'a str, rule: &str) -> Option<SavedSite<'a>> {
    let admits = host_rule(rule)?;
    let saved = SavedSite::parse(saved)?;
    admits(site, saved.host).then_some(saved)
}

/// What a website field said, read as the user wrote it. Not through
/// `url::Url`: that parser drops a port equal to its scheme's default, so a
/// written-out `:443` would read as no port at all.
#[derive(Debug, PartialEq)]
struct SavedSite<'a> {
    /// Lowercase, when one was typed before `://`.
    scheme: Option<String>,
    /// The host as written — brackets kept on an IPv6 address — for
    /// [`host_matches`] to normalise.
    host: &'a str,
    /// When one was written out, whatever its value.
    port: Option<u16>,
}

impl<'a> SavedSite<'a> {
    /// The scheme (if `://` comes before the authority ends), then the
    /// authority up to the first `/`, `\`, `?` or `#`, less any `user@`.
    /// `None` when the scheme or the port is not one: such a value matches
    /// nothing.
    fn parse(saved: &'a str) -> Option<Self> {
        const AUTHORITY_ENDS: [char; 4] = ['/', '\\', '?', '#'];
        let saved = saved.trim();
        let (scheme, rest) = match saved.find("://") {
            Some(at) if !saved[..at].contains(AUTHORITY_ENDS) => {
                let scheme = &saved[..at];
                if !is_scheme(scheme) {
                    return None;
                }
                (Some(scheme.to_ascii_lowercase()), &saved[at + 3..])
            }
            _ => (None, saved),
        };
        let authority = rest.split(AUTHORITY_ENDS).next().unwrap_or_default();
        let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
        let (host, port) = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let close = bracketed.find(']')? + 2;
                let (host, tail) = authority.split_at(close);
                match tail {
                    "" => (host, None),
                    tail => (host, Some(tail.strip_prefix(':')?)),
                }
            }
            None => match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        let port = match port {
            // `host:` with nothing after it names no port, as a URL reads it.
            None | Some("") => None,
            Some(port) if port.bytes().all(|b| b.is_ascii_digit()) => Some(port.parse().ok()?),
            Some(_) => return None,
        };
        Some(Self { scheme, host, port })
    }
}

/// A URL scheme: a letter, then letters, digits, `+`, `-` or `.`.
fn is_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Whether `url` names this machine: `localhost` or a loopback address.
fn is_loopback(url: &url::Url) -> bool {
    url.host_str().is_some_and(is_loopback_host)
}

/// Whether `host`, as a URL spells it, is this machine: `localhost`, an
/// address in `127.0.0.0/8`, or `[::1]`. The one rule for where plaintext is
/// allowed — a page that may fill an https login over http, a Rowel Server
/// reached over http, a broker over `ws://` — since traffic that never
/// leaves the machine has no one in the middle to read or alter it.
pub fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The host in a `url_host` column, or `None` when what was typed there does
/// not read as one.
fn entry_host(entry: &str) -> Option<String> {
    let entry = entry.trim();
    if entry.is_empty() || entry.contains("://") {
        return None;
    }
    site_host(&format!("https://{entry}"))
}

/// Whether `host` is a public suffix — `com`, `co.uk` — under which anyone's
/// site could live. What keeps a parent-domain match honest, here, for the
/// rpId a passkey may claim, and for a `*.` host in an agent's grant. The
/// list carries its private section too — `github.io`, `s3.amazonaws.com`,
/// `herokuapp.com`, where a provider hands names out to whoever asks — and
/// any single label is one (the list's `*` rule). `host` is looked up as
/// written, so it is given lower case and in its ASCII form.
pub fn is_public_suffix(host: &str) -> bool {
    public_suffix::DEFAULT_PROVIDER.is_effective_tld(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::MATCH_NEVER;

    #[test]
    fn only_this_machine_is_a_loopback_host() {
        for host in [
            "localhost",
            "LocalHost",
            "127.0.0.1",
            "127.8.9.10",
            "[::1]",
            "::1",
        ] {
            assert!(is_loopback_host(host), "{host}");
        }
        for host in [
            "example.com",
            "localhost.example.com",
            "10.0.0.1",
            "0.0.0.0",
            "[::]",
            "[2001:db8::1]",
            "",
        ] {
            assert!(!is_loopback_host(host), "{host}");
        }
    }

    #[test]
    fn site_host_is_the_lowercase_host_of_a_url() {
        assert_eq!(
            site_host("https://Accounts.Google.com/signin?x=1").as_deref(),
            Some("accounts.google.com")
        );
        assert_eq!(
            site_host("http://192.168.1.1/").as_deref(),
            Some("192.168.1.1")
        );
        assert_eq!(site_host("github.com"), None);
        assert_eq!(site_host(""), None);
    }

    #[test]
    fn a_login_matches_its_host_and_subdomains_but_not_its_lookalikes() {
        assert!(host_matches("github.com", "github.com"));
        assert!(host_matches("github.com", "GitHub.com"));
        assert!(host_matches("www.github.com", "github.com"));
        assert!(host_matches("github.com", "www.github.com"));
        assert!(host_matches("accounts.google.com", "google.com"));
        assert!(!host_matches("google.com", "accounts.google.com"));
        assert!(!host_matches("notgithub.com", "github.com"));
        assert!(!host_matches("github.com", ""));
        assert!(!host_matches("github.com", "  "));
        // A public suffix is not a parent: a login stored under one — a malformed
        // website, an import — is served to no site beneath it.
        assert!(!host_matches("github.com", "com"));
        assert!(!host_matches("bank.co.uk", "co.uk"));
        assert!(
            host_matches("co.uk", "co.uk"),
            "the suffix itself, as a site, still is"
        );
        assert!(host_matches("online.bank.co.uk", "bank.co.uk"));
        // `www.` is one label off a name that has an owner, and nothing more.
        assert!(host_matches("www.www.bank.com", "bank.com"));
        assert!(host_matches("www.www.bank.com", "www.www.bank.com"));
        assert!(!host_matches("bank.com", "www.www.bank.com"));
        assert!(!host_matches("www.bank.com", "www.www.bank.com"));
        assert!(!host_matches("www.github.io", "github.io"));
        assert!(!host_matches("github.io", "www.github.io"));
        assert!(host_matches("www.github.io", "www.github.io"));
        assert!(host_matches("www.www.github.io", "www.github.io"));
    }

    // The multi-tenant suffixes are the ones an attacker can register a name
    // under, so the list has to carry them, not only the ICANN ones.
    #[test]
    fn the_public_suffixes_include_the_lists_private_section() {
        for suffix in [
            "com",
            "co.uk",
            "github.io",
            "s3.amazonaws.com",
            "herokuapp.com",
            "workers.dev",
            "localhost",
        ] {
            assert!(is_public_suffix(suffix), "{suffix}");
        }
        for name in [
            "stripe.com",
            "amazonaws.com",
            "bank.co.uk",
            "api.github.com",
        ] {
            assert!(!is_public_suffix(name), "{name}");
        }
    }

    #[test]
    fn a_login_matches_whatever_else_its_website_field_carried() {
        // The column is the website cut before its first `/`, so all of these
        // are what a typed URL leaves in it.
        assert!(host_matches("example.com", "example.com:8443"));
        assert!(host_matches("example.com", "user@example.com"));
        assert!(host_matches("example.com", "user:pw@example.com:8443"));
        assert!(host_matches("example.com", "example.com?next=1"));
        assert!(host_matches("example.com", "example.com#top"));
        assert!(!host_matches("example.com", "example.com:notaport"));
        assert!(host_matches("192.168.1.1", "192.168.1.1:8080"));
    }

    // The host rule is unchanged underneath: subdomains still get the
    // parent's login, lookalikes and public suffixes still get nothing.
    #[test]
    fn a_site_match_is_a_host_match_first() {
        assert!(site_matches("https://bank.com/login", "https://bank.com"));
        assert!(site_matches(
            "https://online.bank.com/",
            "https://bank.com/"
        ));
        assert!(!site_matches(
            "https://bank.com/",
            "https://online.bank.com"
        ));
        assert!(!site_matches("https://notbank.com/", "https://bank.com"));
        assert!(!site_matches("https://bank.co.uk/", "https://co.uk"));
        assert!(!site_matches("not a url", "https://bank.com"));
        assert!(!site_matches("https://bank.com/", ""));
        // A scheme that does not parse as a URL is served nowhere.
        assert!(!site_matches(
            "https://bank.com/",
            "https://bank.com:notaport"
        ));
    }

    // Saved for HTTPS, never served to plain HTTP — the page anyone on the
    // network can stand up — except on the machine itself.
    #[test]
    fn an_https_login_is_not_served_to_an_http_page() {
        assert!(!site_matches("http://bank.com/login", "https://bank.com"));
        assert!(!site_matches("http://online.bank.com/", "https://bank.com"));
        assert!(!site_matches("HTTP://BANK.COM/", "HTTPS://bank.com"));
        assert!(site_matches("https://bank.com/", "http://bank.com"));
        assert!(site_matches("http://bank.com/", "http://bank.com"));

        assert!(site_matches(
            "http://localhost:3000/",
            "https://localhost:3000"
        ));
        assert!(site_matches("http://127.0.0.1/", "https://127.0.0.1"));
        assert!(site_matches("http://[::1]/", "https://[::1]"));
    }

    // An explicit port is part of what was saved: another port on the same
    // host is another server. A default port written out is that port.
    #[test]
    fn an_explicit_port_has_to_match() {
        assert!(site_matches(
            "https://bank.com:8443/",
            "https://bank.com:8443/login"
        ));
        assert!(!site_matches("https://bank.com/", "https://bank.com:8443"));
        assert!(!site_matches(
            "https://bank.com:9443/",
            "https://bank.com:8443"
        ));
        assert!(site_matches(
            "https://bank.com:443/",
            "https://bank.com:443"
        ));
        assert!(site_matches("https://bank.com/", "https://bank.com:443"));
        assert!(site_matches(
            "http://bank.com:8080/",
            "http://bank.com:8080"
        ));
        // No port saved: any port on the host, as before.
        assert!(site_matches("https://bank.com:8443/", "https://bank.com"));
    }

    // A port written out is enforced even when it is the scheme's default,
    // which the URL parser would otherwise drop.
    #[test]
    fn an_explicit_default_port_is_still_enforced() {
        let served: Vec<_> = [
            ("https://bank.com:8443/", "https://bank.com:443"),
            ("http://localhost:3000/", "https://localhost:443"),
            ("http://127.0.0.1:3000/", "https://127.0.0.1:443"),
            ("http://bank.com:8080/", "http://bank.com:80"),
        ]
        .into_iter()
        .filter(|(page, saved)| site_matches(page, saved))
        .collect();
        assert!(served.is_empty(), "served to another port: {served:?}");

        // On the default port itself, written out or not, they still match.
        assert!(site_matches("http://bank.com/", "http://bank.com:80"));
        assert!(site_matches("https://localhost/", "https://localhost:443"));
        assert!(site_matches("https://[::1]/", "https://[::1]:443"));
        assert!(!site_matches("https://[::1]:8443/", "https://[::1]:443"));
        assert!(!site_matches("http://[::1]:3000/", "https://[::1]:443"));
    }

    // Saved without a scheme, a login is one saved for HTTPS: no plain HTTP
    // page gets it but one on the machine itself. A port typed is still a
    // port, as explicit as one after `https://`.
    #[test]
    fn a_login_saved_without_a_scheme_is_saved_for_https() {
        assert!(site_matches("https://bank.com/", "bank.com"));
        assert!(!site_matches("http://bank.com/", "bank.com"));
        assert!(!site_matches("http://online.bank.com/", "bank.com"));
        assert!(!site_matches("http://192.168.1.1/", "192.168.1.1"));
        assert!(site_matches("http://192.168.1.1/", "http://192.168.1.1"));
        assert!(site_matches("https://bank.com:8443/", "bank.com"));
        assert!(site_matches("https://bank.com:8443/", "bank.com:8443"));
        assert!(!site_matches("http://bank.com:8443/", "bank.com:8443"));
        assert!(!site_matches("https://bank.com:9000/", "bank.com:8443"));
        assert!(!site_matches("https://bank.com:8443/", "bank.com:443"));
        assert!(site_matches("https://bank.com/", "bank.com:443"));
        assert!(!site_matches("http://localhost:3000/", "localhost:443"));
        assert!(site_matches("http://localhost:3000/", "localhost:3000"));
        assert!(site_matches("https://www.bank.com/", "bank.com/login"));
        assert!(!site_matches("https://notbank.com/", "bank.com"));
    }

    #[test]
    fn a_saved_site_is_read_as_written() {
        let site = |scheme: Option<&str>, host, port| SavedSite {
            scheme: scheme.map(str::to_string),
            host,
            port,
        };
        let parse = SavedSite::parse;
        assert_eq!(
            parse(" HTTPS://bank.com:443/login "),
            Some(site(Some("https"), "bank.com", Some(443)))
        );
        assert_eq!(
            parse("https://bank.com"),
            Some(site(Some("https"), "bank.com", None))
        );
        assert_eq!(
            parse("bank.com:8443?next=/x"),
            Some(site(None, "bank.com", Some(8443)))
        );
        assert_eq!(
            parse("https://user:p@ss@bank.com:80#top"),
            Some(site(Some("https"), "bank.com", Some(80)))
        );
        assert_eq!(
            parse("https://[::1]:443/"),
            Some(site(Some("https"), "[::1]", Some(443)))
        );
        assert_eq!(
            parse("[2001:db8::1]"),
            Some(site(None, "[2001:db8::1]", None))
        );
        // An empty port is no port, as the URL parser reads it.
        assert_eq!(
            parse("https://bank.com:/"),
            Some(site(Some("https"), "bank.com", None))
        );
        // A `\` ends the authority, as it does for the URL parser.
        assert_eq!(
            parse("https://bank.com\\@evil.com"),
            Some(site(Some("https"), "bank.com", None))
        );
        // A `://` after the authority ended is not a scheme.
        assert_eq!(
            parse("bank.com/?to=https://evil.com"),
            Some(site(None, "bank.com", None))
        );

        // Not a port, or not a scheme: nothing.
        assert_eq!(parse("https://bank.com:notaport"), None);
        assert_eq!(parse("https://bank.com:65536"), None);
        assert_eq!(parse("https://bank.com:+443"), None);
        assert_eq!(parse("https://[::1]x"), None);
        assert_eq!(parse("https://[::1"), None);
        assert_eq!(parse("ht tp://bank.com"), None);
    }

    // Internationalised names compare in their ASCII form, whichever way each
    // side spelled them.
    #[test]
    fn idn_hosts_match_in_either_spelling() {
        assert!(site_matches(
            "https://xn--bcher-kva.example/",
            "https://bücher.example"
        ));
        assert!(site_matches(
            "https://bücher.example/",
            "https://xn--bcher-kva.example"
        ));
        assert!(site_matches(
            "https://shop.bücher.example/",
            "bücher.example"
        ));
        assert!(!site_matches(
            "http://bücher.example/",
            "https://bücher.example"
        ));
        assert!(!site_matches(
            "https://bucher.example/",
            "https://bücher.example"
        ));
    }

    // Every rule against the same pages. `S` is filled under the site rule,
    // `E` under exact, and nothing is ever filled under never; each row is
    // the page, the saved website, and the rules that fill it.
    #[test]
    fn each_rule_admits_its_own_pages() {
        const S: &str = MATCH_SITE;
        const E: &str = MATCH_EXACT;
        let table: &[(&str, &str, &[&str])] = &[
            // The host itself, and `www.` on either side.
            ("https://bank.com/login", "https://bank.com", &[S, E]),
            ("https://www.bank.com/", "https://bank.com", &[S, E]),
            ("https://bank.com/", "https://www.bank.com", &[S, E]),
            ("https://WWW.Bank.com/", "bank.com", &[S, E]),
            // A subdomain: the site's, never the exact host's.
            ("https://online.bank.com/", "https://bank.com", &[S]),
            ("https://a.b.bank.com/", "bank.com", &[S]),
            ("https://online.bank.com/", "https://www.bank.com", &[S]),
            // `www.` is one label: a second one is a subdomain like any other,
            // and a website saved under one is not its parent's.
            ("https://www.www.bank.com/", "https://bank.com", &[S]),
            ("https://www.www.bank.com/", "https://www.bank.com", &[S]),
            ("https://www.www.bank.com/", "www.www.bank.com", &[S, E]),
            ("https://bank.com/", "https://www.www.bank.com", &[]),
            ("https://www.bank.com/", "https://www.www.bank.com", &[]),
            // A parent, a sibling, a lookalike: no rule's.
            ("https://bank.com/", "https://online.bank.com", &[]),
            ("https://cards.bank.com/", "https://online.bank.com", &[]),
            ("https://notbank.com/", "https://bank.com", &[]),
            ("https://bank.com.evil.com/", "https://bank.com", &[]),
            // A public suffix is no parent; as a site it is only itself.
            ("https://bank.co.uk/", "https://co.uk", &[]),
            ("https://co.uk/", "https://co.uk", &[S, E]),
            ("https://online.bank.co.uk/", "https://bank.co.uk", &[S]),
            ("https://alice.github.io/", "https://github.io", &[]),
            // Nor is `www.` under one the suffix itself: it is a name there.
            ("https://www.github.io/", "https://github.io", &[]),
            ("https://github.io/", "https://www.github.io", &[]),
            ("https://www.github.io/", "https://www.github.io", &[S, E]),
            (
                "https://www.www.github.io/",
                "https://www.github.io",
                &[S, E],
            ),
            // Saved for https: no http page, but on this machine.
            ("http://bank.com/", "https://bank.com", &[]),
            ("http://online.bank.com/", "https://bank.com", &[]),
            ("https://bank.com/", "http://bank.com", &[S, E]),
            ("http://bank.com/", "http://bank.com", &[S, E]),
            ("http://bank.com/", "bank.com", &[]),
            ("https://bank.com/", "bank.com", &[S, E]),
            ("http://localhost:3000/", "https://localhost:3000", &[S, E]),
            ("http://127.0.0.1/", "https://127.0.0.1", &[S, E]),
            ("http://[::1]:8080/", "https://[::1]:8080", &[S, E]),
            // A port written out is that port, even the default one.
            ("https://bank.com:8443/", "https://bank.com:8443", &[S, E]),
            ("https://bank.com/", "https://bank.com:8443", &[]),
            ("https://bank.com:9443/", "https://bank.com:8443", &[]),
            ("https://bank.com/", "https://bank.com:443", &[S, E]),
            ("https://bank.com:8443/", "https://bank.com:443", &[]),
            ("https://bank.com:8443/", "https://bank.com", &[S, E]),
            ("https://online.bank.com:8443/", "bank.com:8443", &[S]),
            // Loopback and addresses are hosts like any other.
            ("http://localhost:3000/", "localhost:3000", &[S, E]),
            ("http://127.0.0.1:3000/", "http://127.0.0.2:3000", &[]),
            ("http://192.168.1.1/", "http://192.168.1.1", &[S, E]),
            // Nothing to read on either side: nothing filled.
            ("not a url", "https://bank.com", &[]),
            ("https://bank.com/", "", &[]),
            ("https://bank.com/", "https://bank.com:notaport", &[]),
        ];
        for (page, saved, filled_by) in table {
            // Exact only ever narrows the site rule.
            assert!(
                !filled_by.contains(&E) || filled_by.contains(&S),
                "{page} against {saved}"
            );
            for rule in [S, E, MATCH_NEVER, "starts_with"] {
                assert_eq!(
                    website_matches(page, &Website::new(*saved, rule)),
                    filled_by.contains(&rule),
                    "{page} against {saved} under {rule}"
                );
            }
        }
    }

    // The site rule is the rule the extension has always filled by.
    #[test]
    fn the_site_rule_is_site_matches() {
        for (page, saved) in [
            ("https://online.bank.com/", "https://bank.com"),
            ("http://bank.com/", "https://bank.com"),
            ("https://bank.com:8443/", "bank.com:443"),
            ("https://bücher.example/", "https://xn--bcher-kva.example"),
        ] {
            assert_eq!(
                website_matches(page, &Website::new(saved, MATCH_SITE)),
                site_matches(page, saved),
                "{page} against {saved}"
            );
        }
    }

    fn login(websites: serde_json::Value) -> Entry {
        serde_json::from_value(serde_json::json!({
            "id": "l1", "type": "login", "title": "Bank",
            "website": websites[0]["url"], "websites": websites
        }))
        .unwrap()
    }

    // A login is offered wherever one of its websites admits the page, by
    // that website's own rule.
    #[test]
    fn a_login_is_offered_by_any_of_its_websites() {
        let login = login(serde_json::json!([
            {"url": "https://bank.com", "match": "site"},
            {"url": "https://bank-online.com", "match": "exact"},
            {"url": "https://partner.com", "match": "never"}
        ]));
        assert!(login_matches("https://online.bank.com/", &login));
        assert!(login_matches("https://www.bank-online.com/", &login));
        assert!(!login_matches("https://app.bank-online.com/", &login));
        assert!(!login_matches("https://partner.com/", &login));
        assert!(!login_matches("https://sso.partner.com/", &login));
        assert!(!login_matches("https://example.com/", &login));

        // The same, by host alone.
        assert!(login_matches_host("online.bank.com", &login));
        assert!(login_matches_host("bank-online.com", &login));
        assert!(!login_matches_host("app.bank-online.com", &login));
        assert!(!login_matches_host("partner.com", &login));
    }

    // A login on one website under the site rule, with no list, is matched
    // as it always was; one with none is held to its passkey's rpId.
    #[test]
    fn a_login_without_a_list_is_its_website_or_its_passkey() {
        let one = {
            let mut entry = Entry::default();
            entry.kind = "login".into();
            entry.website = Some("https://bank.com".into());
            entry
        };
        assert!(login_matches("https://online.bank.com/", &one));
        assert!(!login_matches("http://bank.com/", &one));
        assert!(login_matches_host("online.bank.com", &one));

        let keyed: Entry = serde_json::from_value(serde_json::json!({
            "id": "k1", "type": "login", "title": "Acme",
            "passkeys": [{
                "credentialId": "Y3JlZA", "rpId": "acme.test", "userHandle": "dXNlcg",
                "userName": "alice", "userDisplayName": "Alice", "privateKey": ""
            }]
        }))
        .unwrap();
        assert!(login_matches("https://login.acme.test/", &keyed));
        assert!(!login_matches("https://example.com/", &keyed));
        assert_eq!(published_hosts(&keyed), ["acme.test"]);

        assert!(!login_matches("https://bank.com/", &Entry::default()));
        assert!(published_hosts(&Entry::default()).is_empty());
    }

    // What a login is published under ahead of any page: its websites under
    // the site rule, as the column cuts them, once each. Not an exact one,
    // which a name published ahead of the page could not be held to.
    #[test]
    fn a_login_is_published_under_its_site_rule_websites() {
        let login = login(serde_json::json!([
            {"url": "https://bank.com/login", "match": "site"},
            {"url": "https://bank.com:8443", "match": "exact"},
            {"url": "http://bank.com/other", "match": "site"},
            {"url": "https://sso.bank.com", "match": "site"},
            {"url": "https://partner.com", "match": "never"},
            {"url": "https://future.com", "match": "regex"},
            {"url": "  ", "match": "site"}
        ]));
        assert_eq!(published_hosts(&login), ["bank.com", "sso.bank.com"]);
    }

    // The columns pick the rows worth opening: any website's host, whatever
    // its rule, or the first website's alone on a row not yet stamped.
    #[test]
    fn a_row_is_a_candidate_by_any_of_its_hosts() {
        let hosts = Some(r#"["bank.com","partner.com:8443"]"#);
        assert!(row_may_match("online.bank.com", hosts, "bank.com"));
        assert!(row_may_match("partner.com", hosts, "bank.com"));
        assert!(!row_may_match("example.com", hosts, "bank.com"));
        assert!(!row_may_match("bank.com", Some("[]"), ""));

        assert!(row_may_match("online.bank.com", None, "bank.com"));
        assert!(!row_may_match("partner.com", None, "bank.com"));
        // A column that does not read is no list: the first host stands in.
        assert!(row_may_match("bank.com", Some("not json"), "bank.com"));
    }

    #[test]
    fn ipv6_hosts_match_with_their_ports() {
        assert!(site_matches(
            "https://[2001:db8::1]/",
            "https://[2001:db8::1]"
        ));
        assert!(site_matches(
            "https://[2001:db8::1]:8443/",
            "https://[2001:db8::1]:8443/x"
        ));
        assert!(!site_matches(
            "https://[2001:db8::1]/",
            "https://[2001:db8::1]:8443"
        ));
        assert!(!site_matches(
            "http://[2001:db8::1]/",
            "https://[2001:db8::1]"
        ));
        assert!(!site_matches(
            "https://[2001:db8::2]/",
            "https://[2001:db8::1]"
        ));
    }
}
