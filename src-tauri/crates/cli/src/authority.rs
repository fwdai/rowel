//! The host of an HTTP target, by one rule. A grant names a host, a resolve
//! names a host, the proxy addresses a host; if any of them wrote it
//! differently — one with the port, one without, one in capitals, one in
//! Unicode and one in punycode — a grant for `localhost:3000` or
//! `bücher.example` would never match the request it was asked for.
//! Everything that writes the host of an HTTP target goes through here.

/// `authority` as the host of a target for `scheme`, read the way the
/// proxy's upstream client reads the host it connects to (a URL parse): lower
/// case, percent-decoded and in its ASCII form, the port kept when it is not
/// the scheme's default (443 for `https`, 80 for `http`) and dropped when it
/// is, an IPv6 literal's brackets kept. The `*.` of a host pattern stays in
/// front of its parent, which is read the same way. What does not read as a
/// host is only lower-cased: it names none, and matches none.
pub fn authority(scheme: &str, authority: &str) -> String {
    let (wildcard, name) = match authority.strip_prefix("*.") {
        Some(parent) => ("*.", parent),
        None => ("", authority),
    };
    let parsed = reqwest::Url::parse(&format!("{scheme}://{name}/")).ok();
    match parsed
        .as_ref()
        .and_then(|url| Some((url.host_str()?, url.port())))
    {
        Some((host, Some(port))) => format!("{wildcard}{host}:{port}"),
        Some((host, None)) => format!("{wildcard}{host}"),
        None => authority.to_ascii_lowercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_port_is_dropped_and_any_other_kept() {
        assert_eq!(authority("https", "api.example.com:443"), "api.example.com");
        assert_eq!(authority("https", "API.Example.com"), "api.example.com");
        assert_eq!(authority("https", "localhost:3000"), "localhost:3000");
        assert_eq!(authority("http", "example.com:80"), "example.com");
        assert_eq!(authority("https", "example.com:80"), "example.com:80");
        assert_eq!(authority("http", "example.com:443"), "example.com:443");
        assert_eq!(authority("https", "127.0.0.1:8443"), "127.0.0.1:8443");
    }

    #[test]
    fn an_ipv6_literal_keeps_its_brackets() {
        assert_eq!(authority("https", "[::1]:8443"), "[::1]:8443");
        assert_eq!(authority("https", "[::1]:443"), "[::1]");
        assert_eq!(authority("https", "[::1]"), "[::1]");
        assert_eq!(authority("https", "[2001:DB8::1]:443"), "[2001:db8::1]");
    }

    #[test]
    fn what_does_not_read_as_a_host_is_only_lower_cased() {
        assert_eq!(authority("https", "Host:abc"), "host:abc");
        assert_eq!(authority("https", "::1"), "::1");
        assert_eq!(authority("https", ""), "");
    }

    // One spelling for a name however it was written, so a grant asked for
    // in Unicode covers the request the proxy sends in punycode.
    #[test]
    fn a_name_is_read_in_its_ascii_form_and_a_pattern_keeps_its_wildcard() {
        assert_eq!(
            authority("https", "bücher.example"),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            authority("https", "b%C3%BCcher.example"),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            authority("https", "xn--bcher-kva.example"),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            authority("https", "*.Bücher.example:8443"),
            "*.xn--bcher-kva.example:8443"
        );
        assert_eq!(authority("https", "*.Example.com:443"), "*.example.com");
    }
}
