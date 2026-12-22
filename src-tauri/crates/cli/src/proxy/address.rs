//! Where a request goes: the upstream read from the path prefix, and a
//! `Location` the upstream answers addressed back through the proxy.

use http::{Method, StatusCode};
use rowel_broker::grant::{has_dot_segment, ResolveTarget, Unshowable};
use rowel_core::host::is_loopback_host;

use super::placeholder::carries_placeholder;
use super::Refusal;
use crate::authority::authority;

/// The upstream a request addresses: scheme, host (with port as written),
/// path and query as the URL to call, and the host (by the one rule,
/// `authority`) and path the grant is checked against.
#[derive(Debug)]
pub(super) struct Upstream {
    pub(super) url: String,
    pub(super) host: String,
    pub(super) path: String,
}

impl Upstream {
    /// This request under `method` as a resolve names the place a value
    /// goes: a header of it, or — `body` — its body.
    pub(super) fn target(&self, method: &Method, body: bool) -> ResolveTarget {
        let (host, path, method) = (
            self.host.clone(),
            self.path.clone(),
            method.as_str().to_string(),
        );
        if body {
            ResolveTarget::Body { host, path, method }
        } else {
            ResolveTarget::Http { host, path, method }
        }
    }
}

/// `/https/<host>/<path>?<query>` read into the upstream URL. A placeholder
/// anywhere in it, encoded or not, is refused: never in URLs. `/http/` is
/// read only with `allow_http` and only for a host on this machine.
pub(super) fn upstream_of(uri: &http::Uri, allow_http: bool) -> Result<Upstream, Refusal> {
    let bad = |message: &str| Refusal::new(StatusCode::BAD_REQUEST, "bad_request", message);
    let path = uri.path();
    let query = uri.query();
    let whole = format!("{path}?{}", query.unwrap_or_default());
    if carries_placeholder(&whole) {
        return Err(bad(
            "a placeholder in the URL is never sent: put it in a header or the body",
        ));
    }
    let (scheme, rest) = if let Some(rest) = path.strip_prefix("/https/") {
        ("https", rest)
    } else if let Some(rest) = path.strip_prefix("/http/") {
        if !allow_http {
            return Err(bad("/http/<host>/… is served only with --allow-http"));
        }
        ("http", rest)
    } else {
        return Err(bad("the path must be /https/<host>/<path>"));
    };
    let (authority, tail) = match rest.split_once('/') {
        Some((authority, tail)) => (authority, format!("/{tail}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty()
        || authority.contains(['@', '\\', '?', '#'])
        || authority.contains(char::is_whitespace)
    {
        return Err(bad("the path must be /https/<host>/<path>"));
    }
    let mut url = format!("{scheme}://{authority}{tail}");
    if let Some(query) = query {
        url.push('?');
        url.push_str(query);
    }
    // The URL as it will be sent: parsing collapses dot segments (`..`,
    // `%2e%2e`), and the grant is checked against that path, never the one
    // written — or `/v1/public/%2e%2e/charges` would pass a grant for
    // `/v1/public/*` and reach `/v1/charges`. A dot segment the parser does
    // not see (`..%2F`, `..;/`) would be sent as it is, for a server to
    // collapse: no grant covers such a path, and the agent hears why here.
    let url =
        reqwest::Url::parse(&url).map_err(|_| bad("the path must be /https/<host>/<path>"))?;
    if has_dot_segment(url.path()) {
        return Err(bad(&format!("the URL {}", Unshowable::DotSegment)));
    }
    // In the clear only to this machine, where nobody sits on the way: a
    // grant for any other host is used over TLS or not at all. The host
    // checked is the one connected to, as parsed.
    if scheme == "http" && !url.host_str().is_some_and(is_loopback_host) {
        return Err(bad(
            "/http/<host>/… is served only to this machine (localhost, 127.0.0.1, [::1]): call any other host at /https/<host>/…",
        ));
    }
    Ok(Upstream {
        host: self::authority(scheme, authority),
        path: url.path().to_string(),
        url: url.into(),
    })
}

/// A `Location` the upstream answered, addressed through this proxy:
/// resolved against `base` (the URL the request went to), an `http` or
/// `https` target becomes `/<scheme>/<host>[:<port>]<path>[?<query>]`, a path
/// on the proxy itself, so the client's next hop — followed by its own client
/// or rebuilt by hand — comes back here as a request of its own, with its own
/// grant check and the grant header still on the proxy's origin. Anything
/// else — another scheme, a value that is not a URL — is `None`, and the
/// header is dropped rather than handed over as a hop that would leave the
/// proxy. Credentials and a fragment in the URL are not carried.
pub(super) fn proxied_location(base: &str, location: &[u8]) -> Option<String> {
    let target = reqwest::Url::parse(base)
        .ok()?
        .join(std::str::from_utf8(location).ok()?)
        .ok()?;
    let scheme = target.scheme();
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let mut proxied = format!("/{scheme}/{}", target.host_str()?);
    if let Some(port) = target.port() {
        proxied.push_str(&format!(":{port}"));
    }
    proxied.push_str(target.path());
    if let Some(query) = target.query() {
        proxied.push('?');
        proxied.push_str(query);
    }
    Some(proxied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_upstream_is_read_from_the_path_prefix() {
        let uri: http::Uri = "/https/api.stripe.com/v1/balance?limit=3".parse().unwrap();
        let up = upstream_of(&uri, false).unwrap();
        assert_eq!(up.url, "https://api.stripe.com/v1/balance?limit=3");
        assert_eq!(
            (up.host.as_str(), up.path.as_str()),
            ("api.stripe.com", "/v1/balance")
        );

        let uri: http::Uri = "/https/API.Example.com:8443".parse().unwrap();
        let up = upstream_of(&uri, false).unwrap();
        assert_eq!(up.url, "https://api.example.com:8443/");
        assert_eq!(
            (up.host.as_str(), up.path.as_str()),
            ("api.example.com:8443", "/")
        );

        let uri: http::Uri = "/http/127.0.0.1:3000/x".parse().unwrap();
        assert_eq!(
            upstream_of(&uri, false).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(upstream_of(&uri, true).unwrap().host, "127.0.0.1:3000");
        let uri: http::Uri = "/https/API.stripe.com:443/v1".parse().unwrap();
        assert_eq!(upstream_of(&uri, false).unwrap().host, "api.stripe.com");
        // The host a grant is checked against is the one connected to.
        let uri: http::Uri = "/https/b%C3%BCcher.example/v1".parse().unwrap();
        let up = upstream_of(&uri, false).unwrap();
        assert_eq!(up.host, "xn--bcher-kva.example");
        assert_eq!(up.url, "https://xn--bcher-kva.example/v1");
        // The path checked is the path sent: dot segments, written or
        // percent-encoded, are collapsed before the grant sees it.
        for dotted in [
            "/https/api.stripe.com/v1/public/../charges",
            "/https/api.stripe.com/v1/public/%2e%2e/charges",
            "/https/api.stripe.com/v1/public/.%2E/./charges",
        ] {
            let up = upstream_of(&dotted.parse().unwrap(), false).unwrap();
            assert_eq!(up.path, "/v1/charges", "{dotted}");
            assert_eq!(up.url, "https://api.stripe.com/v1/charges", "{dotted}");
        }
        for bad in [
            "/v1/balance",
            "/https/",
            "/https//x",
            "/ftp/host/x",
            "/https/api.stripe.com/v1?key=rowel://lb/stripe/apiKey",
            "/https/api.stripe.com/rowel://lb/stripe/apiKey",
            "/https/api.stripe.com/v1?key=rowel%3A%2F%2Flb%2Fstripe%2FapiKey",
            "/https/user@host/x",
        ] {
            let uri: http::Uri = bad.parse().unwrap();
            assert_eq!(
                upstream_of(&uri, true).unwrap_err().status,
                StatusCode::BAD_REQUEST,
                "{bad}"
            );
        }
    }

    // What the URL parser leaves in the path for a server to collapse is
    // refused, saying so; an encoded slash with no dot segment is sent as
    // written, since that is how an API takes a name with a slash in it.
    #[test]
    fn a_dot_segment_the_url_parser_does_not_collapse_is_refused_and_named() {
        for dotted in [
            "..%2Fcharges",
            "%2e%2e%2fcharges",
            "..%5ccharges",
            "%252e%252e/charges",
            "..;x=y/charges",
        ] {
            let uri = format!("/https/api.stripe.com/v1/public/{dotted}");
            let refusal = upstream_of(&uri.parse().unwrap(), false).unwrap_err();
            assert_eq!(
                (refusal.status, refusal.error.as_str()),
                (StatusCode::BAD_REQUEST, "bad_request"),
                "{dotted}"
            );
            assert!(
                refusal
                    .message
                    .starts_with("the URL has a `.` or `..` segment"),
                "{}",
                refusal.message
            );
        }
        let uri = "/https/gitlab.com/api/v4/projects/group%2Fproject/issues?q=..%2Fx";
        let up = upstream_of(&uri.parse().unwrap(), false).unwrap();
        assert_eq!(up.path, "/api/v4/projects/group%2Fproject/issues");
        assert_eq!(
            up.url,
            "https://gitlab.com/api/v4/projects/group%2Fproject/issues?q=..%2Fx"
        );
    }

    // With the flag, `/http/` still reaches this machine only: a value for
    // any other host goes over TLS or not at all.
    #[test]
    fn http_is_served_only_to_this_machine() {
        for local in [
            "/http/localhost:3000/x",
            "/http/LocalHost/x",
            "/http/127.0.0.1:3000/x",
            "/http/127.8.9.10/x",
            "/http/[::1]:8080/x",
        ] {
            let up = upstream_of(&local.parse().unwrap(), true).unwrap();
            assert!(up.url.starts_with("http://"), "{local}");
        }
        for remote in [
            "/http/api.stripe.com/v1/balance",
            "/http/localhost.example.com/x",
            "/http/10.0.0.1/x",
            "/http/0.0.0.0:3000/x",
            "/http/[2001:db8::1]:8080/x",
        ] {
            let refusal = upstream_of(&remote.parse().unwrap(), true).unwrap_err();
            assert_eq!(
                (refusal.status, refusal.error.as_str()),
                (StatusCode::BAD_REQUEST, "bad_request"),
                "{remote}"
            );
        }
    }

    #[test]
    fn a_location_is_addressed_through_the_proxy_or_dropped() {
        let base = "https://api.stripe.com/v1/charges?limit=3";
        let proxied = |location: &str| proxied_location(base, location.as_bytes());
        for (location, expected) in [
            ("/v1/other?page=2", "/https/api.stripe.com/v1/other?page=2"),
            ("next", "/https/api.stripe.com/v1/next"),
            ("https://elsewhere.example/x", "/https/elsewhere.example/x"),
            ("https://API.example.com:443/x", "/https/api.example.com/x"),
            ("http://localhost:3000/cb#frag", "/http/localhost:3000/cb"),
            ("https://user:pw@example.com/x", "/https/example.com/x"),
            ("http://[::1]:8080/x", "/http/[::1]:8080/x"),
            ("//cdn.example/asset", "/https/cdn.example/asset"),
        ] {
            assert_eq!(proxied(location).as_deref(), Some(expected), "{location}");
        }
        for elsewhere in ["ftp://files.example/x", "javascript:alert(1)", "data:,x"] {
            assert_eq!(proxied(elsewhere), None, "{elsewhere}");
        }
        assert_eq!(proxied_location(base, b"/\xff"), None);
    }
}
