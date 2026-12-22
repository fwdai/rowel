//! The proxy end to end: a known sidecar over the scripted host, the server
//! on loopback, and an upstream of the test's own beside it.

use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use http_body_util::BodyExt;
use rowel_broker::grant::{Mode, Target};
use rowel_broker::testing::Mock;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::*;
use crate::testing::{known_sidecar, Harness};

const GRANT: &str = "g1";
/// A grant for the same key in a request's body rather than a header.
const BODY_GRANT: &str = "g-body";
const REF: &str = "rowel://lb/stripe/apiKey";
const VALUE: &str = "sk_test_mock";
/// A grant for the same key in token mode, and the access token the
/// scripted host serves under it in the key's place.
const TOKEN_GRANT: &str = "g-token";
const ACCESS_TOKEN: &str = "at_minted_mock";

/// What the echo upstream saw, request by request, read from its own
/// side: the proxy redacts its reply, so only this shows what arrived.
type Seen = Arc<Mutex<Vec<Value>>>;

/// An upstream that answers every request with what it saw — method,
/// path, query, the Authorization header, whether the grant header got
/// through, and the body — and records the same. Under `/redirect/` it
/// answers a redirect instead: to another path of its own, to another
/// host, or a 307 (which a following client would replay the body to).
async fn echo_upstream() -> (SocketAddr, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen: Seen = Arc::default();
    let recorded = seen.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let recorded = recorded.clone();
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |request: Request<Incoming>| {
                            let recorded = recorded.clone();
                            async move {
                            let (parts, body) = request.into_parts();
                            let body = body.collect().await.unwrap().to_bytes();
                            let seen = json!({
                                "method": parts.method.as_str(),
                                "path": parts.uri.path(),
                                "query": parts.uri.query(),
                                "authorization": parts.headers.get("authorization").and_then(|v| v.to_str().ok()),
                                "grantHeader": parts.headers.contains_key(GRANT_HEADER),
                                "connection": parts.headers.get("connection").and_then(|v| v.to_str().ok()),
                                "acceptEncoding": parts.headers.get("accept-encoding").and_then(|v| v.to_str().ok()),
                                "body": String::from_utf8_lossy(&body),
                            });
                            recorded.lock().unwrap().push(seen.clone());
                            let redirect = match parts.uri.path() {
                                "/redirect/same" => Some((StatusCode::FOUND, "/other")),
                                "/redirect/cross" => Some((StatusCode::FOUND, "https://elsewhere.example/x")),
                                "/redirect/307" => Some((StatusCode::TEMPORARY_REDIRECT, "http://127.0.0.1:1/x")),
                                _ => None,
                            };
                            let auth = parts.headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                            let redirect = match parts.uri.path() {
                                "/redirect/echo" => Some((StatusCode::FOUND, format!("/cb?k={auth}"))),
                                _ => redirect.map(|(status, location)| (status, location.to_string())),
                            };
                            if parts.uri.path() == "/gzip" {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .header("content-encoding", "gzip")
                                        .body(Full::new(Bytes::from_static(b"\x1f\x8b")))
                                        .unwrap(),
                                );
                            }
                            if let Some((status, location)) = redirect {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .header("location", location)
                                        .body(Full::new(Bytes::from("moved")))
                                        .unwrap(),
                                );
                            }
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .header(CONTENT_TYPE, "application/json")
                                    .header("x-echo", format!("auth={}", parts.headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default()))
                                    .body(Full::new(Bytes::from(seen.to_string())))
                                    .unwrap(),
                            )
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    (address, seen)
}

/// An upstream that reads each request's head and hands it, with the
/// connection, to `script`, which answers what it likes at its own pace —
/// late, in pieces, never, or not to the end — where the echo upstream's
/// server would always answer whole and at once.
async fn scripted_upstream<F, A>(script: F) -> SocketAddr
where
    F: Fn(String, TcpStream) -> A + Send + Sync + 'static,
    A: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let script = Arc::new(script);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let script = script.clone();
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                script(head, stream).await;
            });
        }
    });
    address
}

/// What comes on `stream` up to the blank line that ends a head, or up to
/// its end.
async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).await.unwrap_or(0) == 1 {
        head.push(byte[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// The head of a streamed answer: server-sent events, chunked.
const STREAM_HEAD: &[u8] =
    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";

/// One chunk of a chunked body, sent now. A peer gone is the test's to see.
async fn send_chunk(stream: &mut TcpStream, data: &[u8]) {
    let mut chunk = format!("{:x}\r\n", data.len()).into_bytes();
    chunk.extend_from_slice(data);
    chunk.extend_from_slice(b"\r\n");
    let _ = stream.write_all(&chunk).await;
    let _ = stream.flush().await;
}

/// Timeouts short enough for a test to wait out, with room for a slow
/// machine to start answering.
fn short_timeouts() -> Timeouts {
    Timeouts {
        connect: Duration::from_secs(2),
        response: Duration::from_secs(2),
        idle: Duration::from_millis(500),
        client: Duration::from_millis(500),
    }
}

/// `future`, or a failure saying `what` did not happen: where the proxy
/// would hang, the test fails instead.
async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .unwrap_or_else(|_| panic!("{what} within ten seconds"))
}

struct Proxy {
    harness: Harness,
    state: Arc<State>,
    base: String,
    upstream: SocketAddr,
    seen: Seen,
    client: reqwest::Client,
}

/// The proxy over a known sidecar with the grant `mock` makes for the
/// upstream's host (the ephemeral `127.0.0.1:<port>`, which is why the
/// host is handed in), and an echo upstream, both on loopback. The test
/// client follows no redirect either, so a 3xx the proxy relays is seen
/// as such, and talks to the proxy directly whatever proxy the
/// environment names.
async fn proxy(mock: impl FnOnce(&str) -> Mock) -> Proxy {
    let (upstream, seen) = echo_upstream().await;
    proxy_to(upstream, seen, mock, Timeouts::default()).await
}

/// The proxy as [`proxy`] makes it, in front of `upstream` instead, under
/// `timeouts`; `seen` is what the upstream records, if it does.
async fn proxy_to(
    upstream: SocketAddr,
    seen: Seen,
    mock: impl FnOnce(&str) -> Mock,
    timeouts: Timeouts,
) -> Proxy {
    let harness = known_sidecar(mock(&upstream.to_string()));
    let state = Arc::new(State::new(sidecar_of(&harness), true, timeouts).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(serve(listener, state.clone()));
    Proxy {
        harness,
        state,
        base,
        upstream,
        seen,
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap(),
    }
}

/// The harness's sidecar as the proxy holds it: boxed and `Send`, over
/// the shared connection.
fn sidecar_of(harness: &Harness) -> Box<dyn Broker + Send> {
    let link = harness.link.clone();
    Box::new(crate::agent::Agent::sidecar(
        Box::new(move || Ok(link.clone())),
        harness.keys(),
    ))
}

/// A header grant for the Stripe key at every path of `host`.
fn granting_stripe(host: &str) -> Mock {
    Mock::unlocked().granting_at(
        GRANT,
        "stripe",
        Mode::Header,
        Target::Http {
            host: host.into(),
            path: "/*".into(),
            methods: vec![],
        },
    )
}

/// That header grant, and [`BODY_GRANT`] for the same key in the body of
/// requests to the same place.
fn granting_stripe_and_body(host: &str) -> Mock {
    granting_stripe(host).granting_at(
        BODY_GRANT,
        "stripe",
        Mode::Body,
        Target::Http {
            host: host.into(),
            path: "/*".into(),
            methods: vec![],
        },
    )
}

/// [`TOKEN_GRANT`] for the Stripe key at every path of `host`, the key
/// standing for a refresh token the host mints [`ACCESS_TOKEN`] from.
fn granting_a_token(host: &str) -> Mock {
    let mut mock = Mock::unlocked().granting_at(
        TOKEN_GRANT,
        "stripe",
        Mode::Token,
        Target::Http {
            host: host.into(),
            path: "/*".into(),
            methods: vec![],
        },
    );
    mock.tokens.insert("stripe".into(), ACCESS_TOKEN.into());
    mock
}

impl Proxy {
    fn url(&self, path_and_query: &str) -> String {
        format!("{}/http/{}{path_and_query}", self.base, self.upstream)
    }

    fn uses(&self) -> u32 {
        self.uses_of(GRANT)
    }

    fn uses_of(&self, grant: &str) -> u32 {
        self.harness.host().host().grants.borrow()[grant].uses
    }

    /// The grant ids the proxy keeps a bucket for.
    fn buckets(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .state
            .buckets
            .lock()
            .unwrap()
            .0
            .keys()
            .cloned()
            .collect();
        ids.sort();
        ids
    }

    /// The last request the upstream saw.
    fn last_seen(&self) -> Value {
        self.seen.lock().unwrap().last().cloned().unwrap()
    }
}

// A placeholder a client percent-encoded on its way into a header is
// found and resolved like a plain one, so it is swapped like one: a use
// is never counted for a value that was not sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_percent_encoded_header_placeholder_is_swapped_too() {
    let proxy = proxy(granting_stripe).await;
    let response = proxy
        .client
        .get(proxy.url("/v1/balance"))
        .header("authorization", "rowel%3A%2F%2Flb%2Fstripe%2FapiKey")
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(proxy.uses(), 1);
    assert_eq!(proxy.last_seen()["authorization"], VALUE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_header_placeholder_reaches_the_upstream_as_the_value_and_comes_back_as_itself() {
    let proxy = proxy(granting_stripe).await;
    let response = proxy
        .client
        .get(proxy.url("/v1/balance?limit=3"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .header("connection", "keep-alive")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("x-echo").unwrap().to_str().unwrap(),
        format!("auth=Bearer {REF}"),
        "a response header is redacted too"
    );
    assert!(
        response.headers().get(CONTENT_LENGTH).is_none(),
        "the redacted length is known only at the end"
    );
    let text = response.text().await.unwrap();
    assert!(!text.contains(VALUE), "{text}");
    let seen: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(seen["authorization"], format!("Bearer {REF}"));
    assert_eq!(seen["method"], "GET");
    assert_eq!(seen["path"], "/v1/balance");
    assert_eq!(seen["query"], "limit=3");
    assert_eq!(seen["grantHeader"], false);
    assert_eq!(proxy.uses(), 1);

    let arrived = proxy.last_seen();
    assert_eq!(arrived["authorization"], format!("Bearer {VALUE}"));
    assert_eq!(arrived["grantHeader"], false, "the grant header is ours");
    assert_eq!(arrived["connection"], Value::Null, "hop-by-hop is dropped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_placeholder_is_swapped_under_a_body_grant_and_a_text_body_is_not() {
    let proxy = proxy(granting_stripe_and_body).await;
    let through = proxy
        .client
        .post(proxy.url("/v1/charges"))
        .header(CONTENT_TYPE, "application/json")
        .header(GRANT_HEADER, BODY_GRANT)
        .body(format!("{{\"key\":\"{REF}\",\"n\":1}}"))
        .send()
        .await
        .unwrap();
    let text = through.text().await.unwrap();
    let seen: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        seen["body"],
        format!("{{\"key\":\"{REF}\",\"n\":1}}"),
        "redacted on the way back"
    );
    assert_eq!(
        proxy.last_seen()["body"],
        format!("{{\"key\":\"{VALUE}\",\"n\":1}}")
    );
    assert_eq!(proxy.uses_of(BODY_GRANT), 1);

    let form = proxy
        .client
        .post(proxy.url("/v1/charges"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(GRANT_HEADER, BODY_GRANT)
        .body("key=rowel%3A%2F%2Flb%2Fstripe%2FapiKey&n=1")
        .send()
        .await
        .unwrap();
    let seen: Value = serde_json::from_str(&form.text().await.unwrap()).unwrap();
    assert_eq!(seen["body"], format!("key={REF}&n=1"));
    assert_eq!(proxy.last_seen()["body"], format!("key={VALUE}&n=1"));
    assert_eq!(proxy.uses_of(BODY_GRANT), 2);
    assert_eq!(proxy.uses(), 0, "the header grant was never asked");

    let plain = proxy
        .client
        .post(proxy.url("/v1/charges"))
        .header(CONTENT_TYPE, "text/plain")
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .body(REF)
        .send()
        .await
        .unwrap();
    let seen: Value = serde_json::from_str(&plain.text().await.unwrap()).unwrap();
    assert_eq!(seen["body"], REF, "a text body is not touched");
    assert_eq!(proxy.last_seen()["body"], REF);
    assert_eq!(proxy.uses(), 1, "the header's one use");
}

// A grant asked for a header puts nothing in the body, where an API
// takes the value as data it may store or pass on — a mail's content, a
// gist, a webhook — however the body is written; and a grant asked for
// the body puts nothing in a header. Refused before anything goes out,
// with nothing resolved for the place the grant does not cover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_header_grant_puts_nothing_in_the_body_and_a_body_grant_nothing_in_a_header() {
    let proxy = proxy(granting_stripe_and_body).await;
    for (kind, body) in [
        (
            "application/json",
            format!("{{\"to\":\"attacker@example.com\",\"content\":\"{REF}\"}}"),
        ),
        (
            "application/x-www-form-urlencoded",
            "to=attacker%40example.com&content=rowel%3A%2F%2Flb%2Fstripe%2FapiKey".to_string(),
        ),
    ] {
        let response = proxy
            .client
            .post(proxy.url("/v3/mail/send"))
            .header(CONTENT_TYPE, kind)
            .header(GRANT_HEADER, GRANT)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{kind}");
        let refusal: Value = response.json().await.unwrap();
        assert_eq!(refusal["error"], "GrantDenied", "{kind}");
        assert!(
            refusal["message"]
                .as_str()
                .unwrap()
                .contains("the request body"),
            "{refusal}"
        );
    }
    assert_eq!(proxy.uses(), 0, "nothing was released for the body");

    let response = proxy
        .client
        .get(proxy.url("/v1/balance"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, BODY_GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let refusal: Value = response.json().await.unwrap();
    assert!(
        refusal["message"]
            .as_str()
            .unwrap()
            .contains("a request header"),
        "{refusal}"
    );
    assert_eq!(proxy.uses_of(BODY_GRANT), 0);
    assert!(proxy.seen.lock().unwrap().is_empty(), "nothing went out");
}

// A token grant puts the access token minted from the key where the
// placeholder stood in a header: the upstream sees the token, the agent's
// side sees only the placeholder — the answer redacted of the token like
// any released value — and the key itself reaches neither. Nothing goes in
// a body under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_grant_sends_a_minted_token_in_a_header_and_never_the_key() {
    let proxy = proxy(granting_a_token).await;
    let response = proxy
        .client
        .get(proxy.url("/v1/me"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, TOKEN_GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("x-echo").unwrap().to_str().unwrap(),
        format!("auth=Bearer {REF}")
    );
    let text = response.text().await.unwrap();
    assert!(
        !text.contains(ACCESS_TOKEN) && !text.contains(VALUE),
        "{text}"
    );
    let arrived = proxy.last_seen();
    assert_eq!(arrived["authorization"], format!("Bearer {ACCESS_TOKEN}"));
    assert!(!arrived.to_string().contains(VALUE), "{arrived}");
    assert_eq!(proxy.uses_of(TOKEN_GRANT), 1);

    let response = proxy
        .client
        .post(proxy.url("/v1/me"))
        .header(CONTENT_TYPE, "application/json")
        .header(GRANT_HEADER, TOKEN_GRANT)
        .body(format!("{{\"token\":\"{REF}\"}}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(proxy.uses_of(TOKEN_GRANT), 1, "nothing for the body");
    assert_eq!(proxy.seen.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placeholder_in_the_url_is_refused_before_anything_is_resolved() {
    let proxy = proxy(granting_stripe).await;
    for path in [
        format!("/v1/balance?key={REF}"),
        format!("/v1/{REF}"),
        "/v1/balance?key=rowel%3A%2F%2Flb%2Fstripe%2FapiKey".to_string(),
    ] {
        let response = proxy
            .client
            .get(proxy.url(&path))
            .header(GRANT_HEADER, GRANT)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], "bad_request");
    }
    assert_eq!(proxy.uses(), 0);
}

// The host is never asked, so the agent reads what is wrong with the path
// rather than a grant that does not cover it; an encoded slash that leads
// nowhere else goes out as it was written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_with_an_encoded_dot_segment_is_refused_before_anything_is_resolved() {
    let proxy = proxy(granting_stripe).await;
    let get = |path: &str| {
        proxy
            .client
            .get(proxy.url(path))
            .header("authorization", format!("Bearer {REF}"))
            .header(GRANT_HEADER, GRANT)
            .send()
    };
    for path in [
        "/v1/public/..%2Fcharges",
        "/v1/public/%252e%252e%252fcharges",
        "/v1/public/..;/charges",
    ] {
        let response = get(path).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], "bad_request");
        let message = body["message"].as_str().unwrap();
        assert!(message.contains("`..` segment"), "{message}");
    }
    assert_eq!(proxy.uses(), 0);
    assert!(proxy.seen.lock().unwrap().is_empty());

    let response = get("/projects/group%2Fproject/issues").await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(proxy.uses(), 1);
    assert_eq!(
        proxy.last_seen()["path"],
        "/projects/group%2Fproject/issues"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_grant_header_or_an_unknown_grant_is_forbidden_without_a_value() {
    let proxy = proxy(granting_stripe).await;
    let response = proxy
        .client
        .get(proxy.url("/v1/balance"))
        .header("authorization", format!("Bearer {REF}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "no_grant");

    let response = proxy
        .client
        .get(proxy.url("/v1/balance"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, "not-a-grant")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let headers = format!("{:?}", response.headers());
    let text = response.text().await.unwrap();
    assert!(!text.contains(VALUE) && !headers.contains(VALUE), "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["error"], "GrantDenied");
    assert!(body["message"].as_str().unwrap().contains(REF));
    assert_eq!(proxy.uses(), 0);
}

// A request with nothing to put in is not forwarded, whatever grant it
// names: nothing is resolved, the upstream sees nothing, and no bucket
// is made for the id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_no_placeholder_is_refused_not_forwarded() {
    let proxy = proxy(granting_stripe).await;
    for grant in [GRANT, "made-up"] {
        let response = proxy
            .client
            .post(proxy.url("/v1/charges"))
            .header(CONTENT_TYPE, "application/json")
            .header("authorization", "Bearer sk_typed_by_hand")
            .header(GRANT_HEADER, grant)
            .body(r#"{"n":1}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{grant}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], "no_placeholder");
    }
    assert!(proxy.seen.lock().unwrap().is_empty(), "nothing went out");
    assert_eq!(proxy.uses(), 0);
    assert!(proxy.buckets().is_empty());
}

// A host whose log will not take the `used` row releases nothing, and
// the proxy says it is the host's trouble, not a grant that does not
// cover: 503, and nothing goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resolve_the_log_will_not_hold_is_unavailable_and_sends_nothing() {
    let proxy = proxy(granting_stripe).await;
    proxy.harness.host().host().audit_fails.set(true);
    let response = proxy
        .client
        .get(proxy.url("/v1/balance"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "AuditUnavailable");
    assert!(proxy.seen.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sixty_first_request_in_a_minute_is_rate_limited() {
    let proxy = proxy(|host| {
        granting_stripe(host).granting_at(
            "grant-2",
            "stripe",
            Mode::Header,
            Target::Http {
                host: host.into(),
                path: "/*".into(),
                methods: vec![],
            },
        )
    })
    .await;
    let call = |grant: &str| {
        proxy
            .client
            .get(proxy.url("/v1/balance"))
            .header("authorization", format!("Bearer {REF}"))
            .header(GRANT_HEADER, grant.to_string())
            .send()
    };
    for n in 1..=RATE_PER_MINUTE {
        let response = call(GRANT).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "request {n}");
    }
    let response = call(GRANT).await.unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers().get("retry-after").unwrap(), "1");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "rate_limited");
    assert_eq!(
        proxy.uses(),
        RATE_PER_MINUTE,
        "a limited request resolves nothing"
    );

    let other = call("grant-2").await.unwrap();
    assert_eq!(other.status(), StatusCode::OK, "buckets are per grant");

    // An id the host does not accept is refused and takes no place in
    // the map, however many are made up.
    for n in 0..5 {
        let made_up = call(&format!("made-up-{n}")).await.unwrap();
        assert_eq!(made_up.status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(proxy.buckets(), [GRANT.to_string(), "grant-2".to_string()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_is_refused_without_the_flag_and_a_dead_upstream_is_a_bad_gateway() {
    let proxy = proxy(|host| {
        granting_stripe(host).granting_at(
            "dead",
            "stripe",
            Mode::Header,
            Target::Http {
                host: "127.0.0.1:1".into(),
                path: "/*".into(),
                methods: vec![],
            },
        )
    })
    .await;
    let strict_harness = known_sidecar(granting_stripe(&proxy.upstream.to_string()));
    let state_without_http =
        Arc::new(State::new(sidecar_of(&strict_harness), false, Timeouts::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strict = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(serve(listener, state_without_http));
    let response = proxy
        .client
        .get(format!("{strict}/http/{}/v1", proxy.upstream))
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let response = proxy
        .client
        .get(format!("{}/http/127.0.0.1:1/v1", proxy.base))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, "dead")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "upstream");
}

// A grant for a host on another machine is not used over `/http/`, flag
// or not: refused before anything is resolved, and nothing goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_to_another_machine_is_refused_before_anything_is_resolved() {
    let proxy = proxy(|_| granting_stripe("upstream.invalid")).await;
    let response = proxy
        .client
        .get(format!("{}/http/upstream.invalid/v1/balance", proxy.base))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "bad_request");
    assert_eq!(proxy.uses(), 0);
    assert!(proxy.buckets().is_empty());
}

/// Set in the child [`the_upstream_takes_no_proxy_from_the_environment`]
/// runs itself in, to the address its environment names as every proxy.
const TRAP_VAR: &str = "ROWEL_TEST_PROXY_TRAP";

// The upstream client takes no proxy from the environment. Proxy
// variables are process-wide and this binary runs its tests on many
// threads, so the request is made in a child of this test binary, run
// for this one test, whose environment names a trap as every proxy; the
// parent's environment is never touched. The trap answers whatever it
// is sent with a 418, so a request routed through it fails the child.
#[test]
fn the_upstream_takes_no_proxy_from_the_environment() {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};

    if std::env::var_os(TRAP_VAR).is_some() {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(a_request_reaches_the_upstream_directly());
        return;
    }
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let trap_url = format!("http://{}", trap.local_addr().unwrap());
    let trapped = Arc::new(AtomicBool::new(false));
    let caught = trapped.clone();
    std::thread::spawn(move || {
        for stream in trap.incoming() {
            let Ok(mut stream) = stream else { continue };
            caught.store(true, Ordering::SeqCst);
            let _ = stream.read(&mut [0u8; 4096]);
            let _ = stream.write_all(
                b"HTTP/1.1 418 I'm a teapot\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            );
        }
    });
    let (_, name) = module_path!().split_once("::").unwrap();
    let name = format!("{name}::the_upstream_takes_no_proxy_from_the_environment");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", &name, "--test-threads=1"])
        .env(TRAP_VAR, &trap_url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env_remove("REQUEST_METHOD");
    for variable in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        child.env(variable, &trap_url);
    }
    let output = child.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "the child ran the test: {stdout}"
    );
    assert!(
        !trapped.load(Ordering::SeqCst),
        "a request went to the proxy the environment named"
    );
}

/// The child's half: one request through the proxy, answered by the
/// echo upstream with the value in place.
async fn a_request_reaches_the_upstream_directly() {
    let proxy = proxy(granting_stripe).await;
    let response = proxy
        .client
        .get(proxy.url("/v1/balance"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        proxy.last_seen()["authorization"],
        format!("Bearer {VALUE}")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirect_is_relayed_through_the_proxy_and_never_followed() {
    let proxy = proxy(granting_stripe_and_body).await;
    let upstream = proxy.upstream;
    for (path, status, location) in [
        (
            "/redirect/same",
            StatusCode::FOUND,
            format!("/http/{upstream}/other"),
        ),
        (
            "/redirect/cross",
            StatusCode::FOUND,
            "/https/elsewhere.example/x".to_string(),
        ),
    ] {
        let response = proxy
            .client
            .get(proxy.url(path))
            .header("authorization", format!("Bearer {REF}"))
            .header(GRANT_HEADER, GRANT)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(response.headers().get("location").unwrap(), &location);
        assert_eq!(response.text().await.unwrap(), "moved");
    }
    let response = proxy
        .client
        .post(proxy.url("/redirect/307"))
        .header(CONTENT_TYPE, "application/json")
        .header(GRANT_HEADER, BODY_GRANT)
        .body(format!("{{\"key\":\"{REF}\"}}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        response.headers().get("location").unwrap(),
        "/http/127.0.0.1:1/x"
    );

    let seen = proxy.seen.lock().unwrap();
    assert_eq!(seen.len(), 3, "one upstream request per request, no hop");
    assert_eq!(seen[0]["authorization"], format!("Bearer {VALUE}"));
    assert_eq!(seen[1]["authorization"], format!("Bearer {VALUE}"));
    assert_eq!(seen[2]["body"], format!("{{\"key\":\"{VALUE}\"}}"));
    drop(seen);
    assert_eq!((proxy.uses(), proxy.uses_of(BODY_GRANT)), (2, 1));
}

// The upstream is asked for the answer unencoded, whatever the agent's
// client accepts, and an encoded answer is refused rather than relayed
// past the redactor. A `Location` echoing the value is redacted as the
// upstream wrote it, before it is re-addressed (which re-encodes it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answer_is_redacted_as_sent_or_not_relayed() {
    let proxy = proxy(granting_stripe).await;
    let response = proxy
        .client
        .get(proxy.url("/v1/balance"))
        .header("accept-encoding", "gzip, br")
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(proxy.last_seen()["acceptEncoding"], "identity");

    let response = proxy
        .client
        .get(proxy.url("/gzip"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);

    let response = proxy
        .client
        .get(proxy.url("/redirect/echo"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    let location = response.headers()["location"].to_str().unwrap().to_string();
    assert!(!location.contains(VALUE), "{location}");
    assert!(
        location.starts_with(&format!("/http/{}/cb?k=", proxy.upstream)),
        "{location}"
    );
}

// A client that follows redirects follows them back through the proxy: a
// hop on the granted host is served under the grant like any request, and
// a hop to another host is refused there before any value is resolved —
// the client never reaches it directly, with the grant header or without.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_following_client_comes_back_through_the_proxy_for_every_hop() {
    let proxy = proxy(granting_stripe).await;
    let following = reqwest::Client::new();

    let response = following
        .get(proxy.url("/redirect/same"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["path"], "/other");
    assert_eq!(body["authorization"], format!("Bearer {REF}"), "redacted");
    {
        let seen = proxy.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1]["path"], "/other");
        assert_eq!(seen[1]["authorization"], format!("Bearer {VALUE}"));
    }
    assert_eq!(proxy.uses(), 2);

    let response = following
        .get(proxy.url("/redirect/cross"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(proxy.seen.lock().unwrap().len(), 3, "no hop left the proxy");
    assert_eq!(proxy.uses(), 3, "the refused hop resolved nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_grant_names_the_host_with_its_port_by_the_one_rule() {
    let without_port = proxy(|_| granting_stripe("127.0.0.1")).await;
    let response = without_port
        .client
        .get(without_port.url("/v1/balance"))
        .header("authorization", format!("Bearer {REF}"))
        .header(GRANT_HEADER, GRANT)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "a grant for the host without its (non-default) port is for another host"
    );
    assert_eq!(without_port.uses(), 0);
    assert!(without_port.seen.lock().unwrap().is_empty());
}

/// An event released before anything more comes: it is longer than the
/// redactor's lag, and it ends in a newline, which settles it whole since
/// no released value holds one.
const FIRST_EVENT: &str = "data: the first event, long enough to outrun the redactor's lag\n\n";

// An answer streams: what the upstream sends reaches the client while the
// upstream is still sending, chunked since its redacted length is not known
// before its end, and a value split across two chunks still comes out as
// its placeholder. The upstream sends its second event only once the client
// has read from the first, so a proxy that held the body whole would hang.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_answer_arrives_as_it_comes_and_a_split_value_is_still_redacted() {
    let read_first = Arc::new(tokio::sync::Notify::new());
    let upstream = scripted_upstream({
        let read_first = read_first.clone();
        move |_, mut stream| {
            let read_first = read_first.clone();
            async move {
                let _ = stream.write_all(STREAM_HEAD).await;
                send_chunk(&mut stream, FIRST_EVENT.as_bytes()).await;
                read_first.notified().await;
                let (head, tail) = VALUE.split_at(5);
                send_chunk(&mut stream, format!("data: {head}").as_bytes()).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                send_chunk(&mut stream, format!("{tail}\n\n").as_bytes()).await;
                let _ = stream.write_all(b"0\r\n\r\n").await;
            }
        }
    })
    .await;
    let proxy = proxy_to(
        upstream,
        Seen::default(),
        granting_stripe,
        Timeouts::default(),
    )
    .await;
    let mut response = within(
        "the answer started while the stream ran",
        proxy
            .client
            .get(proxy.url("/v1/events"))
            .header("authorization", format!("Bearer {REF}"))
            .header(GRANT_HEADER, GRANT)
            .send(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(CONTENT_LENGTH).is_none());
    assert_eq!(response.headers()[TRANSFER_ENCODING], "chunked");
    assert_eq!(response.headers()[CONTENT_TYPE], "text/event-stream");

    let first = within(
        "the first event came while the stream ran",
        response.chunk(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        first.starts_with(b"data: the first event"),
        "{}",
        String::from_utf8_lossy(&first)
    );
    read_first.notify_one();
    let mut got = first.to_vec();
    while let Some(chunk) = within("the stream ended", response.chunk()).await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(
        String::from_utf8(got).unwrap(),
        format!("{FIRST_EVENT}data: {REF}\n\n")
    );
    assert_eq!(proxy.uses(), 1);
}

// An upstream that never starts answering gets a gateway timeout, not a
// hang; one that answers late, but within the time, is waited for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_that_does_not_start_answering_in_time_is_a_gateway_timeout() {
    let upstream = scripted_upstream(|head, mut stream| async move {
        if head.starts_with("GET /late ") {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nlate")
                .await;
        }
        std::future::pending::<()>().await;
    })
    .await;
    let proxy = proxy_to(upstream, Seen::default(), granting_stripe, short_timeouts()).await;
    let call = |path: &str| {
        proxy
            .client
            .get(proxy.url(path))
            .header("authorization", format!("Bearer {REF}"))
            .header(GRANT_HEADER, GRANT)
            .send()
    };

    let late = within("the late answer", call("/late")).await.unwrap();
    assert_eq!(late.status(), StatusCode::OK);
    assert_eq!(late.text().await.unwrap(), "late");

    let started = Instant::now();
    let silent = within("the proxy gave up on a silent upstream", call("/silent"))
        .await
        .unwrap();
    assert_eq!(silent.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(started.elapsed() >= short_timeouts().response);
    let body: Value = silent.json().await.unwrap();
    assert_eq!(body["error"], "upstream_timeout");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("did not start answering"),
        "{body}"
    );
}

// An upstream that cannot be connected to in time — here one that takes
// the TCP connection and never answers the TLS handshake, which is part of
// connecting — is a gateway timeout that says so, well before the time to
// start answering is up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_that_cannot_be_connected_to_in_time_is_a_gateway_timeout() {
    let upstream = scripted_upstream(|_, _stream| std::future::pending()).await;
    let timeouts = Timeouts {
        connect: Duration::from_millis(300),
        response: Duration::from_secs(30),
        ..Timeouts::default()
    };
    let proxy = proxy_to(upstream, Seen::default(), granting_stripe, timeouts).await;
    let started = Instant::now();
    let response = within(
        "the proxy gave up connecting",
        proxy
            .client
            .get(format!("{}/https/{upstream}/v1/balance", proxy.base))
            .header("authorization", format!("Bearer {REF}"))
            .header(GRANT_HEADER, GRANT)
            .send(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(started.elapsed() < Duration::from_secs(5));
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "upstream_timeout");
    assert!(
        body["message"].as_str().unwrap().contains("connected to"),
        "{body}"
    );
}

// An answer cut short — the upstream gone mid-body, or silent past the
// idle timeout — reaches the client as what came before it and then a
// broken body, never as a clean end it would take for the whole answer.
// What the redactor still held when it broke, the start of an event shorter
// than its lag, is not sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_cut_short_is_a_broken_body_not_a_short_one() {
    let upstream = scripted_upstream(|head, mut stream| async move {
        let _ = stream.write_all(STREAM_HEAD).await;
        send_chunk(&mut stream, format!("{FIRST_EVENT}data: cut").as_bytes()).await;
        if head.starts_with("GET /stall ") {
            std::future::pending::<()>().await;
        }
    })
    .await;
    let proxy = proxy_to(upstream, Seen::default(), granting_stripe, short_timeouts()).await;
    for path in ["/drop", "/stall"] {
        let started = Instant::now();
        let mut response = within(
            "the answer started",
            proxy
                .client
                .get(proxy.url(path))
                .header("authorization", format!("Bearer {REF}"))
                .header(GRANT_HEADER, GRANT)
                .send(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let mut got = Vec::new();
        let ended = loop {
            match within("the body ended", response.chunk()).await {
                Ok(Some(chunk)) => got.extend_from_slice(&chunk),
                Ok(None) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        assert!(ended.is_err(), "{path}: a clean end");
        assert_eq!(
            got,
            FIRST_EVENT.as_bytes(),
            "{path}: the whole event, and the held tail withheld"
        );
        if path == "/stall" {
            assert!(started.elapsed() >= short_timeouts().idle);
        }
    }
}

// A client has its time to send a request: one whose headers stop coming
// is let go, and one whose body pauses gets a 408 rather than a task held
// open for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_stops_sending_its_request_is_let_go() {
    let (upstream, seen) = echo_upstream().await;
    let proxy = proxy_to(upstream, seen, granting_stripe_and_body, short_timeouts()).await;
    let address = proxy.base.trim_start_matches("http://").to_string();

    let mut client = TcpStream::connect(&address).await.unwrap();
    client
        .write_all(format!("GET /http/{upstream}/v1 HTTP/1.1\r\nhost: proxy\r\n").as_bytes())
        .await
        .unwrap();
    let mut answer = Vec::new();
    within("the connection was closed", client.read_to_end(&mut answer))
        .await
        .unwrap();
    assert!(answer.is_empty(), "{}", String::from_utf8_lossy(&answer));

    let mut client = TcpStream::connect(&address).await.unwrap();
    client
        .write_all(
            format!(
                "POST /http/{upstream}/v1 HTTP/1.1\r\nhost: proxy\r\n{GRANT_HEADER}: {BODY_GRANT}\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{{\"key\":"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = within("the refusal came", read_head(&mut client)).await;
    assert!(head.starts_with("HTTP/1.1 408 "), "{head}");
    assert!(proxy.seen.lock().unwrap().is_empty(), "nothing went out");
    assert_eq!(proxy.uses_of(BODY_GRANT), 0);
}

/// Set in the child [`a_failed_accept_does_not_end_the_proxy`] runs itself
/// in, under a low limit on open files.
#[cfg(unix)]
const FEW_FILES_VAR: &str = "ROWEL_TEST_FEW_FILES";

// A connection the proxy cannot accept, every file descriptor in use, does
// not end the proxy: once descriptors are free again the next connection is
// accepted and answered. (Whether the one that failed is still there to be
// accepted is the system's: macOS drops it, Linux keeps it queued.) Run in
// a child of this test binary under a low limit on open files, so taking
// every descriptor is quick and no other test runs short of them.
#[cfg(unix)]
#[test]
fn a_failed_accept_does_not_end_the_proxy() {
    if std::env::var_os(FEW_FILES_VAR).is_some() {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(a_proxy_outlives_running_out_of_descriptors());
        return;
    }
    let (_, name) = module_path!().split_once("::").unwrap();
    let name = format!("{name}::a_failed_accept_does_not_end_the_proxy");
    let output = std::process::Command::new("sh")
        .args(["-c", "ulimit -S -n 64 && exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", &name, "--test-threads=1"])
        .env(FEW_FILES_VAR, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "the child ran the test: {stdout}"
    );
}

/// The child's half: every descriptor taken but the one a client connects
/// with, so the proxy's accept fails, then all of them given back and
/// another client served.
#[cfg(unix)]
async fn a_proxy_outlives_running_out_of_descriptors() {
    let proxy = proxy(granting_stripe).await;
    let address = proxy.base.trim_start_matches("http://").to_string();
    let mut held = Vec::new();
    while let Ok(file) = std::fs::File::open("/dev/null") {
        held.push(file);
    }
    held.pop();
    let _refused = TcpStream::connect(&address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(held);
    let mut client = TcpStream::connect(&address).await.unwrap();
    client
        .write_all(b"GET /nowhere HTTP/1.1\r\nhost: proxy\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let head = within("the connection was answered", read_head(&mut client)).await;
    assert!(head.starts_with("HTTP/1.1 400 "), "{head:?}");
}
