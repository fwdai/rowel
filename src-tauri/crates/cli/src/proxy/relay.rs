//! One request carried to its upstream with the values in place, and the
//! answer brought back with them redacted as it streams.

use std::error::Error;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, HOST,
    LOCATION,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use rowel_broker::grant::{ResolveContext, ResolveTarget};
use rowel_broker::protocol::Code;
use rowel_broker::reference::Reference;
use zeroize::Zeroizing;

use super::address::{proxied_location, upstream_of};
use super::limit::take_token;
use super::placeholder::{distinct, placeholders_in, placement_of, replaced, Found, Placement};
use super::{Refusal, State, GRANT_HEADER, MAX_BODY};
use crate::agent::AgentError;
use crate::redact::Redactor;

/// The body of a relayed answer: the upstream's, held to the idle timeout
/// and redacted on its way.
pub(super) type Relayed = Redacted<Idle<reqwest::Body>>;

/// Resolve what the request carries and send it on, then bring the answer
/// back with the released values redacted: the status and headers once the
/// upstream has sent them, the body as it comes.
pub(super) async fn relay(
    request: Request<Incoming>,
    state: &Arc<State>,
) -> Result<Response<Relayed>, Refusal> {
    let (parts, body) = request.into_parts();
    let upstream = upstream_of(&parts.uri, state.allow_http)?;
    let grant = parts
        .headers
        .get(GRANT_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            Refusal::new(
                StatusCode::FORBIDDEN,
                "no_grant",
                "the X-Rowel-Grant header must name the grant this request runs under",
            )
        })?
        .to_string();
    let counted = take_token(state, &grant, false)?;

    let client = state.timeouts.client;
    let body = Limited::new(Idle::new(body, client), MAX_BODY)
        .collect()
        .await
        .map_err(|error| {
            if timed_out(&*error) {
                Refusal::new(
                    StatusCode::REQUEST_TIMEOUT,
                    "request_timeout",
                    format!(
                        "the body stopped coming for {} seconds before its end",
                        client.as_secs()
                    ),
                )
            } else {
                Refusal::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body_too_large",
                    format!("the body must be at most {MAX_BODY} bytes"),
                )
            }
        })?
        .to_bytes();

    // What the request names: every distinct placeholder in its headers and
    // — for a JSON or form body — in its body, each resolved once for where
    // it goes: one in a header for a header of this request (`header`), one
    // in the body for its body (`body`), and one in both for both. The app
    // refuses a place the grant was not asked for, so a header grant never
    // sends its value as data to an endpoint that may keep or relay it.
    let body_placement = placement_of(&parts.headers);
    let body_text = body_placement.and_then(|_| std::str::from_utf8(&body).ok());
    let mut in_headers: Vec<Found> = Vec::new();
    for (name, value) in &parts.headers {
        if name.as_str() == GRANT_HEADER {
            continue;
        }
        if let Ok(text) = value.to_str() {
            in_headers.extend(placeholders_in(text));
        }
    }
    let in_body = body_text.map(placeholders_in).unwrap_or_default();
    let (header_refs, body_refs) = (distinct(&in_headers), distinct(&in_body));
    // A request with nothing to put in is refused, not forwarded: what is
    // checked against the grant is a resolve, so a request that resolves
    // nothing would go anywhere under any id at all. The agent can call such
    // an API itself; the proxy is for putting a credential in.
    if header_refs.is_empty() && body_refs.is_empty() {
        return Err(Refusal::new(
            StatusCode::BAD_REQUEST,
            "no_placeholder",
            "the request carries no rowel:// placeholder: the proxy forwards only a request it puts a value in, so call this API directly",
        ));
    }
    let header_values = resolve_all(
        state,
        &grant,
        upstream.target(&parts.method, false),
        header_refs,
    )
    .await?;
    let body_values = resolve_all(
        state,
        &grant,
        upstream.target(&parts.method, true),
        body_refs,
    )
    .await?;
    if !counted {
        take_token(state, &grant, true)?;
    }

    // The outgoing request: the method, the headers but ours and the
    // hop-by-hop ones, the values in place; reqwest sets Host and the length.
    // The answer is asked for unencoded: the redactor reads the bytes as they
    // come, and a gzipped echo of the value would pass it and be inflated by
    // the agent's own client.
    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    for (name, value) in &parts.headers {
        if name.as_str() == GRANT_HEADER
            || is_hop_by_hop(name)
            || *name == HOST
            || *name == CONTENT_LENGTH
            || *name == ACCEPT_ENCODING
        {
            continue;
        }
        // Swapped wherever a placeholder was found above, written plain or
        // percent-encoded: what was resolved for a header goes into it.
        let value = match value.to_str() {
            Ok(text) if !placeholders_in(text).is_empty() => {
                HeaderValue::from_str(&replaced(text, &header_values, Placement::Header)).map_err(
                    |_| {
                        Refusal::new(
                            StatusCode::BAD_REQUEST,
                            "bad_header",
                            format!("the value for {name} cannot be sent as a header"),
                        )
                    },
                )?
            }
            _ => value.clone(),
        };
        headers.append(name.clone(), value);
    }
    let body = match (body_text, body_placement) {
        (Some(text), Some(placement)) if !body_values.is_empty() => {
            Bytes::from(replaced(text, &body_values, placement))
        }
        _ => body,
    };

    // The upstream has the response timeout, connecting included, to send
    // its status and headers; its body is then held to the idle timeout
    // alone, however long it runs.
    let timeouts = state.timeouts;
    let sent = state
        .upstream
        .request(parts.method.clone(), &upstream.url)
        .headers(headers)
        .body(body)
        .send();
    let response = tokio::time::timeout(timeouts.response, sent)
        .await
        .map_err(|_| {
            gateway_timeout(format!(
                "the upstream did not start answering within {} seconds",
                timeouts.response.as_secs()
            ))
        })?
        .map_err(|error| bad_gateway(error, timeouts.connect))?;
    let (head, upstream_body) = http::Response::<reqwest::Body>::from(response).into_parts();
    let (status, upstream_headers) = (head.status, head.headers);
    if upstream_headers
        .get_all(CONTENT_ENCODING)
        .iter()
        .any(|coding| !coding.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(Refusal::new(
            StatusCode::BAD_GATEWAY,
            "encoded_response",
            "the upstream answered with an encoded body, which cannot be redacted",
        ));
    }

    // The answer, with every value this request released redacted from the
    // headers and the body. The redacted body's length is known only at its
    // end, so none is sent and the body goes chunked.
    let mut redactor = Redactor::new(
        header_values
            .into_iter()
            .chain(body_values)
            .map(|(placeholder, value)| (value, placeholder))
            .collect(),
    );
    let mut reply = Response::builder().status(status);
    let reply_headers = reply.headers_mut().expect("a fresh builder");
    for (name, value) in &upstream_headers {
        if is_hop_by_hop(name) || *name == CONTENT_LENGTH {
            continue;
        }
        // Redacted as the upstream wrote it, before a `Location` is
        // re-addressed: rewriting re-encodes some characters, and a value in
        // that form is one the redactor would not know.
        let mut value = redacted(&mut redactor, value.as_bytes());
        if *name == LOCATION {
            match proxied_location(&upstream.url, &value) {
                Some(location) => value = location.into_bytes(),
                None => continue,
            }
        }
        if let Ok(value) = HeaderValue::from_bytes(&value) {
            reply_headers.append(name.clone(), value);
        }
    }
    let body = Redacted {
        upstream: Idle::new(upstream_body, timeouts.idle),
        redactor,
        shown: format!("{} {}", parts.method, parts.uri.path()),
        done: false,
    };
    Ok(reply.body(body).expect("a well-formed response"))
}

/// The upstream not reached: 502, or 504 when the time to connect ran out —
/// the one timeout the upstream client keeps.
fn bad_gateway(error: reqwest::Error, connect: Duration) -> Refusal {
    if error.is_timeout() {
        return gateway_timeout(format!(
            "the upstream could not be connected to within {} seconds",
            connect.as_secs()
        ));
    }
    // reqwest's text would name the URL, which is the agent's own anyway;
    // the error without it is enough and never a value.
    Refusal::new(
        StatusCode::BAD_GATEWAY,
        "upstream",
        format!("the upstream could not be reached: {}", error.without_url()),
    )
}

fn gateway_timeout(message: String) -> Refusal {
    Refusal::new(StatusCode::GATEWAY_TIMEOUT, "upstream_timeout", message)
}

/// Resolve every reference under the grant for `target` — this request, and
/// where in it the values go — on a blocking thread: the sealed round-trip to
/// the app must not sit on the runtime. Each value comes back beside its
/// placeholder as written; none asked for, nothing is.
async fn resolve_all(
    state: &Arc<State>,
    grant: &str,
    target: ResolveTarget,
    references: Vec<Reference>,
) -> Result<Vec<(String, Zeroizing<String>)>, Refusal> {
    if references.is_empty() {
        return Ok(Vec::new());
    }
    let place = match target {
        ResolveTarget::Body { .. } => "the request body",
        _ => "a request header",
    };
    let ctx = ResolveContext { target, pin: None };
    let state = state.clone();
    let grant = grant.to_string();
    tokio::task::spawn_blocking(move || {
        let mut broker = state.broker.lock().unwrap_or_else(|e| e.into_inner());
        let mut released = Vec::with_capacity(references.len());
        for reference in references {
            match broker.resolve(&grant, &reference, &ctx) {
                Ok(value) => released.push((reference.to_string(), value)),
                Err(error) => {
                    // A log that would not take the row is the host's
                    // trouble, not a grant that does not cover.
                    let status = match &error {
                        AgentError::Refused(r) if r.code == Some(Code::AuditUnavailable) => {
                            StatusCode::SERVICE_UNAVAILABLE
                        }
                        _ => StatusCode::FORBIDDEN,
                    };
                    return Err(Refusal::new(
                        status,
                        &error.kind(),
                        format!(
                            "{reference} could not be resolved under this grant for {place}: {error}"
                        ),
                    ));
                }
            }
        }
        Ok(released)
    })
    .await
    .map_err(|_| {
        Refusal::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "the resolve task did not finish",
        )
    })?
}

const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn is_hop_by_hop(name: &HeaderName) -> bool {
    let name = name.as_str();
    HOP_BY_HOP.contains(&name) || name.starts_with("proxy-")
}

fn redacted(redactor: &mut Redactor, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let _ = redactor.feed(bytes, &mut out);
    let _ = redactor.finish(&mut out);
    out
}

/// A body that fails, `TimedOut`, once `limit` passes with no frame from the
/// one it wraps: a bound on how long either end may fall silent mid-body,
/// never on how long a body may take. Its errors are I/O errors, so a
/// timeout is told from the rest by its kind ([`timed_out`]).
pub(super) struct Idle<B> {
    inner: B,
    limit: Duration,
    timer: Pin<Box<tokio::time::Sleep>>,
}

impl<B> Idle<B> {
    fn new(inner: B, limit: Duration) -> Self {
        Self {
            inner,
            limit,
            timer: Box::pin(tokio::time::sleep(limit)),
        }
    }
}

impl<B> Body for Idle<B>
where
    B: Body + Unpin,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    type Data = B::Data;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, io::Error>>> {
        let this = self.get_mut();
        if let Poll::Ready(frame) = Pin::new(&mut this.inner).poll_frame(cx) {
            // A limit too long to be a moment in time is no limit: the
            // timer stays where it was set, as far off as a timer goes.
            if let Some(deadline) = tokio::time::Instant::now().checked_add(this.limit) {
                this.timer.as_mut().reset(deadline);
            }
            return Poll::Ready(frame.map(|frame| frame.map_err(io::Error::other)));
        }
        ready!(this.timer.as_mut().poll(cx));
        Poll::Ready(Some(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("nothing came for {} seconds", this.limit.as_secs()),
        ))))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Whether `error`, from a body wrapped in [`Idle`] or in something that
/// wraps one, is the idle timeout.
fn timed_out(error: &(dyn Error + 'static)) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::TimedOut)
}

/// `error` and what caused it, each after a colon: a body error's own text
/// names only the stage that failed.
fn with_causes(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        text.push_str(&format!(": {next}"));
        cause = next.source();
    }
    text
}

/// An upstream's body on its way to the client: each chunk through the
/// redactor as it comes, and on as soon as the redactor releases it, so the
/// client reads a stream while it runs. The redactor holds back a tail,
/// fewer bytes than the longest form of a value (`redact`), until more comes
/// or the body ends — but when no value holds a newline it settles through
/// the last newline read, so a server-sent event goes on as soon as its
/// closing blank line arrives. Nothing is released on a timer, which would
/// let a value slow to arrive out in pieces too short to match.
/// A body that fails — the upstream gone, or silent past the idle timeout —
/// fails the client's, the held tail withheld: the status went out with the
/// headers, so a connection closed before the body's end is how the client
/// learns its answer was cut short. That is logged, since the request's own
/// line went out with the status.
pub(super) struct Redacted<B> {
    upstream: B,
    redactor: Redactor,
    /// The request as its log line names it: method and path.
    shown: String,
    done: bool,
}

impl<B> Body for Redacted<B>
where
    B: Body<Data = Bytes, Error = io::Error> + Unpin,
{
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = self.get_mut();
        while !this.done {
            let mut out = Vec::new();
            match ready!(Pin::new(&mut this.upstream).poll_frame(cx)) {
                // Trailers, which no redactor has read, are not relayed.
                Some(Ok(frame)) => {
                    if let Ok(chunk) = frame.into_data() {
                        let _ = this.redactor.feed(&chunk, &mut out);
                    }
                }
                Some(Err(error)) => {
                    this.done = true;
                    log::warn!(
                        "{}: the answer was cut short: {}",
                        this.shown,
                        with_causes(&error)
                    );
                    return Poll::Ready(Some(Err(error)));
                }
                None => {
                    this.done = true;
                    let _ = this.redactor.finish(&mut out);
                }
            }
            if !out.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
            }
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A limit no moment in time could hold — more seconds than a deadline
    // has room for — bounds nothing, and a frame that arrives under it is
    // passed on rather than the overflow taking the response down.
    #[tokio::test]
    async fn an_idle_limit_too_long_for_a_deadline_bounds_nothing() {
        let body = Idle::new(
            http_body_util::Full::new(Bytes::from_static(b"answer")),
            Duration::MAX,
        );
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"answer");
    }

    #[test]
    fn hop_by_hop_is_known() {
        for name in [
            "connection",
            "Proxy-Authorization",
            "proxy-anything",
            "TE",
            "upgrade",
        ] {
            assert!(
                is_hop_by_hop(&HeaderName::from_bytes(name.as_bytes()).unwrap()),
                "{name}"
            );
        }
        assert!(!is_hop_by_hop(&http::header::AUTHORIZATION));
    }
}
