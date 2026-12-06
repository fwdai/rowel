//! `rowel proxy`: `header` and `body` mode (`spec/05` §4). An agent calls an
//! API through a local address with a placeholder where the key would go and
//! the grant's id in `X-Rowel-Grant`; the proxy resolves the placeholder under
//! that grant for that host, path and method and for where in the request it
//! goes, swaps it into the outgoing request, sends the request over TLS, and
//! redacts the value from what comes back. The agent's process, transcript
//! and environment never contain the key.
//!
//! Addressing is a path prefix, `/https/<host>/<path>`, because every SDK
//! takes a base URL and that is all the agent needs; a `CONNECT` forward
//! proxy with a local CA is not offered (Q15). `/http/<host>/<path>` is
//! served with `--allow-http` and only to a host on this machine
//! (`is_loopback_host`), so a value bound for any other host travels over
//! TLS or not at all. The request goes straight to the host the path names:
//! the upstream client takes no proxy from the environment (`HTTP_PROXY`,
//! `HTTPS_PROXY`, `ALL_PROXY`) or the system. The proxy listens on the
//! loopback address only: it holds the sidecar key, and must not be
//! reachable from the network. A placeholder is swapped in a header under a
//! grant asked for `header` and in a JSON or form body under one asked for
//! `body`, never in the URL, which lands in logs upstream: where in the
//! request is part of what a grant covers, since an API takes a body as data
//! it may store or pass on, and each resolve says which it is for. A request
//! with none is refused, never forwarded: the resolve is what checks the
//! grant covers the host, path, method and place, so the proxy carries only
//! what a live grant covers, and is no open forwarder for whatever names a
//! grant id.
//!
//! The proxy follows no redirect. The grant was checked for the host, path
//! and method the agent asked for; a hop the upstream chose was not, and a
//! secret header or body replayed to it could land anywhere. A 3xx is
//! relayed with its `Location` addressed through the proxy
//! (`/https/<host>/<path>`), so the agent's client, following it or not,
//! comes back here for the next hop as a request of its own with its own
//! grant check; a `Location` that is not an HTTP URL is dropped rather than
//! handed over as a hop that would leave the proxy. Where a value lands decides how it is written: as
//! is in a header, JSON-escaped in a JSON document, form-encoded in a form —
//! so a value with a quote or an ampersand cannot restructure what carries it.
//!
//! The answer streams: its body goes through the redactor a chunk at a time
//! and on to the agent as it comes, so a server-sent event stream reaches the
//! agent while it runs and a download is never held whole. Every wait is
//! bounded ([`Timeouts`]) and none bounds a whole exchange: the upstream
//! must connect, start answering and keep its body coming, and the client
//! must send its request, each in its own time; a stream then runs for as
//! long as it keeps coming.
//!
//! Here are the server and what every request shares; `address` reads the
//! upstream from the path and readdresses a `Location`, `placeholder` finds
//! placeholders and writes values in their place, `limit` is the per-grant
//! rate limit, and `relay` carries one request there and its answer back.

mod address;
#[cfg(test)]
mod end_to_end;
mod limit;
mod placeholder;
mod relay;

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body_util::{Either, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::json;
use tokio::net::TcpListener;

use crate::agent::Broker;
use limit::Buckets;
use relay::{relay, Relayed};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:7400";
/// The header that names the grant a request runs under.
pub const GRANT_HEADER: &str = "x-rowel-grant";
/// The most a request body may be: it is buffered whole to be scanned.
pub const MAX_BODY: usize = 32 * 1024 * 1024;
/// Requests per minute per grant: a bucket of this many, refilled one a
/// second, so a looping agent cannot hammer an upstream with a real key.
pub const RATE_PER_MINUTE: u32 = 60;
/// How long the accept loop waits after a connection it could not accept
/// before it accepts again: a failure that lasts (no file descriptor left)
/// is tried and logged once a second rather than in a spin.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyArgs {
    pub listen: SocketAddr,
    /// Whether `/http/<host>/…` is served, to a host on this machine only: a
    /// dev server on localhost. Off, because a key sent in the clear is a
    /// key given away.
    pub allow_http: bool,
    pub timeouts: Timeouts,
}

impl Default for ProxyArgs {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN.parse().expect("a valid default"),
            allow_http: false,
            timeouts: Timeouts::default(),
        }
    }
}

/// How long the proxy waits on each side before it gives up on a request:
/// each a bound on one wait, none on a whole exchange, so a quick call and an
/// answer that streams for an hour are both served, and an end that stops
/// answering never holds a request for longer than one of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// To connect to the upstream, the TLS handshake included.
    pub connect: Duration,
    /// From sending the request to the upstream's status and headers,
    /// connecting included: as long as an API may think before it answers at
    /// all, which for a model's completion asked for unstreamed is minutes.
    pub response: Duration,
    /// The longest the upstream's body may pause, between its headers and
    /// its first chunk or between two chunks: a stream that is still alive
    /// sends something within it.
    pub idle: Duration,
    /// The longest a client may take to send a request's headers or pause
    /// its body, and leave a kept-alive connection idle. The client is a
    /// process on this machine, which sends at once.
    pub client: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            response: Duration::from_secs(300),
            idle: Duration::from_secs(300),
            client: Duration::from_secs(30),
        }
    }
}

/// `text` as the address to listen on: a socket address on a loopback
/// interface. Anything else is refused: the proxy holds the sidecar key.
pub fn listen_address(text: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = text
        .parse()
        .map_err(|_| format!("--listen takes an address like {DEFAULT_LISTEN}, not '{text}'"))?;
    if !address.ip().is_loopback() {
        return Err(format!(
            "--listen must be a loopback address (127.0.0.1 or ::1), not {}: the proxy holds a key and must not be reachable from the network",
            address.ip()
        ));
    }
    Ok(address)
}

/// Serve until the process ends.
pub fn run(args: &ProxyArgs, broker: Box<dyn Broker + Send>) -> i32 {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("rowel proxy: {error}");
            return 1;
        }
    };
    let outcome = runtime.block_on(async {
        let state = State::new(broker, args.allow_http, args.timeouts)?;
        let listener = TcpListener::bind(args.listen).await?;
        eprintln!(
            "rowel proxy: listening on http://{} (call /https/<host>/<path> with X-Rowel-Grant)",
            listener.local_addr()?
        );
        serve(listener, Arc::new(state)).await;
        io::Result::Ok(())
    });
    match outcome {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("rowel proxy: {error}");
            1
        }
    }
}

/// What every request handler shares: the sidecar (sealed calls are one at
/// a time anyway), the upstream client, the buckets, and the timeouts.
pub struct State {
    broker: Mutex<Box<dyn Broker + Send>>,
    upstream: reqwest::Client,
    allow_http: bool,
    buckets: Mutex<Buckets>,
    timeouts: Timeouts,
}

impl State {
    /// The TLS provider is installed here, once, as the app's `sync` installs
    /// it: reqwest is built without one so the app and the CLI link the same
    /// aws-lc-rs backend, and a client cannot be built before it is there. The
    /// client follows no redirect (see the module doc) and uses no proxy,
    /// whatever the environment or the system names: whoever starts the
    /// proxy chooses its environment, and a proxy there would be handed
    /// every request, value and all. Of the timeouts the client keeps only
    /// the one to connect; the relay holds the upstream to the others.
    pub fn new(
        broker: Box<dyn Broker + Send>,
        allow_http: bool,
        timeouts: Timeouts,
    ) -> io::Result<Self> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let upstream = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(timeouts.connect)
            .build()
            .map_err(|e| io::Error::other(e.without_url().to_string()))?;
        Ok(Self {
            broker: Mutex::new(broker),
            upstream,
            allow_http,
            buckets: Mutex::new(Buckets::default()),
            timeouts,
        })
    }
}

/// Accept connections on `listener` and answer each request through
/// [`handle`], one task per connection, until the process ends. A
/// connection that cannot be accepted — no file descriptor left for a
/// moment — is logged and the loop goes on after [`ACCEPT_PAUSE`]: the
/// proxy outlives a failure it can wait out. A client has the `client`
/// timeout to send each request's headers, and a connection idle that long
/// between requests is closed.
pub async fn serve(listener: TcpListener, state: Arc<State>) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                log::warn!("could not accept a connection: {error}");
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        let state = state.clone();
        tokio::spawn(async move {
            let client = state.timeouts.client;
            let service = service_fn(move |request| handle(request, state.clone()));
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(client)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

/// One request: relayed, or refused with a JSON body that names what was
/// wrong and never a value. One line on stderr either way, once the status
/// is known — method, host and path (never the query, a header or a body),
/// and the status; an answer cut short while it streams adds one of its own
/// (`relay::Redacted`).
async fn handle(
    request: Request<Incoming>,
    state: Arc<State>,
) -> Result<Response<Either<Full<Bytes>, Relayed>>, Infallible> {
    let method = request.method().clone();
    let shown = request.uri().path().to_string();
    let response = match relay(request, &state).await {
        Ok(response) => response.map(Either::Right),
        Err(refusal) => refusal.into_response().map(Either::Left),
    };
    eprintln!("rowel proxy: {method} {shown} -> {}", response.status());
    Ok(response)
}

/// Why a request was not relayed: the status to answer with, a short word
/// and a sentence. Never a value.
#[derive(Debug)]
struct Refusal {
    status: StatusCode,
    error: String,
    message: String,
    retry_after_secs: Option<u64>,
}

impl Refusal {
    fn new(status: StatusCode, error: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            error: error.to_string(),
            message: message.into(),
            retry_after_secs: None,
        }
    }

    fn into_response(self) -> Response<Full<Bytes>> {
        let body = json!({ "error": self.error, "message": self.message }).to_string();
        let mut response = Response::builder()
            .status(self.status)
            .header(CONTENT_TYPE, "application/json");
        if let Some(secs) = self.retry_after_secs {
            response = response.header("retry-after", secs.to_string());
        }
        response
            .body(Full::new(Bytes::from(body)))
            .expect("a well-formed response")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listen_address_must_be_loopback() {
        assert!(listen_address("127.0.0.1:7400").is_ok());
        assert!(listen_address("[::1]:7400").is_ok());
        assert!(listen_address("127.0.0.2:1").is_ok());
        assert!(listen_address("0.0.0.0:7400").is_err());
        assert!(listen_address("192.168.1.2:7400").is_err());
        assert!(listen_address("[::]:7400").is_err());
        assert!(listen_address("localhost:7400").is_err());
        assert!(listen_address("7400").is_err());
    }
}
