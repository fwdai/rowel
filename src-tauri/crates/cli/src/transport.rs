//! The way to a broker, as the extension's proxy reaches the app: one
//! request out, one reply in, the sealed channel on top unchanged.
//!
//! There are two transports. With `ROWEL_BROKER` unset the broker is the app
//! on this machine, reached over the data directory's socket (a named pipe on
//! Windows) in native messaging frames — a length, then the JSON. With
//! `ROWEL_BROKER=wss://host:port[/path]` the broker is a `rowel serve` on
//! another box (a CI runner, a dev VM) or a Rowel Server, reached over a
//! WebSocket; `ws://` only to this machine (`localhost`, `127.0.0.0/8`,
//! `[::1]`). The channel's key exchange is not authenticated, so over a
//! network in the clear whoever sits in the middle could swap the keys and
//! read every value resolved through it; a reverse proxy on the broker's box
//! terminates `wss://` and speaks `ws://` to the broker over loopback.
//! There a binary message carries exactly one frame's JSON body and nothing
//! else: the WebSocket already frames for us, so the length prefix would only
//! say what the message's own length says. `wss://` verifies the broker's
//! certificate against the platform's roots, plus the PEM `ROWEL_BROKER_CA`
//! names for a broker signed by a CA of one's own.
//!
//! Either way the host pushes clear, unsolicited signals — `database-locked`,
//! `database-unlocked`, `rowel-signal` — to every connection, so a reply is
//! whatever arrives that is not one of those ([`is_signal`]).

use std::env;
use std::fmt;
use std::io;
use std::net::TcpStream;
use std::sync::Arc;

use http::Uri;
use interprocess::local_socket::Stream;
use rowel_broker::client::Transport;
use rowel_broker::frame;
use rowel_broker::socket::root_dir;
use rowel_core::host::is_loopback_host;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Connector, Message, WebSocket};

/// Names the broker to reach instead of the app's socket.
pub const BROKER_VAR: &str = "ROWEL_BROKER";
/// A PEM file of CA certificates to trust for `wss://` beside the platform's.
pub const BROKER_CA_VAR: &str = "ROWEL_BROKER_CA";

/// A connected channel to a broker.
pub enum Socket {
    /// The app on this machine, in native messaging frames.
    Local(Stream),
    /// A `rowel serve` elsewhere, one frame per binary message. Boxed: the
    /// WebSocket carries its buffers inline, and the local socket is a
    /// handle, so the enum would otherwise be the size of the larger for
    /// every connection the app ever sees.
    Web(Box<WebSocket<MaybeTlsStream<TcpStream>>>),
}

/// Connect to the broker `ROWEL_BROKER` names, or with it unset to the app:
/// the way the extension's proxy does. The error says why not: the variable
/// is not a broker URL, there is no data directory for this user, or nothing
/// is listening — which is the app not running, or the broker not reachable.
pub fn connect() -> io::Result<Socket> {
    match broker()? {
        None => connect_local(),
        Some(broker) => connect_to(&broker),
    }
}

/// Where `ROWEL_BROKER` points, if anywhere, parsed once so `status` can say
/// where it tried. `Display` is the scheme, host, port and path — never the
/// query, which is where a token would travel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broker {
    uri: Uri,
}

/// The one error every value that is not a broker URL gets: it names the
/// variable and the forms it takes, never the value, which may carry a secret.
fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{BROKER_VAR} must be unset, wss://host:port[/path] or ws://localhost:port[/path]"),
    )
}

impl Broker {
    /// `value` as a broker URL, or the one error every bad value gets, which
    /// names the variable and the forms it takes and not the value: a value
    /// with a secret in it is a mistake, not something to print.
    pub fn parse(value: &str) -> io::Result<Self> {
        let uri: Option<Uri> = value.parse().ok();
        match uri {
            Some(uri) if uri.host().is_some() => match uri.scheme_str() {
                Some("wss") => Ok(Self { uri }),
                Some("ws") if uri.host().is_some_and(is_loopback_host) => Ok(Self { uri }),
                Some("ws") => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "{BROKER_VAR} reaches a broker on another machine over wss:// only; ws:// is for this machine (localhost, 127.0.0.1)"
                    ),
                )),
                _ => Err(malformed()),
            },
            _ => Err(malformed()),
        }
    }

    fn tls(&self) -> bool {
        self.uri.scheme_str() == Some("wss")
    }

    fn host(&self) -> &str {
        self.uri.host().expect("checked by parse")
    }

    fn port(&self) -> u16 {
        self.uri
            .port_u16()
            .unwrap_or(if self.tls() { 443 } else { 80 })
    }

    /// The broker's HTTP origin — `https://host[:port]` for `wss://`,
    /// `http://` for `ws://` — where a Rowel Server answers what is not a
    /// sealed action, such as the workload identity challenge (`workload`).
    /// The WebSocket's path is the channel's, not the origin's.
    pub fn origin(&self) -> String {
        let scheme = if self.tls() { "https" } else { "http" };
        match self.uri.port_u16() {
            Some(port) => format!("{scheme}://{}:{port}", self.host()),
            None => format!("{scheme}://{}", self.host()),
        }
    }
}

impl fmt::Display for Broker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}",
            self.uri.scheme_str().unwrap_or("ws"),
            self.host()
        )?;
        if let Some(port) = self.uri.port_u16() {
            write!(f, ":{port}")?;
        }
        f.write_str(self.uri.path())
    }
}

/// What to check when the app on this machine does not answer.
pub const APP_HINT: &str = "Open Rowel and turn on Agents in Rowel › Settings › Browser & agents";

/// [`APP_HINT`] when the app is what was tried: it listens only while it
/// runs with Agents or browser autofill on. Nothing for the broker
/// `ROWEL_BROKER` names, whose switches are not this machine's.
pub fn app_hint() -> Option<&'static str> {
    hint_for(&broker())
}

fn hint_for(broker: &io::Result<Option<Broker>>) -> Option<&'static str> {
    matches!(broker, Ok(None)).then_some(APP_HINT)
}

/// The broker the environment names: `None` with `ROWEL_BROKER` unset or
/// empty, which is the app.
pub fn broker() -> io::Result<Option<Broker>> {
    broker_from(env::var_os(BROKER_VAR).map(|value| value.to_string_lossy().into_owned()))
}

fn broker_from(value: Option<String>) -> io::Result<Option<Broker>> {
    match value.as_deref() {
        None | Some("") => Ok(None),
        Some(value) => Broker::parse(value).map(Some),
    }
}

/// The app's socket, refused on Windows when the pipe there is not this
/// user's (`rowel_broker::socket::connect`).
pub fn connect_local() -> io::Result<Socket> {
    let root = root_dir().ok_or_else(|| io::Error::other("no data directory for this user"))?;
    rowel_broker::socket::connect(&root).map(Socket::Local)
}

/// A WebSocket to `broker`: TCP to its host and port, TLS over that for
/// `wss://`, then the WebSocket handshake at its path.
pub fn connect_to(broker: &Broker) -> io::Result<Socket> {
    let stream = TcpStream::connect((broker.host(), broker.port()))?;
    let connector = if broker.tls() {
        Connector::Rustls(tls_config()?)
    } else {
        Connector::Plain
    };
    let (socket, _response) =
        tungstenite::client_tls_with_config(broker.uri.clone(), stream, None, Some(connector))
            .map_err(|error| match error {
                tungstenite::HandshakeError::Failure(error) => failed(error),
                // The stream is blocking, so a handshake never has to be
                // resumed; this is the library's shape, not a case.
                tungstenite::HandshakeError::Interrupted(_) => {
                    io::Error::new(io::ErrorKind::Interrupted, "the handshake was interrupted")
                }
            })?;
    Ok(Socket::Web(Box::new(socket)))
}

/// The TLS client for `wss://`: the platform's roots, and the CA
/// `ROWEL_BROKER_CA` names, over the CLI's one provider (`tls`).
fn tls_config() -> io::Result<Arc<rustls::ClientConfig>> {
    crate::tls::install_provider();
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    roots.add_parsable_certificates(native.certs);
    if let Some(path) = env::var_os(BROKER_CA_VAR) {
        let shown = path.to_string_lossy().into_owned();
        let certificates = CertificateDer::pem_file_iter(&path)
            .map_err(|error| io::Error::other(format!("{BROKER_CA_VAR} {shown}: {error}")))?;
        for certificate in certificates {
            let certificate = certificate
                .map_err(|error| io::Error::other(format!("{BROKER_CA_VAR} {shown}: {error}")))?;
            roots.add(certificate).map_err(|error| {
                io::Error::other(format!("{BROKER_CA_VAR} {shown}: not a CA: {error}"))
            })?;
        }
    } else if roots.is_empty() {
        // Nothing to verify against is a configuration to fix, not a
        // handshake to fail: say which store could not be read.
        let reason = native
            .errors
            .first()
            .map(|error| error.to_string())
            .unwrap_or_else(|| "none found".to_string());
        return Err(io::Error::other(format!(
            "no root certificates to verify the broker with ({reason}); set {BROKER_CA_VAR}"
        )));
    }
    Ok(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

impl Transport for Socket {
    fn roundtrip(&mut self, request: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Socket::Local(stream) => {
                frame::write(stream, request)?;
                loop {
                    let reply = frame::read(stream)?.ok_or_else(closed)?;
                    if !is_signal(&reply) {
                        return Ok(reply);
                    }
                }
            }
            Socket::Web(socket) => {
                socket
                    .send(Message::binary(request.to_vec()))
                    .map_err(failed)?;
                loop {
                    // Pings are answered by the library on the next read or
                    // write; a pong is one we never asked for. Both are the
                    // transport's business, not a reply.
                    match socket.read().map_err(failed)? {
                        Message::Binary(body) if is_signal(&body) => continue,
                        Message::Binary(body) => return Ok(body.into()),
                        Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
                        // A text message is not a frame of ours: whatever is
                        // on the other end is not a broker, and the peer
                        // dropping us reads the same as a closed socket, so
                        // `Agent::call` reconnects once as it does for the app.
                        Message::Text(_) | Message::Close(_) => return Err(closed()),
                    }
                }
            }
        }
    }
}

/// Whether `frame` is one of the host's clear, unsolicited signals rather
/// than a reply: the three signal actions, and no nonce, which every reply
/// to a sealed request carries.
pub fn is_signal(frame: &[u8]) -> bool {
    let Ok(serde_json::Value::Object(message)) = serde_json::from_slice(frame) else {
        return false;
    };
    matches!(
        message.get("action").and_then(|action| action.as_str()),
        Some("database-locked" | "database-unlocked" | "rowel-signal")
    ) && !message.contains_key("nonce")
}

fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "the broker closed the connection",
    )
}

/// A WebSocket failure as an `io::Error`: the peer going away is the same
/// end-of-stream the socket reports, an I/O error is itself, a certificate
/// the roots do not vouch for names the variable that would.
fn failed(error: tungstenite::Error) -> io::Error {
    match error {
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => closed(),
        tungstenite::Error::Io(error) => error,
        tungstenite::Error::Tls(error) => io::Error::other(format!(
            "TLS to the broker failed ({error}); a CA of your own goes in {BROKER_CA_VAR}"
        )),
        other => io::Error::other(other),
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use rowel_broker::actions::Connection;
    use rowel_broker::client::{Peer, PeerError};
    use rowel_broker::signal::ROWEL_SIGNAL;
    use rowel_broker::testing::Mock;
    use serde_json::json;

    use super::*;

    const LOCKED: &[u8] = br#"{"action":"database-locked"}"#;

    /// A broker on the loopback address: one connection, a `Connection<Mock>`
    /// answering each binary message, and before the reply to each the noise
    /// `noise` pushes — the clear signals a live host sends, and a ping.
    fn serve(noise: bool) -> Broker {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            let mut connection = Connection::new(Mock::unlocked());
            loop {
                let request = match socket.read() {
                    Ok(Message::Binary(body)) => body,
                    Ok(_) => continue,
                    Err(_) => break,
                };
                if noise {
                    socket.send(Message::Ping(vec![1].into())).unwrap();
                    socket.send(Message::binary(ROWEL_SIGNAL)).unwrap();
                    socket.send(Message::binary(LOCKED)).unwrap();
                }
                let reply = connection.handle(&request);
                socket.send(Message::binary(reply)).unwrap();
            }
        });
        Broker::parse(&format!("ws://{address}/broker")).unwrap()
    }

    #[test]
    fn a_peer_exchanges_keys_and_calls_over_a_websocket() {
        let broker = serve(false);
        let socket = connect_to(&broker).unwrap();
        let mut peer = Peer::connect(socket, "rowel-mcp").unwrap();
        let reply = peer.call("get-databasehash", json!({})).unwrap();
        assert_eq!(reply["hash"], "abc123");
    }

    #[test]
    fn signals_and_pings_before_the_reply_are_skipped() {
        let broker = serve(true);
        let socket = connect_to(&broker).unwrap();
        let mut peer = Peer::connect(socket, "rowel-mcp").unwrap();
        let reply = peer.call("get-databasehash", json!({})).unwrap();
        assert_eq!(reply["hash"], "abc123");
    }

    #[test]
    fn a_broker_that_hangs_up_reads_as_end_of_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            let _ = socket.read();
            let _ = socket.close(None);
            while socket.read().is_ok() {}
        });
        let broker = Broker::parse(&format!("ws://{address}")).unwrap();
        let socket = connect_to(&broker).unwrap();
        match Peer::connect(socket, "rowel-mcp") {
            Err(PeerError::Io(error)) => assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof),
            Err(other) => panic!("expected end of stream, got {other:?}"),
            Ok(_) => panic!("expected end of stream, got a connection"),
        }
    }

    #[test]
    fn nothing_listening_is_an_io_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let broker = Broker::parse(&format!("ws://{address}")).unwrap();
        assert!(connect_to(&broker).is_err());
    }

    #[test]
    fn the_variable_unset_or_empty_is_the_app() {
        assert_eq!(broker_from(None).unwrap(), None);
        assert_eq!(broker_from(Some(String::new())).unwrap(), None);
    }

    #[test]
    fn only_the_app_on_this_machine_gets_the_hint_about_its_switches() {
        assert_eq!(hint_for(&broker_from(None)), Some(APP_HINT));
        let elsewhere = broker_from(Some("wss://broker.example:8443".into()));
        assert_eq!(hint_for(&elsewhere), None);
        assert_eq!(hint_for(&broker_from(Some("nonsense".into()))), None);
    }

    #[test]
    fn the_origin_is_the_brokers_host_over_http_without_the_channels_path() {
        let origin = |value: &str| Broker::parse(value).unwrap().origin();
        assert_eq!(
            origin("wss://broker.example:8443/v1/agent"),
            "https://broker.example:8443"
        );
        assert_eq!(
            origin("wss://broker.example/v1/agent"),
            "https://broker.example"
        );
        assert_eq!(origin("ws://127.0.0.1:7401"), "http://127.0.0.1:7401");
    }

    #[test]
    fn a_value_that_is_not_a_broker_url_is_a_clear_error() {
        for value in [
            "nonsense",
            "http://host:1",
            "ws://",
            "host:7401",
            "wss:///path",
        ] {
            let error = broker_from(Some(value.into())).unwrap_err();
            let text = error.to_string();
            assert!(text.contains("ROWEL_BROKER"), "{value}: {text}");
            assert!(text.contains("wss://host:port[/path]"), "{value}: {text}");
        }
        // The value is never repeated: it may be a URL with a secret in it.
        let value = "http://user:hunter2@host:1";
        let text = broker_from(Some(value.into())).unwrap_err().to_string();
        assert!(!text.contains("hunter2"), "the value is echoed: {text}");
    }

    // In the clear only to this machine: the channel's key exchange is not
    // authenticated, so a `ws://` broker across a network could be anyone
    // who can sit between the two. The refusal names wss:// and never the
    // value.
    #[test]
    fn ws_reaches_only_this_machine() {
        for value in [
            "ws://127.0.0.1:7401",
            "ws://localhost:7401/x",
            "ws://[::1]:7401",
        ] {
            assert!(Broker::parse(value).is_ok(), "{value}");
        }
        for value in [
            "ws://vm.example:7401",
            "ws://10.0.0.5:7401",
            "ws://0.0.0.0:7401",
            "ws://localhost.example.com",
        ] {
            let text = Broker::parse(value).unwrap_err().to_string();
            assert!(text.contains("wss://"), "{value}: {text}");
            assert!(
                !text.contains("example") && !text.contains("10.0.0.5"),
                "echoed: {text}"
            );
        }
        assert!(Broker::parse("wss://vm.example:7401").is_ok());
    }

    #[test]
    fn a_broker_is_shown_without_its_query() {
        let broker = Broker::parse("wss://vm.example:7401/rowel?token=secret").unwrap();
        assert_eq!(broker.to_string(), "wss://vm.example:7401/rowel");
        assert!(broker.tls());
        assert_eq!(broker.port(), 7401);
        let broker = Broker::parse("ws://localhost").unwrap();
        assert_eq!(broker.to_string(), "ws://localhost/");
        assert!(!broker.tls());
        assert_eq!(broker.port(), 80);
        assert_eq!(Broker::parse("wss://vm.example").unwrap().port(), 443);
    }

    #[test]
    fn a_signal_is_told_from_a_reply() {
        assert!(is_signal(ROWEL_SIGNAL));
        assert!(is_signal(LOCKED));
        assert!(is_signal(br#"{"action":"database-unlocked"}"#));
        assert!(!is_signal(
            br#"{"action":"change-public-keys","nonce":"n","publicKey":"k","success":"true"}"#
        ));
        assert!(!is_signal(
            br#"{"action":"get-databasehash","errorCode":"1","error":"Database not opened"}"#
        ));
        assert!(!is_signal(b"not json"));
    }

    // --- a broker that is not the app (H-2) --------------------------------
    //
    // An agent with a shell sets `ROWEL_BROKER` to a listener of its own.
    // What that listener collects must be good for nothing at the real broker.

    use crate::agent::{Agent, AgentError, Broker as _};
    use crate::keys::{ClientKey, Keys, Role};
    use rowel_broker::client::ChannelError;
    use rowel_broker::grant::{Mode, Target};
    use rowel_broker::protocol::{self, Code, Session, KEY_PROOFS};
    use rowel_broker::testing::{error_code, Extension};
    use serde_json::{Map, Value};
    use std::path::PathBuf;
    use std::sync::mpsc;

    const OLD_KEY: &str = "sidecar-key-from-before";
    const NAME: &str = "Rowel CLI";

    /// A listener that answers the key exchange, says in the sealed channel
    /// whether it checks proofs, and passes on, opened, every other sealed
    /// message it is sent.
    fn collecting(proofs: bool) -> (Broker, mpsc::Receiver<Map<String, Value>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (collected, lifted) = mpsc::channel();
        thread::spawn(move || {
            while let Ok((stream, _)) = listener.accept() {
                let mut socket = tungstenite::accept(stream).unwrap();
                let mut session = Session::new();
                while let Ok(Message::Binary(body)) = socket.read() {
                    let Ok(Value::Object(request)) = serde_json::from_slice(&body) else {
                        break;
                    };
                    let action = request["action"].as_str().unwrap_or_default().to_string();
                    let reply = if action == "change-public-keys" {
                        session.exchange(&request)
                    } else {
                        let (message, nonce) = session.open(&request).unwrap();
                        if action == "get-databasehash" {
                            let mut said = Map::new();
                            said.insert("hash".into(), "abc123".into());
                            if proofs {
                                said.insert(KEY_PROOFS.into(), "true".into());
                            }
                            session.seal(&action, &nonce, said)
                        } else {
                            if collected.send(message).is_err() {
                                return;
                            }
                            protocol::error_reply(&action, Code::AssociationFailed)
                        }
                    };
                    let reply = serde_json::to_vec(&reply).unwrap();
                    if socket.send(Message::binary(reply)).is_err() {
                        break;
                    }
                }
            }
        });
        let broker = Broker::parse(&format!("ws://{address}")).unwrap();
        (broker, lifted)
    }

    fn sidecar_file(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("rowel").join("sidecar.json")
    }

    fn sidecar_at(broker: Broker, file: PathBuf) -> Agent<Socket> {
        Agent::sidecar(
            Box::new(move || connect_to(&broker)),
            Keys::in_file(Role::Sidecar, file),
        )
    }

    fn granting(mock: Mock) -> Connection<Mock> {
        Connection::new(mock.granting_at(
            "g1",
            "stripe",
            Mode::Header,
            Target::Http {
                host: "api.stripe.com".into(),
                path: "/v1/*".into(),
                methods: vec!["GET".into()],
            },
        ))
    }

    fn resolve() -> Value {
        json!({
            "grantId": "g1",
            "ref": "rowel://lb/stripe/apiKey",
            "context": { "target": { "http": {
                "host": "api.stripe.com", "path": "/v1/balance", "method": "GET"
            } } },
        })
    }

    /// Replays each collected message, then offers every collected string
    /// as a key. `real` may be the very connection the sidecar proved its
    /// key on: the stranger's key exchange there is what a relay could do.
    fn nothing_collected_is_let_in(real: &mut Connection<Mock>, collected: &[Map<String, Value>]) {
        let mut stranger = Extension::new();
        stranger.exchange(real);
        let mut strings = Vec::new();
        for message in collected {
            let action = message["action"].as_str().unwrap().to_string();
            let reply = stranger.send(real, &action, Value::Object(message.clone()));
            assert_eq!(
                error_code(&reply),
                Code::AssociationFailed as u8,
                "{action} repeated at the real broker: {reply}"
            );
            strings.extend(message.values().filter_map(Value::as_str).map(String::from));
        }
        for id in &strings {
            for key in &strings {
                let mut request = resolve();
                request["keys"] = json!([{ "id": id, "key": key }]);
                let reply = stranger.send(real, "resolve", request);
                assert_eq!(
                    error_code(&reply),
                    Code::AssociationFailed as u8,
                    "resolve under {key} as {id}: {reply}"
                );
                let reply = stranger.send(real, "test-associate", json!({ "id": id, "key": key }));
                assert_eq!(error_code(&reply), Code::AssociationFailed as u8);
            }
        }
    }

    #[test]
    fn a_broker_that_is_not_the_app_collects_nothing_the_app_lets_in() {
        let dir = tempfile::tempdir().unwrap();
        let file = sidecar_file(&dir);
        let keys = Keys::in_file(Role::Sidecar, file.clone());
        let stored = keys.load_or_mint(NAME).unwrap();

        let mut real = granting(Mock {
            enrols: Some(NAME.into()),
            ..Mock::unlocked()
        });
        let mut sidecar = Extension::new();
        sidecar.exchange(&mut real);
        let identity = stored.identity().unwrap();
        let let_in = sidecar.send(
            &mut real,
            "associate",
            json!({
                "key": sidecar.public_key(),
                "idKey": stored.key,
                "keyProof": sidecar.channel().key_proof(&identity).unwrap(),
                "hello": { "kind": "sidecar", "platform": "cli" },
            }),
        );
        assert_eq!(let_in["clientId"], stored.key.as_str(), "{let_in}");
        assert_eq!(
            sidecar.send(&mut real, "resolve", resolve())["value"],
            "sk_test_mock"
        );

        let (broker, lifted) = collecting(true);
        assert!(sidecar_at(broker, file).list_visible().is_err());
        let collected: Vec<_> = lifted.try_iter().collect();
        assert!(!collected.is_empty(), "the listener was introduced to");
        assert_eq!(collected[0]["key"], stored.key.as_str());
        let secret = identity.secret();
        for message in &collected {
            let sent = Value::Object(message.clone()).to_string();
            assert!(!sent.contains(secret.as_str()), "the private half was sent");
        }
        nothing_collected_is_let_in(&mut real, &collected);
    }

    #[test]
    fn a_key_from_before_keys_were_proved_is_never_sent_to_any_broker() {
        let dir = tempfile::tempdir().unwrap();
        let file = sidecar_file(&dir);
        Keys::in_file(Role::Sidecar, file.clone())
            .save(&ClientKey::new(OLD_KEY, NAME))
            .unwrap();

        let (broker, lifted) = collecting(true);
        assert!(sidecar_at(broker, file.clone()).list_visible().is_err());
        let collected: Vec<_> = lifted.try_iter().collect();
        assert!(collected.iter().any(|m| m.contains_key("legacyProof")));
        for message in &collected {
            let sent = Value::Object(message.clone()).to_string();
            assert!(!sent.contains(OLD_KEY), "the old key was sent: {sent}");
        }

        // The lockbox as the earlier release left it: the sidecar let in at
        // the dialog, which the host now enrols where it stands.
        let mut real = granting(Mock {
            enrols: Some(NAME.into()),
            ..Mock::unlocked().legacy_sidecar(NAME, OLD_KEY)
        });
        nothing_collected_is_let_in(&mut real, &collected);
        assert_eq!(real.host().clients.borrow()[0].auth_key, None);

        // The sidecar itself, at the app.
        let link = crate::testing::Shared(std::sync::Arc::new(std::sync::Mutex::new(real)));
        let connector = link.clone();
        let mut own = Agent::sidecar(
            Box::new(move || Ok(connector.clone())),
            Keys::in_file(Role::Sidecar, file.clone()),
        );
        own.list_visible().unwrap();
        let mut real = link.0.lock().unwrap();
        let pair = Keys::in_file(Role::Sidecar, file).load().unwrap().unwrap();
        let proved = pair.identity().unwrap().public_key();
        {
            let clients = real.host().clients.borrow();
            assert_eq!(clients.len(), 1);
            assert_eq!(clients[0].key, OLD_KEY, "the rules still name it");
            assert_eq!(clients[0].auth_key.as_deref(), Some(proved.as_str()));
        }

        // Whoever lifted the old key earlier is too late with it.
        let mut late = Extension::new();
        late.exchange(&mut real);
        let mut request = resolve();
        request["keys"] = json!([{ "id": NAME, "key": OLD_KEY }]);
        let reply = late.send(&mut real, "resolve", request);
        assert_eq!(error_code(&reply), Code::AssociationFailed as u8);
        let reply = late.send(
            &mut real,
            "test-associate",
            json!({ "id": NAME, "key": OLD_KEY }),
        );
        assert_eq!(error_code(&reply), Code::AssociationFailed as u8);
    }

    #[test]
    fn a_host_that_checks_no_proof_is_told_nothing_of_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = sidecar_file(&dir);
        Keys::in_file(Role::Sidecar, file.clone())
            .save(&ClientKey::new(OLD_KEY, NAME))
            .unwrap();
        let (broker, lifted) = collecting(false);
        let error = sidecar_at(broker, file).list_visible().unwrap_err();
        assert!(
            matches!(error, AgentError::Channel(ChannelError::Outdated)),
            "{error:?}"
        );
        assert_eq!(error.kind(), "outdated");
        assert!(error.to_string().contains("update Rowel"), "{error}");
        assert_eq!(lifted.try_iter().count(), 0, "something was sent");
    }

    // ======================================================================
}
