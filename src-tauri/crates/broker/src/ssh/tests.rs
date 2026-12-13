use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use rowel_core::crypto::PayloadCipher;
use rowel_core::error::{Error, Result};
use rowel_core::models::Entry;
use rowel_core::store::SqliteStore;
use signature::Verifier;
use ssh_key::encoding::{Decode, Decoder, Encode};
use ssh_key::{PrivateKey, Signature};

use super::fixtures::{ed25519, encrypted, openssh, OPENSSH_RSA};
use super::purpose::fingerprint;
use super::*;
use crate::agents::host::{Change, Unasked};
use crate::agents::{AccessState, AgentState, Asking, GrantAnswer, Verdict};
use crate::grant::SshUse;
use crate::testing::{seed, vault};

/// How the person answers each ask.
#[derive(Clone, Copy)]
enum Says {
    Once,
    Days(u32),
    No,
}

type Meanwhile = Box<dyn FnOnce(&TestHost) + Send>;

/// A host over a vault of its own: the person's answers scripted, every ask
/// kept for the test to read.
struct TestHost {
    _dir: tempfile::TempDir,
    store: SqliteStore,
    cipher: PayloadCipher,
    held: Mutex<AgentState>,
    sealed: AtomicBool,
    /// Which session is open: moved by [`TestHost::reopen`].
    session: AtomicU64,
    enabled: AtomicBool,
    says: Mutex<Says>,
    /// What happens while the next ask is up, before it is answered.
    meanwhile: Mutex<Option<Meanwhile>>,
    /// How many times a named session's vault has been reached for
    /// (`with_vault(Some(_))`), and what happens just before one of them.
    reaches: AtomicUsize,
    before_reach: Mutex<Option<(usize, Meanwhile)>>,
    asked: Mutex<Vec<(String, Vec<Target>)>>,
    known_hosts: String,
}

impl TestHost {
    /// A lockbox with these `ssh` items (id, key, passphrase), and every
    /// switch the Agents side has off: the SSH agent answers to its own,
    /// which is on.
    fn new(items: &[(&str, String, Option<&str>)]) -> Self {
        let (dir, store, cipher) = vault();
        let mut held = AgentState::default();
        held.initialise(AccessState {
            enabled: false,
            lockbox_on: false,
            ssh: true,
        });
        let host = Self {
            _dir: dir,
            store,
            cipher,
            held: Mutex::new(held),
            sealed: AtomicBool::new(false),
            session: AtomicU64::new(0),
            enabled: AtomicBool::new(true),
            says: Mutex::new(Says::Once),
            meanwhile: Mutex::new(None),
            reaches: AtomicUsize::new(0),
            before_reach: Mutex::new(None),
            asked: Mutex::new(Vec::new()),
            known_hosts: String::new(),
        };
        for (id, private_key, passphrase) in items {
            host.put(id, private_key, *passphrase);
        }
        host
    }

    /// Write the `ssh` item `id`, over the one already there if there is one.
    fn put(&self, id: &str, private_key: &str, passphrase: Option<&str>) {
        seed(
            &self.store,
            &self.cipher,
            &Entry {
                id: id.into(),
                kind: "ssh".into(),
                title: format!("{id} key"),
                private_key: Some(private_key.into()),
                passphrase: passphrase.map(str::to_string),
                ..Default::default()
            },
        );
    }

    /// Turn the SSH agent's switch as the session holds it, the way a host's
    /// one path for a change does: the epoch moves with it.
    fn switch(&self, on: bool) {
        let mut held = self.agents();
        if let Some(access) = held.access.as_mut() {
            access.ssh = on;
        }
        held.bump_access();
    }

    /// Lock and unlock: the same lockbox, in another session.
    fn reopen(&self) {
        self.session.fetch_add(1, Ordering::SeqCst);
        self.agents().bump_access();
    }

    fn meanwhile(&self, what: impl FnOnce(&TestHost) + Send + 'static) {
        *self.meanwhile.lock().unwrap() = Some(Box::new(what));
    }

    /// Run `what` just before the `nth` reach for a named session's vault
    /// from now, counted from one.
    fn before_reach(&self, nth: usize, what: impl FnOnce(&TestHost) + Send + 'static) {
        self.reaches.store(0, Ordering::SeqCst);
        *self.before_reach.lock().unwrap() = Some((nth, Box::new(what)));
    }

    fn says(&self, says: Says) {
        *self.says.lock().unwrap() = says;
    }

    fn asked(&self) -> Vec<(String, Vec<Target>)> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }

    fn rows(&self) -> Vec<String> {
        self.store
            .audit_rows("dev")
            .unwrap()
            .into_iter()
            .map(|row| {
                format!(
                    "{} {} {} {}",
                    row.event,
                    row.actor_name.unwrap_or_default(),
                    row.item_id.unwrap_or_default(),
                    row.target.unwrap_or_default()
                )
            })
            .collect()
    }
}

impl AgentHost for TestHost {
    type Epoch = u64;

    fn with_session<T>(&self, op: impl FnOnce(u64, Option<&SqliteStore>) -> T) -> T {
        let sealed = self.sealed.load(Ordering::SeqCst);
        op(
            self.session.load(Ordering::SeqCst),
            (!sealed).then_some(&self.store),
        )
    }

    fn with_vault<T>(
        &self,
        at: Option<u64>,
        op: impl FnOnce(Result<(&SqliteStore, &PayloadCipher)>) -> T,
    ) -> T {
        if at.is_some() {
            let reach = self.reaches.fetch_add(1, Ordering::SeqCst) + 1;
            let due = self
                .before_reach
                .lock()
                .unwrap()
                .take_if(|(nth, _)| *nth == reach);
            if let Some((_, what)) = due {
                what(self);
            }
        }
        let moved = at.is_some_and(|at| at != self.session.load(Ordering::SeqCst));
        match self.sealed.load(Ordering::SeqCst) || moved {
            true => op(Err(Error::Locked)),
            false => op(Ok((&self.store, &self.cipher))),
        }
    }

    fn agents(&self) -> MutexGuard<'_, AgentState> {
        self.held.lock().unwrap()
    }

    fn initialise(&self, _held: &mut AgentState) {}

    fn writer_id(&self) -> String {
        "dev".into()
    }

    fn ask_grant(
        &self,
        client: &Client,
        asking: &Asking,
        going_up: impl FnOnce(&mut AgentState) -> std::result::Result<(), &'static str>,
    ) -> std::result::Result<Verdict, Unasked> {
        going_up(&mut self.agents()).map_err(Unasked::Refused)?;
        self.asked
            .lock()
            .unwrap()
            .push((client.name.clone(), asking.grant.targets.clone()));
        if let Some(meanwhile) = self.meanwhile.lock().unwrap().take() {
            meanwhile(self);
        }
        let item_id = asking.candidates[0].item.id.clone();
        Ok(Verdict::Answered(match *self.says.lock().unwrap() {
            Says::Once => Some(GrantAnswer {
                item_id,
                standing_days: None,
                for_run: false,
            }),
            Says::Days(days) => Some(GrantAnswer {
                item_id,
                standing_days: Some(days),
                for_run: false,
            }),
            Says::No => None,
        }))
    }

    fn changed(&self, _change: Change) {}
}

impl SshHost for TestHost {
    fn ssh_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    fn open_lockbox(&self) -> String {
        "lb".into()
    }

    fn known_hosts(&self) -> String {
        self.known_hosts.clone()
    }
}

// --- the messages, as a client would send them ------------------------------------

fn request_identities() -> Vec<u8> {
    vec![11]
}

fn sign_request(key: &PrivateKey, data: &[u8]) -> Vec<u8> {
    let mut body = vec![13];
    key.public_key()
        .to_bytes()
        .unwrap()
        .encode(&mut body)
        .unwrap();
    data.encode(&mut body).unwrap();
    0u32.encode(&mut body).unwrap();
    body
}

fn session_bind(host: &PrivateKey, session_id: &[u8], forwarding: bool) -> Vec<u8> {
    let mut body = vec![27];
    "session-bind@openssh.com".encode(&mut body).unwrap();
    host.public_key()
        .to_bytes()
        .unwrap()
        .encode(&mut body)
        .unwrap();
    session_id.encode(&mut body).unwrap();
    let signature: Signature = host.try_sign(session_id).unwrap();
    signature.encode_vec().unwrap().encode(&mut body).unwrap();
    forwarding.encode(&mut body).unwrap();
    body
}

fn userauth(session_id: &[u8], user: &str, key: &PrivateKey) -> Vec<u8> {
    let mut out = Vec::new();
    session_id.encode(&mut out).unwrap();
    out.push(50);
    user.encode(&mut out).unwrap();
    "ssh-connection".encode(&mut out).unwrap();
    "publickey".encode(&mut out).unwrap();
    true.encode(&mut out).unwrap();
    key.algorithm().as_str().encode(&mut out).unwrap();
    key.public_key()
        .to_bytes()
        .unwrap()
        .encode(&mut out)
        .unwrap();
    out
}

/// The comments of an identities answer, in order.
fn listed(reply: &[u8]) -> Vec<String> {
    assert_eq!(reply[0], 12);
    let mut reader = Decoder::from_bytes(&reply[1..]).unwrap();
    let count = u32::decode(&mut reader).unwrap();
    (0..count)
        .map(|_| {
            let _blob = Vec::<u8>::decode(&mut reader).unwrap();
            String::decode(&mut reader).unwrap()
        })
        .collect()
}

/// The signature in a sign response, checked against `key` over `data`.
fn verifies(reply: &[u8], key: &PrivateKey, data: &[u8]) -> bool {
    if reply.first() != Some(&14) {
        return false;
    }
    let mut reader = Decoder::from_bytes(&reply[1..]).unwrap();
    let encoded = Vec::<u8>::decode(&mut reader).unwrap();
    let signature = Signature::decode(&mut Decoder::from_bytes(&encoded).unwrap()).unwrap();
    Verifier::verify(key.public_key(), data, &signature).is_ok()
}

const FAILURE: [u8; 1] = [5];

/// The target of a signature by `key` for `purpose`.
fn target(key: &PrivateKey, purpose: SshUse) -> Target {
    Target::Ssh {
        key: fingerprint(key.public_key()),
        purpose,
    }
}

/// A sign-in as `git` to the host holding `server`'s key, called `host`.
fn git_at(host: &str, server: &PrivateKey) -> SshUse {
    SshUse::Login {
        user: "git".into(),
        host: host.into(),
        host_key: fingerprint(server.public_key()),
    }
}

/// One connection's worth of messages, answered in turn.
struct Conn<'h> {
    host: &'h TestHost,
    client: Client,
    bindings: Bindings,
}

impl<'h> Conn<'h> {
    fn new(host: &'h TestHost) -> Self {
        Self {
            host,
            client: client(Some("ssh from git")),
            bindings: Bindings::default(),
        }
    }

    fn send(&mut self, body: &[u8]) -> Vec<u8> {
        answer(self.host, &self.client, &mut self.bindings, body)
    }
}

// --- what is offered -------------------------------------------------------------

// The keys on offer are the lockbox's Ed25519 and ECDSA keys, an encrypted
// one when its item keeps a passphrase for it, each named by its item's
// title; an RSA key and an encrypted one with no passphrase are not. No key
// is opened to list it, so one whose passphrase is wrong is listed too, and
// asked to sign it asks nobody anything. A sealed vault is an agent with no
// keys.
#[test]
fn the_agent_offers_the_keys_it_can_sign_with_and_none_while_sealed() {
    let (key, wrong) = (ed25519(1, ""), ed25519(3, ""));
    let host = TestHost::new(&[
        ("plain", openssh(&key), None),
        (
            "locked",
            encrypted(&ed25519(2, ""), "hunter2"),
            Some("hunter2"),
        ),
        ("wrong", encrypted(&wrong, "hunter2"), Some("nope")),
        ("bare", encrypted(&ed25519(4, ""), "hunter2"), None),
        ("rsa", OPENSSH_RSA.into(), None),
    ]);
    let mut conn = Conn::new(&host);
    let mut names = listed(&conn.send(&request_identities()));
    names.sort();
    assert_eq!(names, ["locked key", "plain key", "wrong key"]);
    assert_eq!(conn.send(&sign_request(&wrong, b"data")), FAILURE);
    assert!(host.asked().is_empty(), "a key that does not open");

    host.sealed.store(true, Ordering::SeqCst);
    assert!(listed(&conn.send(&request_identities())).is_empty());
    assert_eq!(conn.send(&sign_request(&key, b"data")), FAILURE);
    assert!(host.asked().is_empty(), "nothing to ask about");
}

// --- what is signed ----------------------------------------------------------------

// A sign-in to a session the connection bound asks once, naming the host
// and the user, from the SSH agent's client named for the process; the yes
// is good for that one signature, which verifies. Asked again, the person is
// asked again. "For N days" writes a rule for this key, this user and this
// host, and the next sign-in goes through without asking.
#[test]
fn a_sign_in_asks_once_for_each_signature_until_a_rule_stands() {
    let (key, server) = (ed25519(1, ""), ed25519(9, ""));
    let mut host = TestHost::new(&[("gh", openssh(&key), None)]);
    host.known_hosts = format!("github.com {}\n", server.public_key().to_openssh().unwrap());
    let mut conn = Conn::new(&host);
    assert_eq!(conn.send(&session_bind(&server, b"sid", false)), [6]);
    let data = userauth(b"sid", "git", &key);

    assert!(verifies(
        &conn.send(&sign_request(&key, &data)),
        &key,
        &data
    ));
    let login = target(&key, git_at("github.com", &server));
    assert_eq!(
        host.asked(),
        [(
            "SSH on this computer (ssh from git)".to_string(),
            vec![login.clone()]
        )]
    );

    host.says(Says::Days(7));
    assert!(verifies(
        &conn.send(&sign_request(&key, &data)),
        &key,
        &data
    ));
    assert_eq!(host.asked().len(), 1, "a single use: asked again");

    assert!(verifies(
        &conn.send(&sign_request(&key, &data)),
        &key,
        &data
    ));
    assert!(host.asked().is_empty(), "the rule let it through");

    let rows = host.rows();
    let rule = format!(
        "rule_added SSH on this computer (ssh from git) gh git@github.com ({})",
        fingerprint(server.public_key())
    );
    assert!(rows.contains(&rule), "{rows:?}");
    assert_eq!(
        rows.iter().filter(|row| row.starts_with("used ")).count(),
        3,
        "one use per signature: {rows:?}"
    );
}

// A git commit's signature names its namespace. A signature no binding
// vouches for — here a sign-in to a session never bound — is asked for
// every time, and a "for N days" answer to it is refused, since no rule
// could ever cover it.
#[test]
fn a_namespace_is_named_and_an_unverified_signature_never_stands() {
    let key = ed25519(1, "");
    let host = TestHost::new(&[("gh", openssh(&key), None)]);
    let mut conn = Conn::new(&host);

    let mut sshsig = b"SSHSIG".to_vec();
    "git".encode(&mut sshsig).unwrap();
    "".encode(&mut sshsig).unwrap();
    "sha512".encode(&mut sshsig).unwrap();
    [1u8; 64].as_slice().encode(&mut sshsig).unwrap();
    assert!(verifies(
        &conn.send(&sign_request(&key, &sshsig)),
        &key,
        &sshsig
    ));
    assert_eq!(
        host.asked()[0].1,
        [target(&key, SshUse::Namespace("git".into()))]
    );

    host.says(Says::Days(7));
    let data = userauth(b"unbound", "git", &key);
    assert_eq!(conn.send(&sign_request(&key, &data)), FAILURE);
    assert_eq!(host.asked()[0].1, [target(&key, SshUse::Unverified)]);
    assert!(host.rows().iter().any(|row| row.starts_with("denied ")));
}

// A no signs nothing; a connection bound for forwarding is refused every
// signature without anyone being asked; and with the switch off a
// connection ends at its next message.
#[test]
fn a_no_a_forwarded_connection_and_the_switch_off_sign_nothing() {
    let (key, server) = (ed25519(1, ""), ed25519(9, ""));
    let host = TestHost::new(&[("gh", openssh(&key), None)]);

    host.says(Says::No);
    let mut conn = Conn::new(&host);
    assert_eq!(conn.send(&sign_request(&key, b"data")), FAILURE);
    assert_eq!(host.asked().len(), 1);

    host.says(Says::Once);
    let mut forwarded = Conn::new(&host);
    assert_eq!(forwarded.send(&session_bind(&server, b"sid", true)), [6]);
    assert_eq!(forwarded.send(&sign_request(&key, b"data")), FAILURE);
    assert!(host.asked().is_empty());

    host.enabled.store(false, Ordering::SeqCst);
    let mut wire = Vec::new();
    wire::write_message(&mut wire, &request_identities()).unwrap();
    let mut stream = Duplex(wire.as_slice(), Vec::new());
    serve(&host, &mut stream, &client(None));
    assert!(stream.1.is_empty(), "no answer with the switch off");
}

// A rule is for the host's key, not for what `known_hosts` calls it: another
// host the file gives the same name — any program of the user's can write
// one in — is another host, and is asked for. Nor does the rule outlive the
// key it was written for: another key put in the same item is asked for.
#[test]
fn a_rule_covers_the_host_key_and_the_user_key_it_was_written_for() {
    let (key, server, impostor) = (ed25519(1, ""), ed25519(9, ""), ed25519(8, ""));
    let mut host = TestHost::new(&[("gh", openssh(&key), None)]);
    host.known_hosts = [&server, &impostor]
        .map(|k| format!("github.com {}\n", k.public_key().to_openssh().unwrap()))
        .concat();
    host.says(Says::Days(7));

    let mut conn = Conn::new(&host);
    assert_eq!(conn.send(&session_bind(&server, b"sid", false)), [6]);
    let data = userauth(b"sid", "git", &key);
    assert!(verifies(
        &conn.send(&sign_request(&key, &data)),
        &key,
        &data
    ));
    assert_eq!(host.asked().len(), 1);
    assert!(verifies(
        &conn.send(&sign_request(&key, &data)),
        &key,
        &data
    ));
    assert!(host.asked().is_empty(), "the rule stands");

    host.says(Says::No);
    let mut elsewhere = Conn::new(&host);
    assert_eq!(
        elsewhere.send(&session_bind(&impostor, b"sid2", false)),
        [6]
    );
    let data = userauth(b"sid2", "git", &key);
    assert_eq!(elsewhere.send(&sign_request(&key, &data)), FAILURE);
    assert_eq!(
        host.asked()[0].1,
        [target(&key, git_at("github.com", &impostor))],
        "the same name, another key: asked"
    );

    let replacement = ed25519(2, "");
    host.put("gh", &openssh(&replacement), None);
    let data = userauth(b"sid", "git", &replacement);
    assert_eq!(conn.send(&sign_request(&replacement, &data)), FAILURE);
    assert_eq!(
        host.asked()[0].1,
        [target(&replacement, git_at("github.com", &server))],
        "the same item, another key: asked"
    );
}

// A yes is for the key the dialog was put up for. One replaced in its item
// while the person decided, the vault locked and opened again meanwhile, or
// the switch turned off, and nothing is signed: not with the key that was
// there, and not with the one that is there now.
#[test]
fn nothing_is_signed_when_what_the_yes_was_for_has_moved() {
    let (key, replacement) = (ed25519(1, ""), ed25519(2, ""));
    let host = TestHost::new(&[("gh", openssh(&key), None)]);
    let mut conn = Conn::new(&host);

    let other = openssh(&replacement);
    host.meanwhile(move |host| host.put("gh", &other, None));
    assert_eq!(conn.send(&sign_request(&key, b"data")), FAILURE);
    assert_eq!(host.asked().len(), 1);

    host.put("gh", &openssh(&key), None);
    host.meanwhile(TestHost::reopen);
    assert_eq!(conn.send(&sign_request(&key, b"data")), FAILURE);
    assert_eq!(host.asked().len(), 1);

    host.meanwhile(|host| host.switch(false));
    assert_eq!(conn.send(&sign_request(&key, b"data")), FAILURE);
    assert_eq!(host.asked().len(), 1);
    host.switch(true);
    assert!(verifies(
        &conn.send(&sign_request(&key, b"data")),
        &key,
        b"data"
    ));
}

// A key under a passphrase is opened with no lock held, so the item can
// change while it is being opened. The key signs only for the item as it is
// when the signature is made: one replaced in that gap, or the switch turned
// off in it, signs nothing. A signature reaches for the vault three times —
// to find the key, to read it again after the yes, and to sign.
#[test]
fn a_key_opened_for_an_item_that_changed_since_signs_nothing() {
    let (key, replacement) = (ed25519(1, ""), ed25519(2, ""));
    let locked = encrypted(&key, "hunter2");
    let host = TestHost::new(&[("gh", locked.clone(), Some("hunter2"))]);
    let mut conn = Conn::new(&host);
    assert!(verifies(
        &conn.send(&sign_request(&key, b"data")),
        &key,
        b"data"
    ));

    let other = openssh(&replacement);
    host.before_reach(3, move |host| host.put("gh", &other, None));
    assert_eq!(conn.send(&sign_request(&key, b"data")), FAILURE);

    host.put("gh", &locked, Some("hunter2"));
    host.before_reach(3, |host| host.switch(false));
    assert_eq!(conn.send(&sign_request(&key, b"data")), FAILURE);
    host.switch(true);

    // The same key under another passphrase is another sealed key.
    let rewrapped = encrypted(&key, "correct horse");
    host.before_reach(3, move |host| {
        host.put("gh", &rewrapped, Some("correct horse"))
    });
    assert_eq!(conn.send(&sign_request(&key, b"data")), FAILURE);
    assert!(verifies(
        &conn.send(&sign_request(&key, b"data")),
        &key,
        b"data"
    ));
}

// The switch is the session's, read under the locks a grant is decided
// under: off, a standing rule lets nothing through and nobody is asked,
// whatever the host's settings said when the message arrived.
#[test]
fn a_standing_rule_signs_nothing_with_the_switch_off() {
    let key = ed25519(1, "");
    let host = TestHost::new(&[("gh", openssh(&key), None)]);
    let mut conn = Conn::new(&host);
    let mut sshsig = b"SSHSIG".to_vec();
    "git".encode(&mut sshsig).unwrap();
    "".encode(&mut sshsig).unwrap();
    "sha512".encode(&mut sshsig).unwrap();
    [1u8; 64].as_slice().encode(&mut sshsig).unwrap();

    host.says(Says::Days(7));
    assert!(verifies(
        &conn.send(&sign_request(&key, &sshsig)),
        &key,
        &sshsig
    ));
    assert_eq!(host.asked().len(), 1);
    assert!(verifies(
        &conn.send(&sign_request(&key, &sshsig)),
        &key,
        &sshsig
    ));
    assert!(host.asked().is_empty(), "the rule stands");

    host.switch(false);
    assert_eq!(conn.send(&sign_request(&key, &sshsig)), FAILURE);
    assert!(host.asked().is_empty(), "off: nothing is asked");
    host.switch(true);
    assert!(verifies(
        &conn.send(&sign_request(&key, &sshsig)),
        &key,
        &sshsig
    ));
}

/// A stream that reads from one buffer and writes to another.
struct Duplex<'a>(&'a [u8], Vec<u8>);

impl std::io::Read for Duplex<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl std::io::Write for Duplex<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.1.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// --- OpenSSH's own tools against the socket ----------------------------------------

/// Run `program` with `args` against the agent at `socket`, or `None` when
/// the program is not installed here.
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
fn openssh_tool(
    program: &str,
    args: &[&str],
    socket: &std::path::Path,
) -> Option<std::process::Output> {
    match std::process::Command::new(program)
        .args(args)
        .env("SSH_AUTH_SOCK", socket)
        .env_remove("SSH_AGENT_PID")
        .output()
    {
        Ok(output) => Some(output),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!("{program}: {e}"),
    }
}

// The listener on a socket of its own, driven by `ssh-add -L` and
// `ssh-keygen -Y sign`/`-Y verify`: the key listed is the lockbox's, and a
// signature made through the agent — a yes in the dialog — verifies as the
// git namespace's. Skipped where OpenSSH's tools are not installed. Not on a
// phone, which is Unix too and has no listener to drive: `server`, `socket`
// and `peer` are the desktop's.
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
#[test]
fn openssh_lists_the_key_and_signs_through_the_agent() {
    use std::sync::Arc;

    let key = ed25519(1, "");
    let host = Arc::new(TestHost::new(&[("gh", openssh(&key), None)]));
    let dir = tempfile::tempdir().unwrap();
    let listener = crate::server::bind_ssh_agent(dir.path()).unwrap();
    let socket = dir.path().join(crate::socket::SSH_AGENT_FILE);
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "owner-only");
    }
    let serving = host.clone();
    std::thread::spawn(move || {
        use interprocess::local_socket::traits::ListenerExt;
        for stream in listener.incoming().flatten() {
            let client = client(peer::process(&stream).as_deref());
            serve(&*serving, stream, &client);
        }
    });

    let Some(listed) = openssh_tool("ssh-add", &["-L"], &socket) else {
        eprintln!("ssh-add is not installed: skipped");
        return;
    };
    let line = String::from_utf8(listed.stdout).unwrap();
    let public = key.public_key().to_openssh().unwrap();
    assert!(line.starts_with(public.trim_end()), "{line}");
    assert!(line.trim_end().ends_with("gh key"), "{line}");

    let files = tempfile::tempdir().unwrap();
    let message = files.path().join("message");
    std::fs::write(&message, "a commit").unwrap();
    let public_file = files.path().join("key.pub");
    std::fs::write(&public_file, format!("{public}\n")).unwrap();
    let path = |p: &std::path::Path| p.to_str().unwrap().to_string();
    let Some(signed) = openssh_tool(
        "ssh-keygen",
        &[
            "-Y",
            "sign",
            "-U",
            "-n",
            "git",
            "-f",
            &path(&public_file),
            &path(&message),
        ],
        &socket,
    ) else {
        eprintln!("ssh-keygen is not installed: skipped");
        return;
    };
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let (who, targets) = host.asked().remove(0);
    assert!(who.starts_with("SSH on this computer (ssh-keygen"), "{who}");
    assert_eq!(targets, [target(&key, SshUse::Namespace("git".into()))]);

    let allowed = files.path().join("allowed_signers");
    std::fs::write(&allowed, format!("me@rowel {public}\n")).unwrap();
    let signature = files.path().join("message.sig");
    let verified = std::process::Command::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            &path(&allowed),
            "-I",
            "me@rowel",
            "-n",
            "git",
            "-s",
            &path(&signature),
        ])
        .stdin(std::fs::File::open(&message).unwrap())
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
}
