//! What a signature is for, read out of the data the agent is asked to sign,
//! and the sessions a connection has bound to the hosts it talks to.
//!
//! OpenSSH's client tells its agent which host it is talking to
//! (`session-bind@openssh.com`): the host's key, the session's id, and the
//! host's own signature over that id, which the agent checks, so a binding
//! names a host that holds that key for that session and no other. A sign-in
//! signs a `SSH_MSG_USERAUTH_REQUEST` that starts with the session's id; one
//! whose id is a session the connection bound is a sign-in to that host, as
//! that user. The host is its key, by fingerprint: the name it goes by in
//! `known_hosts` is carried beside it for the dialog and decides nothing. A signature `ssh-keygen -Y sign` asks for is an `SSHSIG` blob,
//! which names its namespace — `git` for a commit. Anything else, a sign-in
//! included whose session nothing bound, is [`SshUse::Unverified`]: asked
//! for every time, and never kept as a rule.

use signature::Verifier;
use ssh_key::encoding::{Decode, Decoder};
use ssh_key::{HashAlg, PublicKey, Signature};

use crate::grant::SshUse;

/// The longest session id a binding may name, as OpenSSH's agent bounds it
/// (`AGENT_MAX_SID_LEN`).
const MAX_SESSION_ID: usize = 128;
/// The most bindings one connection may make (`AGENT_MAX_SESSION_IDS`).
const MAX_BINDINGS: usize = 16;

const USERAUTH_REQUEST: u8 = 50;
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";

/// A session a connection bound: the host's key, and the session's id.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    host_key: PublicKey,
    session_id: Vec<u8>,
    forwarding: bool,
}

/// What one connection has bound, in the order it bound it.
#[derive(Default)]
pub struct Bindings(Vec<Binding>);

impl Bindings {
    /// Take a `session-bind@openssh.com`: the host's `signature` over
    /// `session_id` has to verify under `host_key`, and the binding has to be
    /// one OpenSSH's agent would take — a session id of at most 128 bytes, at
    /// most 16 bindings, none after one bound for a sign-in, and a session
    /// already bound only to the key it was bound to. Whether it was taken.
    pub fn bind(
        &mut self,
        host_key: &[u8],
        session_id: &[u8],
        signature: &[u8],
        forwarding: bool,
    ) -> bool {
        let Ok(host_key) = PublicKey::from_bytes(host_key) else {
            return false;
        };
        if session_id.is_empty() || session_id.len() > MAX_SESSION_ID {
            return false;
        }
        let Some(signature) = Decoder::from_bytes(signature).ok().and_then(|mut reader| {
            let signature = Signature::decode(&mut reader).ok()?;
            reader.finish(signature).ok()
        }) else {
            return false;
        };
        // An RSA host key does not verify here: RSA is not in the build. A
        // client whose bind is refused goes on without one, and its sign-ins
        // are asked for every time.
        if Verifier::verify(&host_key, session_id, &signature).is_err() {
            return false;
        }
        for bound in &self.0 {
            if !bound.forwarding {
                return false;
            }
            if bound.session_id == session_id {
                return bound.host_key.key_data() == host_key.key_data();
            }
        }
        if self.0.len() >= MAX_BINDINGS {
            return false;
        }
        self.0.push(Binding {
            host_key,
            session_id: session_id.to_vec(),
            forwarding,
        });
        true
    }

    /// Whether the connection was bound for forwarding: it carries a
    /// client's requests on from another machine, which this agent does not
    /// serve.
    pub fn forwarding(&self) -> bool {
        self.0.iter().any(|bound| bound.forwarding)
    }

    /// The host key of the session `session_id` names, when the connection
    /// bound it.
    fn host_key(&self, session_id: &[u8]) -> Option<&PublicKey> {
        self.0
            .iter()
            .find(|bound| bound.session_id == session_id)
            .map(|bound| &bound.host_key)
    }
}

/// A key's `SHA256:…` fingerprint: what a grant or a rule names a key by.
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// What signing `data` with `key` is for: a sign-in to a bound session's host
/// as the user the request names, the host being its key and called what
/// `name_host` calls it; a signature under a namespace; or unverified.
pub fn purpose(
    data: &[u8],
    key: &PublicKey,
    bindings: &Bindings,
    name_host: impl FnOnce(&PublicKey) -> String,
) -> SshUse {
    if let Some(namespace) = sshsig_namespace(data) {
        return SshUse::Namespace(namespace);
    }
    let Some(request) = userauth(data, key) else {
        return SshUse::Unverified;
    };
    let Some(host_key) = bindings.host_key(&request.session_id) else {
        return SshUse::Unverified;
    };
    // A host-bound sign-in names the host's key itself; one naming another
    // than the session's is not the sign-in it says it is.
    if request
        .host_key
        .is_some_and(|named| named.key_data() != host_key.key_data())
    {
        return SshUse::Unverified;
    }
    SshUse::Login {
        user: request.user,
        host: name_host(host_key),
        host_key: fingerprint(host_key),
    }
}

/// A `SSH_MSG_USERAUTH_REQUEST` as a client signs it to sign in with `key`.
struct Userauth {
    session_id: Vec<u8>,
    user: String,
    host_key: Option<PublicKey>,
}

/// `data` as a public-key sign-in with `key` (RFC 4252 § 7, and OpenSSH's
/// host-bound form), read the way OpenSSH's agent reads it: a session id,
/// the request's type, the user, `ssh-connection`, the method, a signature
/// to follow, the key's algorithm and the key itself — the one asked to
/// sign — then, for the host-bound method, the host's key, and nothing
/// after.
fn userauth(data: &[u8], key: &PublicKey) -> Option<Userauth> {
    let mut reader = Decoder::from_bytes(data).ok()?;
    let session_id = Vec::<u8>::decode(&mut reader).ok()?;
    if session_id.is_empty() || u8::decode(&mut reader).ok()? != USERAUTH_REQUEST {
        return None;
    }
    let user = String::decode(&mut reader).ok()?;
    if String::decode(&mut reader).ok()? != "ssh-connection" {
        return None;
    }
    let hostbound = match String::decode(&mut reader).ok()?.as_str() {
        "publickey" => false,
        "publickey-hostbound-v00@openssh.com" => true,
        _ => return None,
    };
    if !bool::decode(&mut reader).ok()? {
        return None;
    }
    let algorithm = String::decode(&mut reader).ok()?;
    let signing = PublicKey::from_bytes(&Vec::<u8>::decode(&mut reader).ok()?).ok()?;
    if signing.key_data() != key.key_data() || algorithm != key.algorithm().as_str() {
        return None;
    }
    let host_key = match hostbound {
        true => Some(PublicKey::from_bytes(&Vec::<u8>::decode(&mut reader).ok()?).ok()?),
        false => None,
    };
    reader
        .finish(Userauth {
            session_id,
            user,
            host_key,
        })
        .ok()
}

/// The namespace of an `SSHSIG` blob (OpenSSH's `PROTOCOL.sshsig`): the
/// magic, the namespace, a reserved string, the hash's name and the hash of
/// the message, and nothing after.
fn sshsig_namespace(data: &[u8]) -> Option<String> {
    let rest = data.strip_prefix(SSHSIG_MAGIC)?;
    let mut reader = Decoder::from_bytes(rest).ok()?;
    let namespace = String::decode(&mut reader).ok()?;
    let _reserved = Vec::<u8>::decode(&mut reader).ok()?;
    let _hash = String::decode(&mut reader).ok()?;
    let _digest = Vec::<u8>::decode(&mut reader).ok()?;
    let namespace = reader.finish(namespace).ok()?;
    (!namespace.is_empty()).then_some(namespace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::fixtures::ed25519;
    use signature::Signer;
    use ssh_key::encoding::Encode;
    use ssh_key::PrivateKey;

    fn key(seed: u8) -> PrivateKey {
        ed25519(seed, "")
    }

    fn blob(key: &PrivateKey) -> Vec<u8> {
        key.public_key().to_bytes().unwrap()
    }

    fn signed(host: &PrivateKey, session_id: &[u8]) -> Vec<u8> {
        let signature: Signature = Signer::try_sign(host, session_id).unwrap();
        signature.encode_vec().unwrap()
    }

    fn userauth_blob(
        session_id: &[u8],
        user: &str,
        key: &PrivateKey,
        host: Option<&PrivateKey>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        session_id.encode(&mut out).unwrap();
        out.push(USERAUTH_REQUEST);
        user.encode(&mut out).unwrap();
        "ssh-connection".encode(&mut out).unwrap();
        let method = match host {
            Some(_) => "publickey-hostbound-v00@openssh.com",
            None => "publickey",
        };
        method.encode(&mut out).unwrap();
        true.encode(&mut out).unwrap();
        key.algorithm().as_str().encode(&mut out).unwrap();
        blob(key).encode(&mut out).unwrap();
        if let Some(host) = host {
            blob(host).encode(&mut out).unwrap();
        }
        out
    }

    fn sshsig_blob(namespace: &str) -> Vec<u8> {
        let mut out = SSHSIG_MAGIC.to_vec();
        namespace.encode(&mut out).unwrap();
        "".encode(&mut out).unwrap();
        "sha512".encode(&mut out).unwrap();
        [7u8; 64].as_slice().encode(&mut out).unwrap();
        out
    }

    fn named(_: &PublicKey) -> String {
        "github.com".into()
    }

    // A sign-in whose session the connection bound — the host proved it
    // holds the key for that session — is a sign-in to that host as the
    // user it names; the host-bound form too, when the key it names is the
    // session's.
    #[test]
    fn a_sign_in_to_a_bound_session_names_the_host_and_the_user() {
        let (host, user_key) = (key(1), key(2));
        let mut bindings = Bindings::default();
        assert!(bindings.bind(&blob(&host), b"sid", &signed(&host, b"sid"), false));

        let data = userauth_blob(b"sid", "git", &user_key, None);
        let login = SshUse::Login {
            user: "git".into(),
            host: "github.com".into(),
            host_key: fingerprint(host.public_key()),
        };
        assert_eq!(
            purpose(&data, user_key.public_key(), &bindings, named),
            login
        );
        let data = userauth_blob(b"sid", "git", &user_key, Some(&host));
        assert_eq!(
            purpose(&data, user_key.public_key(), &bindings, named),
            login
        );
    }

    // What the binding does not vouch for asks every time: a session it
    // never bound, a host-bound sign-in naming another host's key, a sign-in
    // for a key other than the one asked to sign, and data that is neither a
    // sign-in nor a namespaced signature.
    #[test]
    fn what_no_binding_vouches_for_is_unverified() {
        let (host, other, user_key) = (key(1), key(3), key(2));
        let mut bindings = Bindings::default();
        bindings.bind(&blob(&host), b"sid", &signed(&host, b"sid"), false);
        let unverified = |data: &[u8]| purpose(data, user_key.public_key(), &bindings, named);

        assert_eq!(
            unverified(&userauth_blob(b"other", "git", &user_key, None)),
            SshUse::Unverified
        );
        assert_eq!(
            unverified(&userauth_blob(b"sid", "git", &user_key, Some(&other))),
            SshUse::Unverified
        );
        assert_eq!(
            unverified(&userauth_blob(b"sid", "git", &other, None)),
            SshUse::Unverified
        );
        assert_eq!(unverified(b"anything at all"), SshUse::Unverified);
        let mut trailing = userauth_blob(b"sid", "git", &user_key, None);
        trailing.push(0);
        assert_eq!(unverified(&trailing), SshUse::Unverified);

        let unbound = Bindings::default();
        let data = userauth_blob(b"sid", "git", &user_key, None);
        assert_eq!(
            purpose(&data, user_key.public_key(), &unbound, named),
            SshUse::Unverified
        );
    }

    #[test]
    fn an_sshsig_blob_names_its_namespace() {
        let user_key = key(2);
        let bindings = Bindings::default();
        assert_eq!(
            purpose(&sshsig_blob("git"), user_key.public_key(), &bindings, named),
            SshUse::Namespace("git".into())
        );
        assert_eq!(
            purpose(&sshsig_blob(""), user_key.public_key(), &bindings, named),
            SshUse::Unverified
        );
        let mut trailing = sshsig_blob("git");
        trailing.push(0);
        assert_eq!(
            purpose(&trailing, user_key.public_key(), &bindings, named),
            SshUse::Unverified
        );
    }

    // A binding is taken only when the host's signature over the session id
    // verifies, and only as OpenSSH's agent takes one: no binding after one
    // for a sign-in, a session bound again only to its own key, at most 16,
    // and session ids no longer than 128 bytes.
    #[test]
    fn a_binding_is_taken_only_as_openssh_takes_one() {
        let (host, other) = (key(1), key(3));
        let mut bindings = Bindings::default();
        assert!(
            !bindings.bind(&blob(&host), b"sid", &signed(&other, b"sid"), false),
            "forged"
        );
        assert!(
            !bindings.bind(&blob(&host), b"sid", &signed(&host, b"else"), false),
            "replayed"
        );
        let long = [1u8; MAX_SESSION_ID + 1];
        assert!(!bindings.bind(&blob(&host), &long, &signed(&host, &long), false));
        assert!(!bindings.bind(b"junk", b"sid", &signed(&host, b"sid"), false));

        assert!(bindings.bind(&blob(&host), b"sid", &signed(&host, b"sid"), false));
        assert!(
            !bindings.bind(&blob(&host), b"sid2", &signed(&host, b"sid2"), false),
            "after a sign-in's"
        );
        assert!(!bindings.forwarding());

        let mut forwarded = Bindings::default();
        assert!(forwarded.bind(&blob(&host), b"a", &signed(&host, b"a"), true));
        assert!(
            forwarded.bind(&blob(&host), b"a", &signed(&host, b"a"), true),
            "the same again"
        );
        assert!(
            !forwarded.bind(&blob(&other), b"a", &signed(&other, b"a"), true),
            "another key"
        );
        assert!(forwarded.forwarding());
        for n in 1..MAX_BINDINGS as u8 {
            assert!(forwarded.bind(&blob(&host), &[n], &signed(&host, &[n]), true));
        }
        assert!(
            !forwarded.bind(&blob(&host), b"z", &signed(&host, b"z"), true),
            "too many"
        );
    }
}
