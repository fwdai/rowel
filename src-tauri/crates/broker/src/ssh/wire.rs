//! The agent protocol on the wire, as OpenSSH speaks it (`PROTOCOL.agent`,
//! draft-miller-ssh-agent): each message a `uint32` length and that many
//! bytes, the first of them its type. Only what the agent answers is read:
//! the list of keys, a signature, and the `session-bind@openssh.com`
//! extension. Everything else reads as [`Request::Other`], which the agent
//! answers with `SSH_AGENT_FAILURE`.

use std::io::{self, Read, Write};

use ssh_key::encoding::{Decode, Decoder, Encode};

/// The most a message may be, as OpenSSH's own agent bounds it
/// (`AGENT_MAX_LEN`): a longer one ends the connection.
pub const MAX_MESSAGE: usize = 256 * 1024;

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;

const SESSION_BIND: &str = "session-bind@openssh.com";

/// A message the agent reads.
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    /// `SSH_AGENTC_REQUEST_IDENTITIES`: the keys on offer.
    Identities,
    /// `SSH_AGENTC_SIGN_REQUEST`: `data` signed with the key whose public
    /// blob is `key`. The flags only choose an RSA hash, and no RSA key is
    /// offered, so they are not kept.
    Sign { key: Vec<u8>, data: Vec<u8> },
    /// `session-bind@openssh.com`: the client says which host it is talking
    /// to — the host's key, the session's id, the host's signature over that
    /// id — and whether it is binding a connection it forwards to the host.
    SessionBind {
        host_key: Vec<u8>,
        session_id: Vec<u8>,
        signature: Vec<u8>,
        forwarding: bool,
    },
    /// Anything else, or a message that does not read.
    Other,
}

/// The next message on `stream`: `None` once the client has hung up between
/// messages, an error for a message cut short or longer than
/// [`MAX_MESSAGE`].
pub fn read_message(stream: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "an agent message of no length, or longer than an agent takes",
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    Ok(Some(body))
}

/// `body` on `stream`, behind its length.
pub fn write_message(stream: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(io::Error::other)?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// What `body` asks for.
pub fn parse(body: &[u8]) -> Request {
    let Some((&kind, rest)) = body.split_first() else {
        return Request::Other;
    };
    let parsed = match kind {
        REQUEST_IDENTITIES if rest.is_empty() => Some(Request::Identities),
        SIGN_REQUEST => sign_request(rest),
        EXTENSION => extension(rest),
        _ => None,
    };
    parsed.unwrap_or(Request::Other)
}

fn sign_request(rest: &[u8]) -> Option<Request> {
    let mut reader = Decoder::from_bytes(rest).ok()?;
    let key = Vec::<u8>::decode(&mut reader).ok()?;
    let data = Vec::<u8>::decode(&mut reader).ok()?;
    let _flags = u32::decode(&mut reader).ok()?;
    reader.finish(Request::Sign { key, data }).ok()
}

fn extension(rest: &[u8]) -> Option<Request> {
    let mut reader = Decoder::from_bytes(rest).ok()?;
    if String::decode(&mut reader).ok()? != SESSION_BIND {
        return None;
    }
    let host_key = Vec::<u8>::decode(&mut reader).ok()?;
    let session_id = Vec::<u8>::decode(&mut reader).ok()?;
    let signature = Vec::<u8>::decode(&mut reader).ok()?;
    let forwarding = bool::decode(&mut reader).ok()?;
    reader
        .finish(Request::SessionBind {
            host_key,
            session_id,
            signature,
            forwarding,
        })
        .ok()
}

/// `SSH_AGENT_FAILURE`.
pub fn failure() -> Vec<u8> {
    vec![FAILURE]
}

/// `SSH_AGENT_SUCCESS`.
pub fn success() -> Vec<u8> {
    vec![SUCCESS]
}

/// `SSH_AGENT_IDENTITIES_ANSWER`: each key's public blob and its comment.
pub fn identities<'a>(keys: impl ExactSizeIterator<Item = (&'a [u8], &'a str)>) -> Vec<u8> {
    let mut body = vec![IDENTITIES_ANSWER];
    let encoded = (keys.len() as u32).encode(&mut body).and_then(|()| {
        keys.into_iter().try_for_each(|(blob, comment)| {
            blob.encode(&mut body)?;
            comment.encode(&mut body)
        })
    });
    // A `Vec` takes whatever is written to it.
    debug_assert!(encoded.is_ok());
    body
}

/// `SSH_AGENT_SIGN_RESPONSE`: the signature, as the SSH wire encodes one
/// (its algorithm's name, then the signature itself).
pub fn sign_response(signature: &ssh_key::Signature) -> Option<Vec<u8>> {
    let mut body = vec![SIGN_RESPONSE];
    let encoded = signature.encode_vec().ok()?;
    encoded.encode(&mut body).ok()?;
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(bytes: &[u8]) -> Vec<u8> {
        let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn a_message_is_its_length_and_its_body() {
        let mut out = Vec::new();
        write_message(&mut out, &[11]).unwrap();
        assert_eq!(out, [0, 0, 0, 1, 11]);
        let mut read = out.as_slice();
        assert_eq!(read_message(&mut read).unwrap(), Some(vec![11]));
        assert_eq!(read_message(&mut read).unwrap(), None, "hung up");
    }

    // A message longer than an agent takes, or of no length, ends the
    // connection rather than being read into memory; one cut short is an
    // error, not a hang-up.
    #[test]
    fn a_message_out_of_bounds_or_cut_short_is_an_error() {
        let too_long = ((MAX_MESSAGE + 1) as u32).to_be_bytes();
        assert!(read_message(&mut too_long.as_slice()).is_err());
        assert!(read_message(&mut [0u8, 0, 0, 0].as_slice()).is_err());
        assert!(read_message(&mut [0u8, 0, 0, 4, 13].as_slice()).is_err());
    }

    #[test]
    fn the_three_requests_read_and_everything_else_is_other() {
        assert_eq!(parse(&[11]), Request::Identities);

        let mut sign = vec![13];
        sign.extend(string(b"key"));
        sign.extend(string(b"data"));
        sign.extend(2u32.to_be_bytes());
        assert_eq!(
            parse(&sign),
            Request::Sign {
                key: b"key".to_vec(),
                data: b"data".to_vec()
            }
        );

        let mut bind = vec![27];
        bind.extend(string(SESSION_BIND.as_bytes()));
        bind.extend(string(b"hostkey"));
        bind.extend(string(b"sid"));
        bind.extend(string(b"sig"));
        bind.push(1);
        assert_eq!(
            parse(&bind),
            Request::SessionBind {
                host_key: b"hostkey".to_vec(),
                session_id: b"sid".to_vec(),
                signature: b"sig".to_vec(),
                forwarding: true,
            }
        );

        // Adding a key, locking the agent, another extension, a sign request
        // with bytes after its flags, nothing at all.
        assert_eq!(parse(&[17]), Request::Other);
        assert_eq!(parse(&[22]), Request::Other);
        let mut query = vec![27];
        query.extend(string(b"query"));
        assert_eq!(parse(&query), Request::Other);
        sign.push(0);
        assert_eq!(parse(&sign), Request::Other);
        assert_eq!(parse(&[]), Request::Other);
    }

    #[test]
    fn the_identities_answer_lists_each_blob_and_comment() {
        let blobs = [(b"k1".as_slice(), "one"), (b"k2".as_slice(), "two")];
        let mut expected = vec![12, 0, 0, 0, 2];
        expected.extend(string(b"k1"));
        expected.extend(string(b"one"));
        expected.extend(string(b"k2"));
        expected.extend(string(b"two"));
        assert_eq!(identities(blobs.into_iter()), expected);
        assert_eq!(identities(std::iter::empty()), [12, 0, 0, 0, 0]);
    }
}
