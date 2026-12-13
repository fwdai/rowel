//! The WebDAV calls the store makes (`PROPFIND`, `GET`, `PUT`, `MKCOL`,
//! `DELETE`), each signed in with HTTP Basic, and the sentences their
//! failures become.
//!
//! No redirect is followed: the sign-in goes with every request, and a server
//! that sends one elsewhere is answered with an error, never with the
//! credentials sent on to wherever it pointed. Bodies are bytes; a listing is
//! capped at [`MAX_XML_BYTES`] and a download at the caller's cap, before
//! either is held whole.

use std::borrow::Cow;

use percent_encoding::percent_decode_str;
use reqwest::header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH};
use reqwest::{Method, RequestBuilder, Response, StatusCode};
use url::Url;

use super::login::{basic_authorization, folder_url};
use super::multistatus::{self, entity_tag, Resource};
use crate::error::{Error, Result};
use crate::sync::account::Tokens;
use crate::sync::{http_client_builder, read_capped};

/// The most of a `PROPFIND` answer held: thousands of resources.
const MAX_XML_BYTES: usize = 4 * 1024 * 1024;

/// The properties every `PROPFIND` asks for, and nothing else.
const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getetag/><d:getcontentlength/><d:getlastmodified/></d:prop></d:propfind>"#;

// Surfaced verbatim, by the connect and by the sync indicator.
pub(super) const WRONG_LOGIN: &str = "the WebDAV server did not accept this user name and password";
const REFUSED: &str = "the WebDAV server does not let this user open that folder";
pub(super) const CANNOT_WRITE: &str =
    "the WebDAV server does not let this user write in that folder";
pub(super) const NOT_DAV: &str = "this address is not a WebDAV folder; use the WebDAV address the \
                                  server's settings show (on Nextcloud, …/remote.php/dav/files/<user name>/)";
const REDIRECTED: &str =
    "the WebDAV server sent this address on to another one; enter the address \
                          of the WebDAV folder itself";
const FULL: &str = "the WebDAV server is out of space";
const TOO_LARGE: &str = "the WebDAV server refused a file this large";
const FOLDER_GONE: &str = "the WebDAV folder this lockbox syncs to is not on the server any more; \
                           disconnect, then connect again";

#[derive(Clone, Copy)]
pub(super) enum Depth {
    Zero,
    One,
}

/// What a `PUT` is conditional on.
pub(super) enum Condition<'a> {
    /// Nothing is at the URL (`If-None-Match: *`): a create.
    Absent,
    /// Something is, with this entity-tag, or `*` for whatever it holds
    /// (`If-Match`).
    Matches(&'a str),
}

/// How a `PUT` ended, short of an error.
pub(super) enum Put {
    /// It landed; the server's new entity-tag for the file, when it gave one.
    Written(Option<String>),
    /// Its condition did not hold (`412`).
    Refused,
}

/// One signed-in WebDAV folder.
pub(super) struct Dav {
    client: reqwest::Client,
    authorization: HeaderValue,
    root: Url,
}

impl Dav {
    pub(super) fn new(root: Url, user: &str, password: &str) -> Self {
        let client = http_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("the HTTPS client could not be built");
        Self {
            client,
            authorization: basic_authorization(user, password),
            root,
        }
    }

    /// The connection a token file holds, or `None` when it is not a whole
    /// one.
    pub(super) fn from_tokens(tokens: &Tokens) -> Option<Self> {
        let root = folder_url(tokens.account.as_deref()?).ok()?;
        let user = tokens.user.as_deref()?;
        let password = tokens.password.as_deref()?;
        Some(Self::new(root, user, password))
    }

    /// The folder the user named, ending in `/`.
    pub(super) fn root(&self) -> &Url {
        &self.root
    }

    fn request(&self, method: Method, url: &Url) -> RequestBuilder {
        self.client
            .request(method, url.clone())
            .header(AUTHORIZATION, self.authorization.clone())
    }

    async fn send(&self, request: RequestBuilder, url: &Url) -> Result<Response> {
        request.send().await.map_err(|e| transport_error(url, &e))
    }

    /// The resources at `url` (and directly inside it, at [`Depth::One`]),
    /// or `None` when there is nothing there.
    pub(super) async fn propfind(&self, url: &Url, depth: Depth) -> Result<Option<Vec<Resource>>> {
        let method = propfind_method();
        let request = self
            .request(method.clone(), url)
            .header(
                "Depth",
                match depth {
                    Depth::Zero => "0",
                    Depth::One => "1",
                },
            )
            .header(CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(PROPFIND_BODY);
        let mut response = self.send(request, url).await?;
        match response.status() {
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::MULTI_STATUS => {
                let body =
                    read_capped(&mut response, MAX_XML_BYTES)
                        .await
                        .map_err(|e| match e {
                            Error::FileTooLarge => Error::Other(
                                "the WebDAV server's answer could not be read: it is too large"
                                    .into(),
                            ),
                            e => e,
                        })?;
                multistatus::parse(&body).map(Some)
            }
            // A web server that is not one: a page, or a method it does not
            // know.
            status
                if status.is_success()
                    || matches!(
                        status,
                        StatusCode::METHOD_NOT_ALLOWED
                            | StatusCode::NOT_IMPLEMENTED
                            | StatusCode::BAD_REQUEST
                    ) =>
            {
                Err(Error::Other(NOT_DAV.into()))
            }
            status => Err(status_error(status, &method)),
        }
    }

    /// The file at `url`, refusing more than `max_bytes` before it is held
    /// whole; `None` when there is none.
    pub(super) async fn get(&self, url: &Url, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        let mut response = self.send(self.request(Method::GET, url), url).await?;
        match response.status() {
            StatusCode::NOT_FOUND => Ok(None),
            status if status.is_success() => {
                if response
                    .content_length()
                    .is_some_and(|len| len > max_bytes as u64)
                {
                    return Err(Error::FileTooLarge);
                }
                read_capped(&mut response, max_bytes).await.map(Some)
            }
            status => Err(status_error(status, &Method::GET)),
        }
    }

    pub(super) async fn put(
        &self,
        url: &Url,
        condition: Condition<'_>,
        bytes: Vec<u8>,
    ) -> Result<Put> {
        let (name, value) = match condition {
            Condition::Absent => (IF_NONE_MATCH, "*"),
            Condition::Matches(tag) => (IF_MATCH, tag),
        };
        let value = HeaderValue::from_str(value)
            .map_err(|_| Error::Other("the WebDAV file's revision cannot be sent back".into()))?;
        let request = self
            .request(Method::PUT, url)
            .header(name, value)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(bytes);
        let response = self.send(request, url).await?;
        match response.status() {
            StatusCode::PRECONDITION_FAILED => Ok(Put::Refused),
            StatusCode::CONFLICT => Err(Error::Other(FOLDER_GONE.into())),
            status if status.is_success() => Ok(Put::Written(
                response
                    .headers()
                    .get(ETAG)
                    .and_then(|tag| tag.to_str().ok())
                    .and_then(entity_tag),
            )),
            status => Err(status_error(status, &Method::PUT)),
        }
    }

    /// Make the collection `url`, or find it there already.
    pub(super) async fn mkcol(&self, url: &Url) -> Result<()> {
        let method = Method::from_bytes(b"MKCOL").expect("a valid method");
        let response = self.send(self.request(method.clone(), url), url).await?;
        match response.status() {
            // Taken: RFC 4918 answers a MKCOL on a mapped URL with 405.
            StatusCode::CREATED | StatusCode::METHOD_NOT_ALLOWED => Ok(()),
            StatusCode::CONFLICT => Err(Error::Other(FOLDER_GONE.into())),
            status if status.is_success() => Ok(()),
            status => Err(status_error(status, &method)),
        }
    }

    /// Delete `url`. Already gone counts as deleted.
    pub(super) async fn delete(&self, url: &Url) -> Result<()> {
        let response = self.send(self.request(Method::DELETE, url), url).await?;
        match response.status() {
            StatusCode::NOT_FOUND => Ok(()),
            status if status.is_success() => Ok(()),
            status => Err(status_error(status, &Method::DELETE)),
        }
    }
}

fn propfind_method() -> Method {
    Method::from_bytes(b"PROPFIND").expect("a valid method")
}

/// A status no call here expects, as a sentence. A `403` says whether it was
/// a read or a write that was refused.
fn status_error(status: StatusCode, method: &Method) -> Error {
    let writes = !matches!(method.as_str(), "GET" | "PROPFIND");
    Error::Other(match status {
        StatusCode::UNAUTHORIZED => WRONG_LOGIN.into(),
        StatusCode::FORBIDDEN if writes => CANNOT_WRITE.into(),
        StatusCode::FORBIDDEN => REFUSED.into(),
        StatusCode::INSUFFICIENT_STORAGE => FULL.into(),
        StatusCode::PAYLOAD_TOO_LARGE => TOO_LARGE.into(),
        status if status.is_redirection() => REDIRECTED.into(),
        status => format!("the WebDAV server answered {status} to {method}"),
    })
}

/// A request that got no answer, as a sentence naming the host and nothing
/// else of the URL.
fn transport_error(url: &Url, error: &reqwest::Error) -> Error {
    let host = url.host_str().unwrap_or("the WebDAV server");
    Error::Other(match tls_error(error) {
        Some(rustls::Error::InvalidCertificate(_)) => {
            format!("the certificate of {host} is not one this device trusts")
        }
        Some(_) => format!("could not make a secure connection to {host}"),
        None if error.is_timeout() => format!("{host} did not answer in time"),
        None => format!("could not reach {host}; check the address and the connection"),
    })
}

/// The TLS failure behind `error`, if that is what it was. The handshake's
/// error arrives wrapped in an `io::Error`, whose `source` skips the error it
/// wraps, so that one is looked into by hand.
fn tls_error(error: &reqwest::Error) -> Option<&rustls::Error> {
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = next {
        if let Some(tls) = current.downcast_ref::<rustls::Error>() {
            return Some(tls);
        }
        next = match current
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            Some(inner) => Some(inner),
            None => current.source(),
        };
    }
    None
}

// --- where a resource is ---

/// The decoded segments of `url`'s path, empty ones dropped: what two
/// spellings of one path (`%40` or `@`, a trailing slash or none) share.
fn segments(url: &Url) -> Option<Vec<String>> {
    url.path_segments()?
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            percent_decode_str(segment)
                .decode_utf8()
                .ok()
                .map(Cow::into_owned)
        })
        .collect()
}

/// The segments of the path `href` points to, read against `base`, if it is
/// on `base`'s scheme, host and port. Anything else is no resource of the
/// folder's, whatever it claims.
fn resolve(base: &Url, href: &str) -> Option<Vec<String>> {
    let url = base.join(href).ok()?;
    if url.origin() != base.origin() || url.query().is_some() {
        return None;
    }
    segments(&url)
}

/// A name that can only ever be one file directly in a folder.
pub(super) fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 255
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

/// `dir`'s file `name`, percent-encoded as one segment.
pub(super) fn file_url(dir: &Url, name: &str) -> Url {
    let mut url = dir.clone();
    url.path_segments_mut()
        .expect("a WebDAV folder's URL has a path")
        .pop_if_empty()
        .push(name);
    url
}

/// `dir`'s folder `name`, ending in `/`.
pub(super) fn folder_url_in(dir: &Url, name: &str) -> Url {
    let mut url = file_url(dir, name);
    url.path_segments_mut()
        .expect("a WebDAV folder's URL has a path")
        .push("");
    url
}

/// A `PROPFIND` answer about `url`, sorted: the resource at `url` itself, and
/// the ones directly inside it by name.
pub(super) struct Listing {
    pub this: Resource,
    pub children: Vec<(String, Resource)>,
}

/// Sort `resources` by where their `href`s point. Anything that is neither
/// the resource asked about nor directly inside it, or not on its host, is
/// left out.
///
/// What is left is the whole of what is there, or an error. The resource
/// asked about has to be among them, and the server has to have described it
/// and each of the ones inside it ([`Resource::withheld`]): an answer that
/// leaves a pack or the packs folder out is not one that says it is gone, and
/// reading it so could have a run upload a lockbox again beside the one
/// already there.
pub(super) fn listing(url: &Url, resources: Vec<Resource>) -> Result<Listing> {
    let own = segments(url).ok_or_else(|| Error::Other(NOT_DAV.into()))?;
    let mut this = None;
    let mut children = Vec::new();
    for resource in resources {
        let Some(path) = resolve(url, &resource.href) else {
            continue;
        };
        // Directly inside, under a name a pack or the packs folder could
        // have.
        let name = (path.len() == own.len() + 1 && path.starts_with(&own))
            .then(|| path.last().filter(|name| plain_name(name)).cloned())
            .flatten();
        if name.is_none() && path != own {
            continue;
        }
        if let Some(status) = resource.withheld {
            return Err(status_error(status, &propfind_method()));
        }
        match name {
            Some(name) => children.push((name, resource)),
            None => this = Some(resource),
        }
    }
    let this = this.ok_or_else(|| {
        Error::Other(
            "the WebDAV server's answer could not be read: it does not describe the folder it \
             was asked about"
                .into(),
        )
    })?;
    Ok(Listing { this, children })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource(href: &str) -> Resource {
        Resource {
            href: href.into(),
            ..Resource::default()
        }
    }

    fn names(listing: &Listing) -> Vec<&str> {
        listing
            .children
            .iter()
            .map(|(name, _)| name.as_str())
            .collect()
    }

    const DIR: &str =
        "https://cloud.example.com/remote.php/dav/files/alex%40example.com/Rowel/Vaults/";

    // A server may spell the folder's own path its own way: `@` for `%40`,
    // a full URL for a path, no trailing slash.
    #[test]
    fn a_listing_finds_the_folder_and_what_is_directly_in_it() {
        let dir = Url::parse(DIR).unwrap();
        let listing = listing(
            &dir,
            vec![
                resource("/remote.php/dav/files/alex@example.com/Rowel/Vaults"),
                resource("https://cloud.example.com/remote.php/dav/files/alex%40example.com/Rowel/Vaults/a1b2.rowel"),
                resource("/remote.php/dav/files/alex%40example.com/Rowel/Vaults/c3d4.deleted"),
                resource("/remote.php/dav/files/alex%40example.com/Rowel/Vaults/old/"),
            ],
        )
        .unwrap();
        assert_eq!(
            listing.this.href,
            "/remote.php/dav/files/alex@example.com/Rowel/Vaults"
        );
        assert_eq!(names(&listing), ["a1b2.rowel", "c3d4.deleted", "old"]);
    }

    // Hrefs are the server's to write and the store's to distrust: anything
    // outside the folder, on another host, or deeper than one level is not a
    // child of it, and nothing it says names a request's URL.
    #[test]
    fn hrefs_that_point_outside_the_folder_are_left_out() {
        let dir = Url::parse(DIR).unwrap();
        let listing = listing(
            &dir,
            vec![
                resource(DIR),
                resource("/remote.php/dav/files/alex%40example.com/Rowel/"),
                resource("/remote.php/dav/files/bob/Rowel/Vaults/e5f6.rowel"),
                resource("/remote.php/dav/files/alex%40example.com/Rowel/Vaults/../../secret.rowel"),
                resource("/remote.php/dav/files/alex%40example.com/Rowel/Vaults/a%2F..%2Fb.rowel"),
                resource("/remote.php/dav/files/alex%40example.com/Rowel/Vaults/%2E%2E"),
                resource("/remote.php/dav/files/alex%40example.com/Rowel/Vaults/deep/a1b2.rowel"),
                resource("https://evil.example.net/remote.php/dav/files/alex%40example.com/Rowel/Vaults/a1b2.rowel"),
                resource("http://cloud.example.com/remote.php/dav/files/alex%40example.com/Rowel/Vaults/a1b2.rowel"),
                resource("/remote.php/dav/files/alex%40example.com/Rowel/Vaults/x.rowel?y"),
                resource("/remote.php/dav/files/alex%40example.com/Rowel/Vaults/%00.rowel"),
                resource("/remote.php/dav/files/alex%40example.com/Rowel/Vaults/%FF.rowel"),
            ],
        )
        .unwrap();
        assert!(names(&listing).is_empty(), "{:?}", names(&listing));
    }

    // A folder, a pack or the packs folder the server answered a refusal for
    // is an error in the server's words for it, never a listing without it.
    // What is refused outside the folder is none of the store's business.
    #[test]
    fn an_answer_that_withholds_what_is_in_the_folder_is_refused() {
        let dir = Url::parse(DIR).unwrap();
        let withheld = |href: &str, status| Resource {
            withheld: Some(status),
            ..resource(href)
        };
        let path = "/remote.php/dav/files/alex%40example.com/Rowel/Vaults/";
        for (answer, why) in [
            (
                vec![
                    resource(DIR),
                    withheld(&format!("{path}a1b2.rowel"), StatusCode::FORBIDDEN),
                ],
                REFUSED.to_string(),
            ),
            (
                vec![withheld(DIR, StatusCode::UNAUTHORIZED)],
                WRONG_LOGIN.to_string(),
            ),
            (
                vec![
                    resource(DIR),
                    withheld(&format!("{path}old/"), StatusCode::LOCKED),
                ],
                "the WebDAV server answered 423 Locked to PROPFIND".to_string(),
            ),
        ] {
            match listing(&dir, answer) {
                Err(e) => assert_eq!(e.to_string(), why),
                Ok(_) => panic!("read as a listing: {why}"),
            }
        }

        let listing = listing(
            &dir,
            vec![
                resource(DIR),
                resource(&format!("{path}a1b2.rowel")),
                withheld(
                    "/remote.php/dav/files/bob/Rowel/Vaults/e5f6.rowel",
                    StatusCode::FORBIDDEN,
                ),
                withheld(&format!("{path}deep/a1b2.rowel"), StatusCode::FORBIDDEN),
            ],
        )
        .unwrap();
        assert_eq!(names(&listing), ["a1b2.rowel"]);
    }

    // An answer that never names the folder asked about is no answer about
    // it, rather than an empty folder.
    #[test]
    fn an_answer_that_does_not_name_the_folder_is_refused() {
        let dir = Url::parse(DIR).unwrap();
        assert!(listing(&dir, Vec::new()).is_err());
        assert!(listing(
            &dir,
            vec![resource("/elsewhere/"), resource("/elsewhere/a1b2.rowel")]
        )
        .is_err());
    }

    #[test]
    fn a_name_is_one_segment_and_is_encoded_as_one() {
        let dir = Url::parse("https://dav.example.com/files/Alex Smith/").unwrap();
        assert_eq!(dir.as_str(), "https://dav.example.com/files/Alex%20Smith/");
        assert_eq!(
            file_url(&dir, "a1b2.rowel").as_str(),
            "https://dav.example.com/files/Alex%20Smith/a1b2.rowel"
        );
        assert_eq!(
            folder_url_in(&dir, "Rowel").as_str(),
            "https://dav.example.com/files/Alex%20Smith/Rowel/"
        );
        assert_eq!(
            file_url(&dir, "a?b#c%d").as_str(),
            "https://dav.example.com/files/Alex%20Smith/a%3Fb%23c%25d"
        );
        for bad in ["", ".", "..", "a/b", "a\\b", "a\nb"] {
            assert!(!plain_name(bad), "{bad:?}");
        }
        assert!(plain_name("a1b2.rowel"));
    }

    #[test]
    fn a_refused_request_says_which_kind() {
        let put = Method::PUT;
        let get = Method::GET;
        assert_eq!(
            status_error(StatusCode::UNAUTHORIZED, &get).to_string(),
            WRONG_LOGIN
        );
        assert_eq!(
            status_error(StatusCode::FORBIDDEN, &put).to_string(),
            CANNOT_WRITE
        );
        assert_eq!(
            status_error(StatusCode::FORBIDDEN, &get).to_string(),
            REFUSED
        );
        assert_eq!(
            status_error(StatusCode::FOUND, &get).to_string(),
            REDIRECTED
        );
        assert_eq!(
            status_error(StatusCode::INTERNAL_SERVER_ERROR, &put).to_string(),
            "the WebDAV server answered 500 Internal Server Error to PUT"
        );
    }
}
