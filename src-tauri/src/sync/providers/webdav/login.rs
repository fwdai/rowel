//! What the user types to connect a WebDAV server, and the rules it has to
//! pass before a request is made with it.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// The WebDAV form's answer: the folder's URL, the user name and the
/// password. The one time the password crosses from the webview; it is held
/// zeroized from here until it is sealed into the token file. No `Debug`, so
/// it cannot be formatted into a log line.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Login {
    pub url: String,
    pub user: String,
    pub password: Zeroizing<String>,
}

// Shown as the connect's error, so they read as sentences. None of them
// repeats what was typed: an address can carry a password the user pasted
// into it.
const NOT_AN_ADDRESS: &str =
    "this is not a web address; the WebDAV folder's address starts with https://";
const PLAIN_HTTP: &str = "the address has to start with https://; http:// is only for a server \
                          on this device";
const CREDENTIALS_IN_ADDRESS: &str =
    "put the user name and password in their own fields, not in the address";
const QUERY_IN_ADDRESS: &str = "the WebDAV folder's address cannot contain ? or #";
const NO_USER: &str = "enter the user name you sign in to the server with";
const BAD_USER: &str = "a user name cannot contain a colon or a control character";
const NO_PASSWORD: &str = "enter the password, or an app password the server made for Rowel";

/// The folder `raw` names, as every request is built from it: `https://` (or
/// `http://` to this device itself), no credentials, query or fragment in it,
/// and a path that ends in `/`.
pub(super) fn folder_url(raw: &str) -> Result<Url> {
    let refuse = |why: &str| Err(Error::Other(why.into()));
    let Ok(mut url) = Url::parse(raw.trim()) else {
        return refuse(NOT_AN_ADDRESS);
    };
    if !url.username().is_empty() || url.password().is_some() {
        return refuse(CREDENTIALS_IN_ADDRESS);
    }
    match url.scheme() {
        "https" => {}
        "http" if is_loopback(&url) => {}
        "http" => return refuse(PLAIN_HTTP),
        _ => return refuse(NOT_AN_ADDRESS),
    }
    if url.host().is_none() || url.cannot_be_a_base() {
        return refuse(NOT_AN_ADDRESS);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return refuse(QUERY_IN_ADDRESS);
    }
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

/// A server on this device, the one place a password may travel without
/// TLS: it never leaves the machine.
fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// A user name and password HTTP Basic can carry (RFC 7617): a user name
/// with no colon in it, and neither of them empty.
pub(super) fn check_credentials(user: &str, password: &str) -> Result<()> {
    if user.is_empty() {
        return Err(Error::Other(NO_USER.into()));
    }
    if user.contains(':') || user.chars().any(char::is_control) {
        return Err(Error::Other(BAD_USER.into()));
    }
    if password.is_empty() {
        return Err(Error::Other(NO_PASSWORD.into()));
    }
    Ok(())
}

/// `Basic <base64(user:password)>`, built in zeroized buffers and marked
/// sensitive, so the HTTP stack leaves it out of anything it formats. The
/// copy the header value keeps is the HTTP stack's, and is not zeroized.
pub(super) fn basic_authorization(user: &str, password: &str) -> HeaderValue {
    let pair = Zeroizing::new(format!("{user}:{password}"));
    let mut header = Zeroizing::new(String::from("Basic "));
    STANDARD.encode_string(pair.as_bytes(), &mut header);
    let mut value =
        HeaderValue::from_str(&header).expect("base64 after `Basic ` is a valid header value");
    value.set_sensitive(true);
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(raw: &str) -> String {
        folder_url(raw).unwrap_err().to_string()
    }

    #[test]
    fn a_folder_address_is_https_and_ends_in_a_slash() {
        assert_eq!(
            folder_url(" https://cloud.example.com/remote.php/dav/files/alex ")
                .unwrap()
                .as_str(),
            "https://cloud.example.com/remote.php/dav/files/alex/"
        );
        assert_eq!(
            folder_url("https://dav.example.com").unwrap().as_str(),
            "https://dav.example.com/"
        );
        assert_eq!(
            folder_url("https://nas.example.com:5006/home/")
                .unwrap()
                .as_str(),
            "https://nas.example.com:5006/home/"
        );
    }

    // Plain HTTP would put the password on the network in the clear; only a
    // server on this device itself may have it.
    #[test]
    fn plain_http_is_for_this_device_alone() {
        for remote in [
            "http://cloud.example.com/dav/",
            "http://192.168.1.20/dav/",
            "http://[fd00::1]/dav/",
        ] {
            assert_eq!(refused(remote), PLAIN_HTTP, "{remote}");
        }
        for local in [
            "http://localhost:8080/dav/",
            "http://127.0.0.1:8080/dav/",
            "http://[::1]/dav/",
        ] {
            assert!(folder_url(local).is_ok(), "{local}");
        }
    }

    // The refusal never repeats the address, which may hold a password.
    #[test]
    fn credentials_in_the_address_are_refused_without_repeating_them() {
        let why = refused("https://alex:hunter2@cloud.example.com/dav/");
        assert_eq!(why, CREDENTIALS_IN_ADDRESS);
        assert!(!why.contains("hunter2"));
        assert_eq!(
            refused("https://alex@cloud.example.com/dav/"),
            CREDENTIALS_IN_ADDRESS
        );
    }

    #[test]
    fn anything_but_a_web_address_is_refused() {
        for bad in [
            "",
            "cloud.example.com/dav",
            "ftp://cloud.example.com/",
            "file:///Users/alex/",
            "javascript:alert(1)",
            "mailto:alex@example.com",
        ] {
            assert_eq!(refused(bad), NOT_AN_ADDRESS, "{bad:?}");
        }
        assert_eq!(
            refused("https://cloud.example.com/dav/?a=1"),
            QUERY_IN_ADDRESS
        );
        assert_eq!(
            refused("https://cloud.example.com/dav/#top"),
            QUERY_IN_ADDRESS
        );
    }

    #[test]
    fn basic_auth_needs_a_user_without_a_colon_and_a_password() {
        assert!(check_credentials("alex", "app-password").is_ok());
        assert!(check_credentials("alex@example.com", "pässwörd:with colon").is_ok());
        assert_eq!(check_credentials("", "x").unwrap_err().to_string(), NO_USER);
        assert_eq!(
            check_credentials("al:ex", "x").unwrap_err().to_string(),
            BAD_USER
        );
        assert_eq!(
            check_credentials("al\nex", "x").unwrap_err().to_string(),
            BAD_USER
        );
        assert_eq!(
            check_credentials("alex", "").unwrap_err().to_string(),
            NO_PASSWORD
        );
    }

    // RFC 7617's own example, and a header the HTTP stack will not print.
    #[test]
    fn the_authorization_is_basic_and_sensitive() {
        let value = basic_authorization("Aladdin", "open sesame");
        assert_eq!(
            value.to_str().unwrap(),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert!(value.is_sensitive());
        assert!(!format!("{value:?}").contains("QWxh"));
    }
}
