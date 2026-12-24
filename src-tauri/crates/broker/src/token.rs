//! The OAuth 2.0 refresh-token grant (RFC 6749 §6) a `token` grant is served
//! with: what an API-key item says to exchange, the request the exchange is,
//! what a token endpoint's answer comes to, and how long a minted access
//! token is held. Nothing here reaches the network: the host makes the
//! request (`AgentHost::mint`), so a host that makes none mints nothing.

use std::fmt;

use base64::Engine as _;
use serde::Deserialize;
use url::form_urlencoded;
use zeroize::Zeroizing;

use rowel_core::models::Entry;

/// How long a token is taken to last when its endpoint does not say:
/// `expires_in` is recommended, not required (RFC 6749 §5.1).
pub const DEFAULT_LIFETIME_S: u64 = 300;

/// How long before its end a held token stops being handed out, so a request
/// already on its way never carries one that lapses before it lands.
pub const EARLY_S: u64 = 30;

/// The most of a token endpoint's answer that is read.
pub const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// One exchange of an item's refresh token, as the item says it: at its
/// token URL, as its client, with its scopes. Built only by [`Exchange::of`],
/// so the URL is HTTPS with a host; whether that host is a public one is the
/// transport's to check, at the address it connects to.
#[derive(Clone, PartialEq, Eq)]
pub struct Exchange {
    url: String,
    client_id: String,
    client_secret: Option<Zeroizing<String>>,
    refresh_token: Zeroizing<String>,
    scope: Option<String>,
}

impl Exchange {
    /// The exchange an API-key item describes: its key as the refresh token,
    /// at its token URL over HTTPS, as its client ID, with the client secret
    /// and the scopes when it has them — the scopes as typed, comma- or
    /// space-separated, sent space-separated as `scope`. `None` for an item
    /// that does not say all it takes.
    pub fn of(entry: &Entry) -> Option<Exchange> {
        if entry.kind != "apikey" {
            return None;
        }
        let url = filled(&entry.token_url)?;
        let parsed = url::Url::parse(url).ok()?;
        if parsed.scheme() != "https" || parsed.host_str().is_none_or(str::is_empty) {
            return None;
        }
        let scope = entry.scopes.as_deref().map(|scopes| {
            scopes
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|scope| !scope.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        });
        Some(Exchange {
            url: url.to_string(),
            client_id: filled(&entry.client_id)?.to_string(),
            client_secret: filled(&entry.client_secret).map(|s| Zeroizing::new(s.to_string())),
            refresh_token: Zeroizing::new(filled(&entry.api_key)?.to_string()),
            scope: scope.filter(|scope| !scope.is_empty()),
        })
    }

    /// Where the exchange is posted.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The token endpoint's host, which is all of it a row names.
    pub fn host(&self) -> String {
        url::Url::parse(&self.url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
            .unwrap_or_default()
    }

    /// The form the exchange posts, `application/x-www-form-urlencoded`: the
    /// grant type, the refresh token, the scope when the item has one, and
    /// the client ID when the client has no secret. A client with one is
    /// named by HTTP Basic instead ([`Exchange::basic_auth`]), which every
    /// token endpoint takes (RFC 6749 §2.3.1).
    pub fn form(&self) -> Zeroizing<String> {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "refresh_token");
        form.append_pair("refresh_token", &self.refresh_token);
        if let Some(scope) = &self.scope {
            form.append_pair("scope", scope);
        }
        if self.client_secret.is_none() {
            form.append_pair("client_id", &self.client_id);
        }
        Zeroizing::new(form.finish())
    }

    /// The `Authorization` header for a client with a secret: `Basic`, over
    /// the client ID and secret each form-encoded first, as RFC 6749 §2.3.1
    /// has it.
    pub fn basic_auth(&self) -> Option<Zeroizing<String>> {
        let secret = self.client_secret.as_ref()?;
        let id: String = form_urlencoded::byte_serialize(self.client_id.as_bytes()).collect();
        let secret: Zeroizing<String> =
            Zeroizing::new(form_urlencoded::byte_serialize(secret.as_bytes()).collect());
        let pair = Zeroizing::new(format!("{id}:{}", secret.as_str()));
        let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*pair));
        Some(Zeroizing::new(format!("Basic {}", encoded.as_str())))
    }

    /// Whether `key` is the refresh token this exchange spends: an item
    /// edited while it was under way is no longer the one it was made for.
    pub fn spends(&self, key: Option<&str>) -> bool {
        key == Some(self.refresh_token.as_str())
    }

    /// This exchange as the item says it once `refresh_token`, which the
    /// endpoint rotated to, is written to it.
    pub fn rotated(&self, refresh_token: &str) -> Exchange {
        Exchange {
            refresh_token: Zeroizing::new(refresh_token.to_string()),
            ..self.clone()
        }
    }
}

// Where it goes and as whom, never with what.
impl fmt::Debug for Exchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchange")
            .field("url", &self.url)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// What a token endpoint issued: the access token, how long it lasts when it
/// says, and the refresh token to spend next time when it rotated the one
/// sent.
pub struct Minted {
    pub access_token: Zeroizing<String>,
    pub expires_in_s: Option<u64>,
    pub refresh_token: Option<Zeroizing<String>>,
}

impl Minted {
    /// What a token endpoint's answer — `status`, `body` — comes to: a 2xx
    /// JSON object with an access token in it, or why not, in words that hold
    /// nothing of the answer but its `error` code (RFC 6749 §5.2), which
    /// names a kind of failure and carries no secret.
    pub fn read(status: u16, body: &[u8]) -> Result<Minted, String> {
        #[derive(Deserialize)]
        struct Answer {
            access_token: Option<String>,
            expires_in: Option<serde_json::Value>,
            refresh_token: Option<String>,
            error: Option<String>,
        }
        let answer: Option<Answer> = serde_json::from_slice(body).ok();
        if !(200..300).contains(&status) {
            let error = answer.and_then(|a| a.error).filter(|e| is_error_code(e));
            return Err(match error {
                Some(error) => format!("the token endpoint answered {status}: {error}"),
                None => format!("the token endpoint answered {status}"),
            });
        }
        let answer = answer.ok_or("the token endpoint's answer is not a token")?;
        let access_token = answer
            .access_token
            .map(Zeroizing::new)
            .filter(|token| !token.is_empty())
            .ok_or("the token endpoint's answer holds no access token")?;
        let expires_in_s = answer.expires_in.and_then(|v| match v {
            serde_json::Value::Number(n) => n.as_u64(),
            serde_json::Value::String(s) => s.trim().parse().ok(),
            _ => None,
        });
        Ok(Minted {
            access_token,
            expires_in_s,
            refresh_token: answer
                .refresh_token
                .map(Zeroizing::new)
                .filter(|token| !token.is_empty()),
        })
    }
}

// How long it lasts and whether it rotated, never what it is.
impl fmt::Debug for Minted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Minted")
            .field("expires_in_s", &self.expires_in_s)
            .field("rotated", &self.refresh_token.is_some())
            .finish_non_exhaustive()
    }
}

/// An access token held for its item, handed out again until `until_ms` for
/// as long as the item still says the exchange it was minted from.
pub struct Held {
    pub access_token: Zeroizing<String>,
    pub until_ms: i64,
    from: Exchange,
}

impl Held {
    /// `access_token`, minted `from` an exchange at `now_ms` to last
    /// `expires_in_s` (or [`DEFAULT_LIFETIME_S`]), held until [`EARLY_S`]
    /// before it ends.
    pub fn new(
        access_token: Zeroizing<String>,
        expires_in_s: Option<u64>,
        now_ms: i64,
        from: Exchange,
    ) -> Held {
        let held_s = expires_in_s
            .unwrap_or(DEFAULT_LIFETIME_S)
            .saturating_sub(EARLY_S);
        let held_ms = i64::try_from(held_s.saturating_mul(1000)).unwrap_or(i64::MAX);
        Held {
            access_token,
            until_ms: now_ms.saturating_add(held_ms),
            from,
        }
    }

    /// Whether the token may be handed out at `now_ms` for an item that says
    /// `exchange`: it has not neared its end, and the item's key, token URL,
    /// client and scopes are still what it was minted from.
    pub fn serves(&self, exchange: &Exchange, now_ms: i64) -> bool {
        now_ms < self.until_ms && self.from == *exchange
    }
}

fn filled(field: &Option<String>) -> Option<&str> {
    field.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// RFC 6749's error codes are short words of printable ASCII; anything else
/// in the field is not one, and is not repeated.
fn is_error_code(error: &str) -> bool {
    error.len() <= 64
        && !error.is_empty()
        && error
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item() -> Entry {
        let mut entry = Entry::default();
        entry.id = "ms".into();
        entry.kind = "apikey".into();
        entry.title = "Graph".into();
        entry.api_key = Some("rt-1".into());
        entry.token_url = Some(" https://login.example.com/oauth2/token ".into());
        entry.client_id = Some("rowel app".into());
        entry.scopes = Some("read, write  offline".into());
        entry
    }

    // The item says it all, and the form says it as RFC 6749 §6 asks: the
    // client ID in the form for a client with no secret, Basic for one with.
    #[test]
    fn an_item_with_a_token_url_and_a_client_is_an_exchange() {
        let exchange = Exchange::of(&item()).unwrap();
        assert_eq!(exchange.url(), "https://login.example.com/oauth2/token");
        assert_eq!(exchange.host(), "login.example.com");
        assert_eq!(
            exchange.form().as_str(),
            "grant_type=refresh_token&refresh_token=rt-1&scope=read+write+offline&client_id=rowel+app"
        );
        assert!(exchange.basic_auth().is_none());
        assert!(exchange.spends(Some("rt-1")));
        assert!(!exchange.spends(Some("rt-2")));

        let with_secret = Exchange::of(&{
            let mut entry = item();
            entry.client_secret = Some("s3:cr&t".into());
            entry.scopes = None;
            entry
        })
        .unwrap();
        assert_eq!(
            with_secret.form().as_str(),
            "grant_type=refresh_token&refresh_token=rt-1"
        );
        // "rowel+app:s3%3Acr%26t", base64.
        assert_eq!(
            with_secret.basic_auth().unwrap().as_str(),
            "Basic cm93ZWwrYXBwOnMzJTNBY3IlMjZ0"
        );
        assert!(!format!("{with_secret:?}").contains("rt-1"));
        assert!(!format!("{with_secret:?}").contains("s3"));
    }

    // Plain HTTP, no scheme at all, no client ID, no key, another kind: none
    // of them is an exchange.
    #[test]
    fn an_item_short_of_any_of_it_is_no_exchange() {
        let short = [
            {
                let mut entry = item();
                entry.token_url = Some("http://login.example.com/token".into());
                entry
            },
            {
                let mut entry = item();
                entry.token_url = Some("login.example.com/token".into());
                entry
            },
            {
                let mut entry = item();
                entry.token_url = None;
                entry
            },
            {
                let mut entry = item();
                entry.client_id = Some("  ".into());
                entry
            },
            {
                let mut entry = item();
                entry.api_key = None;
                entry
            },
            {
                let mut entry = item();
                entry.kind = "login".into();
                entry
            },
        ];
        for entry in short {
            assert!(Exchange::of(&entry).is_none(), "{:?}", entry.token_url);
        }
    }

    #[test]
    fn an_answer_is_a_token_or_the_reason_it_is_not() {
        let minted = Minted::read(
            200,
            br#"{"access_token":"at-1","token_type":"Bearer","expires_in":"3600","refresh_token":"rt-2"}"#,
        )
        .unwrap();
        assert_eq!(minted.access_token.as_str(), "at-1");
        assert_eq!(minted.expires_in_s, Some(3600));
        assert_eq!(
            minted.refresh_token.as_deref().map(String::as_str),
            Some("rt-2")
        );
        assert!(!format!("{minted:?}").contains("at-1"));

        let kept = Minted::read(200, br#"{"access_token":"at-1","refresh_token":""}"#).unwrap();
        assert!(kept.refresh_token.is_none() && kept.expires_in_s.is_none());

        assert_eq!(
            Minted::read(
                400,
                br#"{"error":"invalid_grant","error_description":"rt-1 is dead"}"#
            )
            .err()
            .unwrap(),
            "the token endpoint answered 400: invalid_grant"
        );
        assert_eq!(
            Minted::read(500, b"<html>rt-1</html>").err().unwrap(),
            "the token endpoint answered 500"
        );
        assert_eq!(
            Minted::read(400, br#"{"error":"at-1 secret value here"}"#)
                .err()
                .unwrap(),
            "the token endpoint answered 400",
            "an error that is not a code is not repeated"
        );
        assert!(Minted::read(200, br#"{"token_type":"Bearer"}"#).is_err());
        assert!(Minted::read(200, b"not json").is_err());
    }

    // Held until half a minute before it ends, or before five minutes are up
    // when the endpoint did not say; one shorter than the margin is never
    // handed out again. Nor is one for an item that no longer says what it
    // was minted from, while one minted before a rotation is written is held
    // for the item as it stands after.
    #[test]
    fn a_token_is_held_until_just_before_it_ends_and_while_its_item_is_unchanged() {
        let token = || Zeroizing::new("at".to_string());
        let from = Exchange::of(&item()).unwrap();
        let held = Held::new(token(), Some(3600), 1_000, from.clone());
        assert!(held.serves(&from, 1_000 + 3_569_999));
        assert!(!held.serves(&from, 1_000 + 3_570_000));
        assert_eq!(
            Held::new(token(), None, 0, from.clone()).until_ms,
            (DEFAULT_LIFETIME_S - EARLY_S) as i64 * 1000
        );
        assert!(!Held::new(token(), Some(10), 0, from.clone()).serves(&from, 0));

        let edited = |edit: fn(&mut Entry)| {
            let mut entry = item();
            edit(&mut entry);
            Exchange::of(&entry).unwrap()
        };
        assert!(!held.serves(&edited(|e| e.api_key = Some("rt-2".into())), 1_000));
        assert!(!held.serves(&edited(|e| e.client_secret = Some("s".into())), 1_000));
        assert!(!held.serves(&edited(|e| e.scopes = None), 1_000));
        assert!(held.serves(&edited(|e| e.title = "Renamed".into()), 1_000));
        let rotated = Held::new(token(), None, 0, from.rotated("rt-2"));
        assert!(rotated.serves(&edited(|e| e.api_key = Some("rt-2".into())), 0));
    }
}
