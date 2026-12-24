//! The refresh-token exchange a `token` grant is served with, made by the app
//! for the broker (`AgentHost::mint`): a POST to the token URL the user put on
//! the item, over HTTPS to a public name only and at the public addresses it
//! resolved to — the favicon lookup's guards, since the URL is whatever was
//! typed — with no redirect followed, and nothing of the answer kept but what
//! `token::Minted` reads out of it.

use std::time::Duration;

use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::Client;
use url::Url;
use zeroize::Zeroizing;

use rowel_broker::protocol::Code;
use rowel_broker::token::{Exchange, Minted, MAX_ANSWER_BYTES};

/// The whole exchange's deadline, from the name looked up to the answer
/// read: a resolver or an endpoint that stops answering holds the one request
/// waiting on the token, and every other exchange behind it.
const TIMEOUT: Duration = Duration::from_secs(15);

/// `exchange`, made now, on the app's runtime: it is called from a broker
/// connection's thread, which is no runtime's. Why it failed is logged here,
/// by the endpoint's host and with no token material; the client hears
/// `TokenUnavailable`.
pub(super) fn mint(exchange: &Exchange) -> Result<Minted, Code> {
    let within_the_deadline = async {
        tokio::time::timeout(TIMEOUT, exchange_at_public(exchange))
            .await
            .unwrap_or_else(|_| Err("the token endpoint did not answer in time".into()))
    };
    tauri::async_runtime::block_on(within_the_deadline).map_err(|reason| {
        log::warn!("token: no access token from {}: {reason}", exchange.host());
        Code::TokenUnavailable
    })
}

/// The exchange, to the token URL's host provided it is a public HTTPS name
/// that resolves to public addresses only, connected to those addresses.
async fn exchange_at_public(exchange: &Exchange) -> Result<Minted, String> {
    let url = Url::parse(exchange.url()).map_err(|e| e.to_string())?;
    if !crate::favicon::is_public_https(&url) {
        return Err("the token URL is not HTTPS to a public name".into());
    }
    let client = crate::favicon::pinned_client(&url)
        .await
        .ok_or("the token URL's host does not resolve to public addresses only")?;
    post(&client, url, exchange).await
}

/// `exchange` posted to `url` with `client`, and the answer read: the form,
/// the client's secret as HTTP Basic when it has one, JSON asked for.
async fn post(client: &Client, url: Url, exchange: &Exchange) -> Result<Minted, String> {
    let mut request = client
        .post(url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ACCEPT, "application/json")
        .body(exchange.form().to_string());
    if let Some(basic) = exchange.basic_auth() {
        let mut value = HeaderValue::from_str(&basic).map_err(|e| e.to_string())?;
        value.set_sensitive(true);
        request = request.header(AUTHORIZATION, value);
    }
    let mut response = request
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    let status = response.status().as_u16();
    let body = crate::sync::read_capped(&mut response, MAX_ANSWER_BYTES)
        .await
        .map_err(|e| e.to_string())?;
    Minted::read(status, &Zeroizing::new(body))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post as route_post;
    use axum::{Json, Router};
    use reqwest::redirect::Policy;
    use serde_json::{json, Value};

    use super::*;
    use crate::models::Entry;

    /// What the fake endpoint saw: the form and the `Authorization` header.
    type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

    /// A token endpoint on this machine answering every POST to `/token`
    /// with `status` and `answer`, and what it was sent.
    fn endpoint(status: StatusCode, answer: Value) -> (String, Seen) {
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let router = Router::new().route(
            "/token",
            route_post(move |headers: HeaderMap, body: String| {
                let auth = headers
                    .get("authorization")
                    .map(|v| v.to_str().unwrap().to_string());
                log.lock().unwrap().push((body, auth));
                let answer = answer.clone();
                async move { (status, Json(answer)).into_response() }
            }),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        tauri::async_runtime::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(listener, router).await.unwrap();
        });
        (url, seen)
    }

    /// An item's exchange, with or without a client secret.
    fn exchange(secret: Option<&str>) -> Exchange {
        Exchange::of(&{
            let mut entry = Entry::default();
            entry.id = "graph".into();
            entry.kind = "apikey".into();
            entry.title = "Graph".into();
            entry.api_key = Some("rt-1".into());
            entry.token_url = Some("https://login.example.com/token".into());
            entry.client_id = Some("rowel".into());
            entry.client_secret = secret.map(str::to_string);
            entry.scopes = Some("read".into());
            entry
        })
        .unwrap()
    }

    /// The client the exchange is made with, less the pinning, which a name
    /// on this machine would never pass.
    fn client() -> Client {
        crate::sync::http_client_builder()
            .redirect(Policy::none())
            .build()
            .unwrap()
    }

    fn posted(url: &str, exchange: &Exchange) -> Result<Minted, String> {
        tauri::async_runtime::block_on(post(&client(), Url::parse(url).unwrap(), exchange))
    }

    // The endpoint is sent the refresh token, the scope and the client — the
    // ID in the form for a public client, Basic for one with a secret — and
    // what it issues comes back: the access token, its lifetime, and the
    // refresh token it rotated to.
    #[test]
    fn the_exchange_sends_the_refresh_token_and_reads_what_was_issued() {
        let (url, seen) = endpoint(
            StatusCode::OK,
            json!({ "access_token": "at-1", "token_type": "Bearer", "expires_in": 3600 }),
        );
        let minted = posted(&url, &exchange(None)).unwrap();
        assert_eq!(minted.access_token.as_str(), "at-1");
        assert_eq!(minted.expires_in_s, Some(3600));
        assert!(minted.refresh_token.is_none());
        assert_eq!(
            seen.lock().unwrap()[0],
            (
                "grant_type=refresh_token&refresh_token=rt-1&scope=read&client_id=rowel".into(),
                None
            )
        );

        let (url, seen) = endpoint(
            StatusCode::OK,
            json!({ "access_token": "at-2", "refresh_token": "rt-2" }),
        );
        let minted = posted(&url, &exchange(Some("s3cret"))).unwrap();
        assert_eq!(
            minted.refresh_token.as_deref().map(String::as_str),
            Some("rt-2")
        );
        let (form, auth) = seen.lock().unwrap()[0].clone();
        assert!(!form.contains("client_id") && !form.contains("s3cret"));
        assert_eq!(auth.as_deref(), Some("Basic cm93ZWw6czNjcmV0"));
    }

    // An endpoint that refuses says only its error code; one that redirects
    // is not followed.
    #[test]
    fn a_refusal_or_a_redirect_issues_nothing() {
        let (url, _) = endpoint(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_grant", "error_description": "rt-1 was revoked" }),
        );
        assert_eq!(
            posted(&url, &exchange(None)).err().unwrap(),
            "the token endpoint answered 400: invalid_grant"
        );

        let (url, seen) = endpoint(StatusCode::FOUND, json!({ "access_token": "at-1" }));
        assert_eq!(
            posted(&url, &exchange(None)).err().unwrap(),
            "the token endpoint answered 302"
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "posted once, not followed");
    }

    // The token URL is the item's, so it may name anything: an address
    // literal, this machine, a name that only resolves on the local network.
    // None of them is sent anything.
    #[test]
    fn a_token_url_that_is_not_a_public_name_is_never_contacted() {
        for url in [
            "https://127.0.0.1/token",
            "https://10.0.0.1:8443/token",
            "https://[::1]/token",
            "https://localhost/token",
            "https://nas.local/token",
            "https://auth.internal/token",
        ] {
            let exchange = Exchange::of(&{
                let mut entry = Entry::default();
                entry.kind = "apikey".into();
                entry.api_key = Some("rt-1".into());
                entry.token_url = Some(url.into());
                entry.client_id = Some("rowel".into());
                entry
            })
            .unwrap();
            assert_eq!(
                tauri::async_runtime::block_on(exchange_at_public(&exchange))
                    .err()
                    .unwrap(),
                "the token URL is not HTTPS to a public name",
                "{url}"
            );
            assert_eq!(mint(&exchange).err(), Some(Code::TokenUnavailable), "{url}");
        }
    }
}
