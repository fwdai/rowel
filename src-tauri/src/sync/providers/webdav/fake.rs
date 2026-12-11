//! An in-process WebDAV server for the adapter's tests, on a loopback port:
//! one user's folder at `/dav/files/alex/`, in memory.
//!
//! Faithful where the store's rules have teeth — Basic auth on every request,
//! `If-None-Match: *` and `If-Match` enforced (with RFC 9110's strong
//! comparison, so a weak tag never matches), `MKCOL` on a taken URL is a
//! `405` and under a missing parent a `409` — and short everywhere else. A
//! test can make it give no entity-tags or weak ones, send every request
//! elsewhere, or answer every `PROPFIND` with a body of its choosing.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{
    AUTHORIZATION, ETAG, IF_MATCH, IF_NONE_MATCH, LOCATION, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use base64::{engine::general_purpose::STANDARD, Engine};
use percent_encoding::percent_decode_str;

pub(super) const USER: &str = "alex";
pub(super) const PASSWORD: &str = "app-password-1";
/// The user's folder, as a path on the server.
pub(super) const HOME: &str = "/dav/files/alex/";

/// What the server says a file's entity-tag is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Tags {
    Strong,
    Weak,
    None,
}

enum Node {
    Folder,
    File { bytes: Vec<u8>, tag: u64 },
}

/// One request as it arrived: the method, the decoded path and the
/// precondition it carried.
#[derive(Clone, Debug)]
pub(super) struct Seen {
    pub method: String,
    pub path: String,
    pub if_match: Option<String>,
    pub authorization: Option<String>,
}

struct Inner {
    /// Folders end in `/`; files do not.
    tree: BTreeMap<String, Node>,
    next_tag: u64,
    tags: Tags,
    seen: Vec<Seen>,
    redirect_to: Option<String>,
    propfind_body: Option<String>,
    put_status: Option<StatusCode>,
    /// Answer like a web server that is not a WebDAV one: a page for
    /// everything.
    plain: bool,
}

type Shared = Arc<Mutex<Inner>>;

pub(super) struct FakeDav {
    /// The server's origin, `http://127.0.0.1:<port>`.
    pub origin: String,
    shared: Shared,
    task: tauri::async_runtime::JoinHandle<()>,
}

impl Drop for FakeDav {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeDav {
    pub(super) fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut tree = BTreeMap::new();
        for folder in ["/", "/dav/", "/dav/files/", HOME] {
            tree.insert(folder.to_string(), Node::Folder);
        }
        let shared = Arc::new(Mutex::new(Inner {
            tree,
            next_tag: 0,
            tags: Tags::Strong,
            seen: Vec::new(),
            redirect_to: None,
            propfind_body: None,
            put_status: None,
            plain: false,
        }));
        let router = Router::new().fallback(handle).with_state(shared.clone());
        let task = tauri::async_runtime::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            origin,
            shared,
            task,
        }
    }

    fn state(&self) -> MutexGuard<'_, Inner> {
        self.shared.lock().unwrap()
    }

    /// The user's folder, as the form takes it.
    pub(super) fn home(&self) -> String {
        format!("{}{HOME}", self.origin)
    }

    pub(super) fn set_tags(&self, tags: Tags) {
        self.state().tags = tags;
    }

    pub(super) fn redirect_to(&self, location: &str) {
        self.state().redirect_to = Some(location.to_string());
    }

    pub(super) fn answer_propfind_with(&self, body: &str) {
        self.state().propfind_body = Some(body.to_string());
    }

    pub(super) fn act_plain(&self) {
        self.state().plain = true;
    }

    /// Answer every `PUT` with `status`, as a read-only share would.
    pub(super) fn answer_put_with(&self, status: StatusCode) {
        self.state().put_status = Some(status);
    }

    pub(super) fn make_folder(&self, path: &str) {
        self.state()
            .tree
            .insert(format!("{HOME}{path}"), Node::Folder);
    }

    /// `path` under the user's folder written there directly, as another
    /// device's push would: new bytes, a new tag.
    pub(super) fn put_file(&self, path: &str, bytes: &[u8]) {
        let mut state = self.state();
        state.next_tag += 1;
        let tag = state.next_tag;
        state.tree.insert(
            format!("{HOME}{path}"),
            Node::File {
                bytes: bytes.to_vec(),
                tag,
            },
        );
    }

    pub(super) fn file(&self, path: &str) -> Option<Vec<u8>> {
        match self.state().tree.get(&format!("{HOME}{path}")) {
            Some(Node::File { bytes, .. }) => Some(bytes.clone()),
            _ => None,
        }
    }

    pub(super) fn has_folder(&self, path: &str) -> bool {
        matches!(
            self.state().tree.get(&format!("{HOME}{path}")),
            Some(Node::Folder)
        )
    }

    /// Everything under the user's folder whose path starts with `prefix`.
    pub(super) fn paths(&self, prefix: &str) -> Vec<String> {
        let prefix = format!("{HOME}{prefix}");
        self.state()
            .tree
            .keys()
            .filter(|path| path.starts_with(&prefix))
            .map(|path| path[HOME.len()..].to_string())
            .collect()
    }

    /// `path` under the user's folder, and everything under it, gone.
    pub(super) fn remove(&self, path: &str) {
        let path = format!("{HOME}{path}");
        self.state().tree.retain(|key, _| !key.starts_with(&path));
    }

    /// Every request so far, and none of them again.
    pub(super) fn take_seen(&self) -> Vec<Seen> {
        std::mem::take(&mut self.state().seen)
    }
}

fn tag_of(tags: Tags, tag: u64) -> Option<String> {
    match tags {
        Tags::Strong => Some(format!("\"{tag}\"")),
        Tags::Weak => Some(format!("W/\"{tag}\"")),
        Tags::None => None,
    }
}

fn header(headers: &HeaderMap, name: impl axum::http::header::AsHeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(String::from)
}

fn parent(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(i) => trimmed[..=i].to_string(),
        None => "/".into(),
    }
}

async fn handle(
    State(shared): State<Shared>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = percent_decode_str(uri.path())
        .decode_utf8_lossy()
        .into_owned();
    let mut state = shared.lock().unwrap();
    state.seen.push(Seen {
        method: method.to_string(),
        path: path.clone(),
        if_match: header(&headers, IF_MATCH),
        authorization: header(&headers, AUTHORIZATION),
    });

    if let Some(location) = &state.redirect_to {
        return (
            StatusCode::TEMPORARY_REDIRECT,
            [(LOCATION, location.clone())],
        )
            .into_response();
    }
    let expected = format!("Basic {}", STANDARD.encode(format!("{USER}:{PASSWORD}")));
    if header(&headers, AUTHORIZATION).as_deref() != Some(expected.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            [(WWW_AUTHENTICATE, "Basic realm=\"fake\"")],
        )
            .into_response();
    }
    if state.plain {
        return (StatusCode::OK, "<html><body>Welcome</body></html>").into_response();
    }

    // Found with or without a trailing slash, as Sabre (Nextcloud) finds it.
    let bare = path.trim_end_matches('/').to_string();
    let key = [path.clone(), format!("{bare}/"), bare]
        .into_iter()
        .find(|key| state.tree.contains_key(key));

    match method.as_str() {
        "PROPFIND" => {
            if let Some(body) = &state.propfind_body {
                return (StatusCode::MULTI_STATUS, body.clone()).into_response();
            }
            let Some(key) = key else {
                return StatusCode::NOT_FOUND.into_response();
            };
            let depth_one = header(&headers, "depth").as_deref() == Some("1");
            let mut listed = vec![key.clone()];
            if depth_one && key.ends_with('/') {
                listed.extend(
                    state
                        .tree
                        .keys()
                        .filter(|child| *child != &key && parent(child) == key)
                        .cloned(),
                );
            }
            let responses: String = listed
                .iter()
                .map(|path| propfind_response(&state, path))
                .collect();
            let body = format!(
                r#"<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:">{responses}</d:multistatus>"#
            );
            (StatusCode::MULTI_STATUS, body).into_response()
        }
        "MKCOL" => {
            let folder = format!("{}/", path.trim_end_matches('/'));
            if key.is_some() {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            if !matches!(state.tree.get(&parent(&folder)), Some(Node::Folder)) {
                return StatusCode::CONFLICT.into_response();
            }
            state.tree.insert(folder, Node::Folder);
            StatusCode::CREATED.into_response()
        }
        "PUT" => {
            if let Some(status) = state.put_status {
                return status.into_response();
            }
            if !matches!(state.tree.get(&parent(&path)), Some(Node::Folder)) {
                return StatusCode::CONFLICT.into_response();
            }
            let current = match state.tree.get(&path) {
                Some(Node::File { tag, .. }) => Some(*tag),
                Some(Node::Folder) => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
                None => None,
            };
            if header(&headers, IF_NONE_MATCH).as_deref() == Some("*") && current.is_some() {
                return StatusCode::PRECONDITION_FAILED.into_response();
            }
            if let Some(wanted) = header(&headers, IF_MATCH) {
                // Strong comparison: `*` matches any file there, a quoted
                // tag only the one the file has, and a weak tag nothing.
                let holds = match (wanted.as_str(), current) {
                    (_, None) => false,
                    ("*", Some(_)) => true,
                    (wanted, Some(tag)) => wanted == format!("\"{tag}\""),
                };
                if !holds {
                    return StatusCode::PRECONDITION_FAILED.into_response();
                }
            }
            state.next_tag += 1;
            let tag = state.next_tag;
            state.tree.insert(
                path,
                Node::File {
                    bytes: body.to_vec(),
                    tag,
                },
            );
            let status = if current.is_some() {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::CREATED
            };
            match tag_of(state.tags, tag) {
                Some(etag) => (status, [(ETAG, etag)]).into_response(),
                None => status.into_response(),
            }
        }
        "GET" => match key.and_then(|key| state.tree.get(&key)) {
            Some(Node::File { bytes, .. }) => (StatusCode::OK, bytes.clone()).into_response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        },
        "DELETE" => match key {
            Some(key) => {
                state.tree.retain(|path, _| {
                    *path != key && !(key.ends_with('/') && path.starts_with(&key))
                });
                StatusCode::NO_CONTENT.into_response()
            }
            None => StatusCode::NOT_FOUND.into_response(),
        },
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

fn propfind_response(state: &Inner, path: &str) -> String {
    let href: String = path
        .split('/')
        .map(|segment| {
            percent_encoding::utf8_percent_encode(segment, percent_encoding::NON_ALPHANUMERIC)
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("/");
    let props = match &state.tree[path] {
        Node::Folder => "<d:resourcetype><d:collection/></d:resourcetype>".to_string(),
        Node::File { bytes, tag } => {
            let etag = tag_of(state.tags, *tag)
                .map(|etag| format!("<d:getetag>{}</d:getetag>", etag.replace('"', "&quot;")))
                .unwrap_or_default();
            format!(
                "<d:resourcetype/>{etag}<d:getcontentlength>{}</d:getcontentlength>\
                 <d:getlastmodified>Wed, 09 Dec 2026 10:15:00 GMT</d:getlastmodified>",
                bytes.len()
            )
        }
    };
    format!(
        "<d:response><d:href>{href}</d:href><d:propstat><d:prop>{props}</d:prop>\
         <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
    )
}
