//! An in-process Rowel Server for the org tests: every member endpoint the
//! app speaks (`org::client`) and the pack endpoints the sync adapter speaks
//! (`sync::providers::rowel`), over in-memory state, on a loopback port.
//!
//! Faithful where the contract has teeth — PKCE is verified, a bearer is
//! required, an enrollment proves it holds the device's keys, a device whose
//! ML-KEM key was proved is sealed every box in the hybrid form, a pending
//! device is handed no master, the pack `PUT` is a compare-and-swap — and
//! short everywhere else: one tenant, one member, an authorization page that
//! redirects straight back with a code instead of sending anyone to an
//! identity provider. The helpers at the bottom are the admin and the agent:
//! they mint lockboxes, rotate masters, approve a first device and queue
//! approvals; and [`FakeServer::ignore_pq_keys`] makes it a server from before
//! `devicePqPubkey`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Form, Path, Query, State};
use axum::http::header::{ETAG, IF_MATCH, IF_NONE_MATCH};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::client::{
    Device, DeviceState, EnrollChallenge, Enrolled, Lockbox, Me, Member, Session, Tenant, CLIENT_ID,
};
use crate::crypto::{device_box, pq, random_hex_id, KdfParams, ENROLL_CHALLENGE_CONTEXT};
use crate::sync::challenge;

/// One sign-in: the two tokens it holds, and the device it was bound to by
/// an enrollment made under it.
struct Grant {
    access: String,
    refresh: String,
    device: Option<String>,
}

/// An enrollment challenge handed out and not yet answered: the session it
/// was issued to (by its access token, which is how this server tells
/// sessions apart), the key it is for and the ML-KEM key it was sealed to as
/// well, if any, and the secret sealed to them.
struct Challenge {
    access: String,
    public_key: String,
    pq_public_key: Option<String>,
    secret: Zeroizing<[u8; 32]>,
    expires_at_ms: i64,
}

/// How long a challenge counts, as at the server.
const CHALLENGE_TTL_MS: i64 = 5 * 60 * 1000;

struct LockboxRecord {
    id: String,
    name: String,
    kdf: String,
    master: Zeroizing<Vec<u8>>,
    pack: Option<Vec<u8>>,
    etag: u64,
    /// Move the ETag once more at the next `PUT`, before its precondition is
    /// read: another writer landing between a device's head check and its
    /// upload.
    bump_next_put: bool,
}

#[derive(Default)]
struct Inner {
    codes: HashMap<String, String>,
    grants: Vec<Grant>,
    /// The URL a challenge names: this server's own, as the real one seals
    /// its public URL, unless a test has it name another.
    challenge_url: String,
    challenges: Vec<Challenge>,
    devices: Vec<Device>,
    /// Each device's ML-KEM public key, by device id, as its latest
    /// enrollment proved it.
    pq_keys: HashMap<String, String>,
    /// Whether this is a server from before `devicePqPubkey`, which reads
    /// past the field and seals every box to the X25519 key alone.
    ignores_pq: bool,
    lockboxes: Vec<LockboxRecord>,
    #[cfg(desktop)]
    pending: Vec<super::client::Approval>,
    #[cfg(desktop)]
    answers: Vec<(String, Option<rowel_broker::agents::GrantAnswer>)>,
}

struct Shared {
    state: Mutex<Inner>,
    #[cfg(desktop)]
    approvals: tokio::sync::broadcast::Sender<super::client::Approval>,
}

type App = State<Arc<Shared>>;

pub(crate) const MEMBER_ID: &str = "m-pat";
pub(crate) const MEMBER_EMAIL: &str = "pat@acme.example";
pub(crate) const TENANT: &str = "Acme";

pub(crate) struct FakeServer {
    pub(crate) url: String,
    shared: Arc<Shared>,
    task: tauri::async_runtime::JoinHandle<()>,
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeServer {
    pub(crate) fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let shared = Arc::new(Shared {
            state: Mutex::new(Inner {
                challenge_url: url.clone(),
                ..Inner::default()
            }),
            #[cfg(desktop)]
            approvals: tokio::sync::broadcast::channel(64).0,
        });
        let router = router(shared.clone());
        let task = tauri::async_runtime::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(listener, router).await.unwrap();
        });
        Self { url, shared, task }
    }

    fn state(&self) -> MutexGuard<'_, Inner> {
        self.shared.state.lock().unwrap()
    }

    /// From now on, seal challenges naming `url` rather than this server: a
    /// server relaying another one's challenge.
    pub(crate) fn seal_challenges_for(&self, url: &str) {
        self.state().challenge_url = url.into();
    }

    /// From now on, be a server from before `devicePqPubkey` (`true`) or one
    /// that knows it (`false`, as it starts). Keys recorded meanwhile are
    /// kept, and used again once it knows the field again: an upgrade.
    pub(crate) fn ignore_pq_keys(&self, ignore: bool) {
        self.state().ignores_pq = ignore;
    }

    /// The ML-KEM public key recorded for device `id`, base64.
    pub(crate) fn pq_key_of(&self, id: &str) -> Option<String> {
        self.state().pq_keys.get(id).cloned()
    }

    /// How many challenges are waiting for an answer. Any enrollment under
    /// the session a challenge was issued to spends it, so one still here is
    /// one nobody answered.
    pub(crate) fn challenges_held(&self) -> usize {
        self.state().challenges.len()
    }

    /// The admin creates a lockbox: a random master, an `External`
    /// descriptor at generation 1, and the master wrapped to every approved
    /// device at listing time.
    pub(crate) fn create_lockbox(&self, name: &str) -> String {
        let id = random_hex_id();
        let mut master = Zeroizing::new(vec![0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut master);
        self.state().lockboxes.push(LockboxRecord {
            id: id.clone(),
            name: name.into(),
            kdf: KdfParams::external(random_hex_id(), 1).to_json().unwrap(),
            master,
            pack: None,
            etag: 0,
            bump_next_put: false,
        });
        id
    }

    /// The admin rotates a lockbox's master: a new key under a new `kid` at
    /// the next generation. The pack on the server stays as the last device
    /// pushed it, under the old descriptor, until a device re-keys it.
    pub(crate) fn rotate_master(&self, id: &str) {
        let mut state = self.state();
        let lockbox = state.lockboxes.iter_mut().find(|l| l.id == id).unwrap();
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut lockbox.master);
        lockbox.kdf = KdfParams::from_json(&lockbox.kdf)
            .unwrap()
            .next_generation()
            .to_json()
            .unwrap();
    }

    pub(crate) fn master_of(&self, id: &str) -> Zeroizing<Vec<u8>> {
        let state = self.state();
        state
            .lockboxes
            .iter()
            .find(|l| l.id == id)
            .unwrap()
            .master
            .clone()
    }

    pub(crate) fn kdf_of(&self, id: &str) -> String {
        let state = self.state();
        state
            .lockboxes
            .iter()
            .find(|l| l.id == id)
            .unwrap()
            .kdf
            .clone()
    }

    /// The admin approves a device — how a member's first device is let in.
    pub(crate) fn admin_approve(&self, device_id: &str) {
        let mut state = self.state();
        state
            .devices
            .iter_mut()
            .find(|d| d.id == device_id)
            .unwrap()
            .state = DeviceState::Approved;
    }

    /// Every access token stops working; refresh tokens stay good. What a
    /// session's expiry looks like from the app.
    pub(crate) fn expire_sessions(&self) {
        for grant in &mut self.state().grants {
            grant.access = random_hex_id();
        }
    }

    /// Another write lands on lockbox `id` just before the next `PUT` is
    /// checked, so that `PUT`'s precondition fails.
    pub(crate) fn bump_on_next_put(&self, id: &str) {
        self.state()
            .lockboxes
            .iter_mut()
            .find(|l| l.id == id)
            .unwrap()
            .bump_next_put = true;
    }

    /// An agent asked: queue the approval for the member, and tell every
    /// open stream. Under the state lock with the broadcast, so a stream
    /// opening at the same moment sees it exactly once (see `approvals`).
    #[cfg(desktop)]
    pub(crate) fn push_approval(&self, approval: super::client::Approval) {
        let mut state = self.state();
        state.pending.push(approval.clone());
        let _ = self.shared.approvals.send(approval);
    }

    #[cfg(desktop)]
    pub(crate) fn answers(&self) -> Vec<(String, Option<rowel_broker::agents::GrantAnswer>)> {
        self.state().answers.clone()
    }
}

fn router(shared: Arc<Shared>) -> Router {
    let router = Router::new()
        .route("/v1/members/auth/authorize", get(authorize))
        .route("/v1/members/auth/token", post(token))
        .route("/v1/members/me", get(me))
        .route("/v1/members/enroll/challenge", post(enroll_challenge))
        .route("/v1/members/enroll", post(enroll))
        .route("/v1/members/me/devices", get(devices))
        .route("/v1/members/devices/{id}/approve", post(approve_device))
        .route("/v1/members/me/lockboxes", get(lockboxes))
        .route("/v1/lockboxes/{id}/pack", get(get_pack).put(put_pack));
    #[cfg(desktop)]
    let router = router
        .route("/v1/members/me/approvals/stream", get(approvals))
        .route("/v1/approvals/{id}", post(answer));
    router
        .layer(DefaultBodyLimit::max(crate::sync::pack::MAX_PACK_BYTES + 1))
        .with_state(shared)
}

/// The grant the bearer in `headers` belongs to, or a 401.
fn grant<'a>(state: &'a Inner, headers: &HeaderMap) -> Result<&'a Grant, StatusCode> {
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    state
        .grants
        .iter()
        .find(|g| g.access == bearer)
        .ok_or(StatusCode::UNAUTHORIZED)
}

/// The `devicePqPubkey` of `body`: `None` when it is absent or this server
/// ignores the field, a 400 when it is not an ML-KEM-768 public key's 1184
/// bytes in base64.
fn pq_key_in(state: &Inner, body: &serde_json::Value) -> Result<Option<String>, StatusCode> {
    match body.get("devicePqPubkey") {
        _ if state.ignores_pq => Ok(None),
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => {
            let key = value.as_str().ok_or(StatusCode::BAD_REQUEST)?;
            match STANDARD.decode(key) {
                Ok(bytes) if bytes.len() == pq::PUBLIC_KEY_LEN => Ok(Some(key.to_string())),
                _ => Err(StatusCode::BAD_REQUEST),
            }
        }
    }
}

/// `plaintext` sealed to the device whose keys these are, as the server
/// holds them, in base64 (`device_box::seal`): the hybrid form when it holds
/// an ML-KEM key for the device. Keys it cannot seal to are a 400.
fn seal_to(
    public_key: &str,
    pq_public_key: Option<&str>,
    plaintext: &[u8],
) -> Result<String, StatusCode> {
    let decode = |key: &str| STANDARD.decode(key).map_err(|_| StatusCode::BAD_REQUEST);
    let pq_public_key = pq_public_key.map(decode).transpose()?;
    device_box::seal(&decode(public_key)?, pq_public_key.as_deref(), plaintext)
        .map_err(|_| StatusCode::BAD_REQUEST)
}

/// What a box to `device` is sealed to besides its X25519 key: the ML-KEM
/// key its latest enrollment proved, unless this server ignores those.
fn pq_key_of<'a>(state: &'a Inner, device: &Device) -> Option<&'a str> {
    if state.ignores_pq {
        return None;
    }
    state.pq_keys.get(&device.id).map(String::as_str)
}

/// Whether the device the bearer is bound to is approved.
fn approved_device(state: &Inner, headers: &HeaderMap) -> Result<Option<Device>, StatusCode> {
    let device = grant(state, headers)?.device.clone();
    Ok(device
        .and_then(|id| state.devices.iter().find(|d| d.id == id))
        .filter(|d| d.state == DeviceState::Approved)
        .cloned())
}

async fn authorize(
    State(shared): App,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Redirect, StatusCode> {
    let field = |name: &str| query.get(name).ok_or(StatusCode::BAD_REQUEST);
    if field("response_type")? != "code"
        || field("client_id")? != CLIENT_ID
        || field("code_challenge_method")? != "S256"
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let code = random_hex_id();
    shared
        .state
        .lock()
        .unwrap()
        .codes
        .insert(code.clone(), field("code_challenge")?.clone());
    let mut back = url::Url::parse(field("redirect_uri")?).map_err(|_| StatusCode::BAD_REQUEST)?;
    back.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", field("state")?);
    Ok(Redirect::to(back.as_str()))
}

async fn token(
    State(shared): App,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Session>, StatusCode> {
    let field = |name: &str| form.get(name).ok_or(StatusCode::BAD_REQUEST);
    if field("client_id")? != CLIENT_ID {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut state = shared.state.lock().unwrap();
    let device = match field("grant_type")?.as_str() {
        "authorization_code" => {
            let expected = state
                .codes
                .remove(field("code")?)
                .ok_or(StatusCode::BAD_REQUEST)?;
            if challenge(field("code_verifier")?) != expected {
                return Err(StatusCode::BAD_REQUEST);
            }
            None
        }
        "refresh_token" => {
            let refresh = field("refresh_token")?;
            let at = state
                .grants
                .iter()
                .position(|g| &g.refresh == refresh)
                .ok_or(StatusCode::UNAUTHORIZED)?;
            state.grants.remove(at).device
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let session = Session {
        access_token: random_hex_id(),
        refresh_token: Some(random_hex_id()),
        expires_in: Some(3600),
        token_type: "Bearer".into(),
    };
    state.grants.push(Grant {
        access: session.access_token.clone(),
        refresh: session.refresh_token.clone().unwrap(),
        device,
    });
    Ok(Json(session))
}

async fn me(State(shared): App, headers: HeaderMap) -> Result<Json<Me>, StatusCode> {
    let state = shared.state.lock().unwrap();
    grant(&state, &headers)?;
    Ok(Json(Me {
        member: Member {
            id: MEMBER_ID.into(),
            email: MEMBER_EMAIL.into(),
            name: Some("Pat".into()),
        },
        tenant: Tenant {
            name: TENANT.into(),
        },
    }))
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// A challenge for the bearer's session to prove it holds the secret half
/// of `devicePubkey`, and of `devicePqPubkey` when the body names one: the
/// context, the server's URL and a NUL, and 32 random bytes, sealed to the
/// key — to both, in the hybrid form — as the server seals one. Another for
/// the same session and key replaces it.
async fn enroll_challenge(
    State(shared): App,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<EnrollChallenge>, StatusCode> {
    let mut state = shared.state.lock().unwrap();
    let access = grant(&state, &headers)?.access.clone();
    let public_key = body
        .get("devicePubkey")
        .and_then(|v| v.as_str())
        .ok_or(StatusCode::BAD_REQUEST)?
        .to_string();
    let pq_public_key = pq_key_in(&state, &body)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut *secret);
    let challenge = seal_to(
        &public_key,
        pq_public_key.as_deref(),
        &Zeroizing::new(
            [
                ENROLL_CHALLENGE_CONTEXT,
                state.challenge_url.as_bytes(),
                &[0],
                &*secret,
            ]
            .concat(),
        ),
    )?;
    state
        .challenges
        .retain(|c| c.access != access || c.public_key != public_key);
    state.challenges.push(Challenge {
        access,
        public_key,
        pq_public_key,
        secret,
        expires_at_ms: now_ms() + CHALLENGE_TTL_MS,
    });
    Ok(Json(EnrollChallenge { challenge }))
}

async fn enroll(
    State(shared): App,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<Enrolled>, StatusCode> {
    let mut state = shared.state.lock().unwrap();
    let access = grant(&state, &headers)?.access.clone();
    let field = |name: &str| {
        body.get(name)
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or(StatusCode::BAD_REQUEST)
    };
    let name = field("deviceName")?;
    let public_key = field("devicePubkey")?;
    let pq_public_key = pq_key_in(&state, &body)?;
    // The challenge issued to this session for this key is spent by any
    // answer, and only its own secret, within its time, for the ML-KEM key
    // it was sealed to (or none), is the right one.
    let held = state
        .challenges
        .iter()
        .position(|c| c.access == access && c.public_key == public_key)
        .map(|at| state.challenges.remove(at));
    let proof = field("proof")
        .ok()
        .and_then(|proof| STANDARD.decode(proof).ok())
        .unwrap_or_default();
    let proven = held.is_some_and(|c| {
        c.pq_public_key == pq_public_key
            && c.expires_at_ms > now_ms()
            && bool::from(c.secret[..].ct_eq(&proof[..]))
    });
    if !proven {
        return Err(StatusCode::FORBIDDEN);
    }
    // There is one member here, so a key enrolled before is this member's
    // device, handed back as it stands — approved stays approved — as the
    // server's store hands it back.
    let device = match state.devices.iter().find(|d| d.public_key == public_key) {
        Some(device) => device.clone(),
        None => {
            let device = Device {
                id: random_hex_id(),
                name,
                state: DeviceState::Pending,
                public_key,
                created_at_ms: now_ms(),
            };
            state.devices.push(device.clone());
            device
        }
    };
    // The ML-KEM key is the one this enrollment proved: new, replacing an
    // earlier one, or — from an app that sent none — none.
    if !state.ignores_pq {
        match pq_public_key {
            Some(key) => state.pq_keys.insert(device.id.clone(), key),
            None => state.pq_keys.remove(&device.id),
        };
    }
    let enrolled = Enrolled {
        device_id: device.id,
        state: device.state,
    };
    let held = state
        .grants
        .iter_mut()
        .find(|g| g.access == access)
        .unwrap();
    held.device = Some(enrolled.device_id.clone());
    Ok(Json(enrolled))
}

async fn devices(State(shared): App, headers: HeaderMap) -> Result<Json<Vec<Device>>, StatusCode> {
    let state = shared.state.lock().unwrap();
    grant(&state, &headers)?;
    Ok(Json(state.devices.clone()))
}

async fn approve_device(
    State(shared): App,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    let mut state = shared.state.lock().unwrap();
    if approved_device(&state, &headers)?.is_none() {
        return Err(StatusCode::FORBIDDEN);
    }
    let device = state
        .devices
        .iter_mut()
        .find(|d| d.id == id)
        .ok_or(StatusCode::NOT_FOUND)?;
    device.state = DeviceState::Approved;
    Ok(StatusCode::NO_CONTENT)
}

async fn lockboxes(
    State(shared): App,
    headers: HeaderMap,
) -> Result<Json<Vec<Lockbox>>, StatusCode> {
    let state = shared.state.lock().unwrap();
    let approved = approved_device(&state, &headers)?;
    let listed = state
        .lockboxes
        .iter()
        .map(|l| Lockbox {
            id: l.id.clone(),
            name: l.name.clone(),
            kdf: l.kdf.clone(),
            wrapped_master: approved
                .as_ref()
                .map(|d| seal_to(&d.public_key, pq_key_of(&state, d), &l.master).unwrap()),
            etag: l.pack.as_ref().map(|_| etag(l.etag)),
        })
        .collect();
    Ok(Json(listed))
}

fn etag(n: u64) -> String {
    format!("\"{n}\"")
}

async fn get_pack(
    State(shared): App,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, StatusCode> {
    let state = shared.state.lock().unwrap();
    grant(&state, &headers)?;
    let lockbox = state
        .lockboxes
        .iter()
        .find(|l| l.id == id)
        .ok_or(StatusCode::NOT_FOUND)?;
    let pack = lockbox.pack.clone().ok_or(StatusCode::NOT_FOUND)?;
    Ok(([(ETAG, etag(lockbox.etag))], pack).into_response())
}

async fn put_pack(
    State(shared): App,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, StatusCode> {
    let mut state = shared.state.lock().unwrap();
    grant(&state, &headers)?;
    let lockbox = state
        .lockboxes
        .iter_mut()
        .find(|l| l.id == id)
        .ok_or(StatusCode::NOT_FOUND)?;
    if std::mem::take(&mut lockbox.bump_next_put) {
        lockbox.etag += 1;
    }
    let header = |name| headers.get(name).and_then(|v| v.to_str().ok());
    let exists = lockbox.pack.is_some();
    match (header(IF_NONE_MATCH), header(IF_MATCH)) {
        (Some("*"), _) if exists => return Err(StatusCode::PRECONDITION_FAILED),
        (Some("*"), _) => {}
        // `If-None-Match` with an ETag is a conditional GET's, not a PUT's.
        (Some(_), None) => return Err(StatusCode::BAD_REQUEST),
        (_, Some(expected)) if !exists || expected != etag(lockbox.etag) => {
            return Err(StatusCode::PRECONDITION_FAILED)
        }
        (_, Some(_)) => {}
        // A device never writes a pack unconditionally: the server merges on
        // its side too, and a blind PUT would put a device's copy over a
        // write it never merged. The adapter refuses before sending, and the
        // fake refuses in case it ever does not.
        (None, None) => return Err(StatusCode::PRECONDITION_REQUIRED),
    }
    lockbox.pack = Some(body.to_vec());
    lockbox.etag += 1;
    Ok(([(ETAG, etag(lockbox.etag))], StatusCode::OK).into_response())
}

/// The member's pending approvals, then every one queued from now on, as
/// `text/event-stream`: a keepalive comment first (so a reader has to skip
/// one), then `event: approval` frames. The subscription is taken and the
/// backlog read under the one lock `push_approval` holds while it both
/// queues and broadcasts, so no approval is seen twice or missed.
#[cfg(desktop)]
async fn approvals(State(shared): App, headers: HeaderMap) -> Result<Response, StatusCode> {
    use futures_util::StreamExt;
    let (receiver, backlog) = {
        let state = shared.state.lock().unwrap();
        grant(&state, &headers)?;
        (shared.approvals.subscribe(), state.pending.clone())
    };
    let head = futures_util::stream::iter(
        std::iter::once(Bytes::from(": keepalive\r\n\r\n"))
            .chain(backlog.into_iter().map(frame))
            .map(Ok::<_, std::convert::Infallible>),
    );
    let live = futures_util::stream::unfold(receiver, |mut receiver| async move {
        receiver
            .recv()
            .await
            .ok()
            .map(|approval| (Ok::<_, std::convert::Infallible>(frame(approval)), receiver))
    });
    Response::builder()
        .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
        .body(axum::body::Body::from_stream(head.chain(live)))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

// CRLF line endings, which the specification allows and which a framer that
// only looks for `\n\n` never sees a frame in.
#[cfg(desktop)]
fn frame(approval: super::client::Approval) -> Bytes {
    Bytes::from(format!(
        "event: approval\r\ndata: {}\r\n\r\n",
        serde_json::to_string(&approval).unwrap()
    ))
}

#[cfg(desktop)]
async fn answer(
    State(shared): App,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<StatusCode, StatusCode> {
    let mut state = shared.state.lock().unwrap();
    grant(&state, &headers)?;
    let answer = match body.get("answer") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => {
            Some(serde_json::from_value(value.clone()).map_err(|_| StatusCode::BAD_REQUEST)?)
        }
    };
    state.pending.retain(|a| a.id != id);
    state.answers.push((id, answer));
    Ok(StatusCode::NO_CONTENT)
}
