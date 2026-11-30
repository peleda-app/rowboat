//! A loopback portal for tests of the source and of the node (`testing` feature).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::Router;
use axum::body::{Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use baton_ticket::{Grant, Subject, TICKET_VERSION, Ticket, service};
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD, HEXLOWER};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use sha2::Digest;

use crate::{PortalSession, wire};

const DAY: u64 = 24 * 60 * 60 * 1000;
/// The session cookie the mock portal accepts.
pub const COOKIE: &str = "__Host-session=valid-session";
/// The account the mock portal's session belongs to.
pub const ACCOUNT: &str = "acct-0001";

/// The session the mock portal accepts.
pub fn session() -> PortalSession {
    PortalSession {
        cookie: COOKIE.into(),
        account: ACCOUNT.into(),
    }
}

/// How the mock portal answers a fetch of a decided renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// As Hallway documents it.
    Normal,
    /// Tickets bound to another node's key.
    WrongSubject,
    /// Tickets bound to this key as a member.
    MemberSubject,
    /// Tickets signed by another key.
    Forged,
    /// Tickets that expired.
    Expired,
    /// A body that is not JSON.
    Garbage,
    /// Another request's id.
    WrongId,
    /// A service name nobody asked for.
    UnknownService,
    /// The same service twice.
    DuplicateService,
    /// Tickets in standard base64 with padding.
    BadBase64,
    /// The relay ticket granting sync and the sync ticket granting the relay.
    SwappedServices,
    /// A body over the source's cap.
    Oversized,
    /// `403 no_entitlement`: control found the entitlement lapsed.
    Lapsed,
    /// Tickets signed by the edge key under another domain.
    OtherDomain,
}

struct Pending {
    key: [u8; 32],
    services: Vec<String>,
    polls_left: u32,
}

/// A loopback portal following Hallway's documented device API ("Devices and edge tickets"):
/// signatures checked as the portal checks them (one spelling per header, a 60 s window, strict
/// Ed25519 over the six lines), nonces spent once, registration within a session, renewals as
/// pending requests decided after [`MockPortal::pending_polls`] fetches, tickets signed with
/// [`MockPortal::signer`] under Peleda's edge domain, and the portal's refusals. Its knobs make it
/// misbehave on purpose. For tests only.
pub struct MockPortal {
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    edge: SigningKey,
    origin: OnceLock<String>,
    /// Registered keys and their group.
    pub devices: Mutex<BTreeMap<[u8; 32], [u8; 32]>>,
    nonces: Mutex<BTreeSet<([u8; 32], String)>>,
    /// Every nonce a signed request carried, in order.
    pub sent_nonces: Mutex<Vec<String>>,
    /// Whether the account's subscription is valid.
    pub entitled: Mutex<bool>,
    /// The services the plan grants.
    pub plan: Mutex<Vec<&'static str>>,
    results: Mutex<BTreeMap<[u8; 16], Pending>>,
    mode: Mutex<Mode>,
    /// How many fetches a new renewal answers pending (1 by default).
    pub pending_polls: AtomicU32,
    /// How many renewals are answered `409 replayed`.
    pub replay_next: AtomicU32,
    /// How many renewals are answered `503`.
    pub fail_next: AtomicU32,
    /// How many renewals are answered `429` with `Retry-After` of [`MockPortal::throttle_secs`].
    pub throttle_next: AtomicU32,
    /// The seconds of the throttled answers' `Retry-After` (120 by default).
    pub throttle_secs: AtomicU64,
    /// When set, pending fetches carry this `retry_after` in the body and no `Retry-After` header.
    pub pending_retry: Mutex<Option<u64>>,
    /// Renewals received.
    pub posts: AtomicU32,
    /// Fetches received.
    pub fetches: AtomicU32,
    /// The bodies of accepted registrations.
    pub registrations: Mutex<Vec<serde_json::Value>>,
    serial: AtomicU64,
}

fn reply(status: u16, body: serde_json::Value) -> Response {
    (
        StatusCode::from_u16(status).unwrap(),
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn refuse(status: u16, code: &str) -> Response {
    reply(status, serde_json::json!({ "error": code }))
}

fn header(h: &HeaderMap, name: &str) -> Option<String> {
    let mut all = h.get_all(name).iter();
    let one = all.next()?.to_str().ok()?.to_owned();
    all.next().is_none().then_some(one)
}

impl MockPortal {
    fn new(clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Arc<Self> {
        Arc::new(Self {
            clock,
            edge: SigningKey::from_bytes(&[5; 32]),
            origin: OnceLock::new(),
            devices: Mutex::default(),
            nonces: Mutex::default(),
            sent_nonces: Mutex::default(),
            entitled: Mutex::new(true),
            plan: Mutex::new(vec!["relay", "sync"]),
            results: Mutex::default(),
            mode: Mutex::new(Mode::Normal),
            pending_polls: AtomicU32::new(1),
            replay_next: AtomicU32::new(0),
            fail_next: AtomicU32::new(0),
            throttle_next: AtomicU32::new(0),
            throttle_secs: AtomicU64::new(120),
            pending_retry: Mutex::new(None),
            posts: AtomicU32::new(0),
            fetches: AtomicU32::new(0),
            registrations: Mutex::default(),
            serial: AtomicU64::new(1),
        })
    }

    /// A mock portal on a loopback port reading `clock` (Unix milliseconds).
    pub async fn spawn(clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Arc<Self> {
        let mock = Self::new(clock);
        let app = Router::new()
            .route(wire::DEVICES, post(devices))
            .route(wire::TICKETS, post(renew))
            .route("/api/v1/tickets/{id}", get(fetch))
            .with_state(mock.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let endpoint = format!("http://{}", listener.local_addr().expect("an address"));
        let _ = mock.origin.set(endpoint);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        mock
    }

    /// The portal's origin, the source's endpoint.
    pub fn endpoint(&self) -> String {
        self.origin.get().cloned().unwrap_or_default()
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    /// The edge key tickets are signed with.
    pub fn signer(&self) -> [u8; 32] {
        self.edge.verifying_key().to_bytes()
    }

    /// Sets how decided renewals are answered.
    pub fn set_mode(&self, m: Mode) {
        *self.mode.lock().unwrap() = m;
    }

    /// Registers `key` under `group` as if the app had.
    pub fn register(&self, key: [u8; 32], group: [u8; 32]) {
        self.devices.lock().unwrap().insert(key, group);
    }

    /// The portal's signature checks: one spelling per header, a time within 60 s, a strict
    /// signature over the six lines; the nonce is returned for the caller's replay check.
    fn authenticate(
        &self,
        method: &str,
        path: &str,
        h: &HeaderMap,
        body: &[u8],
    ) -> Result<([u8; 32], String), Box<Response>> {
        let bad = || Box::new(refuse(401, "bad_signature"));
        let key_text = header(h, wire::HEADER_KEY).ok_or_else(bad)?;
        let time_text = header(h, wire::HEADER_TIME).ok_or_else(bad)?;
        let nonce = header(h, wire::HEADER_NONCE).ok_or_else(bad)?;
        let sig_text = header(h, wire::HEADER_SIGNATURE).ok_or_else(bad)?;
        let key: [u8; 32] = BASE32_NOPAD
            .decode(key_text.to_ascii_uppercase().as_bytes())
            .ok()
            .and_then(|k| k.try_into().ok())
            .filter(|k| wire::key_text(k) == key_text)
            .ok_or_else(bad)?;
        let nonce_bytes: [u8; 16] = BASE32_NOPAD
            .decode(nonce.to_ascii_uppercase().as_bytes())
            .ok()
            .and_then(|k| k.try_into().ok())
            .filter(|n| wire::nonce_text(n) == nonce)
            .ok_or_else(bad)?;
        let time: u64 = time_text.parse().map_err(|_| bad())?;
        if time.to_string() != time_text {
            return Err(bad());
        }
        let sig: [u8; 64] = BASE64URL_NOPAD
            .decode(sig_text.as_bytes())
            .ok()
            .and_then(|s| s.try_into().ok())
            .ok_or_else(bad)?;
        let text = format!(
            "hallway-reqsig/v1\n{method}\n{path}\n{time_text}\n{nonce}\n{}",
            HEXLOWER.encode(&sha2::Sha256::digest(body))
        );
        VerifyingKey::from_bytes(&key)
            .map_err(|_| bad())?
            .verify_strict(text.as_bytes(), &Signature::from_bytes(&sig))
            .map_err(|_| bad())?;
        if time.abs_diff(self.now()) > 60_000 {
            return Err(Box::new(refuse(401, "stale_signature")));
        }
        let _ = nonce_bytes;
        self.sent_nonces.lock().unwrap().push(nonce.clone());
        Ok((key, nonce))
    }

    fn spend(&self, key: [u8; 32], nonce: String) -> bool {
        self.nonces.lock().unwrap().insert((key, nonce))
    }

    fn post_checks(&self, h: &HeaderMap) -> Option<Response> {
        if header(h, "origin") != self.origin.get().cloned()
            || header(h, "content-type").as_deref() != Some("application/json")
        {
            return Some(refuse(403, "forbidden"));
        }
        None
    }

    fn ticket(&self, key: [u8; 32], service: u16) -> Vec<u8> {
        let mode = *self.mode.lock().unwrap();
        let now = self.now();
        let subject = match mode {
            Mode::WrongSubject => Subject::Node([0x77; 32]),
            Mode::MemberSubject => Subject::Member(key),
            _ => Subject::Node(key),
        };
        let (not_before, expires_at) = if mode == Mode::Expired {
            (now - 8 * DAY, now - DAY)
        } else {
            (now, now + 7 * DAY)
        };
        let n = self.serial.fetch_add(1, Ordering::SeqCst);
        let mut id = [0u8; 16];
        id[8..].copy_from_slice(&n.to_be_bytes());
        let t = Ticket {
            version: TICKET_VERSION,
            id,
            holder: [0x11; 16],
            subject,
            plan: "solo".into(),
            grants: vec![Grant {
                service,
                limits: vec![],
            }],
            issued_at: not_before,
            not_before,
            expires_at,
        };
        let signer = if mode == Mode::Forged {
            SigningKey::from_bytes(&[6; 32])
        } else {
            self.edge.clone()
        };
        let domain = if mode == Mode::OtherDomain {
            baton_ticket::Domain::new("other-edge").unwrap()
        } else {
            rowboat_edge::domain()
        };
        baton_ticket::sign_ticket(&domain, &signer, &t).unwrap()
    }
}

async fn parts(request: Request) -> (String, String, HeaderMap, Bytes) {
    let method = request.method().as_str().to_owned();
    let path = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_default();
    let headers = request.headers().clone();
    let body = to_bytes(request.into_body(), 4096)
        .await
        .unwrap_or_default();
    (method, path, headers, body)
}

async fn devices(State(m): State<Arc<MockPortal>>, request: Request) -> Response {
    let (method, path, h, body) = parts(request).await;
    if let Some(r) = m.post_checks(&h) {
        return r;
    }
    if header(&h, "cookie").as_deref() != Some(COOKIE) {
        return refuse(401, "unauthenticated");
    }
    let (key, nonce) = match m.authenticate(&method, &path, &h, &body) {
        Ok(k) => k,
        Err(r) => return *r,
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return refuse(400, "malformed");
    };
    if v["account"] != ACCOUNT || v["kind"] != "node" {
        return refuse(400, "malformed");
    }
    let Some(group) = v["group"]
        .as_str()
        .and_then(|g| BASE64URL_NOPAD.decode(g.as_bytes()).ok())
        .and_then(|g| <[u8; 32]>::try_from(g).ok())
    else {
        return refuse(400, "malformed");
    };
    if !m.spend(key, nonce) {
        return refuse(409, "replayed");
    }
    m.register(key, group);
    m.registrations.lock().unwrap().push(v.clone());
    reply(
        201,
        serde_json::json!({"key": wire::key_text(&key), "kind": "node", "group": v["group"], "label": v["label"], "registered_at": m.now()}),
    )
}

async fn renew(State(m): State<Arc<MockPortal>>, request: Request) -> Response {
    let (method, path, h, body) = parts(request).await;
    m.posts.fetch_add(1, Ordering::SeqCst);
    if let Some(r) = m.post_checks(&h) {
        return r;
    }
    if m.fail_next
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        return (StatusCode::SERVICE_UNAVAILABLE, "down").into_response();
    }
    if m.throttle_next
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        let mut r = refuse(429, "rate_limited");
        let secs = m.throttle_secs.load(Ordering::SeqCst).to_string();
        r.headers_mut().insert("retry-after", secs.parse().unwrap());
        return r;
    }
    let (key, nonce) = match m.authenticate(&method, &path, &h, &body) {
        Ok(k) => k,
        Err(r) => return *r,
    };
    let Some(registered) = m.devices.lock().unwrap().get(&key).copied() else {
        return refuse(401, "unknown_device");
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return refuse(400, "malformed");
    };
    let group = v["group"]
        .as_str()
        .and_then(|g| BASE64URL_NOPAD.decode(g.as_bytes()).ok());
    let services: Vec<String> = v["services"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if services.is_empty() || services.iter().any(|s| s != "relay" && s != "sync") {
        return refuse(400, "malformed");
    }
    if group.as_deref() != Some(&registered[..]) {
        return refuse(403, "wrong_group");
    }
    if !*m.entitled.lock().unwrap() {
        return refuse(403, "no_entitlement");
    }
    if m.replay_next
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        m.spend(key, nonce.clone());
    }
    if !m.spend(key, nonce.clone()) {
        return refuse(409, "replayed");
    }
    let nonce_bytes: [u8; 16] = BASE32_NOPAD
        .decode(nonce.to_ascii_uppercase().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let id = wire::request_id(&key, &nonce_bytes);
    m.results.lock().unwrap().insert(
        id,
        Pending {
            key,
            services,
            polls_left: m.pending_polls.load(Ordering::SeqCst),
        },
    );
    let mut r = reply(
        202,
        serde_json::json!({"request": HEXLOWER.encode(&id), "state": "pending", "retry_after": 5}),
    );
    r.headers_mut().insert("retry-after", "5".parse().unwrap());
    r
}

async fn fetch(State(m): State<Arc<MockPortal>>, request: Request) -> Response {
    let (method, path, h, body) = parts(request).await;
    m.fetches.fetch_add(1, Ordering::SeqCst);
    let (key, _) = match m.authenticate(&method, &path, &h, &body) {
        Ok(k) => k,
        Err(r) => return *r,
    };
    if !m.devices.lock().unwrap().contains_key(&key) {
        return refuse(401, "unknown_device");
    }
    let Some(id) = path
        .strip_prefix("/api/v1/tickets/")
        .and_then(wire::parse_request)
    else {
        return refuse(404, "not_found");
    };
    let mut results = m.results.lock().unwrap();
    let Some(p) = results.get_mut(&id) else {
        let mut r = reply(
            202,
            serde_json::json!({"request": HEXLOWER.encode(&id), "state": "pending", "retry_after": 5}),
        );
        r.headers_mut().insert("retry-after", "5".parse().unwrap());
        return r;
    };
    if p.key != key {
        return refuse(404, "not_found");
    }
    if p.polls_left > 0 {
        p.polls_left -= 1;
        if let Some(secs) = *m.pending_retry.lock().unwrap() {
            return reply(
                202,
                serde_json::json!({"request": HEXLOWER.encode(&id), "state": "pending", "retry_after": secs}),
            );
        }
        let mut r = reply(
            202,
            serde_json::json!({"request": HEXLOWER.encode(&id), "state": "pending", "retry_after": 5}),
        );
        r.headers_mut().insert("retry-after", "5".parse().unwrap());
        return r;
    }
    let mode = *m.mode.lock().unwrap();
    if mode == Mode::Lapsed {
        return refuse(403, "no_entitlement");
    }
    let plan = m.plan.lock().unwrap().clone();
    let mut tickets = Vec::new();
    let mut not_granted = Vec::new();
    for s in &p.services {
        if !plan.contains(&s.as_str()) {
            not_granted.push(s.clone());
            continue;
        }
        let code = match (s.as_str(), mode) {
            ("relay", Mode::SwappedServices) => service::SYNC,
            ("sync", Mode::SwappedServices) => service::RELAY,
            ("relay", _) => service::RELAY,
            _ => service::SYNC,
        };
        let bytes = m.ticket(key, code);
        let text = if mode == Mode::BadBase64 {
            data_encoding::BASE64.encode(&bytes) + "="
        } else {
            BASE64URL_NOPAD.encode(&bytes)
        };
        let name = match mode {
            Mode::UnknownService => "mail".to_owned(),
            _ => s.clone(),
        };
        tickets.push(
            serde_json::json!({"service": name, "ticket": text, "expires_at": m.now() + 7 * DAY}),
        );
    }
    if mode == Mode::DuplicateService
        && let Some(first) = tickets.first().cloned()
    {
        tickets.push(first);
    }
    let request = if mode == Mode::WrongId {
        HEXLOWER.encode(&[0xaa; 16])
    } else {
        HEXLOWER.encode(&id)
    };
    match mode {
        Mode::Garbage => (StatusCode::OK, "<html>not json</html>").into_response(),
        Mode::Oversized => (StatusCode::OK, "x".repeat(200_000)).into_response(),
        _ => reply(
            200,
            serde_json::json!({"request": request, "state": "issued", "tickets": tickets, "not_granted": not_granted}),
        ),
    }
}
