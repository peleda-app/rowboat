//! A loopback copy of the push gateway's HTTP API for tests: `POST /v1/register`, `/v1/confirm`,
//! `/v1/push` and `/v1/revoke` with the gateway's statuses, bodies and `Retry-After`, every check
//! of `rowboat-push-gateway` under a manual clock, revocations, the replay memory of delivered
//! push ids, gone targets and a per-capability rate limit. Pushes are not handed to any push
//! service: the mock records what it would have delivered, challenges included, so a test plays
//! the device by reading them back.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use rowboat_push_gateway::{
    BindingKeys, Content, MAX_PUSH, Platform, Priority, Push, Target, WireError, encode_challenge,
    issue_challenge, verify_confirm, verify_push, verify_register, verify_revoke,
};
use serde::Deserialize;

/// Most bytes of a request body, as the gateway allows.
pub const MAX_BODY: usize = 8 * 1024;

/// What the mock would have handed to a push service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivered {
    /// The platform.
    pub platform: Platform,
    /// The token (an invented one in tests).
    pub token: String,
    /// The bytes: a sealed payload, the wake byte or a challenge.
    pub payload: Vec<u8>,
    /// Whether it was a wake.
    pub wake: bool,
    /// The priority (`High` for challenges).
    pub priority: Priority,
    /// The ttl.
    pub ttl_secs: u32,
    /// The collapse id.
    pub collapse_id: Option<String>,
    /// The device key the capability named (or that registered).
    pub device: [u8; 32],
}

/// An answer to give the next accepted push instead of delivering it, after every check passed
/// (the gateway's answers when the push service fails).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scripted {
    /// The status.
    pub status: u16,
    /// The body (the gateway's kind).
    pub body: &'static str,
    /// The `Retry-After` in seconds.
    pub retry_after: Option<u64>,
    /// Whether the target is remembered as gone, as after a push service's own answer.
    pub marks_gone: bool,
}

impl Scripted {
    /// A scripted answer.
    pub fn new(status: u16, body: &'static str, retry_after: Option<u64>) -> Self {
        Self {
            status,
            body,
            retry_after,
            marks_gone: false,
        }
    }

    /// The push service said the device is gone: `410 gone`, and pushes under receipts issued
    /// before now get `410` from then on.
    pub fn gone() -> Self {
        Self {
            marks_gone: true,
            ..Self::new(410, "gone", None)
        }
    }
}

/// Counts of requests per route.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// `/v1/register`.
    pub register: usize,
    /// `/v1/confirm`.
    pub confirm: usize,
    /// `/v1/push`.
    pub push: usize,
    /// `/v1/revoke`.
    pub revoke: usize,
}

#[derive(Default)]
struct Book {
    delivered: Vec<Delivered>,
    replay: BTreeSet<([u8; 32], [u8; 16])>,
    revoked: BTreeMap<[u8; 32], i64>,
    gone: BTreeMap<[u8; 32], i64>,
    script: VecDeque<Scripted>,
    budget: BTreeMap<[u8; 32], (i64, u32)>,
    counts: Counts,
}

struct Shared {
    audience: String,
    keys: BindingKeys,
    now: AtomicI64,
    rate: Mutex<Option<(u32, i64)>>,
    lenient_shape: bool,
    stall: Mutex<Option<std::time::Duration>>,
    book: Mutex<Book>,
}

/// The running mock; stops when dropped.
pub struct GatewayMock {
    addr: SocketAddr,
    shared: Arc<Shared>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for GatewayMock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn wire_kind(e: WireError) -> (StatusCode, &'static str) {
    use WireError as W;
    let kind = match e {
        W::TooLarge => "too-large",
        W::Malformed => "malformed",
        W::UnknownVersion => "unknown-version",
        W::BadKey => "bad-key",
        W::BadSignature => "bad-signature",
        W::WrongAudience => "wrong-audience",
        W::BadTarget => "bad-target",
        W::BadWindow => "bad-window",
        W::Expired => "expired",
        W::NotYetValid => "not-yet-valid",
        W::BadReceipt => "bad-receipt",
        W::BadChallenge => "bad-challenge",
        W::Stale => "stale",
        W::BadPayload => "bad-payload",
    };
    let status = match e {
        W::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        W::Malformed | W::UnknownVersion | W::BadTarget | W::BadPayload => StatusCode::BAD_REQUEST,
        W::BadKey | W::BadSignature => StatusCode::UNAUTHORIZED,
        W::WrongAudience
        | W::BadWindow
        | W::Expired
        | W::NotYetValid
        | W::BadReceipt
        | W::BadChallenge
        | W::Stale => StatusCode::FORBIDDEN,
    };
    (status, kind)
}

fn answer(status: StatusCode, body: &'static str, retry_after: Option<u64>) -> Response {
    let mut r = (status, body).into_response();
    if let Some(secs) = retry_after
        && let Ok(v) = HeaderValue::from_str(&secs.to_string())
    {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

fn refused(e: WireError) -> Response {
    let (s, k) = wire_kind(e);
    answer(s, k, None)
}

impl Shared {
    fn now(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }

    fn book(&self) -> std::sync::MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn stalled(&self) {
        let wait = self.stall.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(d) = wait {
            tokio::time::sleep(d).await;
        }
    }
}

async fn register(State(s): State<Arc<Shared>>, body: Bytes) -> Response {
    s.book().counts.register += 1;
    s.stalled().await;
    let now = s.now();
    match verify_register(&body, &s.audience, now) {
        Ok(r) => {
            let ch = issue_challenge(&s.keys, &r, now);
            s.book().delivered.push(Delivered {
                platform: r.target.platform,
                token: r.target.token.clone(),
                payload: encode_challenge(&ch).to_vec(),
                wake: false,
                priority: Priority::High,
                ttl_secs: 600,
                collapse_id: Some("alerts-challenge".into()),
                device: r.device,
            });
            answer(StatusCode::ACCEPTED, "challenge sent", None)
        }
        Err(e) => refused(e),
    }
}

async fn confirm(State(s): State<Arc<Shared>>, body: Bytes) -> Response {
    s.book().counts.confirm += 1;
    s.stalled().await;
    match verify_confirm(&body, &s.audience, &s.keys, s.now()) {
        Ok((_, receipt)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            receipt.encode(),
        )
            .into_response(),
        Err(e) => refused(e),
    }
}

async fn revoke(State(s): State<Arc<Shared>>, body: Bytes) -> Response {
    s.book().counts.revoke += 1;
    match verify_revoke(&body, &s.audience, &s.keys, s.now()) {
        Ok(r) => {
            let mut book = s.book();
            let at = book.revoked.entry(r.device).or_insert(i64::MIN);
            *at = (*at).max(r.before_ms);
            answer(StatusCode::OK, "revoked", None)
        }
        Err(e) => refused(e),
    }
}

#[derive(Deserialize)]
struct Wire {
    body: Vec<u8>,
    #[allow(dead_code)]
    signature: Vec<u8>,
}

struct Accepted {
    capability_id: [u8; 32],
    device: [u8; 32],
    target: Target,
    id: [u8; 16],
    payload: Vec<u8>,
    wake: bool,
    priority: Priority,
    ttl_secs: u32,
    collapse_id: Option<String>,
    receipt_issued_ms: i64,
    not_before_ms: i64,
}

fn lenient(bytes: &[u8], audience: &str, keys: &BindingKeys, now: i64) -> Option<Accepted> {
    let wire: Wire = postcard::from_bytes(bytes).ok()?;
    let p: Push = postcard::from_bytes(&wire.body).ok()?;
    let cap = rowboat_push_gateway::verify_capability(&p.capability, audience, keys, now).ok()?;
    let (payload, wake) = match p.content {
        Content::Sealed(b) => (b, false),
        Content::Wake => (rowboat_push_gateway::WAKE_PAYLOAD.to_vec(), true),
    };
    let c = cap.capability;
    Some(Accepted {
        capability_id: cap.id,
        device: c.device,
        target: c.target,
        id: p.id,
        payload,
        wake,
        priority: p.priority,
        ttl_secs: p.ttl_secs,
        collapse_id: p.collapse_id,
        receipt_issued_ms: c.receipt.issued_ms,
        not_before_ms: c.not_before_ms,
    })
}

async fn push(State(s): State<Arc<Shared>>, body: Bytes) -> Response {
    s.book().counts.push += 1;
    let now = s.now();
    let accepted = match verify_push(&body, &s.audience, &s.keys, now) {
        Ok(v) => Accepted {
            capability_id: v.capability_id,
            device: v.device,
            target: v.target,
            id: v.id,
            payload: v.payload,
            wake: v.wake,
            priority: v.priority,
            ttl_secs: v.ttl_secs,
            collapse_id: v.collapse_id,
            receipt_issued_ms: v.receipt_issued_ms,
            not_before_ms: v.not_before_ms,
        },
        Err(WireError::BadPayload) if s.lenient_shape => {
            match lenient(&body, &s.audience, &s.keys, now) {
                Some(a) => a,
                None => return refused(WireError::BadPayload),
            }
        }
        Err(e) => return refused(e),
    };
    let rate = *s.rate.lock().unwrap_or_else(|e| e.into_inner());
    let mut book = s.book();
    if book
        .gone
        .get(&accepted.target.digest())
        .is_some_and(|at| accepted.receipt_issued_ms <= *at)
    {
        return answer(StatusCode::GONE, "gone", None);
    }
    if book
        .revoked
        .get(&accepted.device)
        .is_some_and(|before| accepted.not_before_ms < *before)
    {
        return answer(StatusCode::FORBIDDEN, "revoked", None);
    }
    if book.replay.contains(&(accepted.capability_id, accepted.id)) {
        return answer(StatusCode::CONFLICT, "replay", None);
    }
    if let Some((max, window_ms)) = rate {
        let slot = book
            .budget
            .entry(accepted.capability_id)
            .or_insert((now, 0));
        if now.saturating_sub(slot.0) >= window_ms {
            *slot = (now, 0);
        }
        if slot.1 >= max {
            let wait = (slot.0 + window_ms - now).max(1000);
            let secs = (wait as u64).div_ceil(1000);
            return answer(StatusCode::TOO_MANY_REQUESTS, "rate-limited", Some(secs));
        }
        slot.1 += 1;
    }
    if let Some(sc) = book.script.pop_front() {
        if sc.marks_gone {
            book.gone.insert(accepted.target.digest(), now);
        }
        return answer(
            StatusCode::from_u16(sc.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            sc.body,
            sc.retry_after,
        );
    }
    book.replay.insert((accepted.capability_id, accepted.id));
    book.delivered.push(Delivered {
        platform: accepted.target.platform,
        token: accepted.target.token,
        payload: accepted.payload,
        wake: accepted.wake,
        priority: accepted.priority,
        ttl_secs: accepted.ttl_secs,
        collapse_id: accepted.collapse_id,
        device: accepted.device,
    });
    answer(StatusCode::ACCEPTED, "accepted", None)
}

impl GatewayMock {
    /// Starts a mock for gateway `audience` with binding key `key`, its clock at `now_ms`, on a
    /// free loopback port. Pushes must carry the sealed shape.
    pub async fn start(audience: &str, key: [u8; 32], now_ms: i64) -> Self {
        Self::start_with(audience, key, now_ms, false).await
    }

    /// As [`GatewayMock::start`]; with `lenient_shape` a push whose only fault is its content's
    /// shape is accepted (for the sender's conformance suite, which sends arbitrary bytes).
    pub async fn start_with(
        audience: &str,
        key: [u8; 32],
        now_ms: i64,
        lenient_shape: bool,
    ) -> Self {
        let shared = Arc::new(Shared {
            audience: audience.to_owned(),
            keys: BindingKeys::new(key, None),
            now: AtomicI64::new(now_ms),
            rate: Mutex::new(None),
            lenient_shape,
            stall: Mutex::new(None),
            book: Mutex::new(Book::default()),
        });
        let app = Router::new()
            .route("/v1/register", post(register))
            .route("/v1/confirm", post(confirm))
            .route("/v1/push", post(push))
            .route("/v1/revoke", post(revoke))
            .layer(DefaultBodyLimit::max(MAX_BODY.max(MAX_PUSH)))
            .with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let addr = listener.local_addr().expect("an address");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, shared, task }
    }

    /// `http://127.0.0.1:<port>`.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Sets the mock's clock.
    pub fn set_now(&self, now_ms: i64) {
        self.shared.now.store(now_ms, Ordering::SeqCst);
    }

    /// Allows `max` pushes per capability every `window_ms`; more get `429 rate-limited` with
    /// the rest of the window as `Retry-After`.
    pub fn limit(&self, max: u32, window_ms: i64) {
        *self.shared.rate.lock().unwrap_or_else(|e| e.into_inner()) = Some((max, window_ms));
    }

    /// Answers the next push that passes every check with `answer` instead of delivering it.
    pub fn script(&self, answer: Scripted) {
        self.shared.book().script.push_back(answer);
    }

    /// Holds the answer to the next `/v1/register` or `/v1/confirm` for `d`, as a slow gateway
    /// would.
    pub fn stall_next(&self, d: std::time::Duration) {
        *self.shared.stall.lock().unwrap_or_else(|e| e.into_inner()) = Some(d);
    }

    /// Everything the mock would have delivered, in order, challenges included.
    pub fn delivered(&self) -> Vec<Delivered> {
        self.shared.book().delivered.clone()
    }

    /// Requests per route so far.
    pub fn counts(&self) -> Counts {
        self.shared.book().counts
    }

    /// Forgets every revocation, as the gateway does when it restarts.
    pub fn forget_revocations(&self) {
        self.shared.book().revoked.clear();
    }

    /// The `before_ms` of `device`'s newest revoke, if any.
    pub fn revoked_before(&self, device: &[u8; 32]) -> Option<i64> {
        self.shared.book().revoked.get(device).copied()
    }
}

#[cfg(test)]
mod tests;
