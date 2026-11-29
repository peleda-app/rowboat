//! Push delivery through a blind push gateway (Peleda's `alerts.page` or a self-hosted copy),
//! for nodes that hold no APNs or FCM keys of their own: a self-hosted server, a desktop that
//! leads an account.
//!
//! The gateway relays only under a capability the device signed (`rowboat-push-gateway`) that
//! names the gateway, the device's push target and a sender key whose secret the device sealed
//! to its group's nodes. [`GatewaySender`] finds the device's capability and sender key through
//! [`Credentials`], signs a [`Push`](rowboat_push_gateway::Push) carrying the sealed payload (or
//! a content-free wake for the one-byte payload [`WAKE_PAYLOAD`]) and posts it to `/v1/push`.
//!
//! - **Retries.** A transport error, a `503` or a `429` is retried with the same bytes (the same
//!   push id, so the gateway's replay memory keeps it from being delivered twice) while the
//!   push's timestamp is within [`RETRY_WINDOW_MS`], after the gateway's `Retry-After` when it
//!   is at most [`GatewayConfig::max_wait`]; past that the node's own backoff takes over with
//!   [`PushSendError::RateLimited`] or [`PushSendError::Unavailable`]. A `409` means an earlier
//!   copy was delivered and counts as success.
//! - **Renewal.** A capability that has expired by the sender's clock is never posted; a `401`
//!   or `403` (expired, revoked, a refused receipt or signature) is reported to [`Credentials`]
//!   and the push is signed again once with the newest capability the group holds, if it has
//!   changed meanwhile. A revoked or expired capability with no newer one yet is
//!   [`PushSendError::Unavailable`] after [`RENEWAL_WAIT_MS`] (the device's re-signed record is
//!   spreading); any other refusal is [`PushSendError::Rejected`].
//! - **Sealed only.** A payload that is neither the wake byte nor the sealed shape is never
//!   posted.
//! - **Nothing leaks.** No token, payload, capability or key reaches a log or an error.
//!
//! [`GatewayClient`] is the same gateway's API for the device side: register, confirm, revoke.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use rowboat_push_gateway::{
    Content, PUSH_VERSION, Platform as GatewayPlatform, Priority as GatewayPriority, Push, Receipt,
    Target, decode_receipt, open_capability,
};
use rowboat_push_send::{
    DEFAULT_BACKOFF_MS, Delivery, Platform, Priority, PushSendError, PushSender, check_delivery,
    retry_after_ms,
};
use url::{Host, Url};

pub use rowboat_push_gateway::WAKE_PAYLOAD;

/// Peleda's gateway.
pub const DEFAULT_URL: &str = "https://alerts.page";
/// Peleda's gateway's name.
pub const DEFAULT_AUDIENCE: &str = "alerts.page";
/// How long after signing a push is retried with the same bytes: four minutes, inside the
/// gateway's five-minute window.
pub const RETRY_WINDOW_MS: i64 = 4 * 60 * 1000;
/// Most bytes of a gateway answer read.
pub const MAX_ANSWER: usize = 256;
/// The wait handed to the node when the gateway refused a revoked or expired capability and the
/// group holds no newer one yet: the device's re-signed record is usually on its way.
pub const RENEWAL_WAIT_MS: u64 = 30_000;

/// The sender's and client's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayConfig {
    /// The gateway's base URL, `https://` (plain http only to loopback when
    /// [`GatewayConfig::allow_loopback_http`]), without a path.
    pub url: String,
    /// The gateway's name: the audience every signed object names.
    pub audience: String,
    /// Each request's limit.
    pub timeout: Duration,
    /// Most requests for one push, retries and one renewal included.
    pub max_attempts: u32,
    /// The longest wait between retries inside one delivery; a longer `Retry-After` is handed
    /// to the node instead.
    pub max_wait: Duration,
    /// Plain http to loopback is allowed (tests only).
    pub allow_loopback_http: bool,
}

impl Default for GatewayConfig {
    /// Peleda's gateway, 10 s per request, 4 attempts, waits up to 15 s.
    fn default() -> Self {
        Self::new(DEFAULT_URL, DEFAULT_AUDIENCE)
    }
}

impl GatewayConfig {
    /// The defaults for the gateway at `url` named `audience`.
    pub fn new(url: &str, audience: &str) -> Self {
        Self {
            url: url.to_owned(),
            audience: audience.to_owned(),
            timeout: Duration::from_secs(10),
            max_attempts: 4,
            max_wait: Duration::from_secs(15),
            allow_loopback_http: false,
        }
    }

    fn base(&self) -> Result<Url, GatewaySetupError> {
        if !rowboat_push_gateway::audience_ok(&self.audience) {
            return Err(GatewaySetupError::Audience);
        }
        let u = Url::parse(&self.url).map_err(|_| GatewaySetupError::Url)?;
        let loopback = match u.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            Some(Host::Domain(d)) => d == "localhost",
            None => false,
        };
        let scheme_ok =
            u.scheme() == "https" || (u.scheme() == "http" && self.allow_loopback_http && loopback);
        if !scheme_ok
            || u.host().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
            || !matches!(u.path(), "" | "/")
            || self.max_attempts == 0
        {
            return Err(GatewaySetupError::Url);
        }
        Ok(u)
    }

    /// Checks the settings: a usable gateway name, an `https://` base URL with a host and no
    /// path, query, fragment or user info, at least one attempt.
    pub fn check(&self) -> Result<(), GatewaySetupError> {
        self.base().map(|_| ())
    }
}

/// Why a client or sender could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GatewaySetupError {
    /// The gateway's name is not 1 to 253 bytes of `[a-z0-9.-]`.
    #[error("the gateway's name is not usable")]
    Audience,
    /// The URL is not an https base URL (or loopback http where allowed).
    #[error("the gateway URL is not usable")]
    Url,
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Client,
}

/// Why a register, confirm or revoke failed. Kinds only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GatewayError {
    /// `429`: try again after the wait.
    #[error("rate limited")]
    RateLimited {
        /// How long to wait.
        retry_after_ms: u64,
    },
    /// The gateway refused the request (`4xx` other than `429`, or `501`).
    #[error("refused with status {status}")]
    Refused {
        /// The status.
        status: u16,
    },
    /// The gateway failed or could not be reached.
    #[error("gateway unavailable")]
    Unavailable {
        /// The wait the gateway asked for, when it did.
        retry_after_ms: Option<u64>,
    },
    /// The answer was not what the API promises.
    #[error("malformed answer")]
    Malformed,
}

/// One answer of the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The status.
    pub status: u16,
    /// The body when it is a kind of `[a-z-]` (`accepted`, `revoked`, `rate-limited`), else
    /// empty.
    pub kind: String,
    /// The body, at most [`MAX_ANSWER`] bytes.
    pub body: Vec<u8>,
    /// The `Retry-After`, capped.
    pub retry_after_ms: Option<u64>,
}

/// The gateway's routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `/v1/register`.
    Register,
    /// `/v1/confirm`.
    Confirm,
    /// `/v1/push`.
    Push,
    /// `/v1/revoke`.
    Revoke,
}

impl Route {
    fn path(self) -> &'static str {
        match self {
            Route::Register => "v1/register",
            Route::Confirm => "v1/confirm",
            Route::Push => "v1/push",
            Route::Revoke => "v1/revoke",
        }
    }
}

/// The gateway's HTTP API: `POST` of signed bytes, `application/octet-stream`. Redirects are
/// never followed; each request is bounded by the configured timeout; answers are read up to
/// [`MAX_ANSWER`] bytes.
pub struct GatewayClient {
    config: GatewayConfig,
    base: Url,
    client: reqwest::Client,
}

impl std::fmt::Debug for GatewayClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayClient").finish_non_exhaustive()
    }
}

fn kind_of(body: &[u8]) -> String {
    if !body.is_empty()
        && body.len() <= 64
        && body.iter().all(|b| b.is_ascii_lowercase() || *b == b'-')
    {
        String::from_utf8_lossy(body).into_owned()
    } else {
        String::new()
    }
}

fn error_of(a: &Answer) -> GatewayError {
    match a.status {
        429 => GatewayError::RateLimited {
            retry_after_ms: a.retry_after_ms.unwrap_or(DEFAULT_BACKOFF_MS),
        },
        500..=599 if a.status != 501 => GatewayError::Unavailable {
            retry_after_ms: a.retry_after_ms,
        },
        status => GatewayError::Refused { status },
    }
}

impl GatewayClient {
    /// A client for the gateway `config` names, checked.
    pub fn new(config: GatewayConfig) -> Result<Self, GatewaySetupError> {
        let base = config.base()?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.timeout)
            .build()
            .map_err(|_| GatewaySetupError::Client)?;
        Ok(Self {
            config,
            base,
            client,
        })
    }

    /// The settings.
    pub fn config(&self) -> &GatewayConfig {
        &self.config
    }

    /// Posts `body` to `route`; a transport error or timeout is
    /// [`GatewayError::Unavailable`].
    pub async fn post(&self, route: Route, body: &[u8]) -> Result<Answer, GatewayError> {
        let url = self
            .base
            .join(route.path())
            .map_err(|_| GatewayError::Malformed)?;
        let mut resp = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(body.to_vec())
            .send()
            .await
            .map_err(|_| GatewayError::Unavailable {
                retry_after_ms: None,
            })?;
        let status = resp.status().as_u16();
        let retry = retry_after_ms(
            resp.headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
        );
        let mut out = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
                    let room = MAX_ANSWER.saturating_sub(out.len());
                    out.extend_from_slice(&c[..c.len().min(room)]);
                    if out.len() >= MAX_ANSWER {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) if status >= 300 => break,
                Err(_) => {
                    return Err(GatewayError::Unavailable {
                        retry_after_ms: None,
                    });
                }
            }
        }
        Ok(Answer {
            status,
            kind: kind_of(&out),
            body: out,
            retry_after_ms: retry,
        })
    }

    /// Posts a signed `Register`: `Ok` on `202`, when a challenge is on its way to the target.
    pub async fn register(&self, signed: &[u8]) -> Result<(), GatewayError> {
        let a = self.post(Route::Register, signed).await?;
        if a.status == 202 {
            Ok(())
        } else {
            Err(error_of(&a))
        }
    }

    /// Posts a signed `Confirm`: the receipt on `200`.
    pub async fn confirm(&self, signed: &[u8]) -> Result<Receipt, GatewayError> {
        let a = self.post(Route::Confirm, signed).await?;
        if a.status != 200 {
            return Err(error_of(&a));
        }
        decode_receipt(&a.body).map_err(|_| GatewayError::Malformed)
    }

    /// Posts a signed `Revoke`: `Ok` on `200`.
    pub async fn revoke(&self, signed: &[u8]) -> Result<(), GatewayError> {
        let a = self.post(Route::Revoke, signed).await?;
        if a.status == 200 {
            Ok(())
        } else {
            Err(error_of(&a))
        }
    }
}

/// A device's capability and the sender key it names, as the group's records hold them.
/// `Debug` hides both.
pub struct GatewayCredential {
    /// The signed capability bytes.
    pub capability: Vec<u8>,
    /// The sender key's secret half.
    pub sender: SigningKey,
}

impl std::fmt::Debug for GatewayCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayCredential").finish_non_exhaustive()
    }
}

/// What was wrong with a device's capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityProblem {
    /// Its window is over (by the sender's clock or the gateway's), or not started.
    Expired,
    /// The device withdrew it at the gateway.
    Revoked,
    /// The gateway refused its signature or receipt.
    Refused,
    /// It names another device, gateway, target or sender key than the registration.
    Mismatch,
    /// It does not open: not signed by the device it names, or malformed.
    Unreadable,
}

/// Where the sender finds each device's capability: the group's push registration records,
/// with the sender key opened by this node. Calls may run concurrently.
#[async_trait]
pub trait Credentials: Send + Sync {
    /// The newest capability and sender key the group holds for `device` that this node can
    /// open; `None` when it has none.
    async fn credential(&self, device: &[u8; 32]) -> Option<GatewayCredential>;

    /// Reports a problem with the capability [`Credentials::credential`] returned for `device`,
    /// so the node can ask the device for a fresh one. Never fails.
    async fn problem(&self, device: &[u8; 32], problem: CapabilityProblem);
}

/// Wall time and waiting, injectable for tests.
#[async_trait]
pub trait Pace: Send + Sync {
    /// Now, Unix milliseconds.
    fn now_ms(&self) -> i64;
    /// Waits `d`.
    async fn sleep(&self, d: Duration);
}

/// The system clock and tokio's timer.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemPace;

#[async_trait]
impl Pace for SystemPace {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    async fn sleep(&self, d: Duration) {
        tokio::time::sleep(d).await;
    }
}

const PLATFORMS: [Platform; 4] = [
    Platform::Apns,
    Platform::ApnsSandbox,
    Platform::Fcm,
    Platform::UnifiedPush,
];

/// The gateway sender.
pub struct GatewaySender {
    client: GatewayClient,
    credentials: Arc<dyn Credentials>,
    pace: Arc<dyn Pace>,
}

impl std::fmt::Debug for GatewaySender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewaySender").finish_non_exhaustive()
    }
}

enum Prepared {
    Ready {
        bytes: Vec<u8>,
        capability: Vec<u8>,
        at_ms: i64,
    },
    Failed(PushSendError),
}

fn problem_of(kind: &str) -> CapabilityProblem {
    match kind {
        "expired" | "not-yet-valid" | "bad-window" => CapabilityProblem::Expired,
        "revoked" => CapabilityProblem::Revoked,
        _ => CapabilityProblem::Refused,
    }
}

impl GatewaySender {
    /// A sender to the gateway `config` names, finding capabilities through `credentials`.
    pub fn new(
        config: GatewayConfig,
        credentials: Arc<dyn Credentials>,
    ) -> Result<Self, GatewaySetupError> {
        Self::with_pace(config, credentials, Arc::new(SystemPace))
    }

    /// As [`GatewaySender::new`] with an injected clock and timer.
    pub fn with_pace(
        config: GatewayConfig,
        credentials: Arc<dyn Credentials>,
        pace: Arc<dyn Pace>,
    ) -> Result<Self, GatewaySetupError> {
        Ok(Self {
            client: GatewayClient::new(config)?,
            credentials,
            pace,
        })
    }

    async fn prepare(
        &self,
        d: &Delivery<'_>,
        platform: GatewayPlatform,
        credential: GatewayCredential,
    ) -> Prepared {
        let node = d.device.node;
        let Ok(cap) = open_capability(&credential.capability) else {
            self.credentials
                .problem(&node, CapabilityProblem::Unreadable)
                .await;
            return Prepared::Failed(PushSendError::Rejected);
        };
        let target = Target {
            platform,
            token: d.device.token.to_owned(),
            topic: d.device.topic.map(str::to_owned),
        };
        if cap.device != node
            || cap.audience != self.client.config.audience
            || cap.target != target
            || cap.sender != credential.sender.verifying_key().to_bytes()
        {
            self.credentials
                .problem(&node, CapabilityProblem::Mismatch)
                .await;
            return Prepared::Failed(PushSendError::Rejected);
        }
        if d.payload != WAKE_PAYLOAD && !rowboat_push_gateway::sealed_shape_ok(d.payload) {
            return Prepared::Failed(PushSendError::Rejected);
        }
        let now = self.pace.now_ms();
        if now >= cap.expires_ms {
            self.credentials
                .problem(&node, CapabilityProblem::Expired)
                .await;
            return Prepared::Failed(PushSendError::Rejected);
        }
        let mut id = [0u8; 16];
        if getrandom::fill(&mut id).is_err() {
            return Prepared::Failed(PushSendError::Unavailable {
                retry_after_ms: None,
            });
        }
        let content = if d.payload == WAKE_PAYLOAD {
            Content::Wake
        } else {
            Content::Sealed(d.payload.to_vec())
        };
        let push = Push {
            v: PUSH_VERSION,
            capability: credential.capability.clone(),
            id,
            at_ms: now,
            content,
            priority: match d.priority {
                Priority::High => GatewayPriority::High,
                Priority::Normal => GatewayPriority::Normal,
            },
            ttl_secs: d.ttl_secs,
            collapse_id: d.collapse_id.map(str::to_owned),
        };
        Prepared::Ready {
            bytes: push.sign(&credential.sender),
            capability: credential.capability,
            at_ms: now,
        }
    }

    async fn fresh(
        &self,
        d: &Delivery<'_>,
        platform: GatewayPlatform,
        unlike: Option<&[u8]>,
    ) -> (Prepared, Option<Vec<u8>>) {
        match self.credentials.credential(&d.device.node).await {
            Some(c) if unlike == Some(c.capability.as_slice()) => {
                (Prepared::Failed(PushSendError::Rejected), None)
            }
            Some(c) => {
                let held = c.capability.clone();
                (self.prepare(d, platform, c).await, Some(held))
            }
            None => (Prepared::Failed(PushSendError::Unsupported), None),
        }
    }

    fn may_wait(&self, at_ms: i64, wait_ms: u64, attempt: u32) -> bool {
        let elapsed = self.pace.now_ms().saturating_sub(at_ms);
        attempt < self.client.config.max_attempts
            && wait_ms <= self.client.config.max_wait.as_millis() as u64
            && elapsed.saturating_add(wait_ms as i64) < RETRY_WINDOW_MS
    }
}

#[async_trait]
impl PushSender for GatewaySender {
    fn platforms(&self) -> &[Platform] {
        &PLATFORMS
    }

    async fn deliver(&self, d: &Delivery<'_>) -> Result<(), PushSendError> {
        check_delivery(d)?;
        let Some(platform) = GatewayPlatform::from_rowboat(d.device.platform) else {
            return Err(PushSendError::Unsupported);
        };
        let node = d.device.node;
        let first = match self.fresh(d, platform, None).await {
            (Prepared::Failed(PushSendError::Rejected), Some(held)) => {
                self.fresh(d, platform, Some(&held)).await.0
            }
            (p, _) => p,
        };
        let (mut bytes, mut capability, mut at_ms) = match first {
            Prepared::Ready {
                bytes,
                capability,
                at_ms,
            } => (bytes, capability, at_ms),
            Prepared::Failed(e) => return Err(e),
        };
        let mut renewed = false;
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let answer = self.client.post(Route::Push, &bytes).await;
            let err = match answer {
                Err(_) => PushSendError::Unavailable {
                    retry_after_ms: None,
                },
                Ok(a) => match a.status {
                    202 | 409 => return Ok(()),
                    410 => return Err(PushSendError::Unregistered),
                    413 => return Err(PushSendError::TooLarge),
                    501 => return Err(PushSendError::Unsupported),
                    429 => PushSendError::RateLimited {
                        retry_after_ms: a.retry_after_ms.unwrap_or(DEFAULT_BACKOFF_MS),
                    },
                    401 | 403 => {
                        let problem = problem_of(&a.kind);
                        self.credentials.problem(&node, problem).await;
                        let stale = if matches!(
                            problem,
                            CapabilityProblem::Revoked | CapabilityProblem::Expired
                        ) {
                            PushSendError::Unavailable {
                                retry_after_ms: Some(RENEWAL_WAIT_MS),
                            }
                        } else {
                            PushSendError::Rejected
                        };
                        if renewed {
                            return Err(PushSendError::Rejected);
                        }
                        if attempt >= self.client.config.max_attempts {
                            return Err(stale);
                        }
                        renewed = true;
                        let Some(c) = self.credentials.credential(&node).await else {
                            return Err(PushSendError::Rejected);
                        };
                        if c.capability == capability {
                            return Err(stale);
                        }
                        match self.prepare(d, platform, c).await {
                            Prepared::Ready {
                                bytes: b,
                                capability: c,
                                at_ms: t,
                            } => {
                                bytes = b;
                                capability = c;
                                at_ms = t;
                                continue;
                            }
                            Prepared::Failed(e) => return Err(e),
                        }
                    }
                    500..=599 => PushSendError::Unavailable {
                        retry_after_ms: a.retry_after_ms,
                    },
                    _ => return Err(PushSendError::Rejected),
                },
            };
            let wait = match err {
                PushSendError::RateLimited { retry_after_ms } => retry_after_ms,
                PushSendError::Unavailable { retry_after_ms } => {
                    retry_after_ms.unwrap_or(250u64 << attempt.min(6))
                }
                _ => return Err(err),
            };
            if !self.may_wait(at_ms, wait, attempt) {
                return Err(err);
            }
            self.pace.sleep(Duration::from_millis(wait)).await;
        }
    }
}

#[cfg(test)]
mod tests;
