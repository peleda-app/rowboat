//! Push delivery through the Apple Push Notification service with token-based authentication:
//! an ES256 JSON Web Token signed with the team's `.p8` key (header `kid`, claims `iss` and
//! `iat`), cached for 50 minutes and renewed early when APNs calls it expired. Requests go to
//! `POST /3/device/<token>` over HTTP/2.
//!
//! The visible alert is a fixed text ("New mail") with `mutable-content`, so the app's
//! notification service extension replaces it with what it decrypts from `p` (the sealed payload
//! in base64); if the extension cannot run, the lock screen shows nothing of the message. Silent
//! updates are `content-available` background pushes.
//!
//! The configuration names the key file; the key is read when the sender is built.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rowboat_push_send::{
    DEFAULT_BACKOFF_MS, Delivery, Platform, Priority, PushSendError, PushSender, check_delivery,
    retry_after_ms,
};
use serde::{Deserialize, Serialize};
use url::Url;

/// The production endpoint.
pub const PRODUCTION: &str = "https://api.push.apple.com";
/// The development endpoint.
pub const SANDBOX: &str = "https://api.sandbox.push.apple.com";
/// How long a provider token is used before a new one is signed (APNs accepts 20 to 60 minutes).
pub const TOKEN_LIFETIME_SECS: u64 = 50 * 60;
const MAX_ERROR_BODY: usize = 16 * 1024;

/// Where the sender finds its key and whom it speaks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsConfig {
    /// The `.p8` key file (PKCS#8 PEM, P-256) from the developer account.
    pub key_path: PathBuf,
    /// The key's id, 10 characters.
    pub key_id: String,
    /// The team id, 10 characters.
    pub team_id: String,
    /// The production endpoint; [`PRODUCTION`] by default.
    pub production: String,
    /// The development endpoint; [`SANDBOX`] by default.
    pub sandbox: String,
    /// Each request's limit.
    pub timeout: Duration,
    /// The topics (bundle ids) the operator pushes to; a registration naming any other is
    /// refused, so the team-wide key never pushes to another app of the team.
    pub topics: Vec<String>,
}

/// The Peleda app's bundle id, the only topic by default.
pub const DEFAULT_TOPIC: &str = "app.peleda.mobile";

impl ApnsConfig {
    /// A configuration with the default endpoints, a 10 second timeout and [`DEFAULT_TOPIC`].
    pub fn new(key_path: impl Into<PathBuf>, key_id: &str, team_id: &str) -> Self {
        Self {
            key_path: key_path.into(),
            key_id: key_id.to_owned(),
            team_id: team_id.to_owned(),
            production: PRODUCTION.to_owned(),
            sandbox: SANDBOX.to_owned(),
            timeout: Duration::from_secs(10),
            topics: vec![DEFAULT_TOPIC.to_owned()],
        }
    }
}

/// Why the sender could not be built. Never carries key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApnsSetupError {
    /// The key file could not be read.
    #[error("the APNs key file could not be read")]
    KeyFile,
    /// The key file holds no usable P-256 key.
    #[error("the APNs key is not a P-256 PKCS#8 key")]
    Key,
    /// The key id, team id or an endpoint breaks its rule (endpoints use https, or http to a
    /// loopback address for tests).
    #[error("invalid APNs configuration")]
    Config,
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Client,
}

struct Token {
    jwt: String,
    issued: u64,
}

/// The APNs sender.
pub struct ApnsSender {
    config: ApnsConfig,
    key: EncodingKey,
    client: reqwest::Client,
    token: Mutex<Option<Token>>,
}

fn endpoint_ok(s: &str) -> bool {
    let Ok(url) = Url::parse(s) else {
        return false;
    };
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
}

fn id_ok(s: &str) -> bool {
    s.len() == 10 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    iat: u64,
}

#[derive(Deserialize)]
struct ErrorBody {
    reason: Option<String>,
}

impl ApnsSender {
    /// Reads the key file named by `config` and builds the sender.
    pub fn from_config(config: ApnsConfig) -> Result<Self, ApnsSetupError> {
        let pem = std::fs::read(&config.key_path).map_err(|_| ApnsSetupError::KeyFile)?;
        Self::with_key(config, &pem)
    }

    /// Builds the sender with the key given as PKCS#8 PEM (what the `.p8` file holds).
    pub fn with_key(config: ApnsConfig, pem: &[u8]) -> Result<Self, ApnsSetupError> {
        if !id_ok(&config.key_id)
            || !id_ok(&config.team_id)
            || !endpoint_ok(&config.production)
            || !endpoint_ok(&config.sandbox)
            || config.topics.is_empty()
        {
            return Err(ApnsSetupError::Config);
        }
        let key = EncodingKey::from_ec_pem(pem).map_err(|_| ApnsSetupError::Key)?;
        let probe = Header::new(Algorithm::ES256);
        jsonwebtoken::encode(&probe, &Claims { iss: "x", iat: 0 }, &key)
            .map_err(|_| ApnsSetupError::Key)?;
        let client = reqwest::Client::builder()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rowboat/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| ApnsSetupError::Client)?;
        Ok(Self {
            config,
            key,
            client,
            token: Mutex::new(None),
        })
    }

    fn jwt(&self) -> Result<String, PushSendError> {
        let now = now_secs();
        let mut held = self.token.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = held.as_ref()
            && now >= t.issued
            && now - t.issued < TOKEN_LIFETIME_SECS
        {
            return Ok(t.jwt.clone());
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.config.key_id.clone());
        let jwt = jsonwebtoken::encode(
            &header,
            &Claims {
                iss: &self.config.team_id,
                iat: now,
            },
            &self.key,
        )
        .map_err(|_| PushSendError::Auth)?;
        *held = Some(Token {
            jwt: jwt.clone(),
            issued: now,
        });
        Ok(jwt)
    }

    fn forget_token(&self) {
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

fn body(delivery: &Delivery<'_>) -> String {
    let p = STANDARD.encode(delivery.payload);
    let doc = match delivery.priority {
        Priority::High => serde_json::json!({
            "aps": {
                "alert": {"title": "Peleda", "body": "New mail"},
                "mutable-content": 1,
                "sound": "default"
            },
            "p": p
        }),
        Priority::Normal => serde_json::json!({
            "aps": {"content-available": 1},
            "p": p
        }),
    };
    doc.to_string()
}

/// Reads an APNs error answer the way the sender does, for the fuzz target. Never panics.
#[doc(hidden)]
pub fn fuzz_answers(status: u16, body: &[u8]) -> PushSendError {
    let reason = if body.len() <= MAX_ERROR_BODY {
        serde_json::from_slice::<ErrorBody>(body)
            .ok()
            .and_then(|b| b.reason)
    } else {
        None
    };
    classify(status, reason.as_deref(), None, || {})
}

const PLATFORMS: [Platform; 2] = [Platform::Apns, Platform::ApnsSandbox];

#[async_trait]
impl PushSender for ApnsSender {
    fn platforms(&self) -> &[Platform] {
        &PLATFORMS
    }

    async fn deliver(&self, delivery: &Delivery<'_>) -> Result<(), PushSendError> {
        check_delivery(delivery)?;
        let base = match delivery.device.platform {
            Platform::Apns => &self.config.production,
            Platform::ApnsSandbox => &self.config.sandbox,
            _ => return Err(PushSendError::Unsupported),
        };
        let token = delivery.device.token;
        let topic = delivery.device.topic.ok_or(PushSendError::Rejected)?;
        if !self.config.topics.iter().any(|t| t == topic) {
            return Err(PushSendError::Rejected);
        }
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PushSendError::Rejected);
        }
        let url = format!("{}/3/device/{token}", base.trim_end_matches('/'));
        let (push_type, priority) = match delivery.priority {
            Priority::High => ("alert", "10"),
            Priority::Normal => ("background", "5"),
        };
        let expiration = now_secs().saturating_add(u64::from(delivery.ttl_secs));
        let mut request = self
            .client
            .post(url)
            .bearer_auth(self.jwt()?)
            .header("apns-topic", topic)
            .header("apns-push-type", push_type)
            .header("apns-priority", priority)
            .header("apns-expiration", expiration.to_string())
            .header("content-type", "application/json")
            .body(body(delivery));
        if let Some(c) = delivery.collapse_id {
            request = request.header("apns-collapse-id", c);
        }
        let response = request
            .send()
            .await
            .map_err(|_| PushSendError::Unavailable {
                retry_after_ms: None,
            })?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(());
        }
        let retry = retry_after_ms(
            response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
        );
        let bytes = response.bytes().await.unwrap_or_default();
        let reason = if bytes.len() <= MAX_ERROR_BODY {
            serde_json::from_slice::<ErrorBody>(&bytes)
                .ok()
                .and_then(|b| b.reason)
        } else {
            None
        };
        Err(classify(status, reason.as_deref(), retry, || {
            self.forget_token()
        }))
    }
}

fn classify(
    status: u16,
    reason: Option<&str>,
    retry: Option<u64>,
    forget_token: impl FnOnce(),
) -> PushSendError {
    match (status, reason) {
        (410, _) | (400, Some("BadDeviceToken")) => PushSendError::Unregistered,
        (403, _) => {
            forget_token();
            PushSendError::Auth
        }
        (413, _) | (400, Some("PayloadTooLarge")) => PushSendError::TooLarge,
        (429, _) => PushSendError::RateLimited {
            retry_after_ms: retry.unwrap_or(DEFAULT_BACKOFF_MS),
        },
        (500..=599, _) => PushSendError::Unavailable {
            retry_after_ms: retry,
        },
        _ => PushSendError::Rejected,
    }
}

#[cfg(test)]
mod tests;
