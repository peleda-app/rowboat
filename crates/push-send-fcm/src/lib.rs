//! Push delivery through Firebase Cloud Messaging HTTP v1. The sender holds a service account:
//! it signs an RS256 assertion (`iss` the account's address, `scope` FCM, `aud` the token
//! endpoint), trades it at the token endpoint for an access token, caches that token until a
//! minute before it expires, and forgets it when FCM refuses it.
//!
//! Each push is a data-only message (`data.p`, the sealed payload in base64) to
//! `POST /v1/projects/<project>/messages:send`, so the app decrypts and shows it itself; nothing
//! readable goes through Google.
//!
//! The configuration names the service account file; it is read when the sender is built.

use std::path::PathBuf;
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
use tokio::sync::Mutex;
use url::Url;

/// The FCM endpoint.
pub const FCM: &str = "https://fcm.googleapis.com";
/// The OAuth scope of sending.
pub const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
const MAX_BODY: usize = 64 * 1024;
const MAX_SERVICE_ACCOUNT: u64 = 64 * 1024;

/// Where the sender finds its service account and where it sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FcmConfig {
    /// The service account's JSON key file.
    pub service_account_path: PathBuf,
    /// The Firebase project; the service account's `project_id` when `None`.
    pub project_id: Option<String>,
    /// The FCM endpoint; [`FCM`] by default.
    pub endpoint: String,
    /// The token endpoint; the service account's `token_uri` when `None`.
    pub token_endpoint: Option<String>,
    /// Each request's limit.
    pub timeout: Duration,
}

impl FcmConfig {
    /// A configuration with the defaults and a 10 second timeout.
    pub fn new(service_account_path: impl Into<PathBuf>) -> Self {
        Self {
            service_account_path: service_account_path.into(),
            project_id: None,
            endpoint: FCM.to_owned(),
            token_endpoint: None,
            timeout: Duration::from_secs(10),
        }
    }
}

/// Why the sender could not be built. Never carries key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FcmSetupError {
    /// The service account file could not be read or is too large.
    #[error("the service account file could not be read")]
    File,
    /// The file is not a service account key with an RSA private key.
    #[error("the service account file is not usable")]
    ServiceAccount,
    /// The project or an endpoint breaks its rule (https, or http to a loopback address for
    /// tests).
    #[error("invalid FCM configuration")]
    Config,
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Client,
}

#[derive(Deserialize)]
struct ServiceAccount {
    #[serde(rename = "type")]
    kind: String,
    project_id: Option<String>,
    private_key_id: Option<String>,
    private_key: String,
    client_email: String,
    token_uri: String,
}

struct Access {
    token: String,
    until: u64,
}

/// The FCM sender.
pub struct FcmSender {
    key: EncodingKey,
    key_id: Option<String>,
    email: String,
    token_endpoint: String,
    send_url: String,
    client: reqwest::Client,
    access: Mutex<Option<Access>>,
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
        && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
}

fn project_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Serialize)]
struct Assertion<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
struct TokenAnswer {
    access_token: String,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct FcmErrorBody {
    error: FcmError,
}

#[derive(Deserialize)]
struct FcmError {
    status: Option<String>,
    #[serde(default)]
    details: Vec<FcmDetail>,
}

#[derive(Deserialize)]
struct FcmDetail {
    #[serde(rename = "errorCode")]
    error_code: Option<String>,
}

async fn capped_body(response: reqwest::Response) -> Option<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|n| n > MAX_BODY as u64)
    {
        return None;
    }
    let bytes = response.bytes().await.ok()?;
    (bytes.len() <= MAX_BODY).then(|| bytes.to_vec())
}

impl FcmSender {
    /// Reads the service account file named by `config` and builds the sender.
    pub fn from_config(config: FcmConfig) -> Result<Self, FcmSetupError> {
        let meta =
            std::fs::metadata(&config.service_account_path).map_err(|_| FcmSetupError::File)?;
        if meta.len() > MAX_SERVICE_ACCOUNT {
            return Err(FcmSetupError::File);
        }
        let json = std::fs::read(&config.service_account_path).map_err(|_| FcmSetupError::File)?;
        Self::with_service_account(config, &json)
    }

    /// Builds the sender from the service account's JSON.
    pub fn with_service_account(config: FcmConfig, json: &[u8]) -> Result<Self, FcmSetupError> {
        let account: ServiceAccount =
            serde_json::from_slice(json).map_err(|_| FcmSetupError::ServiceAccount)?;
        if account.kind != "service_account" || account.client_email.is_empty() {
            return Err(FcmSetupError::ServiceAccount);
        }
        let key = EncodingKey::from_rsa_pem(account.private_key.as_bytes())
            .map_err(|_| FcmSetupError::ServiceAccount)?;
        let project = config
            .project_id
            .clone()
            .or(account.project_id.clone())
            .ok_or(FcmSetupError::Config)?;
        let token_endpoint = config
            .token_endpoint
            .clone()
            .unwrap_or(account.token_uri.clone());
        if !project_ok(&project) || !endpoint_ok(&config.endpoint) || !endpoint_ok(&token_endpoint)
        {
            return Err(FcmSetupError::Config);
        }
        let client = reqwest::Client::builder()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rowboat/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| FcmSetupError::Client)?;
        let sender = Self {
            key,
            key_id: account.private_key_id.clone(),
            email: account.client_email.clone(),
            token_endpoint,
            send_url: format!(
                "{}/v1/projects/{project}/messages:send",
                config.endpoint.trim_end_matches('/')
            ),
            client,
            access: Mutex::new(None),
        };
        sender
            .assertion(now_secs())
            .map_err(|_| FcmSetupError::ServiceAccount)?;
        Ok(sender)
    }

    fn assertion(&self, now: u64) -> Result<String, PushSendError> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = self.key_id.clone();
        jsonwebtoken::encode(
            &header,
            &Assertion {
                iss: &self.email,
                scope: SCOPE,
                aud: &self.token_endpoint,
                iat: now,
                exp: now + 3600,
            },
            &self.key,
        )
        .map_err(|_| PushSendError::Auth)
    }

    async fn access_token(&self) -> Result<String, PushSendError> {
        let now = now_secs();
        let mut held = self.access.lock().await;
        if let Some(a) = held.as_ref()
            && now < a.until
        {
            return Ok(a.token.clone());
        }
        let assertion = self.assertion(now)?;
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
            .append_pair("assertion", &assertion)
            .finish();
        let response = self
            .client
            .post(&self.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form)
            .send()
            .await
            .map_err(|_| PushSendError::Unavailable {
                retry_after_ms: None,
            })?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(if status >= 500 || status == 429 {
                PushSendError::Unavailable {
                    retry_after_ms: retry_after_ms(
                        response
                            .headers()
                            .get("retry-after")
                            .and_then(|v| v.to_str().ok()),
                    ),
                }
            } else {
                PushSendError::Auth
            });
        }
        let body = capped_body(response).await.ok_or(PushSendError::Auth)?;
        let answer: TokenAnswer = serde_json::from_slice(&body).map_err(|_| PushSendError::Auth)?;
        if answer.access_token.is_empty()
            || !answer
                .access_token
                .bytes()
                .all(|b| (0x21..0x7f).contains(&b))
        {
            return Err(PushSendError::Auth);
        }
        let lifetime = answer.expires_in.unwrap_or(3600).clamp(60, 3600);
        *held = Some(Access {
            token: answer.access_token.clone(),
            until: now + lifetime - 60.min(lifetime / 2),
        });
        Ok(answer.access_token)
    }

    async fn forget_token(&self) {
        *self.access.lock().await = None;
    }
}

fn message(delivery: &Delivery<'_>) -> String {
    let mut android = serde_json::json!({
        "priority": match delivery.priority {
            Priority::High => "HIGH",
            Priority::Normal => "NORMAL",
        },
        "ttl": format!("{}s", delivery.ttl_secs),
    });
    if let Some(c) = delivery.collapse_id {
        android["collapse_key"] = serde_json::Value::from(c);
    }
    serde_json::json!({
        "message": {
            "token": delivery.device.token,
            "data": {"p": STANDARD.encode(delivery.payload)},
            "android": android,
        }
    })
    .to_string()
}

fn classify(status: u16, body: Option<&[u8]>, retry: Option<u64>) -> PushSendError {
    let parsed = body.and_then(|b| serde_json::from_slice::<FcmErrorBody>(b).ok());
    let code = parsed
        .as_ref()
        .and_then(|p| p.error.details.iter().find_map(|d| d.error_code.clone()));
    let state = parsed.as_ref().and_then(|p| p.error.status.clone());
    match (status, code.as_deref(), state.as_deref()) {
        (_, Some("UNREGISTERED"), _) | (404, _, _) => PushSendError::Unregistered,
        (401 | 403, _, _) | (_, Some("SENDER_ID_MISMATCH" | "THIRD_PARTY_AUTH_ERROR"), _) => {
            PushSendError::Auth
        }
        (413, _, _) => PushSendError::TooLarge,
        (429, _, _) | (_, Some("QUOTA_EXCEEDED"), _) => PushSendError::RateLimited {
            retry_after_ms: retry.unwrap_or(DEFAULT_BACKOFF_MS),
        },
        (500..=599, _, _) | (_, Some("UNAVAILABLE" | "INTERNAL"), _) => {
            PushSendError::Unavailable {
                retry_after_ms: retry,
            }
        }
        _ => PushSendError::Rejected,
    }
}

/// Reads a service answer the way the sender does, for the fuzz target: an error body under
/// any status, and a token endpoint answer. Never panics.
#[doc(hidden)]
pub fn fuzz_answers(status: u16, body: &[u8]) -> PushSendError {
    let _ = serde_json::from_slice::<TokenAnswer>(body);
    classify(status, Some(body), None)
}

const PLATFORMS: [Platform; 1] = [Platform::Fcm];

#[async_trait]
impl PushSender for FcmSender {
    fn platforms(&self) -> &[Platform] {
        &PLATFORMS
    }

    async fn deliver(&self, delivery: &Delivery<'_>) -> Result<(), PushSendError> {
        check_delivery(delivery)?;
        if delivery.device.platform != Platform::Fcm {
            return Err(PushSendError::Unsupported);
        }
        let token = delivery.device.token;
        if token.is_empty()
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
        {
            return Err(PushSendError::Rejected);
        }
        let access = self.access_token().await?;
        let response = self
            .client
            .post(&self.send_url)
            .bearer_auth(access)
            .header("content-type", "application/json")
            .body(message(delivery))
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
        let body = capped_body(response).await;
        let err = classify(status, body.as_deref(), retry);
        if err == PushSendError::Auth {
            self.forget_token().await;
        }
        Err(err)
    }
}

#[cfg(test)]
mod tests;
