//! One HTTP call to the portal: no redirects, a timeout, answers read up to [`MAX_ANSWER`] bytes.

use std::time::Duration;

use url::Url;

/// Most bytes of an answer body the source reads.
pub const MAX_ANSWER: usize = 64 * 1024;
/// Most seconds a `Retry-After` is taken for.
pub const MAX_RETRY_AFTER_SECS: u64 = 86_400;

/// A status and body the portal answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub retry_after: Option<u64>,
    pub body: Vec<u8>,
}

/// Why a call has no reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallError {
    /// Refused, broken or timed out.
    Unreachable,
    /// A body over [`MAX_ANSWER`].
    TooLarge,
}

/// Whether `s` may be the portal's endpoint: an `https` origin, or `http` on loopback, without
/// user, password, path, query or fragment.
pub fn endpoint_ok(s: &str) -> bool {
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
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
}

/// The seconds of a numeric `Retry-After`, capped at [`MAX_RETRY_AFTER_SECS`].
pub fn retry_after(value: Option<&str>) -> Option<u64> {
    let secs: u64 = value?.trim().parse().ok()?;
    Some(secs.min(MAX_RETRY_AFTER_SECS))
}

#[derive(Clone)]
pub struct Http {
    client: reqwest::Client,
    base: String,
    pub origin: String,
}

impl Http {
    pub fn new(endpoint: &str, timeout: Duration) -> Option<Self> {
        if !endpoint_ok(endpoint) {
            return None;
        }
        let url = Url::parse(endpoint).ok()?;
        let mut builder = reqwest::Client::builder();
        if url.scheme() == "http" {
            builder = builder.no_proxy();
        }
        let client = builder
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rowboat/", env!("CARGO_PKG_VERSION")))
            .build()
            .ok()?;
        let origin = url.origin().ascii_serialization();
        Some(Self {
            client,
            base: origin.clone(),
            origin,
        })
    }

    pub async fn call(
        &self,
        post: bool,
        path: &str,
        headers: &[(&'static str, String)],
        body: Option<Vec<u8>>,
    ) -> Result<Reply, CallError> {
        let url = format!("{}{}", self.base, path);
        let mut request = if post {
            self.client.post(url)
        } else {
            self.client.get(url)
        }
        .header("accept", "application/json");
        for (name, value) in headers {
            let Ok(mut v) = reqwest::header::HeaderValue::from_str(value) else {
                return Err(CallError::Unreachable);
            };
            if name.eq_ignore_ascii_case("cookie") {
                v.set_sensitive(true);
            }
            request = request.header(*name, v);
        }
        if post {
            request = request
                .header("origin", self.origin.as_str())
                .header("content-type", "application/json")
                .body(body.unwrap_or_default());
        }
        let mut response = request.send().await.map_err(|_| CallError::Unreachable)?;
        let status = response.status().as_u16();
        let retry = retry_after(
            response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
        );
        if response
            .content_length()
            .is_some_and(|n| n > MAX_ANSWER as u64)
        {
            return Err(CallError::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| CallError::Unreachable)? {
            if body.len() + chunk.len() > MAX_ANSWER {
                return Err(CallError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply {
            status,
            retry_after: retry,
            body,
        })
    }
}
