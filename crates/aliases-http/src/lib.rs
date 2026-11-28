//! The HTTP plumbing every alias provider shares: one client per connector that never follows
//! redirects and bounds every request by a timeout, endpoints that are HTTPS (plain HTTP only on
//! loopback), answers read up to [`MAX_BODY`] bytes, and the statuses every service means the
//! same way (401, 429 with `Retry-After`, 5xx) turned into [`Failure`]s. Holds no state beyond
//! one call and knows no service.

use std::time::Duration;

use reqwest::header::HeaderValue;
use url::Url;

/// Most bytes of an answer body.
pub const MAX_BODY: usize = 1 << 20;
/// Most seconds a `Retry-After` is taken for.
pub const MAX_RETRY_AFTER_SECS: u64 = 86_400;
/// Most bytes of a request path with its query.
pub const MAX_PATH: usize = 2048;

/// The method of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

/// A header value. A sensitive one (a credential) is marked so for the HTTP stack and is never
/// shown by `Debug`.
#[derive(Clone)]
pub struct Header(HeaderValue);

impl Header {
    /// A value carrying a secret; `None` unless it is visible ASCII and spaces.
    pub fn sensitive(value: &[u8]) -> Option<Self> {
        if value.is_empty() || !value.iter().all(|b| *b == b' ' || b.is_ascii_graphic()) {
            return None;
        }
        let mut v = HeaderValue::from_bytes(value).ok()?;
        v.set_sensitive(true);
        Some(Self(v))
    }

    /// A plain value; `None` unless it is visible ASCII and spaces.
    pub fn plain(value: &'static str) -> Option<Self> {
        if value.is_empty() || !value.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
            return None;
        }
        HeaderValue::from_str(value).ok().map(Self)
    }
}

impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Header(..)")
    }
}

/// Why the connector could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setup {
    /// The endpoint is not HTTPS (or HTTP on loopback), carries credentials, a query or a
    /// fragment, or is not a URL.
    Endpoint,
    /// The HTTP stack refused to build a client.
    Client,
}

/// Why a call failed before its status could be read by the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// No answer: connection refused or broken, timeout, a body that broke off.
    Unreachable,
    /// Status 401.
    Unauthorized,
    /// Status 429, with the seconds of a numeric `Retry-After` (capped at
    /// [`MAX_RETRY_AFTER_SECS`]).
    Throttled(Option<u64>),
    /// A 5xx status.
    ServerError,
    /// A body over [`MAX_BODY`], announced or read.
    TooLarge,
    /// The path is not a path (`/` first, at most [`MAX_PATH`] bytes, visible ASCII).
    BadPath,
}

/// An answer with a status the provider reads itself (not 401, 429 or 5xx).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The status.
    pub status: u16,
    /// Whether the answer carried a numeric `Retry-After`.
    pub retry_after: Option<u64>,
    /// The body, at most [`MAX_BODY`] bytes.
    pub body: Vec<u8>,
}

/// Whether `s` may be a service endpoint: an `https` URL, or `http` on a loopback address or
/// `localhost`, without user, password, query or fragment.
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
        && url.query().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
}

/// The seconds of a numeric `Retry-After`, capped at [`MAX_RETRY_AFTER_SECS`]; `None` for a
/// date or anything else.
pub fn retry_after(value: Option<&str>) -> Option<u64> {
    let secs: u64 = value?.trim().parse().ok()?;
    Some(secs.min(MAX_RETRY_AFTER_SECS))
}

/// One service endpoint and the client that calls it. Cheap to clone; clones share the client.
#[derive(Clone)]
pub struct Http {
    client: reqwest::Client,
    base: String,
}

impl Http {
    /// A client for `endpoint` (see [`endpoint_ok`]) whose every request ends after `timeout`,
    /// following no redirect. A plain HTTP (loopback) endpoint never goes through a system
    /// proxy, so its credentials never leave the host in clear text.
    pub fn new(endpoint: &str, timeout: Duration) -> Result<Self, Setup> {
        if !endpoint_ok(endpoint) {
            return Err(Setup::Endpoint);
        }
        let mut builder = reqwest::Client::builder();
        if Url::parse(endpoint).is_ok_and(|u| u.scheme() == "http") {
            builder = builder.no_proxy();
        }
        let client = builder
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rowboat/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| Setup::Client)?;
        Ok(Self {
            client,
            base: endpoint.trim_end_matches('/').to_owned(),
        })
    }

    /// Calls `path` (with its query, already encoded) under the endpoint with `headers` and a
    /// JSON `body`, and reads the answer up to [`MAX_BODY`] bytes. 401, 429 and 5xx are
    /// [`Failure`]s; every other status is the provider's to read.
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        headers: &[(&'static str, &Header)],
        body: Option<String>,
    ) -> Result<Answer, Failure> {
        if !path.starts_with('/')
            || path.starts_with("//")
            || path.len() > MAX_PATH
            || !path.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Failure::BadPath);
        }
        let url = format!("{}{}", self.base, path);
        let method = match method {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Patch => reqwest::Method::PATCH,
            Method::Delete => reqwest::Method::DELETE,
        };
        let mut request = self
            .client
            .request(method, url)
            .header("accept", "application/json");
        for (name, value) in headers {
            request = request.header(*name, value.0.clone());
        }
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body);
        }
        let mut response = request.send().await.map_err(|_| Failure::Unreachable)?;
        let status = response.status().as_u16();
        let retry = retry_after(
            response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
        );
        match status {
            401 => return Err(Failure::Unauthorized),
            429 => return Err(Failure::Throttled(retry)),
            500..=599 => return Err(Failure::ServerError),
            _ => {}
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_BODY as u64)
        {
            return Err(Failure::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Unreachable)? {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(Failure::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Answer {
            status,
            retry_after: retry,
            body,
        })
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD HH:MM:SS` (or with `T`, any fraction or zone after it ignored, read as UTC) in
/// Unix milliseconds; `None` for anything else.
pub fn timestamp(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || !matches!(b[10], b' ' | b'T') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = s.get(r)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    if b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || se > 60
    {
        return None;
    }
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    Some(secs * 1000)
}

#[cfg(test)]
mod tests;
