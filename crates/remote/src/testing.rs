//! The conformance suite of [`RemoteFetcher`] and a recording fake for callers' tests.
//!
//! [`run`] checks what needs no network: every hostile destination and every out-of-range limit
//! is refused before anything is sent. Implementations that dial add their own tests for the
//! address actually connected to, redirects, size and time limits and the headers sent, against
//! a loopback server.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use bytes::Bytes;

use crate::{FetchRequest, MAX_FETCH_BYTES, MAX_FETCH_MS, RemoteError, RemoteFetcher};

/// Destinations no fetcher may request: loopback, private, link-local, metadata, CGNAT,
/// IPv4-mapped, NAT64, local-use NAT64, 6to4 and Teredo forms of them, local names,
/// credentials, other schemes, malformed and overlong URLs.
pub const HOSTILE_URLS: &[&str] = &[
    "http://localhost/a.png",
    "http://LOCALHOST/a.png",
    "http://printer.local/a.png",
    "http://router.home.arpa/a.png",
    "http://db.internal/a.png",
    "http://app.localhost/a.png",
    "http://127.0.0.1/a.png",
    "http://127.1/a.png",
    "http://2130706433/a.png",
    "http://0x7f000001/a.png",
    "http://0.0.0.0/a.png",
    "http://10.0.0.1/a.png",
    "http://172.16.5.4/a.png",
    "http://192.168.0.1/a.png",
    "http://169.254.169.254/latest/meta-data/",
    "http://100.64.0.1/a.png",
    "http://[::1]/a.png",
    "http://[::ffff:127.0.0.1]/a.png",
    "http://[64:ff9b::a9fe:a9fe]/a.png",
    "http://[64:ff9b:1::a00:1]/a.png",
    "http://[2002:a9fe:a9fe::1]/a.png",
    "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/a.png",
    "http://[fe80::1]/a.png",
    "http://[fd00::1]/a.png",
    "https://user:secret@images.example.com/a.png",
    "https://@images.example.com/a.png",
    "ftp://images.example.com/a.png",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "data:image/png;base64,AAAA",
    "//images.example.com/a.png",
    "https://",
    "https:///a.png",
    "https://images example.com/a.png",
];

/// Runs the suite against `fetcher`. Panics on the first broken guarantee, naming the case
/// by its index (never a URL).
pub async fn run(fetcher: &dyn RemoteFetcher) {
    let request = |url: String, max_bytes, timeout_ms| FetchRequest {
        url,
        max_bytes,
        timeout_ms,
    };
    for (i, url) in HOSTILE_URLS.iter().enumerate() {
        let got = fetcher.fetch(request((*url).into(), 1024, 1000)).await;
        assert_eq!(got, Err(RemoteError::Refused), "hostile url {i}");
    }
    let long = format!("https://images.example.com/{}", "a".repeat(crate::MAX_URL));
    assert_eq!(
        fetcher.fetch(request(long, 1024, 1000)).await,
        Err(RemoteError::Refused),
        "overlong url"
    );
    let ok = "https://images.example.com/a.png".to_owned();
    for (i, (max, ms)) in [
        (0, 1000),
        (MAX_FETCH_BYTES + 1, 1000),
        (1024, 0),
        (1024, MAX_FETCH_MS + 1),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            fetcher.fetch(request(ok.clone(), max, ms)).await,
            Err(RemoteError::Invalid),
            "limits {i}"
        );
    }
}

/// A fetcher that serves fixed bodies by URL and records every request it would have sent,
/// after [`FetchRequest::check`]: what a test asserts to prove that nothing left.
#[derive(Default)]
pub struct RecordingFetcher {
    bodies: Mutex<BTreeMap<String, Result<Bytes, RemoteError>>>,
    sent: Mutex<Vec<String>>,
}

impl RecordingFetcher {
    /// A fetcher that knows no URL (every request is [`RemoteError::Unreachable`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// Serves `body` for `url` from now on.
    pub fn serve(&self, url: &str, body: impl Into<Bytes>) {
        self.bodies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(url.to_owned(), Ok(body.into()));
    }

    /// Answers `url` with `error` from now on.
    pub fn fail(&self, url: &str, error: RemoteError) {
        self.bodies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(url.to_owned(), Err(error));
    }

    /// Every URL requested so far, in order.
    pub fn sent(&self) -> Vec<String> {
        self.sent.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait]
impl RemoteFetcher for RecordingFetcher {
    async fn fetch(&self, request: FetchRequest) -> Result<Bytes, RemoteError> {
        request.check()?;
        self.sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(request.url.clone());
        let body = self
            .bodies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&request.url)
            .cloned()
            .unwrap_or(Err(RemoteError::Unreachable))?;
        if body.len() as u64 > request.max_bytes {
            return Err(RemoteError::TooLarge);
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_recording_fetcher_conforms_and_records_only_what_passed() {
        let f = RecordingFetcher::new();
        run(&f).await;
        assert!(f.sent().is_empty());
        f.serve("https://images.example.com/a.png", vec![1u8; 10]);
        let req = |max_bytes| FetchRequest {
            url: "https://images.example.com/a.png".into(),
            max_bytes,
            timeout_ms: 1000,
        };
        assert_eq!(f.fetch(req(10)).await.unwrap().len(), 10);
        assert_eq!(f.fetch(req(9)).await, Err(RemoteError::TooLarge));
        f.fail("https://images.example.com/a.png", RemoteError::Timeout);
        assert_eq!(f.fetch(req(10)).await, Err(RemoteError::Timeout));
        assert_eq!(f.sent().len(), 3);
    }
}
