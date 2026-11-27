//! Push delivery to UnifiedPush endpoints: the URL the device's distributor gave it (a ntfy
//! server, self-hosted or not, or any other distributor). The sealed payload is the request body,
//! unchanged, with the Web Push headers distributors read (`TTL`, `Urgency`, `Topic`).
//!
//! The endpoint comes from a device registration, so it is checked before every request: https
//! only (http only when the configuration allows loopback for tests), no user info, and no
//! address literal in a private, loopback, link-local or otherwise internal range unless the
//! configuration allows private endpoints for a self-hosted server on the operator's network.
//! A name is resolved by the client's own resolver, which drops every internal address before
//! the connection is made, so a name that resolves (or rebinds) to an internal address reaches
//! nothing. Redirects are never followed.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rowboat_push_send::{
    DEFAULT_BACKOFF_MS, Delivery, MAX_PAYLOAD, Platform, Priority, PushSendError, PushSender,
    check_delivery, retry_after_ms,
};
use url::{Host, Url};

/// Most bytes of an endpoint.
pub const MAX_ENDPOINT: usize = 2048;

/// The sender's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedPushConfig {
    /// Each request's limit.
    pub timeout: Duration,
    /// Endpoints whose host is a private or internal address literal are allowed (a ntfy server
    /// on the operator's own network).
    pub allow_private: bool,
    /// Plain http to loopback is allowed (tests only).
    pub allow_loopback_http: bool,
}

impl Default for UnifiedPushConfig {
    /// 10 seconds, public https endpoints only.
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            allow_private: false,
            allow_loopback_http: false,
        }
    }
}

/// Why the sender could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnifiedPushSetupError {
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Client,
}

/// Resolves a host name to addresses; the sender drops the internal ones.
#[async_trait]
pub trait Lookup: Send + Sync + 'static {
    /// Every address `host` resolves to.
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// The operating system's resolver.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemLookup;

#[async_trait]
impl Lookup for SystemLookup {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host((host, 0))
            .await?
            .map(|a| a.ip())
            .collect())
    }
}

struct Guarded {
    lookup: Arc<dyn Lookup>,
    config: UnifiedPushConfig,
}

fn reachable(ip: IpAddr, config: &UnifiedPushConfig) -> bool {
    !internal(ip) || config.allow_private || (config.allow_loopback_http && ip.is_loopback())
}

impl reqwest::dns::Resolve for Guarded {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let lookup = self.lookup.clone();
        let config = self.config.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let ok: Vec<SocketAddr> = lookup
                .lookup(&host)
                .await?
                .into_iter()
                .filter(|ip| reachable(*ip, &config))
                .map(|ip| SocketAddr::new(ip, 0))
                .collect();
            if ok.is_empty() {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
            }
            Ok(Box::new(ok.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The UnifiedPush sender.
pub struct UnifiedPushSender {
    config: UnifiedPushConfig,
    client: reqwest::Client,
}

fn internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.octets()[0] == 0
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
                || v4.octets()[0] >= 224
                || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
                || (v4.octets()[..3] == [192, 0, 0])
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let o = v6.octets();
            let embedded = |a: usize| {
                internal(IpAddr::V4(std::net::Ipv4Addr::new(
                    o[a],
                    o[a + 1],
                    o[a + 2],
                    o[a + 3],
                )))
            };
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                || seg[..6] == [0; 6]
                || (seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] && embedded(12))
                || (seg[0] == 0x64 && seg[1] == 0xff9b && seg[2] == 1)
                || (seg[0] == 0x2002 && embedded(2))
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| internal(IpAddr::V4(v4)))
        }
    }
}

/// Whether `endpoint` may be posted to under `config` (see the crate docs).
pub fn endpoint_allowed(endpoint: &str, config: &UnifiedPushConfig) -> bool {
    if endpoint.len() > MAX_ENDPOINT {
        return false;
    }
    let Ok(url) = Url::parse(endpoint) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return false;
    }
    let ip = match url.host() {
        Some(Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
        Some(Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
        Some(Host::Domain(d)) => {
            let d = d.strip_suffix('.').unwrap_or(d);
            if d.eq_ignore_ascii_case("localhost") || d.to_ascii_lowercase().ends_with(".localhost")
            {
                Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            } else {
                None
            }
        }
        None => return false,
    };
    match url.scheme() {
        "https" => ip.is_none_or(|ip| !internal(ip) || config.allow_private),
        "http" => config.allow_loopback_http && ip.is_some_and(|ip| ip.is_loopback()),
        _ => false,
    }
}

impl UnifiedPushSender {
    /// A sender with `config`, resolving names with the operating system's resolver.
    pub fn new(config: UnifiedPushConfig) -> Result<Self, UnifiedPushSetupError> {
        Self::with_lookup(config, Arc::new(SystemLookup))
    }

    /// A sender with `config` that resolves names through `lookup`.
    pub fn with_lookup(
        config: UnifiedPushConfig,
        lookup: Arc<dyn Lookup>,
    ) -> Result<Self, UnifiedPushSetupError> {
        let client = reqwest::Client::builder()
            .dns_resolver(Arc::new(Guarded {
                lookup,
                config: config.clone(),
            }))
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rowboat/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| UnifiedPushSetupError::Client)?;
        Ok(Self { config, client })
    }
}

const PLATFORMS: [Platform; 1] = [Platform::UnifiedPush];

#[async_trait]
impl PushSender for UnifiedPushSender {
    fn platforms(&self) -> &[Platform] {
        &PLATFORMS
    }

    async fn deliver(&self, delivery: &Delivery<'_>) -> Result<(), PushSendError> {
        check_delivery(delivery)?;
        if delivery.device.platform != Platform::UnifiedPush {
            return Err(PushSendError::Unsupported);
        }
        if !endpoint_allowed(delivery.device.token, &self.config) {
            return Err(PushSendError::Rejected);
        }
        debug_assert!(delivery.payload.len() <= MAX_PAYLOAD);
        let mut request = self
            .client
            .post(delivery.device.token)
            .header("content-type", "application/octet-stream")
            .header("ttl", delivery.ttl_secs.to_string())
            .header(
                "urgency",
                match delivery.priority {
                    Priority::High => "high",
                    Priority::Normal => "normal",
                },
            )
            .body(delivery.payload.to_vec());
        if let Some(c) = delivery.collapse_id
            && c.len() <= 32
        {
            request = request.header("topic", c);
        }
        let response = request
            .send()
            .await
            .map_err(|_| PushSendError::Unavailable {
                retry_after_ms: None,
            })?;
        let status = response.status().as_u16();
        let retry = retry_after_ms(
            response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
        );
        match status {
            200..=299 => Ok(()),
            404 | 410 => Err(PushSendError::Unregistered),
            413 => Err(PushSendError::TooLarge),
            429 => Err(PushSendError::RateLimited {
                retry_after_ms: retry.unwrap_or(DEFAULT_BACKOFF_MS),
            }),
            500..=599 => Err(PushSendError::Unavailable {
                retry_after_ms: retry,
            }),
            _ => Err(PushSendError::Rejected),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use rowboat_push_mock::{MockServer, Reply as Mock};
    use rowboat_push_send::Device;
    use rowboat_push_send::testing::{Harness, Reply, TestDevice, conformance};

    use super::*;

    fn test_config() -> UnifiedPushConfig {
        UnifiedPushConfig {
            allow_loopback_http: true,
            ..UnifiedPushConfig::default()
        }
    }

    struct H {
        server: MockServer,
        sender: Arc<UnifiedPushSender>,
    }

    async fn harness() -> H {
        H {
            server: MockServer::start().await,
            sender: Arc::new(UnifiedPushSender::new(test_config()).unwrap()),
        }
    }

    #[async_trait]
    impl Harness for H {
        fn sender(&self) -> Arc<dyn PushSender> {
            self.sender.clone()
        }
        fn device(&self) -> TestDevice {
            TestDevice {
                platform: Platform::UnifiedPush,
                token: format!("{}/upAbCdEf?up=1", self.server.url()),
                topic: None,
                node: [5; 32],
            }
        }
        fn supports(&self, reply: Reply) -> bool {
            reply != Reply::AuthFailed
        }
        async fn reply_next(&self, reply: Reply) {
            let r = match reply {
                Reply::Accept => Mock::new(201, ""),
                Reply::Unregistered => Mock::new(410, ""),
                Reply::RateLimited(s) => Mock::new(429, "").header("retry-after", &s.to_string()),
                Reply::RateLimitedNoHint => Mock::new(429, ""),
                Reply::TooLarge => Mock::new(413, ""),
                Reply::BadRequest => Mock::new(400, ""),
                Reply::AuthFailed => Mock::new(403, ""),
                Reply::ServerError => Mock::new(500, ""),
                Reply::Unavailable(s) => Mock::new(503, "").header("retry-after", &s.to_string()),
            };
            self.server.reply_next(r);
        }
        async fn received(&self) -> Vec<Vec<u8>> {
            self.server
                .requests()
                .iter()
                .map(|r| r.body.to_vec())
                .collect()
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_unifiedpush_sender_conforms() {
        conformance(&harness().await).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_body_is_the_sealed_payload_with_web_push_headers() {
        let h = harness().await;
        let token = h.device().token;
        let d = Delivery {
            device: Device {
                platform: Platform::UnifiedPush,
                token: &token,
                topic: None,
                node: [5; 32],
            },
            payload: b"\x00sealed\xff",
            collapse_id: Some("a1"),
            priority: Priority::Normal,
            ttl_secs: 120,
        };
        h.sender.deliver(&d).await.unwrap();
        let r = &h.server.requests()[0];
        assert_eq!(r.path, "/upAbCdEf?up=1");
        assert_eq!(&r.body[..], b"\x00sealed\xff");
        assert_eq!(r.header("ttl"), Some("120"));
        assert_eq!(r.header("urgency"), Some("normal"));
        assert_eq!(r.header("topic"), Some("a1"));
        h.server.reply_next(Mock::new(404, ""));
        assert_eq!(h.sender.deliver(&d).await, Err(PushSendError::Unregistered));
        h.server
            .reply_next(Mock::new(302, "").header("location", "http://169.254.169.254/"));
        assert_eq!(h.sender.deliver(&d).await, Err(PushSendError::Rejected));
        assert_eq!(
            h.server.requests().len(),
            3,
            "the redirect was not followed"
        );
    }

    #[test]
    fn endpoints_that_reach_inside_are_refused() {
        let public = UnifiedPushConfig::default();
        for ok in [
            "https://ntfy.example.com/upX?up=1",
            "https://push.example.org:8443/x",
            "https://[2001:db8::1]/x"
                .replace("2001:db8", "2606:4700")
                .as_str(),
        ] {
            assert!(endpoint_allowed(ok, &public), "{ok}");
        }
        for bad in [
            "http://ntfy.example.com/x",
            "https://user:pw@ntfy.example.com/x",
            "https://10.0.0.5/x",
            "https://192.168.1.2/x",
            "https://127.0.0.1/x",
            "https://169.254.169.254/latest",
            "https://100.64.0.1/x",
            "https://0.0.0.0/x",
            "https://[::1]/x",
            "https://[fd00::1]/x",
            "https://[fe80::1]/x",
            "https://[::ffff:10.0.0.1]/x",
            "https://localhost/x",
            "https://a.localhost/x",
            "https://localhost./x",
            "https://a.localhost./x",
            "https://A.LOCALHOST./x",
            "https://198.18.0.1/x",
            "https://192.0.0.8/x",
            "https://[::10.0.0.1]/x",
            "https://[64:ff9b::a9fe:a9fe]/x",
            "https://[64:ff9b:1::1]/x",
            "https://[2002:a00:1::1]/x",
            "https://[2002:7f00:1::1]/x",
            "ftp://ntfy.example.com/x",
            "https://ntfy.example.com/x#frag",
            "not a url",
        ] {
            assert!(!endpoint_allowed(bad, &public), "{bad}");
        }
        let long = format!("https://ntfy.example.com/{}", "a".repeat(MAX_ENDPOINT));
        assert!(!endpoint_allowed(&long, &public));
        let private = UnifiedPushConfig {
            allow_private: true,
            ..UnifiedPushConfig::default()
        };
        assert!(endpoint_allowed("https://10.0.0.5/x", &private));
        assert!(!endpoint_allowed("http://10.0.0.5/x", &private));
        assert!(!endpoint_allowed("http://127.0.0.1:9/x", &public));
        assert!(endpoint_allowed("http://127.0.0.1:9/x", &test_config()));
        assert!(endpoint_allowed("https://[64:ff9b::808:808]/x", &public));
        assert!(endpoint_allowed("https://[2002:808:808::1]/x", &public));
    }

    struct Rebind(Vec<IpAddr>);

    #[async_trait]
    impl Lookup for Rebind {
        async fn lookup(&self, _: &str) -> std::io::Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }

    async fn connections_to_a_rebound_name(
        config: UnifiedPushConfig,
    ) -> (Result<(), PushSendError>, usize) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = accepted.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(stream);
            }
        });
        let lookup = Arc::new(Rebind(vec![
            "127.0.0.1".parse().unwrap(),
            "169.254.169.254".parse().unwrap(),
        ]));
        let sender = UnifiedPushSender::with_lookup(
            UnifiedPushConfig {
                timeout: Duration::from_secs(2),
                ..config
            },
            lookup,
        )
        .unwrap();
        let token = format!("https://ntfy.example.com:{port}/up");
        assert!(endpoint_allowed(&token, &UnifiedPushConfig::default()));
        let d = Delivery {
            device: Device {
                platform: Platform::UnifiedPush,
                token: &token,
                topic: None,
                node: [5; 32],
            },
            payload: b"sealed",
            collapse_id: None,
            priority: Priority::Normal,
            ttl_secs: 60,
        };
        let got = sender.deliver(&d).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        task.abort();
        (got, accepted.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_name_that_resolves_inside_reaches_nothing() {
        let (got, accepted) = connections_to_a_rebound_name(UnifiedPushConfig::default()).await;
        assert!(got.is_err());
        assert_eq!(accepted, 0, "no connection to an internal address");
        let (_, accepted) = connections_to_a_rebound_name(UnifiedPushConfig {
            allow_private: true,
            ..UnifiedPushConfig::default()
        })
        .await;
        assert!(accepted >= 1, "allowed on the operator's own network");
    }
}
