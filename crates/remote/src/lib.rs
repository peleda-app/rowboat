//! Remote content of a message (the images its HTML loads from the sender's servers): the
//! person's per-sender consent ([`RemoteSenders`], one signed group record every node applies
//! alike) and the contract of the fetcher that loads them ([`RemoteFetcher`]).
//!
//! Nothing here fetches. The node asks a fetcher only for URLs the content pipeline listed, only
//! for a sender the person allowed, and hands the bytes straight back to the pipeline, which
//! decodes and re-encodes them behind its walls; the bytes are never shown as they came.

use std::net::{IpAddr, Ipv4Addr};

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use rowboat_rules::{address_or_domain, sender_listed};

/// The version of [`RemoteSenders`].
pub const SENDERS_VERSION: u8 = 1;
/// Most senders a person may allow.
pub const MAX_SENDERS: usize = 200;
/// Most bytes of an encoded [`RemoteSenders`].
pub const MAX_SENDERS_BYTES: usize = 64 * 1024;
/// Most bytes of a URL a fetcher accepts.
pub const MAX_URL: usize = 2048;
/// Most redirects a fetcher follows for one request.
pub const MAX_REDIRECTS: usize = 3;
/// Largest body a [`FetchRequest`] may ask for.
pub const MAX_FETCH_BYTES: u64 = 16 << 20;
/// Longest time a [`FetchRequest`] may ask for, in milliseconds.
pub const MAX_FETCH_MS: u64 = 60_000;

/// Why a call failed. Never carries a URL, an address or any byte of a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RemoteError {
    /// A consent list or a request breaks its form or a limit.
    #[error("invalid input")]
    Invalid,
    /// The URL, a redirect or the address connected to is not public; nothing was sent there.
    #[error("refused destination")]
    Refused,
    /// The body is larger than the request allows, announced or read.
    #[error("body too large")]
    TooLarge,
    /// The request ran past its time.
    #[error("timed out")]
    Timeout,
    /// No answer: name not found, connection refused or broken, TLS failure.
    #[error("unreachable")]
    Unreachable,
    /// An answer other than a success: a status outside 200..=299, or too many redirects.
    #[error("failed")]
    Failed,
}

/// Whether a fetcher may request `url`: [`rinse_mail::remote_image_url_ok`] within
/// [`MAX_URL`] bytes (an `https` or `http` URL without credentials whose host is a public name
/// or a publicly routable address); an IPv6 literal host must also pass [`address_ok`].
pub fn url_ok(url: &str) -> bool {
    if !rinse_mail::remote_image_url_ok(url, MAX_URL) {
        return false;
    }
    let literal = url
        .split_once("://")
        .and_then(|(_, rest)| rest.strip_prefix('['))
        .and_then(|rest| rest.split_once(']'))
        .map(|(host, _)| host);
    match literal {
        Some(host) => host
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|v6| address_ok(IpAddr::V6(v6))),
        None => true,
    }
}

/// Whether a fetcher may connect to `ip`: a publicly routable address by the rules of
/// [`rinse_mail::remote_image_url_ok`] (no loopback, private, link-local, CGNAT, unspecified,
/// multicast, reserved or benchmarking range; IPv4-mapped and NAT64 addresses judged by their
/// IPv4 part). Also judges local-use NAT64 (`64:ff9b:1::/48`, IPv4 in the last 32 bits, any
/// other layout refused) and 6to4 (`2002::/16`) by the IPv4 address they carry, and refuses
/// Teredo (`2001::/32`) outright.
pub fn address_ok(ip: IpAddr) -> bool {
    if let IpAddr::V6(v6) = ip {
        let s = v6.segments();
        let v4 =
            |hi: u16, lo: u16| IpAddr::V4(Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo)));
        match s {
            [0x64, 0xff9b, 1, a, b, c, hi, lo] => {
                return [a, b, c] == [0; 3] && address_ok(v4(hi, lo));
            }
            [0x2002, hi, lo, ..] if !address_ok(v4(hi, lo)) => return false,
            [0x2001, 0, ..] => return false,
            _ => {}
        }
    }
    let url = match ip {
        IpAddr::V4(v4) => format!("https://{v4}/"),
        IpAddr::V6(v6) => format!("https://[{v6}]/"),
    };
    rinse_mail::remote_image_url_ok(&url, MAX_URL)
}

/// The senders whose messages may load remote content, as the person chose. An address entry
/// (`ada@example.com`) allows that address, a domain entry (`example.com`) the domain and its
/// subdomains. Lowercase, sorted, without duplicates: one encoding per list. The default allows
/// nobody.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSenders {
    /// [`SENDERS_VERSION`].
    pub v: u8,
    /// The entries, each passing [`address_or_domain`].
    pub senders: Vec<String>,
}

impl Default for RemoteSenders {
    fn default() -> Self {
        Self {
            v: SENDERS_VERSION,
            senders: Vec::new(),
        }
    }
}

impl RemoteSenders {
    /// Checks the version, at most [`MAX_SENDERS`] entries each passing [`address_or_domain`],
    /// sorted without duplicates, within [`MAX_SENDERS_BYTES`] encoded.
    pub fn check(&self) -> Result<(), RemoteError> {
        let ok = self.v == SENDERS_VERSION
            && self.senders.len() <= MAX_SENDERS
            && self.senders.iter().all(|s| address_or_domain(s))
            && self.senders.windows(2).all(|w| w[0] < w[1])
            && self.encode().len() <= MAX_SENDERS_BYTES;
        if ok {
            Ok(())
        } else {
            Err(RemoteError::Invalid)
        }
    }

    /// Whether `sender` (an address as the message claims it) is allowed.
    pub fn allows(&self, sender: &str) -> bool {
        sender_listed(&self.senders, sender)
    }

    /// The list with `entry` (an address or a domain, trimmed and lowercased first) added or
    /// removed, checked. [`RemoteError::Invalid`] for a malformed entry or a full list.
    pub fn with(mut self, entry: &str, allowed: bool) -> Result<Self, RemoteError> {
        let entry = entry.trim().to_ascii_lowercase();
        if !address_or_domain(&entry) {
            return Err(RemoteError::Invalid);
        }
        match (self.senders.binary_search(&entry), allowed) {
            (Err(at), true) => self.senders.insert(at, entry),
            (Ok(at), false) => {
                self.senders.remove(at);
            }
            _ => {}
        }
        self.check()?;
        Ok(self)
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).unwrap_or_default()
    }

    /// Parses the canonical encoding and checks it; never panics.
    pub fn decode(bytes: &[u8]) -> Result<Self, RemoteError> {
        if bytes.len() > MAX_SENDERS_BYTES {
            return Err(RemoteError::Invalid);
        }
        let list: Self = postcard::from_bytes(bytes).map_err(|_| RemoteError::Invalid)?;
        if list.encode() != bytes {
            return Err(RemoteError::Invalid);
        }
        list.check()?;
        Ok(list)
    }
}

/// One remote resource to load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    /// The URL exactly as the content pipeline listed it.
    pub url: String,
    /// Most bytes of the body, at most [`MAX_FETCH_BYTES`].
    pub max_bytes: u64,
    /// Most milliseconds for the whole request with its redirects, at most [`MAX_FETCH_MS`].
    pub timeout_ms: u64,
}

impl FetchRequest {
    /// Checks the limits and the URL with [`url_ok`]. Every fetcher runs it before anything
    /// else: [`RemoteError::Invalid`] for limits out of range, [`RemoteError::Refused`] for a
    /// URL that may not be requested.
    pub fn check(&self) -> Result<(), RemoteError> {
        if self.max_bytes == 0
            || self.max_bytes > MAX_FETCH_BYTES
            || self.timeout_ms == 0
            || self.timeout_ms > MAX_FETCH_MS
        {
            return Err(RemoteError::Invalid);
        }
        if !url_ok(&self.url) {
            return Err(RemoteError::Refused);
        }
        Ok(())
    }
}

/// Loads remote resources for the content pipeline.
///
/// Guarantees of every implementation (checked by [`testing::run`] where a check needs no
/// network, and by each implementation's own tests otherwise):
///
/// - [`FetchRequest::check`] runs first; a request it refuses sends nothing anywhere.
/// - Every connection goes only to an address passing [`address_ok`], checked on the address
///   actually connected to (a public name resolving to a private address is refused), never
///   through a proxy.
/// - At most [`MAX_REDIRECTS`] redirects are followed, each target checked with [`url_ok`] and
///   [`address_ok`] before it is requested; more is [`RemoteError::Failed`].
/// - No cookie, `Referer`, credential or header naming the person, the node or the message is
///   sent; the same request looks the same from every node.
/// - The body is cut off at `max_bytes` ([`RemoteError::TooLarge`]) and the whole call ends
///   within `timeout_ms` ([`RemoteError::Timeout`]).
/// - The URL and the body are never logged. Calls may run concurrently.
#[async_trait]
pub trait RemoteFetcher: Send + Sync {
    /// Requests `request.url` with `GET` and returns the body of a successful answer,
    /// untrusted.
    async fn fetch(&self, request: FetchRequest) -> Result<Bytes, RemoteError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn the_default_allows_nobody_and_round_trips() {
        let list = RemoteSenders::default();
        assert!(!list.allows("ada@example.com"));
        assert_eq!(RemoteSenders::decode(&list.encode()), Ok(list));
    }

    #[test]
    fn entries_are_added_removed_and_matched() {
        let list = RemoteSenders::default()
            .with(" News@Example.org ", true)
            .unwrap()
            .with("shop.example", true)
            .unwrap();
        assert_eq!(list.senders, ["news@example.org", "shop.example"]);
        assert!(list.allows("NEWS@example.org"));
        assert!(list.allows("deals@mail.shop.example"));
        assert!(!list.allows("other@example.org"));
        assert!(!list.allows("x@evilshop.example"));
        let list = list.with("news@example.org", false).unwrap();
        assert!(!list.allows("news@example.org"));
        assert_eq!(list.clone().with("absent.example", false), Ok(list));
    }

    #[test]
    fn malformed_entries_and_full_lists_are_refused() {
        for bad in [
            "",
            "a b@example.org",
            "@example.org",
            ".example.org",
            "x\n@a.b",
        ] {
            assert_eq!(
                RemoteSenders::default().with(bad, true),
                Err(RemoteError::Invalid),
                "{bad:?}"
            );
        }
        let mut list = RemoteSenders::default();
        for n in 0..MAX_SENDERS {
            list = list.with(&format!("s{n:03}@example.org"), true).unwrap();
        }
        assert_eq!(
            list.with("one-more@example.org", true),
            Err(RemoteError::Invalid)
        );
    }

    #[test]
    fn non_canonical_encodings_are_refused() {
        let unsorted = RemoteSenders {
            v: SENDERS_VERSION,
            senders: vec!["b.example".into(), "a.example".into()],
        };
        assert_eq!(
            RemoteSenders::decode(&unsorted.encode()),
            Err(RemoteError::Invalid)
        );
        let upper = RemoteSenders {
            v: SENDERS_VERSION,
            senders: vec!["A.example".into()],
        };
        assert_eq!(
            RemoteSenders::decode(&upper.encode()),
            Err(RemoteError::Invalid)
        );
        let future = RemoteSenders {
            v: 2,
            senders: vec![],
        };
        assert_eq!(
            RemoteSenders::decode(&future.encode()),
            Err(RemoteError::Invalid)
        );
        let mut trailing = RemoteSenders::default().encode();
        trailing.push(0);
        assert_eq!(RemoteSenders::decode(&trailing), Err(RemoteError::Invalid));
        assert_eq!(
            RemoteSenders::decode(&vec![0; MAX_SENDERS_BYTES + 1]),
            Err(RemoteError::Invalid)
        );
    }

    #[test]
    fn requests_check_limits_and_destinations() {
        let ok = FetchRequest {
            url: "https://images.example.com/a.png".into(),
            max_bytes: 1024,
            timeout_ms: 1000,
        };
        assert_eq!(ok.check(), Ok(()));
        for (max_bytes, timeout_ms) in [
            (0, 1000),
            (MAX_FETCH_BYTES + 1, 1000),
            (1024, 0),
            (1024, MAX_FETCH_MS + 1),
        ] {
            let r = FetchRequest {
                max_bytes,
                timeout_ms,
                ..ok.clone()
            };
            assert_eq!(r.check(), Err(RemoteError::Invalid));
        }
        for url in testing_urls() {
            let r = FetchRequest {
                url: url.into(),
                ..ok.clone()
            };
            assert_eq!(r.check(), Err(RemoteError::Refused), "{url}");
        }
    }

    fn testing_urls() -> [&'static str; 8] {
        [
            "http://localhost/a.png",
            "http://127.0.0.1/a.png",
            "http://10.0.0.1/a.png",
            "http://[::1]/a.png",
            "http://169.254.169.254/latest/meta-data",
            "https://user:pw@images.example.com/a.png",
            "file:///etc/passwd",
            "http://router.home.arpa/",
        ]
    }

    #[test]
    fn addresses_are_public_only() {
        for ip in [
            "93.184.215.14",
            "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
            "64:ff9b:1::5db8:d70e",
            "2002:5db8:d70e::1",
        ] {
            assert!(address_ok(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b:1::a00:1",
            "64:ff9b:1::7f00:1",
            "64:ff9b:1:a00:1::1",
            "2002:a00:1::1",
            "2002:7f00:1::1",
            "2002:a9fe:a9fe::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001::1",
        ] {
            assert!(!address_ok(ip.parse().unwrap()), "{ip}");
        }
    }

    proptest! {
        #[test]
        fn decode_never_panics_and_accepts_only_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            if let Ok(list) = RemoteSenders::decode(&bytes) {
                prop_assert_eq!(list.encode(), bytes);
                prop_assert!(list.check().is_ok());
            }
        }

        #[test]
        fn lists_built_with_with_always_check(entries in proptest::collection::vec("[a-z]{1,6}(@[a-z]{1,6})?\\.example", 0..30)) {
            let mut list = RemoteSenders::default();
            for e in &entries {
                list = list.with(e, true).unwrap();
            }
            prop_assert!(list.check().is_ok());
            prop_assert_eq!(RemoteSenders::decode(&list.encode()), Ok(list.clone()));
            for e in &entries {
                let probe = format!("x@{}", e.rsplit('@').next().unwrap_or_default());
                let allowed = e.contains('@') || list.allows(&probe);
                prop_assert!(allowed);
            }
        }
    }
}
