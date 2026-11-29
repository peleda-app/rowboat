//! [`RemoteFetcher`] over HTTP with `reqwest`: every name is resolved by a resolver that keeps
//! only public addresses (so a public name pointing at a private address is refused at the
//! connection, and DNS answers are judged each time they are used), no proxy, redirects followed
//! by hand after the same checks, no cookie store, no `Referer`, no compression, one generic
//! `User-Agent`, the body read in chunks up to the request's cap, the whole call under its time.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{ACCEPT, HeaderMap, HeaderValue, LOCATION};
use rowboat_remote::{FetchRequest, MAX_REDIRECTS, RemoteError, RemoteFetcher, address_ok, url_ok};
use url::Url;

/// The `User-Agent` every request carries: the same from every node and person.
pub const USER_AGENT: &str = "Mozilla/5.0";

#[derive(Debug)]
struct NotPublic;

impl std::fmt::Display for NotPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no public address")
    }
}

impl std::error::Error for NotPublic {}

struct GuardedResolver {
    names: Option<BTreeMap<String, IpAddr>>,
    allow_loopback: bool,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_ascii_lowercase();
        let fixed = self
            .names
            .as_ref()
            .map(|n| n.get(&host).map(|ip| SocketAddr::new(*ip, 0)));
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            let found: Vec<SocketAddr> = match fixed {
                Some(Some(one)) => vec![one],
                Some(None) => {
                    return Err(Box::new(std::io::Error::from(std::io::ErrorKind::NotFound))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                None => tokio::net::lookup_host((host.as_str(), 0)).await?.collect(),
            };
            let kept: Vec<SocketAddr> = found
                .into_iter()
                .filter(|a| address_ok(a.ip()) || (allow_loopback && a.ip().is_loopback()))
                .collect();
            if kept.is_empty() {
                return Err(Box::new(NotPublic) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(kept.into_iter()) as Addrs)
        })
    }
}

/// The HTTP fetcher. Cheap to clone; clones share one connection pool.
#[derive(Clone)]
pub struct HttpFetcher {
    client: reqwest::Client,
}

impl HttpFetcher {
    /// A fetcher resolving names through the system resolver.
    pub fn new() -> Result<Self, RemoteError> {
        Self::build(GuardedResolver {
            names: None,
            allow_loopback: false,
        })
    }

    /// A fetcher for tests that resolves only `names` (each to the address given; any other
    /// name is not found) and, with `allow_loopback`, also connects to loopback addresses so a
    /// loopback server can stand in for a remote one. Never for production.
    #[cfg(any(test, feature = "testing"))]
    pub fn for_tests(names: &[(&str, IpAddr)], allow_loopback: bool) -> Result<Self, RemoteError> {
        Self::build(GuardedResolver {
            names: Some(names.iter().map(|(n, ip)| ((*n).to_owned(), *ip)).collect()),
            allow_loopback,
        })
    }

    fn build(resolver: GuardedResolver) -> Result<Self, RemoteError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("image/*"));
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .user_agent(USER_AGENT)
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(10))
            .pool_max_idle_per_host(2)
            .dns_resolver(Arc::new(resolver))
            .build()
            .map_err(|_| RemoteError::Unreachable)?;
        Ok(Self { client })
    }

    async fn run(&self, request: &FetchRequest) -> Result<Bytes, RemoteError> {
        let mut url = request.url.clone();
        for hop in 0..=MAX_REDIRECTS {
            let mut answer = self.client.get(&url).send().await.map_err(classify)?;
            let status = answer.status();
            if status.is_redirection() {
                if hop == MAX_REDIRECTS {
                    return Err(RemoteError::Failed);
                }
                let location = answer
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(RemoteError::Failed)?;
                let next = Url::parse(&url)
                    .and_then(|base| base.join(location))
                    .map(String::from)
                    .map_err(|_| RemoteError::Refused)?;
                if !url_ok(&next) {
                    return Err(RemoteError::Refused);
                }
                url = next;
                continue;
            }
            if !status.is_success() {
                return Err(RemoteError::Failed);
            }
            if answer
                .content_length()
                .is_some_and(|n| n > request.max_bytes)
            {
                return Err(RemoteError::TooLarge);
            }
            let mut body = Vec::new();
            while let Some(chunk) = answer.chunk().await.map_err(classify)? {
                if (body.len() + chunk.len()) as u64 > request.max_bytes {
                    return Err(RemoteError::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            return Ok(Bytes::from(body));
        }
        Err(RemoteError::Failed)
    }
}

fn classify(e: reqwest::Error) -> RemoteError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&e);
    while let Some(s) = source {
        if s.is::<NotPublic>() {
            return RemoteError::Refused;
        }
        source = s.source();
    }
    if e.is_timeout() {
        RemoteError::Timeout
    } else {
        RemoteError::Unreachable
    }
}

#[async_trait]
impl RemoteFetcher for HttpFetcher {
    async fn fetch(&self, request: FetchRequest) -> Result<Bytes, RemoteError> {
        request.check()?;
        let limit = Duration::from_millis(request.timeout_ms);
        tokio::time::timeout(limit, self.run(&request))
            .await
            .unwrap_or(Err(RemoteError::Timeout))
    }
}

#[cfg(test)]
mod tests;
