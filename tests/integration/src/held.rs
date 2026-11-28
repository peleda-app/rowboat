//! [`HeldDials`]: endpoints whose links hold every dial to one peer until the test releases it.
//!
//! OrbStack's UDP path from macOS into a container stops delivering to a port, for every source
//! port and for minutes, once back-to-back datagrams to it meet ICMP port-unreachable replies
//! (container to container is unaffected; DECISIONS.md, 2026-11-29). The server container's link
//! port is closed between `rowboat invite` exiting and `rowboat serve` starting the tenant, the
//! very moment the desktop dials it, so the container suite holds the desktop's dials to the
//! server until `serve` runs the tenant. A held dial waits like one to a silent peer and sends
//! nothing.

use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use baton_identity::{Identity, PublicKey};
use baton_link::{Duplex, Incoming, Link, LinkError, PeerHint, Protocol, Trust};
use futures::stream::BoxStream;
use rowboat_endpoint::{Endpoint, EndpointError, Endpoints};
use tokio::sync::watch;

/// How long a held dial waits for the release before it fails as unreachable.
pub const HELD_DIAL: Duration = Duration::from_secs(10);

struct Gate {
    peer: Mutex<Option<String>>,
    held: watch::Sender<bool>,
}

impl Gate {
    fn holds(&self, peer: &PublicKey) -> bool {
        let id = peer.node_id().to_string();
        self.peer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            .is_some_and(|p| id.starts_with(p))
    }
}

/// Wraps an [`Endpoints`]; [`HeldDials::hold`] makes every link it bound or binds hold its dials
/// to the peer whose node id starts with a prefix, until [`HeldDials::release`]. Everything else
/// a link does passes through unchanged.
pub struct HeldDials {
    inner: Arc<dyn Endpoints>,
    gate: Arc<Gate>,
}

impl HeldDials {
    /// Endpoints of `inner`, holding nothing yet.
    pub fn new(inner: Arc<dyn Endpoints>) -> Self {
        Self {
            inner,
            gate: Arc::new(Gate {
                peer: Mutex::new(None),
                held: watch::Sender::new(false),
            }),
        }
    }

    /// Holds dials to the peer whose node id starts with `prefix`. Panics on an empty prefix,
    /// which would hold every peer.
    pub fn hold(&self, prefix: &str) {
        assert!(!prefix.is_empty(), "an empty prefix would hold every peer");
        *self.gate.peer.lock().unwrap_or_else(|e| e.into_inner()) = Some(prefix.to_owned());
        self.gate.held.send_replace(true);
    }

    /// Lets every held and later dial through.
    pub fn release(&self) {
        self.gate.held.send_replace(false);
    }
}

#[async_trait]
impl Endpoints for HeldDials {
    async fn bind(
        &self,
        identity: &Identity,
        trust: Arc<dyn Trust>,
    ) -> Result<Endpoint, EndpointError> {
        let e = self.inner.bind(identity, trust).await?;
        Ok(Endpoint {
            link: Arc::new(HeldLink {
                inner: e.link,
                gate: self.gate.clone(),
            }),
            hint: e.hint,
        })
    }
}

struct HeldLink {
    inner: Arc<dyn Link>,
    gate: Arc<Gate>,
}

#[async_trait]
impl Link for HeldLink {
    fn local(&self) -> PublicKey {
        self.inner.local()
    }

    async fn open(
        &self,
        peer: &PublicKey,
        protocol: &Protocol,
    ) -> Result<Box<dyn Duplex>, LinkError> {
        if self.gate.holds(peer) {
            let mut rx = self.gate.held.subscribe();
            match tokio::time::timeout(HELD_DIAL, rx.wait_for(|held| !held)).await {
                Ok(Ok(_)) => {}
                _ => return Err(LinkError::Unreachable),
            }
        }
        self.inner.open(peer, protocol).await
    }

    async fn listen(&self, protocol: &Protocol) -> Result<BoxStream<'static, Incoming>, LinkError> {
        self.inner.listen(protocol).await
    }

    fn add_hint(&self, peer: &PublicKey, hint: PeerHint) -> Result<(), LinkError> {
        self.inner.add_hint(peer, hint)
    }

    async fn disconnect_untrusted(&self) -> Result<usize, LinkError> {
        self.inner.disconnect_untrusted().await
    }

    async fn close(&self) {
        self.inner.close().await;
    }
}

/// Whether a socket in `/proc/net/udp` or `/proc/net/udp6` text is bound to a local port in
/// `ports`: the container's tenant link listens, so released dials no longer meet a closed port.
pub fn udp_listens(proc_net: &str, ports: RangeInclusive<u16>) -> bool {
    proc_net.lines().skip(1).any(|row| {
        row.split_whitespace()
            .nth(1)
            .and_then(|local| local.rsplit_once(':'))
            .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())
            .is_some_and(|port| ports.contains(&port))
    })
}

#[cfg(test)]
mod tests;
