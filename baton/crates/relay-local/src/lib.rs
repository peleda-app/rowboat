//! An iroh relay server on loopback for tests.
//!
//! [`LocalRelay::spawn`] binds the relay on `127.0.0.1` over plain HTTP (which `baton-link-iroh`
//! accepts only for loopback hosts) and asks a [`Policy`] about every client after the relay
//! handshake proved the client's key. Every decision is recorded, so a test can see whether a
//! client presented a token and how it was treated. Nothing leaves the machine.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use baton_link::RelayUrl;
use iroh_relay::server::{Access, AccessControl, ClientRequest, RelayConfig, Server, ServerConfig};

/// What the policy decided for one client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Admitted, with a label the test chose (for example `"free"` or `"paid"`).
    Allow(String),
    /// Refused with a reason the client sees as an authentication denial.
    Deny(String),
}

/// Decides about a client from its proven 32-byte key and the bearer token it sent, if any.
pub type Policy = Arc<dyn Fn(&[u8; 32], Option<&str>) -> Admit + Send + Sync>;

/// One recorded admission decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    /// The client's proven key.
    pub key: [u8; 32],
    /// The bearer token it sent.
    pub token: Option<String>,
    /// What the policy said.
    pub decision: Admit,
}

#[derive(Clone)]
struct Gate {
    policy: Policy,
    log: Arc<Mutex<Vec<Admission>>>,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gate")
    }
}

impl AccessControl for Gate {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let key = *request.endpoint_id().as_bytes();
        let token = request.auth_token();
        let decision = (self.policy)(&key, token.as_deref());
        self.log.lock().expect("log lock").push(Admission {
            key,
            token,
            decision: decision.clone(),
        });
        match decision {
            Admit::Allow(_) => Access::Allow,
            Admit::Deny(reason) => Access::Deny {
                reason: Some(reason),
            },
        }
    }
}

/// A running relay on loopback. Dropping it stops the server.
pub struct LocalRelay {
    server: Option<Server>,
    url: RelayUrl,
    log: Arc<Mutex<Vec<Admission>>>,
}

impl std::fmt::Debug for LocalRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRelay")
            .field("url", &self.url)
            .finish()
    }
}

impl LocalRelay {
    /// Starts a relay on `127.0.0.1` with a random port that admits every client as `"free"`.
    pub async fn spawn_open() -> Self {
        Self::spawn(Arc::new(|_, _| Admit::Allow("free".into()))).await
    }

    /// Starts a relay on `127.0.0.1` with a random port that asks `policy` about every client.
    /// Panics when the server cannot bind, as test setup does.
    pub async fn spawn(policy: Policy) -> Self {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        relay.key_cache_capacity = Some(1024);
        relay.access = Arc::new(Gate {
            policy,
            log: log.clone(),
        });
        let mut config = ServerConfig::default();
        config.relay = Some(relay);
        let server = Server::spawn(config).await.expect("a local relay");
        let addr = server.http_addr().expect("an http address");
        let url = RelayUrl::new(&format!("http://{addr}")).expect("a loopback relay URL");
        Self {
            server: Some(server),
            url,
            log,
        }
    }

    /// The relay's URL, `http://127.0.0.1:<port>`.
    pub fn url(&self) -> &RelayUrl {
        &self.url
    }

    /// Every admission decision so far, in order.
    pub fn admissions(&self) -> Vec<Admission> {
        self.log.lock().expect("log lock").clone()
    }

    /// The decisions for one client key, in order.
    pub fn admissions_of(&self, key: &[u8; 32]) -> Vec<Admission> {
        self.admissions()
            .into_iter()
            .filter(|a| &a.key == key)
            .collect()
    }

    /// Stops the server and waits for it; clients see the relay gone.
    pub async fn stop(&mut self) {
        if let Some(server) = self.server.take() {
            let _ = server.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn it_binds_on_loopback_over_http_and_stops() {
        let mut relay = LocalRelay::spawn_open().await;
        assert!(relay.url().as_str().starts_with("http://127.0.0.1:"));
        assert!(relay.admissions().is_empty());
        relay.stop().await;
        relay.stop().await;
    }
}
