use std::sync::Arc;
use std::time::Duration;

use baton_fleet::{Fleet, Server, route};
use baton_link::{LinkError, RelayUrl};
use baton_ticket::Domain;
use data_encoding::BASE64URL_NOPAD;
use iroh::{Endpoint, RelayConfig, Watcher};

use crate::config;

/// Where a link keeps its home relay, in the order it tries them.
///
/// Guarantees of [`RelayPlan::order`]: the own relays first, in the given order, then the fleet's
/// relays in the given order; a URL listed twice keeps its first place (an own relay listed in the
/// fleet stays own and free).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayPlan {
    /// The group's own relays (its server's). Always first, never shown a ticket.
    pub own: Vec<RelayUrl>,
    /// The fleet's relays in failover order (see [`RelayPlan::from_fleet`]); a ticket, when the
    /// link has one, is presented to these.
    pub fleet: Vec<RelayUrl>,
}

/// One relay of a plan, in try order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRelay {
    /// Its URL.
    pub url: RelayUrl,
    /// Whether it comes from the fleet (and is shown the ticket) rather than the group's own.
    pub fleet: bool,
}

impl RelayPlan {
    /// The plan for `group` from a verified fleet: `own` first, then every healthy server in
    /// [`baton_fleet::route`] order (regions by the measured `latencies`, servers by rendezvous
    /// hashing of `group`), as `https://<host>` relays. Every device of the group that measured
    /// the same latencies gets the same order.
    pub fn from_fleet(
        own: Vec<RelayUrl>,
        domain: &Domain,
        fleet: &Fleet,
        group: &[u8],
        latencies: &[(&str, u32)],
    ) -> Self {
        let fleet = route(domain, fleet, group, latencies)
            .into_iter()
            .filter_map(|(_, s)| server_relay(s))
            .collect();
        Self { own, fleet }
    }

    /// Every relay in try order, without duplicates.
    pub fn order(&self) -> Vec<PlannedRelay> {
        let mut out: Vec<PlannedRelay> = Vec::new();
        for (list, fleet) in [(&self.own, false), (&self.fleet, true)] {
            for url in list {
                if !out.iter().any(|p| &p.url == url) {
                    out.push(PlannedRelay {
                        url: url.clone(),
                        fleet,
                    });
                }
            }
        }
        out
    }

    /// Whether the plan names no relay.
    pub fn is_empty(&self) -> bool {
        self.own.is_empty() && self.fleet.is_empty()
    }
}

/// The relay URL of a fleet server: `https://<host>`; `None` for a host that does not form one
/// (never for a host `baton_fleet::Fleet::check` accepted).
pub fn server_relay(server: &Server) -> Option<RelayUrl> {
    RelayUrl::new(&format!("https://{}", server.host)).ok()
}

/// The bearer token a link sends a fleet relay for `ticket`: the ticket's bytes in unpadded
/// base64url. A relay decodes it and checks the ticket against the key the relay handshake
/// proved.
pub fn relay_token(ticket: &[u8]) -> String {
    BASE64URL_NOPAD.encode(ticket)
}

/// How the link uses its relay ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TicketUse {
    /// The link holds no ticket, or its current relay is an own relay that is never shown one.
    #[default]
    None,
    /// The ticket is presented to the current relay.
    Presented,
    /// The current relay refused the ticket; the link is connected on the free tier without it
    /// until a new ticket is set.
    Refused,
}

/// The state of a link's home relay.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RelayStatus {
    /// The relay the link uses now, `None` when relays are off.
    pub relay: Option<RelayUrl>,
    /// Whether that relay is an own relay of the group (free) rather than a fleet relay.
    pub own: bool,
    /// Whether the link is connected to it right now.
    pub connected: bool,
    /// Whether the link holds a ticket at all.
    pub ticket_held: bool,
    /// How the ticket is used with the current relay.
    pub ticket: TicketUse,
    /// The relay's position in the plan's order, from 0.
    pub position: usize,
}

/// How traffic to one peer flows right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// Directly between the two endpoints (after hole punching, or on one network).
    Direct,
    /// Through a relay.
    Relay,
}

#[derive(Debug, Default)]
pub(crate) struct State {
    pub order: Vec<PlannedRelay>,
    pub index: usize,
    pub ticket: Option<Vec<u8>>,
    pub refused: bool,
    pub installed: Option<(RelayUrl, Option<String>)>,
}

impl State {
    pub fn current(&self) -> Option<&PlannedRelay> {
        self.order.get(self.index)
    }

    pub fn token(&self) -> Option<String> {
        match (self.current(), &self.ticket) {
            (Some(p), Some(t)) if p.fleet && !self.refused => Some(relay_token(t)),
            _ => None,
        }
    }
}

pub(crate) fn relay_config(
    url: &RelayUrl,
    token: Option<String>,
) -> Result<(iroh::RelayUrl, Arc<RelayConfig>), LinkError> {
    let u = config::relay_url(url)?;
    let mut c = RelayConfig::new(u.clone(), None);
    if let Some(t) = token {
        c = c.with_auth_token(t);
    }
    Ok((u, Arc::new(c)))
}

pub(crate) struct Probe {
    pub connected: bool,
    pub denied: bool,
    pub present: bool,
}

pub(crate) fn probe(endpoint: &Endpoint, url: &RelayUrl) -> Probe {
    let Ok(u) = config::relay_url(url) else {
        return Probe {
            connected: false,
            denied: false,
            present: false,
        };
    };
    let statuses = endpoint.home_relay_status().get();
    match statuses.iter().find(|s| s.url() == &u) {
        Some(s) => Probe {
            connected: s.is_connected(),
            denied: s.auth_denied_reason().is_some(),
            present: true,
        },
        None => Probe {
            connected: false,
            denied: false,
            present: false,
        },
    }
}

/// Removes `old` from the endpoint's relay map, waits up to `settle` for its connection to go,
/// then installs `new` with its token.
pub(crate) async fn swap(
    endpoint: &Endpoint,
    old: Option<&RelayUrl>,
    new: Option<(&RelayUrl, Option<String>)>,
    settle: Duration,
) -> Result<(), LinkError> {
    if let Some(old) = old {
        let u = config::relay_url(old)?;
        endpoint.remove_relay(&u).await;
        let deadline = tokio::time::Instant::now() + settle;
        while probe(endpoint, old).present && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    if let Some((url, token)) = new {
        let (u, c) = relay_config(url, token)?;
        endpoint.insert_relay(u, c).await;
    }
    Ok(())
}
