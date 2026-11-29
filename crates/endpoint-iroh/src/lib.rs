//! [`Endpoints`] over [`IrohLink`]: every endpoint is a QUIC endpoint whose key is the identity
//! it was bound for, with the ALPN prefix `peleda` unless the configuration says otherwise.
//!
//! Relays: the configuration's `relays` are the group's own (its server's), first and free; a
//! verified fleet document ([`IrohEndpoints::with_fleet`]) adds Peleda's relays in the order of
//! [`RelayPlan::from_fleet`] for the group set through [`Relays::set_group`]. Every endpoint bound
//! by one factory shares that plan and the relay ticket, and its hint ([`Relays::hint`]) carries
//! the relay it uses now, so invites and peers reach it through that relay. A fleet document
//! older than the one applied, or than the floor the caller persisted, is refused.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use baton_fleet::Fleet;
use baton_identity::{Identity, PublicKey};
use baton_link::{PeerHint, RelayUrl, Trust};
use baton_link_iroh::{AlpnPrefix, IrohConfig, IrohLink, PathKind, RelayPlan};
use baton_ticket::Domain;
use rowboat_endpoint::{
    Endpoint, EndpointError, Endpoints, RelayState, Relays, TicketUse, TrafficPath,
};

/// The ALPN prefix of Peleda's links: `peleda/<protocol>/1`.
pub const ALPN_PREFIX: &str = "peleda";

/// The most region latencies kept from one measurement.
pub const MAX_LATENCIES: usize = 32;

/// A verified fleet and the round trips measured to its regions.
#[derive(Debug, Clone)]
pub struct FleetRelays {
    /// The domain the fleet document was verified under (Peleda's is `rowboat_edge::domain()`).
    pub domain: Domain,
    /// The fleet, verified by the caller with `baton_fleet::FleetState::accept` (whose floor the
    /// caller persists). The factory also refuses a serial below the one it applied or below
    /// [`IrohEndpoints::fleet_floor`].
    pub fleet: Fleet,
    /// Measured round trips `(region id, milliseconds)`, at most [`MAX_LATENCIES`] kept; regions
    /// without one come after the measured ones (see [`measure_latencies`]).
    pub latencies: Vec<(String, u32)>,
}

/// Why a fleet was not applied. Carries no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SetFleetError {
    /// Its serial is below the applied one or the floor: a replayed older document.
    #[error("fleet rollback")]
    Rollback,
    /// Its serial equals the applied one but its content differs.
    #[error("fleet conflict")]
    Conflict,
    /// The fleet was applied, but at least one bound endpoint could not take the new plan.
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
}

struct Hub {
    fleet: Option<FleetRelays>,
    floor: u64,
    group: Vec<u8>,
    ticket: Option<(PublicKey, Vec<u8>)>,
    links: Vec<Weak<IrohLink>>,
}

/// Iroh endpoints with one configuration.
#[derive(Clone)]
pub struct IrohEndpoints {
    config: IrohConfig,
    advertise: Vec<SocketAddr>,
    hub: Arc<Mutex<Hub>>,
}

impl std::fmt::Debug for IrohEndpoints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohEndpoints")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl IrohEndpoints {
    /// Endpoints with `config`; its ALPN prefix is replaced by [`ALPN_PREFIX`].
    pub fn new(mut config: IrohConfig) -> Self {
        config.alpn_prefix = AlpnPrefix::new(ALPN_PREFIX).expect("a valid prefix");
        config.relay_ticket = None;
        Self {
            config,
            advertise: Vec::new(),
            hub: Arc::new(Mutex::new(Hub {
                fleet: None,
                floor: 0,
                group: Vec::new(),
                ticket: None,
                links: Vec::new(),
            })),
        }
    }

    /// Endpoints bound to `127.0.0.1` on random ports with relays and discovery off: what tests
    /// use, nothing leaves the machine.
    pub fn loopback() -> Self {
        Self::new(IrohConfig {
            bind: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            open_timeout: Duration::from_secs(5),
            ..IrohConfig::default()
        })
    }

    /// Direct addresses to put in every hint besides the bound ones that name a specific IP (for
    /// example the device's addresses on its local network). Ports of `0` take the endpoint's
    /// own port.
    pub fn advertise(mut self, addrs: Vec<SocketAddr>) -> Self {
        self.advertise = addrs;
        self
    }

    /// Refuses every fleet whose serial is below `floor`: the highest serial the caller accepted
    /// before (persisted across restarts), so a replayed older document is refused from the first
    /// one on.
    pub fn fleet_floor(self, floor: u64) -> Self {
        {
            let mut hub = self.hub.lock().expect("hub lock");
            hub.floor = hub.floor.max(floor);
        }
        self
    }

    /// Adds a verified fleet: its relays follow the configuration's own relays, ordered by the
    /// latencies and by rendezvous hashing of the group. Applies to endpoints bound later; use
    /// [`IrohEndpoints::set_fleet`] for ones already bound. Refused like `set_fleet` refuses.
    pub fn with_fleet(self, fleet: FleetRelays) -> Result<Self, SetFleetError> {
        self.hold(fleet)?;
        Ok(self)
    }

    /// Replaces the fleet (a newer verified document, or the same document with new latencies)
    /// for every bound endpoint and later ones. A serial below the applied one or the floor is
    /// [`SetFleetError::Rollback`], the applied serial with other content
    /// [`SetFleetError::Conflict`]; nothing changes then. Every live endpoint gets the new plan,
    /// also when one of them fails ([`SetFleetError::Endpoint`]).
    pub async fn set_fleet(&self, fleet: FleetRelays) -> Result<(), SetFleetError> {
        self.hold(fleet)?;
        Ok(self.replan().await?)
    }

    /// The serial of the fleet applied now (0 without one), for the caller to persist as the next
    /// start's [`IrohEndpoints::fleet_floor`].
    pub fn fleet_serial(&self) -> u64 {
        let hub = self.hub.lock().expect("hub lock");
        hub.fleet.as_ref().map_or(0, |f| f.fleet.serial)
    }

    fn hold(&self, mut fleet: FleetRelays) -> Result<(), SetFleetError> {
        fleet.latencies.truncate(MAX_LATENCIES);
        let mut hub = self.hub.lock().expect("hub lock");
        let applied = hub.fleet.as_ref().map(|f| &f.fleet);
        let held = applied.map_or(0, |f| f.serial);
        if fleet.fleet.serial < held.max(hub.floor) {
            return Err(SetFleetError::Rollback);
        }
        if let Some(a) = applied
            && a.serial == fleet.fleet.serial
            && (*a != fleet.fleet || hub.fleet.as_ref().map(|f| &f.domain) != Some(&fleet.domain))
        {
            return Err(SetFleetError::Conflict);
        }
        hub.fleet = Some(fleet);
        Ok(())
    }

    /// The relay plan endpoints get now: own relays, then the fleet's for the current group.
    pub fn relay_plan(&self) -> RelayPlan {
        let hub = self.hub.lock().expect("hub lock");
        plan(&self.config, &hub)
    }

    fn live(&self) -> Vec<Arc<IrohLink>> {
        let mut hub = self.hub.lock().expect("hub lock");
        hub.links.retain(|l| l.strong_count() > 0);
        hub.links.iter().filter_map(Weak::upgrade).collect()
    }

    async fn replan(&self) -> Result<(), EndpointError> {
        let plan = self.relay_plan();
        if plan.is_empty() {
            return Ok(());
        }
        let mut result = Ok(());
        for link in self.live() {
            if link.set_relay_plan(plan.clone()).await.is_err() {
                result = Err(EndpointError::Unavailable);
            }
        }
        result
    }

    fn current_hint(&self, link: &IrohLink) -> PeerHint {
        hint(&link.bound_addrs(), &self.advertise, link.current_relay())
    }
}

fn plan(config: &IrohConfig, hub: &Hub) -> RelayPlan {
    match &hub.fleet {
        None => RelayPlan {
            own: config.relays.clone(),
            fleet: config.fleet_relays.clone(),
        },
        Some(f) => {
            let lat: Vec<(&str, u32)> = f
                .latencies
                .iter()
                .map(|(r, ms)| (r.as_str(), *ms))
                .collect();
            RelayPlan::from_fleet(config.relays.clone(), &f.domain, &f.fleet, &hub.group, &lat)
        }
    }
}

fn hint(bound: &[SocketAddr], advertise: &[SocketAddr], relay: Option<RelayUrl>) -> PeerHint {
    let port = bound.first().map(|a| a.port()).unwrap_or(0);
    let mut direct: Vec<SocketAddr> = bound
        .iter()
        .filter(|a| !a.ip().is_unspecified())
        .copied()
        .collect();
    if !bound.is_empty() {
        for a in advertise {
            let a = if a.port() == 0 {
                SocketAddr::new(a.ip(), port)
            } else {
                *a
            };
            if !direct.contains(&a) {
                direct.push(a);
            }
        }
    }
    PeerHint { direct, relay }
}

/// Measures the round trip to each region of `fleet`: the time to open a TCP connection to
/// `port` of the region's first healthy server, at most `timeout` each, regions in parallel.
/// Regions that did not answer are left out. The result goes into [`FleetRelays::latencies`].
pub async fn measure_latencies(fleet: &Fleet, port: u16, timeout: Duration) -> Vec<(String, u32)> {
    let probes = fleet.regions.iter().filter_map(|r| {
        let host = r.healthy().next()?.host.clone();
        let region = r.id.clone();
        Some(async move {
            let start = tokio::time::Instant::now();
            let ok = tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port)))
                .await
                .is_ok_and(|r| r.is_ok());
            ok.then(|| {
                let ms = start.elapsed().as_millis();
                (region, u32::try_from(ms).unwrap_or(u32::MAX))
            })
        })
    });
    futures::future::join_all(probes)
        .await
        .into_iter()
        .flatten()
        .take(MAX_LATENCIES)
        .collect()
}

#[async_trait]
impl Endpoints for IrohEndpoints {
    async fn bind(
        &self,
        identity: &Identity,
        trust: Arc<dyn Trust>,
    ) -> Result<Endpoint, EndpointError> {
        let mut config = self.config.clone();
        {
            let hub = self.hub.lock().expect("hub lock");
            let p = plan(&self.config, &hub);
            config.relays = p.own;
            config.fleet_relays = p.fleet;
            config.relay_ticket = hub
                .ticket
                .as_ref()
                .filter(|(subject, _)| *subject == identity.public())
                .map(|(_, t)| t.clone());
        }
        let link = Arc::new(
            IrohLink::bind(identity, trust, config)
                .await
                .map_err(|_| EndpointError::Unavailable)?,
        );
        let hint = self.current_hint(&link);
        self.hub
            .lock()
            .expect("hub lock")
            .links
            .push(Arc::downgrade(&link));
        Ok(Endpoint { link, hint })
    }

    fn relays(&self) -> Option<Arc<dyn Relays>> {
        Some(Arc::new(self.clone()))
    }
}

#[async_trait]
impl Relays for IrohEndpoints {
    fn status(&self) -> RelayState {
        let held = self.hub.lock().expect("hub lock").ticket.is_some();
        let Some(link) = self
            .live()
            .into_iter()
            .find(|l| l.current_relay().is_some())
        else {
            return RelayState {
                ticket_held: held,
                ..RelayState::default()
            };
        };
        let s = link.relay_status();
        RelayState {
            relay: s.relay.map(|r| r.as_str().to_owned()),
            own: s.own,
            connected: s.connected,
            ticket_held: held,
            ticket: match s.ticket {
                baton_link_iroh::TicketUse::None => TicketUse::None,
                baton_link_iroh::TicketUse::Presented => TicketUse::Presented,
            },
        }
    }

    fn path(&self, peer: &PublicKey) -> Option<TrafficPath> {
        let mut seen = None;
        for link in self.live() {
            match link.path(peer) {
                Some(PathKind::Direct) => return Some(TrafficPath::Direct),
                Some(PathKind::Relay) => seen = Some(TrafficPath::Relay),
                None => {}
            }
        }
        seen
    }

    fn hint(&self, key: &PublicKey) -> Option<PeerHint> {
        self.live()
            .into_iter()
            .find(|l| baton_link::Link::local(&**l) == *key)
            .map(|l| self.current_hint(&l))
    }

    async fn set_ticket(
        &self,
        subject: &PublicKey,
        ticket: Option<Vec<u8>>,
    ) -> Result<(), EndpointError> {
        self.hub.lock().expect("hub lock").ticket = ticket.clone().map(|t| (*subject, t));
        let mut result = Ok(());
        for link in self.live() {
            let mine = baton_link::Link::local(&*link) == *subject;
            if link
                .set_relay_ticket(if mine { ticket.clone() } else { None })
                .await
                .is_err()
            {
                result = Err(EndpointError::Unavailable);
            }
        }
        result
    }

    async fn set_group(&self, group: &[u8]) -> Result<(), EndpointError> {
        {
            let mut hub = self.hub.lock().expect("hub lock");
            if hub.group == group {
                return Ok(());
            }
            hub.group = group.to_vec();
        }
        self.replan().await
    }
}

#[cfg(test)]
mod tests;
