//! Relay tickets and link status (NODE.md, "Relays"): the node keeps a relay ticket from its
//! [`TicketSource`] for the key its link uses, checked with [`rowboat_relay::accept`] against the
//! pinned signer under Peleda's edge domain, hands it to its endpoints, renews it at
//! [`rowboat_relay::renew_at`] and reports what the link is doing.

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use rowboat_api::{LinkStatus, PeerLink, PeerPath, RelayKind, RelayTicket};
use rowboat_endpoint::{Relays, TrafficPath};
use rowboat_relay::{TicketSource, TicketSourceError, accept, renew_at, retry_after};
use tokio::sync::watch;

use crate::boot::Core;

/// Where the node gets relay tickets and the key they must be signed with.
#[derive(Clone)]
pub struct RelayTickets {
    /// The ticket source (`rowboat-relay-http` against the portal; `rowboat-relay-memory` in
    /// tests).
    pub source: Arc<dyn TicketSource>,
    /// The public key of the edge signer tickets must verify under (Peleda's edge key).
    pub signer: [u8; 32],
}

/// Tickets from the portal API (`rowboat-relay-http`): where it is, what tickets verify under,
/// and the session the app lends for registering the node's key, if any.
#[derive(Debug, Clone)]
pub struct PortalTickets {
    /// The portal and the pinned edge key.
    pub config: rowboat_relay_http::PortalConfig,
    /// The signed-in session; without one, a key the portal does not know gets no tickets until
    /// the app registers it.
    pub session: Option<rowboat_relay_http::PortalSession>,
}

pub(crate) fn portal(
    p: PortalTickets,
    membership: &rowboat_group::Membership,
    clock: Arc<dyn crate::Clock>,
) -> Result<RelayTickets, crate::BuildError> {
    let signer = p.config.signer;
    let source = rowboat_relay_http::HttpTickets::new(
        p.config,
        membership.keys().identity.secret_bytes(),
        membership.genesis_hash(),
        Arc::new(move || u64::try_from(clock.now_ms()).unwrap_or(0)),
    )
    .map_err(|_| crate::BuildError::PortalTickets)?;
    source.set_session(p.session);
    Ok(RelayTickets {
        source: Arc::new(source),
        signer,
    })
}

impl std::fmt::Debug for RelayTickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayTickets").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Held {
    #[default]
    None,
    NoEntitlement,
    Valid {
        expires_at: u64,
    },
    Expired,
    Refused,
}

/// The node's relay side: the configured ticket source and what it last gave.
#[derive(Default)]
pub(crate) struct Relay {
    pub tickets: Option<RelayTickets>,
    held: Mutex<Held>,
}

impl Relay {
    pub fn new(tickets: Option<RelayTickets>) -> Self {
        Self {
            tickets,
            held: Mutex::new(Held::None),
        }
    }

    fn held(&self) -> Held {
        *self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set(&self, h: Held) {
        *self.held.lock().unwrap_or_else(|e| e.into_inner()) = h;
    }
}

fn now(core: &Core) -> u64 {
    u64::try_from(core.clock.now_ms()).unwrap_or(0)
}

/// One renewal step at `now`: asks the source when the held ticket is due (or there is none),
/// installs an accepted ticket on the endpoints, and returns when to look again (milliseconds
/// since the Unix epoch) and the updated failure count.
async fn step(
    core: &Core,
    relays: &Arc<dyn Relays>,
    tickets: &RelayTickets,
    subject: &baton_identity::PublicKey,
    due: u64,
    failures: u32,
) -> (u64, u32) {
    let at = now(core);
    if let Held::Valid { expires_at } = core.relay.held()
        && at >= expires_at
    {
        core.relay.set(Held::Expired);
        let _ = relays.set_ticket(subject, None).await;
    }
    if at < due {
        return (due, failures);
    }
    let expires = match core.relay.held() {
        Held::Valid { expires_at } => Some(expires_at),
        _ => None,
    };
    let key = subject.to_bytes();
    let result = match tickets.source.ticket(&key).await {
        Ok(bytes) => {
            accept(&rowboat_edge::domain(), &tickets.signer, &key, &bytes, at).map(|t| (t, bytes))
        }
        Err(e) => Err(e),
    };
    match result {
        Ok((ticket, bytes)) => {
            if relays.set_ticket(subject, Some(bytes)).await.is_err() {
                return (at + retry_after(failures, at, expires), failures + 1);
            }
            core.relay.set(Held::Valid {
                expires_at: ticket.expires_at,
            });
            (renew_at(&ticket).max(at + 1), 0)
        }
        Err(TicketSourceError::NoEntitlement) => {
            core.relay.set(Held::NoEntitlement);
            let _ = relays.set_ticket(subject, None).await;
            (at + rowboat_relay::RETRY_MAX_MS, 0)
        }
        Err(TicketSourceError::Refused(_)) => {
            if expires.is_none() {
                core.relay.set(Held::Refused);
            }
            (at + retry_after(failures, at, expires), failures + 1)
        }
        Err(TicketSourceError::Unavailable) => {
            (at + retry_after(failures, at, expires), failures + 1)
        }
    }
}

/// Keeps a relay ticket while the node runs: the first one at once, renewals at
/// [`rowboat_relay::renew_at`], retries with [`rowboat_relay::retry_after`]. Looks at the clock
/// every `tick`, so a node whose clock jumps (or a test's manual clock) renews within one tick.
pub(crate) async fn keep_ticket(
    core: Weak<Core>,
    relays: Arc<dyn Relays>,
    tick: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let Some(c) = core.upgrade() else { return };
    let Some(tickets) = c.relay.tickets.clone() else {
        return;
    };
    let Ok(m) = c.group.membership() else { return };
    let subject = m.keys().identity.public();
    drop(m);
    drop(c);
    let mut due = 0u64;
    let mut failures = 0u32;
    loop {
        {
            let Some(c) = core.upgrade() else { return };
            (due, failures) = step(&c, &relays, &tickets, &subject, due, failures).await;
        }
        tokio::select! {
            _ = tokio::time::sleep(tick) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
    }
}

/// How often the node looks whether its link moved (relay failover, a rebind): about the relay
/// failover delay, so peers learn the new place within one more.
pub(crate) const HINT_EVERY: Duration = Duration::from_secs(15);

/// Re-announces the link's hint to the group whenever it changes, every `tick`.
pub(crate) async fn follow_hint(
    group: Arc<crate::group::NodeGroup>,
    tick: Duration,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(tick) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
        group.refresh_hint().await;
    }
}

/// What [`rowboat_api::NodeApi::link_status`] answers.
pub(crate) fn status(core: &Core) -> LinkStatus {
    let relays = core.group.relays();
    let state = relays.as_ref().map(|r| r.status()).unwrap_or_default();
    let ticket = match core.relay.held() {
        Held::Valid { expires_at } => RelayTicket::Valid {
            expires_at: i64::try_from(expires_at).unwrap_or(i64::MAX),
        },
        Held::NoEntitlement => RelayTicket::NoEntitlement,
        Held::Expired => RelayTicket::Expired,
        Held::Refused => RelayTicket::Refused,
        Held::None => RelayTicket::None,
    };
    let peers = core
        .group
        .membership()
        .map(|m| {
            m.counting_peers()
                .into_iter()
                .filter(|p| *p != m.node())
                .map(|p| PeerLink {
                    node_id: p.node_id().as_str().to_owned(),
                    path: match relays.as_ref().and_then(|r| r.path(&p)) {
                        Some(TrafficPath::Direct) => PeerPath::Direct,
                        Some(TrafficPath::Relay) => PeerPath::Relay,
                        None => PeerPath::Idle,
                    },
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut peers = peers;
    peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    LinkStatus {
        relay: match (&state.relay, state.own) {
            (None, _) => RelayKind::None,
            (Some(_), true) => RelayKind::Own,
            (Some(_), false) => RelayKind::Fleet,
        },
        relay_url: state.relay,
        relay_connected: state.connected,
        ticket,
        peers,
    }
}
