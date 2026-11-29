//! The contract of the factory of link endpoints.
//!
//! The node binds one long-lived endpoint for its own identity (trusting what its group log
//! allows) and a short-lived one with an ephemeral identity for every pairing invite (trusting
//! anyone while the invite is pending). [`Endpoints::bind`] gives a [`baton_link::Link`] and the
//! [`PeerHint`] other nodes dial it with; which transport is behind it is the composition root's
//! choice (`rowboat-endpoint-iroh`, or `rowboat-endpoint-memory` in tests).

#[cfg(feature = "testing")]
pub mod testing;

use std::sync::Arc;

use async_trait::async_trait;
use baton_identity::{Identity, PublicKey};
use baton_link::{Link, PeerHint, Trust};

/// Why an endpoint could not be bound. Carries no address or key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    /// The transport could not bind (no socket, no runtime, a bad configuration). May be retried.
    #[error("the endpoint could not be bound")]
    Unavailable,
    /// The factory was shut down.
    #[error("the endpoint factory is closed")]
    Closed,
}

/// A bound endpoint.
pub struct Endpoint {
    /// The link, keyed by the identity it was bound for.
    pub link: Arc<dyn Link>,
    /// Where peers reach it: given to their [`Link::add_hint`] for this endpoint's key, it lets
    /// every other endpoint of the same factory (and, for real transports, of the same network)
    /// open streams to it.
    pub hint: PeerHint,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("key", &self.link.local())
            .finish_non_exhaustive()
    }
}

/// How traffic to one peer flows right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficPath {
    /// Directly between the two endpoints.
    Direct,
    /// Through a relay.
    Relay,
}

/// How the relay ticket is used with the current relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TicketUse {
    /// No ticket, or the current relay is the group's own relay, which is never shown one.
    #[default]
    None,
    /// Presented to the current relay. A relay that does not pay for a ticket admits the endpoint
    /// on its free tier without saying so, so the node checks a ticket before it sets it.
    Presented,
}

/// The state of the relay the factory's endpoints keep their home connection to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RelayState {
    /// The relay in use, `None` when relays are off.
    pub relay: Option<String>,
    /// Whether it is the group's own relay (free) rather than one of the fleet's.
    pub own: bool,
    /// Whether the endpoint is connected to it now.
    pub connected: bool,
    /// Whether a ticket is held for the node's link.
    pub ticket_held: bool,
    /// How the ticket is used with the current relay.
    pub ticket: TicketUse,
}

/// The relay side of an endpoint factory: what the node sees and steers about relays.
///
/// Guarantees (checked by [`testing::relays`]): `status`, `path` and `hint` answer at once and
/// never fail; `hint` follows the endpoint (its relay after a failover, its sockets after a
/// rebind); `set_ticket` and `set_group` apply to every endpoint the factory has bound and to
/// every later one, are idempotent, try every endpoint even when one fails, and leave the
/// endpoints usable when they fail.
#[async_trait]
pub trait Relays: Send + Sync {
    /// The state of the home relay of the factory's longest-lived endpoint.
    fn status(&self) -> RelayState;

    /// How traffic to `peer` flows on any of the factory's endpoints: `Direct` when one has a
    /// direct path, `Relay` when only relayed paths exist, `None` without a live connection.
    fn path(&self, peer: &PublicKey) -> Option<TrafficPath>;

    /// Where peers reach the live endpoint whose key is `key` now: the [`Endpoint::hint`] it was
    /// bound with, updated for the relay it moved to and the sockets it holds. `None` when the
    /// factory holds no live endpoint for `key`.
    fn hint(&self, key: &PublicKey) -> Option<PeerHint>;

    /// Sets the relay ticket of the endpoint whose key is `subject` (the node's link), or clears
    /// it with `None`. Only that endpoint presents it, and only to fleet relays (never to the
    /// group's own); endpoints for other keys (pairing endpoints) never see it.
    async fn set_ticket(
        &self,
        subject: &PublicKey,
        ticket: Option<Vec<u8>>,
    ) -> Result<(), EndpointError>;

    /// Sets the group whose id picks the fleet relay by rendezvous hashing, so every device of
    /// the group lands on the same relay.
    async fn set_group(&self, group: &[u8]) -> Result<(), EndpointError>;
}

/// Binds endpoints.
///
/// Guarantees (checked by [`testing::endpoints`]):
///
/// - Every bound link's `local()` is the identity's public key, and it keeps the `Link`
///   contract's guarantees (trust asked on every stream, untrusted peers refused both ways).
/// - The returned hint is enough for another endpoint of the same factory to reach this one.
/// - Endpoints are independent: closing one never affects another, and several may exist at once
///   for different identities.
#[async_trait]
pub trait Endpoints: Send + Sync {
    /// Binds a new endpoint for `identity` that trusts what `trust` allows.
    async fn bind(
        &self,
        identity: &Identity,
        trust: Arc<dyn Trust>,
    ) -> Result<Endpoint, EndpointError>;

    /// The relay side of this factory, when its transport uses relays; `None` (the default) for
    /// transports without them.
    fn relays(&self) -> Option<Arc<dyn Relays>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_carry_no_content() {
        for e in [EndpointError::Unavailable, EndpointError::Closed] {
            let shown = e.to_string();
            assert!(!shown.contains('/') && !shown.contains(':'), "{shown}");
        }
    }
}
