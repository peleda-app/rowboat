//! Peleda's edge domain: the name every edge ticket, revocation snapshot, presentation and fleet
//! document of Peleda's infrastructure is signed under, and the rendezvous hash is keyed with.
//!
//! The formats live in `baton-ticket` and `baton-fleet`; this crate pins them to Peleda's bytes
//! (`peleda-edge/ticket/v1\0` and the others), so a client, the relay, the push gateway and the
//! issuer agree. `tests/vectors/edge.json` holds the shared test vectors every implementation of
//! these formats checks.

use baton_ticket::Domain;

/// The name of Peleda's edge domain.
pub const DOMAIN: &str = "peleda-edge";

/// Peleda's edge domain as a [`Domain`].
pub fn domain() -> Domain {
    Domain::new(DOMAIN).expect("a valid domain")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_contexts_are_peledas() {
        let d = domain();
        assert_eq!(d.ticket_context(), b"peleda-edge/ticket/v1\0");
        assert_eq!(d.revocations_context(), b"peleda-edge/revocations/v1\0");
        assert_eq!(d.present_context(), b"peleda-edge/present/v1\0");
        assert_eq!(baton_fleet::fleet_context(&d), b"peleda-edge/fleet/v1\0");
        assert_eq!(
            d.derive_context("ticket digest"),
            "peleda-edge ticket digest v1"
        );
        assert_eq!(
            d.derive_context("fleet rendezvous"),
            "peleda-edge fleet rendezvous v1"
        );
    }
}
