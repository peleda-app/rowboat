//! The contract of the relay ticket source and the checks a node runs on what it returns.
//!
//! A node presents a relay ticket to Peleda's fleet relays to lift the free tier's cap. It gets
//! one from a [`TicketSource`] (the portal API's renewal route in `rowboat-relay-http`; an
//! in-memory source in tests and development), checks it with [`accept`] against the pinned
//! signer key and its own key, and renews it at [`renew_at`], well before it expires. Nothing
//! here does I/O; the node runs the schedule.

#[cfg(feature = "testing")]
pub mod testing;

use async_trait::async_trait;
use baton_ticket::{Domain, Subject, Ticket, TicketError, service};

/// The earliest a renewal starts before expiry, whatever the window: one day.
pub const RENEW_LEAD_MS: u64 = 24 * 60 * 60 * 1000;

/// The shortest wait between two attempts after a failure: one minute.
pub const RETRY_MIN_MS: u64 = 60 * 1000;

/// The longest wait between two attempts after a failure: one hour.
pub const RETRY_MAX_MS: u64 = 60 * 60 * 1000;

/// Why a source gave no ticket, or a ticket was refused.
///
/// `Display` names the kind of failure only.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TicketSourceError {
    /// The holder has no entitlement to the relay (no subscription, or it lapsed). Retrying
    /// helps only after the person subscribes.
    #[error("no relay entitlement")]
    NoEntitlement,
    /// The source could not be reached or failed; retry later.
    #[error("ticket source unavailable")]
    Unavailable,
    /// The source returned a ticket the node refused ([`accept`]); the rule is named.
    #[error("ticket refused: {0}")]
    Refused(TicketError),
}

/// Where a node gets relay tickets.
///
/// Guarantees (checked by [`testing::ticket_source`]): a ticket returned for `subject` passes
/// [`accept`] for that subject at the time it is returned (signed by the source's signer, bound to
/// exactly that key as `Subject::Node`, granting the relay, its window open); a subject without an
/// entitlement gets [`TicketSourceError::NoEntitlement`]; calls are safe from many tasks at once
/// and never block on each other beyond the source's own latency.
#[async_trait]
pub trait TicketSource: Send + Sync {
    /// A fresh relay ticket for the node whose link key is `subject`, as transported bytes. It must
    /// be bound to `Subject::Node(subject)`: relays admit a node's ticket only for the key its
    /// relay handshake proved, and a `Subject::Member` ticket is served at the free rate.
    async fn ticket(&self, subject: &[u8; 32]) -> Result<Vec<u8>, TicketSourceError>;

    /// A fresh blind sync ticket for the same node, passing [`accept_sync`] for `subject`. A
    /// source that issues none answers [`TicketSourceError::NoEntitlement`], as the default does.
    async fn sync_ticket(&self, subject: &[u8; 32]) -> Result<Vec<u8>, TicketSourceError> {
        let _ = subject;
        Err(TicketSourceError::NoEntitlement)
    }
}

/// Accepts a relay ticket for the key `subject` at `now` only if every check passes: it verifies
/// under `signer` in `domain` (signature, shape, window, see `baton_ticket::verify_ticket`), it is
/// bound to `Subject::Node(subject)` (a member-bound ticket for the same key bytes is refused, as
/// relays refuse it), and it grants [`service::RELAY`]. The checks run before the caller keeps or
/// presents anything.
pub fn accept(
    domain: &Domain,
    signer: &[u8; 32],
    subject: &[u8; 32],
    bytes: &[u8],
    now: u64,
) -> Result<Ticket, TicketSourceError> {
    accept_for(domain, signer, subject, service::RELAY, bytes, now)
}

/// [`accept`] for a blind sync ticket: the same checks, granting [`service::SYNC`].
pub fn accept_sync(
    domain: &Domain,
    signer: &[u8; 32],
    subject: &[u8; 32],
    bytes: &[u8],
    now: u64,
) -> Result<Ticket, TicketSourceError> {
    accept_for(domain, signer, subject, service::SYNC, bytes, now)
}

/// The checks of [`accept`] for any service code: verified under `signer` in `domain`, bound to
/// `Subject::Node(subject)`, granting `service`.
pub fn accept_for(
    domain: &Domain,
    signer: &[u8; 32],
    subject: &[u8; 32],
    service: u16,
    bytes: &[u8],
    now: u64,
) -> Result<Ticket, TicketSourceError> {
    let ticket = baton_ticket::verify_ticket(domain, bytes, signer, now)
        .map_err(TicketSourceError::Refused)?;
    if ticket.subject != Subject::Node(*subject) {
        return Err(TicketSourceError::Refused(TicketError::WrongSubject));
    }
    if ticket.grant(service).is_none() {
        return Err(TicketSourceError::Refused(TicketError::NoGrant));
    }
    Ok(ticket)
}

/// When to renew `ticket`: after three quarters of its window, and no later than
/// [`RENEW_LEAD_MS`] before it expires (but never before it starts). Equal tickets give equal
/// times.
pub fn renew_at(ticket: &Ticket) -> u64 {
    let window = ticket.expires_at.saturating_sub(ticket.not_before);
    let quarter = ticket.not_before.saturating_add(window - window / 4);
    let lead = ticket.expires_at.saturating_sub(RENEW_LEAD_MS);
    quarter.min(lead).max(ticket.not_before)
}

/// How long to wait before attempt `failures + 1` after `failures` failed attempts in a row:
/// [`RETRY_MIN_MS`] doubling up to [`RETRY_MAX_MS`], and never past `expires_at` minus `now` when
/// a held ticket is about to run out (so the last attempts come before it does).
pub fn retry_after(failures: u32, now: u64, expires_at: Option<u64>) -> u64 {
    let backoff = RETRY_MIN_MS
        .saturating_mul(1u64 << failures.min(20))
        .min(RETRY_MAX_MS);
    match expires_at {
        Some(e) if e > now => backoff.min(((e - now) / 2).max(RETRY_MIN_MS / 4)),
        _ => backoff,
    }
}

#[cfg(test)]
mod tests;
