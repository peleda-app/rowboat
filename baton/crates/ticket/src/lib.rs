//! Edge tickets: what an edge server checks instead of keeping accounts.
//!
//! A [`Ticket`] binds a member or node key to an entitlement (a plan and the limits it grants per
//! service) for a short window. A signer issues it; an edge verifies it offline with the signer's
//! public key through a [`Verifier`], which also holds the latest signed [`Revocations`] snapshot
//! and refuses an older one. When the transport does not already prove the subject key, the
//! client signs a [`presentation_message`] over a challenge the edge chose.
//!
//! Every signed object uses one envelope: the transported bytes are
//! `postcard(Wire { body, signature })`, the body is the postcard encoding of the object (its
//! first byte is the version), and the signature is a 64-byte Ed25519 signature over
//! `context || body` checked with `verify_strict` under a non-weak key. Each kind has its own
//! context, built from the application's [`Domain`] (`<domain>/ticket/v1\0`,
//! `<domain>/revocations/v1\0`, `<domain>/present/v1\0`, and the fleet's in `baton-fleet`), so
//! bytes signed as one kind, or for another application, never pass as another.
//!
//! Keys are 32-byte arrays, times are milliseconds since the Unix epoch, services and limits are
//! numeric codes ([`service`], [`limit`]). Nothing here does I/O.

mod domain;
pub mod envelope;
mod present;
mod revocation;
mod sign;
mod ticket;
mod verifier;

#[cfg(test)]
mod tests;

pub use domain::{Domain, MAX_DOMAIN};
pub use present::{MAX_AUDIENCE, presentation_message, verify_presentation};
pub use revocation::{
    MAX_REVOCATIONS, MAX_REVOKED_HOLDERS, MAX_REVOKED_TICKETS, REVOCATIONS_VERSION, Revocations,
    encode_revocations_body, verify_revocations,
};
pub use sign::{sign_revocations, sign_ticket};
pub use ticket::{
    DEFAULT_SKEW_MS, Grant, Limit, MAX_GRANTS, MAX_LIMITS, MAX_PLAN, MAX_TICKET, MAX_TICKET_TTL_MS,
    Subject, TICKET_VERSION, Ticket, encode_ticket_body, ticket_digest, verify_ticket,
    verify_ticket_for,
};
pub use verifier::{Admission, Installed, Verifier};

/// Service codes a [`Grant`] names. Unknown codes are kept and ignored by edges that do not
/// serve them, so a new service never invalidates tickets older edges see.
pub mod service {
    /// The relay: traffic between devices beyond the free rendezvous cap.
    pub const RELAY: u16 = 1;
    /// The push gateway.
    pub const PUSH: u16 = 2;
    /// The blind sync service.
    pub const SYNC: u16 = 3;
    /// Booking pages.
    pub const TIMESLOT: u16 = 4;
    /// Shared files.
    pub const SHARE: u16 = 5;
    /// The AI gateway.
    pub const AI: u16 = 6;
}

/// Limit codes inside a [`Grant`]. What a limit means for a service is the service's business;
/// the verifier only carries the numbers.
pub mod limit {
    /// Sustained traffic, bytes per second.
    pub const RATE_BYTES_PER_SEC: u16 = 1;
    /// Traffic per calendar month, bytes.
    pub const MONTHLY_BYTES: u16 = 2;
    /// Stored data, bytes.
    pub const STORAGE_BYTES: u16 = 3;
    /// Requests per hour.
    pub const REQUESTS_PER_HOUR: u16 = 4;
    /// Items held at once (registrations, pages, shares).
    pub const ITEMS: u16 = 5;
}

/// Why a signed object, a presentation or a snapshot update was refused.
///
/// `Display` names the kind of failure only, never content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TicketError {
    /// Larger than the kind's maximum.
    #[error("too large")]
    TooLarge,
    /// Not a well-formed envelope or body, including trailing bytes and a signature that is not
    /// 64 bytes.
    #[error("malformed")]
    Malformed,
    /// A key is not a valid, non-weak Ed25519 public key.
    #[error("bad public key")]
    BadKey,
    /// The signature does not verify under the expected key and context.
    #[error("bad signature")]
    BadSignature,
    /// A version this build does not know.
    #[error("unknown version {0}")]
    UnknownVersion(u8),
    /// The body breaks a rule of its kind (ordering, uniqueness, a cap, a field's syntax); the
    /// text names the rule.
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// The window ends before it starts, or is longer than the kind allows.
    #[error("validity window out of bounds")]
    BadWindow,
    /// The window is over.
    #[error("expired")]
    Expired,
    /// The window starts in the future beyond the allowed skew.
    #[error("not yet valid")]
    NotYetValid,
    /// The ticket is for another key than the one presented.
    #[error("ticket for another subject")]
    WrongSubject,
    /// The ticket grants nothing for the service asked about.
    #[error("no grant for this service")]
    NoGrant,
    /// The installed revocation snapshot revokes the ticket.
    #[error("revoked")]
    Revoked,
    /// A revocation snapshot older than the one installed (or than the floor the verifier was
    /// built with).
    #[error("snapshot rollback")]
    Rollback,
    /// A revocation snapshot with the installed number but different content.
    #[error("snapshot conflict")]
    Conflict,
}

impl From<envelope::EnvelopeError> for TicketError {
    fn from(e: envelope::EnvelopeError) -> Self {
        match e {
            envelope::EnvelopeError::TooLarge => TicketError::TooLarge,
            envelope::EnvelopeError::Malformed => TicketError::Malformed,
            envelope::EnvelopeError::BadKey => TicketError::BadKey,
            envelope::EnvelopeError::BadSignature => TicketError::BadSignature,
        }
    }
}

pub(crate) fn decode_exact<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, TicketError> {
    match postcard::take_from_bytes::<T>(bytes) {
        Ok((value, [])) => Ok(value),
        _ => Err(TicketError::Malformed),
    }
}

pub(crate) fn strictly_ascending<T: Ord>(items: impl IntoIterator<Item = T>) -> bool {
    let mut prev: Option<T> = None;
    for item in items {
        if let Some(p) = &prev
            && *p >= item
        {
            return false;
        }
        prev = Some(item);
    }
    true
}
