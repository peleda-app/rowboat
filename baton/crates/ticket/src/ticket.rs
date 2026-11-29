use serde::{Deserialize, Serialize};

use crate::envelope::{self, ENVELOPE_OVERHEAD};
use crate::{Domain, TicketError, decode_exact, strictly_ascending};

/// The ticket version this crate writes and accepts.
pub const TICKET_VERSION: u8 = 1;

/// The largest signed ticket accepted, in bytes.
pub const MAX_TICKET: usize = 1024;

/// The longest window a ticket may carry: 31 days, in milliseconds.
pub const MAX_TICKET_TTL_MS: u64 = 31 * 24 * 60 * 60 * 1000;

/// The clock skew tolerated between the signer and an edge: 5 minutes, in milliseconds.
pub const DEFAULT_SKEW_MS: u64 = 5 * 60 * 1000;

/// The most grants one ticket carries.
pub const MAX_GRANTS: usize = 8;

/// The most limits one grant carries.
pub const MAX_LIMITS: usize = 8;

/// The longest plan id, in bytes.
pub const MAX_PLAN: usize = 32;

/// The key a ticket is bound to.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum Subject {
    /// A member key of a person's group (a device).
    Member([u8; 32]),
    /// A node key (a person's own server or another node of the group).
    Node([u8; 32]),
}

impl Subject {
    /// The public key bytes, whichever kind.
    pub fn key(&self) -> &[u8; 32] {
        match self {
            Subject::Member(k) | Subject::Node(k) => k,
        }
    }
}

/// One numeric limit of a grant.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Limit {
    /// The limit code ([`crate::limit`]).
    pub code: u16,
    /// The value, in the unit the code names.
    pub value: u64,
}

/// What a ticket grants for one service.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Grant {
    /// The service code ([`crate::service`]).
    pub service: u16,
    /// Limits sorted by code, unique, at most [`MAX_LIMITS`].
    pub limits: Vec<Limit>,
}

impl Grant {
    /// The value of the limit with `code`, if the grant sets it.
    pub fn limit(&self, code: u16) -> Option<u64> {
        self.limits
            .binary_search_by_key(&code, |l| l.code)
            .ok()
            .map(|i| self.limits[i].value)
    }
}

/// What a ticket says.
///
/// Rules ([`Ticket::check`]): version [`TICKET_VERSION`]; a plan id of 1 to [`MAX_PLAN`] bytes
/// of `[a-z0-9_-]`; 1 to [`MAX_GRANTS`] grants sorted by service, unique, each with limits sorted
/// by code and unique; `issued_at <= not_before < expires_at` and `expires_at - not_before` at
/// most [`MAX_TICKET_TTL_MS`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Ticket {
    /// The ticket version; [`TICKET_VERSION`].
    pub version: u8,
    /// A random id, unique per issued ticket: the handle for revocation and audit.
    pub id: [u8; 16],
    /// A pseudonymous handle of the paying holder, the same for every ticket of one holder and
    /// meaningless to anyone without the signer's records. Edges count usage and apply holder
    /// revocations by it.
    pub holder: [u8; 16],
    /// The key the ticket is bound to.
    pub subject: Subject,
    /// The plan the entitlement names.
    pub plan: String,
    /// What the ticket grants, per service.
    pub grants: Vec<Grant>,
    /// When the signer issued it, milliseconds since the Unix epoch.
    pub issued_at: u64,
    /// Not valid before this time.
    pub not_before: u64,
    /// Not valid at or after this time.
    pub expires_at: u64,
}

impl Ticket {
    /// Checks every rule of the body, without the signature or the clock.
    pub fn check(&self) -> Result<(), TicketError> {
        if self.version != TICKET_VERSION {
            return Err(TicketError::UnknownVersion(self.version));
        }
        let plan_ok = !self.plan.is_empty()
            && self.plan.len() <= MAX_PLAN
            && self
                .plan
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if !plan_ok {
            return Err(TicketError::Invalid("plan"));
        }
        if self.grants.is_empty() || self.grants.len() > MAX_GRANTS {
            return Err(TicketError::Invalid("grant count"));
        }
        if !strictly_ascending(self.grants.iter().map(|g| g.service)) {
            return Err(TicketError::Invalid("grant order"));
        }
        for g in &self.grants {
            if g.limits.len() > MAX_LIMITS {
                return Err(TicketError::Invalid("limit count"));
            }
            if !strictly_ascending(g.limits.iter().map(|l| l.code)) {
                return Err(TicketError::Invalid("limit order"));
            }
        }
        if self.issued_at > self.not_before
            || self.expires_at <= self.not_before
            || self.expires_at - self.not_before > MAX_TICKET_TTL_MS
        {
            return Err(TicketError::BadWindow);
        }
        Ok(())
    }

    /// The grant for `service`, if any.
    pub fn grant(&self, service: u16) -> Option<&Grant> {
        self.grants
            .binary_search_by_key(&service, |g| g.service)
            .ok()
            .map(|i| &self.grants[i])
    }
}

/// The body bytes to sign for `ticket`, after [`Ticket::check`]; [`TicketError::TooLarge`] when
/// the signed ticket would exceed [`MAX_TICKET`]. Every signer signs exactly these bytes under
/// the domain's ticket context.
pub fn encode_ticket_body(ticket: &Ticket) -> Result<Vec<u8>, TicketError> {
    ticket.check()?;
    let body = postcard::to_stdvec(ticket).map_err(|_| TicketError::Malformed)?;
    if body.len() + ENVELOPE_OVERHEAD > MAX_TICKET {
        return Err(TicketError::TooLarge);
    }
    Ok(body)
}

/// A 32-byte digest of the transported ticket bytes, which a presentation signs: BLAKE3 with the
/// derived key `<domain> ticket digest v1`.
pub fn ticket_digest(domain: &Domain, bytes: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(&domain.derive_context("ticket digest"));
    h.update(bytes);
    *h.finalize().as_bytes()
}

/// Accepts a signed ticket only if every check passes, in this order: the signer key is valid
/// and not weak, the envelope opens under the domain's ticket context (size, shape, strict signature),
/// version [`TICKET_VERSION`], a body without trailing bytes that passes [`Ticket::check`],
/// `not_before <= now + DEFAULT_SKEW_MS`, `now < expires_at`. Revocation and the subject are the
/// [`crate::Verifier`]'s and [`verify_ticket_for`]'s business.
pub fn verify_ticket(
    domain: &Domain,
    bytes: &[u8],
    signer: &[u8; 32],
    now: u64,
) -> Result<Ticket, TicketError> {
    let key = envelope::verifying_key(signer)?;
    verify_with(domain, bytes, &key, now)
}

pub(crate) fn verify_with(
    domain: &Domain,
    bytes: &[u8],
    key: &ed25519_dalek::VerifyingKey,
    now: u64,
) -> Result<Ticket, TicketError> {
    let body = envelope::open(bytes, MAX_TICKET, key, &domain.ticket_context())?;
    let version = *body.first().ok_or(TicketError::Malformed)?;
    if version != TICKET_VERSION {
        return Err(TicketError::UnknownVersion(version));
    }
    let ticket: Ticket = decode_exact(&body)?;
    ticket.check()?;
    if ticket.not_before > now.saturating_add(DEFAULT_SKEW_MS) {
        return Err(TicketError::NotYetValid);
    }
    if now >= ticket.expires_at {
        return Err(TicketError::Expired);
    }
    Ok(ticket)
}

/// [`verify_ticket`], then refuses a ticket for any subject but `subject`
/// ([`TicketError::WrongSubject`]): a valid ticket of another key never admits.
pub fn verify_ticket_for(
    domain: &Domain,
    bytes: &[u8],
    signer: &[u8; 32],
    subject: &Subject,
    now: u64,
) -> Result<Ticket, TicketError> {
    let ticket = verify_ticket(domain, bytes, signer, now)?;
    if &ticket.subject != subject {
        return Err(TicketError::WrongSubject);
    }
    Ok(ticket)
}
