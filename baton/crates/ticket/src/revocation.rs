use serde::{Deserialize, Serialize};

use crate::envelope::{self, ENVELOPE_OVERHEAD};
use crate::{Domain, Ticket, TicketError, decode_exact, strictly_ascending};

/// The snapshot version this crate writes and accepts.
pub const REVOCATIONS_VERSION: u8 = 1;

/// The largest signed snapshot accepted, in bytes.
pub const MAX_REVOCATIONS: usize = 1024 * 1024;

/// The most ticket ids one snapshot lists.
pub const MAX_REVOKED_TICKETS: usize = 32_768;

/// The most holders one snapshot lists.
pub const MAX_REVOKED_HOLDERS: usize = 16_384;

/// A signed, numbered list of revocations, which replaces the previous one as a whole.
///
/// Rules ([`Revocations::check`]): version [`REVOCATIONS_VERSION`]; `number` at least 1; ticket
/// ids strictly ascending, at most [`MAX_REVOKED_TICKETS`]; holders strictly ascending by handle,
/// at most [`MAX_REVOKED_HOLDERS`]. An edge installs a snapshot only with a number at least the
/// one it holds ([`crate::Verifier::install_revocations`]), so an old snapshot cannot be replayed
/// to revive a ticket.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Revocations {
    /// The snapshot version; [`REVOCATIONS_VERSION`].
    pub version: u8,
    /// Rises by at least one with every change of content.
    pub number: u64,
    /// When the signer built it, milliseconds since the Unix epoch.
    pub issued_at: u64,
    /// Revoked ticket ids.
    pub tickets: Vec<[u8; 16]>,
    /// Revoked holders: `(holder, before)` revokes every ticket of that holder issued before
    /// `before`, so tickets issued after a holder pays again are not caught.
    pub holders: Vec<([u8; 16], u64)>,
}

impl Revocations {
    /// The empty snapshot an edge starts from: number 0, which no signed snapshot carries.
    pub fn empty() -> Self {
        Self {
            version: REVOCATIONS_VERSION,
            number: 0,
            issued_at: 0,
            tickets: Vec::new(),
            holders: Vec::new(),
        }
    }

    /// Checks every rule of the body, without the signature.
    pub fn check(&self) -> Result<(), TicketError> {
        if self.version != REVOCATIONS_VERSION {
            return Err(TicketError::UnknownVersion(self.version));
        }
        if self.number == 0 {
            return Err(TicketError::Invalid("snapshot number"));
        }
        if self.tickets.len() > MAX_REVOKED_TICKETS || self.holders.len() > MAX_REVOKED_HOLDERS {
            return Err(TicketError::Invalid("snapshot size"));
        }
        if !strictly_ascending(self.tickets.iter()) {
            return Err(TicketError::Invalid("ticket order"));
        }
        if !strictly_ascending(self.holders.iter().map(|(h, _)| h)) {
            return Err(TicketError::Invalid("holder order"));
        }
        Ok(())
    }

    /// Whether this snapshot revokes `ticket`: its id is listed, or its holder is listed with a
    /// `before` later than the ticket's `issued_at`.
    pub fn revokes(&self, ticket: &Ticket) -> bool {
        if self.tickets.binary_search(&ticket.id).is_ok() {
            return true;
        }
        self.holders
            .binary_search_by(|(h, _)| h.cmp(&ticket.holder))
            .is_ok_and(|i| ticket.issued_at < self.holders[i].1)
    }
}

/// The body bytes to sign for `snapshot`, after [`Revocations::check`];
/// [`TicketError::TooLarge`] past [`MAX_REVOCATIONS`].
pub fn encode_revocations_body(snapshot: &Revocations) -> Result<Vec<u8>, TicketError> {
    snapshot.check()?;
    let body = postcard::to_stdvec(snapshot).map_err(|_| TicketError::Malformed)?;
    if body.len() + ENVELOPE_OVERHEAD > MAX_REVOCATIONS {
        return Err(TicketError::TooLarge);
    }
    Ok(body)
}

/// Accepts a signed snapshot only if the signer key is valid and not weak, the envelope opens
/// under the domain's revocations context, the version is known and the body decodes without trailing
/// bytes and passes [`Revocations::check`]. Whether it may replace what an edge holds is the
/// [`crate::Verifier`]'s business.
pub fn verify_revocations(
    domain: &Domain,
    bytes: &[u8],
    signer: &[u8; 32],
) -> Result<Revocations, TicketError> {
    let key = envelope::verifying_key(signer)?;
    verify_with(domain, bytes, &key)
}

pub(crate) fn verify_with(
    domain: &Domain,
    bytes: &[u8],
    key: &ed25519_dalek::VerifyingKey,
) -> Result<Revocations, TicketError> {
    let body = envelope::open(bytes, MAX_REVOCATIONS, key, &domain.revocations_context())?;
    let version = *body.first().ok_or(TicketError::Malformed)?;
    if version != REVOCATIONS_VERSION {
        return Err(TicketError::UnknownVersion(version));
    }
    let snapshot: Revocations = decode_exact(&body)?;
    snapshot.check()?;
    Ok(snapshot)
}
