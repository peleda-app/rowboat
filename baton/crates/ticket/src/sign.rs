use ed25519_dalek::{Signer, SigningKey};

use crate::envelope::{envelope, signed_message};
use crate::{
    Domain, Revocations, Ticket, TicketError, encode_revocations_body, encode_ticket_body,
};

/// Signs `ticket` with `key` under `domain` and returns the transported bytes, after the checks
/// of [`encode_ticket_body`]: what an issuer hands out and what [`crate::verify_ticket`] accepts.
pub fn sign_ticket(
    domain: &Domain,
    key: &SigningKey,
    ticket: &Ticket,
) -> Result<Vec<u8>, TicketError> {
    let body = encode_ticket_body(ticket)?;
    let sig = key.sign(&signed_message(&domain.ticket_context(), &body));
    Ok(envelope(body, sig.to_bytes()))
}

/// Signs `snapshot` with `key` under `domain` and returns the transported bytes, after the
/// checks of [`encode_revocations_body`].
pub fn sign_revocations(
    domain: &Domain,
    key: &SigningKey,
    snapshot: &Revocations,
) -> Result<Vec<u8>, TicketError> {
    let body = encode_revocations_body(snapshot)?;
    let sig = key.sign(&signed_message(&domain.revocations_context(), &body));
    Ok(envelope(body, sig.to_bytes()))
}
