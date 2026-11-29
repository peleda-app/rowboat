use ed25519_dalek::Signature;

use crate::envelope;
use crate::{Domain, TicketError, ticket_digest};

/// The longest audience (the edge server's name), in bytes.
pub const MAX_AUDIENCE: usize = 253;

/// The message the subject key signs to present `ticket` to the edge named `audience` that
/// chose `challenge`: the domain's present context, the [`ticket_digest`], the challenge, then the
/// audience's length as one byte and the audience. `None` for an empty audience or one longer
/// than [`MAX_AUDIENCE`].
pub fn presentation_message(
    domain: &Domain,
    ticket: &[u8],
    challenge: &[u8; 32],
    audience: &str,
) -> Option<Vec<u8>> {
    if audience.is_empty() || audience.len() > MAX_AUDIENCE {
        return None;
    }
    let context = domain.present_context();
    let mut m = Vec::with_capacity(context.len() + 65 + audience.len());
    m.extend_from_slice(&context);
    m.extend_from_slice(&ticket_digest(domain, ticket));
    m.extend_from_slice(challenge);
    m.push(audience.len() as u8);
    m.extend_from_slice(audience.as_bytes());
    Some(m)
}

/// Accepts a presentation only if `signature` verifies strictly under `subject_key` (valid, not
/// weak) over [`presentation_message`] for exactly these ticket bytes, challenge and audience.
/// A signature for another challenge, another edge or another ticket is refused
/// ([`TicketError::BadSignature`]), so a captured presentation cannot be replayed when the edge
/// picks a fresh random challenge per attempt.
pub fn verify_presentation(
    domain: &Domain,
    subject_key: &[u8; 32],
    ticket: &[u8],
    challenge: &[u8; 32],
    audience: &str,
    signature: &[u8; 64],
) -> Result<(), TicketError> {
    let key = envelope::verifying_key(subject_key)?;
    let message = presentation_message(domain, ticket, challenge, audience)
        .ok_or(TicketError::Invalid("audience"))?;
    key.verify_strict(&message, &Signature::from_bytes(signature))
        .map_err(|_| TicketError::BadSignature)
}
