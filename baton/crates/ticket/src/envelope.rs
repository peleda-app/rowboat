//! The signed envelope every edge object shares.
//!
//! `bytes = postcard(Wire { body: Vec<u8>, signature: Vec<u8> })`, the signature a 64-byte
//! Ed25519 signature over `context || body`. Contexts end in a NUL byte and name the kind and
//! version, so no context is a prefix of another and bytes signed for one kind never verify as
//! another.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Why an envelope did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    /// Larger than the caller's maximum.
    #[error("too large")]
    TooLarge,
    /// Not `Wire` without trailing bytes, or a signature that is not 64 bytes.
    #[error("malformed")]
    Malformed,
    /// The key is not a valid, non-weak Ed25519 public key.
    #[error("bad public key")]
    BadKey,
    /// The signature does not verify strictly under the key and context.
    #[error("bad signature")]
    BadSignature,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    body: Vec<u8>,
    signature: Vec<u8>,
}

/// The bytes of the envelope around a body and its signature: [`ENVELOPE_OVERHEAD`] bytes at
/// most on top of the body.
pub fn envelope(body: Vec<u8>, signature: [u8; 64]) -> Vec<u8> {
    postcard::to_stdvec(&Wire {
        body,
        signature: signature.to_vec(),
    })
    .expect("postcard encoding of bytes cannot fail")
}

/// The most bytes the envelope adds to a body: two length prefixes and the signature.
pub const ENVELOPE_OVERHEAD: usize = 80;

/// The message a signer signs for `body` under `context`: the context followed by the body.
pub fn signed_message(context: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(context.len() + body.len());
    m.extend_from_slice(context);
    m.extend_from_slice(body);
    m
}

/// The verifying key for `key`, refusing bytes that are not a curve point and weak
/// (small-order) keys.
pub fn verifying_key(key: &[u8; 32]) -> Result<VerifyingKey, EnvelopeError> {
    let vk = VerifyingKey::from_bytes(key).map_err(|_| EnvelopeError::BadKey)?;
    if vk.is_weak() {
        return Err(EnvelopeError::BadKey);
    }
    Ok(vk)
}

/// Opens an envelope and returns its body, only if every check passes, in this order: at most
/// `max` bytes, `Wire` without trailing bytes, a 64-byte signature that verifies strictly under
/// `key` over `context || body`. The body itself is not decoded.
pub fn open(
    bytes: &[u8],
    max: usize,
    key: &VerifyingKey,
    context: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    if bytes.len() > max {
        return Err(EnvelopeError::TooLarge);
    }
    let wire: Wire = match postcard::take_from_bytes::<Wire>(bytes) {
        Ok((w, [])) => w,
        _ => return Err(EnvelopeError::Malformed),
    };
    let sig: [u8; 64] = wire
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| EnvelopeError::Malformed)?;
    key.verify_strict(
        &signed_message(context, &wire.body),
        &Signature::from_bytes(&sig),
    )
    .map_err(|_| EnvelopeError::BadSignature)?;
    Ok(wire.body)
}
