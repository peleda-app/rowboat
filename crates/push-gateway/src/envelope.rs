use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::WireError;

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

pub(crate) fn envelope(body: Vec<u8>, signature: [u8; 64]) -> Vec<u8> {
    postcard::to_stdvec(&Wire {
        body,
        signature: signature.to_vec(),
    })
    .expect("postcard encoding of bytes cannot fail")
}

fn signed_message(context: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(context.len() + body.len());
    m.extend_from_slice(context);
    m.extend_from_slice(body);
    m
}

fn verifying_key(key: &[u8; 32]) -> Result<VerifyingKey, EnvelopeError> {
    let vk = VerifyingKey::from_bytes(key).map_err(|_| EnvelopeError::BadKey)?;
    if vk.is_weak() {
        return Err(EnvelopeError::BadKey);
    }
    Ok(vk)
}

fn open(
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

/// Opens an envelope whose body names its own signer: `key_of` reads the claimed key from the
/// unverified body, then the envelope must verify strictly under that key and `context`, and
/// only the verified body is returned. Never panics.
pub fn open_self_signed(
    bytes: &[u8],
    max: usize,
    context: &[u8],
    key_of: impl FnOnce(&[u8]) -> Result<[u8; 32], WireError>,
) -> Result<Vec<u8>, WireError> {
    if bytes.len() > max {
        return Err(WireError::TooLarge);
    }
    let peek: Wire = crate::decode_exact(bytes)?;
    let key = key_of(&peek.body)?;
    let vk = verifying_key(&key)?;
    let body = open(bytes, max, &vk, context)?;
    if body != peek.body {
        return Err(WireError::Malformed);
    }
    Ok(body)
}
