use rowboat_push::{BUCKETS, MAX_SEALED, PUSH_VERSION as SEALED_VERSION};

use crate::{CODE_LEN, WireError};

/// What a content-free wake hands to the push service: one zero byte. The device fetches from
/// its group when it sees it.
pub const WAKE_PAYLOAD: [u8; 1] = [0];
/// The first byte of a challenge payload.
pub const CHALLENGE_KIND: u8 = 2;
/// Bytes of a challenge payload: kind, issue time, code.
pub const CHALLENGE_LEN: usize = 1 + 8 + CODE_LEN;

/// Bytes of the X-Wing encapsulated key `rowboat_push::seal` writes (HPKE X-Wing, baton-keys).
pub const XWING_ENC: usize = 1120;

const TAG: usize = 16;

/// Whether `bytes` has the shape of a payload `rowboat_push::seal` makes: its version byte, a
/// big-endian encapsulation length of exactly [`XWING_ENC`], and a ciphertext of a padded bucket
/// (256 or 512 bytes) plus the 16-byte tag, so one of exactly two lengths, at most
/// `rowboat_push::MAX_SEALED` and the push services' `MAX_PAYLOAD` in all. The gateway cannot
/// open it; the shape keeps arbitrary data, and lengths that would tell anything about the
/// text, out of the pipe. Never panics.
pub fn sealed_shape_ok(bytes: &[u8]) -> bool {
    if bytes.len() < 3 || bytes.len() > MAX_SEALED || bytes.len() > rowboat_push_send::MAX_PAYLOAD {
        return false;
    }
    if bytes[0] != SEALED_VERSION {
        return false;
    }
    let enc = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
    if enc != XWING_ENC || bytes.len() < 3 + enc {
        return false;
    }
    let ct = bytes.len() - 3 - enc;
    BUCKETS.iter().any(|b| b + TAG == ct)
}

/// A registration challenge as the device receives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge {
    /// When the gateway issued it, Unix milliseconds.
    pub issued_ms: i64,
    /// The code the device sends back in its [`crate::Confirm`].
    pub code: [u8; CODE_LEN],
}

/// The payload pushed to a registering device: [`CHALLENGE_KIND`], the issue time big-endian,
/// the code.
pub fn encode_challenge(c: &Challenge) -> [u8; CHALLENGE_LEN] {
    let mut out = [0u8; CHALLENGE_LEN];
    out[0] = CHALLENGE_KIND;
    out[1..9].copy_from_slice(&c.issued_ms.to_be_bytes());
    out[9..].copy_from_slice(&c.code);
    out
}

/// Reads a challenge payload; exactly [`CHALLENGE_LEN`] bytes starting with
/// [`CHALLENGE_KIND`]. Never panics.
pub fn decode_challenge(bytes: &[u8]) -> Result<Challenge, WireError> {
    if bytes.len() != CHALLENGE_LEN || bytes[0] != CHALLENGE_KIND {
        return Err(WireError::Malformed);
    }
    let mut t = [0u8; 8];
    t.copy_from_slice(&bytes[1..9]);
    let mut code = [0u8; CODE_LEN];
    code.copy_from_slice(&bytes[9..]);
    Ok(Challenge {
        issued_ms: i64::from_be_bytes(t),
        code,
    })
}
