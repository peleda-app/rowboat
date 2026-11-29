use crate::Signer;
use serde::{Deserialize, Serialize};

use crate::register::{RECEIPT_LABEL, REGISTER_VERSION};
use crate::{
    BindingKeys, MAX_RECEIPT_AGE_MS, MAX_REGISTER, Receipt, SKEW_MS, Target, WireError,
    audience_ok, decode_exact, encode, open_self_signed, sign,
};

/// The context of a [`Revoke`] signature.
pub const REVOKE_CONTEXT: &[u8] = b"alerts-revoke/v1\0";
/// The version of [`Revoke`].
pub const REVOKE_VERSION: u8 = 1;

/// A device withdraws every capability it signed with a start before `before_ms`: after a
/// member's revocation and the sender key's rotation, the old capabilities stop working at
/// once instead of at their expiry. Signed by `device`, which proves its enrollment with a
/// receipt for `target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoke {
    /// [`REVOKE_VERSION`].
    pub v: u8,
    /// The gateway's name.
    pub audience: String,
    /// The group whose capabilities are withdrawn: routes the revoke to the instance serving
    /// the group.
    pub group: [u8; 32],
    /// The device's node key; it signs the revoke.
    pub device: [u8; 32],
    /// A target the device is enrolled for.
    pub target: Target,
    /// The gateway's receipt for `device` and `target`.
    pub receipt: Receipt,
    /// Capabilities of this device starting before this time are refused, Unix milliseconds.
    pub before_ms: i64,
    /// When the device signed, Unix milliseconds.
    pub at_ms: i64,
}

impl Revoke {
    /// The signed bytes.
    pub fn sign(&self, key: &impl Signer) -> Vec<u8> {
        sign(key, REVOKE_CONTEXT, encode(self))
    }
}

/// Accepts a signed [`Revoke`] for the gateway named `audience` at `now_ms`: at most
/// [`MAX_REGISTER`] bytes, signed by the key it names, the known version, this audience, a
/// well-formed target, signed within [`SKEW_MS`] of now, `before_ms` no later than the signing
/// time plus the skew, and a receipt issued under one of `keys` for exactly this device and
/// target, at most [`MAX_RECEIPT_AGE_MS`] old. Never panics.
pub fn verify_revoke(
    bytes: &[u8],
    audience: &str,
    keys: &BindingKeys,
    now_ms: i64,
) -> Result<Revoke, WireError> {
    let body = open_self_signed(bytes, MAX_REGISTER, REVOKE_CONTEXT, |b| {
        decode_exact::<Revoke>(b).map(|r| r.device)
    })?;
    let r: Revoke = decode_exact(&body)?;
    if r.v != REVOKE_VERSION || r.receipt.v != REGISTER_VERSION {
        return Err(WireError::UnknownVersion);
    }
    if !audience_ok(&r.audience) || r.audience != audience {
        return Err(WireError::WrongAudience);
    }
    if !r.target.ok() {
        return Err(WireError::BadTarget);
    }
    if r.at_ms.abs_diff(now_ms) > SKEW_MS.unsigned_abs() {
        return Err(WireError::Stale);
    }
    if r.before_ms > r.at_ms.saturating_add(SKEW_MS) {
        return Err(WireError::BadWindow);
    }
    let age = now_ms.saturating_sub(r.receipt.issued_ms);
    if !(-SKEW_MS..=MAX_RECEIPT_AGE_MS).contains(&age)
        || !keys.accepts(
            RECEIPT_LABEL,
            &r.device,
            &r.target,
            r.receipt.issued_ms,
            &r.receipt.mac,
        )
    {
        return Err(WireError::BadReceipt);
    }
    Ok(r)
}
