use crate::Signer;
use serde::{Deserialize, Serialize};

use crate::register::{RECEIPT_LABEL, REGISTER_VERSION};
use crate::{
    BindingKeys, Receipt, SKEW_MS, Target, WireError, audience_ok, decode_exact, encode,
    open_self_signed, sign,
};

/// The context of a [`Capability`] signature.
pub const CAPABILITY_CONTEXT: &[u8] = b"alerts-capability/v1\0";
/// The version of [`Capability`].
pub const CAPABILITY_VERSION: u8 = 1;
/// Most bytes of a signed capability.
pub const MAX_CAPABILITY: usize = 4 * 1024;
/// The longest window a capability may have: 90 days.
pub const MAX_CAPABILITY_TTL_MS: i64 = 90 * 24 * 60 * 60 * 1000;
/// The oldest receipt a capability may carry: 400 days.
pub const MAX_RECEIPT_AGE_MS: i64 = 400 * 24 * 60 * 60 * 1000;

/// A device's permission for its group to push to it through one gateway. Signed by `device`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// [`CAPABILITY_VERSION`].
    pub v: u8,
    /// The gateway's name.
    pub audience: String,
    /// The group's id: the rate limit every capability of the group shares.
    pub group: [u8; 32],
    /// The device's node key; it signs the capability.
    pub device: [u8; 32],
    /// The key that signs pushes under this capability; its secret half is shared with the
    /// group's nodes, never with the gateway.
    pub sender: [u8; 32],
    /// Where pushes go.
    pub target: Target,
    /// The gateway's receipt for `device` and `target`.
    pub receipt: Receipt,
    /// Valid from, Unix milliseconds.
    pub not_before_ms: i64,
    /// Valid until (exclusive), Unix milliseconds.
    pub expires_ms: i64,
}

impl Capability {
    /// The signed bytes.
    pub fn sign(&self, key: &impl Signer) -> Vec<u8> {
        sign(key, CAPABILITY_CONTEXT, encode(self))
    }
}

/// A capability that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCapability {
    /// The capability.
    pub capability: Capability,
    /// [`capability_id`] of its bytes.
    pub id: [u8; 32],
}

/// The id of signed capability bytes: the key of its rate limit and replay window.
pub fn capability_id(bytes: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key("alerts capability id v1")
        .update(bytes)
        .finalize()
        .as_bytes()
}

/// Accepts signed capability bytes for the gateway named `audience` at `now_ms`, checking in
/// this order: size, canonical envelope and body, the device's signature, the version, the
/// audience, the target's form, the window (at most [`MAX_CAPABILITY_TTL_MS`], started no later
/// than [`SKEW_MS`] from now, not over), and the receipt (issued under one of `keys` for exactly
/// this device and target, not in the future beyond the skew, at most [`MAX_RECEIPT_AGE_MS`]
/// old). Never panics.
pub fn verify_capability(
    bytes: &[u8],
    audience: &str,
    keys: &BindingKeys,
    now_ms: i64,
) -> Result<VerifiedCapability, WireError> {
    let body = open_self_signed(bytes, MAX_CAPABILITY, CAPABILITY_CONTEXT, |b| {
        decode_exact::<Capability>(b).map(|c| c.device)
    })?;
    let c: Capability = decode_exact(&body)?;
    if c.v != CAPABILITY_VERSION || c.receipt.v != REGISTER_VERSION {
        return Err(WireError::UnknownVersion);
    }
    if !audience_ok(&c.audience) || c.audience != audience {
        return Err(WireError::WrongAudience);
    }
    if !c.target.ok() {
        return Err(WireError::BadTarget);
    }
    if c.expires_ms <= c.not_before_ms
        || c.expires_ms.saturating_sub(c.not_before_ms) > MAX_CAPABILITY_TTL_MS
    {
        return Err(WireError::BadWindow);
    }
    if c.not_before_ms.saturating_sub(SKEW_MS) > now_ms {
        return Err(WireError::NotYetValid);
    }
    if now_ms >= c.expires_ms {
        return Err(WireError::Expired);
    }
    let age = now_ms.saturating_sub(c.receipt.issued_ms);
    if !(-SKEW_MS..=MAX_RECEIPT_AGE_MS).contains(&age)
        || !keys.accepts(
            RECEIPT_LABEL,
            &c.device,
            &c.target,
            c.receipt.issued_ms,
            &c.receipt.mac,
        )
    {
        return Err(WireError::BadReceipt);
    }
    Ok(VerifiedCapability {
        id: capability_id(bytes),
        capability: c,
    })
}

/// Reads signed capability bytes as a node of the group does before it uses them: at most
/// [`MAX_CAPABILITY`] bytes, canonical, signed by the device it names, of the known version.
/// The audience, window and receipt are the gateway's to judge ([`verify_capability`]); a
/// sender reads the window from the result to renew in time. Never panics.
pub fn open_capability(bytes: &[u8]) -> Result<Capability, WireError> {
    let body = open_self_signed(bytes, MAX_CAPABILITY, CAPABILITY_CONTEXT, |b| {
        decode_exact::<Capability>(b).map(|c| c.device)
    })?;
    let c: Capability = decode_exact(&body)?;
    if c.v != CAPABILITY_VERSION || c.receipt.v != REGISTER_VERSION {
        return Err(WireError::UnknownVersion);
    }
    Ok(c)
}
