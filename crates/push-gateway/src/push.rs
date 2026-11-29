use crate::Signer;
use serde::{Deserialize, Serialize};

use crate::{
    BindingKeys, MAX_CAPABILITY, Priority, SKEW_MS, Target, VerifiedCapability, WAKE_PAYLOAD,
    WireError, decode_exact, encode, open_self_signed, sealed_shape_ok, sign, verify_capability,
};

/// The context of a [`Push`] signature.
pub const PUSH_CONTEXT: &[u8] = b"alerts-push/v1\0";
/// The version of [`Push`].
pub const PUSH_VERSION: u8 = 1;
/// Most bytes of a signed push request.
pub const MAX_PUSH: usize = 8 * 1024;

/// What a push carries.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Content {
    /// A payload sealed to the device with `rowboat-push` (256 or 512 bytes padded inside).
    Sealed(Vec<u8>),
    /// Nothing: the device wakes and fetches from its group.
    Wake,
}

impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Content::Sealed(b) => write!(f, "Sealed({} bytes)", b.len()),
            Content::Wake => f.write_str("Wake"),
        }
    }
}

/// One push from a node of the group. Signed by the capability's sender key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Push {
    /// [`PUSH_VERSION`].
    pub v: u8,
    /// The signed capability bytes.
    pub capability: Vec<u8>,
    /// A fresh random id; the gateway refuses an id it saw under the same capability.
    pub id: [u8; 16],
    /// When the node signed it, Unix milliseconds.
    pub at_ms: i64,
    /// The content.
    pub content: Content,
    /// The priority.
    pub priority: Priority,
    /// How long the push service may hold it, seconds.
    pub ttl_secs: u32,
    /// Pushes with the same collapse id replace each other on the device.
    pub collapse_id: Option<String>,
}

impl Push {
    /// The signed bytes.
    pub fn sign(&self, sender: &impl Signer) -> Vec<u8> {
        sign(sender, PUSH_CONTEXT, encode(self))
    }
}

/// A push that passed every stateless check, ready for the replay window, the rate limits and
/// delivery. `Debug` hides the payload and the target's token.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedPush {
    /// The capability's id.
    pub capability_id: [u8; 32],
    /// The group.
    pub group: [u8; 32],
    /// The device.
    pub device: [u8; 32],
    /// Where it goes.
    pub target: Target,
    /// The push id.
    pub id: [u8; 16],
    /// The bytes to hand to the push service: the sealed payload, or [`WAKE_PAYLOAD`].
    pub payload: Vec<u8>,
    /// Whether it is a wake.
    pub wake: bool,
    /// The priority.
    pub priority: Priority,
    /// The ttl, at most `rowboat_push_send::MAX_TTL_SECS`.
    pub ttl_secs: u32,
    /// The collapse id.
    pub collapse_id: Option<String>,
    /// When the gateway issued the capability's receipt.
    pub receipt_issued_ms: i64,
    /// When the capability starts: a [`crate::Revoke`] refuses capabilities that started before
    /// its `before_ms`.
    pub not_before_ms: i64,
}

impl std::fmt::Debug for VerifiedPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedPush")
            .field("target", &self.target)
            .field("payload", &format_args!("{} bytes", self.payload.len()))
            .field("wake", &self.wake)
            .field("priority", &self.priority)
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

/// Accepts a signed push request for the gateway named `audience` at `now_ms`: at most
/// [`MAX_PUSH`] bytes, its capability accepted by [`verify_capability`], signed by that
/// capability's sender key, the known version, signed within [`SKEW_MS`] of now, a ttl and
/// collapse id within the push services' rules, and content that is a wake or has the shape of
/// a sealed payload ([`sealed_shape_ok`]). Replay and rate limits are the caller's: they need
/// state. Never panics.
pub fn verify_push(
    bytes: &[u8],
    audience: &str,
    keys: &BindingKeys,
    now_ms: i64,
) -> Result<VerifiedPush, WireError> {
    let mut verified: Option<VerifiedCapability> = None;
    let body = open_self_signed(bytes, MAX_PUSH, PUSH_CONTEXT, |b| {
        let p: Push = decode_exact(b)?;
        if p.capability.len() > MAX_CAPABILITY {
            return Err(WireError::TooLarge);
        }
        let cap = verify_capability(&p.capability, audience, keys, now_ms)?;
        let sender = cap.capability.sender;
        verified = Some(cap);
        Ok(sender)
    })?;
    let p: Push = decode_exact(&body)?;
    let cap = verified.ok_or(WireError::Malformed)?;
    if cap.id != crate::capability_id(&p.capability) {
        return Err(WireError::Malformed);
    }
    if p.v != PUSH_VERSION {
        return Err(WireError::UnknownVersion);
    }
    if p.at_ms.abs_diff(now_ms) > SKEW_MS.unsigned_abs() {
        return Err(WireError::Stale);
    }
    let collapse_ok = p.collapse_id.as_deref().is_none_or(|c| {
        !c.is_empty()
            && c.len() <= rowboat_push_send::MAX_COLLAPSE_ID
            && c.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    });
    if !collapse_ok || p.ttl_secs > rowboat_push_send::MAX_TTL_SECS {
        return Err(WireError::BadPayload);
    }
    let (payload, wake) = match p.content {
        Content::Sealed(b) if b.len() > rowboat_push_send::MAX_PAYLOAD => {
            return Err(WireError::TooLarge);
        }
        Content::Sealed(b) if sealed_shape_ok(&b) => (b, false),
        Content::Sealed(_) => return Err(WireError::BadPayload),
        Content::Wake => (WAKE_PAYLOAD.to_vec(), true),
    };
    let c = cap.capability;
    Ok(VerifiedPush {
        capability_id: cap.id,
        group: c.group,
        device: c.device,
        target: c.target,
        id: p.id,
        payload,
        wake,
        priority: p.priority,
        ttl_secs: p.ttl_secs,
        collapse_id: p.collapse_id,
        receipt_issued_ms: c.receipt.issued_ms,
        not_before_ms: c.not_before_ms,
    })
}
