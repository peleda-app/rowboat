//! The push gateway's wire formats and the checks that need no state.
//!
//! A device that has no push service of its own reachable from its group's nodes (a self-hosted
//! server holds no APNs or FCM keys) asks a blind push gateway to relay for it. Five objects
//! cross the gateway's boundary, each in a signed envelope (`postcard(Wire { body, signature })`,
//! Ed25519 `verify_strict` over `context || body` under a non-weak key) with its own
//! NUL-terminated context, so bytes signed as one kind never pass as another:
//!
//! - [`Register`], signed by the device's node key: "send a challenge to this push target".
//! - [`Confirm`], signed by the same key: "here is the challenge code that reached me". The
//!   gateway answers with a [`Receipt`], a MAC under its binding key over the device key and the
//!   target.
//! - [`Capability`], signed by the device: names the gateway (audience), the group, the device,
//!   the target with its receipt, a sender key the group's nodes hold, and a validity window.
//! - [`Push`], signed by the capability's sender key: the capability, a fresh id, a timestamp
//!   and the content (a payload sealed with `rowboat-push`, or a content-free wake).
//! - [`Revoke`], signed by the device with its receipt: "refuse my capabilities that started
//!   before this time".
//!
//! The encodings are byte for byte those of the gateway's own implementation; the pinned test
//! vectors in `tests.rs` are shared with it. The library is pure: time and the binding keys come
//! in as arguments.

mod capability;
mod envelope;
mod mac;
mod payload;
mod push;
mod register;
mod revoke;
mod target;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

pub use capability::{
    CAPABILITY_CONTEXT, CAPABILITY_VERSION, Capability, MAX_CAPABILITY, MAX_CAPABILITY_TTL_MS,
    MAX_RECEIPT_AGE_MS, VerifiedCapability, capability_id, open_capability, verify_capability,
};
pub use envelope::{EnvelopeError, open_self_signed};
pub use mac::{BindingKeys, CODE_LEN, KEY_LEN};
pub use payload::{
    CHALLENGE_KIND, CHALLENGE_LEN, Challenge, WAKE_PAYLOAD, XWING_ENC, decode_challenge,
    encode_challenge, sealed_shape_ok,
};
pub use push::{Content, MAX_PUSH, PUSH_CONTEXT, PUSH_VERSION, Push, VerifiedPush, verify_push};
pub use register::{
    CHALLENGE_LIFETIME_MS, CONFIRM_CONTEXT, Confirm, MAX_REGISTER, REGISTER_CONTEXT,
    REGISTER_VERSION, Receipt, Register, decode_receipt, issue_challenge, verify_confirm,
    verify_register,
};
pub use revoke::{REVOKE_CONTEXT, REVOKE_VERSION, Revoke, verify_revoke};
pub use target::{MAX_AUDIENCE, MAX_WNS_CHANNEL, Target, audience_ok};

/// How far a timestamp may be from the gateway's clock, either way: five minutes.
pub const SKEW_MS: i64 = 5 * 60 * 1000;

/// Where a device receives pushes, as the gateway names it. Postcard variant indexes 0 to 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Platform {
    /// Apple Push Notification service, production.
    Apns,
    /// Apple Push Notification service, development environment.
    ApnsSandbox,
    /// Firebase Cloud Messaging HTTP v1.
    Fcm,
    /// Windows Push Notification Services.
    Wns,
    /// A UnifiedPush or ntfy endpoint.
    UnifiedPush,
}

impl Platform {
    /// The gateway's platform for a rowboat registration's; `None` for the link.
    pub fn from_rowboat(p: rowboat_push::Platform) -> Option<Self> {
        use rowboat_push::Platform as R;
        match p {
            R::Apns => Some(Self::Apns),
            R::ApnsSandbox => Some(Self::ApnsSandbox),
            R::Fcm => Some(Self::Fcm),
            R::UnifiedPush => Some(Self::UnifiedPush),
            R::Link => None,
        }
    }
}

/// How urgently the push service should deliver. Postcard variant indexes 0 and 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Priority {
    /// Now, waking the device.
    High,
    /// When convenient.
    Normal,
}

/// A key that signs the gateway's objects: `sign(name, body)` returns the Ed25519 signature
/// over `name || 0 || body`, the framing of baton's `Identity::sign`.
pub trait Signer {
    /// The signature over `name || 0 || body`.
    fn sign_framed(&self, name: &str, body: &[u8]) -> [u8; 64];
}

impl Signer for ed25519_dalek::SigningKey {
    fn sign_framed(&self, name: &str, body: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer as _;
        let mut m = Vec::with_capacity(name.len() + 1 + body.len());
        m.extend_from_slice(name.as_bytes());
        m.push(0);
        m.extend_from_slice(body);
        self.sign(&m).to_bytes()
    }
}

impl Signer for baton_identity::Identity {
    fn sign_framed(&self, name: &str, body: &[u8]) -> [u8; 64] {
        self.sign(name, body).to_bytes()
    }
}

/// Why bytes were refused. `Display` names the kind only, never content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// Larger than the kind's maximum.
    #[error("too large")]
    TooLarge,
    /// Not a canonical encoding of the kind.
    #[error("malformed")]
    Malformed,
    /// A version this build does not know.
    #[error("unknown version")]
    UnknownVersion,
    /// A key that is not a valid, non-weak Ed25519 public key.
    #[error("bad public key")]
    BadKey,
    /// The signature does not verify under the key the object names.
    #[error("bad signature")]
    BadSignature,
    /// Signed for another gateway.
    #[error("wrong audience")]
    WrongAudience,
    /// The push target breaks its platform's rules.
    #[error("bad target")]
    BadTarget,
    /// The validity window ends before it starts or is longer than allowed.
    #[error("bad window")]
    BadWindow,
    /// The window is over.
    #[error("expired")]
    Expired,
    /// The window starts beyond the allowed skew.
    #[error("not yet valid")]
    NotYetValid,
    /// The receipt was not issued by this gateway for this device and target, or is too old.
    #[error("bad receipt")]
    BadReceipt,
    /// The challenge code is wrong or its time is over.
    #[error("bad challenge")]
    BadChallenge,
    /// A request timestamp outside the skew window.
    #[error("stale request")]
    Stale,
    /// The content is not a sealed payload of the expected shape, or a field of the push breaks
    /// its rule (ttl, collapse id).
    #[error("bad payload")]
    BadPayload,
}

impl From<EnvelopeError> for WireError {
    fn from(e: EnvelopeError) -> Self {
        match e {
            EnvelopeError::TooLarge => WireError::TooLarge,
            EnvelopeError::Malformed => WireError::Malformed,
            EnvelopeError::BadKey => WireError::BadKey,
            EnvelopeError::BadSignature => WireError::BadSignature,
        }
    }
}

pub(crate) fn decode_exact<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, WireError> {
    match postcard::take_from_bytes::<T>(bytes) {
        Ok((value, [])) => Ok(value),
        _ => Err(WireError::Malformed),
    }
}

pub(crate) fn encode<T: serde::Serialize>(value: &T) -> Vec<u8> {
    postcard::to_stdvec(value).expect("postcard encoding of owned values cannot fail")
}

pub(crate) fn sign(key: &impl Signer, context: &[u8], body: Vec<u8>) -> Vec<u8> {
    let name = context
        .strip_suffix(&[0])
        .and_then(|n| std::str::from_utf8(n).ok())
        .expect("contexts are UTF-8 ending in NUL");
    let sig = key.sign_framed(name, &body);
    envelope::envelope(body, sig)
}
