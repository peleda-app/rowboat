//! What a push carries and where it goes: the sealed notification payload a node sends to one
//! device, and the device's push registration (platform, token and push key) its group stores.
//!
//! A library with no I/O; key generation and sealing take randomness from the operating system
//! inside `baton-keys`, a recorded exception to the purity rule (DECISIONS.md).
//!
//! - [`Notification`] holds the minimum a lock screen needs: the account, the message id, the
//!   category, the sender's display text when the policy allows it, the attention and the
//!   receive time. It has no field for a subject or a body, so none can leak through it.
//! - [`seal`] encrypts a notification to one device's [`PushPublic`] with HPKE (X-Wing,
//!   HKDF-SHA256, ChaCha20-Poly1305, through `baton-keys`), bound to the device's node key, and
//!   pads it to a fixed bucket so the length tells nothing about the text. [`open`] reverses it
//!   and checks every field again.
//! - [`Registration`] is the body of a device's push registration record in the group.

mod keys;
mod notification;
mod registration;

pub use keys::{PUSH_SECRET_LEN, PushPublic, PushSecret};
pub use notification::{
    Attention, BUCKETS, MAX_ACCOUNT, MAX_CATEGORY, MAX_SEALED, MAX_SENDER_BYTES,
    MAX_SENDER_GRAPHEMES, Notification, NotifyKey, PUSH_VERSION, notify_key, open, seal,
};
pub use registration::{
    GatewayGrant, MAX_FCM_TOKEN, MAX_GATEWAY_AUDIENCE, MAX_GATEWAY_CAPABILITY, MAX_GATEWAY_SENDERS,
    MAX_GATEWAY_URL, MAX_REGISTRATION, MAX_SEALED_SENDER_CT, MAX_SEALED_SENDER_ENC, MAX_TOPIC,
    MAX_UNIFIEDPUSH_URL, Platform, REGISTRATION_VERSION, Registration, SealedSender, token_ok,
};

#[doc(hidden)]
pub mod fuzz {
    //! Entry points of the fuzz targets; not part of the API.
    pub use crate::notification::{decode_plaintext, encode_plaintext};
}

/// Errors of the payload and registration formats. Never carries content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    /// A field breaks its rule (length, characters, normalization).
    #[error("invalid field")]
    Invalid,
    /// Fewer bytes than the format needs.
    #[error("truncated")]
    Truncated,
    /// A version this library does not know.
    #[error("unsupported version {0}")]
    UnsupportedVersion(u8),
    /// More bytes than the format allows.
    #[error("too large")]
    TooLarge,
    /// The payload does not open with this key and device, or was changed.
    #[error("cannot be opened")]
    Unopenable,
    /// A key that is not a valid push key.
    #[error("invalid key")]
    InvalidKey,
}
