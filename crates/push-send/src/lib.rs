//! The contract of push delivery: hand one sealed notification payload to one device, through a
//! push service (APNs, FCM, a UnifiedPush or ntfy server) or directly over the group's link.
//!
//! A sender never sees a notification in the clear: it gets the bytes `rowboat-push` sealed to
//! the device and passes them on unchanged. It reports what the service said in the contract's
//! terms ([`PushSendError`]), so the node removes a registration the service no longer knows and
//! backs off when the service asks it to.
//!
//! Implementations: `push-send-apns`, `push-send-fcm`, `push-send-unifiedpush`,
//! `push-send-link`, `push-send-null`. Every one runs the suite in [`testing`].

use async_trait::async_trait;

pub use rowboat_push::Platform;

/// Most bytes of one payload; APNs' 4 KiB limit holds this in base64 with room for the rest.
pub const MAX_PAYLOAD: usize = 2400;
/// Most bytes of a collapse id.
pub const MAX_COLLAPSE_ID: usize = 64;
/// The longest a service may keep an undelivered push, in seconds (28 days, FCM's limit).
pub const MAX_TTL_SECS: u32 = 28 * 24 * 60 * 60;
/// The longest a `Retry-After` is believed, in milliseconds.
pub const MAX_RETRY_AFTER_MS: u64 = 60 * 60 * 1000;

/// Why a delivery failed. Kinds only: never a token, a payload or a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PushSendError {
    /// The service no longer knows the device (APNs 410, FCM `UNREGISTERED`, UnifiedPush 404 or
    /// 410): the registration should go.
    #[error("the device is no longer registered")]
    Unregistered,
    /// The service asks for less traffic; try this device again after `retry_after_ms`.
    #[error("rate limited")]
    RateLimited {
        /// How long to wait, at most [`MAX_RETRY_AFTER_MS`].
        retry_after_ms: u64,
    },
    /// The payload is over the service's limit or [`MAX_PAYLOAD`].
    #[error("payload too large")]
    TooLarge,
    /// The service refused the request as malformed or the token as invalid for this sender.
    #[error("rejected")]
    Rejected,
    /// The sender's own credentials were refused (an expired or revoked key).
    #[error("sender credentials refused")]
    Auth,
    /// The service failed or could not be reached; try again later.
    #[error("service unavailable")]
    Unavailable {
        /// How long the service asked to wait, when it said.
        retry_after_ms: Option<u64>,
    },
    /// This sender does not deliver to that platform, or is not configured.
    #[error("not supported by this sender")]
    Unsupported,
    /// The device is not reachable now (a link delivery to a device that is offline).
    #[error("device offline")]
    Offline,
}

/// The device a payload goes to: its registration's platform, token and topic, and its node key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Device<'a> {
    /// Where it receives pushes.
    pub platform: Platform,
    /// The platform's address of the device (see `rowboat_push::Registration::token`).
    pub token: &'a str,
    /// The APNs topic.
    pub topic: Option<&'a str>,
    /// The device's node key.
    pub node: [u8; 32],
}

impl std::fmt::Debug for Device<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("platform", &self.platform)
            .field("token", &"<hidden>")
            .finish()
    }
}

/// How urgently the service should deliver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    /// Now, waking the device (an alert).
    High,
    /// When convenient (a silent update).
    Normal,
}

/// One payload for one device.
#[derive(Debug, Clone, Copy)]
pub struct Delivery<'a> {
    /// The device.
    pub device: Device<'a>,
    /// The sealed payload, passed on unchanged.
    pub payload: &'a [u8],
    /// Pushes with the same collapse id replace each other on the device: `[A-Za-z0-9_-]`, at
    /// most [`MAX_COLLAPSE_ID`] bytes.
    pub collapse_id: Option<&'a str>,
    /// The priority.
    pub priority: Priority,
    /// How long the service may hold it, seconds, at most [`MAX_TTL_SECS`].
    pub ttl_secs: u32,
}

/// Hands sealed payloads to devices.
///
/// Guarantees of every implementation (checked by [`testing`]):
///
/// - [`check_delivery`] runs first; a delivery that breaks it fails with its error and sends
///   nothing.
/// - The payload reaches the service unchanged (base64 where the service needs text), nothing of
///   it is logged, and the token appears in no log or error.
/// - A delivery to a platform the sender does not handle is [`PushSendError::Unsupported`].
/// - The service's answer maps to the error kinds as their docs say; `Ok` only when the service
///   accepted the push.
/// - Each call is bounded by the sender's request timeout; calls may run concurrently.
#[async_trait]
pub trait PushSender: Send + Sync {
    /// The platforms this sender delivers to.
    fn platforms(&self) -> &[Platform];

    /// Delivers one payload.
    async fn deliver(&self, delivery: &Delivery<'_>) -> Result<(), PushSendError>;
}

/// The checks every sender runs before it sends: the payload is 1 to [`MAX_PAYLOAD`] bytes
/// ([`PushSendError::TooLarge`] above it), the collapse id and the ttl keep their rules
/// ([`PushSendError::Rejected`]).
pub fn check_delivery(d: &Delivery<'_>) -> Result<(), PushSendError> {
    if d.payload.len() > MAX_PAYLOAD {
        return Err(PushSendError::TooLarge);
    }
    let collapse_ok = d.collapse_id.is_none_or(|c| {
        !c.is_empty()
            && c.len() <= MAX_COLLAPSE_ID
            && c.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    });
    if d.payload.is_empty() || !collapse_ok || d.ttl_secs > MAX_TTL_SECS {
        return Err(PushSendError::Rejected);
    }
    Ok(())
}

/// The wait a `Retry-After` header asks for, in milliseconds: whole seconds only (an HTTP date
/// is not believed), capped at [`MAX_RETRY_AFTER_MS`]; `None` when absent or unreadable.
pub fn retry_after_ms(header: Option<&str>) -> Option<u64> {
    let secs: u64 = header?.trim().parse().ok()?;
    Some(secs.saturating_mul(1000).min(MAX_RETRY_AFTER_MS))
}

/// The wait after a rate limit that named no time: one minute.
pub const DEFAULT_BACKOFF_MS: u64 = 60_000;

#[cfg(feature = "testing")]
pub mod testing;

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn delivery(payload: &[u8]) -> Delivery<'_> {
        Delivery {
            device: Device {
                platform: Platform::Fcm,
                token: "t",
                topic: None,
                node: [0; 32],
            },
            payload,
            collapse_id: Some("a1-thread"),
            priority: Priority::High,
            ttl_secs: 3600,
        }
    }

    #[test]
    fn deliveries_are_checked() {
        assert_eq!(check_delivery(&delivery(b"x")), Ok(()));
        assert_eq!(
            check_delivery(&delivery(&[0; MAX_PAYLOAD + 1])),
            Err(PushSendError::TooLarge)
        );
        assert_eq!(check_delivery(&delivery(b"")), Err(PushSendError::Rejected));
        let mut d = delivery(b"x");
        d.collapse_id = Some("a b");
        assert_eq!(check_delivery(&d), Err(PushSendError::Rejected));
        d.collapse_id = None;
        d.ttl_secs = MAX_TTL_SECS + 1;
        assert_eq!(check_delivery(&d), Err(PushSendError::Rejected));
        assert!(!format!("{:?}", delivery(b"x")).contains("\"t\""));
    }

    #[test]
    fn retry_after_is_read_and_capped() {
        assert_eq!(retry_after_ms(Some("30")), Some(30_000));
        assert_eq!(retry_after_ms(Some(" 5 ")), Some(5_000));
        assert_eq!(
            retry_after_ms(Some("99999999999")),
            Some(MAX_RETRY_AFTER_MS)
        );
        assert_eq!(retry_after_ms(Some("Wed, 21 Oct 2015 07:28:00 GMT")), None);
        assert_eq!(retry_after_ms(Some("-1")), None);
        assert_eq!(retry_after_ms(None), None);
    }

    proptest! {
        #[test]
        fn any_header_reads_without_panic(s in ".{0,40}") {
            if let Some(ms) = retry_after_ms(Some(&s)) {
                prop_assert!(ms <= MAX_RETRY_AFTER_MS);
            }
        }
    }
}
