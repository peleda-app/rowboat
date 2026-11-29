//! The conformance suite every sender runs from its tests (feature `testing`).
//!
//! The harness puts the sender in front of a fake service it controls: it scripts the service's
//! next answer as a [`Reply`] (in that service's own words: APNs' 410, FCM's `UNREGISTERED`) and
//! reports what the service received, decoded back to the payload bytes.

use std::sync::Arc;

use async_trait::async_trait;

use crate::{Delivery, Device, MAX_PAYLOAD, Platform, Priority, PushSendError, PushSender};

/// An answer the fake service gives to the next delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// Accepted.
    Accept,
    /// The device is gone.
    Unregistered,
    /// Too many requests, with a `Retry-After` in seconds.
    RateLimited(u64),
    /// Too many requests without a `Retry-After`.
    RateLimitedNoHint,
    /// The payload is too large for the service.
    TooLarge,
    /// A malformed request or an invalid token.
    BadRequest,
    /// The sender's credentials are refused.
    AuthFailed,
    /// A server error.
    ServerError,
    /// Unavailable, with a `Retry-After` in seconds.
    Unavailable(u64),
}

/// The owned parts of the device the harness's service knows.
#[derive(Clone)]
pub struct TestDevice {
    /// Its platform.
    pub platform: Platform,
    /// Its token.
    pub token: String,
    /// Its topic.
    pub topic: Option<String>,
    /// Its node key.
    pub node: [u8; 32],
}

/// The fake service around a sender.
#[async_trait]
pub trait Harness: Send + Sync {
    /// The sender under test, pointed at the fake service.
    fn sender(&self) -> Arc<dyn PushSender>;
    /// A device the service knows.
    fn device(&self) -> TestDevice;
    /// Whether the service can give `reply` (a link has no rate limits); unsupported replies are
    /// skipped.
    fn supports(&self, reply: Reply) -> bool;
    /// Scripts the answer to the next delivery.
    async fn reply_next(&self, reply: Reply);
    /// The payloads the service accepted or refused so far, decoded, in order.
    async fn received(&self) -> Vec<Vec<u8>>;
    /// A payload the sender delivers (a sender that carries only sealed notifications gives
    /// one); arbitrary bytes by default.
    fn payload(&self) -> Vec<u8> {
        (0..1651u32).map(|i| (i * 31 % 251) as u8).collect()
    }
}

fn delivery<'a>(d: &'a TestDevice, payload: &'a [u8]) -> Delivery<'a> {
    Delivery {
        device: Device {
            platform: d.platform,
            token: &d.token,
            topic: d.topic.as_deref(),
            node: d.node,
        },
        payload,
        collapse_id: Some("t-1"),
        priority: Priority::High,
        ttl_secs: 600,
    }
}

/// Runs every check against `h`. Panics on the first broken guarantee.
pub async fn conformance(h: &dyn Harness) {
    let sender = h.sender();
    let device = h.device();
    assert!(
        sender.platforms().contains(&device.platform),
        "the sender handles its harness's platform"
    );
    let payload = h.payload();

    h.reply_next(Reply::Accept).await;
    sender
        .deliver(&delivery(&device, &payload))
        .await
        .expect("an accepted push");
    let got = h.received().await;
    assert_eq!(got.last(), Some(&payload), "the payload arrives unchanged");
    let before = got.len();

    let big = vec![1u8; MAX_PAYLOAD + 1];
    assert_eq!(
        sender.deliver(&delivery(&device, &big)).await,
        Err(PushSendError::TooLarge)
    );
    let mut bad = delivery(&device, &payload);
    bad.collapse_id = Some("no spaces");
    assert_eq!(sender.deliver(&bad).await, Err(PushSendError::Rejected));
    assert_eq!(
        h.received().await.len(),
        before,
        "a delivery that breaks the checks sends nothing"
    );

    let other = Platform::ALL_FOR_TESTS
        .iter()
        .copied()
        .find(|p| !sender.platforms().contains(p));
    if let Some(platform) = other {
        let mut d = delivery(&device, &payload);
        d.device.platform = platform;
        assert_eq!(sender.deliver(&d).await, Err(PushSendError::Unsupported));
    }

    let cases = [
        (Reply::Unregistered, PushSendError::Unregistered),
        (
            Reply::RateLimited(7),
            PushSendError::RateLimited {
                retry_after_ms: 7_000,
            },
        ),
        (
            Reply::RateLimitedNoHint,
            PushSendError::RateLimited {
                retry_after_ms: crate::DEFAULT_BACKOFF_MS,
            },
        ),
        (Reply::TooLarge, PushSendError::TooLarge),
        (Reply::BadRequest, PushSendError::Rejected),
        (Reply::AuthFailed, PushSendError::Auth),
        (
            Reply::ServerError,
            PushSendError::Unavailable {
                retry_after_ms: None,
            },
        ),
        (
            Reply::Unavailable(3),
            PushSendError::Unavailable {
                retry_after_ms: Some(3_000),
            },
        ),
    ];
    for (reply, want) in cases {
        if !h.supports(reply) {
            continue;
        }
        h.reply_next(reply).await;
        assert_eq!(
            sender.deliver(&delivery(&device, &payload)).await,
            Err(want),
            "{reply:?}"
        );
    }

    h.reply_next(Reply::Accept).await;
    sender
        .deliver(&delivery(&device, &payload))
        .await
        .expect("accepted again after errors");
}

trait AllPlatforms {
    const ALL_FOR_TESTS: [Platform; 5];
}

impl AllPlatforms for Platform {
    const ALL_FOR_TESTS: [Platform; 5] = [
        Platform::Apns,
        Platform::ApnsSandbox,
        Platform::Fcm,
        Platform::UnifiedPush,
        Platform::Link,
    ];
}
