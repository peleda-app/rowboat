//! Push and the person's notification rules, as the app sees them (PUSH.md).

use std::pin::Pin;

use futures::Stream;
use serde::{Deserialize, Serialize};

pub use rowboat_rules::{MailboxMute, NotifyRules, QuietHours};

use crate::NodeError;
use crate::ids::{AccountId, MessageId};

/// Most bytes of a push token the app hands in.
pub const MAX_PUSH_TOKEN: usize = 4096;
/// Most bytes of an APNs topic.
pub const MAX_PUSH_TOPIC: usize = 255;
/// Most bytes of a sealed notification the app asks the node to open.
pub const MAX_SEALED_NOTIFICATION: usize = 4096;
/// Most push events buffered per subscriber before it gets [`PushEvent::Lagged`].
pub const PUSH_EVENT_BUFFER: usize = 64;

/// Where a device receives pushes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushPlatform {
    /// Apple Push Notification service, production.
    Apns,
    /// Apple Push Notification service, development.
    ApnsSandbox,
    /// Firebase Cloud Messaging.
    Fcm,
    /// A UnifiedPush or ntfy endpoint.
    UnifiedPush,
    /// Only directly over the group's link while the device is online.
    Link,
}

/// What the app registers for this device. `Debug` hides the token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRegistrationRequest {
    /// The platform.
    pub platform: PushPlatform,
    /// The APNs device token (lowercase hex), the FCM registration token or the UnifiedPush
    /// endpoint; empty for [`PushPlatform::Link`].
    pub token: String,
    /// The APNs topic (the app's bundle id); only for APNs.
    pub topic: Option<String>,
}

impl std::fmt::Debug for PushRegistrationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushRegistrationRequest")
            .field("platform", &self.platform)
            .field("token", &"<hidden>")
            .field("topic", &self.topic)
            .finish()
    }
}

impl PushRegistrationRequest {
    /// The shape every caller checks: the token at most [`MAX_PUSH_TOKEN`] printable ASCII
    /// bytes, the topic at most [`MAX_PUSH_TOPIC`]. The node checks each platform's own form when
    /// it registers.
    pub fn check(&self) -> Result<(), NodeError> {
        let printable = |s: &str| s.bytes().all(|b| (0x21..0x7f).contains(&b));
        let ok = self.token.len() <= MAX_PUSH_TOKEN
            && printable(&self.token)
            && self
                .topic
                .as_deref()
                .is_none_or(|t| !t.is_empty() && t.len() <= MAX_PUSH_TOPIC && printable(t));
        if ok {
            Ok(())
        } else {
            Err(NodeError::InvalidInput)
        }
    }
}

/// A device of the group registered for push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushDevice {
    /// Its node id.
    pub node_id: String,
    /// Where it receives pushes.
    pub platform: PushPlatform,
    /// When it registered, Unix milliseconds.
    pub registered_at: i64,
    /// It is this node.
    pub own: bool,
    /// Its registration carries a capability for a push gateway, so nodes without push services
    /// of their own reach it through the gateway.
    #[serde(default)]
    pub via_gateway: bool,
}

/// Most bytes of a push gateway challenge handed to `push_gateway_challenge`.
pub const MAX_GATEWAY_CHALLENGE: usize = 64;

/// A notification the node opened for the app: what may be shown, no subject and no body.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushNotification {
    /// The account.
    pub account: AccountId,
    /// The message.
    pub message: MessageId,
    /// Its category's class id.
    pub category: Option<String>,
    /// The sender's display text, when the person's policy shows it.
    pub sender: Option<String>,
    /// Sound and banner (`true`) or a silent update.
    pub alert: bool,
    /// When the server received the message, Unix milliseconds.
    pub received_at: i64,
}

impl std::fmt::Debug for PushNotification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushNotification")
            .field("account", &self.account)
            .field("message", &self.message)
            .field("category", &self.category)
            .field("alert", &self.alert)
            .finish()
    }
}

/// Push traffic for this device. Kept apart from [`crate::NodeEvent`] so apps that match node
/// events exhaustively keep compiling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PushEvent {
    /// A node of the group delivered a sealed notification straight over the link; open it with
    /// [`crate::NodeApi::open_notification`]. The same message may also arrive through the
    /// platform's push service or as [`crate::NodeEvent::NewMail`]: show it once per
    /// `(account, message)`.
    Received {
        /// The sealed payload.
        sealed: Vec<u8>,
    },
    /// The subscriber fell behind and missed events.
    Lagged {
        /// How many were missed.
        missed: u64,
    },
}

/// A subscription to [`PushEvent`]s, bounded like [`crate::EventStream`].
pub type PushEventStream = Pin<Box<dyn Stream<Item = PushEvent> + Send>>;

/// The rules as the app typed them, normalized ([`NotifyRules::normalized`]) and checked:
/// [`NodeError::InvalidInput`] when they still break a rule.
pub fn checked_rules(rules: NotifyRules) -> Result<NotifyRules, NodeError> {
    let rules = rules.normalized();
    rules.check().map_err(|_| NodeError::InvalidInput)?;
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrations_and_rules_are_checked() {
        let ok = PushRegistrationRequest {
            platform: PushPlatform::Fcm,
            token: "canary-token".into(),
            topic: None,
        };
        assert!(ok.check().is_ok());
        assert!(!format!("{ok:?}").contains("canary"));
        let mut bad = ok.clone();
        bad.token = "a\nb".into();
        assert_eq!(bad.check(), Err(NodeError::InvalidInput));
        bad.token = "x".repeat(MAX_PUSH_TOKEN + 1);
        assert_eq!(bad.check(), Err(NodeError::InvalidInput));
        let rules = NotifyRules {
            muted_senders: vec!["B@Example.com".into(), "a@example.com".into()],
            ..NotifyRules::default()
        };
        let checked = checked_rules(rules).unwrap();
        assert_eq!(checked.muted_senders, ["a@example.com", "b@example.com"]);
        let broken = NotifyRules {
            utc_offset_minutes: i16::MAX,
            ..NotifyRules::default()
        };
        assert_eq!(checked_rules(broken), Err(NodeError::InvalidInput));
    }
}
