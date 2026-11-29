//! Blind sync as the app sees it (docs/BLIND.md): whether the group uses a blind sync instance,
//! its state and what it uses.

use serde::{Deserialize, Serialize};

use crate::NodeError;

/// The longest ticket `enable_blind_sync` takes, in bytes.
pub const MAX_BLIND_TICKET: usize = 4096;

/// Where the group stands with the node's blind sync instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlindState {
    /// The node has no instance configured, or the group's log does not certify it.
    Off,
    /// The instance holds the group's sealed records and boxes.
    Active,
    /// The ticket expired or was revoked: reads only, until it is renewed or the grace ends.
    Lapsed,
    /// The instance's certificate in the group's log expired: reads and log updates only. A
    /// device of the member who certified it renews it on its own within 30 days of the expiry,
    /// and enabling blind sync on such a device renews it too.
    Suspended,
    /// The group revoked the instance; it confirmed that it deleted everything it held for the
    /// group.
    Gone,
    /// The group revoked the instance, but the instance has not confirmed the deletion yet (it
    /// was unreachable, or the revocation came from another device): every status and refresh
    /// tells it again until it answers.
    Revoking,
    /// The instance could not be reached or refused the node.
    Unreachable,
}

/// The group's blind sync, for a settings screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindSyncStatus {
    /// The state.
    pub state: BlindState,
    /// The instance's realm, when one is configured.
    pub realm: Option<String>,
    /// Bytes used (sealed records plus a fixed overhead each).
    pub bytes: u64,
    /// The byte quota.
    pub max_bytes: u64,
    /// Records held.
    pub items: u64,
    /// The record quota.
    pub max_items: u64,
    /// Drop boxes reserved (outboxes and reply boxes).
    pub boxes: u32,
    /// When the ticket ends, Unix milliseconds, if the instance needs one.
    pub ticket_expires_at: Option<i64>,
    /// Since when the tenant is lapsed, Unix milliseconds.
    pub lapsed_at: Option<i64>,
}

impl BlindSyncStatus {
    /// The status of a node without blind sync.
    pub fn off(realm: Option<String>) -> Self {
        Self {
            state: BlindState::Off,
            realm,
            bytes: 0,
            max_bytes: 0,
            items: 0,
            max_items: 0,
            boxes: 0,
            ticket_expires_at: None,
            lapsed_at: None,
        }
    }
}

/// Checks a ticket handed to `enable_blind_sync`: 1 to [`MAX_BLIND_TICKET`] bytes.
pub fn check_ticket(ticket: Option<&[u8]>) -> Result<(), NodeError> {
    match ticket {
        Some(t) if t.is_empty() || t.len() > MAX_BLIND_TICKET => Err(NodeError::InvalidInput),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tickets_are_bounded() {
        assert!(check_ticket(None).is_ok());
        assert!(check_ticket(Some(&[1; 10])).is_ok());
        assert_eq!(check_ticket(Some(&[])), Err(NodeError::InvalidInput));
        assert_eq!(
            check_ticket(Some(&vec![1; MAX_BLIND_TICKET + 1])),
            Err(NodeError::InvalidInput)
        );
    }

    #[test]
    fn status_serializes_without_secrets() {
        let s = BlindSyncStatus::off(Some("sync.example.com".into()));
        let j = serde_json::to_string(&s).unwrap();
        assert!(j.contains("\"state\":\"off\""));
    }
}
