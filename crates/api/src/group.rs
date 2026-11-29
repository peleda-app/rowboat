//! The group surface: pairing, the list of nodes and revocation (GROUP.md).

use serde::{Deserialize, Serialize};

use crate::NodeError;
use crate::ids::AccountId;

/// The longest pairing code or address the node accepts, in characters.
pub const MAX_PAIRING_TEXT: usize = 2048;
/// The longest name a node may be given, in characters.
pub const MAX_NODE_LABEL: usize = 64;
/// Most accounts one call grants to a server.
pub const MAX_GRANTS: usize = 1_000;

/// A device invite just made: what the app shows as a QR code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingInvite {
    /// The invite's id, for [`crate::NodeApi::confirm_pairing`] and
    /// [`crate::NodeApi::cancel_invite`]: 16 characters of `[0-9a-f]`.
    pub invite: String,
    /// The QR payload (`peleda-pair:` and base32). It is a secret until it expires: show it, never
    /// send it anywhere.
    pub qr: String,
    /// The short code a person may type instead, when the invite has one; a secret like `qr`.
    /// A server invite's (`XX-XXXX-XXXX`) is typed with `address`; a device invite's comes from
    /// the group's blind sync instance (`XXXXXXXX-XXXX-XXXX`, no `address`) and exists only while
    /// the group uses one.
    pub short_code: Option<String>,
    /// The pairing address typed with `short_code` (`peleda-addr:...`); holds no secret.
    pub address: Option<String>,
    /// When the invite expires, milliseconds since the epoch.
    pub expires_at: i64,
}

/// How a pairing this node took part in ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingResult {
    /// The other node: the device that certified this one, or the server this node adopted.
    pub node_id: String,
    /// The group this node is in after the pairing.
    pub group_id: String,
    /// This node joined another group: the app must shut the node down and build it again over
    /// the same directory and keystore before using it.
    pub restart_required: bool,
}

/// One node of the group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSummary {
    /// Its node id.
    pub node_id: String,
    /// `server`, `desktop`, `phone` or `blind`.
    pub class: String,
    /// The label it gave when it paired with this node: display only, never trusted.
    pub label: Option<String>,
    /// Whether it is this node.
    pub this_node: bool,
    /// Whether it counts now: certified, not revoked, not expired.
    pub counts: bool,
    /// Whether it was revoked.
    pub revoked: bool,
    /// When its certificate expires, milliseconds since the epoch.
    pub expires_at: i64,
    /// When this node last heard from it since this node started, milliseconds since the epoch;
    /// now for this node itself, `None` when not since the start.
    pub last_seen: Option<i64>,
    /// Accounts it may lead under the group log (`lead` on the account's resource).
    pub may_lead: Vec<AccountId>,
}

/// What kind of node an invite pairs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteKind {
    /// A device invite: this node joins the inviter's group.
    Device,
    /// A server's first-run invite: this node adopts the server into its group.
    Server,
}

/// What a pairing code says before anything is dialed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteInfo {
    /// Device or server.
    pub kind: InviteKind,
    /// When it expires, milliseconds since the epoch; a typed short code does not say.
    pub expires_at: Option<i64>,
}

/// Whether the group's server answers this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerState {
    /// The group has no server.
    None,
    /// The server answers; it leads the accounts it holds.
    Answering,
    /// The server has been silent for the takeover delay or announced leaving: devices lead.
    Silent,
}

/// Which node leads one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLeader {
    /// The account.
    pub account: AccountId,
    /// The leaseholder's node id, `None` when nobody holds the lease or the arbiter does not
    /// answer.
    pub node: Option<String>,
}

/// Who leads what, as this node sees it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStatus {
    /// The server, as this node sees it.
    pub server: ServerState,
    /// Every account this node reads, by account id.
    pub leaders: Vec<AccountLeader>,
}

/// The shortest takeover delay [`crate::NodeApi::set_takeover_delay`] accepts, in milliseconds
/// (a node of the test profile accepts a second).
pub const MIN_TAKEOVER_DELAY_MS: u64 = 60_000;
/// The longest takeover delay [`crate::NodeApi::set_takeover_delay`] accepts, in milliseconds.
pub const MAX_TAKEOVER_DELAY_MS: u64 = 24 * 60 * 60 * 1000;

/// How long the group's server must be silent before the devices take its accounts over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverDelay {
    /// The group's delay in milliseconds, as a device set it for every node of the group; `None`
    /// until one did (every node then uses its profile's: five minutes, ten on a phone).
    pub group_ms: Option<u64>,
    /// The delay this node uses now, in milliseconds: the group's, twice the group's on a phone
    /// (desktops take a silent server's accounts first), else the profile's.
    pub this_node_ms: u64,
}

/// What a revocation left for the person to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoked {
    /// Accounts the revoked node could lead: it may have kept their passwords or tokens, so they
    /// must be changed (or the OAuth grant revoked).
    pub secrets_rotation_required: Vec<AccountId>,
    /// The wipe placed with the revocation, when one was asked for.
    #[serde(default)]
    pub wipe: Option<WipeMode>,
}

/// What a revoked device erases when its wipe arrives (GROUP.md, "Lost devices").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WipeMode {
    /// Its keys (node key, member key, data keys), so its sealed data no longer opens.
    Keys,
    /// Its keys and its data.
    KeysAndData,
}

/// Whether this node's membership is confirmed (GROUP.md, "Lost devices", question 53).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipStatus {
    /// Whether the node ever had a verified contact with its group: a group log head equal to or
    /// newer than its own from another counting node or the server.
    pub confirmed: bool,
    /// Whole days since the last verified contact (or since the node began counting, before the
    /// first), on the node's monotonic clock.
    pub days_since: u32,
    /// Whether reads and commands are refused with [`crate::NodeError::MembershipLocked`] until a
    /// valid head arrives. Never set when the self-lock is off or the node has no other nodes.
    pub locked: bool,
    /// Whether the group revoked this node.
    pub revoked: bool,
    /// The silence limit in force, in milliseconds; `0` when the self-lock is off.
    #[serde(default)]
    pub limit_ms: u64,
}

/// What taking accounts back from a server left for the person to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withdrawn {
    /// Accounts the server could lead: it held their passwords or tokens and may have kept them,
    /// so they should be changed (or the OAuth grant revoked). Empty when nothing was taken back.
    pub secrets_rotation_required: Vec<AccountId>,
}

/// Whether `text` is a plausible pairing code or address: one line, 1 to [`MAX_PAIRING_TEXT`]
/// characters.
pub fn pairing_text(text: &str) -> Result<(), NodeError> {
    if !text.trim().is_empty() && crate::check::one_line(text, MAX_PAIRING_TEXT) {
        Ok(())
    } else {
        Err(NodeError::InvalidInput)
    }
}

/// Whether `label` is a node name: one line of 1 to [`MAX_NODE_LABEL`] characters, not blank.
pub fn node_label(label: &str) -> Result<(), NodeError> {
    if !label.trim().is_empty() && crate::check::one_line(label, MAX_NODE_LABEL) {
        Ok(())
    } else {
        Err(NodeError::InvalidInput)
    }
}

/// Whether `id` is an invite id: 16 characters of `[0-9a-f]`.
pub fn invite_id(id: &str) -> Result<(), NodeError> {
    if id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(NodeError::InvalidInput)
    }
}

/// Whether `id` is a node id: 52 characters of `[a-z2-7]` (an Ed25519 key in base32).
pub fn node_id(id: &str) -> Result<(), NodeError> {
    if id.len() == 52
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        Ok(())
    } else {
        Err(NodeError::InvalidInput)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks() {
        assert!(pairing_text("peleda-pair:AAAA").is_ok());
        for bad in ["", "   ", "a\nb", &"a".repeat(MAX_PAIRING_TEXT + 1)] {
            assert_eq!(pairing_text(bad), Err(NodeError::InvalidInput));
        }
        assert!(invite_id("0123456789abcdef").is_ok());
        for bad in ["0123456789ABCDEF", "0123", "0123456789abcdeg"] {
            assert!(invite_id(bad).is_err());
        }
        assert!(node_id(&"a".repeat(52)).is_ok());
        for bad in ["a".repeat(51), "1".repeat(52), "A".repeat(52)] {
            assert!(node_id(&bad).is_err());
        }
        assert!(node_label("Ada's laptop").is_ok());
        assert!(node_label(&"é".repeat(MAX_NODE_LABEL)).is_ok());
        for bad in ["", "  ", "a\nb", "a\u{7}b", &"a".repeat(MAX_NODE_LABEL + 1)] {
            assert_eq!(node_label(bad), Err(NodeError::InvalidInput), "{bad:?}");
        }
    }
}

/// Which relay this node keeps its home connection to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayKind {
    /// Relays are off: only direct paths work.
    None,
    /// The group's own relay (its server's): free.
    Own,
    /// One of Peleda's fleet relays: free for rendezvous, traffic needs a ticket.
    Fleet,
}

/// The relay ticket, as this node holds and uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum RelayTicket {
    /// No ticket source is configured, or it has given no ticket yet.
    None,
    /// The source says there is no entitlement (no subscription): traffic through Peleda's
    /// relays is capped to the free tier.
    NoEntitlement,
    /// A valid ticket is held and presented to fleet relays.
    Valid {
        /// When it expires, milliseconds since the Unix epoch; renewal starts well before.
        expires_at: i64,
    },
    /// The held ticket expired and renewal has not succeeded yet.
    Expired,
    /// The ticket source gave a ticket this node refuses (another signer, key or domain, a closed
    /// window, no relay grant) and no valid one is held: the node is on the free tier and asks
    /// again with backoff. Relays never say whether they pay for a ticket, so this is the node's
    /// own check, the same one relays run.
    Refused,
}

/// How traffic to one node of the group flows right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerPath {
    /// Directly between the two devices.
    Direct,
    /// Through a relay.
    Relay,
    /// No live connection at the moment.
    Idle,
}

/// One other node of the group and how this node reaches it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerLink {
    /// The node's id.
    pub node_id: String,
    /// How traffic flows to it now.
    pub path: PeerPath,
}

/// How this node is connected: its relay, its ticket and the path to each other node, so the app
/// can say what is happening (directly, through the group's server, through Peleda's relay on the
/// free tier or with a subscription).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkStatus {
    /// Which relay is in use.
    pub relay: RelayKind,
    /// The relay's URL, `None` when relays are off.
    pub relay_url: Option<String>,
    /// Whether the node is connected to its relay now.
    pub relay_connected: bool,
    /// The relay ticket.
    pub ticket: RelayTicket,
    /// Every other counting node of the group, by node id.
    pub peers: Vec<PeerLink>,
}
