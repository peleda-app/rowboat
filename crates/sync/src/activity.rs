//! The activity signal (GROUP.md, "Hooks for Continue on another device"): what one device shows,
//! sent to each of the group's other devices on the link protocol [`ACTIVITY_PROTOCOL`].
//!
//! A frame names the group, the sending and the receiving node, and carries the payload sealed to
//! the receiver's KEM key from its certificate (`baton_keys::seal_box`, bound to all three). The
//! payload is signed by the sender under [`ACTIVITY_CONTEXT`] and holds the view (ids only, or a
//! search's words), the sender's Unix milliseconds and a time-to-live of at most
//! [`MAX_ACTIVITY_TTL_SECS`]. [`open`] checks everything a frame alone can show; [`Replay`]
//! keeps the receiver's clock checks and the newest stamp per sender. Whether the ids exist in
//! the receiver's replica is the node's check. Nothing here logs.

use std::collections::BTreeMap;

use baton_identity::{PublicKey, Signature};
use baton_keys::SealedBox;
use baton_lease::NodeClass;
use rowboat_api::activity::{self, Activity, ActivityView, MAX_ACTIVITY_TTL_SECS};
use rowboat_api::{AccountId, DraftId, MailboxId, MailboxRole, MessageId};
use rowboat_group::Membership;
use rowboat_group::wire;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::SyncError;

/// The link protocol of activity frames.
pub const ACTIVITY_PROTOCOL: &str = "activity";
/// The signing and sealing context of an activity.
pub const ACTIVITY_CONTEXT: &str = "rowboat-activity-v1";
/// The largest activity frame, in bytes.
pub const MAX_ACTIVITY_FRAME: usize = 8 * 1024;
/// How far ahead of the receiver's clock a stamp may lie, in milliseconds.
pub const ACTIVITY_SKEW_MS: i64 = 60_000;
/// The most senders a [`Replay`] remembers.
pub const MAX_SENDERS: usize = 1024;
const VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum WireView {
    Role {
        account: Option<AccountId>,
        role: MailboxRole,
        anchor: Option<MessageId>,
    },
    Mailbox {
        account: AccountId,
        mailbox: MailboxId,
        anchor: Option<MessageId>,
    },
    Message {
        account: AccountId,
        message: MessageId,
    },
    Draft {
        account: AccountId,
        draft: DraftId,
    },
    Search {
        account: Option<AccountId>,
        query: String,
    },
}

impl From<&ActivityView> for WireView {
    fn from(v: &ActivityView) -> Self {
        match v.clone() {
            ActivityView::Role {
                account,
                role,
                anchor,
            } => Self::Role {
                account,
                role,
                anchor,
            },
            ActivityView::Mailbox {
                account,
                mailbox,
                anchor,
            } => Self::Mailbox {
                account,
                mailbox,
                anchor,
            },
            ActivityView::Message { account, message } => Self::Message { account, message },
            ActivityView::Draft { account, draft } => Self::Draft { account, draft },
            ActivityView::Search { account, query } => Self::Search { account, query },
        }
    }
}

impl From<WireView> for ActivityView {
    fn from(v: WireView) -> Self {
        match v {
            WireView::Role {
                account,
                role,
                anchor,
            } => Self::Role {
                account,
                role,
                anchor,
            },
            WireView::Mailbox {
                account,
                mailbox,
                anchor,
            } => Self::Mailbox {
                account,
                mailbox,
                anchor,
            },
            WireView::Message { account, message } => Self::Message { account, message },
            WireView::Draft { account, draft } => Self::Draft { account, draft },
            WireView::Search { account, query } => Self::Search { account, query },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Frame {
    v: u8,
    group: String,
    from: PublicKey,
    to: PublicKey,
    sealed: SealedBox,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Payload {
    v: u8,
    at_ms: i64,
    ttl_secs: u32,
    view: Option<WireView>,
    signature: Signature,
}

#[derive(Serialize)]
struct Signed<'a> {
    v: u8,
    group: &'a str,
    from: &'a PublicKey,
    to: &'a PublicKey,
    at_ms: i64,
    ttl_secs: u32,
    view: &'a Option<WireView>,
}

fn aad(group: &str, from: &PublicKey, to: &PublicKey) -> Vec<u8> {
    wire::encode(&(ACTIVITY_CONTEXT, VERSION, group, from, to))
}

/// An activity as it arrived and passed [`open`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// The sending node, the link-authenticated peer.
    pub from: PublicKey,
    /// When the sender stamped it, by its clock.
    pub at_ms: i64,
    /// What it sent.
    pub activity: Activity,
}

/// Seals `activity` from this node to the node `to`, stamped `at_ms`. `Malformed` when it breaks
/// [`activity::check`]; `NotAuthorized` when `to` is not a counting node of the group.
pub fn seal(
    membership: &Membership,
    to: &PublicKey,
    activity: &Activity,
    at_ms: i64,
) -> Result<Vec<u8>, SyncError> {
    activity::check(activity).map_err(|_| SyncError::Malformed)?;
    seal_any(membership, to, activity, at_ms)
}

/// [`seal`] without [`activity::check`], as a hostile peer would: for the attack tests.
#[cfg(any(test, feature = "testing"))]
pub fn seal_unchecked(
    membership: &Membership,
    to: &PublicKey,
    activity: &Activity,
    at_ms: i64,
) -> Result<Vec<u8>, SyncError> {
    seal_any(membership, to, activity, at_ms)
}

fn seal_any(
    membership: &Membership,
    to: &PublicKey,
    activity: &Activity,
    at_ms: i64,
) -> Result<Vec<u8>, SyncError> {
    let kem = membership
        .with_log(|l| l.state().node(to, membership.now()).map(|c| c.kem.clone()))
        .ok_or(SyncError::NotAuthorized)?;
    let group = membership.group().as_str();
    let identity = &membership.keys().identity;
    let from = identity.public();
    let view = activity.view.as_ref().map(WireView::from);
    let signed = wire::encode(&Signed {
        v: VERSION,
        group,
        from: &from,
        to,
        at_ms,
        ttl_secs: activity.ttl_secs,
        view: &view,
    });
    let payload = Zeroizing::new(wire::encode(&Payload {
        v: VERSION,
        at_ms,
        ttl_secs: activity.ttl_secs,
        signature: identity.sign(ACTIVITY_CONTEXT, &signed),
        view,
    }));
    let sealed = baton_keys::seal_box(&kem, &aad(group, &from, to), &payload)
        .map_err(|_| SyncError::Malformed)?;
    let frame = wire::encode(&Frame {
        v: VERSION,
        group: group.to_owned(),
        from,
        to: *to,
        sealed,
    });
    if frame.len() > MAX_ACTIVITY_FRAME {
        return Err(SyncError::Malformed);
    }
    Ok(frame)
}

/// Opens a frame from `peer` (the link-authenticated sender) on this node: at most
/// [`MAX_ACTIVITY_FRAME`] bytes in its one encoding, of this version, for this group and this
/// node, from `peer` itself, a desktop or phone that counts in the group log now and is not this
/// node; sealed to this node's key and signed by `peer`; the activity passing
/// [`activity::check`]. `None` otherwise, whatever the reason. Checks no clock (see [`Replay`]).
pub fn open(membership: &Membership, peer: &PublicKey, bytes: &[u8]) -> Option<Received> {
    if bytes.len() > MAX_ACTIVITY_FRAME {
        return None;
    }
    let frame: Frame = wire::decode(bytes).ok()?;
    let me = membership.node();
    let group = membership.group().as_str();
    if frame.v != VERSION
        || frame.group != group
        || &frame.from != peer
        || frame.to != me
        || frame.from == me
        || !matches!(
            membership.class_of(&frame.from),
            Some(NodeClass::Desktop | NodeClass::Phone)
        )
        || !membership.counts(&frame.from)
    {
        return None;
    }
    let plain = baton_keys::open_box(
        &membership.keys().kem,
        &aad(group, &frame.from, &frame.to),
        &frame.sealed,
    )
    .ok()?;
    let payload: Payload = wire::decode(&plain).ok()?;
    if payload.v != VERSION {
        return None;
    }
    let signed = wire::encode(&Signed {
        v: payload.v,
        group,
        from: &frame.from,
        to: &frame.to,
        at_ms: payload.at_ms,
        ttl_secs: payload.ttl_secs,
        view: &payload.view,
    });
    frame
        .from
        .verify(ACTIVITY_CONTEXT, &signed, &payload.signature)
        .ok()?;
    let activity = Activity {
        view: payload.view.map(ActivityView::from),
        ttl_secs: payload.ttl_secs,
    };
    activity::check(&activity).ok()?;
    Some(Received {
        from: frame.from,
        at_ms: payload.at_ms,
        activity,
    })
}

/// Runs the frame and payload decoders over `bytes`, for the fuzz target. Never panics.
pub fn fuzz_activity(bytes: &[u8]) {
    let _ = wire::decode::<Frame>(bytes);
    let _ = wire::decode::<Payload>(bytes);
}

/// The receiver's clock checks and the newest stamp it took from each sender, at most
/// [`MAX_SENDERS`]. A signal is fresh when its stamp lies at most [`ACTIVITY_SKEW_MS`] ahead of
/// the receiver's clock, it has not expired by that clock (it expires its time-to-live after its
/// stamp, or after now when the stamp lies ahead: never later), and its stamp is above the
/// newest taken from that sender, so a replay is dropped whether or not it expired.
#[derive(Debug, Default)]
pub struct Replay {
    newest: BTreeMap<PublicKey, i64>,
}

impl Replay {
    /// When `r` expires by the receiver's clock at `now_ms`, if it is fresh. Records nothing.
    pub fn fresh(&self, r: &Received, now_ms: i64) -> Option<i64> {
        if r.at_ms > now_ms.saturating_add(ACTIVITY_SKEW_MS) {
            return None;
        }
        if self.newest.get(&r.from).is_some_and(|n| r.at_ms <= *n) {
            return None;
        }
        let ttl_ms = i64::from(r.activity.ttl_secs.min(MAX_ACTIVITY_TTL_SECS)) * 1000;
        let expires = r.at_ms.min(now_ms).saturating_add(ttl_ms);
        match r.activity.view {
            Some(_) if expires > now_ms => Some(expires),
            None if r
                .at_ms
                .saturating_add(i64::from(MAX_ACTIVITY_TTL_SECS) * 1000)
                > now_ms =>
            {
                Some(now_ms)
            }
            _ => None,
        }
    }

    /// Takes `r` when it is still [`Replay::fresh`] at `now_ms` and there is room: records its
    /// stamp as the sender's newest and returns its expiry. Call it only after every other check
    /// passed.
    pub fn record(&mut self, r: &Received, now_ms: i64) -> Option<i64> {
        let expires = self.fresh(r, now_ms)?;
        if self.newest.len() >= MAX_SENDERS && !self.newest.contains_key(&r.from) {
            let horizon = now_ms
                .saturating_sub(i64::from(MAX_ACTIVITY_TTL_SECS) * 1000)
                .saturating_sub(ACTIVITY_SKEW_MS);
            self.newest.retain(|_, at| *at > horizon);
            if self.newest.len() >= MAX_SENDERS {
                return None;
            }
        }
        self.newest.insert(r.from, r.at_ms);
        Some(expires)
    }
}

#[cfg(test)]
mod tests;
