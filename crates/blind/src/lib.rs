//! The blind sync service: a multi-tenant store for what the nodes of a group seal with keys the
//! service never has.
//!
//! A tenant is one group, named by the hash of its genesis entry. The service keeps the group's
//! signed log (to know which node keys count), sealed records of three kinds (draft revisions,
//! journal snapshots, a light cache), reservations of drop boxes (the outbox and wake boxes on the
//! drop protocol served beside it) and short-lived pairing rendezvous slots. It owns no account,
//! fetches no mail, opens nothing it stores and holds no key of any group: its only key is its
//! own node key, certified in each tenant's log as a blind node, which signs nothing but its
//! certificate proofs.
//!
//! The rules live in [`BlindService`]; storage is the [`BlindStore`] seam (one transactional
//! key-value contract, with [`MemoryStore`] here and the redb store in `apps/blind`); requests and
//! replies are [`wire`]; stored values are [`record`]; pairing codes are [`code`].

pub mod code;
pub mod record;
mod replay;
pub mod service;
pub mod store;
pub mod wire;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

use std::sync::Arc;

use baton_core::Timestamp;
use serde::{Deserialize, Serialize};

pub use service::{BlindConfig, BlindService, Instance, Quota, TicketPolicy};
pub use store::{BlindStore, MemoryStore, ReadTxn, Rows, StoreError, WriteTxn};
pub use wire::{Body, Head, Kind, Locator, Op, Reply, Scope, Usage};

/// Where the service reads the time.
pub type Clock = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// Where the service draws random bytes (rendezvous locators).
pub type Random = Arc<dyn Fn(&mut [u8]) + Send + Sync>;

/// Why a request was refused. Travels in replies; `Display` names the kind only and never
/// carries keys, ids or content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum BlindError {
    /// The bytes do not decode as a request of this version, or a field is out of range.
    #[error("malformed request")]
    Malformed,
    /// The request is larger than the service accepts.
    #[error("request too large")]
    TooLarge,
    /// Another protocol version.
    #[error("unsupported version")]
    Version,
    /// The timestamp is outside the freshness window.
    #[error("stale request")]
    Stale,
    /// The signature does not verify under the stated key, context and realm.
    #[error("bad signature")]
    BadSignature,
    /// The nonce was seen within the freshness window.
    #[error("replayed request")]
    Replayed,
    /// No tenant for this group on this instance.
    #[error("unknown tenant")]
    UnknownTenant,
    /// The tenant exists already.
    #[error("tenant exists")]
    Exists,
    /// The group revoked this instance; its tenant is deleted and never comes back.
    #[error("tenant gone")]
    Gone,
    /// The signing key is not a counting, non-blind node of the group.
    #[error("not a member")]
    NotMember,
    /// The presented log does not verify, belongs to another group, does not certify this
    /// instance as a blind node, forks from the stored log or exceeds its caps.
    #[error("invalid group log")]
    Log,
    /// A ticket is required and missing, or it does not verify, is expired or revoked, is for
    /// another subject or grants no sync.
    #[error("ticket refused")]
    Ticket,
    /// The tenant's ticket lapsed: reads, renewals and log updates only.
    #[error("tenant lapsed")]
    Lapsed,
    /// This instance's certificate in the group's log expired: log updates only.
    #[error("instance suspended")]
    Suspended,
    /// A quota of the tenant, the ticket holder or the instance is used up.
    #[error("quota exceeded")]
    Quota,
    /// The tenant's request rate is used up for this hour.
    #[error("rate limited")]
    RateLimited,
    /// The revision is not above the stored one.
    #[error("stale revision")]
    Conflict,
    /// No such record, box reservation or rendezvous slot.
    #[error("not found")]
    NotFound,
    /// The key may not do this (another node's rendezvous side, a bound joiner, a box reservation
    /// without its reader's consent or held by another tenant), or the instance does not serve
    /// this group.
    #[error("denied")]
    Denied,
    /// The service is at a capacity limit, or the box is still being deleted; retry later.
    #[error("busy")]
    Busy,
    /// The store failed; the request may or may not have taken effect.
    #[error("unavailable")]
    Unavailable,
}

/// A configuration value out of range.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid configuration: {0}")]
pub struct ConfigError(pub &'static str);

#[cfg(test)]
mod tests;
