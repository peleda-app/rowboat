//! The node's side of blind sync (docs/BLIND.md): what a node of a group does with a blind sync
//! instance that stores only what the group seals.
//!
//! - [`Transport`] carries raw requests (an HTTP implementation in the composition root,
//!   [`InProcess`] to a service in the same process); [`BlindClient`] signs them with the node's key under the
//!   instance's realm, stamps them with the node's clock and a fresh nonce and decodes replies.
//! - [`enroll`]: the instance's half of its blind node certificate, enrollment from genesis, and
//!   keeping the instance's copy of the group log current.
//! - [`Sealer`]: record keys and sealing under a key of the group the instance never has.
//! - [`drafts`]: drafts mirrored as sealed revisions, so a draft typed while its owner is away is
//!   not lost; the highest revision wins and an older one never comes back.
//! - [`snapshots`]: journal snapshots sealed in chunks under a manifest, for a fast catch-up.
//! - [`blobs`]: the blobs parked commands carry, so the owner runs a send while its issuer is
//!   away.
//! - [`outbox`]: commands parked in a drop box reserved by the tenant, sealed so only nodes of the
//!   group open them, run by the owner through a handler that answers a repeat from its record,
//!   and settled back to the issuer's own reply box ([`outbox::Replies`]).
//! - [`pairing`]: short pairing codes: a slot at the instance's rendezvous, CPace over the code's
//!   secret with one attempt per code, carrying the inviter's sealed invite.
//!
//! A library: time and randomness come in as [`Clock`] and [`Random`], storage stays with the
//! caller, and nothing here holds a key the instance could use.

pub mod blobs;
mod client;
pub mod drafts;
pub mod enroll;
pub mod outbox;
pub mod pairing;
mod sealer;
pub mod snapshots;
mod transport;

use rowboat_blind::BlindError;

pub use client::{BlindClient, Joiner};
pub use rowboat_blind::{Clock, Random};
pub use sealer::{Sealer, record_key};
pub use transport::{InProcess, Transport, TransportError};

/// Why a blind sync step failed. Kinds only: never content, a key or an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    /// The instance could not be reached, or its reply did not decode.
    #[error("instance unreachable")]
    Unreachable,
    /// The instance refused the request.
    #[error("refused: {0}")]
    Refused(BlindError),
    /// A reply of another shape than the operation's.
    #[error("unexpected reply")]
    Unexpected,
    /// A record, snapshot, parked command or pairing message that does not open under the
    /// group's key, belongs elsewhere or breaks a rule of its form.
    #[error("does not open")]
    Sealed,
    /// The value is larger than a record or a message may be.
    #[error("too large")]
    TooLarge,
    /// The instance is not the one the caller expected, or the request does not fit it.
    #[error("wrong instance")]
    WrongInstance,
    /// A snapshot older than the caller already has, or a chunk missing: the instance rolled
    /// back or lost data.
    #[error("stale")]
    Stale,
    /// A pairing code that does not parse, did not match or was used up.
    #[error("pairing code rejected")]
    CodeRejected,
    /// A drop box step failed.
    #[error("mailbox failed")]
    Mailbox,
    /// The step did not finish in time.
    #[error("timed out")]
    TimedOut,
}

impl From<BlindError> for ClientError {
    fn from(e: BlindError) -> Self {
        Self::Refused(e)
    }
}

impl From<baton_mailbox::MailboxError> for ClientError {
    fn from(_: baton_mailbox::MailboxError) -> Self {
        Self::Mailbox
    }
}

/// Runs every decoder of bytes from the instance, the drop service or a joiner over `bytes`:
/// sealed values, drafts, snapshot manifests and chunks, parked commands and answers, pairing
/// messages. For the fuzz target; never panics.
pub fn fuzz_decoders(bytes: &[u8]) {
    let s = Sealer::new(1, baton_seal::Key::from_bytes([1; 32]));
    let _ = s.open("fuzz", b"fuzz", bytes);
    drafts::fuzz(bytes);
    snapshots::fuzz(bytes);
    outbox::fuzz(bytes);
    blobs::fuzz(bytes);
    pairing::fuzz_message(bytes);
}

#[cfg(test)]
mod tests;
