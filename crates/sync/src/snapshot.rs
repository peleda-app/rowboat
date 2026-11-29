//! Journal snapshots for the blind sync instance (docs/BLIND.md, "The node's side"): one
//! account's signed head and every segment from its tip back to the first, so a new or
//! long-offline node installs the journal without asking a peer. Blobs are not in it; they come
//! from the peers (or the provider) when they are read.
//!
//! The bytes are not trusted on the way in: [`crate::Replication::install_snapshot`] verifies the
//! head like an announced one ([`crate::verify_remote`], the node's admission), stages each
//! segment only after it matches the hash its successor names, and installs only a head that
//! continues the node's own replica.

use serde::{Deserialize, Serialize};

use crate::SyncError;
use crate::heads::WireHead;

/// The snapshot format's version.
pub const SNAPSHOT_VERSION: u8 = 1;
/// The largest encoded snapshot; a journal above it is not snapshotted.
pub const MAX_SNAPSHOT: usize = 64 * 1024 * 1024;
/// The most segments one snapshot carries.
pub const MAX_SEGMENTS: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Snapshot {
    pub v: u8,
    pub head: WireHead,
    pub segments: Vec<Vec<u8>>,
}

pub(crate) fn encode(s: &Snapshot) -> Vec<u8> {
    postcard::to_stdvec(s).expect("snapshots encode")
}

/// Reads a snapshot: at most [`MAX_SNAPSHOT`] bytes, the version, at most [`MAX_SEGMENTS`]
/// segments and nothing after them. Never panics.
pub(crate) fn decode(bytes: &[u8]) -> Result<Snapshot, SyncError> {
    if bytes.len() > MAX_SNAPSHOT {
        return Err(SyncError::Malformed);
    }
    match postcard::take_from_bytes::<Snapshot>(bytes) {
        Ok((s, []))
            if s.v == SNAPSHOT_VERSION
                && !s.segments.is_empty()
                && s.segments.len() <= MAX_SEGMENTS =>
        {
            Ok(s)
        }
        _ => Err(SyncError::Malformed),
    }
}

/// Runs the snapshot decoder over `bytes`, for the fuzz target. Never panics.
pub fn fuzz_snapshot(bytes: &[u8]) {
    let _ = decode(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn any_bytes_decode_without_panicking(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
            fuzz_snapshot(&bytes);
        }
    }

    #[test]
    fn trailing_bytes_and_other_versions_are_refused() {
        let head = WireHead::new(
            &skein_storage::SignedHead {
                head: skein_storage::JournalHead {
                    tenant: skein_core::TenantId::new("t").unwrap(),
                    account: skein_core::AccountId::new("a").unwrap(),
                    seq: skein_core::Seq(0),
                    fence: skein_core::FencingToken(0),
                    tip: None,
                },
                attestation: None,
            },
            None,
        );
        let good = Snapshot {
            v: SNAPSHOT_VERSION,
            head: head.clone(),
            segments: vec![vec![1, 2, 3]],
        };
        assert!(decode(&encode(&good)).is_ok());
        let mut trailing = encode(&good);
        trailing.push(0);
        assert!(decode(&trailing).is_err());
        let other = Snapshot {
            v: 2,
            ..good.clone()
        };
        assert!(decode(&encode(&other)).is_err());
        let empty = Snapshot {
            segments: vec![],
            ..good
        };
        assert!(decode(&encode(&empty)).is_err());
    }
}
