//! Membership confirmation (GROUP.md, "Lost devices"): how long this node has gone without a
//! verified contact with its group, a log head equal to or newer than its own from another
//! counting node or the server.
//!
//! The silence is counted on the node's monotonic clock while it runs and saved as elapsed time,
//! so a wall clock moved back never shortens it. Across a restart the time the node was off is
//! added from the wall clock, never less than nothing: a clock moved back while the node was off
//! adds nothing, and the monotonic count carries on from what was saved. The caller passes both
//! clocks' readings in milliseconds; this module reads no clock itself.

use std::sync::{Arc, Mutex};

use baton_core::GroupId;
use baton_state::{Expect, RecordName, StateStore};
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::{MembershipError, wire};

/// The state store record that keeps the confirmation.
pub const CONFIRMATION_RECORD: &str = "rowboat/confirmation";
/// The record's format version.
pub const CONFIRMATION_VERSION: u8 = 1;
const MAX_RECORD: usize = 64;

/// The stored confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmRecord {
    v: u8,
    /// Silence counted when it was saved, in milliseconds.
    pub silence_ms: u64,
    /// The wall clock when it was saved, in Unix milliseconds.
    pub wall_ms: i64,
    /// Whether the node ever confirmed.
    pub confirmed: bool,
}

impl ConfirmRecord {
    /// A record of `silence_ms` saved at `wall_ms`.
    pub fn new(silence_ms: u64, wall_ms: i64, confirmed: bool) -> Self {
        Self {
            v: CONFIRMATION_VERSION,
            silence_ms,
            wall_ms,
            confirmed,
        }
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        wire::encode(self)
    }

    /// Parses the canonical encoding of the current version. Never panics.
    pub fn decode(bytes: &[u8]) -> Result<Self, MembershipError> {
        if bytes.len() > MAX_RECORD {
            return Err(MembershipError::Malformed);
        }
        let r: Self = wire::decode(bytes)?;
        if r.v != CONFIRMATION_VERSION {
            return Err(MembershipError::Malformed);
        }
        Ok(r)
    }
}

/// What [`Confirmation::status`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmStatus {
    /// Whether the node ever confirmed its membership.
    pub confirmed: bool,
    /// Milliseconds since the last confirmation (or since counting began).
    pub silence_ms: u64,
    /// Whether the silence reached the limit given.
    pub locked: bool,
}

#[derive(Debug, Clone, Copy)]
struct Inner {
    base_ms: u64,
    mono_at: i64,
    confirmed: bool,
}

/// The node's membership confirmation, kept in its state store.
///
/// Guarantees: the silence only grows between confirmations, by the monotonic readings given
/// (a reading below the last one adds nothing); [`Confirmation::confirm`] sets it to zero and
/// saves at once; a missing or unreadable record starts the count at zero, unconfirmed.
pub struct Confirmation {
    store: Arc<dyn StateStore>,
    group: GroupId,
    inner: Mutex<Inner>,
}

fn name() -> RecordName {
    RecordName::new(CONFIRMATION_RECORD).expect("constant")
}

impl Confirmation {
    /// Loads the saved confirmation of `group`, adding the time since it was saved by the wall
    /// clock (`wall_ms`), never less than zero; `mono_ms` is the monotonic clock now.
    pub async fn load(
        store: Arc<dyn StateStore>,
        group: GroupId,
        mono_ms: i64,
        wall_ms: i64,
    ) -> Result<Self, MembershipError> {
        let saved = store
            .get(&group, &name())
            .await
            .map_err(|_| MembershipError::Storage)?
            .and_then(|(bytes, _)| ConfirmRecord::decode(&bytes).ok());
        let inner = match saved {
            Some(r) => Inner {
                base_ms: r
                    .silence_ms
                    .saturating_add(u64::try_from(wall_ms.saturating_sub(r.wall_ms)).unwrap_or(0)),
                mono_at: mono_ms,
                confirmed: r.confirmed,
            },
            None => Inner {
                base_ms: 0,
                mono_at: mono_ms,
                confirmed: false,
            },
        };
        let c = Self {
            store,
            group,
            inner: Mutex::new(inner),
        };
        if saved.is_none() {
            c.save(mono_ms, wall_ms).await?;
        }
        Ok(c)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn silence(inner: &Inner, mono_ms: i64) -> u64 {
        inner
            .base_ms
            .saturating_add(u64::try_from(mono_ms.saturating_sub(inner.mono_at)).unwrap_or(0))
    }

    /// The silence at `mono_ms`.
    pub fn silence_ms(&self, mono_ms: i64) -> u64 {
        Self::silence(&self.lock(), mono_ms)
    }

    /// The status at `mono_ms` against `limit_ms` (`0` never locks): locked when the silence is
    /// at least the limit.
    pub fn status(&self, mono_ms: i64, limit_ms: u64) -> ConfirmStatus {
        let inner = *self.lock();
        let silence_ms = Self::silence(&inner, mono_ms);
        ConfirmStatus {
            confirmed: inner.confirmed,
            silence_ms,
            locked: limit_ms > 0 && silence_ms >= limit_ms,
        }
    }

    /// A verified contact happened: the silence is zero from `mono_ms`, saved at once.
    pub async fn confirm(&self, mono_ms: i64, wall_ms: i64) -> Result<(), MembershipError> {
        {
            let mut inner = self.lock();
            *inner = Inner {
                base_ms: 0,
                mono_at: mono_ms,
                confirmed: true,
            };
        }
        self.save(mono_ms, wall_ms).await
    }

    /// Saves the silence counted up to `mono_ms`, stamped with `wall_ms`.
    pub async fn save(&self, mono_ms: i64, wall_ms: i64) -> Result<(), MembershipError> {
        let record = {
            let mut inner = self.lock();
            let silence = Self::silence(&inner, mono_ms);
            if mono_ms > inner.mono_at {
                inner.base_ms = silence;
                inner.mono_at = mono_ms;
            }
            ConfirmRecord::new(silence, wall_ms, inner.confirmed)
        };
        self.store
            .put(
                &self.group,
                &name(),
                Bytes::from(record.encode()),
                Expect::Any,
            )
            .await
            .map(|_| ())
            .map_err(|_| MembershipError::Storage)
    }
}

/// Runs the record decoder over `bytes`, for the fuzz target. Never panics.
pub fn fuzz_decoders(bytes: &[u8]) {
    if let Ok(r) = ConfirmRecord::decode(bytes) {
        assert_eq!(r.encode(), bytes);
    }
}

#[cfg(test)]
mod tests;
