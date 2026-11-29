//! Signed group records: small values every node of a group holds and applies alike, beside the
//! Baton group log (whose operations are a closed, generic set). Each record is signed by the node
//! that wrote it under a context bound to the group and its genesis, carries a version, and is
//! checked against the group log when it arrives and again whenever it is used, so a record of a
//! node that no longer counts is never applied.
//!
//! Keys are a closed vocabulary ([`RecordKey`]) with a rule for who may write each:
//!
//! - [`RecordKey::NotifyRules`]: the person's notification rules, written by a device of the
//!   group (a desktop or phone certificate that counts); never by a server.
//! - [`RecordKey::TakeoverDelay`]: how long the group's server must be silent before the
//!   devices take its accounts over ([`TakeoverDelay`]), written by a device of the group (a
//!   desktop or phone certificate that counts); never by a server, so a server cannot keep the
//!   devices from taking over.
//! - [`RecordKey::RemoteContent`]: the senders whose messages may load remote content, written
//!   by a device of the group (a desktop or phone certificate that counts); never by a server,
//!   so a server cannot make the devices' Original view reach out to a sender.
//! - [`RecordKey::PushRegistration`]: a device's push registration, written only by that device,
//!   which must count. The device's own tombstone (no body) carries the next version like any
//!   write. Any other node that counts may write a withdrawal: a tombstone at the version of the
//!   device's registration it withdraws, so the node that learns from a push service that a token
//!   is gone can withdraw it for every node. A withdrawal is taken only over that exact
//!   registration, so it never beats the device's newer registration and its version cannot run
//!   ahead of the device's.
//! - [`RecordKey::Wipe`]: the wipe command for a revoked node (`crate::wipe`), written by a node
//!   whose member is an owner or admin and that holds `admin` and `command(wipe)` on the target's
//!   node resource; its body is a [`crate::wipe::WipeRecord`] whose command is for that node. Every
//!   node keeps it so any of them, the server included, sends it with a revocation notice.
//!
//! The newest record per key wins: the higher version, then a withdrawal over the registration it
//! withdraws, then the higher signer key and signature bytes, so every node picks the same one
//! whatever the order records arrive in. A replayed record is never newer than the one it was
//! replaced by. Records travel over the `records` link
//! protocol: the opener sends its set, the other side answers with its own, each merges.

use std::collections::BTreeMap;
use std::time::Duration;

use baton_core::GroupId;
use baton_identity::{Identity, PublicKey, Signature};
use baton_lease::NodeClass;
use baton_link::{Duplex, Link, Protocol};
use serde::{Deserialize, Serialize};

use crate::{Membership, MembershipError, wire};

/// The link protocol records are exchanged on.
pub const RECORDS_PROTOCOL: &str = "records";
/// The version of [`GroupRecord`] and of the exchange.
pub const RECORD_VERSION: u8 = 1;
/// Most bytes of a record's body.
pub const MAX_RECORD_BODY: usize = 64 * 1024;
/// Most records a set holds.
pub const MAX_RECORDS: usize = 256;
/// Most bytes of one exchange message.
pub const MAX_EXCHANGE: usize = MAX_RECORDS * (MAX_RECORD_BODY + 1024) + 1024;
const CONTEXT: &str = "rowboat-record-v1";
const MAX_ENCODED: usize = MAX_RECORD_BODY + 1024;

/// Why a record was refused. Kinds only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    /// It does not decode, breaks a cap or has an unknown version.
    #[error("malformed record")]
    Malformed,
    /// The signature does not verify for this group.
    #[error("bad signature")]
    BadSignature,
    /// Its signer does not count in the group now, or may not write this key.
    #[error("signer not allowed")]
    NotAllowed,
    /// The set already holds [`MAX_RECORDS`] keys.
    #[error("record set full")]
    Full,
}

/// What a record is about.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RecordKey {
    /// The person's notification rules.
    NotifyRules,
    /// The push registration of the device with this node key.
    PushRegistration(PublicKey),
    /// The group's takeover delay ([`TakeoverDelay`]).
    TakeoverDelay,
    /// The wipe command for the node with this key.
    Wipe(PublicKey),
    /// The senders whose messages may load remote content (`rowboat_remote::RemoteSenders`).
    RemoteContent,
}

/// The body of a [`RecordKey::TakeoverDelay`] record: how long the group's server must be
/// silent before the devices take its accounts over, the same for every node of the group (a
/// phone waits a fixed multiple of it). Between [`TakeoverDelay::MIN`] and
/// [`TakeoverDelay::MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverDelay {
    v: u8,
    takeover_ms: u64,
}

impl TakeoverDelay {
    /// The body's version.
    pub const VERSION: u8 = 1;
    /// The shortest delay a record may carry (tests run with seconds; the node API asks for a
    /// minute outside the test profile).
    pub const MIN: Duration = Duration::from_secs(1);
    /// The longest delay a record may carry.
    pub const MAX: Duration = Duration::from_secs(24 * 60 * 60);
    const MAX_ENCODED: usize = 16;

    /// A body for `delay`, `None` outside [`TakeoverDelay::MIN`]..=[`TakeoverDelay::MAX`] or
    /// not a whole number of milliseconds.
    pub fn new(delay: Duration) -> Option<Self> {
        let ms = u64::try_from(delay.as_millis()).ok()?;
        (Duration::from_millis(ms) == delay && (Self::MIN..=Self::MAX).contains(&delay)).then_some(
            Self {
                v: Self::VERSION,
                takeover_ms: ms,
            },
        )
    }

    /// The delay.
    pub fn delay(&self) -> Duration {
        Duration::from_millis(self.takeover_ms)
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        wire::encode(self)
    }

    /// Parses the canonical encoding: the version, the bounds and the exact bytes are checked,
    /// so equal delays have one encoding. Never panics.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > Self::MAX_ENCODED {
            return Err(RecordError::Malformed);
        }
        let d: Self = wire::decode(bytes).map_err(|_| RecordError::Malformed)?;
        match Self::new(d.delay()) {
            Some(ok) if d.v == Self::VERSION && ok.encode() == bytes => Ok(ok),
            _ => Err(RecordError::Malformed),
        }
    }
}

/// One signed record. `body` is `None` for a tombstone.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRecord {
    /// [`RECORD_VERSION`].
    pub v: u8,
    /// What it is about.
    pub key: RecordKey,
    /// Its version; a newer record of the same key has a higher one.
    pub version: u64,
    /// The node that wrote it.
    pub signer: PublicKey,
    /// When it was written, by the signer's clock, Unix milliseconds.
    pub at_ms: i64,
    /// The value, or `None` for a tombstone.
    pub body: Option<Vec<u8>>,
    /// The signer's signature over everything above, bound to the group.
    pub sig: Signature,
}

impl std::fmt::Debug for GroupRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupRecord")
            .field("key", &self.key)
            .field("version", &self.version)
            .field("signer", &self.signer)
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .finish()
    }
}

#[derive(Serialize)]
struct Signed<'a> {
    group: &'a str,
    genesis: &'a [u8; 32],
    v: u8,
    key: &'a RecordKey,
    version: u64,
    signer: &'a PublicKey,
    at_ms: i64,
    body: &'a Option<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
fn signed_bytes(
    group: &GroupId,
    genesis: &[u8; 32],
    v: u8,
    key: &RecordKey,
    version: u64,
    signer: &PublicKey,
    at_ms: i64,
    body: &Option<Vec<u8>>,
) -> Vec<u8> {
    wire::encode(&Signed {
        group: group.as_str(),
        genesis,
        v,
        key,
        version,
        signer,
        at_ms,
        body,
    })
}

impl GroupRecord {
    /// Signs a record with `identity` for the group `group` with genesis hash `genesis`.
    /// [`RecordError::Malformed`] when the body is over [`MAX_RECORD_BODY`].
    pub fn sign(
        identity: &Identity,
        group: &GroupId,
        genesis: &[u8; 32],
        key: RecordKey,
        version: u64,
        at_ms: i64,
        body: Option<Vec<u8>>,
    ) -> Result<Self, RecordError> {
        if body.as_ref().is_some_and(|b| b.len() > MAX_RECORD_BODY) {
            return Err(RecordError::Malformed);
        }
        let signer = identity.public();
        let bytes = signed_bytes(
            group,
            genesis,
            RECORD_VERSION,
            &key,
            version,
            &signer,
            at_ms,
            &body,
        );
        let sig = identity.sign(CONTEXT, &bytes);
        Ok(Self {
            v: RECORD_VERSION,
            key,
            version,
            signer,
            at_ms,
            body,
            sig,
        })
    }

    /// Checks the form and the signature for `group` and `genesis`; says nothing about whether
    /// the signer may write it.
    pub fn verify(&self, group: &GroupId, genesis: &[u8; 32]) -> Result<(), RecordError> {
        if self.v != RECORD_VERSION
            || self
                .body
                .as_ref()
                .is_some_and(|b| b.len() > MAX_RECORD_BODY)
        {
            return Err(RecordError::Malformed);
        }
        let bytes = signed_bytes(
            group,
            genesis,
            self.v,
            &self.key,
            self.version,
            &self.signer,
            self.at_ms,
            &self.body,
        );
        self.signer
            .verify(CONTEXT, &bytes, &self.sig)
            .map_err(|_| RecordError::BadSignature)
    }

    /// [`GroupRecord::verify`] for `m`'s group, then whether its signer may write it now:
    /// the signer counts in the log, and the key's rule holds (see the module docs).
    pub fn check(&self, m: &Membership) -> Result<(), RecordError> {
        self.verify(m.group(), &m.genesis_hash())?;
        if let (RecordKey::Wipe(target), Some(body)) = (&self.key, &self.body) {
            let record =
                crate::wipe::WipeRecord::decode(body).map_err(|_| RecordError::Malformed)?;
            if crate::wipe::target_of(&record.command).as_deref() != Some(target.node_id().as_str())
            {
                return Err(RecordError::Malformed);
            }
        }
        if allowed(m, &self.key, &self.signer, self.body.is_some()) {
            Ok(())
        } else {
            Err(RecordError::NotAllowed)
        }
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        wire::encode(self)
    }

    /// Parses the canonical encoding; checks the form only (never the signature). Never panics.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > MAX_ENCODED {
            return Err(RecordError::Malformed);
        }
        let r: Self = wire::decode(bytes).map_err(|_| RecordError::Malformed)?;
        if r.v != RECORD_VERSION || r.body.as_ref().is_some_and(|b| b.len() > MAX_RECORD_BODY) {
            return Err(RecordError::Malformed);
        }
        Ok(r)
    }

    fn rank(&self) -> (u64, bool, [u8; 32], [u8; 64]) {
        (
            self.version,
            self.withdraws().is_some(),
            self.signer.to_bytes(),
            self.sig.to_bytes(),
        )
    }

    fn withdraws(&self) -> Option<&PublicKey> {
        match &self.key {
            RecordKey::PushRegistration(d) if self.body.is_none() && d != &self.signer => Some(d),
            _ => None,
        }
    }
}

/// Whether `signer` may write `key` (with a body, or a tombstone) in `m`'s group now.
pub fn allowed(m: &Membership, key: &RecordKey, signer: &PublicKey, body: bool) -> bool {
    if !m.counts(signer) {
        return false;
    }
    match key {
        RecordKey::NotifyRules | RecordKey::TakeoverDelay | RecordKey::RemoteContent => matches!(
            m.class_of(signer),
            Some(NodeClass::Desktop | NodeClass::Phone)
        ),
        RecordKey::PushRegistration(device) => m.counts(device) && (!body || device == signer),
        RecordKey::Wipe(target) => {
            let Some(resource) = crate::node_resource(target.node_id().as_str()) else {
                return false;
            };
            m.was_certified(target)
                && matches!(
                    m.role_of(signer),
                    Some(baton_group::Role::Owner | baton_group::Role::Admin)
                )
                && m.node_may(signer, &resource, &baton_group::Capability::Admin)
                && m.node_may(
                    signer,
                    &resource,
                    &baton_group::Capability::Command(crate::wipe::WIPE_CLASS.to_owned()),
                )
        }
    }
}

/// The newest record per key, as far as this node knows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordSet {
    records: BTreeMap<RecordKey, GroupRecord>,
}

/// What [`RecordSet::merge`] did with a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Merged {
    /// It is the newest of its key now.
    Taken,
    /// The set already held it or a newer record of its key.
    Kept,
}

impl RecordSet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks `record` against `m` ([`GroupRecord::check`]) and keeps it when it is newer than
    /// what the set holds for its key. A withdrawal is refused unless the set holds the
    /// registration it withdraws (or a withdrawal of it). Nothing changes when a check fails.
    pub fn merge(&mut self, record: GroupRecord, m: &Membership) -> Result<Merged, RecordError> {
        record.check(m)?;
        let held = self.records.get(&record.key);
        if let Some(device) = record.withdraws() {
            let over = held.is_some_and(|h| {
                h.version == record.version && (h.withdraws().is_some() || h.signer == *device)
            });
            if !over && !held.is_some_and(|h| h.rank() >= record.rank()) {
                return Err(RecordError::NotAllowed);
            }
        }
        match held {
            Some(held) if held.rank() >= record.rank() => Ok(Merged::Kept),
            None if self.records.len() >= MAX_RECORDS => Err(RecordError::Full),
            _ => {
                self.records.insert(record.key.clone(), record);
                Ok(Merged::Taken)
            }
        }
    }

    /// The record of `key` when its signer may still write it in `m` (a record of a node removed
    /// since is never applied), with a body (a tombstone reads as nothing).
    pub fn get(&self, key: &RecordKey, m: &Membership) -> Option<&GroupRecord> {
        self.records
            .get(key)
            .filter(|r| r.body.is_some() && allowed(m, &r.key, &r.signer, true))
    }

    /// Every record with a body whose signer may still write it in `m`, in key order.
    pub fn live(&self, m: &Membership) -> Vec<&GroupRecord> {
        self.records
            .values()
            .filter(|r| r.body.is_some() && allowed(m, &r.key, &r.signer, true))
            .collect()
    }

    /// Every record held, tombstones included, in key order.
    pub fn all(&self) -> Vec<GroupRecord> {
        self.records.values().cloned().collect()
    }

    /// The version a new record of `key` written by this node should carry.
    pub fn next_version(&self, key: &RecordKey) -> u64 {
        self.records
            .get(key)
            .map_or(1, |r| r.version.saturating_add(1))
    }

    /// The version a withdrawal of `device`'s registration should carry: the version of its
    /// registration held now, when that one is live in `m`.
    pub fn withdrawal_version(&self, device: &PublicKey, m: &Membership) -> Option<u64> {
        self.get(&RecordKey::PushRegistration(*device), m)
            .map(|r| r.version)
    }

    /// Drops the records whose signer was revoked and the registrations of a device that was
    /// revoked or never certified in the group; returns how many went.
    pub fn prune(&mut self, m: &Membership) -> usize {
        let before = self.records.len();
        self.records.retain(|k, r| {
            let device_gone = match k {
                RecordKey::PushRegistration(d) => m.is_revoked_node(d) || !m.was_certified(d),
                RecordKey::Wipe(d) => !m.was_certified(d),
                RecordKey::NotifyRules | RecordKey::TakeoverDelay | RecordKey::RemoteContent => {
                    false
                }
            };
            !m.is_revoked_node(&r.signer) && !device_gone
        });
        before - self.records.len()
    }

    /// The stored form: every record, canonically encoded.
    pub fn encode(&self) -> Vec<u8> {
        let all: Vec<Vec<u8>> = self.records.values().map(GroupRecord::encode).collect();
        wire::encode(&all)
    }

    /// Every record of a stored form that decodes, without any check: the caller merges each
    /// through [`RecordSet::merge`]. Never panics.
    pub fn decode_stored(bytes: &[u8]) -> Vec<GroupRecord> {
        if bytes.len() > MAX_EXCHANGE {
            return Vec::new();
        }
        wire::decode::<Vec<Vec<u8>>>(bytes)
            .map(|all| {
                all.iter()
                    .take(MAX_RECORDS)
                    .filter_map(|b| GroupRecord::decode(b).ok())
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[derive(Serialize, Deserialize)]
struct Exchange {
    v: u8,
    group: GroupId,
    genesis: [u8; 32],
    records: Vec<Vec<u8>>,
}

fn message(m: &Membership, records: &[GroupRecord]) -> Vec<u8> {
    wire::encode(&Exchange {
        v: RECORD_VERSION,
        group: m.group().clone(),
        genesis: m.genesis_hash(),
        records: records
            .iter()
            .take(MAX_RECORDS)
            .map(GroupRecord::encode)
            .collect(),
    })
}

fn parse(m: &Membership, bytes: &[u8]) -> Result<Vec<GroupRecord>, MembershipError> {
    let x: Exchange = wire::decode(bytes)?;
    if x.v != RECORD_VERSION
        || &x.group != m.group()
        || x.genesis != m.genesis_hash()
        || x.records.len() > MAX_RECORDS
    {
        return Err(MembershipError::Malformed);
    }
    Ok(x.records
        .iter()
        .filter_map(|b| GroupRecord::decode(b).ok())
        .collect())
}

fn protocol() -> Protocol {
    Protocol::new(RECORDS_PROTOCOL).expect("constant")
}

/// Sends `ours` to `peer` and returns the records it answered with, unchecked (merge each).
pub async fn exchange(
    m: &Membership,
    link: &dyn Link,
    peer: &PublicKey,
    ours: &[GroupRecord],
    limit: Duration,
) -> Result<Vec<GroupRecord>, MembershipError> {
    let mut stream = tokio::time::timeout(limit, link.open(peer, &protocol()))
        .await
        .map_err(|_| MembershipError::TimedOut)?
        .map_err(|_| MembershipError::Unreachable)?;
    wire::write_frame(&mut *stream, &message(m, ours), limit).await?;
    let bytes = wire::read_frame(&mut *stream, MAX_EXCHANGE, limit).await?;
    parse(m, &bytes)
}

/// Answers one exchange on an accepted stream: reads the peer's records, sends `ours`, returns
/// the peer's, unchecked (merge each).
pub async fn answer(
    m: &Membership,
    stream: &mut dyn Duplex,
    ours: &[GroupRecord],
    limit: Duration,
) -> Result<Vec<GroupRecord>, MembershipError> {
    let bytes = wire::read_frame(stream, MAX_EXCHANGE, limit).await?;
    let theirs = parse(m, &bytes)?;
    wire::write_frame(stream, &message(m, ours), limit).await?;
    Ok(theirs)
}

/// Runs the record and exchange decoders over `bytes`, for the fuzz target. Never panics.
pub fn fuzz_decoders(bytes: &[u8]) {
    if let Ok(r) = GroupRecord::decode(bytes) {
        assert_eq!(GroupRecord::decode(&r.encode()).ok(), Some(r));
    }
    let _ = wire::decode::<Exchange>(bytes);
    let _ = RecordSet::decode_stored(bytes);
    fuzz_takeover(bytes);
}

/// Runs the takeover delay body decoder over `bytes`, for the fuzz target: whatever decodes
/// is within the bounds and encodes back to the same bytes. Never panics on hostile input.
pub fn fuzz_takeover(bytes: &[u8]) {
    if let Ok(d) = TakeoverDelay::decode(bytes) {
        assert_eq!(d.encode(), bytes);
        assert!((TakeoverDelay::MIN..=TakeoverDelay::MAX).contains(&d.delay()));
    }
}

#[cfg(test)]
mod tests;
