//! Enrolling a group on an instance and keeping the instance's copy of its log current
//! (BLIND.md, "Who may use it").
//!
//! A member certifies the instance as a blind node: the instance signs its half of the
//! certificate for that member and expiry ([`certificate`], always class `Blind`), the member
//! assembles and appends it; then a node of the group presents the whole log ([`catch_up`]
//! enrolls a tenant it does not find and otherwise sends the entries the instance lacks).

use baton_core::Timestamp;
use baton_group::{GroupLog, NodeCert};
use baton_identity::{Identity, Signature};
use baton_keys::KemPublic;
use baton_lease::NodeClass;
use rowboat_blind::BlindError;
use rowboat_blind::wire::{self, Info, MAX_ENTRIES_PER_REQUEST, ProofRequest, Usage};

use crate::{BlindClient, ClientError, Transport};

/// The instance's blind node certificate for `member` until `expires`, assembled from the
/// instance's proof (fetched through `transport`) and checked: the proof must verify for the
/// instance's node and KEM keys from `info` as class `Blind`, or [`ClientError::WrongInstance`].
pub async fn certificate(
    transport: &dyn Transport,
    info: &Info,
    member: &Identity,
    expires: Timestamp,
) -> Result<NodeCert, ClientError> {
    let req = wire::encode_proof_request(&ProofRequest {
        member: member.public(),
        expires,
    });
    let raw = transport
        .proof(req)
        .await
        .map_err(|_| ClientError::Unreachable)?;
    let proof: [u8; 64] = raw.try_into().map_err(|_| ClientError::WrongInstance)?;
    let kem = KemPublic::from_bytes(&info.kem).map_err(|_| ClientError::WrongInstance)?;
    NodeCert::assemble(
        member,
        info.node,
        kem,
        NodeClass::Blind,
        expires,
        Signature::from_bytes(&proof),
    )
    .map_err(|_| ClientError::WrongInstance)
}

/// What [`catch_up`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaughtUp {
    /// The tenant was created from the whole log.
    Enrolled(Usage),
    /// The instance had the log up to its head; the rest was sent (possibly nothing).
    Appended {
        /// How many entries were sent.
        sent: u64,
        /// The tenant's usage after the last batch.
        usage: Usage,
    },
    /// The instance's copy is ahead of this node's: this node must catch up with its group first.
    Behind(Usage),
}

/// Brings the instance's copy of `log` up to this node's head: enrolls the group (with
/// `ticket`) when the instance has no tenant for it, otherwise checks that the instance's head
/// is an entry of `log` and sends the entries after it in batches. A head that is not in `log`
/// (a fork) is [`ClientError::Refused`] with [`BlindError::Log`]; a revoked instance is
/// `Refused(Gone)`.
pub async fn catch_up(
    client: &BlindClient,
    log: &GroupLog,
    ticket: Option<Vec<u8>>,
) -> Result<CaughtUp, ClientError> {
    let usage = match client.usage().await {
        Ok(u) => u,
        Err(ClientError::Refused(BlindError::UnknownTenant)) => {
            let all = log.entries().iter().map(|e| e.encode()).collect();
            return client.enroll(all, ticket).await.map(CaughtUp::Enrolled);
        }
        Err(e) => return Err(e),
    };
    let entries = log.entries();
    let Some(at) = entries.iter().position(|e| e.seq() == usage.head_seq) else {
        return Ok(CaughtUp::Behind(usage));
    };
    if entries[at].hash() != usage.head_hash {
        return Err(ClientError::Refused(BlindError::Log));
    }
    let rest = &entries[at + 1..];
    let mut last = usage;
    let mut sent = 0u64;
    for batch in rest.chunks(MAX_ENTRIES_PER_REQUEST) {
        last = client
            .append_log(batch.iter().map(|e| e.encode()).collect())
            .await?;
        sent += batch.len() as u64;
    }
    Ok(CaughtUp::Appended { sent, usage: last })
}
