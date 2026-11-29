//! The node's own flows through the blind sync instance (docs/BLIND.md, "The node's side"):
//! commands parked when no owner answers and drained by the owner, drafts mirrored on save and
//! merged into the owner's index, journal snapshots written by the leader and read by a node
//! that is new or far behind, and short pairing codes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use baton_core::Timestamp;
use baton_group::Op;
use baton_identity::{Identity, PublicKey, Signature};
use bytes::Bytes;
use rowboat_api::NodeError;
use rowboat_blind_client::blobs::ParkedBlobs;
use rowboat_blind_client::drafts::{DraftMirror, Mirrored};
use rowboat_blind_client::outbox::{Handler, MAX_BATCH, Outbox, Ran, Replies, Settle, reply_seed};
use rowboat_blind_client::pairing::{CodeInvite, CodeJoin, CodeParams, InviteStep};
use rowboat_blind_client::snapshots::Snapshots;
use rowboat_blind_client::{BlindClient, ClientError, Sealer};
use rowboat_group::{Membership, account_resource};
use rowboat_sync::drafts::DraftEntry;
use rowboat_sync::{Parking, Replication, SyncError};
use serde::{Deserialize, Serialize};
use skein_core::{AccountId, BlobHash};
use tracing::{info, warn};

use super::{BlindSync, Standing, client, clock, os_random, standing};
use crate::boot::Core;

/// How often the node looks at the instance, and when it parks and snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindTiming {
    /// How often the node parks, collects, drains, mirrors and snapshots (30 s by default; the
    /// heartbeat in the test profile).
    pub tick: Duration,
    /// How long a command waits for an owner before it is parked; `None` (the default) takes the
    /// group's takeover delay (question 144).
    pub park_after: Option<Duration>,
    /// How often the leader of an account writes a snapshot of its journal when the journal
    /// moved (daily by default); it also writes one when it starts leading the account
    /// (question 145).
    pub snapshot_every: Duration,
}

impl Default for BlindTiming {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(30),
            park_after: None,
            snapshot_every: Duration::from_secs(24 * 60 * 60),
        }
    }
}

/// How far a followed replica may be behind the instance's snapshot before the node installs the
/// snapshot instead of waiting for its peers.
pub const SNAPSHOT_GAP: u64 = 256;
/// Every how many ticks the owner merges the drafts the instance holds into its index (and at
/// once when it starts leading an account).
const RESTORE_EVERY: u32 = 10;
/// Every how many ticks a node collects answers while nothing it issued is parked.
const COLLECT_EVERY: u32 = 10;
/// How long a key epoch's older outbox is still drained after a rotation.
const OLD_OUTBOX_MS: i64 = 2 * 24 * 60 * 60 * 1000;
/// When an older epoch's outbox may be released once a drain leaves it empty (question 147).
const RELEASE_AFTER_MS: i64 = 24 * 60 * 60 * 1000;
const MIRROR_FORMAT: u8 = 2;
const MIRROR_CONTEXT: &str = "rowboat-draft-mirror-v1";
const STEP_EVERY: Duration = Duration::from_secs(1);
const JOIN_POLL: Duration = Duration::from_millis(500);
const JOIN_WAIT_MS: i64 = 2 * rowboat_blind_client::pairing::CONFIRM_MS;

/// What the node keeps of its flows through the instance.
#[derive(Default)]
pub(crate) struct Flows {
    pub timing: BlindTiming,
    pub wake: tokio::sync::Notify,
    replies: tokio::sync::Mutex<Option<Arc<Replies>>>,
    outboxes: tokio::sync::Mutex<BTreeMap<(String, u64), Arc<Outbox>>>,
    released: std::sync::Mutex<BTreeSet<(String, u64)>>,
    sealers: std::sync::Mutex<BTreeMap<String, Sealer>>,
    mirrored: std::sync::Mutex<BTreeMap<String, u64>>,
    restored: std::sync::Mutex<BTreeSet<String>>,
    snapshots: std::sync::Mutex<BTreeMap<String, (u64, i64)>>,
    caught: std::sync::Mutex<BTreeSet<String>>,
}

impl Flows {
    /// Looks at the snapshots of every followed account again on the next tick.
    pub(crate) fn recheck_snapshots(&self) {
        lock(&self.caught).clear();
    }
}

impl Flows {
    pub(crate) fn new(timing: BlindTiming) -> Self {
        Self {
            timing,
            ..Self::default()
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn mirrored_revision(&self, id: &str) -> Option<u64> {
        lock(&self.mirrored).get(id).copied()
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn snapshot_of(&self, account: &str) -> Option<u64> {
        lock(&self.snapshots).get(account).map(|(seq, _)| *seq)
    }
}

/// The bytes the instance charges the group for, when it is certified and answers.
#[cfg(any(test, feature = "testing"))]
pub(crate) async fn used_bytes(core: &Core) -> Option<u64> {
    let (c, _) = active(core).await?;
    c.usage().await.ok().map(|u| u.bytes)
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now(core: &Core) -> i64 {
    core.clock.now_ms()
}

/// The client of the instance when the group's log certifies it and has not revoked it, and
/// whether it may take writes (its certificate has not expired).
async fn active(core: &Core) -> Option<(Arc<BlindClient>, bool)> {
    let config = core.blind.config.clone()?;
    let c = client(core, &config).await.ok()?;
    let m = core.group.membership().ok()?;
    let at = Timestamp(now(core));
    match m.with_log(|l| standing(l, &c.info().node, at)) {
        Standing::Counts(_) => Some((c, true)),
        Standing::Expired(_) => Some((c, false)),
        _ => None,
    }
}

/// The account's sealer at its current epoch, opening every older epoch this node holds a key
/// of; cached until the epoch moves.
fn sealer(flows: &Flows, m: &Membership, account: &str) -> Option<Sealer> {
    let resource = account_resource(account)?;
    let current = m
        .with_log(|l| l.state().resource(&resource).map(|r| r.epoch()))
        .filter(|e| *e > 0)?;
    if let Some(s) = lock(&flows.sealers).get(account)
        && s.epoch() == current
    {
        return Some(s.clone());
    }
    let keys = m.resource_keys(&resource, current).ok()?;
    let mut s = Sealer::new(current, keys.data);
    for e in 1..current {
        if let Ok(k) = m.resource_keys(&resource, e) {
            s = s.with_older(e, k.data);
        }
    }
    lock(&flows.sealers).insert(account.to_owned(), s.clone());
    Some(s)
}

async fn replies(core: &Core, c: &Arc<BlindClient>, config: &BlindSync) -> Option<Arc<Replies>> {
    let mut held = core.blind.flows.replies.lock().await;
    if let Some(r) = held.as_ref() {
        return Some(r.clone());
    }
    let m = core.group.membership().ok()?;
    let seed = reply_seed(&m.keys().identity.secret_bytes());
    let r = Arc::new(Replies::new(c.clone(), config.mailbox.clone(), &seed));
    *held = Some(r.clone());
    Some(r)
}

async fn outbox(
    core: &Core,
    c: &Arc<BlindClient>,
    config: &BlindSync,
    account: &str,
    sealer: &Sealer,
) -> Option<Arc<Outbox>> {
    let replies = replies(core, c, config).await?;
    let key = (account.to_owned(), sealer.epoch());
    let mut held = core.blind.flows.outboxes.lock().await;
    if let Some(o) = held.get(&key) {
        return Some(o.clone());
    }
    let o = Arc::new(Outbox::new(
        c.clone(),
        config.mailbox.clone(),
        sealer.clone(),
        account.as_bytes(),
        replies,
    ));
    held.insert(key, o.clone());
    Some(o)
}

/// Where the node's replication parks commands: the account's outbox on the instance, with the
/// blob the command carries stored beside it.
pub(crate) struct NodeParking {
    pub core: Weak<Core>,
}

fn unreachable(_: ClientError) -> SyncError {
    SyncError::Unreachable
}

#[async_trait]
impl Parking for NodeParking {
    async fn park(
        &self,
        account: &AccountId,
        queue: &str,
        command: &[u8],
        blob: Option<Bytes>,
    ) -> Result<(), SyncError> {
        let core = self.core.upgrade().ok_or(SyncError::Unreachable)?;
        let config = core.blind.config.clone().ok_or(SyncError::Unreachable)?;
        let (c, writes) = active(&core).await.ok_or(SyncError::Unreachable)?;
        if !writes {
            return Err(SyncError::Unreachable);
        }
        let m = core
            .group
            .membership()
            .map_err(|_| SyncError::Unreachable)?;
        let sealer =
            sealer(&core.blind.flows, &m, account.as_str()).ok_or(SyncError::NotAuthorized)?;
        if let Some(b) = blob {
            let ttl = rowboat_sync::commands::COMMAND_TTL_MS as u64;
            ParkedBlobs::new(c.clone(), sealer.clone(), account.as_str().as_bytes())
                .put(&b, ttl)
                .await
                .map_err(unreachable)?;
        }
        let o = outbox(&core, &c, &config, account.as_str(), &sealer)
            .await
            .ok_or(SyncError::Unreachable)?;
        o.park(queue, command).await.map_err(unreachable)
    }

    async fn parked_blob(&self, account: &AccountId, hash: &BlobHash) -> Option<Bytes> {
        let core = self.core.upgrade()?;
        let (c, _) = active(&core).await?;
        let m = core.group.membership().ok()?;
        let sealer = sealer(&core.blind.flows, &m, account.as_str())?;
        let bytes = ParkedBlobs::new(c, sealer, account.as_str().as_bytes())
            .get(hash.as_bytes())
            .await
            .ok()??;
        hash.matches(&bytes).then(|| Bytes::from(bytes))
    }

    async fn forget(&self, account: &AccountId, hash: &BlobHash) {
        let Some(core) = self.core.upgrade() else {
            return;
        };
        let Some((c, true)) = active(&core).await else {
            return;
        };
        let Ok(m) = core.group.membership() else {
            return;
        };
        let Some(sealer) = sealer(&core.blind.flows, &m, account.as_str()) else {
            return;
        };
        if let Err(e) = ParkedBlobs::new(c, sealer, account.as_str().as_bytes())
            .remove(hash.as_bytes())
            .await
        {
            info!(%account, error = %e, "a parked blob stays until it expires");
        }
    }
}

struct Owner(Arc<Replication>);

#[async_trait]
impl Handler for Owner {
    async fn run(&self, _: &str, command: &[u8]) -> Ran {
        match self.0.answer_parked(command).await {
            Some(answer) => Ran::Answered(answer),
            None => Ran::Later,
        }
    }
}

struct Issuer(Arc<Replication>);

#[async_trait]
impl Settle for Issuer {
    async fn settle(&self, scope: &[u8], queue: &str, reply: &[u8]) -> bool {
        let Some(account) = std::str::from_utf8(scope)
            .ok()
            .and_then(|s| AccountId::new(s).ok())
        else {
            return true;
        };
        self.0.settle_parked(&account, queue, reply).await
    }
}

/// The draft a node mirrors: its index entry, its sealed body, and the saving node's signature
/// over the account, the id, the revision and the body's hash.
#[derive(Serialize, Deserialize)]
struct MirrorPayload {
    v: u8,
    entry: Vec<u8>,
    body: Vec<u8>,
    by: PublicKey,
    sig: Signature,
}

/// The saving node's signature on a mirrored tombstone.
#[derive(Serialize, Deserialize)]
struct MirrorProof {
    v: u8,
    by: PublicKey,
    sig: Signature,
}

fn mirror_message(
    account: &str,
    id: &str,
    revision: u64,
    deleted: bool,
    body: Option<[u8; 32]>,
) -> Vec<u8> {
    postcard::to_stdvec(&(account, id, revision, deleted, body)).expect("a mirror message encodes")
}

/// Reads a mirrored draft of `account` back: it must carry a valid signature of the node that
/// saved it over the account, id, revision and body hash, the entry must keep its form and name
/// the record's id, revision and state, and a live entry's body must match its hash. Returns the
/// entry, its body and the signer, whose standing the caller checks. Never panics.
pub(crate) fn decode_mirror(
    m: &Mirrored,
    account: &str,
) -> Option<(DraftEntry, Option<Bytes>, PublicKey)> {
    if m.deleted {
        let p: MirrorProof = match postcard::take_from_bytes(&m.payload) {
            Ok((p, [])) => p,
            _ => return None,
        };
        let msg = mirror_message(account, &m.id, m.revision, true, None);
        if p.v != MIRROR_FORMAT || p.by.verify(MIRROR_CONTEXT, &msg, &p.sig).is_err() {
            return None;
        }
        return Some((DraftEntry::tombstone(&m.id, m.revision, 0), None, p.by));
    }
    let p: MirrorPayload = match postcard::take_from_bytes(&m.payload) {
        Ok((p, [])) => p,
        _ => return None,
    };
    if p.v != MIRROR_FORMAT || p.entry.len() > 64 * 1024 {
        return None;
    }
    let entry: DraftEntry = serde_json::from_slice(&p.entry).ok()?;
    let hash = entry.body_hash()?;
    let fits = entry.well_formed()
        && !entry.deleted
        && entry.sending.is_none()
        && entry.id == m.id
        && entry.revision == m.revision
        && entry.size == p.body.len() as u64
        && hash.matches(&p.body);
    let msg = mirror_message(account, &m.id, m.revision, false, entry.body);
    let signed = p.by.verify(MIRROR_CONTEXT, &msg, &p.sig).is_ok();
    (fits && signed).then(|| (entry, Some(Bytes::from(p.body)), p.by))
}

/// Runs the mirrored draft decoder over `bytes`, for the fuzz target. Never panics.
pub fn fuzz_mirror(bytes: &[u8]) {
    for deleted in [false, true] {
        let _ = decode_mirror(
            &Mirrored {
                id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
                revision: 1,
                deleted,
                payload: bytes.to_vec(),
            },
            "acct",
        );
    }
}

fn encode_mirror(identity: &Identity, account: &str, entry: &DraftEntry, body: &[u8]) -> Vec<u8> {
    let msg = mirror_message(account, &entry.id, entry.revision, false, entry.body);
    postcard::to_stdvec(&MirrorPayload {
        v: MIRROR_FORMAT,
        entry: serde_json::to_vec(entry).expect("an entry serializes"),
        body: body.to_vec(),
        by: identity.public(),
        sig: identity.sign(MIRROR_CONTEXT, &msg),
    })
    .expect("a mirror payload encodes")
}

fn encode_proof(identity: &Identity, account: &str, id: &str, revision: u64) -> Vec<u8> {
    let msg = mirror_message(account, id, revision, true, None);
    postcard::to_stdvec(&MirrorProof {
        v: MIRROR_FORMAT,
        by: identity.public(),
        sig: identity.sign(MIRROR_CONTEXT, &msg),
    })
    .expect("a mirror proof encodes")
}

/// One look at the instance: parks what waits too long, collects answers, drains the outboxes
/// of the accounts this node leads, mirrors drafts, merges mirrored drafts into the index of the
/// accounts it leads, writes snapshots and catches up from them. Nothing without an instance the
/// group's log certifies.
pub(crate) async fn tick(core: &Arc<Core>, ticks: u32) {
    let Some(r) = core.replication.get().cloned() else {
        return;
    };
    let Some(config) = core.blind.config.clone() else {
        return;
    };
    let Some((c, writes)) = active(core).await else {
        r.set_parking(None);
        r.set_mirroring(false);
        return;
    };
    r.set_mirroring(true);
    let wait = core
        .blind
        .flows
        .timing
        .park_after
        .unwrap_or_else(|| core.arbiter.fallback_timing().takeover);
    let hook: Arc<dyn Parking> = Arc::new(NodeParking {
        core: Arc::downgrade(core),
    });
    r.set_parking(Some((hook, wait)));
    if writes {
        r.park_due().await;
    }
    if ticks.is_multiple_of(COLLECT_EVERY) {
        let _ = super::refresh(core).await;
    }
    let Ok(m) = core.group.membership() else {
        return;
    };
    collect(core, &c, &config, &r, &m, ticks).await;
    drain(core, &c, &config, &r, &m).await;
    if writes {
        mirror_drafts(core, &c, &m).await;
    }
    merge_drafts(core, &c, &r, &m, ticks).await;
    if writes {
        write_snapshots(core, &c, &r, &m).await;
    }
    if ticks.is_multiple_of(RESTORE_EVERY) {
        core.blind.flows.recheck_snapshots();
    }
    catch_up_from_snapshots(core, &c, &r, &m).await;
}

async fn collect(
    core: &Core,
    c: &Arc<BlindClient>,
    config: &BlindSync,
    r: &Arc<Replication>,
    m: &Membership,
    ticks: u32,
) {
    let started = Timestamp(now(core));
    let parked: BTreeSet<String> = r
        .parked_accounts()
        .into_iter()
        .map(|a| a.to_string())
        .collect();
    if parked.is_empty() && !ticks.is_multiple_of(COLLECT_EVERY) {
        return;
    }
    let accounts: BTreeSet<String> = if parked.is_empty() {
        r.peers().readable().iter().map(|a| a.to_string()).collect()
    } else {
        parked.clone()
    };
    let sealers: Vec<(String, Sealer)> = accounts
        .iter()
        .filter_map(|a| sealer(&core.blind.flows, m, a).map(|s| (a.clone(), s)))
        .collect();
    let every_parked = parked.iter().all(|a| sealers.iter().any(|(s, _)| s == a));
    if sealers.is_empty() {
        return;
    }
    let Some(replies) = replies(core, c, config).await else {
        return;
    };
    let given: Vec<(&[u8], &Sealer)> = sealers.iter().map(|(a, s)| (a.as_bytes(), s)).collect();
    match replies.collect(&given, &Issuer(r.clone())).await {
        Ok(done) => {
            let whole = done.left == 0 && done.settled + done.dropped < MAX_BATCH;
            if every_parked && whole {
                r.collected(started);
            }
            if done.settled > 0 {
                info!(settled = done.settled, "parked commands settled");
            }
        }
        Err(e) => info!(error = %e, "collecting answers failed"),
    }
}

fn rotated_at(m: &Membership, account: &str, epoch: u64) -> Option<i64> {
    let resource = account_resource(account)?;
    m.with_log(|l| {
        l.entries().iter().find_map(|e| match e.op() {
            Op::KeyEpoch {
                resource: r,
                epoch: n,
                ..
            } if *r == resource && *n == epoch + 1 => Some(e.at().0),
            _ => None,
        })
    })
}

async fn drain(
    core: &Core,
    c: &Arc<BlindClient>,
    config: &BlindSync,
    r: &Arc<Replication>,
    m: &Membership,
) {
    let owner = Owner(r.clone());
    for account in core.led_accounts().await {
        let Some(s) = sealer(&core.blind.flows, m, &account) else {
            continue;
        };
        for epoch in s.epochs() {
            let older = epoch < s.epoch();
            let age = if older {
                match rotated_at(m, &account, epoch) {
                    Some(at) => now(core).saturating_sub(at),
                    None => continue,
                }
            } else {
                0
            };
            let key = (account.clone(), epoch);
            if older && (age > OLD_OUTBOX_MS || lock(&core.blind.flows.released).contains(&key)) {
                continue;
            }
            let Some(at) = s.at(epoch) else {
                continue;
            };
            let Some(o) = outbox(core, c, config, &account, &at).await else {
                continue;
            };
            match o.drain(&owner).await {
                Ok(d) if d.answered > 0 || d.dropped > 0 => {
                    info!(%account, answered = d.answered, dropped = d.dropped, left = d.left, undelivered = d.undelivered, "the outbox drained");
                }
                Ok(d) if older && d.left == 0 && age >= RELEASE_AFTER_MS => {
                    if o.release().await.is_ok() {
                        lock(&core.blind.flows.released).insert(key);
                    }
                }
                Ok(_) => {}
                Err(e) => info!(%account, error = %e, "draining the outbox failed"),
            }
        }
    }
}

/// Mirrors every draft this node knows whose revision the instance was not given yet, except one
/// waiting behind a send (the send carries it, and its settlement mirrors the outcome).
async fn mirror_drafts(core: &Arc<Core>, c: &Arc<BlindClient>, m: &Membership) {
    let Ok(known) = crate::api::known_drafts(core).await else {
        return;
    };
    let Ok(r) = core.replication() else {
        return;
    };
    lock(&core.blind.flows.mirrored).retain(|id, _| known.contains_key(id));
    for (id, k) in known {
        if k.entry.sending.is_some() {
            continue;
        }
        if lock(&core.blind.flows.mirrored)
            .get(&id)
            .is_some_and(|rev| *rev >= k.entry.revision)
        {
            continue;
        }
        let account = k.account.to_string();
        let Some(s) = sealer(&core.blind.flows, m, &account) else {
            continue;
        };
        let mirror = DraftMirror::new(c.clone(), s, account.as_bytes());
        let saved = if k.entry.deleted {
            let proof = encode_proof(&m.keys().identity, &account, &id, k.entry.revision);
            mirror.remove_with(&id, k.entry.revision, &proof).await
        } else {
            let Ok(skein) = AccountId::new(account.clone()) else {
                continue;
            };
            let Ok(body) = r.draft_body(&skein, &k.entry).await else {
                continue;
            };
            let payload = encode_mirror(&m.keys().identity, &account, &k.entry, &body);
            if payload.len() > mirror.max_payload() {
                info!(%account, size = payload.len(), "a draft too large to mirror");
                lock(&core.blind.flows.mirrored).insert(id.clone(), k.entry.revision);
                continue;
            }
            mirror.save(&id, k.entry.revision, &payload).await
        };
        match saved {
            Ok(_) => {
                if k.entry.deleted
                    && let Ok(skein) = AccountId::new(account.clone())
                {
                    let _ = r.mark_mirrored(&skein, &id, k.entry.revision).await;
                }
                lock(&core.blind.flows.mirrored).insert(id, k.entry.revision);
            }
            Err(e @ (ClientError::TooLarge | ClientError::Sealed)) => {
                info!(%account, error = %e, "a draft could not be mirrored");
            }
            Err(e) => {
                info!(%account, error = %e, "mirroring a draft failed");
                return;
            }
        }
    }
}

/// On the owner: merges the drafts the instance holds for each account it leads into its index
/// (at once when it starts leading one, then every few ticks).
async fn merge_drafts(
    core: &Core,
    c: &Arc<BlindClient>,
    r: &Arc<Replication>,
    m: &Membership,
    ticks: u32,
) {
    let led: BTreeSet<String> = core.led_accounts().await.into_iter().collect();
    let again = ticks.is_multiple_of(RESTORE_EVERY);
    lock(&core.blind.flows.restored).retain(|a| led.contains(a));
    for account in led {
        if !again && lock(&core.blind.flows.restored).contains(&account) {
            continue;
        }
        let (Some(s), Ok(skein)) = (
            sealer(&core.blind.flows, m, &account),
            AccountId::new(account.clone()),
        ) else {
            continue;
        };
        let restored = match DraftMirror::new(c.clone(), s, account.as_bytes())
            .restore()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                info!(%account, error = %e, "reading mirrored drafts failed");
                continue;
            }
        };
        let mut merged = 0u32;
        let index: BTreeMap<String, DraftEntry> = r
            .draft_entries(&skein)
            .await
            .map(|es| es.into_iter().map(|e| (e.id.clone(), e)).collect())
            .unwrap_or_default();
        for mirrored in &restored.drafts {
            if let Some(held) = index.get(&mirrored.id)
                && held.deleted
            {
                if mirrored.deleted && mirrored.revision >= held.revision {
                    let _ = r
                        .mark_mirrored(&skein, &mirrored.id, mirrored.revision)
                        .await;
                } else if mirrored.revision < held.revision {
                    lock(&core.blind.flows.mirrored).remove(&mirrored.id);
                    continue;
                }
            }
            let Some((entry, body, by)) = decode_mirror(mirrored, &account) else {
                continue;
            };
            let revision = entry.revision;
            match r.merge_mirrored(&skein, entry, body, &by).await {
                Ok(true) => merged += 1,
                Ok(false) => {}
                Err(e) => warn!(%account, error = %e, "a mirrored draft was refused"),
            }
            let mut mirrored_revs = lock(&core.blind.flows.mirrored);
            let held = mirrored_revs.entry(mirrored.id.clone()).or_insert(0);
            *held = (*held).max(revision);
        }
        if merged > 0 {
            info!(%account, merged, truncated = restored.truncated, "drafts kept on the sync server merged");
            core.hub.send(rowboat_api::NodeEvent::AccountsChanged);
        }
        lock(&core.blind.flows.restored).insert(account);
    }
}

/// On the leader of each account: a snapshot when it starts leading the account (and the
/// instance holds none as new), then whenever the schedule says and the journal moved; only
/// once the account caught up with its provider.
async fn write_snapshots(core: &Core, c: &Arc<BlindClient>, r: &Arc<Replication>, m: &Membership) {
    let led: BTreeSet<String> = core.led_accounts().await.into_iter().collect();
    lock(&core.blind.flows.snapshots).retain(|a, _| led.contains(a));
    let every =
        i64::try_from(core.blind.flows.timing.snapshot_every.as_millis()).unwrap_or(i64::MAX);
    for account in led {
        if !lock(&core.synced).contains(&account) {
            continue;
        }
        let (Some(s), Ok(skein)) = (
            sealer(&core.blind.flows, m, &account),
            AccountId::new(account.clone()),
        ) else {
            continue;
        };
        let Ok(head) = core.local.log.signed_head(&core.tenant, &skein).await else {
            continue;
        };
        let seq = head.head.seq.0;
        let last = lock(&core.blind.flows.snapshots).get(&account).copied();
        let due = match last {
            None => true,
            Some((written, at)) => seq > written && now(core).saturating_sub(at) >= every,
        };
        if !due || seq == 0 {
            continue;
        }
        let store = Snapshots::new(c.clone(), s, account.as_bytes());
        if last.is_none()
            && let Ok(Some(held)) = store.latest().await
            && held >= seq
        {
            lock(&core.blind.flows.snapshots).insert(account, (held, now(core)));
            continue;
        }
        let bytes = match r.journal_snapshot(&skein).await {
            Ok(Some((_, b))) => b,
            Ok(None) => continue,
            Err(e) => {
                info!(%account, error = %e, "no snapshot of the journal");
                continue;
            }
        };
        match store.write(seq, &bytes).await {
            Ok(_) => {
                info!(%account, seq, "a snapshot of the journal was written");
                lock(&core.blind.flows.snapshots).insert(account, (seq, now(core)));
            }
            Err(e) => info!(%account, error = %e, "writing a snapshot failed"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    LookAgain,
    Caught,
    Install,
}

/// What a follower whose replica is at `local` does with the instance's newest snapshot
/// `latest`: none yet is looked at again on the next tick, one that is not [`SNAPSHOT_GAP`]
/// ahead of a replica that holds anything waits for the next recheck, and the rest is installed.
fn snapshot_verdict(latest: Option<u64>, local: u64) -> Verdict {
    match latest {
        None => Verdict::LookAgain,
        Some(l) if l > local && (local == 0 || l - local >= SNAPSHOT_GAP) => Verdict::Install,
        Some(_) => Verdict::Caught,
    }
}

/// On a node that follows an account: a replica that is empty or at least [`SNAPSHOT_GAP`]
/// behind the instance's snapshot installs the snapshot before its peers' segments. Each account
/// is looked at again every [`RESTORE_EVERY`] ticks, after [`crate::Node::wake`], and on every
/// tick while the instance holds no snapshot of it.
async fn catch_up_from_snapshots(
    core: &Core,
    c: &Arc<BlindClient>,
    r: &Arc<Replication>,
    m: &Membership,
) {
    for account in r.followed() {
        let name = account.to_string();
        if lock(&core.blind.flows.caught).contains(&name) {
            continue;
        }
        let Some(s) = sealer(&core.blind.flows, m, &name) else {
            continue;
        };
        let local = core
            .local
            .log
            .signed_head(&core.tenant, &account)
            .await
            .map(|h| h.head.seq.0)
            .unwrap_or(0);
        let store = Snapshots::new(c.clone(), s, name.as_bytes());
        let latest = match store.latest().await {
            Ok(l) => l,
            Err(ClientError::Sealed) => {
                lock(&core.blind.flows.caught).insert(name);
                continue;
            }
            Err(_) => continue,
        };
        match snapshot_verdict(latest, local) {
            Verdict::LookAgain => continue,
            Verdict::Caught => {
                lock(&core.blind.flows.caught).insert(name);
                continue;
            }
            Verdict::Install => {}
        }
        let read = match store.read(local.saturating_add(1)).await {
            Ok(Some((_, bytes))) => bytes,
            Ok(None) | Err(ClientError::Stale) => {
                lock(&core.blind.flows.caught).insert(name);
                continue;
            }
            Err(e) => {
                info!(account = %name, error = %e, "reading a snapshot failed");
                continue;
            }
        };
        match r.install_snapshot(&read).await {
            Ok(caught) => {
                info!(account = %name, ?caught, "caught up from a snapshot");
                lock(&core.blind.flows.caught).insert(name);
            }
            Err(e) => {
                warn!(account = %name, error = %e, "a snapshot was refused");
                lock(&core.blind.flows.caught).insert(name);
            }
        }
    }
}

/// The node's loop through the instance: a tick every [`BlindTiming::tick`], and the draft
/// mirror at once after a save.
pub(crate) async fn run(core: Arc<Core>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut interval = tokio::time::interval(core.blind.flows.timing.tick);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ticks: u32 = 0;
    loop {
        let woken = tokio::select! {
            _ = interval.tick() => false,
            _ = core.blind.flows.wake.notified() => true,
            r = stop.wait_for(|s| *s) => {
                drop(r);
                return;
            }
        };
        let work = async {
            if woken {
                if let Some((c, true)) = active(&core).await
                    && let Ok(m) = core.group.membership()
                {
                    mirror_drafts(&core, &c, &m).await;
                }
            } else {
                tick(&core, ticks).await;
            }
        };
        tokio::select! {
            _ = work => {}
            r = stop.wait_for(|s| *s) => {
                drop(r);
                return;
            }
        }
        if !woken {
            ticks = ticks.wrapping_add(1);
        }
    }
}

/// Opens a short code for the device invite `invite` (its QR payload `qr`, valid until
/// `expires_at`) when the group uses a blind sync instance that takes writes, and steps it in
/// the background until the joiner confirmed, the attempt failed, or the invite ended. `None`
/// without such an instance or when the slot could not be opened.
pub(crate) async fn code_invite(
    core: &Arc<Core>,
    invite: &str,
    qr: &str,
    expires_at: i64,
) -> Option<String> {
    let Some((c, true)) = active(core).await else {
        return None;
    };
    let ttl = u64::try_from(expires_at.saturating_sub(now(core))).ok()?;
    let mut code = match CodeInvite::open(
        c,
        qr.as_bytes(),
        CodeParams {
            ttl_ms: ttl,
            ..CodeParams::default()
        },
    )
    .await
    {
        Ok(code) => code,
        Err(e) => {
            info!(error = %e, "no short code for an invite");
            return None;
        }
    };
    let shown = code.code().to_string();
    let weak = Arc::downgrade(core);
    let invite = invite.to_owned();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(STEP_EVERY).await;
            let Some(core) = weak.upgrade() else {
                code.cancel().await;
                return;
            };
            if !core.group.invite_pending(&invite) {
                code.cancel().await;
                return;
            }
            drop(core);
            match code.step().await {
                Ok(InviteStep::Waiting) | Err(_) => {}
                Ok(InviteStep::Delivered) => {
                    info!("a short code delivered its invite");
                    return;
                }
                Ok(InviteStep::Failed) => {
                    info!("a short code was used up without a pairing");
                    return;
                }
            }
        }
    });
    Some(shown)
}

/// Whether `code`, typed without an address, is a blind sync short code.
pub(crate) fn is_code(code: &str, address: Option<&str>) -> bool {
    address.is_none() && rowboat_blind::code::parse_code(code).is_some()
}

/// Joins by a short code typed on a new device: runs the code's PAKE through the instance and
/// returns the invite's QR payload, which then pairs as a scanned one would (CPace over its
/// secret and the fingerprint check). [`NodeError::PairingCodeRejected`] for a wrong, used,
/// withdrawn or expired code; [`NodeError::PeerUnreachable`] when the instance or the inviter
/// does not answer; [`NodeError::Unavailable`] without an instance.
pub(crate) async fn join_by_code(core: &Core, code: &str) -> Result<String, NodeError> {
    let config = core.blind.config.clone().ok_or(NodeError::Unavailable)?;
    let mut join = CodeJoin::new(
        config.transport.clone(),
        &config.realm,
        code,
        clock(core),
        os_random(),
    )
    .await
    .map_err(code_error)?;
    let mut tries = 0;
    loop {
        match join.hello().await {
            Ok(()) => break,
            Err(ClientError::Unreachable) if tries < 3 => {
                tries += 1;
                tokio::time::sleep(JOIN_POLL).await;
            }
            Err(e) => return Err(code_error(e)),
        }
    }
    let until = now(core).saturating_add(JOIN_WAIT_MS);
    loop {
        match join.poll().await {
            Ok(Some(invite)) => {
                return String::from_utf8(invite.to_vec())
                    .map_err(|_| NodeError::PairingCodeRejected);
            }
            Ok(None) | Err(ClientError::Unreachable) => {}
            Err(e) => return Err(code_error(e)),
        }
        if now(core) >= until {
            return Err(NodeError::PeerUnreachable);
        }
        tokio::time::sleep(JOIN_POLL).await;
    }
}

fn code_error(e: ClientError) -> NodeError {
    match e {
        ClientError::Unreachable | ClientError::TimedOut | ClientError::WrongInstance => {
            NodeError::PeerUnreachable
        }
        _ => NodeError::PairingCodeRejected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

    fn entry(body: &[u8]) -> DraftEntry {
        DraftEntry {
            v: 1,
            id: ID.into(),
            revision: 7,
            updated_at: 1,
            sending: None,
            deleted: false,
            epoch: 1,
            body: Some(*BlobHash::of(body).as_bytes()),
            size: body.len() as u64,
            summary: "00ff".into(),
        }
    }

    fn mirrored(payload: Vec<u8>) -> Mirrored {
        Mirrored {
            id: ID.into(),
            revision: 7,
            deleted: false,
            payload,
        }
    }

    const ACCT: &str = "acct-1";

    #[test]
    fn a_mirrored_draft_comes_back_only_as_it_was_saved() {
        let node = Identity::generate();
        let body = b"sealed body bytes";
        let good = mirrored(encode_mirror(&node, ACCT, &entry(body), body));
        let (back, got, by) = decode_mirror(&good, ACCT).unwrap();
        assert_eq!(back, entry(body));
        assert_eq!(got.as_deref(), Some(&body[..]));
        assert_eq!(by, node.public(), "the saving node is named");

        assert!(
            decode_mirror(
                &mirrored(encode_mirror(&node, ACCT, &entry(body), b"another body")),
                ACCT
            )
            .is_none(),
            "a body that does not match its entry"
        );
        let mut moved = good.clone();
        moved.id = "01ARZ3NDEKTSV4RRFFQ69G5FAW".into();
        assert!(
            decode_mirror(&moved, ACCT).is_none(),
            "another draft's record"
        );
        let mut older = good.clone();
        older.revision = 6;
        assert!(
            decode_mirror(&older, ACCT).is_none(),
            "another revision's record"
        );
        let mut sending = entry(body);
        sending.sending = Some(ID.into());
        assert!(
            decode_mirror(&mirrored(encode_mirror(&node, ACCT, &sending, body)), ACCT).is_none(),
            "a draft behind a send never comes back from the instance"
        );
        let mut trailing = good.payload.clone();
        trailing.push(0);
        assert!(decode_mirror(&mirrored(trailing), ACCT).is_none());
        let stone = Mirrored {
            deleted: true,
            payload: encode_proof(&node, ACCT, ID, 7),
            ..good.clone()
        };
        let (t, none, by) = decode_mirror(&stone, ACCT).unwrap();
        assert!(t.deleted && none.is_none() && by == node.public());
        let loaded = Mirrored {
            deleted: true,
            ..good.clone()
        };
        assert!(
            decode_mirror(&loaded, ACCT).is_none(),
            "a tombstone with a body"
        );
    }

    #[test]
    fn vuln_a_mirrored_draft_without_its_savers_signature_is_refused() {
        let node = Identity::generate();
        let body = b"sealed body bytes";
        let good = mirrored(encode_mirror(&node, ACCT, &entry(body), body));
        assert!(
            decode_mirror(&good, "acct-2").is_none(),
            "signed for another account"
        );
        let mut p: MirrorPayload = postcard::from_bytes(&good.payload).unwrap();
        p.by = Identity::generate().public();
        assert!(
            decode_mirror(&mirrored(postcard::to_stdvec(&p).unwrap()), ACCT).is_none(),
            "another node's name on this node's signature"
        );
        let unsigned = Mirrored {
            deleted: true,
            payload: Vec::new(),
            ..good.clone()
        };
        assert!(
            decode_mirror(&unsigned, ACCT).is_none(),
            "an unsigned tombstone deletes nothing"
        );
        let stone = Mirrored {
            deleted: true,
            payload: encode_proof(&node, ACCT, ID, 6),
            ..good.clone()
        };
        assert!(
            decode_mirror(&stone, ACCT).is_none(),
            "a tombstone signed for another revision"
        );
        let mut v1 = p;
        v1.by = node.public();
        v1.v = 1;
        assert!(decode_mirror(&mirrored(postcard::to_stdvec(&v1).unwrap()), ACCT).is_none());
    }

    #[test]
    fn a_follower_looks_at_snapshots_again_until_one_is_worth_installing() {
        assert_eq!(
            snapshot_verdict(None, 0),
            Verdict::LookAgain,
            "a device paired before the leader wrote its first snapshot keeps looking"
        );
        assert_eq!(snapshot_verdict(Some(5), 0), Verdict::Install);
        assert_eq!(snapshot_verdict(Some(300), 10), Verdict::Install);
        assert_eq!(snapshot_verdict(Some(265), 10), Verdict::Caught);
        assert_eq!(snapshot_verdict(Some(10), 10), Verdict::Caught);
        assert_eq!(snapshot_verdict(Some(3), 10), Verdict::Caught);

        let flows = Flows::default();
        lock(&flows.caught).insert("acct".into());
        flows.recheck_snapshots();
        assert!(
            lock(&flows.caught).is_empty(),
            "after a wake or every few ticks, a running node that fell behind looks again"
        );
    }

    proptest! {
        #[test]
        fn any_payload_decodes_without_panicking(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
            fuzz_mirror(&bytes);
        }
    }
}
