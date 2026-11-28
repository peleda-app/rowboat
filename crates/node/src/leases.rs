//! Who arbitrates the leases of the node's accounts (GROUP.md, "Priority and arbiters").
//!
//! - The group has no server node and one device: the node's own `lease-cas` over its control
//!   state, as in phase 1.
//! - The group has no server node and several devices (question 47): a device hosts
//!   `baton-lease-server` for the group, chosen by [`NodeLeases::watch_round`]: a device that
//!   already hosts and answers is kept, else the first of the fallback order (desktops before
//!   phones, then by key) that can run, each waiting a delay that grows with its rank; a device
//!   that cannot run never hosts. Grants are signed as [`GrantKind::Fallback`], so heads keep the
//!   grant rule. Who may lead each account follows its last writer ([`crate::fallback::device_lead`]):
//!   a device that went to sleep releases its accounts and says so with a signed notice, and one
//!   that vanished without it keeps them until a device takes them over by hand
//!   ([`take_over_from`]).
//! - The group has a server node (the one with the lowest key when several count): that server
//!   runs `baton-lease-server` on its link, authorized from the group log ([`GroupAuthority`]),
//!   and every other node takes and renews leases and heartbeats there (`RemoteLeases`,
//!   `RemoteLiveness`); the server itself uses the same records directly.
//!
//! The arbiter is chosen again on every call, so adopting a server moves every node to it. A new
//! arbiter knows nothing of the leases the old one granted, so a change of arbiter is a lapse:
//! the engine stops acting on every lease it holds ([`NodeLeases::on_change`]), the node offers an
//! account's state only once no worker from before is left, and a server that starts arbitrating
//! grants nothing new for one time-to-live.
//! Tokens never go back for a node: every acquire passes the fence of the node's own head as a
//! floor, and a lease from the local arbiter below a token this node saw from another arbiter is
//! given back and taken again (tokens are at least the wall clock in microseconds, so the new one
//! is higher). Every arbiter but the local one signs its grants ([`rowboat_sync::Grant`]); the
//! holder fetches the grant before acting and its heads carry it.
//!
//! While the server is silent ([`crate::fallback`]) a device arbitrates instead: this node
//! (running the same lease server) or the first device of the fallback order that answers. A
//! node that sees the server yields an account to a fallback holder whose head it followed
//! ([`NodeLeases::yield_account`]); the server tells such heads apart from a device's false claim
//! by how long the device was silent to it ([`NodeLeases::admits`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use baton_core::{GroupId, LeaseKey, NodeId, Timestamp};
use baton_group::Capability;
use baton_identity::PublicKey;
use baton_lease::{Lease, LeaseError, Leases, Liveness, NodeClass, NodeProfile, TakeoverOutcome};
use baton_lease_cas::{CasLeases, CasLiveness, Clock};
use baton_lease_server::{
    Authorize, ClientConfig, Endorse, LeaseClient, LeaseServer, RemoteLeases, RemoteLiveness,
    ServerConfig,
};
use baton_link::Protocol;
use baton_state::StateStore;
use rowboat_group::{Membership, account_resource};
use rowboat_sync::{Grant, GrantKind};
use skein_core::{AccountId, FencingToken, TenantId};
use skein_storage::Storage;
use tracing::{debug, info, warn};

use crate::fallback::{
    Change, FallbackTiming, GapWatch, LEAVING_PROTOCOL, Leaving, MAX_LEAVING, ServerView,
    ServerWatch,
};
use crate::group::NodeGroup;

/// What a lease server lets a node of its group ask: only nodes that count speak, a node
/// announces only the class of its certificate, and takes or asks to take over only the lease
/// of an account it holds `lead` on.
pub(crate) struct GroupAuthority {
    pub membership: Arc<Membership>,
    pub group: GroupId,
}

impl Authorize for GroupAuthority {
    fn member(&self, peer: &PublicKey, group: &GroupId) -> bool {
        group == &self.group && self.membership.counts(peer)
    }

    fn profile(&self, peer: &PublicKey, group: &GroupId, profile: &NodeProfile) -> bool {
        self.member(peer, group) && self.membership.class_of(peer) == Some(profile.class)
    }

    fn lease(&self, peer: &PublicKey, group: &GroupId, key: &LeaseKey) -> bool {
        self.member(peer, group)
            && account_resource(key.as_str())
                .is_some_and(|r| self.membership.node_may(peer, &r, &Capability::Lead))
    }
}

/// Which nodes may lead an account: those holding `lead` on its resource in the group log, this
/// node only while it holds state to continue from (its own record and credentials, or an offer),
/// and no other node while this one holds the account's only state (it can lead it alone, nobody
/// wrote the journal after it, and no peer took an offer yet). Without the last rule a stronger
/// node adopted before the first sync of a new account was preferred, could not continue and
/// gave the lease back, while this node deferred to it: nobody synced the account again.
pub(crate) struct LeadEligible(pub std::sync::Weak<crate::boot::Core>);

impl skein_engine::Eligible for LeadEligible {
    fn may_lead(&self, _: &TenantId, account: &AccountId, node: &NodeId) -> bool {
        let Some(core) = self.0.upgrade() else {
            return false;
        };
        let (Ok(m), Some(r), Ok(key)) = (
            core.group.membership(),
            account_resource(account.as_str()),
            PublicKey::from_node_id(node),
        ) else {
            return false;
        };
        if !m.node_may(&key, &r, &Capability::Lead) {
            return false;
        }
        if let Some(crate::fallback::Lead::Only(nodes)) = core
            .eligibility
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .device
            .get(account.as_str())
            && !nodes.contains(&key)
        {
            return false;
        }
        if core
            .withdrawals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keeps_from(account.as_str(), &key, &m.node())
        {
            return false;
        }
        let eligibility = core.eligibility.lock().unwrap_or_else(|e| e.into_inner());
        if key == m.node() {
            !core.arbiter.is_yielded(account.as_str())
                && (eligibility.stateful.contains(account.as_str())
                    || core
                        .led
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains(account.as_str()))
        } else {
            !eligibility.sole.contains(account.as_str())
                && !(eligibility.fallback_tail.contains(account.as_str())
                    && !core.arbiter.in_fallback())
        }
    }
}

/// What [`LeadEligible`] reads, refreshed by [`refresh_eligibility`].
#[derive(Default)]
pub(crate) struct Eligibility {
    /// Accounts this node holds state to continue from.
    pub stateful: std::collections::BTreeSet<String>,
    /// Accounts whose only state this node holds.
    pub sole: std::collections::BTreeSet<String>,
    /// Accounts whose state a peer took as an offer since this node started.
    pub handed: std::collections::BTreeSet<String>,
    /// Accounts whose journal this node wrote last under a fallback arbiter's grant: once the
    /// server is back, this node continues them under a grant of the server before anyone else
    /// leads them (everyone else yields to it).
    pub fallback_tail: std::collections::BTreeSet<String>,
    /// In a group of devices only, who may lead each account (empty otherwise).
    pub device: HashMap<String, crate::fallback::Lead>,
}

/// Whether this node wrote the account's journal last: its head is attested by this node, or, with
/// `unattested`, not attested at all (nothing synced yet, or written before attestation).
pub(crate) async fn wrote_last(
    core: &crate::boot::Core,
    account: &AccountId,
    unattested: bool,
) -> bool {
    let me = core.group.membership().map(|m| m.node()).ok();
    match core.local.log.signed_head(&core.tenant, account).await {
        Ok(head) => match head.attestation.as_deref() {
            None => unattested,
            Some(a) => rowboat_sync::attestation_signer(&head.head, a)
                .ok()
                .is_some_and(|s| Some(s) == me),
        },
        Err(_) => false,
    }
}

/// How long [`leader_of`] waits for the arbiter.
const LEADER_ASK: Duration = Duration::from_secs(3);

/// The node id of `account`'s leader as this node sees it: itself while it leads; the arbiter's
/// holder when leases are shared; else the node that signed the newest head this node holds, when
/// it still counts.
pub(crate) async fn leader_of(
    core: &crate::boot::Core,
    account: &str,
    me: &PublicKey,
) -> Option<String> {
    if core.leads(account) {
        return Some(me.node_id().to_string());
    }
    let id = AccountId::new(account).ok()?;
    if core.arbiter.shared() {
        let group = skein_core::coordination::group(&core.tenant);
        let key = skein_core::coordination::lease_key(&id);
        if let Ok(Ok(holder)) =
            tokio::time::timeout(LEADER_ASK, core.arbiter.holder(&group, &key)).await
        {
            return holder.map(|l| l.node.to_string());
        }
    }
    let head = core.local.log.signed_head(&core.tenant, &id).await.ok()?;
    let signer = rowboat_sync::attestation_signer(&head.head, head.attestation.as_deref()?).ok()?;
    let m = core.group.membership().ok()?;
    m.counts(&signer).then(|| signer.node_id().to_string())
}

/// Recomputes [`Eligibility`] from the node's storage: before the engine runs and on every
/// replication tick. Accounts with an offer count even before this node learned anything else
/// about them: without it a node that took the only offer of an account it was never told about
/// stayed ineligible while the offering node deferred to it, and nobody led the account.
pub(crate) async fn refresh_eligibility(core: &crate::boot::Core) {
    core.arbiter.refresh_yields().await;
    let metas = crate::api::all_metas(core).await.unwrap_or_default();
    let staged: std::collections::BTreeSet<String> = match core.replication.get() {
        Some(r) => r
            .staged_accounts()
            .await
            .into_iter()
            .map(|a| a.to_string())
            .collect(),
        None => Default::default(),
    };
    let accounts: std::collections::BTreeSet<String> = metas
        .into_iter()
        .map(|m| m.account.to_string())
        .chain(staged.iter().cloned())
        .collect();
    let mut stateful = std::collections::BTreeSet::new();
    let mut sole = std::collections::BTreeSet::new();
    let handed = core
        .eligibility
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .handed
        .clone();
    let mut fallback_tail = std::collections::BTreeSet::new();
    let devices = core.arbiter.device_mode();
    if devices {
        core.arbiter.restore().await;
    }
    let alive = if devices {
        core.arbiter.alive_devices().await
    } else {
        None
    };
    if let Some(a) = &alive {
        core.arbiter.refresh_released(a).await;
    }
    let membership = core.group.membership().ok();
    let others: Vec<PublicKey> = membership
        .as_ref()
        .map(|m| {
            crate::fallback::candidates(m)
                .into_iter()
                .filter(|k| *k != m.node())
                .collect()
        })
        .unwrap_or_default();
    let mut device = HashMap::new();
    for name in accounts {
        let Ok(account) = AccountId::new(name.as_str()) else {
            continue;
        };
        if devices && let Some(m) = &membership {
            let (writer, fence) = head_writer(core, &account).await;
            let lead = match core.arbiter.slept(&name) {
                Some(f) if writer == Some(m.node()) && fence <= f && !others.is_empty() => {
                    crate::fallback::Lead::Only(others.clone())
                }
                slept => {
                    if slept.is_some() {
                        core.arbiter.clear_slept(&name).await;
                    }
                    let holds = match (writer, alive.as_ref()) {
                        (Some(w), Some(a)) if a.get(&w) == Some(&false) => {
                            writer_holds(core, &account, &w).await
                        }
                        _ => false,
                    };
                    core.arbiter
                        .device_rule(&name, writer, fence, m, alive.as_ref(), holds)
                }
            };
            device.insert(name.clone(), lead);
        }
        if fallback_written(core, &account).await {
            fallback_tail.insert(name.clone());
        }
        if core.arbiter.is_yielded(&name) {
            continue;
        }
        let own = crate::handover::can_lead_alone(core, &account).await;
        let staged = staged.contains(&name);
        if own || staged {
            stateful.insert(name.clone());
        }
        if own && !staged && !handed.contains(&name) && wrote_last(core, &account, true).await {
            sole.insert(name);
        }
    }
    if devices {
        core.arbiter.save_homes().await;
    }
    let mut e = core.eligibility.lock().unwrap_or_else(|e| e.into_inner());
    e.stateful = stateful;
    e.sole = sole;
    e.fallback_tail = fallback_tail;
    e.device = device;
}

/// Whether the arbiter still records the writer `w` as the holder of `account`'s lease: it let
/// the lease run out instead of releasing it (or still holds it). True when the arbiter cannot
/// say.
async fn writer_holds(core: &crate::boot::Core, account: &AccountId, w: &PublicKey) -> bool {
    let group = skein_core::coordination::group(&core.tenant);
    let key = skein_core::coordination::lease_key(account);
    match tokio::time::timeout(LEADER_ASK, core.arbiter.holder(&group, &key)).await {
        Ok(Ok(holder)) => holder.is_some_and(|l| l.node.as_str() == w.node_id().as_str()),
        _ => true,
    }
}

/// A head's signer, fence and seq.
pub(crate) type Signed = (Option<PublicKey>, u64, u64);

/// The newer of this node's own head and the staged offer's, by fence then seq: who wrote the
/// account last as far as this node knows, and at which fence.
pub(crate) fn newer_writer(
    local: Option<Signed>,
    staged: Option<Signed>,
) -> (Option<PublicKey>, u64) {
    let pick = match (local, staged) {
        (Some(l), Some(s)) if (s.1, s.2) > (l.1, l.2) => Some(s),
        (Some(l), _) => Some(l),
        (None, s) => s,
    };
    pick.map_or((None, 0), |(w, f, _)| (w, f))
}

fn signed_of(h: &skein_storage::SignedHead) -> Signed {
    (
        h.attestation
            .as_deref()
            .and_then(|a| rowboat_sync::attestation_signer(&h.head, a).ok()),
        h.head.fence.0,
        h.head.seq.0,
    )
}

/// The node that signed `account`'s newest head this node holds, its own or in a staged offer,
/// and that head's fence.
pub(crate) async fn head_writer(
    core: &crate::boot::Core,
    account: &AccountId,
) -> (Option<PublicKey>, u64) {
    let local = core
        .local
        .log
        .signed_head(&core.tenant, account)
        .await
        .ok()
        .map(|h| signed_of(&h));
    let staged = match core.replication.get() {
        Some(r) => r
            .staged(account)
            .await
            .and_then(|o| o.signed(&core.tenant).ok())
            .filter(|h| &h.head.account == account)
            .map(|h| signed_of(&h)),
        None => None,
    };
    newer_writer(local, staged)
}

/// Takes over by hand every account the device `node` wrote last, for a device that vanished
/// without going to sleep properly (question 47): see [`rowboat_api::NodeApi::take_over_from`].
pub(crate) async fn take_over_from(
    core: &crate::boot::Core,
    node: &str,
) -> Result<Vec<rowboat_api::AccountId>, rowboat_api::NodeError> {
    use rowboat_api::NodeError;
    let device = |m: &Membership, k: &PublicKey| {
        m.counts(k) && matches!(m.class_of(k), Some(NodeClass::Desktop | NodeClass::Phone))
    };
    let id = NodeId::new(node).map_err(|_| NodeError::InvalidInput)?;
    let target = PublicKey::from_node_id(&id).map_err(|_| NodeError::InvalidInput)?;
    let m = core.group.membership()?;
    let me = m.node();
    if !device(&m, &me) || crate::fallback::has_server(&m) {
        return Err(NodeError::Forbidden);
    }
    if target == me {
        return Err(NodeError::InvalidInput);
    }
    if !device(&m, &target) {
        return Err(NodeError::NotFound);
    }
    if !core.can_run.load(std::sync::atomic::Ordering::SeqCst) || !core.arbiter.device_mode() {
        return Err(NodeError::Busy);
    }
    let alive = core
        .arbiter
        .alive_devices()
        .await
        .is_some_and(|a| a.get(&target) == Some(&true));
    if alive || core.arbiter.probe(target).await {
        return Err(NodeError::Busy);
    }
    let mut taken = Vec::new();
    for meta in crate::api::all_metas(core).await.unwrap_or_default() {
        let Ok(account) = AccountId::new(meta.account.as_str()) else {
            continue;
        };
        let writer = head_writer(core, &account).await.0;
        if writer == Some(target)
            || (writer == Some(me) && core.arbiter.slept(account.as_str()).is_some())
        {
            taken.push(meta.account);
        }
    }
    let names: Vec<String> = taken.iter().map(|a| a.to_string()).collect();
    core.arbiter.taken_over(target, &names);
    for name in &names {
        core.arbiter.clear_slept(name).await;
    }
    warn!(
        accounts = taken.len(),
        "taking over by hand from a device that vanished; its queued commands are reported uncertain"
    );
    refresh_eligibility(core).await;
    Ok(taken)
}

/// Whether this node wrote the account's journal last under a fallback arbiter's grant.
async fn fallback_written(core: &crate::boot::Core, account: &AccountId) -> bool {
    let Ok(me) = core.group.membership().map(|m| m.node()) else {
        return false;
    };
    let Ok(head) = core.local.log.signed_head(&core.tenant, account).await else {
        return false;
    };
    let Some(a) = head.attestation.as_deref() else {
        return false;
    };
    rowboat_sync::attestation_signer(&head.head, a).is_ok_and(|s| s == me)
        && rowboat_sync::attestation_grant(&head.head, a).map(|g| g.kind)
            == Some(GrantKind::Fallback)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arbiter {
    /// The node's own `lease-cas` (no server in the group).
    Local,
    /// This node is the group's server and arbitrates.
    Host,
    /// The group's server arbitrates.
    Remote(PublicKey),
    /// The server is silent, or the group has no server; another device arbitrates.
    Fallback(PublicKey),
    /// The server is silent, or the group has no server; this device arbitrates.
    FallbackHost,
    /// The group has no server and several devices: one of them arbitrates (a base only).
    Devices,
    /// The group has no server and no device arbitrates yet.
    Pending,
}

impl Arbiter {
    fn hosted(self) -> bool {
        matches!(self, Self::Host | Self::FallbackHost)
    }

    fn remote_key(self) -> Option<PublicKey> {
        match self {
            Self::Remote(k) | Self::Fallback(k) => Some(k),
            _ => None,
        }
    }

    /// Whether a fallback arbiter decides now.
    pub(crate) fn fallback(self) -> bool {
        matches!(self, Self::Fallback(_) | Self::FallbackHost)
    }
}

struct Remote {
    arbiter: PublicKey,
    client: Arc<LeaseClient>,
    leases: Arc<RemoteLeases>,
    liveness: Arc<RemoteLiveness>,
}

/// Signs grants for the leases this node's lease server gives (see [`rowboat_sync::Grant`]).
struct Endorser {
    identity: baton_identity::Identity,
    kind: GrantKind,
}

impl Endorse for Endorser {
    fn endorse(&self, lease: &Lease) -> Option<Vec<u8>> {
        let node = PublicKey::from_node_id(&lease.node).ok()?;
        Some(Grant::sign(
            &self.identity,
            self.kind,
            lease.group.as_str(),
            lease.key.as_str(),
            node,
            lease.fence.0,
        ))
    }
}

/// The node's [`Leases`] and [`Liveness`], following the group's arbiter, and falling back to a
/// device of the group while the server is silent ([`crate::fallback`]).
pub(crate) struct NodeLeases {
    group: Arc<NodeGroup>,
    state: Arc<dyn StateStore>,
    clock: Clock,
    ttl_ms: u64,
    request_timeout: Duration,
    probe_timeout: Duration,
    stagger: Duration,
    default_timing: FallbackTiming,
    timing: Mutex<FallbackTiming>,
    local: Arc<CasLeases>,
    local_liveness: Arc<CasLiveness>,
    host: tokio::sync::Mutex<Option<LeaseServer>>,
    remote: tokio::sync::Mutex<Option<Remote>>,
    seen: Mutex<HashMap<LeaseKey, u64>>,
    last: Mutex<Option<Arbiter>>,
    changed: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
    started: tokio::time::Instant,
    watch: Mutex<ServerWatch>,
    chosen: Mutex<Option<Arbiter>>,
    grants: Mutex<HashMap<LeaseKey, (u64, Vec<u8>)>>,
    storage: Storage,
    tenant: TenantId,
    leaving: Arc<std::sync::atomic::AtomicBool>,
    wake: Arc<tokio::sync::Notify>,
    listening: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    gaps: Mutex<GapWatch>,
    gaps_loaded: std::sync::atomic::AtomicBool,
    yielded: Mutex<crate::fallback::Yields>,
    presumed: Mutex<std::collections::BTreeSet<String>>,
    stopped: std::sync::atomic::AtomicBool,
    left: std::sync::atomic::AtomicBool,
    runnable: std::sync::atomic::AtomicBool,
    devices_since: Mutex<Option<u64>>,
    takeover_floor: Duration,
    released: Arc<Mutex<std::collections::BTreeSet<PublicKey>>>,
    homes: Mutex<HashMap<String, (PublicKey, u64)>>,
    homes_dirty: std::sync::atomic::AtomicBool,
    slept: Mutex<HashMap<String, memory::Slept>>,
    restored: std::sync::atomic::AtomicBool,
    by_hand: Mutex<std::collections::BTreeSet<String>>,
    #[cfg(feature = "testing")]
    forced: std::sync::atomic::AtomicBool,
}

const LEFT_RECORD: &str = "rowboat/fallback/left";

/// How many times the group's takeover delay a phone waits.
pub(crate) const PHONE_FACTOR: u32 = 2;

/// The fallback timing a node uses: the group's takeover delay (times [`PHONE_FACTOR`] on a
/// phone) with its default return delay, else the node's own default.
pub(crate) fn effective_timing(
    group: Option<Duration>,
    default: FallbackTiming,
    phone: bool,
) -> FallbackTiming {
    match group {
        Some(d) if phone => FallbackTiming::after(d * PHONE_FACTOR),
        Some(d) => FallbackTiming::after(d),
        None => default,
    }
}

/// The group's takeover delay as this node follows it: never below `floor`, whoever signed the
/// record.
pub(crate) fn floored(group: Option<Duration>, floor: Duration) -> Option<Duration> {
    group.map(|d| d.max(floor))
}

impl NodeLeases {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        group: Arc<NodeGroup>,
        state: Arc<dyn StateStore>,
        ttl_ms: u64,
        request_timeout: Duration,
        heartbeat: Duration,
        timing: FallbackTiming,
        takeover_floor: Duration,
        storage: Storage,
        tenant: TenantId,
    ) -> Self {
        let clock = baton_lease_cas::monotonic_clock();
        let local_liveness = Arc::new(CasLiveness::new(state.clone(), ttl_ms));
        let local = Arc::new(
            CasLeases::new(state.clone(), local_liveness.clone() as Arc<dyn Liveness>)
                .with_clock(clock.clone()),
        );
        Self {
            group,
            state,
            clock,
            ttl_ms,
            request_timeout,
            probe_timeout: (heartbeat * 2).min(Duration::from_secs(5)),
            stagger: heartbeat * 2,
            default_timing: timing,
            takeover_floor,
            timing: Mutex::new(timing),
            local,
            local_liveness,
            host: tokio::sync::Mutex::new(None),
            remote: tokio::sync::Mutex::new(None),
            seen: Mutex::new(HashMap::new()),
            last: Mutex::new(None),
            changed: std::sync::OnceLock::new(),
            started: tokio::time::Instant::now(),
            watch: Mutex::new(ServerWatch::new(0, timing)),
            chosen: Mutex::new(None),
            grants: Mutex::new(HashMap::new()),
            storage,
            tenant,
            leaving: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            wake: Arc::new(tokio::sync::Notify::new()),
            listening: tokio::sync::Mutex::new(None),
            gaps: Mutex::new(GapWatch::default()),
            gaps_loaded: std::sync::atomic::AtomicBool::new(false),
            yielded: Mutex::default(),
            presumed: Mutex::new(Default::default()),
            stopped: std::sync::atomic::AtomicBool::new(false),
            left: std::sync::atomic::AtomicBool::new(false),
            runnable: std::sync::atomic::AtomicBool::new(true),
            devices_since: Mutex::new(None),
            released: Arc::new(Mutex::new(Default::default())),
            homes: Mutex::new(HashMap::new()),
            homes_dirty: std::sync::atomic::AtomicBool::new(false),
            slept: Mutex::new(HashMap::new()),
            restored: std::sync::atomic::AtomicBool::new(false),
            by_hand: Mutex::new(Default::default()),
            #[cfg(feature = "testing")]
            forced: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Runs `f` every time the arbiter this node follows changes, before anything is asked of the
    /// new one. Set once.
    pub(crate) fn on_change(&self, f: impl Fn() + Send + Sync + 'static) {
        let _ = self.changed.set(Box::new(f));
    }

    /// The local arbiter's leases, for forgetting the record of a removed account.
    pub(crate) fn local(&self) -> &Arc<CasLeases> {
        &self.local
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The arbiter the group log names, before any fallback.
    fn base(&self) -> Arbiter {
        let Ok(m) = self.group.membership() else {
            return Arbiter::Local;
        };
        let me = m.node();
        let server = m
            .nodes()
            .into_iter()
            .filter(|n| n.counts && n.class == NodeClass::Server)
            .map(|n| n.node)
            .min();
        match server {
            None => {
                let devices = crate::fallback::candidates(&m);
                if devices.len() >= 2 && devices.contains(&me) {
                    Arbiter::Devices
                } else {
                    Arbiter::Local
                }
            }
            Some(s) if s == me => Arbiter::Host,
            Some(s) => Arbiter::Remote(s),
        }
    }

    pub(crate) fn arbiter(&self) -> Arbiter {
        let base = self.base();
        let now = match base {
            Arbiter::Remote(_) if Self::lock(&self.watch).in_fallback() => {
                Self::lock(&self.chosen).unwrap_or(base)
            }
            Arbiter::Devices => Self::lock(&self.chosen).unwrap_or(Arbiter::Pending),
            _ => base,
        };
        let before = Self::lock(&self.last).replace(now);
        if before.is_some_and(|b| b != now) {
            info!(
                ?now,
                "the group's lease arbiter changed; leases held under the old one end"
            );
            if let Some(f) = self.changed.get() {
                f();
            }
        }
        now
    }

    /// Whether leases are decided across nodes (the group has a server).
    pub(crate) fn shared(&self) -> bool {
        self.arbiter() != Arbiter::Local
    }

    /// Whether this device arbitrates without the server now, and why.
    pub(crate) fn fallback_reason(&self) -> Option<crate::fallback::Reason> {
        Self::lock(&self.watch).reason()
    }

    /// Whether the server answers again while this device still arbitrates without it.
    pub(crate) fn server_answers(&self) -> bool {
        self.base() != Arbiter::Host && Self::lock(&self.watch).answering()
    }

    /// How long ago the server came back after this device last arbitrated without it.
    pub(crate) fn back_for(&self) -> Option<Duration> {
        Self::lock(&self.watch).back_for(self.now_ms())
    }

    /// The fallback timing this node uses now.
    pub(crate) fn fallback_timing(&self) -> FallbackTiming {
        self.timing()
    }

    fn timing(&self) -> FallbackTiming {
        *Self::lock(&self.timing)
    }

    /// Follows the group's takeover delay (`None`: the group has none, and this node uses its
    /// profile's): a phone waits [`PHONE_FACTOR`] times as long, so desktops take a silent
    /// server's accounts first. Returns the timing in use.
    pub(crate) fn follow_group_takeover(&self, group: Option<Duration>) -> FallbackTiming {
        let group = floored(group, self.takeover_floor);
        let phone = self
            .group
            .membership()
            .is_ok_and(|m| m.class_of(&m.node()) == Some(NodeClass::Phone));
        let timing = effective_timing(group, self.default_timing, phone);
        let before = std::mem::replace(&mut *Self::lock(&self.timing), timing);
        if before != timing {
            info!(
                takeover_ms = timing.takeover.as_millis() as u64,
                "the takeover delay changed"
            );
            Self::lock(&self.watch).set_timing(timing);
            Self::lock(&self.gaps).set_takeover(timing.takeover.as_millis() as i64);
        }
        timing
    }

    /// Treats the server as silent whatever this device observes, or stops doing so (tests of
    /// a device that claims the server is silent).
    #[cfg(feature = "testing")]
    pub(crate) fn force_fallback(&self, on: bool) {
        self.forced.store(on, std::sync::atomic::Ordering::SeqCst);
        if on {
            Self::lock(&self.watch).leaving();
        }
        self.wake.notify_one();
    }

    /// Whether this node may arbitrate for the group while the server is silent: a node that
    /// cannot run (a phone in the background) never hosts the fallback arbiter, and stops
    /// hosting it on the next watch round.
    pub(crate) fn set_runnable(&self, runnable: bool) {
        self.runnable
            .store(runnable, std::sync::atomic::Ordering::SeqCst);
        self.wake.notify_one();
    }

    fn is_runnable(&self) -> bool {
        self.runnable.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether this device considers the server silent now, or the group has no server and
    /// several devices (a device arbitrates either way).
    pub(crate) fn in_fallback(&self) -> bool {
        match self.base() {
            Arbiter::Devices => true,
            Arbiter::Host => false,
            _ => Self::lock(&self.watch).in_fallback(),
        }
    }

    /// Whether the group has no server and several devices, one of which arbitrates.
    pub(crate) fn device_mode(&self) -> bool {
        self.base() == Arbiter::Devices
    }

    /// The devices the group's arbiter counts alive now, each with whether it can run; `None`
    /// when the arbiter cannot be asked.
    pub(crate) async fn alive_devices(&self) -> Option<HashMap<PublicKey, bool>> {
        let group = skein_core::coordination::group(&self.tenant);
        let (_, live) = self.liveness().await.ok()?;
        let alive = live.alive(&group, Timestamp::now()).await.ok()?;
        Some(
            alive
                .into_iter()
                .filter_map(|p| {
                    PublicKey::from_node_id(&p.node)
                        .ok()
                        .map(|k| (k, p.can_run))
                })
                .collect(),
        )
    }

    /// Forgets the release of every device that runs again.
    pub(crate) async fn refresh_released(&self, alive: &HashMap<PublicKey, bool>) {
        let changed = {
            let mut released = Self::lock(&self.released);
            let before = released.len();
            released.retain(|k| alive.get(k) != Some(&true));
            released.len() != before
        };
        if changed {
            memory::save_released(&self.storage, &self.tenant, &self.released).await;
        }
    }

    /// Who may lead `account` in a group of devices only, given its last writer and that head's
    /// fence ([`crate::fallback::device_lead`]). The device a released account goes back to
    /// (its home) is the writer at the release, until it writes again above that fence.
    pub(crate) fn device_rule(
        &self,
        account: &str,
        writer: Option<PublicKey>,
        fence: u64,
        m: &Membership,
        alive: Option<&HashMap<PublicKey, bool>>,
        holds: bool,
    ) -> crate::fallback::Lead {
        let released = writer.is_some_and(|w| Self::lock(&self.released).contains(&w));
        let home = {
            let mut homes = Self::lock(&self.homes);
            if let (true, Some(w)) = (released, writer)
                && !homes.contains_key(account)
            {
                homes.insert(account.to_owned(), (w, fence));
                self.homes_dirty
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if homes
                .get(account)
                .is_some_and(|(h, f)| Some(*h) == writer && fence > *f)
            {
                homes.remove(account);
                self.homes_dirty
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            homes.get(account).map(|(h, _)| *h)
        };
        let w = crate::fallback::Writer {
            node: writer,
            counts: writer.is_some_and(|w| m.counts(&w)),
            alive: writer.and_then(|w| alive.and_then(|a| a.get(&w).copied())),
            released,
            holds,
        };
        crate::fallback::device_lead(w, alive.is_some(), home)
    }

    /// Records that `account`, written last by `node` at `fence`, goes back to `node` when it
    /// runs again (this desktop goes to sleep).
    pub(crate) fn mark_home(&self, account: &str, node: PublicKey, fence: u64) {
        Self::lock(&self.homes).insert(account.to_owned(), (node, fence));
        self.homes_dirty
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// `node` vanished and this device takes `accounts` (those it wrote last) over by hand: they
    /// count as released, and their queued commands are presumed started on the next take.
    pub(crate) fn taken_over(&self, node: PublicKey, accounts: &[String]) {
        Self::lock(&self.released).insert(node);
        Self::lock(&self.by_hand).extend(accounts.iter().cloned());
    }

    /// Whether `account` was taken over by hand and its queue is not yet presumed started; true
    /// once ([`NodeLeases::presume_again`] puts it back after a failed take).
    pub(crate) fn presume_by_hand(&self, account: &str) -> bool {
        Self::lock(&self.by_hand).remove(account)
    }

    pub(crate) fn presume_again(&self, account: &str) {
        Self::lock(&self.by_hand).insert(account.to_owned());
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn has_left(&self) -> bool {
        self.left.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The lease server this node runs: over its state store on the group's server, over a fresh
    /// in-memory store on a fallback arbiter (records of the node's own arbiter from before the
    /// group had a server would otherwise let it renew at once, inside the grace that keeps it
    /// from granting while holders of the server's leases may still act; tokens still rise, by
    /// the clock and the floor).
    async fn host(&self) -> (Arc<dyn Leases>, Arc<dyn Liveness>) {
        let mut host = self.host.lock().await;
        if host.is_none()
            && !self.is_stopped()
            && !self.has_left()
            && let (Some(link), Ok(m)) = (self.group.link().await, self.group.membership())
        {
            let authority = Arc::new(GroupAuthority {
                membership: m.clone(),
                group: m.group().clone(),
            });
            let kind = if m.class_of(&m.node()) == Some(NodeClass::Server) {
                GrantKind::Server
            } else {
                GrantKind::Fallback
            };
            let state: Arc<dyn StateStore> = match kind {
                GrantKind::Server => self.state.clone(),
                GrantKind::Fallback => Arc::new(baton_state_memory::MemoryState::new()),
            };
            match LeaseServer::start(
                link,
                state,
                authority,
                self.clock.clone(),
                ServerConfig {
                    ttl_ms: self.ttl_ms,
                    grace_ms: self.ttl_ms,
                    endorse: Some(Arc::new(Endorser {
                        identity: m.keys().identity.clone(),
                        kind,
                    })),
                    ..ServerConfig::default()
                },
            )
            .await
            {
                Ok(s) => {
                    info!(?kind, "serving the group's leases");
                    if kind == GrantKind::Server {
                        Self::lock(&self.gaps).serving_since(
                            (self.clock)().0,
                            self.timing().takeover.as_millis() as i64,
                        );
                    }
                    *host = Some(s);
                }
                Err(e) => warn!(error = %e, "the lease server could not start"),
            }
        }
        match host.as_ref() {
            Some(s) => (s.leases(), s.liveness()),
            None => (self.local.clone(), self.local_liveness.clone()),
        }
    }

    /// Whether this node runs a lease server now.
    #[cfg(feature = "testing")]
    pub(crate) async fn serves(&self) -> bool {
        self.host.lock().await.is_some()
    }

    async fn stop_host(&self) {
        if let Some(s) = self.host.lock().await.take() {
            s.stop().await;
            info!("stopped serving the group's leases");
        }
    }

    async fn remote(
        &self,
        arbiter: PublicKey,
    ) -> Result<(Arc<RemoteLeases>, Arc<RemoteLiveness>), LeaseError> {
        let mut remote = self.remote.lock().await;
        if let Some(r) = remote.as_ref()
            && r.arbiter == arbiter
        {
            return Ok((r.leases.clone(), r.liveness.clone()));
        }
        if self.is_stopped() {
            return Err(LeaseError::Unavailable);
        }
        let Some(link) = self.group.link().await else {
            debug!("no link to the lease arbiter");
            return Err(LeaseError::Unavailable);
        };
        let client = LeaseClient::connect(
            link,
            arbiter,
            ClientConfig {
                request_timeout: self.request_timeout,
                ..ClientConfig::default()
            },
        )
        .await
        .inspect_err(|e| debug!(error = %e, "the lease arbiter could not be reached"))?;
        if client.ttl_ms() < self.ttl_ms {
            warn!("the group's lease arbiter judges holders gone sooner than this node stops");
            return Err(LeaseError::Unavailable);
        }
        let r = Remote {
            arbiter,
            leases: Arc::new(RemoteLeases::new(client.clone())),
            liveness: Arc::new(RemoteLiveness::new(client.clone())),
            client,
        };
        let out = (r.leases.clone(), r.liveness.clone());
        *remote = Some(r);
        Ok(out)
    }

    async fn leases(&self) -> Result<(Arbiter, Arc<dyn Leases>), LeaseError> {
        let arbiter = self.arbiter();
        if arbiter == Arbiter::Host && self.has_left() {
            return Err(LeaseError::Unavailable);
        }
        let leases: Arc<dyn Leases> = match arbiter {
            Arbiter::Devices | Arbiter::Pending => return Err(LeaseError::Unavailable),
            Arbiter::Local => self.local.clone(),
            Arbiter::Host | Arbiter::FallbackHost => self.host().await.0,
            Arbiter::Remote(s) | Arbiter::Fallback(s) => self.remote(s).await?.0,
        };
        Ok((arbiter, leases))
    }

    async fn liveness(&self) -> Result<(Arbiter, Arc<dyn Liveness>), LeaseError> {
        let arbiter = self.arbiter();
        if arbiter == Arbiter::Host && self.has_left() {
            return Err(LeaseError::Unavailable);
        }
        let live: Arc<dyn Liveness> = match arbiter {
            Arbiter::Devices | Arbiter::Pending => return Err(LeaseError::Unavailable),
            Arbiter::Local => self.local_liveness.clone(),
            Arbiter::Host | Arbiter::FallbackHost => self.host().await.1,
            Arbiter::Remote(s) | Arbiter::Fallback(s) => self.remote(s).await?.1,
        };
        Ok((arbiter, live))
    }

    /// Records that the group's server answered (anything but "unavailable").
    fn note<T>(&self, arbiter: Arbiter, r: Result<T, &LeaseError>) {
        if let Arbiter::Remote(_) = arbiter
            && !matches!(r, Err(LeaseError::Unavailable))
        {
            Self::lock(&self.watch).contact(self.now_ms());
        }
    }

    fn saw(&self, lease: &Lease) -> u64 {
        let mut seen = Self::lock(&self.seen);
        let best = seen.entry(lease.key.clone()).or_insert(0);
        let before = *best;
        *best = (*best).max(lease.fence.0);
        before
    }

    /// The highest token this node's own journal of the account behind `key` carries.
    async fn floor(&self, key: &LeaseKey) -> FencingToken {
        let Ok(account) = AccountId::new(key.as_str()) else {
            return FencingToken(0);
        };
        self.storage
            .log
            .signed_head(&self.tenant, &account)
            .await
            .map_or(FencingToken(0), |h| FencingToken(h.head.fence.0))
    }

    /// Makes sure this node holds the arbiter's signed grant for `lease`.
    async fn ensure_grant(&self, arbiter: Arbiter, lease: &Lease) -> Result<(), LeaseError> {
        if Self::lock(&self.grants)
            .get(&lease.key)
            .is_some_and(|(f, _)| *f == lease.fence.0)
        {
            return Ok(());
        }
        let grant = if arbiter.hosted() {
            match self.host.lock().await.as_ref() {
                Some(s) => s.endorse(lease).await,
                None => None,
            }
        } else {
            let client = self
                .remote
                .lock()
                .await
                .as_ref()
                .filter(|r| Some(r.arbiter) == arbiter.remote_key())
                .map(|r| r.client.clone());
            match client {
                Some(c) => c.endorse(&lease.group, &lease.key, lease.fence).await?,
                None => None,
            }
        };
        let Some(grant) = grant else {
            debug!(key = %lease.key, "the arbiter gave no grant for the lease");
            return Err(LeaseError::Unavailable);
        };
        Self::lock(&self.grants).insert(lease.key.clone(), (lease.fence.0, grant));
        Ok(())
    }

    /// Stops for good: the lease server (if any) and every connection; nothing starts again.
    pub(crate) async fn stop(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.stop_host().await;
        *self.remote.lock().await = None;
        if let Some(t) = self.listening.lock().await.take() {
            t.abort();
        }
    }

    /// Whether the group log names the account of `key` and no longer lets this node lead it (a
    /// grant removed, as when the account was taken back from this server).
    pub(crate) fn lost_lead(&self, key: &LeaseKey) -> bool {
        let (Ok(m), Some(r)) = (self.group.membership(), account_resource(key.as_str())) else {
            return false;
        };
        m.with_log(|l| l.state().resource(&r).is_some()) && !m.may(&r, &Capability::Lead)
    }

    /// Whether `account` is kept from this node because a fallback holder (or a later grant)
    /// holds it: see [`NodeLeases::yield_account`].
    pub(crate) fn is_yielded(&self, account: &str) -> bool {
        Self::lock(&self.yielded).contains(account)
    }

    /// Keeps this node from leading `account` until its own journal carries a server's grant to
    /// another node above `fence` (the holder came back to the server and continued), for three
    /// takeover delays, or until the holder has not shown `fence` for two lease times-to-live
    /// ([`crate::fallback::Yields`]): it neither takes nor asks to take the lease meanwhile, and a
    /// node that leads it gives it up on the engine's next round. Called again each time the
    /// holder shows the fence.
    pub(crate) fn yield_account(&self, account: &str, fence: u64) {
        Self::lock(&self.yielded).see(account, fence, self.now_ms());
        debug!(%account, fence, "yielding the account to its fallback holder");
    }

    /// On the server, ends the yield of each account of `asked` that `peer` holds while its
    /// answer shows it no longer carries a fallback grant newer than the server's last grant of
    /// the account (it dropped its fallback journal): nobody would lead the account otherwise
    /// until the yield ran out (question 84).
    pub(crate) async fn holder_answered(
        &self,
        peer: &PublicKey,
        asked: &[AccountId],
        heads: &[(AccountId, u64, Option<GrantKind>)],
    ) {
        if self.base() != Arbiter::Host {
            return;
        }
        let Ok(m) = self.group.membership() else {
            return;
        };
        for account in asked {
            if !self.is_yielded(account.as_str()) {
                continue;
            }
            let head = heads
                .iter()
                .find(|(a, _, _)| a == account)
                .map(|(_, f, k)| (*f, *k));
            let key = skein_core::coordination::lease_key(account);
            let (leases, _) = self.host().await;
            let last = leases
                .holder(m.group(), &key)
                .await
                .ok()
                .flatten()
                .map_or(0, |l| l.fence.0);
            let dropped = Self::lock(&self.yielded).dropped(account.as_str(), peer, head, last);
            if dropped {
                info!(%account, "the fallback holder dropped its journal; the yield ends");
                Self::lock(&self.yielded).end(account.as_str());
            }
        }
    }

    /// Ends the yields whose holder continued under a server's grant, went quiet, or that expired.
    pub(crate) async fn refresh_yields(&self) {
        let entries = Self::lock(&self.yielded).entries();
        let yield_ms = self.timing().yield_for().as_millis() as u64;
        let stale_ms = self.ttl_ms.saturating_mul(2);
        for (name, fence) in entries {
            let expired =
                Self::lock(&self.yielded).expired(&name, self.now_ms(), yield_ms, stale_ms);
            let me = self.group.membership().ok().map(|m| m.node());
            let continued = match AccountId::new(name.as_str()) {
                Ok(account) => match self.storage.log.signed_head(&self.tenant, &account).await {
                    Ok(h) => {
                        h.head.fence.0 > fence
                            && rowboat_sync::head_grant(&h)
                                .is_some_and(|g| g.kind == GrantKind::Server && Some(g.node) != me)
                    }
                    Err(_) => false,
                },
                Err(_) => true,
            };
            if expired || continued {
                Self::lock(&self.yielded).end(&name);
            }
        }
    }

    /// Whether this node should presume the queued commands of `account` started (it takes the
    /// account over from a server that went silent, which may have been running them); true once
    /// per account and fallback period.
    pub(crate) fn presume_once(&self, account: &str) -> bool {
        self.arbiter().fallback()
            && self.fallback_reason() == Some(crate::fallback::Reason::Silence)
            && Self::lock(&self.presumed).insert(account.to_owned())
    }

    /// The watch round, once per heartbeat: on a device, probes the server while it is silent or
    /// said it is leaving, moves in and out of fallback and picks the fallback arbiter; on the
    /// server, samples how long each device was silent to it.
    pub(crate) async fn watch_round(&self) {
        let Ok(m) = self.group.membership() else {
            return;
        };
        self.listen_for_leaving().await;
        match self.base() {
            Arbiter::Host => self.sample_gaps(&m).await,
            Arbiter::Remote(server) => {
                let leaving = self
                    .leaving
                    .swap(false, std::sync::atomic::Ordering::SeqCst);
                let fallback = Self::lock(&self.watch).in_fallback();
                #[cfg(feature = "testing")]
                let forced = self.forced.load(std::sync::atomic::Ordering::SeqCst);
                #[cfg(not(feature = "testing"))]
                let forced = false;
                if forced {
                    Self::lock(&self.watch).leaving();
                } else if leaving || fallback {
                    let up = self.probe(server).await;
                    let mut w = Self::lock(&self.watch);
                    if up {
                        w.contact(self.now_ms());
                    } else {
                        w.failed();
                        if leaving {
                            w.leaving();
                        }
                    }
                }
                let change = Self::lock(&self.watch).tick(self.now_ms());
                match change {
                    Some(Change::Fallback(reason)) => {
                        warn!(?reason, "the group's server is silent; devices arbitrate")
                    }
                    Some(Change::Back) => {
                        info!("the group's server is back");
                        Self::lock(&self.presumed).clear();
                    }
                    None => {}
                }
                if Self::lock(&self.watch).in_fallback() {
                    self.choose(&m).await;
                } else {
                    *Self::lock(&self.chosen) = None;
                }
            }
            Arbiter::Devices => {
                *Self::lock(&self.watch) = ServerWatch::new(self.now_ms(), self.timing());
                self.choose_devices(&m).await;
            }
            Arbiter::Local | Arbiter::Fallback(_) | Arbiter::FallbackHost | Arbiter::Pending => {
                *Self::lock(&self.watch) = ServerWatch::new(self.now_ms(), self.timing());
                *Self::lock(&self.chosen) = None;
            }
        }
        let now = self.arbiter();
        let me_server = m.class_of(&m.node()) == Some(NodeClass::Server);
        if now != Arbiter::FallbackHost && !me_server {
            self.stop_host().await;
        }
    }

    /// Wakes the watch round early (a leaving notice arrived).
    pub(crate) fn woken(&self) -> Arc<tokio::sync::Notify> {
        self.wake.clone()
    }

    async fn probe(&self, node: PublicKey) -> bool {
        let Some(link) = self.group.link().await else {
            return false;
        };
        let connect = LeaseClient::connect(
            link,
            node,
            ClientConfig {
                request_timeout: self.probe_timeout,
                streams: 1,
                ..ClientConfig::default()
            },
        );
        matches!(
            tokio::time::timeout(self.probe_timeout, connect).await,
            Ok(Ok(_))
        )
    }

    async fn choose(&self, m: &Membership) {
        let me = m.node();
        let since = Self::lock(&self.watch).since().unwrap_or(0);
        let waited = self.now_ms().saturating_sub(since);
        let mut choice = None;
        for (rank, c) in crate::fallback::candidates(m).into_iter().enumerate() {
            if c == me {
                if !self.is_runnable() {
                    continue;
                }
                if waited >= (self.stagger * rank as u32).as_millis() as u64 {
                    choice = Some(Arbiter::FallbackHost);
                }
                break;
            }
            if self.probe(c).await {
                choice = Some(Arbiter::Fallback(c));
                break;
            }
        }
        if choice == Some(Arbiter::FallbackHost) {
            self.host().await;
        }
        *Self::lock(&self.chosen) = choice;
    }

    /// Picks the arbiter of a group of devices only: a device that hosts and answers is kept
    /// (the first of the fallback order that does; while this node hosts, only one before it),
    /// else this node hosts when it can run and every device before it stayed silent for a delay
    /// that grows with its rank.
    async fn choose_devices(&self, m: &Membership) {
        let me = m.node();
        let order = crate::fallback::candidates(m);
        let Some(rank) = order.iter().position(|k| *k == me) else {
            *Self::lock(&self.chosen) = None;
            return;
        };
        let hosting = self.host.lock().await.is_some() && self.is_runnable();
        let mut found = None;
        for (r, c) in order.iter().enumerate() {
            if *c == me {
                continue;
            }
            if hosting && r > rank {
                break;
            }
            if self.probe(*c).await {
                found = Some(*c);
                break;
            }
        }
        let now = self.now_ms();
        let choice = match found {
            Some(c) => {
                *Self::lock(&self.devices_since) = None;
                Some(Arbiter::Fallback(c))
            }
            None if self.is_runnable() => {
                let since = *Self::lock(&self.devices_since).get_or_insert(now);
                let due = (self.stagger * rank as u32).as_millis() as u64;
                (hosting || now.saturating_sub(since) >= due).then_some(Arbiter::FallbackHost)
            }
            None => None,
        };
        if choice == Some(Arbiter::FallbackHost) {
            self.host().await;
        }
        *Self::lock(&self.chosen) = choice;
    }

    async fn sample_gaps(&self, m: &Membership) {
        let min_gap = self.timing().min_gap().as_millis() as i64;
        if !self
            .gaps_loaded
            .swap(true, std::sync::atomic::Ordering::SeqCst)
            && let Ok(Some(_)) = self.storage.control.get(&self.tenant, LEFT_RECORD).await
        {
            let until = (self.clock)().0 + 4 * self.timing().takeover.as_millis() as i64;
            Self::lock(&self.gaps).left_gracefully(until);
            let _ = self
                .storage
                .control
                .delete(&self.tenant, LEFT_RECORD, skein_storage::Expect::Any)
                .await;
            info!("back after a graceful leave: devices that took over are believed");
        }
        let host = self.host.lock().await;
        let Some(server) = host.as_ref() else {
            return;
        };
        let devices = crate::fallback::candidates(m);
        let mut seen = Vec::new();
        for d in &devices {
            let Ok(node) = NodeId::new(d.node_id().to_string()) else {
                continue;
            };
            seen.push((*d, server.last_heartbeat(m.group(), &node).await));
        }
        drop(host);
        let mut gaps = Self::lock(&self.gaps);
        gaps.retain(&devices);
        for (d, last) in seen {
            gaps.observe(d, last.map(|t| t.0), min_gap);
        }
    }

    /// Whether this node follows `signed`, verified, given the grants behind its fence and behind
    /// this node's own head ([`crate::fallback::admit`]); a fallback holder's head admitted while
    /// this node sees the server makes it yield the account.
    pub(crate) async fn admits(
        &self,
        signed: &skein_storage::SignedHead,
        remote: Option<&Grant>,
        local: Option<&Grant>,
    ) -> bool {
        let (Ok(m), Some(attestation)) = (self.group.membership(), signed.attestation.as_deref())
        else {
            return false;
        };
        let Ok(signer) = rowboat_sync::attestation_signer(&signed.head, attestation) else {
            return false;
        };
        let in_fallback = self.in_fallback();
        let fallback_grant = remote.is_some_and(|g| g.kind == GrantKind::Fallback);
        let view = if fallback_grant && self.base() == Arbiter::Host {
            Some(self.server_view(&m, signed, remote, &signer).await)
        } else {
            None
        };
        let ok = crate::fallback::admit(
            remote.map(|g| g.kind),
            local.map(|g| g.kind),
            &signer,
            in_fallback,
            view.as_ref(),
            matches!(self.base(), Arbiter::Remote(_)),
        );
        debug!(
            account = %signed.head.account,
            remote = ?remote.map(|g| g.kind),
            local = ?local.map(|g| g.kind),
            in_fallback,
            ok,
            "a head judged by its grant"
        );
        let refresh = Self::lock(&self.yielded).fence(signed.head.account.as_str())
            == Some(signed.head.fence.0);
        if ok
            && fallback_grant
            && !in_fallback
            && signer != m.node()
            && (refresh
                || signed.head.fence
                    > self
                        .floor(&skein_core::coordination::lease_key(&signed.head.account))
                        .await)
        {
            self.yield_account(signed.head.account.as_str(), signed.head.fence.0);
            Self::lock(&self.yielded).set_holder(
                signed.head.account.as_str(),
                signed.head.fence.0,
                signer,
            );
        }
        ok
    }

    async fn server_view(
        &self,
        m: &Membership,
        signed: &skein_storage::SignedHead,
        remote: Option<&Grant>,
        signer: &PublicKey,
    ) -> ServerView {
        let group = m.group().clone();
        let key = skein_core::coordination::lease_key(&signed.head.account);
        let (leases, live) = self.host().await;
        let alive: Vec<NodeId> = live
            .alive(&group, (self.clock)())
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.node)
            .collect();
        let held = leases.holder(&group, &key).await.ok().flatten();
        let newer = held.as_ref().is_none_or(|l| signed.head.fence > l.fence);
        let holder = held.and_then(|l| {
            PublicKey::from_node_id(&l.node)
                .ok()
                .map(|k| (k, alive.contains(&l.node)))
        });
        let now = (self.clock)().0;
        let min_gap = self.timing().min_gap().as_millis() as i64;
        let window = 4 * self.timing().takeover.as_millis() as i64;
        let gaps = Self::lock(&self.gaps);
        let silent = |k: &PublicKey| gaps.silent(k, now, min_gap, window);
        ServerView {
            me: m.node(),
            holder,
            gaps: remote.is_some_and(|g| silent(&g.arbiter)) && silent(signer),
            everyone: crate::fallback::candidates(m).iter().all(silent),
            newer,
        }
    }

    async fn listen_for_leaving(&self) {
        let mut listening = self.listening.lock().await;
        if listening.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let Some(link) = self.group.link().await else {
            return;
        };
        let protocol = Protocol::new(LEAVING_PROTOCOL).expect("constant");
        let Ok(mut incoming) = link.listen(&protocol).await else {
            return;
        };
        let group = self.group.clone();
        let wake = self.wake.clone();
        let raised = self.leaving.clone();
        let released = self.released.clone();
        let clock = self.clock.clone();
        let (storage, tenant) = (self.storage.clone(), self.tenant.clone());
        *listening = Some(tokio::spawn(async move {
            use futures::StreamExt;
            while let Some(inc) = incoming.next().await {
                let (Ok(m), mut stream) = (group.membership(), inc.stream) else {
                    continue;
                };
                let limit = Duration::from_secs(5);
                let Ok(bytes) =
                    rowboat_group::wire::read_frame(&mut *stream, MAX_LEAVING, limit).await
                else {
                    continue;
                };
                let now = (clock)().0;
                if Leaving::verify(&bytes, &inc.peer, &m, now).is_some() {
                    info!("the group's server says it is leaving");
                    raised.store(true, std::sync::atomic::Ordering::SeqCst);
                    wake.notify_one();
                } else if Leaving::verify_asleep(&bytes, &inc.peer, &m, now).is_some() {
                    info!("a device released its accounts and goes to sleep");
                    released
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(inc.peer);
                    memory::save_released(&storage, &tenant, &released).await;
                    wake.notify_one();
                }
                let _ = rowboat_group::wire::write_frame(&mut *stream, &[1], limit).await;
            }
        }));
    }

    /// In a group of devices only, tells the other devices that this one released every account
    /// it led and goes to sleep, so they lead them meanwhile. Returns how many acknowledged.
    pub(crate) async fn announce_asleep(&self) -> usize {
        let Ok(m) = self.group.membership() else {
            return 0;
        };
        let Some(link) = self.group.link().await else {
            return 0;
        };
        let me = m.node();
        let notice = Leaving::sign_asleep(&m.keys().identity, m.group().as_str(), (self.clock)().0);
        let protocol = Protocol::new(LEAVING_PROTOCOL).expect("constant");
        let limit = Duration::from_secs(2);
        let sends = crate::fallback::candidates(&m)
            .into_iter()
            .filter(|p| *p != me)
            .map(|peer| {
                let (link, protocol, notice) = (link.clone(), protocol.clone(), notice.clone());
                async move {
                    let Ok(Ok(mut s)) =
                        tokio::time::timeout(limit, link.open(&peer, &protocol)).await
                    else {
                        return false;
                    };
                    rowboat_group::wire::write_frame(&mut *s, &notice, limit)
                        .await
                        .is_ok()
                        && rowboat_group::wire::read_frame(&mut *s, 16, limit)
                            .await
                            .is_ok()
                }
            });
        let told = futures::future::join_all(sends)
            .await
            .into_iter()
            .filter(|ok| *ok)
            .count();
        info!(told, "told the group's devices this one goes to sleep");
        told
    }

    /// Stops arbitrating for good and tells the group's devices this server is leaving, so they
    /// take over at once; the next start believes devices that took over meanwhile. Only on the
    /// server: false elsewhere.
    pub(crate) async fn announce_leaving(&self) -> bool {
        if self.base() != Arbiter::Host {
            return false;
        }
        let Ok(m) = self.group.membership() else {
            return false;
        };
        self.left.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self
            .storage
            .control
            .put(
                &self.tenant,
                LEFT_RECORD,
                bytes::Bytes::from_static(b"1"),
                skein_storage::Expect::Any,
            )
            .await;
        let link = self.group.link().await;
        self.stop_host().await;
        let Some(link) = link else {
            return true;
        };
        let notice = Leaving::sign(&m.keys().identity, m.group().as_str(), (self.clock)().0);
        let protocol = Protocol::new(LEAVING_PROTOCOL).expect("constant");
        let limit = Duration::from_secs(2);
        let sends = crate::fallback::candidates(&m).into_iter().map(|peer| {
            let (link, protocol, notice) = (link.clone(), protocol.clone(), notice.clone());
            async move {
                let Ok(Ok(mut s)) = tokio::time::timeout(limit, link.open(&peer, &protocol)).await
                else {
                    return false;
                };
                rowboat_group::wire::write_frame(&mut *s, &notice, limit)
                    .await
                    .is_ok()
                    && rowboat_group::wire::read_frame(&mut *s, 16, limit)
                        .await
                        .is_ok()
            }
        });
        let told = futures::future::join_all(sends)
            .await
            .into_iter()
            .filter(|ok| *ok)
            .count();
        info!(told, "told the group's devices this server is leaving");
        true
    }
}

impl rowboat_sync::Grants for NodeLeases {
    fn grant(&self, account: &AccountId, fence: u64) -> Option<Vec<u8>> {
        let key = skein_core::coordination::lease_key(account);
        Self::lock(&self.grants)
            .get(&key)
            .filter(|(f, _)| *f == fence)
            .map(|(_, g)| g.clone())
    }
}

#[async_trait]
impl Leases for NodeLeases {
    async fn acquire(
        &self,
        group: &GroupId,
        key: &LeaseKey,
        profile: &NodeProfile,
    ) -> Result<Option<Lease>, LeaseError> {
        if self.is_yielded(key.as_str()) || self.lost_lead(key) {
            let (arbiter, leases) = self.leases().await?;
            let held = leases.holder(group, key).await;
            self.note(arbiter, held.as_ref());
            if let Some(lease) = held?.filter(|l| l.node == profile.node) {
                debug!(%key, "giving a yielded lease back");
                let r = leases.release(&lease).await;
                self.note(arbiter, r.as_ref());
            }
            return Ok(None);
        }
        let (arbiter, leases) = self.leases().await?;
        let floor = self.floor(key).await;
        let got = leases.acquire_above(group, key, profile, floor).await;
        self.note(arbiter, got.as_ref());
        let Some(lease) = got? else {
            debug!(%key, ?arbiter, "the lease is held elsewhere");
            return Ok(None);
        };
        let before = self.saw(&lease);
        if arbiter != Arbiter::Local {
            self.ensure_grant(arbiter, &lease).await?;
            return Ok(Some(lease));
        }
        if lease.fence.0 >= before {
            return Ok(Some(lease));
        }
        leases.release(&lease).await?;
        let again = leases.acquire(group, key, profile).await?;
        if let Some(l) = &again {
            self.saw(l);
            if l.fence.0 < before {
                return Err(LeaseError::Unavailable);
            }
        }
        Ok(again)
    }

    async fn request_takeover(
        &self,
        group: &GroupId,
        key: &LeaseKey,
        profile: &NodeProfile,
    ) -> Result<TakeoverOutcome, LeaseError> {
        if self.is_yielded(key.as_str()) || self.lost_lead(key) {
            return Ok(TakeoverOutcome::Refused);
        }
        let (arbiter, leases) = self.leases().await?;
        let r = leases.request_takeover(group, key, profile).await;
        self.note(arbiter, r.as_ref());
        r
    }

    async fn release(&self, lease: &Lease) -> Result<(), LeaseError> {
        let (arbiter, leases) = self.leases().await?;
        let r = leases.release(lease).await;
        self.note(arbiter, r.as_ref());
        r
    }

    async fn holder(&self, group: &GroupId, key: &LeaseKey) -> Result<Option<Lease>, LeaseError> {
        let (arbiter, leases) = self.leases().await?;
        let r = leases.holder(group, key).await;
        self.note(arbiter, r.as_ref());
        r
    }
}

#[async_trait]
impl Liveness for NodeLeases {
    async fn heartbeat(
        &self,
        group: &GroupId,
        profile: &NodeProfile,
        now: Timestamp,
    ) -> Result<(), LeaseError> {
        let (arbiter, live) = self.liveness().await?;
        let r = live.heartbeat(group, profile, now).await;
        self.note(arbiter, r.as_ref());
        r
    }

    async fn alive(&self, group: &GroupId, now: Timestamp) -> Result<Vec<NodeProfile>, LeaseError> {
        let (arbiter, live) = self.liveness().await?;
        let r = live.alive(group, now).await;
        self.note(arbiter, r.as_ref());
        r
    }

    fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }
}

#[cfg(test)]
mod tests;

mod memory;
