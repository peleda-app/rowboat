//! Taking accounts back from the group's server onto a device (GROUP.md, "Taking an account back
//! from a server"; app question 3).
//!
//! The device that asks takes the accounts itself, cooperatively: it marks each account as
//! taken back ([`Withdrawals`]: while marked only this node may lead it here), asks the server on
//! the [`WITHDRAW_PROTOCOL`] to give it up (the server marks the account as released: it may no
//! longer lead it), and waits until it holds the lease with the server's newest offer imported
//! (the lease hooks refuse the lease without it while the server wrote the journal last). Only
//! then does it remove the server's grant and start a new key epoch without the server. When the
//! device cannot take an account in time it asks the server to lead again, drops its marks and
//! answers [`NodeError::Busy`]: the group log is untouched.
//!
//! A server that no longer may read an account drops its replica, its cached blobs and its
//! credentials ([`drop_lost`]); its lease requests for the account are refused
//! ([`crate::leases::NodeLeases`]) and its heads no longer verify anywhere (`rowboat-sync`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use baton_group::Capability;
use baton_identity::{Identity, PublicKey, Signature};
use baton_lease::{Leases, NodeClass};
use baton_link::Protocol;
use rowboat_api::{AccountId, GroupEvent, NodeError, Withdrawn};
use rowboat_group::{Membership, account_resource};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tracing::{info, warn};

use crate::boot::Core;

/// The link protocol of withdrawal requests.
pub(crate) const WITHDRAW_PROTOCOL: &str = "withdraw";
/// The signing context of a withdrawal request.
pub(crate) const WITHDRAW_CONTEXT: &str = "rowboat-withdraw-v1";
/// The largest withdrawal request, in bytes.
pub(crate) const MAX_WITHDRAW: usize = 512;
/// How far a request's time may lie from the server's clock, in milliseconds.
pub(crate) const WITHDRAW_SKEW_MS: i64 = 5 * 60_000;
const WITHDRAW_VERSION: u8 = 1;
/// The most accounts marked at once on one node.
const MAX_MARKS: usize = 256;
/// How many heartbeats a device waits for an account to reach it.
const WAIT_BEATS: u32 = 16;
/// How many heartbeats a server keeps away from an account it was asked to give up, unless the
/// device withdraws the request or the grant goes first.
const HOLD_BEATS: u32 = 40;

/// What a node keeps in mind about accounts being taken back from a server.
#[derive(Debug, Default)]
pub(crate) struct Withdrawals {
    marks: BTreeMap<String, Mark>,
}

#[derive(Debug, Clone, Copy)]
struct Mark {
    server: PublicKey,
    role: Role,
    until: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// This device takes the account: no other node may lead it here.
    Taker,
    /// This server was asked to give the account up: it may not lead it.
    Released,
}

impl Withdrawals {
    fn live(&self, account: &str) -> Option<Mark> {
        self.marks
            .get(account)
            .copied()
            .filter(|m| m.until > Instant::now())
    }

    fn mark(&mut self, account: &str, mark: Mark) -> bool {
        let now = Instant::now();
        self.marks.retain(|_, m| m.until > now);
        if self.marks.len() >= MAX_MARKS && !self.marks.contains_key(account) {
            return false;
        }
        self.marks.insert(account.to_owned(), mark);
        true
    }

    fn clear(&mut self, account: &str) {
        self.marks.remove(account);
    }

    /// Whether the marks keep `node` from leading `account` on a node whose key is `me`.
    pub(crate) fn keeps_from(&self, account: &str, node: &PublicKey, me: &PublicKey) -> bool {
        match self.live(account) {
            Some(Mark {
                role: Role::Taker, ..
            }) => node != me,
            Some(Mark {
                role: Role::Released,
                ..
            }) => node == me,
            None => false,
        }
    }

    /// The server this device takes `account` back from, while it does.
    pub(crate) fn taking_from(&self, account: &str) -> Option<PublicKey> {
        self.live(account)
            .filter(|m| m.role == Role::Taker)
            .map(|m| m.server)
    }
}

fn lock(core: &Core) -> std::sync::MutexGuard<'_, Withdrawals> {
    core.withdrawals.lock().unwrap_or_else(|e| e.into_inner())
}

/// A device's signed request to the group's server to give an account up (`release`) or to lead
/// it again after a withdrawal that did not finish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Request {
    v: u8,
    pub group: String,
    pub server: PublicKey,
    pub device: PublicKey,
    pub account: String,
    pub release: bool,
    pub at_ms: i64,
    signature: Signature,
}

#[derive(Serialize)]
struct RequestSigned<'a> {
    v: u8,
    group: &'a str,
    server: &'a PublicKey,
    device: &'a PublicKey,
    account: &'a str,
    release: bool,
    at_ms: i64,
}

impl Request {
    fn message(&self) -> Vec<u8> {
        rowboat_group::wire::encode(&RequestSigned {
            v: self.v,
            group: &self.group,
            server: &self.server,
            device: &self.device,
            account: &self.account,
            release: self.release,
            at_ms: self.at_ms,
        })
    }

    pub(crate) fn sign(
        device: &Identity,
        group: &str,
        server: PublicKey,
        account: &str,
        release: bool,
        at_ms: i64,
    ) -> Vec<u8> {
        let mut r = Self {
            v: WITHDRAW_VERSION,
            group: group.to_owned(),
            server,
            device: device.public(),
            account: account.to_owned(),
            release,
            at_ms,
            signature: device.sign(WITHDRAW_CONTEXT, b""),
        };
        r.signature = device.sign(WITHDRAW_CONTEXT, &r.message());
        rowboat_group::wire::encode(&r)
    }

    /// Decodes and verifies a request from `sender` (the link-authenticated peer) on the server
    /// `membership` belongs to: well formed, signed by `sender` itself, for this group and this
    /// server, dated within [`WITHDRAW_SKEW_MS`] of `now_ms`, from a desktop or phone that counts
    /// and belongs to the server's member, about an account that member created and, to release
    /// it, that this server may lead.
    pub(crate) fn verify(
        bytes: &[u8],
        sender: &PublicKey,
        membership: &Membership,
        now_ms: i64,
    ) -> Option<Self> {
        if bytes.len() > MAX_WITHDRAW {
            return None;
        }
        let r: Self = rowboat_group::wire::decode(bytes).ok()?;
        let me = membership.node();
        let at = membership.now();
        let (mine, theirs, creator) = membership.with_log(|l| {
            let s = l.state();
            let mine = s.node(&me, at).map(|c| (c.class, c.member));
            let theirs = s.node(sender, at).map(|c| (c.class, c.member));
            let creator =
                account_resource(&r.account).and_then(|res| s.resource(&res).map(|x| *x.creator()));
            (mine, theirs, creator)
        });
        let (Some((NodeClass::Server, member)), Some((class, device_member)), Some(creator)) =
            (mine, theirs, creator)
        else {
            return None;
        };
        let resource = account_resource(&r.account)?;
        let ok = r.v == WITHDRAW_VERSION
            && &r.device == sender
            && r.server == me
            && r.group == membership.group().as_str()
            && (r.at_ms - now_ms).abs() <= WITHDRAW_SKEW_MS
            && matches!(class, NodeClass::Desktop | NodeClass::Phone)
            && membership.counts(sender)
            && device_member == member
            && creator == member
            && (!r.release || membership.may(&resource, &Capability::Lead))
            && r.device
                .verify(WITHDRAW_CONTEXT, &r.message(), &r.signature)
                .is_ok();
        ok.then_some(r)
    }
}

/// Runs the withdrawal request decoder over `bytes`, for the fuzz target. Never panics.
pub fn fuzz_withdraw(bytes: &[u8]) {
    let _ = rowboat_group::wire::decode::<Request>(bytes);
}

fn beats(core: &Core, n: u32) -> Duration {
    core.profile.timing().heartbeat * n
}

/// Handles one request on the server: marks or unmarks the account. Returns whether it was
/// taken.
pub(crate) fn handle(core: &Core, peer: &PublicKey, bytes: &[u8]) -> bool {
    let Ok(m) = core.group.membership() else {
        return false;
    };
    let Some(r) = Request::verify(bytes, peer, &m, core.clock.now_ms()) else {
        return false;
    };
    let mut w = lock(core);
    if r.release {
        let taken = w.mark(
            &r.account,
            Mark {
                server: m.node(),
                role: Role::Released,
                until: Instant::now() + beats(core, HOLD_BEATS),
            },
        );
        if taken {
            info!(account = %r.account, "asked to give an account back to a device");
        }
        taken
    } else {
        w.clear(&r.account);
        true
    }
}

/// Serves the withdrawal protocol on the server and drops what it lost; on every node, every
/// heartbeat until `stop`.
pub(crate) async fn run(core: Arc<Core>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(core.profile.timing().heartbeat);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut listening: Option<tokio::task::JoinHandle<()>> = None;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            r = stop.wait_for(|s| *s) => {
                drop(r);
                break;
            }
        }
        if core.group.certified_class() != NodeClass::Server {
            continue;
        }
        drop_lost(&core).await;
        if listening.as_ref().is_some_and(|t| !t.is_finished()) {
            continue;
        }
        let Some(link) = core.group.link().await else {
            continue;
        };
        let protocol = Protocol::new(WITHDRAW_PROTOCOL).expect("constant");
        let Ok(mut incoming) = link.listen(&protocol).await else {
            continue;
        };
        let weak = Arc::downgrade(&core);
        listening = Some(tokio::spawn(async move {
            use futures::StreamExt;
            while let Some(inc) = incoming.next().await {
                let Some(core) = weak.upgrade() else {
                    break;
                };
                let mut stream = inc.stream;
                let limit = Duration::from_secs(5);
                let Ok(bytes) =
                    rowboat_group::wire::read_frame(&mut *stream, MAX_WITHDRAW, limit).await
                else {
                    continue;
                };
                let taken = handle(&core, &inc.peer, &bytes);
                let _ =
                    rowboat_group::wire::write_frame(&mut *stream, &[u8::from(taken)], limit).await;
            }
        }));
    }
    if let Some(t) = listening {
        t.abort();
    }
}

/// On a server: every account it keeps that the group log no longer lets it read is dropped
/// here (its journal, derived mail, cached blobs, credentials and staged offer).
pub(crate) async fn drop_lost(core: &Arc<Core>) {
    let Ok(m) = core.group.membership() else {
        return;
    };
    if m.class_of(&m.node()) != Some(NodeClass::Server) {
        return;
    }
    for meta in crate::api::all_metas(core).await.unwrap_or_default() {
        let Some(resource) = account_resource(meta.account.as_str()) else {
            continue;
        };
        let exists = m.with_log(|l| l.state().resource(&resource).is_some());
        let removing = core
            .removing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(meta.account.as_str());
        if !exists || removing || m.may(&resource, &Capability::Read) {
            continue;
        }
        lock(core).clear(meta.account.as_str());
        if let (Some(r), Ok(id)) = (
            core.replication.get(),
            skein_core::AccountId::new(meta.account.as_str()),
        ) {
            r.drop_replica(&id).await;
        }
        info!(account = %meta.account, "the account was taken back; dropping it here");
        crate::run::spawn_removal(core.clone(), meta.account.clone());
    }
}

/// Whether this node's lease hooks must refuse `account` without a newer offer: it takes the
/// account back from a server that wrote the journal last.
pub(crate) async fn needs_offer(core: &Core, account: &skein_core::AccountId) -> bool {
    let Some(server) = lock(core).taking_from(account.as_str()) else {
        return false;
    };
    let Ok(head) = core.local.log.signed_head(&core.tenant, account).await else {
        return false;
    };
    head.attestation
        .as_deref()
        .and_then(|a| rowboat_sync::attestation_signer(&head.head, a).ok())
        .is_some_and(|s| s == server)
}

async fn ask(core: &Core, server: PublicKey, account: &str, release: bool) -> bool {
    let (Ok(m), Some(link)) = (core.group.membership(), core.group.link().await) else {
        return false;
    };
    let request = Request::sign(
        &m.keys().identity,
        m.group().as_str(),
        server,
        account,
        release,
        core.clock.now_ms(),
    );
    let protocol = Protocol::new(WITHDRAW_PROTOCOL).expect("constant");
    let limit = Duration::from_secs(5);
    let Ok(Ok(mut s)) = tokio::time::timeout(limit, link.open(&server, &protocol)).await else {
        return false;
    };
    rowboat_group::wire::write_frame(&mut *s, &request, limit)
        .await
        .is_ok()
        && rowboat_group::wire::read_frame(&mut *s, 16, limit)
            .await
            .is_ok_and(|r| r.as_slice() == [1])
}

async fn holder(core: &Core, account: &skein_core::AccountId) -> Option<PublicKey> {
    let group = skein_core::coordination::group(&core.tenant);
    let key = skein_core::coordination::lease_key(account);
    let arbiter: &dyn Leases = &*core.arbiter;
    let lease = tokio::time::timeout(Duration::from_secs(3), arbiter.holder(&group, &key))
        .await
        .ok()?
        .ok()??;
    PublicKey::from_node_id(&lease.node).ok()
}

/// Whether a device other than `server` that may lead `account` holds its lease, this node with
/// its engine acting on it.
async fn with_a_device(
    core: &Core,
    m: &Membership,
    server: &PublicKey,
    account: &skein_core::AccountId,
) -> bool {
    let Some(resource) = account_resource(account.as_str()) else {
        return false;
    };
    match holder(core, account).await {
        Some(h) if &h == server => false,
        Some(h) if h == m.node() => core.leads(account.as_str()),
        Some(h) => m.counts(&h) && m.node_may(&h, &resource, &Capability::Lead),
        None => false,
    }
}

/// [`rowboat_api::NodeApi::withdraw_from_server`].
pub(crate) async fn withdraw(
    core: &Arc<Core>,
    server: &str,
    accounts: &[AccountId],
) -> Result<Withdrawn, NodeError> {
    let m = core.group.membership()?;
    if !m.can_certify() {
        return Err(NodeError::Forbidden);
    }
    let key = crate::group::node_key(server).ok_or(NodeError::NotFound)?;
    let member = m.member_key().map_err(crate::group::err)?.public();
    let is_my_server = m.with_log(|log| {
        log.state()
            .node(&key, m.now())
            .is_some_and(|c| c.class == NodeClass::Server && c.member == member)
    });
    if !is_my_server {
        return Err(NodeError::NotFound);
    }
    let chosen: Vec<_> = crate::group::chosen_grants(&m, accounts)?
        .into_iter()
        .filter(|r| r.as_str() != "storage")
        .filter(|r| m.node_may(&key, r, &Capability::Read))
        .collect();
    if chosen.is_empty() {
        return Ok(Withdrawn {
            secrets_rotation_required: Vec::new(),
        });
    }
    let ids: Vec<skein_core::AccountId> = chosen
        .iter()
        .filter_map(|r| r.as_str().strip_prefix("acct-"))
        .filter_map(|a| skein_core::AccountId::new(a).ok())
        .collect();
    let mut moving = Vec::new();
    for id in &ids {
        if !with_a_device(core, &m, &key, id).await {
            moving.push(id.clone());
        }
    }
    if !moving.is_empty() {
        let runs = core.can_run.load(std::sync::atomic::Ordering::SeqCst)
            && matches!(
                m.class_of(&m.node()),
                Some(NodeClass::Desktop | NodeClass::Phone)
            );
        if !runs {
            return Err(NodeError::Busy);
        }
        if let Err(e) = take(core, &m, key, &moving).await {
            for id in &moving {
                lock(core).clear(id.as_str());
            }
            return Err(e);
        }
    }
    let r = m.withdraw_server(&key, &chosen).await;
    for id in &moving {
        lock(core).clear(id.as_str());
    }
    let r = r.map_err(|e| match e {
        rowboat_group::MembershipError::NotAuthorized => NodeError::NotFound,
        e => crate::group::err(e),
    })?;
    info!(
        accounts = ids.len(),
        rotated = r.rotated.len(),
        "accounts taken back from a server"
    );
    for id in &ids {
        if core.leads(id.as_str()) {
            crate::handover::offer(core, id).await;
        }
    }
    core.group.raise(GroupEvent::NodesChanged);
    core.group.raise(GroupEvent::LeadersChanged);
    let group = core.group.clone();
    core.background.spawn(async move {
        group.sync_now().await;
    });
    Ok(Withdrawn {
        secrets_rotation_required: r
            .secrets_rotation_required
            .iter()
            .filter_map(|res| res.as_str().strip_prefix("acct-"))
            .filter_map(|a| AccountId::new(a).ok())
            .collect(),
    })
}

async fn take(
    core: &Arc<Core>,
    m: &Membership,
    server: PublicKey,
    accounts: &[skein_core::AccountId],
) -> Result<(), NodeError> {
    let wait = beats(core, WAIT_BEATS);
    for id in accounts {
        let marked = lock(core).mark(
            id.as_str(),
            Mark {
                server,
                role: Role::Taker,
                until: Instant::now() + wait * 2,
            },
        );
        if !marked {
            return Err(NodeError::Busy);
        }
    }
    let mut asked = Vec::new();
    let mut ok = true;
    for id in accounts {
        if ask(core, server, id.as_str(), true).await {
            asked.push(id.clone());
        } else {
            ok = false;
            break;
        }
    }
    if ok {
        let deadline = Instant::now() + wait;
        let step = (core.profile.timing().heartbeat / 4).max(Duration::from_millis(25));
        let mut left: Vec<_> = accounts.to_vec();
        while !left.is_empty() && Instant::now() < deadline {
            let mut still = Vec::new();
            for id in left {
                if !with_a_device(core, m, &server, &id).await {
                    still.push(id);
                }
            }
            left = still;
            if !left.is_empty() {
                tokio::time::sleep(step).await;
            }
        }
        ok = left.is_empty();
    }
    if ok {
        return Ok(());
    }
    warn!("the accounts could not be taken back from the server in time");
    for id in &asked {
        let _ = ask(core, server, id.as_str(), false).await;
    }
    Err(NodeError::Busy)
}

#[cfg(test)]
mod tests;
