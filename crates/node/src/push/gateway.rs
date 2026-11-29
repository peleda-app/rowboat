//! The push gateway (PUSH.md "Push gateway"): the device side that enrolls with the gateway and
//! publishes a capability in its push registration, and the node side that hands a delivery to
//! `rowboat-push-send-gateway` with the capability and sender key the group's records hold.

use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use baton_identity::PublicKey;
use ed25519_dalek::SigningKey;
use rowboat_api::NodeError;
use rowboat_group::Membership;
use rowboat_group::records::{RecordKey, RecordSet};
use rowboat_push::{GatewayGrant, MAX_GATEWAY_SENDERS, Registration, SealedSender};
use rowboat_push_gateway::{
    CAPABILITY_VERSION, Capability, Confirm, MAX_RECEIPT_AGE_MS, Platform as GatewayPlatform,
    REGISTER_VERSION, REVOKE_VERSION, Receipt, Register, Revoke, SKEW_MS, Target, capability_id,
    decode_challenge, open_capability,
};
use rowboat_push_send::PushSender;
use rowboat_push_send_gateway::{
    CapabilityProblem, Credentials, GatewayClient, GatewayConfig, GatewayCredential, GatewaySender,
    GatewaySetupError, Pace,
};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::boot::Core;

/// How long a capability the device signs is valid: 30 days, re-signed at half-life.
pub const CAPABILITY_LIFETIME_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// How old a receipt may get before the device registers with the gateway again: one year.
pub const RENEW_RECEIPT_MS: i64 = 365 * 24 * 60 * 60 * 1000;
const RETRY_MS: i64 = 60_000;
/// How often the device posts a live revoke again, so a gateway that restarted learns it back.
pub const REPOST_MS: i64 = 60 * 60 * 1000;
const SENDER_AAD: &str = "rowboat push gateway sender v1";
const GROUP_KEY: &str = "rowboat push gateway group v1";

type CoreCell = Arc<OnceLock<Weak<Core>>>;

/// The node's gateway: the client for the device side, the sender for the node side.
pub(crate) struct Gateway {
    pub(crate) client: GatewayClient,
    pub(crate) sender: Arc<dyn PushSender>,
    core: CoreCell,
    maintaining: tokio::sync::Mutex<()>,
    retry: Mutex<Retry>,
}

#[derive(Default)]
struct Retry {
    revoke_after: i64,
    register_after: i64,
    dropped_revoke: Option<i64>,
}

struct NodePace(CoreCell);

#[async_trait]
impl Pace for NodePace {
    fn now_ms(&self) -> i64 {
        self.0
            .get()
            .and_then(Weak::upgrade)
            .map(|c| c.clock.now_ms())
            .unwrap_or(0)
    }

    async fn sleep(&self, d: Duration) {
        tokio::time::sleep(d).await;
    }
}

struct NodeCredentials(CoreCell);

#[async_trait]
impl Credentials for NodeCredentials {
    async fn credential(&self, device: &[u8; 32]) -> Option<GatewayCredential> {
        credential(&*self.0.get()?.upgrade()?, device)
    }

    async fn problem(&self, _device: &[u8; 32], problem: CapabilityProblem) {
        debug!(?problem, "a device's gateway capability was refused");
        if let Some(core) = self.0.get().and_then(Weak::upgrade) {
            core.notifier.mark_dirty();
        }
    }
}

/// The newest capability of `device` the records hold for this node's gateway, with the sender
/// key opened by this node.
pub(crate) fn credential(core: &Core, device: &[u8; 32]) -> Option<GatewayCredential> {
    let gateway = core.notifier.gateway.as_ref()?;
    let m = core.group.membership().ok()?;
    let key = PublicKey::from_bytes(device).ok()?;
    let reg = core.notifier.registration(&m, &key)?;
    let grant = reg.gateway.as_ref()?;
    if grant.audience != gateway.client.config().audience {
        return None;
    }
    let me = m.node().to_bytes();
    let sealed = grant.sender_for(&me)?;
    let plain = baton_keys::open_box(
        &m.keys().kem,
        &sender_aad(&m, device, &me, &grant.capability),
        &baton_keys::SealedBox {
            enc: sealed.enc.clone(),
            ct: sealed.ct.clone(),
        },
    )
    .ok()?;
    let secret: [u8; 32] = plain.as_slice().try_into().ok()?;
    Some(GatewayCredential {
        capability: grant.capability.clone(),
        sender: SigningKey::from_bytes(&secret),
    })
}

impl Gateway {
    pub(crate) fn new(config: GatewayConfig) -> Result<Self, GatewaySetupError> {
        let core: CoreCell = Arc::default();
        let sender = GatewaySender::with_pace(
            config.clone(),
            Arc::new(NodeCredentials(core.clone())),
            Arc::new(NodePace(core.clone())),
        )?;
        Ok(Self {
            client: GatewayClient::new(config)?,
            sender: Arc::new(sender),
            core,
            maintaining: tokio::sync::Mutex::new(()),
            retry: Mutex::new(Retry::default()),
        })
    }

    pub(crate) fn bind(&self, core: &Arc<Core>) {
        let _ = self.core.set(Arc::downgrade(core));
    }

    fn retry(&self) -> std::sync::MutexGuard<'_, Retry> {
        self.retry.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn sender_aad(m: &Membership, device: &[u8; 32], node: &[u8; 32], capability: &[u8]) -> Vec<u8> {
    postcard::to_stdvec(&(
        SENDER_AAD,
        m.group().as_str(),
        m.genesis_hash(),
        device,
        node,
        capability_id(capability),
    ))
    .expect("encodes")
}

/// The group's pseudonymous id at the gateway: the capability's `group`, the key of the
/// gateway's per-group rate limit. Equal on every node, never the group id itself.
pub(crate) fn group_id(m: &Membership) -> [u8; 32] {
    *blake3::Hasher::new_derive_key(GROUP_KEY)
        .update(m.group().as_str().as_bytes())
        .update(&m.genesis_hash())
        .finalize()
        .as_bytes()
}

fn target_of(reg: &Registration) -> Option<Target> {
    Some(Target {
        platform: GatewayPlatform::from_rowboat(reg.platform)?,
        token: reg.token.clone(),
        topic: reg.topic.clone(),
    })
}

fn gateway_error(e: rowboat_push_send_gateway::GatewayError) -> NodeError {
    use rowboat_push_send_gateway::GatewayError as G;
    match e {
        G::RateLimited { retry_after_ms } => NodeError::Throttled {
            retry_after_secs: Some(retry_after_ms.div_ceil(1000)),
        },
        G::Unavailable { .. } => NodeError::PeerUnreachable,
        G::Refused { .. } | G::Malformed => NodeError::ServerRefused,
    }
}

/// Asks the gateway for a challenge to this device's push target (`register_push` and the
/// yearly renewal). Nothing when the node has no gateway or the registration is link only.
pub(crate) async fn enroll(core: &Core, reg: &Registration) -> Result<(), NodeError> {
    let Some(g) = core.notifier.gateway.as_ref() else {
        return Ok(());
    };
    let Some(target) = target_of(reg) else {
        return Ok(());
    };
    let m = core.group.membership()?;
    let signed = Register {
        v: REGISTER_VERSION,
        audience: g.client.config().audience.clone(),
        device: m.node().to_bytes(),
        target,
        at_ms: core.clock.now_ms(),
    }
    .sign(&m.keys().identity);
    g.client.register(&signed).await.map_err(gateway_error)
}

/// `push_gateway_challenge`: confirms the challenge with the gateway and publishes a fresh
/// capability in this device's registration.
pub(crate) async fn challenge(core: &Core, payload: &[u8]) -> Result<(), NodeError> {
    let g = core
        .notifier
        .gateway
        .as_ref()
        .ok_or(NodeError::Unsupported)?;
    let ch = decode_challenge(payload).map_err(|_| NodeError::InvalidInput)?;
    super::ensure_loaded(core).await;
    let m = core.group.membership()?;
    let reg = core
        .notifier
        .registration(&m, &m.node())
        .ok_or(NodeError::NotFound)?;
    let target = target_of(&reg).ok_or(NodeError::InvalidInput)?;
    let signed = Confirm {
        v: REGISTER_VERSION,
        audience: g.client.config().audience.clone(),
        device: m.node().to_bytes(),
        target,
        issued_ms: ch.issued_ms,
        code: ch.code,
    }
    .sign(&m.keys().identity);
    let receipt = g.client.confirm(&signed).await.map_err(gateway_error)?;
    let now = core.clock.now_ms();
    let held = reg.gateway.as_ref().and_then(|x| x.revoke_before_ms);
    let dropped = g.retry().dropped_revoke;
    let revoke_before = held.max(dropped).filter(|b| revoke_live(*b, now));
    publish(core, &m, reg, receipt, revoke_before, now).await?;
    if dropped.is_some() {
        g.retry().dropped_revoke = None;
    }
    info!("enrolled this device with the push gateway");
    Ok(())
}

async fn publish(
    core: &Core,
    m: &Membership,
    reg: Registration,
    receipt: Receipt,
    revoke_before: Option<i64>,
    now: i64,
) -> Result<GatewayGrant, NodeError> {
    let g = core
        .notifier
        .gateway
        .as_ref()
        .ok_or(NodeError::Unsupported)?;
    let target = target_of(&reg).ok_or(NodeError::InvalidInput)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut secret[..]).map_err(|_| NodeError::Internal)?;
    let sender = SigningKey::from_bytes(&secret);
    let device = m.node().to_bytes();
    let capability = Capability {
        v: CAPABILITY_VERSION,
        audience: g.client.config().audience.clone(),
        group: group_id(m),
        device,
        sender: sender.verifying_key().to_bytes(),
        target,
        receipt,
        not_before_ms: now,
        expires_ms: now.saturating_add(CAPABILITY_LIFETIME_MS),
    }
    .sign(&m.keys().identity);
    let mut peers: Vec<PublicKey> = m.counting_peers();
    peers.sort_by_key(|p| p.to_bytes());
    if peers.len() > MAX_GATEWAY_SENDERS {
        warn!(
            nodes = peers.len(),
            "more nodes than a gateway grant holds; the first by key get the sender key"
        );
        peers.truncate(MAX_GATEWAY_SENDERS);
    }
    let mut senders = Vec::with_capacity(peers.len());
    for peer in peers {
        let node = peer.to_bytes();
        let Some(kem) = m.with_log(|l| l.state().node(&peer, m.now()).map(|c| c.kem.clone()))
        else {
            continue;
        };
        let sealed = baton_keys::seal_box(
            &kem,
            &sender_aad(m, &device, &node, &capability),
            &secret[..],
        )
        .map_err(|_| NodeError::Internal)?;
        senders.push(SealedSender {
            node,
            enc: sealed.enc,
            ct: sealed.ct,
        });
    }
    let grant = GatewayGrant {
        audience: g.client.config().audience.clone(),
        url: g.client.config().url.clone(),
        capability,
        senders,
        revoke_before_ms: revoke_before,
    };
    let updated = reg
        .clone()
        .with_gateway(Some(grant.clone()))
        .map_err(|_| NodeError::InvalidInput)?;
    let key = RecordKey::PushRegistration(m.node());
    let pick = move |set: &RecordSet, m: &Membership| {
        let key = RecordKey::PushRegistration(m.node());
        let held = set.get(&key, m)?;
        let current = Registration::decode(held.body.as_deref()?).ok()?;
        (current == reg).then(|| set.next_version(&key))
    };
    super::write_at(core, key, Some(updated.encode()), pick).await?;
    Ok(grant)
}

fn revoke_live(before: i64, now: i64) -> bool {
    now < before
        .saturating_add(CAPABILITY_LIFETIME_MS)
        .saturating_add(SKEW_MS)
}

async fn post_revoke(core: &Core, m: &Membership, grant: &GatewayGrant) -> bool {
    let (Some(g), Some(before)) = (core.notifier.gateway.as_ref(), grant.revoke_before_ms) else {
        return true;
    };
    let Ok(cap) = open_capability(&grant.capability) else {
        return true;
    };
    let now = core.clock.now_ms();
    if !revoke_live(before, now) {
        return true;
    }
    let signed = Revoke {
        v: REVOKE_VERSION,
        audience: g.client.config().audience.clone(),
        group: cap.group,
        device: m.node().to_bytes(),
        target: cap.target,
        receipt: cap.receipt,
        before_ms: before,
        at_ms: now,
    }
    .sign(&m.keys().identity);
    match g.client.revoke(&signed).await {
        Ok(()) => true,
        Err(e) => {
            debug!(error = %e, "the gateway did not take the revoke yet");
            false
        }
    }
}

/// The device's upkeep, every tick of the push task: a new capability and sender key when a
/// node joined or left the group (with a revoke at the gateway when one left) or at the
/// capability's half-life, the revoke the record carries posted again every [`REPOST_MS`] until
/// the capabilities it covers expired (the gateway forgets revocations on restart, and so does
/// this schedule, which then posts at once), a new registration with the gateway before the
/// receipt gets a year old or when the node was switched to another gateway. A record changed
/// meanwhile (unregistered, a new token, a concurrent challenge) is never overwritten.
pub(crate) async fn maintain(core: &Core) {
    let Some(g) = core.notifier.gateway.as_ref() else {
        return;
    };
    let Ok(_guard) = g.maintaining.try_lock() else {
        return;
    };
    let Ok(m) = core.group.membership() else {
        return;
    };
    let Some(reg) = core.notifier.registration(&m, &m.node()) else {
        return;
    };
    let Some(grant) = reg.gateway.clone() else {
        return;
    };
    let now = core.clock.now_ms();
    let Ok(cap) = open_capability(&grant.capability) else {
        return;
    };
    let switched = grant.audience != g.client.config().audience;
    let old = now.saturating_sub(cap.receipt.issued_ms) >= RENEW_RECEIPT_MS.min(MAX_RECEIPT_AGE_MS);
    if (switched || old) && now >= g.retry().register_after {
        g.retry().register_after = now.saturating_add(RETRY_MS * 60);
        if let Err(e) = enroll(core, &reg).await {
            debug!(error = %e, switched, "the gateway registration failed");
        }
    }
    if switched {
        return;
    }
    let mut peers: Vec<[u8; 32]> = m.counting_peers().iter().map(|p| p.to_bytes()).collect();
    peers.sort();
    peers.truncate(MAX_GATEWAY_SENDERS);
    let held: Vec<[u8; 32]> = grant.senders.iter().map(|s| s.node).collect();
    let left = held.iter().any(|n| !peers.contains(n));
    let joined = peers.iter().any(|n| !held.contains(n));
    let half = cap
        .not_before_ms
        .saturating_add(cap.expires_ms.saturating_sub(cap.not_before_ms) / 2);
    let current = if left || joined || now >= half {
        let revoke_before = if left {
            Some(now)
        } else {
            grant.revoke_before_ms.filter(|b| revoke_live(*b, now))
        };
        match publish(core, &m, reg, cap.receipt, revoke_before, now).await {
            Ok(fresh) => {
                info!(left, joined, "re-signed this device's gateway capability");
                g.retry().revoke_after = 0;
                fresh
            }
            Err(e) => {
                debug!(error = %e, "the gateway capability could not be re-signed");
                return;
            }
        }
    } else {
        grant
    };
    let live = current
        .revoke_before_ms
        .is_some_and(|b| revoke_live(b, now));
    if live && now >= g.retry().revoke_after {
        let done = post_revoke(core, &m, &current).await;
        g.retry().revoke_after = now.saturating_add(if done { REPOST_MS } else { RETRY_MS });
    }
}

/// The grant a renewed registration keeps: the previous one, when it was for the same target
/// and the gateway this node is configured with. A dropped grant's live revoke is remembered
/// for the next enrollment's grant.
pub(crate) fn carried(
    core: &Core,
    previous: Option<&Registration>,
    next: &Registration,
) -> Option<GatewayGrant> {
    let g = core.notifier.gateway.as_ref();
    let grant = previous?.gateway.as_ref()?;
    let kept = keeps(
        previous,
        next,
        g.map(|g| g.client.config().audience.as_str()),
    );
    if !kept && let (Some(g), Some(b)) = (g, grant.revoke_before_ms) {
        let mut r = g.retry();
        if revoke_live(b, core.clock.now_ms()) {
            r.dropped_revoke = r.dropped_revoke.max(Some(b));
        }
    }
    kept.then(|| grant.clone())
}

fn keeps(previous: Option<&Registration>, next: &Registration, audience: Option<&str>) -> bool {
    let (Some(prev), Some(audience)) = (previous, audience) else {
        return false;
    };
    prev.gateway
        .as_ref()
        .is_some_and(|g| g.audience == audience)
        && prev.platform == next.platform
        && prev.token == next.token
        && prev.topic == next.topic
}
