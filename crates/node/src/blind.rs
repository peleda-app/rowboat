//! Blind sync for the group (docs/BLIND.md): the node's configured instance, its certificate in
//! the group's log, enrollment, the instance's copy of the log, and the status the app shows.
//! The sealed records, the outbox and the short codes are `rowboat-blind-client`'s.

use std::sync::Arc;

use baton_core::Timestamp;
use baton_group::{GroupLog, NodeCert, Op};
use baton_identity::PublicKey;
use baton_lease::NodeClass;
use baton_mailbox::Mailbox;
use rowboat_api::{BlindState, BlindSyncStatus, NodeError};
use rowboat_blind::BlindError;
use rowboat_blind::wire::Usage;
use rowboat_blind_client::enroll::{CaughtUp, catch_up, certificate};
use rowboat_blind_client::{BlindClient, ClientError, Clock, Random, Transport};

use crate::boot::Core;

pub mod flows;

pub use flows::BlindTiming;

/// How long a blind node certificate the node appends is valid.
pub const BLIND_CERT_MS: i64 = 365 * 24 * 60 * 60 * 1000;

/// The blind sync instance the node uses for its group.
#[derive(Clone)]
pub struct BlindSync {
    /// How requests reach the instance (HTTP in the app, in process in tests).
    pub transport: Arc<dyn Transport>,
    /// The drop service beside the instance, for the outbox and reply boxes.
    pub mailbox: Arc<dyn Mailbox>,
    /// The instance's realm, as the app was told it (Peleda's, or the person's own).
    pub realm: String,
}

impl std::fmt::Debug for BlindSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindSync")
            .field("realm", &self.realm)
            .finish_non_exhaustive()
    }
}

/// The node's blind sync side.
#[derive(Default)]
pub(crate) struct Blind {
    pub config: Option<BlindSync>,
    client: tokio::sync::Mutex<Option<Arc<BlindClient>>>,
    pub flows: flows::Flows,
}

impl Blind {
    pub fn new(config: Option<BlindSync>, timing: BlindTiming) -> Self {
        Self {
            config,
            client: tokio::sync::Mutex::new(None),
            flows: flows::Flows::new(timing),
        }
    }
}

fn clock(core: &Core) -> Clock {
    let c = core.clock.clone();
    Arc::new(move || Timestamp(c.now_ms()))
}

fn os_random() -> Random {
    Arc::new(|buf: &mut [u8]| {
        getrandom::fill(buf).expect("the operating system's random source");
    })
}

fn error(e: ClientError) -> NodeError {
    match e {
        ClientError::Unreachable | ClientError::Mailbox | ClientError::TimedOut => {
            NodeError::PeerUnreachable
        }
        ClientError::Refused(BlindError::Quota | BlindError::RateLimited) => NodeError::QuotaFull,
        ClientError::Refused(BlindError::Busy | BlindError::Unavailable) => NodeError::Busy,
        _ => NodeError::Forbidden,
    }
}

/// How long before its expiry a device of the certifying member renews the instance's
/// certificate.
pub const BLIND_RENEW_MS: i64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Standing {
    Never,
    Counts(NodeCert),
    Expired(NodeCert),
    MemberGone,
    Revoked,
}

fn latest_cert(log: &GroupLog, node: &PublicKey) -> Option<NodeCert> {
    log.entries()
        .iter()
        .filter_map(|e| match e.op() {
            Op::CertifyNode { cert } | Op::RenewNode { cert }
                if cert.node == *node && cert.class == NodeClass::Blind =>
            {
                Some(cert.clone())
            }
            _ => None,
        })
        .next_back()
}

fn standing(log: &GroupLog, node: &PublicKey, now: Timestamp) -> Standing {
    let state = log.state();
    if state.is_revoked(node) {
        return Standing::Revoked;
    }
    if let Some(c) = state
        .node(node, now)
        .filter(|c| c.class == NodeClass::Blind)
    {
        return Standing::Counts(c.clone());
    }
    match latest_cert(log, node) {
        None => Standing::Never,
        Some(c) if state.role(&c.member).is_none() => Standing::MemberGone,
        Some(c) => Standing::Expired(c),
    }
}

async fn client(core: &Core, config: &BlindSync) -> Result<Arc<BlindClient>, NodeError> {
    let mut held = core.blind.client.lock().await;
    if let Some(c) = held.as_ref() {
        return Ok(c.clone());
    }
    let m = core.group.membership()?;
    let id = baton_identity::Identity::from_secret_bytes(&m.keys().identity.secret_bytes());
    let c = Arc::new(
        BlindClient::connect(
            config.transport.clone(),
            &config.realm,
            None,
            id,
            m.genesis_hash(),
            clock(core),
            os_random(),
        )
        .await
        .map_err(error)?,
    );
    let node = c.info().node;
    let known: Vec<PublicKey> = m.with_log(blind_nodes);
    if !known.is_empty() && !known.contains(&node) {
        return Err(NodeError::Forbidden);
    }
    *held = Some(c.clone());
    Ok(c)
}

/// Every node the log ever certified as blind: once the group has one, an instance behind the
/// configured address with another key is refused.
fn blind_nodes(log: &GroupLog) -> Vec<PublicKey> {
    let mut out: Vec<PublicKey> = log
        .entries()
        .iter()
        .filter_map(|e| match e.op() {
            Op::CertifyNode { cert } if cert.class == NodeClass::Blind => Some(cert.node),
            _ => None,
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn status_of(realm: &str, usage: Usage) -> BlindSyncStatus {
    BlindSyncStatus {
        state: if usage.lapsed_at.is_some() {
            BlindState::Lapsed
        } else {
            BlindState::Active
        },
        realm: Some(realm.to_owned()),
        bytes: usage.bytes,
        max_bytes: usage.max_bytes,
        items: usage.items,
        max_items: usage.max_items,
        boxes: usage.boxes,
        ticket_expires_at: usage.ticket_expires_at.map(|t| t.0),
        lapsed_at: usage.lapsed_at.map(|t| t.0),
    }
}

fn state_only(realm: &str, state: BlindState) -> BlindSyncStatus {
    BlindSyncStatus {
        state,
        ..BlindSyncStatus::off(Some(realm.to_owned()))
    }
}

fn confirmed_gone(e: &ClientError) -> bool {
    matches!(
        e,
        ClientError::Refused(BlindError::Gone | BlindError::UnknownTenant)
    )
}

/// Sends a revoked instance the log until it answers that the group is gone.
async fn tell_revoked(c: &BlindClient, log: &GroupLog) -> Result<(), ClientError> {
    match c.usage().await {
        Ok(_) => {}
        Err(e) if confirmed_gone(&e) => return Ok(()),
        Err(e) => return Err(e),
    }
    match catch_up(c, log, None).await {
        Err(e) if confirmed_gone(&e) => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(ClientError::Unexpected),
    }
}

/// Appends a renewal of the instance's certificate when it ends within [`BLIND_RENEW_MS`] (or
/// ended) and this device belongs to the member who certified it. Returns whether it did.
async fn renew_if_due(
    core: &Core,
    c: &BlindClient,
    config: &BlindSync,
    now: Timestamp,
) -> Result<bool, NodeError> {
    let m = core.group.membership()?;
    let Some(member) = m.keys().member.as_ref() else {
        return Ok(false);
    };
    let cert = match m.with_log(|l| standing(l, &c.info().node, now)) {
        Standing::Counts(cert) | Standing::Expired(cert) => cert,
        _ => return Ok(false),
    };
    if cert.member != member.public() || cert.expires.0 > now.0.saturating_add(BLIND_RENEW_MS) {
        return Ok(false);
    }
    let renewed = certificate(
        &*config.transport,
        c.info(),
        member,
        Timestamp(now.0.saturating_add(BLIND_CERT_MS)),
    )
    .await
    .map_err(error)?;
    m.append(vec![Op::RenewNode { cert: renewed }])
        .await
        .map_err(|_| NodeError::Forbidden)?;
    Ok(true)
}

/// A blind sync ticket from the node's ticket source, verified for this node's key, with its
/// expiry; `None` without a source or a ticket.
async fn portal_sync_ticket(core: &Core) -> Option<(Vec<u8>, u64)> {
    let tickets = core.relay.tickets.as_ref()?;
    let key = core
        .group
        .membership()
        .ok()?
        .keys()
        .identity
        .public()
        .to_bytes();
    let bytes = tickets.source.sync_ticket(&key).await.ok()?;
    let now = u64::try_from(core.clock.now_ms()).ok()?;
    let t = rowboat_relay::accept_sync(&rowboat_edge::domain(), &tickets.signer, &key, &bytes, now)
        .ok()?;
    Some((bytes, t.expires_at))
}

/// Hands the instance a newer sync ticket from the ticket source when it needs tickets and holds
/// an older one or none; best effort.
async fn renew_sync_ticket(core: &Core, c: &BlindClient) {
    if !c.info().tickets {
        return;
    }
    let Some((bytes, expires)) = portal_sync_ticket(core).await else {
        return;
    };
    let held = match c.usage().await {
        Ok(u) => u.ticket_expires_at.map(|t| u64::try_from(t.0).unwrap_or(0)),
        Err(_) => return,
    };
    if held.is_none_or(|h| h < expires)
        && let Err(e) = c.renew(bytes).await
    {
        tracing::warn!(error = %e, "the instance refused the renewed sync ticket");
    }
}

/// The group's blind sync status.
pub(crate) async fn status(core: &Core) -> Result<BlindSyncStatus, NodeError> {
    let Some(config) = core.blind.config.clone() else {
        return Ok(BlindSyncStatus::off(None));
    };
    let c = match client(core, &config).await {
        Ok(c) => c,
        Err(NodeError::Busy) => return Err(NodeError::Busy),
        Err(_) => return Ok(state_only(&config.realm, BlindState::Unreachable)),
    };
    let m = core.group.membership()?;
    let now = Timestamp(core.clock.now_ms());
    let instance = c.info().node;
    match m.with_log(|l| standing(l, &instance, now)) {
        Standing::Never => return Ok(state_only(&config.realm, BlindState::Off)),
        Standing::Revoked => {
            let state = match tell_revoked(&c, &m.log()).await {
                Ok(()) => BlindState::Gone,
                Err(_) => BlindState::Revoking,
            };
            return Ok(state_only(&config.realm, state));
        }
        Standing::Counts(_) | Standing::Expired(_) | Standing::MemberGone => {}
    }
    let _ = renew_if_due(core, &c, &config, now).await;
    let usage = match c.usage().await {
        Ok(u) if u.head_seq < m.log().head_seq() => match refresh(core).await {
            Ok(()) => c.usage().await,
            Err(_) => Err(ClientError::Unreachable),
        },
        other => other,
    };
    let suspended = matches!(
        m.with_log(|l| standing(l, &instance, now)),
        Standing::Expired(_)
    );
    Ok(match usage {
        Ok(_) if suspended => state_only(&config.realm, BlindState::Suspended),
        Ok(u) => status_of(&config.realm, u),
        Err(ClientError::Refused(BlindError::Gone)) => state_only(&config.realm, BlindState::Gone),
        Err(ClientError::Refused(BlindError::Suspended)) => {
            state_only(&config.realm, BlindState::Suspended)
        }
        Err(ClientError::Refused(BlindError::Lapsed)) => {
            state_only(&config.realm, BlindState::Lapsed)
        }
        Err(ClientError::Refused(BlindError::UnknownTenant)) => {
            state_only(&config.realm, BlindState::Off)
        }
        Err(_) => state_only(&config.realm, BlindState::Unreachable),
    })
}

/// Brings the instance's copy of the group's log up to this node's (after members or nodes
/// changed), renews its certificate when due, and tells a revoked instance until it confirms.
/// Does nothing without an instance or one the log never certified.
pub(crate) async fn refresh(core: &Core) -> Result<(), NodeError> {
    let Some(config) = core.blind.config.clone() else {
        return Ok(());
    };
    let c = client(core, &config).await?;
    let m = core.group.membership()?;
    let now = Timestamp(core.clock.now_ms());
    match m.with_log(|l| standing(l, &c.info().node, now)) {
        Standing::Never => return Ok(()),
        Standing::Revoked => return tell_revoked(&c, &m.log()).await.map_err(error),
        Standing::Counts(_) | Standing::Expired(_) | Standing::MemberGone => {}
    }
    renew_if_due(core, &c, &config, now).await?;
    renew_sync_ticket(core, &c).await;
    match catch_up(&c, &m.log(), None).await {
        Ok(_) => Ok(()),
        Err(e) if confirmed_gone(&e) => Ok(()),
        Err(e) => Err(error(e)),
    }
}

/// Turns blind sync on.
pub(crate) async fn enable(
    core: &Core,
    ticket: Option<&[u8]>,
) -> Result<BlindSyncStatus, NodeError> {
    rowboat_api::blind::check_ticket(ticket)?;
    let config = core.blind.config.clone().ok_or(NodeError::Unavailable)?;
    let m = core.group.membership()?;
    let member = m.keys().member.as_ref().ok_or(NodeError::Forbidden)?;
    let c = client(core, &config).await?;
    let now = Timestamp(core.clock.now_ms());
    let instance = c.info().node;
    match m.with_log(|l| standing(l, &instance, now)) {
        Standing::Revoked | Standing::MemberGone => return Err(NodeError::Forbidden),
        Standing::Never => {
            let cert = certificate(
                &*config.transport,
                c.info(),
                member,
                Timestamp(now.0.saturating_add(BLIND_CERT_MS)),
            )
            .await
            .map_err(error)?;
            m.append(vec![Op::CertifyNode { cert }])
                .await
                .map_err(|_| NodeError::Forbidden)?;
        }
        Standing::Counts(_) | Standing::Expired(_) => {
            renew_if_due(core, &c, &config, now).await?;
        }
    }
    let ticket = match ticket {
        Some(t) => Some(t.to_vec()),
        None if c.info().tickets => portal_sync_ticket(core).await.map(|(t, _)| t),
        None => None,
    };
    let caught = catch_up(&c, &m.log(), ticket.clone())
        .await
        .map_err(error)?;
    if let (Some(t), CaughtUp::Appended { .. } | CaughtUp::Behind(_), true) =
        (ticket, caught, c.info().tickets)
    {
        c.renew(t).await.map_err(error)?;
    }
    status(core).await
}

/// Turns blind sync off: revokes the instance and tells it; [`BlindState::Revoking`] while it has
/// not confirmed.
pub(crate) async fn disable(core: &Core) -> Result<BlindSyncStatus, NodeError> {
    let config = core.blind.config.clone().ok_or(NodeError::Unavailable)?;
    let m = core.group.membership()?;
    m.keys().member.as_ref().ok_or(NodeError::Forbidden)?;
    let c = client(core, &config).await?;
    let instance = c.info().node;
    if !m.with_log(|l| l.state().is_revoked(&instance)) {
        if !m.with_log(|l| l.state().was_certified(&instance)) {
            return Ok(state_only(&config.realm, BlindState::Off));
        }
        m.append(vec![Op::RevokeNode { node: instance }])
            .await
            .map_err(|_| NodeError::Forbidden)?;
    }
    let state = match tell_revoked(&c, &m.log()).await {
        Ok(()) => BlindState::Gone,
        Err(
            ClientError::Unreachable
            | ClientError::Mailbox
            | ClientError::TimedOut
            | ClientError::Unexpected
            | ClientError::Refused(
                BlindError::Busy | BlindError::Unavailable | BlindError::RateLimited,
            ),
        ) => BlindState::Revoking,
        Err(e) => return Err(error(e)),
    };
    Ok(state_only(&config.realm, state))
}
