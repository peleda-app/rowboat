//! Blind sync for the group (docs/BLIND.md): the node's configured instance, its certificate in
//! the group's log, enrollment, the instance's copy of the log, and the status the app shows.
//! The sealed records, the outbox and the short codes are `rowboat-blind-client`'s.

use std::sync::Arc;

use baton_core::Timestamp;
use baton_group::{GroupLog, Op};
use baton_identity::PublicKey;
use baton_lease::NodeClass;
use baton_mailbox::Mailbox;
use rowboat_api::{BlindState, BlindSyncStatus, NodeError};
use rowboat_blind::BlindError;
use rowboat_blind::wire::Usage;
use rowboat_blind_client::enroll::{CaughtUp, catch_up, certificate};
use rowboat_blind_client::{BlindClient, ClientError, Clock, Random, Transport};

use crate::boot::Core;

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
}

impl Blind {
    pub fn new(config: Option<BlindSync>) -> Self {
        Self {
            config,
            client: tokio::sync::Mutex::new(None),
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

fn certified_blind(log: &GroupLog, node: &PublicKey, now: Timestamp) -> bool {
    log.state()
        .node(node, now)
        .is_some_and(|c| c.class == NodeClass::Blind)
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
    if !m.with_log(|l| certified_blind(l, &instance, now)) {
        let state = if m.with_log(|l| l.state().is_revoked(&instance)) {
            BlindState::Gone
        } else {
            BlindState::Off
        };
        return Ok(state_only(&config.realm, state));
    }
    let usage = match c.usage().await {
        Ok(u) if u.head_seq < m.log().head_seq() => {
            refresh(core).await?;
            c.usage().await
        }
        other => other,
    };
    Ok(match usage {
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
/// changed). Does nothing without an instance or while the log does not certify it.
pub(crate) async fn refresh(core: &Core) -> Result<(), NodeError> {
    let Some(config) = core.blind.config.clone() else {
        return Ok(());
    };
    let c = client(core, &config).await?;
    let m = core.group.membership()?;
    let now = Timestamp(core.clock.now_ms());
    if !m.with_log(|l| certified_blind(l, &c.info().node, now)) {
        return Ok(());
    }
    match catch_up(&c, &m.log(), None).await {
        Ok(CaughtUp::Appended { .. } | CaughtUp::Behind(_)) => Ok(()),
        Ok(CaughtUp::Enrolled(_)) => Ok(()),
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
    if m.with_log(|l| l.state().is_revoked(&instance)) {
        return Err(NodeError::Forbidden);
    }
    if !m.with_log(|l| certified_blind(l, &instance, now)) {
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
    let caught = catch_up(&c, &m.log(), ticket.map(<[u8]>::to_vec))
        .await
        .map_err(error)?;
    if let (Some(t), CaughtUp::Appended { .. } | CaughtUp::Behind(_), true) =
        (ticket, caught, c.info().tickets)
    {
        c.renew(t.to_vec()).await.map_err(error)?;
    }
    status(core).await
}

/// Turns blind sync off: revokes the instance and tells it.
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
    match catch_up(&c, &m.log(), None).await {
        Ok(_) | Err(ClientError::Refused(BlindError::Gone | BlindError::UnknownTenant)) => {}
        Err(e) => return Err(error(e)),
    }
    Ok(state_only(&config.realm, BlindState::Gone))
}
