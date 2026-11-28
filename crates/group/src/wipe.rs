//! Signed wipe commands for a lost device (GROUP.md, "Lost devices"): a Baton command of class
//! [`WIPE_CLASS`] on the target's node resource (`node-{id}`), signed by a node whose member is an
//! owner or admin of the group and holds `admin` and `command(wipe)` on that resource.
//!
//! The issuer prepares the resource before the revocation ([`prepare`]): it exists, the target may
//! read it and holds the keys of its current epoch. After the revocation the issuer signs the
//! command ([`issue`]) against the log as it stood at the `RevokeNode` entry, so the target, whose
//! log a revocation notice extends exactly to that entry, has the head it names; the payload is
//! sealed under the last epoch the target holds keys of. The target accepts a wipe only through
//! [`check`]: it must be revoked in its own log, the command must pass `Command::check` against
//! that log, name its own node resource and node, and come from an owner or admin node with
//! `admin` on the resource.

use baton_command::{Command, Request};
use baton_core::ResourceId;
use baton_group::{Capability, GroupLog, Op, Principal, Recipient, Role, epochs};
use baton_identity::PublicKey;
use serde::{Deserialize, Serialize};

use crate::{Membership, MembershipError, node_resource, wire};

/// The command class of a wipe.
pub const WIPE_CLASS: &str = "wipe";
/// How long a wipe command is valid: Baton's longest, a day. The issuer signs a fresh one before
/// it lapses ([`due`]).
pub const WIPE_TTL_MS: i64 = baton_command::MAX_TTL_MS;
/// The version of [`WipePayload`].
pub const WIPE_VERSION: u8 = 1;
const MAX_PAYLOAD: usize = 128;
const MAX_RECORD: usize = baton_command::MAX_ENCODED + 64;

/// What the target erases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WipeMode {
    /// Its keys: the node key, the member key and the data keys, so its sealed data no longer
    /// opens (crypto-shredding).
    Keys,
    /// Its keys and its data directory.
    KeysAndData,
}

/// The sealed payload of a wipe command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipePayload {
    v: u8,
    node: PublicKey,
    mode: WipeMode,
}

impl WipePayload {
    /// A payload wiping `node` with `mode`.
    pub fn new(node: PublicKey, mode: WipeMode) -> Self {
        Self {
            v: WIPE_VERSION,
            node,
            mode,
        }
    }

    /// The node it wipes.
    pub fn node(&self) -> &PublicKey {
        &self.node
    }

    /// The mode.
    pub fn mode(&self) -> WipeMode {
        self.mode
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        wire::encode(self)
    }

    /// Parses the canonical encoding of the current version. Never panics.
    pub fn decode(bytes: &[u8]) -> Result<Self, WipeError> {
        if bytes.len() > MAX_PAYLOAD {
            return Err(WipeError::Malformed);
        }
        let p: Self = wire::decode(bytes).map_err(|_| WipeError::Malformed)?;
        if p.v != WIPE_VERSION {
            return Err(WipeError::Malformed);
        }
        Ok(p)
    }
}

/// The body of the group record that keeps a wipe with every node of the group, the server
/// included, so any of them can send it with a revocation notice: the mode in the clear, for the
/// issuer to sign a fresh command when this one nears its expiry, and the command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipeRecord {
    v: u8,
    /// The mode the command carries.
    pub mode: WipeMode,
    /// The encoded command.
    pub command: Vec<u8>,
}

impl WipeRecord {
    /// A record of `command` with `mode`.
    pub fn new(mode: WipeMode, command: &Command) -> Self {
        Self {
            v: WIPE_VERSION,
            mode,
            command: command.encode(),
        }
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        wire::encode(self)
    }

    /// Parses the canonical encoding; the command is only size-checked here. Never panics.
    pub fn decode(bytes: &[u8]) -> Result<Self, WipeError> {
        if bytes.len() > MAX_RECORD {
            return Err(WipeError::Malformed);
        }
        let r: Self = wire::decode(bytes).map_err(|_| WipeError::Malformed)?;
        if r.v != WIPE_VERSION || r.command.len() > baton_command::MAX_ENCODED {
            return Err(WipeError::Malformed);
        }
        Ok(r)
    }
}

/// Why a wipe was refused. Kinds only.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WipeError {
    /// It does not decode.
    #[error("malformed wipe")]
    Malformed,
    /// This node is not revoked in its own log.
    #[error("this node is not revoked")]
    NotRevoked,
    /// For another node, another resource or another class.
    #[error("a wipe for another node")]
    NotForThisNode,
    /// `Command::check` refused it (signature, group, head, expiry, capability, seal).
    #[error("the command was refused: {0}")]
    Command(baton_command::CommandError),
    /// The issuer is not a node of an owner or admin with `admin` on the node resource.
    #[error("the issuer may not wipe this node")]
    NotAuthorized,
    /// This node holds no key of the epoch the payload is sealed under.
    #[error("the payload is sealed under an epoch this node cannot open")]
    NoKeys,
}

fn resource_of(node: &PublicKey) -> Result<ResourceId, MembershipError> {
    node_resource(node.node_id().as_str()).ok_or(MembershipError::Invalid)
}

fn admin_role(role: Option<Role>) -> bool {
    matches!(role, Some(Role::Owner | Role::Admin))
}

fn recipient_of(log: &GroupLog, resource: &ResourceId, epoch: u64, node: &PublicKey) -> bool {
    log.state()
        .resource(resource)
        .and_then(|r| r.recipients(epoch))
        .is_some_and(|rec| rec.contains_key(&Recipient::Node(*node)))
}

/// Makes `target`'s node resource ready for a wipe this node may issue, before `target` is
/// revoked: the resource exists with this node's member holding `admin` and `command(wipe)`,
/// `target` may read it, and holds the keys of its current epoch. Refuses with
/// [`MembershipError::NotAuthorized`] when this node's member is not an owner or admin, or cannot
/// get those capabilities (another member created the resource); nothing is revoked here.
pub async fn prepare(m: &Membership, target: &PublicKey) -> Result<(), MembershipError> {
    if !admin_role(m.role()) {
        return Err(MembershipError::NotAuthorized);
    }
    if !m.counts(target) {
        return Err(MembershipError::Invalid);
    }
    let resource = resource_of(target)?;
    m.ensure_resource(&resource, &[WIPE_CLASS]).await?;
    if !m.may(&resource, &Capability::Admin)
        || !m.may(&resource, &Capability::Command(WIPE_CLASS.to_owned()))
    {
        return Err(MembershipError::NotAuthorized);
    }
    if !m.node_may(target, &resource, &Capability::Read) {
        let mut caps = m.with_log(|l| {
            l.state()
                .resource(&resource)
                .and_then(|r| r.grants().get(&Principal::Node(*target)).cloned())
                .unwrap_or_default()
        });
        caps.insert(Capability::Read);
        m.append(vec![Op::Grant {
            resource: resource.clone(),
            principal: Principal::Node(*target),
            capabilities: caps,
        }])
        .await?;
    }
    let held = m.with_log(|l| {
        let epoch = l.state().resource(&resource).map_or(0, |r| r.epoch());
        epoch > 0 && recipient_of(l, &resource, epoch, target)
    });
    if !held {
        let op = m.with_log(|l| epochs::new_epoch(l.state(), &resource, m.now()).map(|x| x.0))?;
        m.append(vec![op]).await?;
    }
    Ok(())
}

/// Signs a wipe of the revoked `target` with `mode`, valid for [`WIPE_TTL_MS`]: against the log
/// as it stood at `target`'s `RevokeNode` entry, sealed under the last epoch of its node
/// resource `target` holds keys of. [`MembershipError::Invalid`] when `target` is not revoked,
/// [`MembershipError::NotFound`] when its node resource was never prepared,
/// [`MembershipError::NotAuthorized`] when this node may not issue it or cannot open that epoch.
pub fn issue(
    m: &Membership,
    target: &PublicKey,
    mode: WipeMode,
) -> Result<Command, MembershipError> {
    if !admin_role(m.role()) {
        return Err(MembershipError::NotAuthorized);
    }
    let resource = resource_of(target)?;
    if !m.may(&resource, &Capability::Admin)
        || !m.may(&resource, &Capability::Command(WIPE_CLASS.to_owned()))
    {
        return Err(MembershipError::NotAuthorized);
    }
    let (prefix, epoch) = m.with_log(|log| {
        let at = log
            .entries()
            .iter()
            .position(|e| matches!(e.op(), Op::RevokeNode { node } if node == target))
            .ok_or(MembershipError::Invalid)?;
        let current = log.state().resource(&resource).map_or(0, |r| r.epoch());
        let epoch = (1..=current)
            .rev()
            .find(|e| recipient_of(log, &resource, *e, target))
            .ok_or(MembershipError::NotFound)?;
        let prefix = GroupLog::verify(log.entries()[..=at].to_vec())?;
        Ok::<_, MembershipError>((prefix, epoch))
    })?;
    if prefix
        .state()
        .resource(&resource)
        .is_none_or(|r| r.epoch() < epoch)
    {
        return Err(MembershipError::NotFound);
    }
    let keys = m.resource_keys(&resource, epoch)?;
    let payload = WipePayload::new(*target, mode).encode();
    let key = format!("wipe-{}", target.node_id().as_str());
    Command::issue(
        &m.keys().identity,
        &prefix,
        Request {
            resource: &resource,
            epoch,
            data_key: &keys.data,
            class: WIPE_CLASS,
            idempotency_key: &key,
            payload: &payload,
        },
        m.now(),
        WIPE_TTL_MS,
    )
    .map_err(|_| MembershipError::NotAuthorized)
}

/// Whether a wipe this node signed should be signed again: less than half of its validity is
/// left by this node's clock (or it does not decode).
pub fn due(m: &Membership, command: &[u8]) -> bool {
    match Command::decode(command) {
        Ok(c) => c.issued_at().plus_ms(WIPE_TTL_MS / 2) <= m.now(),
        Err(_) => true,
    }
}

/// The node a wipe command is for, by its resource, without any check; `None` when it does not
/// decode or is not a wipe of a node resource.
pub fn target_of(command: &[u8]) -> Option<String> {
    let c = Command::decode(command).ok()?;
    c.resource()
        .as_str()
        .strip_prefix("node-")
        .map(str::to_owned)
}

/// The target's check of a wipe it received, against its own log (already extended by the
/// revocation notice): this node is revoked; the command names this node's resource and is of
/// class [`WIPE_CLASS`]; it passes `Command::check` with the key of its epoch, which this node
/// opens; its issuer's member is an owner or admin and the issuer holds `admin` on the resource;
/// the payload names this node. Returns the mode.
pub fn check(m: &Membership, command: &[u8]) -> Result<WipeMode, WipeError> {
    let c = Command::decode(command).map_err(|_| WipeError::Malformed)?;
    let me = m.node();
    let resource = node_resource(me.node_id().as_str()).ok_or(WipeError::NotForThisNode)?;
    if c.resource() != &resource {
        return Err(WipeError::NotForThisNode);
    }
    if !m.is_revoked() {
        return Err(WipeError::NotRevoked);
    }
    let now = m.now();
    m.with_log(|log| {
        let keys = epochs::open(
            log,
            &resource,
            c.epoch(),
            &Recipient::Node(me),
            &m.keys().kem,
        )
        .map_err(|_| WipeError::NoKeys)?;
        let checked = c
            .check(log, &resource, &keys.data, now)
            .map_err(WipeError::Command)?;
        if checked.class != WIPE_CLASS {
            return Err(WipeError::NotForThisNode);
        }
        let state = log.state();
        let at = state.last_at().max(now);
        let role = state
            .node(&checked.issuer, at)
            .and_then(|cert| state.role(&cert.member));
        if !admin_role(role) || !state.may(&checked.issuer, &resource, &Capability::Admin, at) {
            return Err(WipeError::NotAuthorized);
        }
        let payload = WipePayload::decode(&checked.payload)?;
        if payload.node != me {
            return Err(WipeError::NotForThisNode);
        }
        Ok(payload.mode)
    })
}

/// Runs the wipe decoders over `bytes`, for the fuzz target: whatever decodes encodes back to the
/// same bytes. Never panics.
pub fn fuzz_decoders(bytes: &[u8]) {
    if let Ok(p) = WipePayload::decode(bytes) {
        assert_eq!(p.encode(), bytes);
    }
    if let Ok(r) = WipeRecord::decode(bytes) {
        assert_eq!(r.encode(), bytes);
    }
    let _ = target_of(bytes);
}

#[cfg(test)]
mod tests;
