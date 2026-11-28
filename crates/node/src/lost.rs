//! A lost or stolen device (GROUP.md, "Lost devices"): the signed wipe placed with a revocation
//! and kept by every node as a group record, the target's side that checks it and calls the
//! app's [`WipeHook`], and the self-lock after a silence without a verified contact with the
//! group.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use baton_state::{Expect, RecordName, StateStore};
use rowboat_api::{MembershipStatus, NodeError};
use rowboat_group::confirm::{ConfirmStatus, Confirmation};
use rowboat_group::notice::WipeSource;
use rowboat_group::records::RecordKey;
use rowboat_group::wipe::{self, WipeMode, WipeRecord};
use rowboat_group::{DAY_MS, Membership};
use tracing::{info, warn};

use crate::Clock;
use crate::boot::Core;

/// Called when this node, revoked by its group, received a wipe command that verified against
/// its own log: the app erases with the mode given (the node stops leading on learning of the
/// revocation, whether a wipe came or not). Called
/// once per run of the node, and again on the next start until the app removes the node's data,
/// so a wipe cut short by a crash finishes.
pub type WipeHook = Arc<dyn Fn(rowboat_api::WipeMode) + Send + Sync>;

/// How long a device goes without a verified contact with its group before it locks (question
/// 53).
pub const DEFAULT_SELF_LOCK_MS: u64 = 14 * DAY_MS as u64;

/// The longest silence limit [`rowboat_api::NodeApi::set_self_lock`] accepts.
pub const MAX_SELF_LOCK_MS: u64 = 365 * DAY_MS as u64;
/// The shortest silence limit other than off.
pub const MIN_SELF_LOCK_MS: u64 = DAY_MS as u64;

const WIPED_RECORD: &str = "rowboat/wiped";
const LIMIT_RECORD: &str = "rowboat/self-lock";

pub(crate) fn to_api(mode: WipeMode) -> rowboat_api::WipeMode {
    match mode {
        WipeMode::Keys => rowboat_api::WipeMode::Keys,
        WipeMode::KeysAndData => rowboat_api::WipeMode::KeysAndData,
    }
}

pub(crate) fn from_api(mode: rowboat_api::WipeMode) -> WipeMode {
    match mode {
        rowboat_api::WipeMode::Keys => WipeMode::Keys,
        rowboat_api::WipeMode::KeysAndData => WipeMode::KeysAndData,
    }
}

/// Whether a group exchange that ended with `synced` confirms membership: the peer's head was
/// equal to this node's, or newer and verified and taken. A peer behind, a fork or a failure never
/// confirms.
pub(crate) fn confirms(
    synced: &Result<rowboat_group::sync::Synced, rowboat_group::MembershipError>,
) -> bool {
    use rowboat_group::sync::Synced;
    matches!(synced, Ok(Synced::Same | Synced::Received(_)))
}

/// The node's lost-device state, owned by its group side.
pub(crate) struct Lost {
    monotonic: Arc<dyn Clock>,
    wall: Arc<dyn Clock>,
    initial_ms: u64,
    cap_ms: u64,
    limit_ms: AtomicU64,
    store: OnceLock<(Arc<dyn StateStore>, baton_core::GroupId)>,
    confirmation: OnceLock<Confirmation>,
    hook: Option<WipeHook>,
    fired: AtomicBool,
    mode: Mutex<Option<WipeMode>>,
    pub(crate) wipes: OnceLock<WipeSource>,
}

fn wiped_name() -> RecordName {
    RecordName::new(WIPED_RECORD).expect("constant")
}

fn limit_name() -> RecordName {
    RecordName::new(LIMIT_RECORD).expect("constant")
}

/// The limit in force: the stored one, lowered by the builder's `cap_ms` (`0`: no cap); `0`
/// stored means off.
pub(crate) fn effective_limit(stored_ms: u64, cap_ms: u64) -> u64 {
    match (stored_ms, cap_ms) {
        (s, 0) => s,
        (0, c) => c,
        (s, c) => s.min(c),
    }
}

/// Whether `to_ms` raises the limit `from_ms` or turns it off (`0` is off, the highest).
pub(crate) fn raises(from_ms: u64, to_ms: u64) -> bool {
    from_ms != 0 && (to_ms == 0 || to_ms > from_ms)
}

impl Lost {
    /// `initial_ms` is the limit a node without a stored one starts with; `cap_ms` (`0`: none)
    /// lowers whatever is stored and is never stored itself.
    pub(crate) fn new(
        monotonic: Arc<dyn Clock>,
        wall: Arc<dyn Clock>,
        initial_ms: u64,
        cap_ms: u64,
        hook: Option<WipeHook>,
    ) -> Self {
        Self {
            monotonic,
            wall,
            initial_ms,
            cap_ms,
            limit_ms: AtomicU64::new(effective_limit(initial_ms, cap_ms)),
            store: OnceLock::new(),
            confirmation: OnceLock::new(),
            hook,
            fired: AtomicBool::new(false),
            mode: Mutex::new(None),
            wipes: OnceLock::new(),
        }
    }

    /// Loads the confirmation and a wipe received before a restart.
    pub(crate) async fn load(
        &self,
        store: &Arc<dyn StateStore>,
        m: &Membership,
    ) -> Result<(), NodeError> {
        let c = Confirmation::load(
            store.clone(),
            m.group().clone(),
            self.monotonic.now_ms(),
            self.wall.now_ms(),
        )
        .await
        .map_err(|_| NodeError::Storage)?;
        let _ = self.confirmation.set(c);
        let stored = match store.get(m.group(), &limit_name()).await {
            Ok(Some((bytes, _))) if bytes.len() <= 16 => {
                rowboat_group::wire::decode::<u64>(&bytes).ok()
            }
            Ok(_) => None,
            Err(_) => return Err(NodeError::Storage),
        };
        let stored = match stored {
            Some(s) => s,
            None => {
                store
                    .put(
                        m.group(),
                        &limit_name(),
                        bytes::Bytes::from(rowboat_group::wire::encode(&self.initial_ms)),
                        Expect::Any,
                    )
                    .await
                    .map_err(|_| NodeError::Storage)?;
                self.initial_ms
            }
        };
        self.limit_ms
            .store(effective_limit(stored, self.cap_ms), Ordering::SeqCst);
        let _ = self.store.set((store.clone(), m.group().clone()));
        if let Ok(Some((bytes, _))) = store.get(m.group(), &wiped_name()).await
            && bytes.len() <= 16
            && let Ok(mode) = rowboat_group::wire::decode::<WipeMode>(&bytes)
        {
            *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = Some(mode);
        }
        Ok(())
    }

    fn status(&self, m: &Membership) -> ConfirmStatus {
        let alone = m.counting_peers().is_empty();
        match self.confirmation.get() {
            Some(c) => {
                let mut s = c.status(
                    self.monotonic.now_ms(),
                    self.limit_ms.load(Ordering::SeqCst),
                );
                s.locked &= !alone;
                s
            }
            None => ConfirmStatus {
                confirmed: false,
                silence_ms: 0,
                locked: false,
            },
        }
    }

    /// Whether reads and commands are refused now.
    pub(crate) fn locked(&self, m: &Membership) -> bool {
        self.status(m).locked
    }

    /// The status the app sees.
    pub(crate) fn membership_status(&self, m: &Membership) -> MembershipStatus {
        let s = self.status(m);
        MembershipStatus {
            confirmed: s.confirmed,
            days_since: u32::try_from(s.silence_ms / DAY_MS as u64).unwrap_or(u32::MAX),
            locked: s.locked,
            revoked: m.is_revoked(),
            limit_ms: self.limit_ms.load(Ordering::SeqCst),
        }
    }

    /// Sets the stored silence limit (`0`: off): refused with `MembershipLocked` while locked;
    /// raising it or turning it off needs a confirmation within the last day (`Forbidden`
    /// otherwise), lowering it never does. The builder's cap still lowers what is stored.
    pub(crate) async fn set_limit(&self, m: &Membership, limit_ms: u64) -> Result<(), NodeError> {
        if limit_ms != 0 && !(MIN_SELF_LOCK_MS..=MAX_SELF_LOCK_MS).contains(&limit_ms) {
            return Err(NodeError::InvalidInput);
        }
        let s = self.status(m);
        if s.locked {
            return Err(NodeError::MembershipLocked);
        }
        let (store, group) = self.store.get().ok_or(NodeError::Internal)?;
        let current = match store.get(group, &limit_name()).await {
            Ok(Some((bytes, _))) if bytes.len() <= 16 => {
                rowboat_group::wire::decode::<u64>(&bytes).unwrap_or(self.initial_ms)
            }
            Ok(_) => self.initial_ms,
            Err(_) => return Err(NodeError::Storage),
        };
        let alone = m.counting_peers().is_empty();
        let fresh = s.confirmed && s.silence_ms < DAY_MS as u64;
        if raises(current, limit_ms) && !alone && !fresh {
            return Err(NodeError::Forbidden);
        }
        store
            .put(
                group,
                &limit_name(),
                bytes::Bytes::from(rowboat_group::wire::encode(&limit_ms)),
                Expect::Any,
            )
            .await
            .map_err(|_| NodeError::Storage)?;
        self.limit_ms
            .store(effective_limit(limit_ms, self.cap_ms), Ordering::SeqCst);
        info!(limit_ms, "the self-lock's silence limit changed");
        Ok(())
    }

    /// A verified head equal to or newer than this node's came from a counting node.
    pub(crate) async fn confirm(&self) {
        if let Some(c) = self.confirmation.get()
            && c.confirm(self.monotonic.now_ms(), self.wall.now_ms())
                .await
                .is_err()
        {
            warn!("the membership confirmation could not be saved");
        }
    }

    /// Saves the silence counted so far.
    pub(crate) async fn save(&self) {
        if let Some(c) = self.confirmation.get() {
            let _ = c.save(self.monotonic.now_ms(), self.wall.now_ms()).await;
        }
    }

    /// Whether a verified wipe was received.
    pub(crate) fn wiped(&self) -> bool {
        self.mode
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// A wipe verified: kept for the next start, then the app's hook, once per run.
    pub(crate) async fn received(
        &self,
        store: &Arc<dyn StateStore>,
        m: &Membership,
        mode: WipeMode,
    ) {
        info!("a verified wipe arrived");
        *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = Some(mode);
        let _ = store
            .put(
                m.group(),
                &wiped_name(),
                bytes::Bytes::from(rowboat_group::wire::encode(&mode)),
                Expect::Any,
            )
            .await;
        self.fire();
    }

    /// Calls the hook with the wipe received, if there is one and it was not called in this run.
    pub(crate) fn fire(&self) {
        let Some(mode) = *self.mode.lock().unwrap_or_else(|e| e.into_inner()) else {
            return;
        };
        if self.fired.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(hook) = &self.hook {
            hook(to_api(mode));
        }
    }
}

/// The wipe source the node's notice server reads: the wipe record the node holds for `peer`.
pub(crate) fn source(core: Weak<Core>) -> WipeSource {
    Arc::new(move |peer| {
        let core = core.upgrade()?;
        let m = core.group.membership().ok()?;
        let body = core.notifier.record_body(&RecordKey::Wipe(*peer), &m)?;
        WipeRecord::decode(&body).ok().map(|r| r.command)
    })
}

/// Places the wipe of the revoked node `target` as a group record signed by this node.
pub(crate) async fn place(
    core: &Core,
    target: &baton_identity::PublicKey,
    mode: WipeMode,
) -> Result<(), NodeError> {
    let m = core.group.membership()?;
    let command = wipe::issue(&m, target, mode).map_err(crate::group::err)?;
    crate::push::write_record(
        core,
        RecordKey::Wipe(*target),
        Some(WipeRecord::new(mode, &command).encode()),
    )
    .await
}

/// Signs again every wipe this node placed whose command passed half of its validity, while its
/// target stays revoked, so a device that comes back after days still gets a wipe that has not
/// expired.
pub(crate) async fn renew(core: &Core) {
    let Ok(m) = core.group.membership() else {
        return;
    };
    let me = m.node();
    for (target, record) in core.notifier.wipes(&m) {
        if record.signer != me || !m.is_revoked_node(&target) {
            continue;
        }
        let Some(body) = record
            .body
            .as_deref()
            .and_then(|b| WipeRecord::decode(b).ok())
        else {
            continue;
        };
        if !wipe::due(&m, &body.command) {
            continue;
        }
        if let Err(e) = place(core, &target, body.mode).await {
            warn!(error = %e, "a wipe could not be signed again");
        }
    }
}

#[cfg(test)]
mod tests;
