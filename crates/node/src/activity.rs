//! The activity signal for "Continue on another device" (GROUP.md, "Hooks for Continue on another
//! device"): this device's view published to the group's other desktops and phones over the
//! link protocol `activity`, sealed to each of them (`rowboat_sync::activity`), and the views of
//! the others raised as [`ActivityEvent`]s after the receipt checks. Nothing of an activity is
//! logged; a dropped one leaves no trace.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use baton_group::Capability;
use baton_identity::PublicKey;
use baton_lease::NodeClass;
use baton_link::Protocol;
use bytes::Bytes;
use rowboat_api::{
    ACTIVITY_EVENT_BUFFER, AccountId, Activity, ActivityEvent, ActivityEventStream, ActivityView,
    MessageId, NodeApi, NodeError,
};
use rowboat_group::{Membership, account_resource};
use rowboat_sync::activity::{self as wire, ACTIVITY_PROTOCOL, MAX_ACTIVITY_FRAME, Replay};
use skein_storage::Expect;
use tokio::sync::broadcast;

use crate::api::Api;
use crate::boot::Core;

const PUBLISHING: &str = "rowboat/activity/publishing";
/// How long a publication waits for one device, and a receiver for one frame.
const STEP: Duration = Duration::from_secs(3);
/// Frames checked at once on one node; more are read, answered and dropped.
const MAX_CHECKING: usize = 16;

/// What one node keeps of activities: the switch, the stamps it sent, the replay guard and the
/// subscribers. A publication and a change of the switch run one at a time (`order`), so turning
/// publishing off either sees the view a publication left live and ends it, or comes first.
pub(crate) struct Activities {
    publishing: AtomicBool,
    live: AtomicBool,
    order: tokio::sync::Mutex<()>,
    last_at: AtomicI64,
    replay: std::sync::Mutex<Replay>,
    events: broadcast::Sender<ActivityEvent>,
    checking: Arc<tokio::sync::Semaphore>,
}

impl Default for Activities {
    fn default() -> Self {
        Self {
            publishing: AtomicBool::new(true),
            live: AtomicBool::new(false),
            order: tokio::sync::Mutex::new(()),
            last_at: AtomicI64::new(i64::MIN),
            replay: std::sync::Mutex::default(),
            events: broadcast::channel(ACTIVITY_EVENT_BUFFER).0,
            checking: Arc::new(tokio::sync::Semaphore::new(MAX_CHECKING)),
        }
    }
}

impl Activities {
    pub(crate) fn subscribe(&self) -> ActivityEventStream {
        let rx = self.events.subscribe();
        Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            match rx.recv().await {
                Ok(e) => Some((e, rx)),
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    Some((ActivityEvent::Lagged { missed }, rx))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        }))
    }

    pub(crate) fn publishing(&self) -> bool {
        self.publishing.load(Ordering::SeqCst)
    }

    fn stamp(&self, now: i64) -> i64 {
        let mut last = self.last_at.load(Ordering::SeqCst);
        loop {
            let next = now.max(last.saturating_add(1));
            match self
                .last_at
                .compare_exchange_weak(last, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(seen) => last = seen,
            }
        }
    }
}

/// Reads the switch from the node's state; on when it was never set.
pub(crate) async fn load(core: &Core) {
    if let Ok(Some((bytes, _))) = core.storage.control.get(&core.tenant, PUBLISHING).await {
        core.activity
            .publishing
            .store(bytes.as_ref() != b"0", Ordering::SeqCst);
    }
}

fn devices(m: &Membership) -> Vec<PublicKey> {
    let me = m.node();
    m.counting_peers()
        .into_iter()
        .filter(|p| *p != me)
        .filter(|p| matches!(m.class_of(p), Some(NodeClass::Desktop | NodeClass::Phone)))
        .collect()
}

async fn send(core: &Arc<Core>, activity: &Activity) -> u32 {
    let Ok(m) = core.group.membership() else {
        return 0;
    };
    if m.class_of(&m.node()) == Some(NodeClass::Server) {
        return 0;
    }
    let peers = devices(&m);
    if peers.is_empty() {
        return 0;
    }
    let Some(link) = core.group.link().await else {
        return 0;
    };
    let at = core.activity.stamp(core.clock.now_ms());
    let protocol = Protocol::new(ACTIVITY_PROTOCOL).expect("constant");
    let sends = peers.iter().map(|peer| {
        let frame = wire::seal(&m, peer, activity, at);
        let link = link.clone();
        let protocol = protocol.clone();
        async move {
            let Ok(frame) = frame else {
                return false;
            };
            let Ok(Ok(mut s)) = tokio::time::timeout(STEP, link.open(peer, &protocol)).await else {
                return false;
            };
            rowboat_group::wire::write_frame(&mut *s, &frame, STEP)
                .await
                .is_ok()
                && rowboat_group::wire::read_frame(&mut *s, 1, STEP)
                    .await
                    .is_ok_and(|r| r.as_slice() == [1])
        }
    });
    let reached = futures::future::join_all(sends)
        .await
        .into_iter()
        .filter(|ok| *ok)
        .count();
    u32::try_from(reached).unwrap_or(u32::MAX)
}

/// [`NodeApi::publish_activity`]; the caller checked the activity and the lock.
pub(crate) async fn publish(core: &Arc<Core>, activity: Activity) -> u32 {
    publish_with(core, activity, std::future::ready(())).await
}

pub(crate) async fn publish_with(
    core: &Arc<Core>,
    activity: Activity,
    between: impl std::future::Future<Output = ()>,
) -> u32 {
    let _order = core.activity.order.lock().await;
    if !core.activity.publishing() {
        return 0;
    }
    let live = activity.view.is_some();
    let reached = send(core, &activity).await;
    between.await;
    core.activity.live.store(live, Ordering::SeqCst);
    reached
}

/// [`NodeApi::set_activity_publishing`].
pub(crate) async fn set_publishing(core: &Arc<Core>, on: bool) -> Result<(), NodeError> {
    let _order = core.activity.order.lock().await;
    let was = core.activity.publishing.swap(on, Ordering::SeqCst);
    if was && !on && core.activity.live.swap(false, Ordering::SeqCst) {
        send(core, &Activity::end()).await;
    }
    core.storage
        .control
        .put(
            &core.tenant,
            PUBLISHING,
            Bytes::from_static(if on { b"1" } else { b"0" }),
            Expect::Any,
        )
        .await
        .map_err(crate::errors::storage)?;
    Ok(())
}

async fn reads(core: &Arc<Core>, m: &Membership, account: &AccountId) -> bool {
    let may = account_resource(account.as_str()).is_some_and(|r| m.may(&r, &Capability::Read));
    may && crate::api::meta_of(core, account)
        .await
        .is_some_and(|meta| !meta.removing)
}

async fn has_message(api: &Api, account: &AccountId, message: &MessageId) -> bool {
    api.get_message(account, message)
        .await
        .is_ok_and(|d| &d.envelope.account == account)
}

/// Whether every id of `view` is in this node's replica, for an account it reads.
async fn known(core: &Arc<Core>, m: &Membership, view: &ActivityView) -> bool {
    let api = Api(core.clone());
    if let Some(account) = view.account()
        && !reads(core, m, account).await
    {
        return false;
    }
    match view {
        ActivityView::Role {
            account: Some(account),
            anchor: Some(anchor),
            ..
        }
        | ActivityView::Mailbox {
            account,
            anchor: Some(anchor),
            ..
        } if !has_message(&api, account, anchor).await => false,
        ActivityView::Role {
            account: None,
            anchor: Some(anchor),
            ..
        } => {
            for meta in crate::api::all_metas(core).await.unwrap_or_default() {
                if !meta.removing
                    && reads(core, m, &meta.account).await
                    && has_message(&api, &meta.account, anchor).await
                {
                    return true;
                }
            }
            false
        }
        ActivityView::Mailbox {
            account, mailbox, ..
        } => api
            .list_mailboxes(account)
            .await
            .is_ok_and(|boxes| boxes.iter().any(|b| &b.id == mailbox)),
        ActivityView::Message { account, message } => has_message(&api, account, message).await,
        ActivityView::Draft { account, draft } => api
            .get_draft(draft)
            .await
            .is_ok_and(|d| &d.account == account),
        ActivityView::Role { .. } | ActivityView::Search { .. } => true,
    }
}

/// Checks one frame from `peer` and raises it, or drops it silently.
pub(crate) async fn receive(core: &Arc<Core>, peer: &PublicKey, bytes: &[u8]) -> bool {
    receive_with(core, peer, bytes, std::future::ready(())).await
}

pub(crate) async fn receive_with(
    core: &Arc<Core>,
    peer: &PublicKey,
    bytes: &[u8],
    between: impl std::future::Future<Output = ()>,
) -> bool {
    let Ok(m) = core.group.membership() else {
        return false;
    };
    if core.group.lost.locked(&m) {
        return false;
    }
    let Some(r) = wire::open(&m, peer, bytes) else {
        return false;
    };
    let fresh = |now| {
        core.activity
            .replay
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fresh(&r, now)
    };
    if fresh(core.clock.now_ms()).is_none() {
        return false;
    }
    if let Some(view) = &r.activity.view
        && !known(core, &m, view).await
    {
        return false;
    }
    between.await;
    let Ok(m) = core.group.membership() else {
        return false;
    };
    if core.group.lost.locked(&m) || !m.counts(peer) {
        return false;
    }
    let Some(expires_at) = core
        .activity
        .replay
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record(&r, core.clock.now_ms())
    else {
        return false;
    };
    let _ = core.activity.events.send(ActivityEvent::Received {
        from: r.from.node_id().to_string(),
        view: r.activity.view,
        expires_at,
    });
    true
}

/// Serves the activity protocol on desktops and phones, every heartbeat until `stop`.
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
        if core.group.certified_class() == NodeClass::Server
            || listening.as_ref().is_some_and(|t| !t.is_finished())
        {
            continue;
        }
        let Some(link) = core.group.link().await else {
            continue;
        };
        let protocol = Protocol::new(ACTIVITY_PROTOCOL).expect("constant");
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
                let Ok(permit) = core.activity.checking.clone().try_acquire_owned() else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut stream = inc.stream;
                    let Ok(bytes) =
                        rowboat_group::wire::read_frame(&mut *stream, MAX_ACTIVITY_FRAME, STEP)
                            .await
                    else {
                        return;
                    };
                    let _ = rowboat_group::wire::write_frame(&mut *stream, &[1], STEP).await;
                    receive(&core, &inc.peer, &bytes).await;
                    drop(permit);
                });
            }
        }));
    }
    if let Some(t) = listening {
        t.abort();
    }
}

#[cfg(test)]
mod tests;
