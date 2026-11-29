//! Push (PUSH.md): the group records that say where pushes go and which mail never notifies,
//! the pipeline the node that leads an account runs on new mail, and the device side.
//!
//! - **Records.** The person's notification rules and each device's push registration are
//!   signed group records (`rowboat_group::records`), kept in the group's state store under
//!   `rowboat/records/...`, exchanged with every counting peer on the `records` link protocol and
//!   checked against the group log on arrival and on every use.
//! - **Pipeline** ([`pipeline`]). Only the node that leads an account pushes for it. Each committed
//!   page of new mail is decided once: the page's journal checkpoint and the notification keys
//!   decided last live in a ledger (`rowboat/notified/{account}`) that moves with the account's
//!   state at a handover, so the next leader continues after the last page the previous one
//!   decided. What was decided but not yet delivered waits in the ledger's outbox.
//! - **Device side.** A registration carries the device's push public key; the secret stays in
//!   the device's keystore. Pushes that arrive over the link (`push`) are offered to the app as
//!   [`PushEvent::Received`] once they open with that key.

pub(crate) mod gateway;
pub(crate) mod pipeline;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use baton_identity::PublicKey;
use baton_link::{Link, Protocol};
use baton_state::{Expect, RecordName};
use futures::StreamExt;
use rowboat_api::push::PUSH_EVENT_BUFFER;
use rowboat_api::{
    NodeError, NotifyRules, PushDevice, PushEvent, PushEventStream, PushNotification, PushPlatform,
    PushRegistrationRequest,
};
use rowboat_group::Membership;
use rowboat_group::records::{
    self, GroupRecord, Merged, RECORDS_PROTOCOL, RecordError, RecordKey, RecordSet,
};
use rowboat_keystore::{KeyClass, KeyName, KeystoreError, Secret};
use rowboat_push::{Platform, PushSecret, Registration};
use rowboat_push_send::PushSender;
use rowboat_push_send_link::{LinkSender, LinkSource, PUSH_PROTOCOL};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::boot::Core;
use crate::group::NodeGroup;

/// The keystore item that holds this device's push secret key, created by the first
/// `register_push`. An app starting over deletes it with [`crate::KEY_NAMES`].
pub const PUSH_KEY_NAME: &str = "rowboat.push-key";
const RECORDS_PREFIX: &str = "rowboat/records";
const EXCHANGE_LIMIT: Duration = Duration::from_secs(5);
const LINK_PUSH_LIMIT: Duration = Duration::from_secs(3);
const RECEIVE_LIMIT: Duration = Duration::from_secs(5);
const SERVED_AT_ONCE: usize = 8;

/// The push services a node sends through, besides the link to online devices (always on). A
/// server is built with the services it holds credentials for; a device usually with none.
#[derive(Clone, Default)]
pub struct PushSenders {
    /// APNs (`rowboat-push-send-apns`).
    pub apns: Option<Arc<dyn PushSender>>,
    /// FCM (`rowboat-push-send-fcm`).
    pub fcm: Option<Arc<dyn PushSender>>,
    /// UnifiedPush and ntfy (`rowboat-push-send-unifiedpush`).
    pub unifiedpush: Option<Arc<dyn PushSender>>,
}

impl PushSenders {
    pub(crate) fn for_platform(&self, platform: Platform) -> Option<&Arc<dyn PushSender>> {
        match platform {
            Platform::Apns | Platform::ApnsSandbox => self.apns.as_ref(),
            Platform::Fcm => self.fcm.as_ref(),
            Platform::UnifiedPush => self.unifiedpush.as_ref(),
            Platform::Link => None,
        }
    }
}

struct GroupLink(Weak<NodeGroup>);

#[async_trait]
impl LinkSource for GroupLink {
    async fn link(&self) -> Option<Arc<dyn Link>> {
        self.0.upgrade()?.link().await
    }
}

/// The node's push state: records, senders, the pipeline's gate and per-device limits.
pub(crate) struct Notifier {
    records: RwLock<RecordSet>,
    loaded: AtomicBool,
    pub(crate) senders: PushSenders,
    pub(crate) gateway: Option<gateway::Gateway>,
    pub(crate) link: Arc<dyn PushSender>,
    pub(crate) gate: tokio::sync::Mutex<()>,
    pub(crate) state: Mutex<pipeline::State>,
    pub(crate) generation: AtomicU64,
    dirty: AtomicBool,
    events: broadcast::Sender<PushEvent>,
    listeners: tokio::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl Notifier {
    pub(crate) fn new(
        group: &Arc<NodeGroup>,
        senders: PushSenders,
        gateway: Option<gateway::Gateway>,
    ) -> Self {
        let link: Arc<dyn PushSender> = Arc::new(LinkSender::new(
            Arc::new(GroupLink(Arc::downgrade(group))),
            LINK_PUSH_LIMIT,
        ));
        Self {
            records: RwLock::new(RecordSet::new()),
            loaded: AtomicBool::new(false),
            senders,
            gateway,
            link,
            gate: tokio::sync::Mutex::new(()),
            state: Mutex::new(pipeline::State::default()),
            generation: AtomicU64::new(0),
            dirty: AtomicBool::new(true),
            events: broadcast::channel(PUSH_EVENT_BUFFER).0,
            listeners: tokio::sync::Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::SeqCst);
    }

    pub(crate) fn subscribe(&self) -> PushEventStream {
        let rx = self.events.subscribe();
        Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            match rx.recv().await {
                Ok(e) => Some((e, rx)),
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    Some((PushEvent::Lagged { missed }, rx))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        }))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, RecordSet> {
        self.records.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, RecordSet> {
        self.records.write().unwrap_or_else(|e| e.into_inner())
    }

    /// The person's rules as the records hold them now; the defaults without a usable record.
    pub(crate) fn rules(&self, m: &Membership) -> NotifyRules {
        self.read()
            .get(&RecordKey::NotifyRules, m)
            .and_then(|r| r.body.as_deref())
            .and_then(|b| NotifyRules::decode(b).ok())
            .unwrap_or_default()
    }

    /// The remote content consent as the records hold it now; nobody without a usable record.
    pub(crate) fn remote_senders(&self, m: &Membership) -> rowboat_api::RemoteSenders {
        self.read()
            .get(&RecordKey::RemoteContent, m)
            .and_then(|r| r.body.as_deref())
            .and_then(|b| rowboat_api::RemoteSenders::decode(b).ok())
            .unwrap_or_default()
    }

    /// The group's takeover delay as the records hold it now; `None` without a usable record.
    pub(crate) fn takeover(&self, m: &Membership) -> Option<Duration> {
        self.read()
            .get(&RecordKey::TakeoverDelay, m)
            .and_then(|r| r.body.as_deref())
            .and_then(|b| records::TakeoverDelay::decode(b).ok())
            .map(|d| d.delay())
    }

    /// Every live registration with its device key, in key order.
    pub(crate) fn registrations(&self, m: &Membership) -> Vec<(PublicKey, Registration)> {
        self.read()
            .live(m)
            .into_iter()
            .filter_map(|r| match &r.key {
                RecordKey::PushRegistration(device) => r
                    .body
                    .as_deref()
                    .and_then(|b| Registration::decode(b).ok())
                    .map(|reg| (*device, reg)),
                RecordKey::NotifyRules
                | RecordKey::TakeoverDelay
                | RecordKey::RemoteContent
                | RecordKey::Wipe(_) => None,
            })
            .collect()
    }

    /// The body of the live record of `key`.
    pub(crate) fn record_body(&self, key: &RecordKey, m: &Membership) -> Option<Vec<u8>> {
        self.read().get(key, m).and_then(|r| r.body.clone())
    }

    /// Every live wipe record with its target, in key order.
    pub(crate) fn wipes(&self, m: &Membership) -> Vec<(PublicKey, GroupRecord)> {
        self.read()
            .live(m)
            .into_iter()
            .filter_map(|r| match &r.key {
                RecordKey::Wipe(target) => Some((*target, r.clone())),
                _ => None,
            })
            .collect()
    }

    /// The registration of `device`, when it is live.
    pub(crate) fn registration(&self, m: &Membership, device: &PublicKey) -> Option<Registration> {
        self.read()
            .get(&RecordKey::PushRegistration(*device), m)
            .and_then(|r| r.body.as_deref())
            .and_then(|b| Registration::decode(b).ok())
    }
}

fn record_name(key: &RecordKey) -> RecordName {
    let leaf = match key {
        RecordKey::NotifyRules => "rules".to_owned(),
        RecordKey::TakeoverDelay => "takeover".to_owned(),
        RecordKey::RemoteContent => "remote".to_owned(),
        RecordKey::PushRegistration(d) => format!("push-{}", d.node_id()),
        RecordKey::Wipe(d) => format!("wipe-{}", d.node_id()),
    };
    RecordName::new(format!("{RECORDS_PREFIX}/{leaf}")).expect("valid record names")
}

/// Loads the stored records once, each checked against the group log as it is now.
pub(crate) async fn ensure_loaded(core: &Core) {
    let n = &core.notifier;
    if n.loaded.load(Ordering::SeqCst) {
        return;
    }
    let Ok(m) = core.group.membership() else {
        return;
    };
    let store = core.group.store();
    let prefix = RecordName::new(RECORDS_PREFIX).expect("constant");
    let mut after: Option<RecordName> = None;
    let mut found = Vec::new();
    loop {
        let Ok(page) = store.list(m.group(), &prefix, after.as_ref(), 100).await else {
            return;
        };
        if page.is_empty() {
            break;
        }
        for name in &page {
            if let Ok(Some((bytes, _))) = store.get(m.group(), name).await
                && let Ok(r) = GroupRecord::decode(&bytes)
            {
                found.push(r);
            }
        }
        after = page.last().cloned();
        if found.len() > records::MAX_RECORDS * 2 {
            break;
        }
    }
    {
        let mut set = n.write();
        for r in found {
            let _ = set.merge(r, &m);
        }
    }
    n.loaded.store(true, Ordering::SeqCst);
}

async fn persist(core: &Core, m: &Membership, record: &GroupRecord) -> Result<(), NodeError> {
    core.group
        .store()
        .put(
            m.group(),
            &record_name(&record.key),
            bytes::Bytes::from(record.encode()),
            Expect::Any,
        )
        .await
        .map(|_| ())
        .map_err(|_| NodeError::Storage)
}

/// Merges records from a peer or the store; persists the ones taken. Returns how many.
pub(crate) async fn take(core: &Core, m: &Membership, incoming: Vec<GroupRecord>) -> usize {
    let mut taken = Vec::new();
    {
        let mut set = core.notifier.write();
        for r in incoming {
            match set.merge(r.clone(), m) {
                Ok(Merged::Taken) => taken.push(r),
                Ok(Merged::Kept) => {}
                Err(e) => debug!(error = %e, "a group record was refused"),
            }
        }
    }
    for r in &taken {
        let _ = persist(core, m, r).await;
    }
    if !taken.is_empty() {
        core.notifier.dirty.store(true, Ordering::SeqCst);
    }
    taken.len()
}

/// Signs and stores a record of this node, then spreads it.
pub(crate) async fn write_record(
    core: &Core,
    key: RecordKey,
    body: Option<Vec<u8>>,
) -> Result<(), NodeError> {
    let version_key = key.clone();
    write_at(core, key, body, move |set, _| {
        Some(set.next_version(&version_key))
    })
    .await
}

/// Withdraws `device`'s registration after a push service said its token is gone: a tombstone
/// at the version of the registration held now, only while that one still carries the token
/// `sent` went to (a registration the device renewed since is left alone). Whether one was written.
pub(crate) async fn withdraw(
    core: &Core,
    device: PublicKey,
    sent: &Registration,
) -> Result<bool, NodeError> {
    let sent = sent.clone();
    let key = RecordKey::PushRegistration(device);
    let pick = move |set: &RecordSet, m: &Membership| {
        let held = set.get(&RecordKey::PushRegistration(device), m)?;
        let reg = Registration::decode(held.body.as_deref()?).ok()?;
        (reg.platform == sent.platform && reg.token == sent.token)
            .then(|| set.withdrawal_version(&device, m))
            .flatten()
    };
    match write_at(core, key, None, pick).await {
        Ok(()) => Ok(true),
        Err(NodeError::NotFound) => Ok(false),
        Err(e) => Err(e),
    }
}

pub(crate) async fn write_at(
    core: &Core,
    key: RecordKey,
    body: Option<Vec<u8>>,
    pick: impl FnOnce(&RecordSet, &Membership) -> Option<u64>,
) -> Result<(), NodeError> {
    ensure_loaded(core).await;
    let m = core.group.membership()?;
    if !records::allowed(&m, &key, &m.node(), body.is_some()) {
        return Err(NodeError::Forbidden);
    }
    let record = {
        let mut set = core.notifier.write();
        let version = pick(&set, &m).ok_or(NodeError::NotFound)?;
        let record = GroupRecord::sign(
            &m.keys().identity,
            m.group(),
            &m.genesis_hash(),
            key,
            version,
            core.clock.now_ms(),
            body,
        )
        .map_err(|_| NodeError::InvalidInput)?;
        merged(set.merge(record.clone(), &m))?;
        record
    };
    persist(core, &m, &record).await?;
    core.notifier.dirty.store(true, Ordering::SeqCst);
    Ok(())
}

fn merged(r: Result<Merged, RecordError>) -> Result<(), NodeError> {
    match r {
        Ok(Merged::Taken) => Ok(()),
        Ok(Merged::Kept) => Err(NodeError::Internal),
        Err(RecordError::NotAllowed) => Err(NodeError::Forbidden),
        Err(RecordError::Full) => Err(NodeError::QuotaFull),
        Err(_) => Err(NodeError::InvalidInput),
    }
}

/// Exchanges records with every counting peer the link reaches.
pub(crate) async fn exchange_all(core: &Core) {
    ensure_loaded(core).await;
    let (Ok(m), Some(link)) = (core.group.membership(), core.group.link().await) else {
        return;
    };
    let ours = core.notifier.read().all();
    for peer in m.counting_peers() {
        match records::exchange(&m, &*link, &peer, &ours, EXCHANGE_LIMIT).await {
            Ok(theirs) => {
                let n = take(core, &m, theirs).await;
                if n > 0 {
                    debug!(taken = n, "took group records from a peer");
                }
            }
            Err(e) => debug!(error = %e, "a record exchange failed"),
        }
    }
}

async fn listen(core: &Arc<Core>) {
    let mut listeners = core.notifier.listeners.lock().await;
    if listeners.len() == 2 && listeners.iter().all(|t| !t.is_finished()) {
        return;
    }
    for t in listeners.drain(..) {
        t.abort();
    }
    let Some(link) = core.group.link().await else {
        return;
    };
    let (Ok(mut records_in), Ok(mut push_in)) = (
        link.listen(&Protocol::new(RECORDS_PROTOCOL).expect("constant"))
            .await,
        link.listen(&Protocol::new(PUSH_PROTOCOL).expect("constant"))
            .await,
    ) else {
        return;
    };
    let slots = Arc::new(tokio::sync::Semaphore::new(SERVED_AT_ONCE));
    let weak = Arc::downgrade(core);
    let records_slots = slots.clone();
    listeners.push(tokio::spawn(async move {
        while let Some(mut inc) = records_in.next().await {
            let (Some(core), Ok(slot)) =
                (weak.upgrade(), records_slots.clone().try_acquire_owned())
            else {
                continue;
            };
            tokio::spawn(async move {
                let Ok(m) = core.group.membership() else {
                    return;
                };
                if !m.counts(&inc.peer) {
                    return;
                }
                ensure_loaded(&core).await;
                let ours = core.notifier.read().all();
                if let Ok(theirs) =
                    records::answer(&m, &mut *inc.stream, &ours, EXCHANGE_LIMIT).await
                {
                    take(&core, &m, theirs).await;
                }
                drop(slot);
            });
        }
    }));
    let weak = Arc::downgrade(core);
    listeners.push(tokio::spawn(async move {
        while let Some(mut inc) = push_in.next().await {
            let (Some(core), Ok(slot)) = (weak.upgrade(), slots.clone().try_acquire_owned()) else {
                continue;
            };
            tokio::spawn(async move {
                let counts = core.group.membership().is_ok_and(|m| m.counts(&inc.peer));
                let Ok(sealed) =
                    rowboat_push_send_link::receive(&mut *inc.stream, RECEIVE_LIMIT).await
                else {
                    return;
                };
                let opens = counts && open(&core, &sealed).await.is_ok();
                rowboat_push_send_link::ack(&mut *inc.stream, opens).await;
                if opens {
                    let _ = core.notifier.events.send(PushEvent::Received { sealed });
                }
                drop(slot);
            });
        }
    }));
}

/// The push task: listeners up while the link is, records exchanged when they changed and every
/// `exchange_every` ticks, records of nodes revoked since dropped, pages waiting for the lease
/// decided and the outbox delivered.
pub(crate) async fn run(
    core: Arc<Core>,
    tick: Duration,
    exchange_every: u32,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(tick);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ticks: u32 = 0;
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            r = stop.wait_for(|s| *s) => {
                drop(r);
                break;
            }
        }
        ensure_loaded(&core).await;
        if let Ok(m) = core.group.membership() {
            let pruned = core.notifier.write().prune(&m);
            if pruned > 0 {
                info!(pruned, "dropped group records of removed nodes");
            }
        }
        if core.group.link_up().await {
            listen(&core).await;
            let due = exchange_every > 0 && ticks.is_multiple_of(exchange_every);
            if core.notifier.dirty.swap(false, Ordering::SeqCst) || due {
                exchange_all(&core).await;
            }
        }
        crate::notify::release(&core).await;
        pipeline::tick(&core).await;
        crate::lost::renew(&core).await;
        gateway::maintain(&core).await;
        ticks = ticks.wrapping_add(1);
    }
    for t in core.notifier.listeners.lock().await.drain(..) {
        t.abort();
    }
}

fn key_name() -> KeyName {
    KeyName::new(PUSH_KEY_NAME).expect("constant")
}

async fn push_key(core: &Core, create: bool) -> Result<PushSecret, NodeError> {
    let name = key_name();
    match core.keystore.get(&name).await {
        Ok(Some(s)) => PushSecret::from_bytes(s.expose()).map_err(|_| NodeError::KeysLost),
        Ok(None) if create => {
            let key = PushSecret::generate();
            core.keystore
                .put(
                    &name,
                    &Secret::new(key.expose().to_vec()),
                    KeyClass::Background,
                )
                .await
                .map_err(|e| match e {
                    KeystoreError::Locked => NodeError::Busy,
                    _ => NodeError::Storage,
                })?;
            Ok(key)
        }
        Ok(None) => Err(NodeError::NotFound),
        Err(KeystoreError::Locked) => Err(NodeError::Busy),
        Err(_) => Err(NodeError::Storage),
    }
}

fn platform_in(p: PushPlatform) -> Platform {
    match p {
        PushPlatform::Apns => Platform::Apns,
        PushPlatform::ApnsSandbox => Platform::ApnsSandbox,
        PushPlatform::Fcm => Platform::Fcm,
        PushPlatform::UnifiedPush => Platform::UnifiedPush,
        PushPlatform::Link => Platform::Link,
    }
}

fn platform_out(p: Platform) -> PushPlatform {
    match p {
        Platform::Apns => PushPlatform::Apns,
        Platform::ApnsSandbox => PushPlatform::ApnsSandbox,
        Platform::Fcm => PushPlatform::Fcm,
        Platform::UnifiedPush => PushPlatform::UnifiedPush,
        Platform::Link => PushPlatform::Link,
    }
}

/// `register_push`.
pub(crate) async fn register(
    core: &Core,
    request: PushRegistrationRequest,
) -> Result<PushDevice, NodeError> {
    request.check()?;
    let key = push_key(core, true).await?;
    let now = core.clock.now_ms().max(0);
    let registration = Registration::new(
        platform_in(request.platform),
        &request.token,
        request.topic.as_deref(),
        &key.public(),
        now,
    )
    .map_err(|_| NodeError::InvalidInput)?;
    ensure_loaded(core).await;
    let m = core.group.membership()?;
    let previous = core.notifier.registration(&m, &m.node());
    let kept = gateway::carried(core, previous.as_ref(), &registration);
    let enrolled = kept.is_some();
    let registration = registration
        .with_gateway(kept)
        .map_err(|_| NodeError::InvalidInput)?;
    write_record(
        core,
        RecordKey::PushRegistration(m.node()),
        Some(registration.encode()),
    )
    .await?;
    info!(
        platform = registration.platform.as_str(),
        "registered this device for push"
    );
    if !enrolled && let Err(e) = gateway::enroll(core, &registration).await {
        warn!(error = %e, "the push gateway did not take the registration");
    }
    Ok(PushDevice {
        node_id: m.node().node_id().to_string(),
        platform: request.platform,
        registered_at: now,
        own: true,
        via_gateway: enrolled,
    })
}

/// `unregister_push`.
pub(crate) async fn unregister(core: &Core) -> Result<bool, NodeError> {
    ensure_loaded(core).await;
    let m = core.group.membership()?;
    if core.notifier.registration(&m, &m.node()).is_none() {
        return Ok(false);
    }
    write_record(core, RecordKey::PushRegistration(m.node()), None).await?;
    Ok(true)
}

/// `push_devices`.
pub(crate) async fn devices(core: &Core) -> Result<Vec<PushDevice>, NodeError> {
    ensure_loaded(core).await;
    let m = core.group.membership()?;
    let me = m.node();
    Ok(core
        .notifier
        .registrations(&m)
        .into_iter()
        .map(|(device, r)| PushDevice {
            node_id: device.node_id().to_string(),
            platform: platform_out(r.platform),
            registered_at: r.created_ms,
            own: device == me,
            via_gateway: r.gateway.is_some(),
        })
        .collect())
}

/// `notify_rules`.
pub(crate) async fn rules(core: &Core) -> Result<NotifyRules, NodeError> {
    ensure_loaded(core).await;
    let m = core.group.membership()?;
    Ok(core.notifier.rules(&m))
}

/// `set_notify_rules`.
pub(crate) async fn set_rules(core: &Core, rules: NotifyRules) -> Result<(), NodeError> {
    let rules = rowboat_api::push::checked_rules(rules)?;
    write_record(core, RecordKey::NotifyRules, Some(rules.encode())).await
}

/// `takeover_delay`.
pub(crate) async fn takeover(core: &Core) -> Result<rowboat_api::TakeoverDelay, NodeError> {
    ensure_loaded(core).await;
    let m = core.group.membership()?;
    let group = core.notifier.takeover(&m);
    let timing = core.arbiter.follow_group_takeover(group);
    Ok(rowboat_api::TakeoverDelay {
        group_ms: group.map(|d| d.as_millis() as u64),
        this_node_ms: timing.takeover.as_millis() as u64,
    })
}

/// `set_takeover_delay`: at least [`rowboat_api::MIN_TAKEOVER_DELAY_MS`] outside the test
/// profile.
pub(crate) async fn set_takeover(core: &Core, delay_ms: u64) -> Result<(), NodeError> {
    let min = match core.profile {
        crate::Profile::Test(_) => records::TakeoverDelay::MIN.as_millis() as u64,
        _ => rowboat_api::MIN_TAKEOVER_DELAY_MS,
    };
    if !(min..=rowboat_api::MAX_TAKEOVER_DELAY_MS).contains(&delay_ms) {
        return Err(NodeError::InvalidInput);
    }
    let body = records::TakeoverDelay::new(Duration::from_millis(delay_ms))
        .ok_or(NodeError::InvalidInput)?;
    write_record(core, RecordKey::TakeoverDelay, Some(body.encode())).await?;
    let m = core.group.membership()?;
    core.arbiter
        .follow_group_takeover(core.notifier.takeover(&m));
    info!(takeover_ms = delay_ms, "set the group's takeover delay");
    Ok(())
}

/// `push_gateway_challenge`.
pub(crate) async fn gateway_challenge(core: &Core, payload: &[u8]) -> Result<(), NodeError> {
    gateway::challenge(core, payload).await
}

/// `push_secret`.
pub(crate) async fn secret(core: &Core) -> Result<Secret, NodeError> {
    let key = push_key(core, false).await?;
    Ok(Secret::new(key.expose().to_vec()))
}

/// `open_notification`.
pub(crate) async fn open(core: &Core, sealed: &[u8]) -> Result<PushNotification, NodeError> {
    if sealed.len() > rowboat_api::push::MAX_SEALED_NOTIFICATION {
        return Err(NodeError::InvalidInput);
    }
    let key = push_key(core, false)
        .await
        .map_err(|_| NodeError::InvalidInput)?;
    let me = core.group.membership()?.node().to_bytes();
    let n = rowboat_push::open(&key, &me, sealed).map_err(|_| NodeError::InvalidInput)?;
    let account =
        rowboat_api::AccountId::new(n.account().to_owned()).map_err(|_| NodeError::InvalidInput)?;
    let message =
        rowboat_api::MessageId::new(n.message().to_owned()).map_err(|_| NodeError::InvalidInput)?;
    Ok(PushNotification {
        account,
        message,
        category: n.category().map(str::to_owned),
        sender: n.sender().map(str::to_owned),
        alert: n.attention() == rowboat_push::Attention::Alert,
        received_at: n.at_ms(),
    })
}

/// Forgets what the pipeline kept about a removed account.
pub(crate) async fn forget_account(core: &Core, account: &str) {
    let _ = core
        .local
        .control
        .delete(
            &core.tenant,
            &pipeline::ledger_path(account),
            skein_storage::Expect::Any,
        )
        .await;
    core.notifier
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .forget(account);
}

impl std::fmt::Debug for Notifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifier").finish_non_exhaustive()
    }
}

pub(crate) fn warn_kind(e: rowboat_push_send::PushSendError) {
    warn!(kind = %e, "a push could not be delivered");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_the_set_did_not_take_is_never_reported_as_done() {
        assert_eq!(merged(Ok(Merged::Taken)), Ok(()));
        assert_eq!(merged(Ok(Merged::Kept)), Err(NodeError::Internal));
        assert_eq!(merged(Err(RecordError::Full)), Err(NodeError::QuotaFull));
        assert_eq!(
            merged(Err(RecordError::NotAllowed)),
            Err(NodeError::Forbidden)
        );
    }
}
