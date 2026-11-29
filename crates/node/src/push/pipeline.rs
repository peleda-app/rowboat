//! The notify pipeline of the node that leads an account (PUSH.md, "Exactly one node notifies").
//!
//! Every committed page of new mail reaches [`arrived`] with its journal checkpoint. The leader
//! decides the page at once; any other node keeps it (at most [`PENDING_PAGES`] per account) in
//! case it leads next. A page is decided only when its checkpoint is above the ledger's cursor,
//! and each message only once by its notification key, so the same arrival is never decided
//! twice by one ledger. The ledger is written before anything is delivered (what was decided and
//! not yet delivered waits in its outbox) and moves with the account's state at a handover.
//!
//! A page keeps the ids of its arrivals, not what they looked like when it was committed: they
//! are read from the database when the page is decided. A page with an arrival whose original
//! is still missing (a replica installed the head without it) waits for it, and the pages after
//! it wait behind it, at most [`crate::notify::HOLD_MS`]; past that, such an arrival never pushes.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::Ordering;

use baton_identity::PublicKey;
use bento_notify::{
    LocalClock, NotifyAction, NotifyInput, PersonPrefs, PresenceSnapshot, RateState, Target,
    Urgency,
};
use rowboat_api::{AccountId, NotifyRules};
use rowboat_push::{Attention, Notification, Registration, notify_key};
use rowboat_push_send::{Delivery, Device, Priority, PushSendError};
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use crate::boot::Core;
use crate::notify::{Arrival, HOLD_MS};
use skein_view::Added;

/// Notification keys a ledger remembers.
pub(crate) const RECENT: usize = 1024;
/// Deliveries a ledger's outbox holds; the oldest go first.
pub(crate) const OUTBOX: usize = 256;
/// Pages a node that does not lead an account keeps for it.
pub(crate) const PENDING_PAGES: usize = 64;
/// A push not delivered within this is dropped.
pub(crate) const EXPIRE_MS: i64 = 60 * 60 * 1000;
/// Deliveries per account per round.
pub(crate) const ROUND: usize = 32;
/// Pushes one device may get in a burst, then one per [`DEVICE_REFILL_MS`].
pub(crate) const DEVICE_BURST: u32 = 10;
/// The refill of a device's bucket.
pub(crate) const DEVICE_REFILL_MS: i64 = 6_000;
/// Retries of a delivery the service could not take, before it is dropped.
pub(crate) const MAX_ATTEMPTS: u8 = 8;
/// How long a service may hold a push.
pub(crate) const TTL_SECS: u32 = 3600;
const LEDGER_VERSION: u8 = 1;

/// Where an account's ledger lives in the node's control records; moved at a handover.
pub(crate) fn ledger_path(account: &str) -> String {
    format!("rowboat/notified/{account}")
}

/// One delivery the leader decided and has not delivered yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Outgoing {
    pub key: [u8; 32],
    pub device: [u8; 32],
    pub payload: Vec<u8>,
    pub alert: bool,
    pub created_ms: i64,
    pub due_ms: i64,
    pub attempts: u8,
    pub link_tried: bool,
}

/// What the pipeline decided for one account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Ledger {
    pub v: u8,
    /// The journal checkpoint of the last page decided.
    pub cursor: u64,
    /// The notification keys decided last, oldest first.
    pub recent: VecDeque<[u8; 32]>,
    pub outbox: Vec<Outgoing>,
}

impl Ledger {
    fn remember(&mut self, key: [u8; 32]) {
        if !self.recent.contains(&key) {
            self.recent.push_back(key);
            while self.recent.len() > RECENT {
                self.recent.pop_front();
            }
        }
    }

    fn queue(&mut self, o: Outgoing) {
        self.outbox.push(o);
        if self.outbox.len() > OUTBOX {
            let drop = self.outbox.len() - OUTBOX;
            self.outbox.sort_by_key(|o| o.created_ms);
            self.outbox.drain(..drop);
        }
    }
}

pub(crate) async fn load(core: &Core, account: &str) -> Ledger {
    match core
        .local
        .control
        .get(&core.tenant, &ledger_path(account))
        .await
    {
        Ok(Some((bytes, _))) => rowboat_group::wire::decode::<Ledger>(&bytes)
            .ok()
            .filter(|l| l.v == LEDGER_VERSION)
            .unwrap_or_default(),
        _ => Ledger::default(),
    }
}

async fn save(core: &Core, account: &str, ledger: &mut Ledger) {
    ledger.v = LEDGER_VERSION;
    {
        let mut state = core
            .notifier
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if ledger.outbox.is_empty() {
            state.owed.remove(account);
        } else {
            state.owed.insert(account.to_owned());
        }
    }
    let _ = core
        .local
        .control
        .put(
            &core.tenant,
            &ledger_path(account),
            bytes::Bytes::from(rowboat_group::wire::encode(ledger)),
            skein_storage::Expect::Any,
        )
        .await;
    core.notifier.generation.fetch_add(1, Ordering::SeqCst);
}

/// A page of arrivals, the checkpoint it was committed at and when this node saw it.
#[derive(Debug, Clone)]
pub(crate) struct Page {
    pub checkpoint: u64,
    pub added: Vec<Added>,
    pub kept_ms: i64,
}

#[derive(Debug, Clone, Copy, Default)]
struct DeviceLimit {
    tokens: u32,
    at_ms: i64,
    backoff_until: i64,
    seen: bool,
}

impl DeviceLimit {
    fn refill(&mut self, now: i64) {
        if !self.seen {
            *self = Self {
                tokens: DEVICE_BURST,
                at_ms: now,
                backoff_until: self.backoff_until,
                seen: true,
            };
            return;
        }
        if now > self.at_ms {
            let earned = ((now - self.at_ms) / DEVICE_REFILL_MS) as u32;
            if earned > 0 {
                self.tokens = (self.tokens + earned).min(DEVICE_BURST);
                self.at_ms += i64::from(earned) * DEVICE_REFILL_MS;
            }
        }
    }

    fn take(&mut self, now: i64) -> bool {
        self.refill(now);
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }

    fn next(&self) -> i64 {
        self.at_ms + DEVICE_REFILL_MS
    }
}

/// The pipeline's memory: pages kept for accounts this node may lead next, accounts being
/// handed over, per-device limits, bento's rate state for pushes, and counters.
#[derive(Debug, Default)]
pub(crate) struct State {
    pending: BTreeMap<String, VecDeque<Page>>,
    stopped: BTreeSet<String>,
    devices: BTreeMap<[u8; 32], DeviceLimit>,
    rate: RateState,
    /// Devices whose registration a service refused for good.
    pub unregistered: BTreeSet<[u8; 32]>,
    /// Pushes delivered.
    pub delivered: u64,
    /// Accounts whose outbox holds deliveries, as far as this node wrote or read their ledger.
    owed: BTreeSet<String>,
    /// Every led account's ledger was read once since the node started.
    scanned: bool,
}

impl State {
    fn keep(&mut self, account: &str, page: Page) {
        if !self.pending.contains_key(account) && self.pending.len() >= 256 {
            return;
        }
        let q = self.pending.entry(account.to_owned()).or_default();
        q.push_back(page);
        while q.len() > PENDING_PAGES {
            q.pop_front();
        }
    }

    fn requeue(&mut self, account: &str, pages: Vec<Page>) {
        if pages.is_empty() {
            return;
        }
        let q = self.pending.entry(account.to_owned()).or_default();
        q.extend(pages);
        q.make_contiguous().sort_by_key(|p| p.checkpoint);
        while q.len() > PENDING_PAGES {
            q.pop_front();
        }
    }

    pub(crate) fn forget(&mut self, account: &str) {
        self.pending.remove(account);
        self.stopped.remove(account);
        self.owed.remove(account);
    }
}

fn may_push(core: &Core, account: &str) -> bool {
    core.leads(account)
        && !core
            .notifier
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stopped
            .contains(account)
}

/// Stops pushing for `account` before its state is offered at a handover: waits for the
/// pipeline's current round, so the offer carries everything it decided.
pub(crate) async fn stop(core: &Core, account: &str) {
    let _gate = core.notifier.gate.lock().await;
    core.notifier
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .stopped
        .insert(account.to_owned());
}

/// Lets the pipeline push for `account` again once this node holds its lease.
pub(crate) fn resume(core: &Core, account: &str) {
    let mut state = core
        .notifier
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    state.stopped.remove(account);
    state.owed.insert(account.to_owned());
}

/// A committed page of arrivals: decided now, after the pages waiting before it, when this node
/// leads the account; kept otherwise.
pub(crate) async fn arrived(core: &Core, account: &AccountId, checkpoint: u64, added: Vec<Added>) {
    let _gate = core.notifier.gate.lock().await;
    let page = Page {
        checkpoint,
        added,
        kept_ms: core.clock.now_ms(),
    };
    let leads = may_push(core, account.as_str());
    let pages = {
        let mut state = core
            .notifier
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !leads {
            state.keep(account.as_str(), page);
            return;
        }
        let mut pages: Vec<Page> = state
            .pending
            .remove(account.as_str())
            .map(Vec::from)
            .unwrap_or_default();
        pages.push(page);
        pages
    };
    process(core, account.as_str(), pages).await;
}

/// One round: pages kept for accounts this node leads now are decided, outboxes delivered.
pub(crate) async fn tick(core: &Core) {
    let _gate = core.notifier.gate.lock().await;
    decide_kept(core).await;
    deliver_owed(core).await;
}

/// Decides the pages kept for accounts this node leads now, those waiting for originals among
/// them.
pub(crate) async fn decide_held(core: &Core) {
    let _gate = core.notifier.gate.lock().await;
    decide_kept(core).await;
}

async fn decide_kept(core: &Core) {
    let waiting: Vec<String> = core
        .notifier
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pending
        .keys()
        .cloned()
        .collect();
    for account in waiting {
        if !may_push(core, &account) {
            continue;
        }
        let pages: Vec<Page> = core
            .notifier
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .remove(&account)
            .map(Vec::from)
            .unwrap_or_default();
        process(core, &account, pages).await;
    }
}

async fn deliver_owed(core: &Core) {
    let (scanned, owed) = {
        let mut state = core
            .notifier
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let seen = state.scanned;
        state.scanned = true;
        (seen, state.owed.clone())
    };
    for account in core.led_accounts().await {
        if !may_push(core, &account) || (scanned && !owed.contains(&account)) {
            continue;
        }
        let mut ledger = load(core, &account).await;
        if ledger.outbox.is_empty() {
            core.notifier
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .owed
                .remove(&account);
            continue;
        }
        if deliver(core, &mut ledger).await {
            save(core, &account, &mut ledger).await;
        }
    }
}

async fn settings_of(core: &Core, account: &str) -> (bool, Vec<String>) {
    let on = match AccountId::new(account.to_owned()) {
        Ok(id) => crate::api::meta_of(core, &id)
            .await
            .is_some_and(|m| m.notify && !m.removing),
        Err(_) => false,
    };
    let skipped = match skein_core::AccountId::new(account) {
        Ok(id) => core
            .accounts
            .get(&core.tenant, &id)
            .await
            .ok()
            .flatten()
            .map(|r| r.exclude)
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    (on, skipped)
}

async fn process(core: &Core, account: &str, mut pages: Vec<Page>) {
    let Ok(m) = core.group.membership() else {
        return;
    };
    let rules = core.notifier.rules(&m);
    let (on, skipped) = settings_of(core, account).await;
    let me = m.node();
    let devices: Vec<(PublicKey, Registration)> = core
        .notifier
        .registrations(&m)
        .into_iter()
        .filter(|(d, _)| *d != me)
        .collect();
    let now = core.clock.now_ms();
    let mut ledger = load(core, account).await;
    pages.sort_by_key(|p| p.checkpoint);
    let mut changed = false;
    let mut waiting = Vec::new();
    let Ok(id) = AccountId::new(account.to_owned()) else {
        return;
    };
    for page in pages {
        if !waiting.is_empty() {
            waiting.push(page);
            continue;
        }
        if page.checkpoint <= ledger.cursor {
            continue;
        }
        let arrivals = crate::notify::resolve(core, &id, &page.added).await;
        if arrivals.iter().any(|a| a.original_missing) && now.saturating_sub(page.kept_ms) < HOLD_MS
        {
            waiting.push(page);
            continue;
        }
        let decided = {
            let mut state = core
                .notifier
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            decide(
                account,
                &arrivals,
                &rules,
                on,
                &skipped,
                &mut state.rate,
                now,
                &ledger.recent,
            )
        };
        for (key, notification) in decided {
            ledger.remember(key);
            let Some(n) = notification else {
                continue;
            };
            for (device, reg) in &devices {
                let Ok(public) = reg.public() else {
                    continue;
                };
                let node = device.to_bytes();
                match rowboat_push::seal(&public, &node, &n) {
                    Ok(payload) => ledger.queue(Outgoing {
                        key,
                        device: node,
                        payload,
                        alert: n.attention() == Attention::Alert,
                        created_ms: now,
                        due_ms: now,
                        attempts: 0,
                        link_tried: false,
                    }),
                    Err(e) => debug!(error = %e, "a notification could not be sealed"),
                }
            }
        }
        ledger.cursor = page.checkpoint;
        changed = true;
    }
    if !waiting.is_empty() {
        debug!(
            pages = waiting.len(),
            "pages wait for originals before they are decided"
        );
        core.notifier
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .requeue(account, waiting);
    }
    if !changed {
        return;
    }
    save(core, account, &mut ledger).await;
    if deliver(core, &mut ledger).await {
        save(core, account, &mut ledger).await;
    }
}

fn category(tags: &[String]) -> Option<&str> {
    tags.iter().find_map(|t| t.strip_prefix("category."))
}

/// What the person's rules and bento's policy say about each arrival of a page, as one device
/// (a phone) would be notified: `(key, Some(notification))` for an alert, `(key, None)` for
/// mail that does not push (mail still missing its original among it: its sender, alias and
/// tags are unknown). Arrivals whose key is in `recent` or earlier in the page are left out.
/// Pure apart from `rate`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decide(
    account: &str,
    arrivals: &[Arrival],
    rules: &NotifyRules,
    on: bool,
    skipped: &[String],
    rate: &mut RateState,
    now_ms: i64,
    recent: &VecDeque<[u8; 32]>,
) -> Vec<([u8; 32], Option<Notification>)> {
    let mut settings = crate::notify::settings(account, on, skipped);
    crate::notify::apply_rules(&mut settings, rules);
    let (weekday, minute) = rules.local_time(now_ms);
    let clock = LocalClock {
        now_ms,
        weekday,
        minute,
    };
    let person = PersonPrefs::default();
    let presence = PresenceSnapshot::default();
    let mut out: Vec<([u8; 32], Option<Notification>)> = Vec::new();
    for a in arrivals {
        let key = notify_key(account, &a.message).0;
        if recent.contains(&key) || out.iter().any(|(k, _)| *k == key) {
            continue;
        }
        let class = category(&a.tags);
        if a.original_missing || crate::notify::is_muted(account, a, rules) {
            out.push((key, None));
            continue;
        }
        let message = crate::notify::notice(account, a, now_ms);
        let decision = bento_notify::decide_in_place(
            &NotifyInput {
                message: &message,
                settings: &settings,
                person: &person,
                presence: &presence,
                clock,
                target: Target::Phone,
            },
            rate,
        );
        let alert = decision.action == NotifyAction::Alert && decision.urgency > Urgency::Passive;
        if !alert {
            out.push((key, None));
            continue;
        }
        let sender = if decision.show.sender_name {
            match (a.sender_name.as_deref(), a.sender_domain.as_deref()) {
                (Some(name), Some(domain)) if decision.show.sender_domain => {
                    Some(format!("{name} ({domain})"))
                }
                (Some(name), _) => Some(name.to_owned()),
                (None, Some(domain)) => Some(domain.to_owned()),
                (None, None) => None,
            }
        } else {
            None
        };
        let n = Notification::new(
            account,
            &a.message,
            class,
            sender.as_deref(),
            Attention::Alert,
            a.received_at.max(0),
        )
        .ok();
        out.push((key, n));
    }
    out
}

/// Delivers what is due in `ledger`'s outbox (at most [`ROUND`]); returns whether it changed.
async fn deliver(core: &Core, ledger: &mut Ledger) -> bool {
    let Ok(m) = core.group.membership() else {
        return false;
    };
    let now = core.clock.now_ms();
    let mut entries = std::mem::take(&mut ledger.outbox);
    entries.sort_by_key(|e| (e.due_ms, e.created_ms));
    let before = entries.clone();
    let mut keep = Vec::new();
    let mut gone: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut sent = 0;
    for mut e in entries {
        if gone.contains(&e.device) || now.saturating_sub(e.created_ms) > EXPIRE_MS {
            continue;
        }
        if sent >= ROUND || e.due_ms > now {
            keep.push(e);
            continue;
        }
        let Ok(device) = PublicKey::from_bytes(&e.device) else {
            continue;
        };
        let Some(reg) = core.notifier.registration(&m, &device) else {
            continue;
        };
        {
            let mut state = core
                .notifier
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let limit = state.devices.entry(e.device).or_default();
            if limit.backoff_until > now {
                e.due_ms = limit.backoff_until;
                keep.push(e);
                continue;
            }
            if !limit.take(now) {
                e.due_ms = limit.next();
                keep.push(e);
                continue;
            }
        }
        sent += 1;
        match send(core, &reg, &mut e).await {
            Ok(()) => {
                core.notifier
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .delivered += 1;
            }
            Err(PushSendError::Unregistered) => {
                info!(
                    platform = reg.platform.as_str(),
                    "a push service no longer knows a device; withdrawing its registration"
                );
                gone.insert(e.device);
                core.notifier
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .unregistered
                    .insert(e.device);
                let _ = super::withdraw(core, device, &reg).await;
            }
            Err(PushSendError::RateLimited { retry_after_ms }) => {
                let until = now.saturating_add(retry_after_ms as i64);
                core.notifier
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .devices
                    .entry(e.device)
                    .or_default()
                    .backoff_until = until;
                e.due_ms = until;
                keep.push(e);
            }
            Err(err @ (PushSendError::Unavailable { .. } | PushSendError::Offline))
                if e.attempts < MAX_ATTEMPTS =>
            {
                e.attempts += 1;
                let hint = match err {
                    PushSendError::Unavailable { retry_after_ms } => retry_after_ms,
                    _ => None,
                };
                let backoff = hint
                    .map(|ms| ms as i64)
                    .unwrap_or_else(|| 5_000i64 << e.attempts.min(7));
                e.due_ms = now.saturating_add(backoff);
                keep.push(e);
            }
            Err(other) => super::warn_kind(other),
        }
    }
    keep.retain(|e| !gone.contains(&e.device));
    ledger.outbox = keep;
    ledger.outbox != before
}

async fn send(core: &Core, reg: &Registration, e: &mut Outgoing) -> Result<(), PushSendError> {
    let collapse: String = e.key[..16].iter().map(|b| format!("{b:02x}")).collect();
    let delivery = Delivery {
        device: Device {
            platform: reg.platform,
            token: &reg.token,
            topic: reg.topic.as_deref(),
            node: e.device,
        },
        payload: &e.payload,
        collapse_id: Some(&collapse),
        priority: if e.alert {
            Priority::High
        } else {
            Priority::Normal
        },
        ttl_secs: TTL_SECS,
    };
    let link_only = reg.platform == rowboat_push::Platform::Link;
    if link_only || !e.link_tried {
        e.link_tried = true;
        match core.notifier.link.deliver(&delivery).await {
            Ok(()) => return Ok(()),
            Err(err) if link_only => return Err(err),
            Err(_) => {}
        }
    }
    match (
        core.notifier.senders.for_platform(reg.platform),
        core.notifier.gateway.as_ref(),
    ) {
        (Some(sender), _) => sender.deliver(&delivery).await,
        (None, Some(g)) if reg.gateway.is_some() => g.sender.deliver(&delivery).await,
        (None, _) => Err(PushSendError::Unsupported),
    }
}

#[cfg(test)]
mod tests;
