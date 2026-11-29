use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use baton_core::GroupId;
use baton_lease::{Liveness, preferred};
use futures::StreamExt;
use skein_core::{AccountId, TenantId, Timestamp, coordination};
use skein_mail::{MailError, MailProvider};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::{AccountConfig, Engine, EngineError};

/// An account the node may sync, with its provider.
#[derive(Clone)]
pub struct AccountEntry {
    /// How to sync it.
    pub config: AccountConfig,
    /// Where its mail is.
    pub provider: Arc<dyn MailProvider>,
    /// Where its calendars and contacts are, when they are synced.
    pub pim: Option<Arc<dyn skein_pim::PimProvider>>,
}

/// Where the engine learns which accounts exist. Implementations open sealed credentials and
/// build providers; the engine never sees credentials.
#[async_trait]
pub trait AccountDirectory: Send + Sync {
    /// Every account to consider. Called again every `RunConfig::rescan`.
    async fn accounts(&self) -> Result<Vec<AccountEntry>, EngineError>;
}

/// Why an [`AccountObserver`] failed: a short text with ids and kinds only, never content,
/// addresses or secrets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ObserverError(pub String);

/// Work that follows an account's run on the node that owns it, such as delivering webhooks.
///
/// Called by the account's worker after every successful run (commands, then sync, then
/// maintenance), one observer after another, while the node still owns the account. Two calls
/// for the same account never overlap. A failure is logged and never fails or delays the
/// worker beyond the call itself.
#[async_trait]
pub trait AccountObserver: Send + Sync {
    /// The account's worker finished a successful run.
    async fn after_run(&self, tenant: &TenantId, account: &AccountId) -> Result<(), ObserverError>;
}

/// How a node runs.
#[derive(Clone)]
pub struct RunConfig {
    /// Where nodes announce they are alive: the same liveness the engine's leases judge holders
    /// by, answering for every tenant's group what it answers for `nodes` (as
    /// [`crate::OneGroupLiveness`] does), so that the node chosen to own an account can hold it.
    pub liveness: Arc<dyn Liveness>,
    /// The group the node heartbeats in and reads live nodes from, once per heartbeat.
    /// [`crate::NODES_GROUP`] by default.
    pub nodes: GroupId,
    /// Time between heartbeats and lease checks.
    pub heartbeat: Duration,
    /// Time between syncs of an account when its provider cannot push.
    pub interval: Duration,
    /// Longest wait after repeated failures.
    pub max_backoff: Duration,
    /// Snapshots and compaction after successful syncs.
    pub maintenance: crate::Maintenance,
    /// Called after every successful run of an account, in order. Empty by default.
    pub observers: Vec<Arc<dyn AccountObserver>>,
    /// How long shutdown waits for workers to finish what they are doing before aborting them;
    /// `run` returns only once every worker has been dropped. 30 s by default.
    pub stop_wait: Duration,
    /// Push subscriptions at providers that call back (Gmail, Graph), when the node has a
    /// public address. Without it, accounts are watched or polled as before.
    pub push: Option<PushConfig>,
    /// Which live nodes may lead which account; every live node by default.
    pub eligible: Option<Arc<dyn crate::Eligible>>,
}

/// How a node keeps provider push subscriptions alive.
#[derive(Clone)]
pub struct PushConfig {
    /// Subscribes and renews, recording subscriptions in the push registry.
    pub renewer: Arc<skein_push::Renewer>,
    /// The node's public address, such as `https://skein.example.com`.
    pub public_url: String,
    /// The Pub/Sub topic Gmail publishes to, when Gmail push is set up.
    pub gmail_topic: Option<String>,
}

impl RunConfig {
    /// Heartbeats in [`crate::NODES_GROUP`] every 10 s, syncs every 5 min without push, backoff up
    /// to 15 min.
    pub fn new(liveness: Arc<dyn Liveness>) -> Self {
        Self {
            liveness,
            nodes: GroupId::new(crate::NODES_GROUP).expect("constant"),
            heartbeat: Duration::from_secs(10),
            interval: Duration::from_secs(300),
            max_backoff: Duration::from_secs(900),
            maintenance: crate::Maintenance::default(),
            observers: Vec::new(),
            stop_wait: Duration::from_secs(30),
            push: None,
            eligible: None,
        }
    }
}

type Key = (TenantId, AccountId);

#[derive(Default)]
pub(crate) struct Running(watch::Sender<RunState>);

#[derive(Default)]
struct RunState {
    begun: u64,
    done: u64,
    live: HashSet<Key>,
    leaving: HashSet<Key>,
    ended: bool,
}

impl Running {
    pub(crate) fn has(&self, key: &Key) -> bool {
        let s = self.0.borrow();
        !s.ended && (s.live.contains(key) || s.leaving.contains(key))
    }

    pub(crate) async fn let_go(&self, key: &Key) {
        let mut rx = self.0.subscribe();
        let target = rx.borrow_and_update().begun + 1;
        let _ = rx
            .wait_for(|s| {
                s.ended || (s.done >= target && !s.live.contains(key) && !s.leaving.contains(key))
            })
            .await;
    }
}

struct Worker {
    stop: watch::Sender<bool>,
    handle: JoinHandle<()>,
    shape: Shape,
    stopping: bool,
}

type Shape = (Option<Vec<String>>, Vec<String>, bool);

fn shape(entry: &AccountEntry) -> Shape {
    (
        entry.config.include.clone(),
        entry.config.exclude.clone(),
        entry.pim.is_some(),
    )
}

/// Runs the node until `shutdown` completes: heartbeats with the engine's profile, picks the
/// accounts it should own with [`baton_lease::preferred`] over live nodes (the strongest class
/// first, then weighted rendezvous hashing), and keeps one worker per owned account that syncs on
/// push, on command hints and on the interval, with backoff on errors. A worker whose account's
/// `include` or `exclude` changed in the directory, or whose calendars and contacts were turned
/// on or off, is stopped and started again with the new entry on a later tick, never running
/// beside its successor.
///
/// The engine stops acting on its leases once its heartbeats have not succeeded for the liveness
/// time-to-live less a fifth; workers then end and start again after the next successful
/// heartbeat, and a run still working with a lease taken before the lapse never reaches a provider
/// again. An account the node should no longer own is released once its worker has stopped, in
/// a task of its own so a slow [`crate::LeaseHooks::releasing`] never delays heartbeats (no new
/// worker starts for the account until the release is done); so is the lease of a worker that
/// ended on its own (a lapse) once the node no longer wants its account, which otherwise stayed
/// in the arbiter's record while the node kept heartbeating; and on shutdown every lease the node
/// still holds is released. A worker still busy
/// [`RunConfig::stop_wait`] after shutdown began is aborted; `run` returns once every worker has
/// been dropped, so nothing it started holds the engine's storage any more.
pub async fn run(
    engine: Engine,
    directory: Arc<dyn AccountDirectory>,
    config: RunConfig,
    shutdown: impl Future<Output = ()>,
) {
    let mut workers: HashMap<Key, Worker> = HashMap::new();
    let mut leaving: Vec<(Key, JoinHandle<()>)> = Vec::new();
    let mut releasing: tokio::task::JoinSet<Key> = tokio::task::JoinSet::new();
    let mut released: HashSet<Key> = HashSet::new();
    let mut ended: HashSet<Key> = HashSet::new();
    let running = engine.running.clone();
    running.0.send_modify(|s| s.ended = false);
    engine
        .holding
        .arm(crate::lease::valid_for(config.liveness.ttl_ms()));
    let mut tick = tokio::time::interval(config.heartbeat);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = tick.tick() => {}
        }
        workers.retain(|k, w| {
            let done = w.handle.is_finished();
            if done {
                ended.insert(k.clone());
            }
            !done
        });
        running
            .0
            .send_modify(|s| s.live.retain(|k| workers.contains_key(k)));
        let (gone, still): (Vec<_>, Vec<_>) = leaving.drain(..).partition(|(_, h)| h.is_finished());
        leaving = still;
        for (key, _) in gone {
            let engine = engine.clone();
            released.insert(key.clone());
            releasing.spawn(async move {
                engine.release(&key.0, &key.1).await;
                key
            });
        }
        while let Some(done) = releasing.try_join_next() {
            if let Ok(key) = done {
                released.remove(&key);
                running.0.send_modify(|s| {
                    s.leaving.remove(&key);
                });
            }
        }
        let started = Instant::now();
        if let Err(e) = config
            .liveness
            .heartbeat(
                &config.nodes,
                &engine.profile(),
                baton_core::Timestamp::now(),
            )
            .await
        {
            warn!(error = %e, "heartbeat failed");
            continue;
        }
        engine.holding.beat(started);
        let alive = match config
            .liveness
            .alive(&config.nodes, baton_core::Timestamp::now())
            .await
        {
            Ok(a) => a,
            Err(e) => {
                warn!(error = %e, "liveness unavailable");
                continue;
            }
        };
        let mut pass = 0;
        running.0.send_modify(|s| {
            s.begun += 1;
            pass = s.begun;
        });
        let entries = match directory.accounts().await {
            Ok(e) => e,
            Err(e) => {
                warn!(error = %e, "account directory unavailable");
                continue;
            }
        };
        let mut wanted = HashMap::new();
        for entry in entries {
            let key = (entry.config.tenant.clone(), entry.config.account.clone());
            let candidates: Vec<_> = match &config.eligible {
                None => alive.clone(),
                Some(e) => alive
                    .iter()
                    .filter(|p| e.may_lead(&key.0, &key.1, &p.node))
                    .cloned()
                    .collect(),
            };
            let mine = preferred(
                &coordination::group(&key.0),
                &coordination::lease_key(&key.1),
                &candidates,
            )
            .is_some_and(|p| &p.node == engine.node());
            if mine {
                wanted.insert(key, entry);
            }
        }
        for key in std::mem::take(&mut ended) {
            if wanted.contains_key(&key)
                || workers.contains_key(&key)
                || released.contains(&key)
                || leaving.iter().any(|(k, _)| *k == key)
            {
                continue;
            }
            let engine = engine.clone();
            released.insert(key.clone());
            running.0.send_modify(|s| {
                s.leaving.insert(key.clone());
            });
            releasing.spawn(async move {
                engine.release(&key.0, &key.1).await;
                key
            });
        }
        let unwanted: Vec<Key> = workers
            .keys()
            .filter(|k| !wanted.contains_key(*k))
            .cloned()
            .collect();
        for key in unwanted {
            if let Some(w) = workers.remove(&key) {
                let _ = w.stop.send(true);
                running.0.send_modify(|s| {
                    s.leaving.insert(key.clone());
                });
                leaving.push((key, w.handle));
            }
        }
        for (key, entry) in wanted {
            if leaving.iter().any(|(k, _)| *k == key) || released.contains(&key) {
                continue;
            }
            let shape = shape(&entry);
            if let Some(w) = workers.get_mut(&key) {
                if !w.stopping && w.shape != shape {
                    let _ = w.stop.send(true);
                    w.stopping = true;
                }
                continue;
            }
            let (stop, stopped) = watch::channel(false);
            let handle = tokio::spawn(worker(engine.clone(), entry, config.clone(), stopped));
            workers.insert(
                key,
                Worker {
                    stop,
                    handle,
                    shape,
                    stopping: false,
                },
            );
        }
        running.0.send_modify(|s| {
            s.done = pass;
            s.live = workers.keys().cloned().collect();
        });
    }
    info!(workers = workers.len(), "node stopping");
    for w in workers.values() {
        let _ = w.stop.send(true);
    }
    let deadline = tokio::time::Instant::now() + config.stop_wait;
    let ending = workers
        .drain()
        .map(|(key, w)| (key, w.handle))
        .chain(leaving.drain(..));
    for (key, mut handle) in ending {
        if tokio::time::timeout_at(deadline, &mut handle)
            .await
            .is_err()
        {
            warn!(account = %key.1, "a worker did not stop in time; aborted");
            handle.abort();
            let _ = handle.await;
        }
        engine.release(&key.0, &key.1).await;
    }
    while tokio::time::timeout_at(deadline, releasing.join_next())
        .await
        .is_ok_and(|r| r.is_some())
    {}
    releasing.abort_all();
    while releasing.join_next().await.is_some() {}
    running.0.send_modify(|s| {
        s.live.clear();
        s.ended = true;
    });
}

async fn worker(
    engine: Engine,
    entry: AccountEntry,
    config: RunConfig,
    mut stop: watch::Receiver<bool>,
) {
    let account = entry.config.account.clone();
    let group = coordination::group(&entry.config.tenant);
    let command_hints = engine
        .signal
        .subscribe(&group, &crate::wake_topic(&account))
        .await
        .ok();
    let push_hints = engine
        .signal
        .subscribe(&group, &skein_push::hint_topic(&account))
        .await
        .ok();
    let mut hints = match (command_hints, push_hints) {
        (Some(c), Some(p)) => Some(futures::stream::select(c, p).boxed()),
        (Some(c), None) => Some(c),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    };
    let mut failures: u32 = 0;
    let mut epochs = engine.holding.epochs();
    loop {
        if *stop.borrow() {
            return;
        }
        epochs.borrow_and_update();
        let mut next_due = None;
        let result = async {
            next_due = engine
                .run_commands(&entry.config, &*entry.provider)
                .await?
                .next_due;
            engine.sync_account(&entry.config, &*entry.provider).await
        }
        .await;
        let wait = match result {
            Ok(_) => {
                failures = 0;
                if let Err(e) = engine
                    .maintain(&entry.config.tenant, &account, &config.maintenance)
                    .await
                {
                    warn!(%account, error = %e, "maintenance failed");
                }
                for observer in &config.observers {
                    if let Err(e) = observer.after_run(&entry.config.tenant, &account).await {
                        warn!(%account, error = %e, "account observer failed");
                    }
                }
                if let Some(push) = &config.push {
                    keep_push(push, &entry, &account).await;
                }
                if let Some(pim) = &entry.pim {
                    let mut pim_config = entry.config.clone();
                    pim_config.include = None;
                    pim_config.exclude = Vec::new();
                    if let Err(e) = engine.run_pim_commands(&pim_config, &**pim).await {
                        warn!(%account, error = %e, "calendar and contact commands failed");
                    }
                    if let Err(e) = engine.sync_collections(&pim_config, &**pim).await {
                        warn!(%account, error = %e, "calendar and contact sync failed");
                    }
                }
                None
            }
            Err(EngineError::NotOwner) => {
                debug!(%account, "lost the lease");
                engine.holding.forget(&entry.config.tenant, &account);
                return;
            }
            Err(EngineError::Mail(MailError::Throttled { retry_after })) => {
                failures += 1;
                Some(retry_after.unwrap_or_else(|| backoff(failures, config.max_backoff)))
            }
            Err(e) => {
                failures += 1;
                warn!(%account, error = %e, failures, "account run failed");
                Some(backoff(failures, config.max_backoff))
            }
        };
        if let Some(wait) = wait {
            tokio::select! {
                _ = stop.changed() => return,
                _ = tokio::time::sleep(wait) => continue,
            }
        }
        let mut watch = match entry.provider.watch(&[]).await {
            Ok(w) => w,
            Err(e) => {
                debug!(%account, error = %e, "watch unavailable");
                None
            }
        };
        let pushed = async {
            match watch.as_mut() {
                Some(w) => w.next().await.map(|_| ()).map_err(|_| ()),
                None => std::future::pending().await,
            }
        };
        let hinted = async {
            match hints.as_mut() {
                Some(h) => {
                    h.next().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let sleep = match next_due {
            Some(at) => {
                let ms = (at.0 - skein_core::Timestamp::now().0).max(0) as u64;
                config.interval.min(Duration::from_millis(ms))
            }
            None => config.interval,
        };
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(sleep) => {}
            _ = pushed => {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            _ = hinted => {}
            _ = epochs.changed() => {}
        }
    }
}

async fn keep_push(push: &PushConfig, entry: &AccountEntry, account: &AccountId) {
    let tenant = &entry.config.tenant;
    let now = Timestamp::now();
    match push
        .renewer
        .registry()
        .due_for_renewal(tenant, account, now)
        .await
    {
        Ok(false) => return,
        Ok(true) => {}
        Err(e) => {
            debug!(%account, error = %e, "push registry unavailable");
            return;
        }
    }
    let client_state = match skein_push::random_client_state() {
        Ok(c) => c,
        Err(e) => {
            warn!(%account, error = %e, "no random bytes for a push subscription");
            return;
        }
    };
    let target = skein_mail::PushTarget {
        url: skein_push::graph_url(&push.public_url),
        client_state,
        gmail_topic: push.gmail_topic.clone(),
    };
    if let Err(e) = push
        .renewer
        .ensure(&*entry.provider, tenant, account, &target, now)
        .await
    {
        debug!(%account, error = %e, "push subscription not kept");
    }
}

fn backoff(failures: u32, max: Duration) -> Duration {
    let secs = 5u64.saturating_mul(1u64 << failures.min(10));
    Duration::from_secs(secs).min(max)
}

#[cfg(test)]
mod observer_tests {
    use std::sync::Mutex;

    use baton_state_memory::MemoryState;
    use skein_core::Seq;
    use skein_mail::testing::FakeMail;
    use skein_storage::Storage;
    use skein_storage_memory::MemoryObjects;

    use super::*;
    use crate::AccountConfig;
    use crate::test_support::{leases_over, profile, signal};

    struct One(AccountEntry);

    #[async_trait]
    impl AccountDirectory for One {
        async fn accounts(&self) -> Result<Vec<AccountEntry>, EngineError> {
            Ok(vec![self.0.clone()])
        }
    }

    struct PimSwitch(Mutex<AccountEntry>);

    #[async_trait]
    impl AccountDirectory for PimSwitch {
        async fn accounts(&self) -> Result<Vec<AccountEntry>, EngineError> {
            Ok(vec![self.0.lock().unwrap().clone()])
        }
    }

    #[tokio::test]
    async fn turning_calendars_on_and_off_restarts_the_worker_with_them() {
        let storage = Storage::over(Arc::new(MemoryObjects::new()));
        let (leases, liveness) = leases_over(Arc::new(MemoryState::new()), 5_000, None);
        let engine = Engine::new(storage.clone(), leases, signal(), profile("n1"));
        let fake = FakeMail::new();
        fake.fill("INBOX", 1, 100);
        let pim = skein_pim::testing::FakePim::standard();
        let tenant = TenantId::new("t").unwrap();
        let account = AccountId::new("box").unwrap();
        let entry = AccountEntry {
            config: AccountConfig::new(tenant.clone(), account.clone()),
            provider: Arc::new(fake),
            pim: None,
        };
        let directory = Arc::new(PimSwitch(Mutex::new(entry)));
        let mut config = RunConfig::new(liveness);
        config.heartbeat = Duration::from_millis(20);
        config.interval = Duration::from_millis(50);
        let (d, p) = (directory.clone(), pim.clone());
        run(engine, directory, config, async move {
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(p.connects(), 0, "off: never asked");
            d.0.lock().unwrap().pim = Some(Arc::new(p.clone()));
            for _ in 0..250 {
                if p.connects() > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(p.connects() > 0, "on: the restarted worker syncs calendars");
            d.0.lock().unwrap().pim = None;
            let mut quiet = 0;
            let mut last = p.connects();
            for _ in 0..250 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                let now = p.connects();
                quiet = if now == last { quiet + 1 } else { 0 };
                last = now;
                if quiet >= 10 {
                    break;
                }
            }
            assert!(quiet >= 10, "off again: the worker stops asking");
        })
        .await;
    }

    #[derive(Default)]
    struct Seen {
        calls: Mutex<Vec<(TenantId, AccountId, Seq)>>,
        storage: Mutex<Option<Storage>>,
    }

    #[async_trait]
    impl AccountObserver for Seen {
        async fn after_run(
            &self,
            tenant: &TenantId,
            account: &AccountId,
        ) -> Result<(), ObserverError> {
            let storage = self.storage.lock().unwrap().clone().unwrap();
            let head = storage.log.head(tenant, account).await.unwrap();
            self.calls
                .lock()
                .unwrap()
                .push((tenant.clone(), account.clone(), head));
            Err(ObserverError("observer failures are only logged".into()))
        }
    }

    #[tokio::test]
    async fn observers_run_after_each_successful_run() {
        let storage = Storage::over(Arc::new(MemoryObjects::new()));
        let (leases, liveness) = leases_over(Arc::new(MemoryState::new()), 5_000, None);
        let engine = Engine::new(storage.clone(), leases, signal(), profile("n1"));
        let fake = FakeMail::new();
        fake.fill("INBOX", 3, 100);
        let tenant = TenantId::new("t").unwrap();
        let account = AccountId::new("box").unwrap();
        let directory = Arc::new(One(AccountEntry {
            config: AccountConfig::new(tenant.clone(), account.clone()),
            provider: Arc::new(fake),
            pim: None,
        }));
        let seen = Arc::new(Seen::default());
        *seen.storage.lock().unwrap() = Some(storage.clone());
        let mut config = RunConfig::new(liveness);
        config.heartbeat = Duration::from_millis(20);
        config.interval = Duration::from_millis(50);
        config.observers.push(seen.clone());
        let watcher = seen.clone();
        run(engine, directory, config, async move {
            for _ in 0..200 {
                if watcher.calls.lock().unwrap().len() >= 2 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let calls = seen.calls.lock().unwrap().clone();
        assert!(
            calls.len() >= 2,
            "the worker kept running after a failing observer"
        );
        let (t, a, head) = &calls[0];
        assert_eq!((t, a), (&tenant, &account));
        assert!(head.0 >= 3, "observers run after the sync is journaled");
    }

    struct Flaky {
        inner: Arc<dyn Liveness>,
        failing: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl Liveness for Flaky {
        async fn heartbeat(
            &self,
            group: &GroupId,
            profile: &baton_lease::NodeProfile,
            now: baton_core::Timestamp,
        ) -> Result<(), baton_lease::LeaseError> {
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(baton_lease::LeaseError::Unavailable);
            }
            self.inner.heartbeat(group, profile, now).await
        }

        async fn alive(
            &self,
            group: &GroupId,
            now: baton_core::Timestamp,
        ) -> Result<Vec<baton_lease::NodeProfile>, baton_lease::LeaseError> {
            self.inner.alive(group, now).await
        }

        fn ttl_ms(&self) -> u64 {
            self.inner.ttl_ms()
        }
    }

    async fn head_reaches(storage: &Storage, t: &TenantId, a: &AccountId, at_least: u64) -> bool {
        for _ in 0..150 {
            if storage.log.head(t, a).await.unwrap().0 >= at_least {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    fn one_account(fake: &FakeMail) -> (Arc<One>, TenantId, AccountId) {
        let tenant = TenantId::new("t").unwrap();
        let account = AccountId::new("box").unwrap();
        let directory = Arc::new(One(AccountEntry {
            config: AccountConfig::new(tenant.clone(), account.clone()),
            provider: Arc::new(fake.clone()),
            pim: None,
        }));
        (directory, tenant, account)
    }

    #[tokio::test]
    async fn every_lease_is_released_on_shutdown() {
        let storage = Storage::over(Arc::new(MemoryObjects::new()));
        let (leases, liveness) = leases_over(Arc::new(MemoryState::new()), 5_000, None);
        let engine = Engine::new(storage.clone(), leases.clone(), signal(), profile("n1"));
        let fake = FakeMail::new();
        fake.fill("INBOX", 3, 100);
        let (directory, tenant, account) = one_account(&fake);
        let mut config = RunConfig::new(liveness);
        config.heartbeat = Duration::from_millis(20);
        config.interval = Duration::from_millis(50);
        let watched = storage.clone();
        let (t, a) = (tenant.clone(), account.clone());
        run(engine, directory, config, async move {
            assert!(head_reaches(&watched, &t, &a, 3).await);
        })
        .await;
        let group = coordination::group(&tenant);
        let key = coordination::lease_key(&account);
        assert!(
            leases.holder(&group, &key).await.unwrap().is_none(),
            "a stopped node holds nothing"
        );
        let next = leases
            .acquire(&group, &key, &profile("n2"))
            .await
            .unwrap()
            .expect("another node takes the account at once");
        assert!(next.fence.0 > 0);
    }

    #[tokio::test]
    async fn a_node_whose_heartbeats_fail_stops_acting_until_they_succeed_again() {
        let storage = Storage::over(Arc::new(MemoryObjects::new()));
        let (leases, liveness) = leases_over(Arc::new(MemoryState::new()), 200, None);
        let flaky = Arc::new(Flaky {
            inner: liveness,
            failing: std::sync::atomic::AtomicBool::new(false),
        });
        let engine = Engine::new(storage.clone(), leases, signal(), profile("n1"));
        let held = engine.holding.clone();
        let fake = FakeMail::new();
        fake.fill("INBOX", 3, 100);
        let (directory, tenant, account) = one_account(&fake);
        let mut config = RunConfig::new(flaky.clone());
        config.heartbeat = Duration::from_millis(20);
        config.interval = Duration::from_millis(30);
        let watched = storage.clone();
        let (t, a) = (tenant.clone(), account.clone());
        let control = flaky.clone();
        run(engine, directory, config, async move {
            assert!(head_reaches(&watched, &t, &a, 3).await);
            control
                .failing
                .store(true, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert!(!held.held(), "the lease is given up on this node's side");
            let before = watched.log.head(&t, &a).await.unwrap();
            fake.fill("INBOX", 2, 100);
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(
                watched.log.head(&t, &a).await.unwrap(),
                before,
                "nothing is written while heartbeats fail"
            );
            control
                .failing
                .store(false, std::sync::atomic::Ordering::SeqCst);
            assert!(
                head_reaches(&watched, &t, &a, before.0 + 2).await,
                "work resumes after a successful heartbeat"
            );
        })
        .await;
    }

    struct Switch(AccountEntry, std::sync::atomic::AtomicBool);

    #[async_trait]
    impl AccountDirectory for Switch {
        async fn accounts(&self) -> Result<Vec<AccountEntry>, EngineError> {
            if self.1.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(vec![self.0.clone()])
            } else {
                Ok(Vec::new())
            }
        }
    }

    async fn eventually<F: FnMut() -> bool>(mut f: F) {
        while !f() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn letting_go_waits_for_a_busy_worker_and_its_release() {
        let storage = Storage::over(Arc::new(MemoryObjects::new()));
        let (leases, liveness) = leases_over(Arc::new(MemoryState::new()), 60_000, None);
        let engine = Engine::new(storage.clone(), leases.clone(), signal(), profile("n1"));
        let handle = engine.clone();
        let fake = FakeMail::new();
        fake.fill("INBOX", 3, 100);
        let tenant = TenantId::new("t").unwrap();
        let account = AccountId::new("box").unwrap();
        let directory = Arc::new(Switch(
            AccountEntry {
                config: AccountConfig::new(tenant.clone(), account.clone()),
                provider: Arc::new(fake.clone()),
                pim: None,
            },
            std::sync::atomic::AtomicBool::new(true),
        ));
        let mut config = RunConfig::new(liveness);
        config.heartbeat = Duration::from_millis(10);
        config.interval = Duration::from_secs(3600);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let switch = directory.clone();
        let runner = tokio::spawn(run(engine, directory, config, async move {
            let _ = stopped.await;
        }));
        let group = coordination::group(&tenant);
        let key = coordination::lease_key(&account);
        let watched = storage.clone();
        let (t, a) = (tenant.clone(), account.clone());
        let mut head = 0;
        while head < 3 {
            head = watched.log.head(&t, &a).await.unwrap().0;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let hold = fake.hold();
        fake.fill("INBOX", 1, 100);
        eventually(|| fake.waiting() == 1).await;
        switch.1.store(false, std::sync::atomic::Ordering::SeqCst);
        let begun = handle.running.0.borrow().begun;
        let waiter = {
            let (h, t, a) = (handle.clone(), tenant.clone(), account.clone());
            tokio::spawn(async move { h.let_go(&t, &a).await })
        };
        eventually(|| handle.running.0.borrow().done >= begun + 3).await;
        assert!(
            !waiter.is_finished(),
            "the worker is still inside a session of the removed account"
        );
        assert!(
            handle
                .running
                .0
                .borrow()
                .leaving
                .contains(&(tenant.clone(), account.clone()))
        );
        assert_eq!(
            leases.holder(&group, &key).await.unwrap().map(|l| l.node),
            Some(skein_core::NodeId::new("n1").unwrap())
        );

        drop(hold);
        waiter.await.unwrap();
        assert!(
            leases.holder(&group, &key).await.unwrap().is_none(),
            "the lease is released before letting go resolves"
        );
        handle.let_go(&tenant, &account).await;
        let _ = stop.send(());
        runner.await.unwrap();
        handle.let_go(&tenant, &account).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_worker_stuck_past_the_stop_wait_is_dropped_before_run_returns() {
        let storage = Storage::over(Arc::new(MemoryObjects::new()));
        let (leases, liveness) = leases_over(Arc::new(MemoryState::new()), 60_000, None);
        let engine = Engine::new(storage.clone(), leases.clone(), signal(), profile("n1"));
        let fake = FakeMail::new();
        fake.fill("INBOX", 1, 100);
        let (directory, tenant, account) = one_account(&fake);
        let mut config = RunConfig::new(liveness);
        config.heartbeat = Duration::from_millis(10);
        config.interval = Duration::from_secs(3600);
        config.stop_wait = Duration::from_millis(50);
        let watched = storage.clone();
        let (t, a) = (tenant.clone(), account.clone());
        let held = fake.clone();
        run(engine, directory, config, async move {
            while watched.log.head(&t, &a).await.unwrap().0 < 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let hold = held.hold();
            held.fill("INBOX", 1, 100);
            eventually(|| held.waiting() == 1).await;
            std::mem::forget(hold);
        })
        .await;
        assert_eq!(
            fake.waiting(),
            0,
            "the stuck session was dropped with its worker"
        );
        assert!(
            leases
                .holder(
                    &coordination::group(&tenant),
                    &coordination::lease_key(&account)
                )
                .await
                .unwrap()
                .is_none(),
            "its lease is released"
        );
    }
}
