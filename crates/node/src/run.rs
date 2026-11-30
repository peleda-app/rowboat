use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use baton_lease::{Leases, Liveness};
use rowboat_api::{AccountId, DomainState, Health, NodeEvent};
use skein_accounts::{Directory, OAuthClients, Senders, TenantRegistry};
use skein_core::{AccountHealth, CommandBody, DomainStatus};
use skein_engine::{Engine, RunConfig, SendPolicy};
use skein_keyring::KeyScope;
use skein_oauth::{OAuthError, TokenAnswer, TokenEndpoint};
use skein_storage::{Expect, ObjectKey};
use skein_view::{Follower, Timing};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::boot::{Core, Node};
use crate::events::{Chore, Observer};
use crate::parser::ContentParser;

/// OAuth is not offered in phase 1: every token request fails without a connection.
pub(crate) struct NoTokens;

#[async_trait]
impl TokenEndpoint for NoTokens {
    async fn post_form(&self, _: &str, _: &[(String, String)]) -> Result<TokenAnswer, OAuthError> {
        Err(OAuthError::Connection("OAuth is not available".into()))
    }
}

impl Node {
    /// Runs one blob cache pass now (it also runs on its own at the cache's interval): indexes
    /// what is stored, copies new blobs to the backup tier and evicts what is past the limits
    /// and comes back. `None` when neither a cache nor a backup tier is configured.
    pub async fn maintain_blobs(
        &self,
    ) -> Option<Result<crate::BlobCacheReport, rowboat_api::NodeError>> {
        let blobs = self.core.blobs.clone()?;
        Some(
            crate::blobs::maintain(&self.core, &blobs)
                .await
                .map_err(crate::errors::storage),
        )
    }

    /// Starts the engine, the follower and the node's housekeeping. Calling it again does
    /// nothing.
    pub async fn start(&self) {
        let Some(chores) = self.chores.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        let core = self.core.clone();
        let timing = core.profile.timing();
        let mut tasks = Vec::new();
        load_sends(&core).await;

        let liveness: Arc<dyn Liveness> = core.arbiter.clone();
        let leases: Arc<dyn Leases> = core.arbiter.clone();
        let profile = baton_lease::NodeProfile {
            node: baton_core::NodeId::new(core.node_id.clone()).expect("an identity's id"),
            class: core.group.certified_class(),
            weight: 1,
            can_run: core.can_run.load(std::sync::atomic::Ordering::SeqCst),
        };
        let engine = Engine::new(core.storage.clone(), leases, core.signal.clone(), profile)
            .with_lease_hooks(Arc::new(crate::handover::NodeHooks {
                core: Arc::downgrade(&core),
            }))
            .without_message_inspection()
            .with_senders(Arc::new(Senders::new(
                core.accounts.clone(),
                core.tokens.clone(),
                OAuthClients::new(),
                core.providers.send.clone(),
            )))
            .with_send_policy(SendPolicy {
                undo_ms: timing.undo_ms,
                ..SendPolicy::default()
            });
        let _ = core.engine.set(engine.clone());
        let weak = Arc::downgrade(&core);
        core.arbiter.on_change(move || {
            if let Some(c) = weak.upgrade() {
                if let Some(e) = c.engine.get() {
                    e.lapse();
                }
                c.group.raise(rowboat_api::GroupEvent::LeadersChanged);
            }
        });
        let directory = Arc::new(
            Directory::new(
                TenantRegistry::new(core.objects.clone()),
                core.accounts.clone(),
                core.tokens.clone(),
                OAuthClients::new(),
                core.providers.mail.clone(),
            )
            .with_pim(core.providers.pim.clone()),
        );
        let mut run = RunConfig::new(liveness);
        run.nodes = skein_core::coordination::group(&core.tenant);
        crate::leases::refresh_eligibility(&core).await;
        run.eligible = Some(Arc::new(crate::leases::LeadEligible(Arc::downgrade(&core))));
        run.heartbeat = timing.heartbeat;
        run.interval = timing.interval;
        run.stop_wait = timing.shutdown;
        run.push = core.push.as_ref().map(|p| skein_engine::PushConfig {
            renewer: Arc::new(skein_push::Renewer::new(skein_push::PushRegistry::new(
                p.registry.clone(),
                core.storage.control.clone(),
            ))),
            public_url: p.public_url.clone(),
            gmail_topic: p.gmail_topic.clone(),
        });
        let mut stop = self.stop.subscribe();
        tasks.push(tokio::spawn(async move {
            skein_engine::run(engine, directory, run, async move {
                let _ = stop.wait_for(|s| *s).await;
            })
            .await;
        }));

        let parser = Arc::new(ContentParser::new(
            core.content.clone(),
            core.spam.clone(),
            core.category.clone(),
            Arc::new(crate::parser::AccountReceivers::new(
                core.accounts.clone(),
                core.storage.control.clone(),
                core.tenant.clone(),
            )),
            crate::aliases::forwarders(&core),
            crate::proposals::Proposer::new(core.local.control.clone(), core.tenant.clone())
                .map(Arc::new),
            core.original.permits.clone(),
        ));
        let observer = Arc::new(Observer {
            hub: core.hub.clone(),
            overlay: core.overlay.clone(),
            sends: core.sends.clone(),
            accepts: core.accepts.clone(),
            chores: core.chores.clone(),
            synced: core.synced.clone(),
        });
        {
            let store = core.store.clone();
            let rows = tokio::task::spawn_blocking(move || store.accounts())
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            let mut synced = core.synced.lock().unwrap_or_else(|e| e.into_inner());
            synced.extend(
                rows.into_iter()
                    .filter(|r| r.first_sync_completed)
                    .map(|r| r.account),
            );
        }
        let follower = Follower::new(
            core.storage.clone(),
            core.tenant.clone(),
            core.store.clone(),
        )
        .with_signal(core.signal.clone())
        .with_parser(parser)
        .with_observer(observer);
        let follow_timing = Timing {
            poll: timing.poll,
            safety: timing.poll * 60,
        };
        tasks.push(tokio::spawn(
            follower.run(follow_timing, self.stop.subscribe()),
        ));

        tasks.push(tokio::spawn(housekeeping(
            core.clone(),
            chores,
            timing.heartbeat,
            self.stop.subscribe(),
        )));
        if let Some(relays) = core.group.relays() {
            let _ = relays.set_group(core.tenant.as_str().as_bytes()).await;
            let hint_tick = match core.profile {
                crate::Profile::Test(t) => t.poll,
                _ => crate::relay::HINT_EVERY,
            };
            tasks.push(tokio::spawn(crate::relay::follow_hint(
                core.group.clone(),
                hint_tick,
                self.stop.subscribe(),
            )));
            if core.relay.tickets.is_some() {
                let tick = match core.profile {
                    crate::Profile::Test(t) => t.poll,
                    _ => Duration::from_secs(60),
                };
                tasks.push(tokio::spawn(crate::relay::keep_ticket(
                    Arc::downgrade(&core),
                    relays,
                    tick,
                    self.stop.subscribe(),
                )));
            }
        }
        let group = core.group.clone();
        let group_every = match core.profile {
            crate::Profile::Test(t) => t.poll * 4,
            _ => crate::group::SYNC_EVERY,
        };
        let mut group_stop = self.stop.subscribe();
        tasks.push(tokio::spawn(async move {
            group.renew().await;
            group.sync_now().await;
            let mut tick = tokio::time::interval(group_every);
            tick.tick().await;
            loop {
                let stopped = tokio::select! {
                    _ = tick.tick() => false,
                    r = group_stop.wait_for(|s| *s) => {
                        drop(r);
                        true
                    }
                };
                if stopped {
                    break;
                }
                group.renew().await;
                group.sync_now().await;
            }
            group.shutdown().await;
        }));
        {
            let arbiter = core.arbiter.clone();
            let records = Arc::downgrade(&core);
            let wake = arbiter.woken();
            let every = timing.heartbeat;
            let mut stop = self.stop.subscribe();
            tasks.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(every);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = tick.tick() => {}
                        _ = wake.notified() => {}
                        r = stop.wait_for(|s| *s) => {
                            drop(r);
                            break;
                        }
                    }
                    if let Some(core) = records.upgrade() {
                        crate::push::ensure_loaded(&core).await;
                        if let Ok(m) = core.group.membership() {
                            arbiter.follow_group_takeover(core.notifier.takeover(&m));
                        }
                    }
                    arbiter.watch_round().await;
                }
            }));
        }
        let (tick, rounds) = match core.profile {
            crate::Profile::Desktop | crate::Profile::Server => {
                (Duration::from_secs(2), timing.rounds)
            }
            crate::Profile::Phone => (timing.poll, timing.rounds),
            crate::Profile::Test(t) => (t.poll, t.rounds),
        };
        tasks.push(tokio::spawn(crate::sync::run(
            core.clone(),
            tick,
            rounds,
            self.stop.subscribe(),
        )));
        if core.blind.config.is_some() {
            tasks.push(tokio::spawn(crate::blind::flows::run(
                core.clone(),
                self.stop.subscribe(),
            )));
        }
        if let Some(blobs) = core.blobs.clone() {
            let weak = Arc::downgrade(&core);
            let mut stop = self.stop.subscribe();
            tasks.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(blobs.every());
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = tick.tick() => {}
                        r = stop.wait_for(|s| *s) => {
                            drop(r);
                            break;
                        }
                    }
                    let Some(core) = weak.upgrade() else { break };
                    match crate::blobs::maintain(&core, &blobs).await {
                        Ok(r) if r.evicted > 0 || r.backed_up > 0 => info!(
                            evicted = r.evicted,
                            evicted_bytes = r.evicted_bytes,
                            backed_up = r.backed_up,
                            kept = r.kept,
                            blobs = r.blobs,
                            "blob cache"
                        ),
                        Ok(_) => {}
                        Err(e) => warn!(error = %e, "blob cache pass failed"),
                    }
                }
            }));
        }
        for meta in crate::api::all_metas(&core).await.unwrap_or_default() {
            if meta.removing {
                spawn_removal(core.clone(), meta.account.clone());
            }
        }
        tasks.push(tokio::spawn(crate::push::run(
            core.clone(),
            tick,
            match core.profile {
                crate::Profile::Test(_) => 10,
                _ => 150,
            },
            self.stop.subscribe(),
        )));
        tasks.push(tokio::spawn(crate::withdraw::run(
            core.clone(),
            self.stop.subscribe(),
        )));
        tasks.push(tokio::spawn(crate::activity::run(
            core.clone(),
            self.stop.subscribe(),
        )));
        tasks.push(tokio::spawn(watch_revocation(
            core.clone(),
            self.stop.subscribe(),
        )));
        info!(node = %core.node_id, "node started");
        self.tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(tasks);
    }

    /// On the group's server: stops arbitrating the group's leases for good and sends every
    /// device a signed leaving notice, so they take the accounts over under a fallback arbiter at
    /// once instead of after the takeover delay (GROUP.md, "When the server is silent"). Call it
    /// after handing the accounts back ([`Node::set_can_run`]) and before [`Node::shutdown`].
    /// The notice tells the devices this server released everything, so they repeat even what
    /// cannot be repeated: while this node still leads an account or a worker of one still runs
    /// (the hand-back did not finish), nothing is sent and the devices fall back by silence.
    /// Returns whether the notice went out; on any other node it does nothing and returns false.
    /// The next start believes the devices that took over meanwhile.
    pub async fn announce_leaving(&self) -> bool {
        if !self
            .hand_back(self.core.profile.timing().heartbeat * 2)
            .await
        {
            warn!("not announcing the leave: the hand-back did not finish");
            return false;
        }
        self.core.arbiter.announce_leaving().await
    }

    /// Before this device sleeps (question 47): stops running, releases every account it leads
    /// at a clean point with its state offered to the devices that may lead it, waiting at most
    /// `within`, then stops arbitrating for the group. In a group of devices only, it then tells
    /// the other devices with a signed notice that it released its accounts, so a device that can
    /// run (the strongest one, a phone in the foreground) takes them while this one sleeps; the
    /// accounts it wrote last go back to it once it runs again ([`Node::wake`]). In a group with a
    /// server the server takes them. Returns whether every account was released in time; the
    /// notice goes out only then. With nobody to hand to (a group of one device) it changes
    /// nothing and returns false.
    pub async fn prepare_sleep(&self, within: Duration) -> bool {
        let core = &self.core;
        if !core.arbiter.shared() {
            return false;
        }
        core.can_run
            .store(false, std::sync::atomic::Ordering::SeqCst);
        if let Some(e) = core.engine.get() {
            e.set_can_run(false);
        }
        if core.arbiter.device_mode()
            && let Ok(m) = core.group.membership()
        {
            let me = m.node();
            for meta in crate::api::all_metas(core).await.unwrap_or_default() {
                let Ok(account) = skein_core::AccountId::new(meta.account.as_str()) else {
                    continue;
                };
                if let (Some(w), fence) = crate::leases::head_writer(core, &account).await
                    && w == me
                {
                    core.arbiter.mark_home(account.as_str(), me, fence);
                }
            }
        }
        let done = self.hand_back(within).await;
        let mut let_go = Vec::new();
        if core.arbiter.device_mode()
            && let Ok(m) = core.group.membership()
        {
            let me = m.node();
            for meta in crate::api::all_metas(core).await.unwrap_or_default() {
                let Ok(account) = skein_core::AccountId::new(meta.account.as_str()) else {
                    continue;
                };
                if core.leads(account.as_str()) {
                    continue;
                }
                if let (Some(w), fence) = crate::leases::head_writer(core, &account).await
                    && w == me
                {
                    let_go.push((account, fence));
                }
            }
        }
        core.arbiter.set_runnable(false);
        core.arbiter.watch_round().await;
        for (account, fence) in let_go {
            core.arbiter.mark_slept(account.as_str(), fence).await;
        }
        if done && core.arbiter.device_mode() {
            core.arbiter.announce_asleep().await;
        }
        info!(done, "ready to sleep");
        done
    }

    /// After [`Node::prepare_sleep`]: catches up first (asks the peers for the newest heads of
    /// every account, waiting at most `within`), then runs again, so the accounts that went to
    /// another device while this one slept come back through a cooperative handover with that
    /// device's newest state, never by fetching again. An account this device let go to another
    /// one stays with the other devices, kept across restarts, until this device holds a head
    /// above the one it let go at, every other device answered with nothing newer, or the person
    /// takes it over by hand ([`rowboat_api::NodeApi::take_over_from`]); it never continues
    /// from its own stale head while the device that led meanwhile is out of reach.
    pub async fn wake(&self, within: Duration) {
        self.core.arbiter.woke();
        self.core.blind.flows.recheck_snapshots();
        if let Ok(r) = self.core.replication() {
            let _ = tokio::time::timeout(within, r.round()).await;
        }
        crate::leases::refresh_eligibility(&self.core).await;
        self.set_can_run(true);
        info!("awake");
    }

    /// Waits at most `within` for the hand-back that [`Node::set_can_run`]`(false)` started:
    /// every account this node leads handed over and no worker of one still running. Returns
    /// whether that finished; `false` at once while this node can run, since it would take the
    /// accounts again. For a phone before the system suspends it, so a background round ends
    /// with nothing led and nothing running.
    pub async fn hand_back(&self, within: Duration) -> bool {
        if self.core.can_run.load(std::sync::atomic::Ordering::SeqCst) {
            return false;
        }
        let Ok(metas) = crate::api::all_metas(&self.core).await else {
            return false;
        };
        let accounts: Vec<skein_core::AccountId> = metas
            .into_iter()
            .filter_map(|m| skein_core::AccountId::new(m.account.as_str()).ok())
            .collect();
        let busy = |core: &Core| {
            accounts
                .iter()
                .filter(|a| {
                    core.leads(a.as_str())
                        || core
                            .engine
                            .get()
                            .is_some_and(|e| e.has_worker(&core.tenant, a))
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        let waiting = busy(&self.core);
        if !waiting.is_empty()
            && let Some(engine) = self.core.engine.get()
        {
            let settle = futures::future::join_all(
                waiting.iter().map(|a| engine.let_go(&self.core.tenant, a)),
            );
            let _ = tokio::time::timeout(within, settle).await;
        }
        let busy = busy(&self.core);
        if !busy.is_empty() {
            warn!(
                accounts = busy.len(),
                "the hand-back did not finish in time"
            );
        }
        busy.is_empty()
    }

    /// Stops the engine (which releases every lease it holds and aborts a worker still busy
    /// after the profile's shutdown time, 30 s on the desktop), the follower and housekeeping,
    /// aborting any of them still running after twice that time, then ends the node's background
    /// work (a removal resumes on the next start) and closes the data directory once the storage
    /// calls in progress finish. When this returns the directory can be opened again; this node
    /// and its `NodeApi` handles answer storage errors from then on.
    pub async fn shutdown(&self) {
        self.stop_tasks().await;
        self.core.directory.close().await;
        info!(node = %self.core.node_id, "node stopped");
    }

    pub(crate) async fn stop_tasks(&self) {
        let _ = self.stop.send(true);
        let tasks: Vec<_> =
            std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        let limit = self.core.profile.timing().shutdown * 2;
        for task in tasks {
            crate::tasks::join_within(task, limit).await;
        }
        self.core.arbiter.stop().await;
        self.core.group.shutdown().await;
        self.core.background.stop().await;
    }

    /// Ends the node as a crash would: every task is aborted at once, no lease is released and
    /// nothing is handed over, then the link and the data directory close. For the tests of a
    /// holder that disappears.
    #[cfg(feature = "testing")]
    pub async fn kill_for_tests(&self) {
        let _ = self.stop.send(true);
        let tasks: Vec<_> =
            std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }
        self.core.arbiter.stop().await;
        self.core.group.shutdown().await;
        self.core.background.stop().await;
        self.core.directory.close().await;
    }
}

async fn watch_revocation(core: Arc<Core>, mut stop: tokio::sync::watch::Receiver<bool>) {
    use futures::StreamExt;
    let mut events = core.group.subscribe();
    let mut fired = false;
    let mut fire = |core: &Core| {
        if fired {
            return;
        }
        fired = true;
        warn!("this node was revoked; it stops leading");
        core.can_run
            .store(false, std::sync::atomic::Ordering::SeqCst);
        core.arbiter.set_runnable(false);
        if let Some(e) = core.engine.get() {
            e.set_can_run(false);
        }
        core.group.lost.fire();
    };
    if core.group.membership().is_ok_and(|m| m.is_revoked()) {
        fire(&core);
    }
    loop {
        tokio::select! {
            e = events.next() => match e {
                Some(rowboat_api::GroupEvent::NodeRevoked) => fire(&core),
                Some(_) => {}
                None => break,
            },
            r = stop.wait_for(|s| *s) => {
                drop(r);
                break;
            }
        }
    }
}

async fn load_sends(core: &Core) {
    if let Ok(r) = core.replication() {
        for p in r.pending().into_iter().filter(|p| p.send) {
            core.sends.add(&p.queue);
        }
        for queue in r.sends().await.unwrap_or_default() {
            core.sends.add(&queue);
        }
    }
    for meta in crate::api::all_metas(core).await.unwrap_or_default() {
        let Ok(account) = skein_core::AccountId::new(meta.account.as_str()) else {
            continue;
        };
        if let Ok(pending) = core
            .storage
            .commands
            .pending(&core.tenant, &account, 1000)
            .await
        {
            for c in pending {
                if c.body.is_send() {
                    core.sends.add(c.id.as_str());
                }
            }
        }
    }
}

fn health(h: Option<AccountHealth>) -> Health {
    match h {
        None => Health::Unknown,
        Some(AccountHealth::Healthy) => Health::Healthy,
        Some(AccountHealth::ReauthRequired) => Health::ReauthRequired,
        Some(AccountHealth::Throttled) => Health::Throttled,
        Some(AccountHealth::Degraded) => Health::Degraded,
    }
}

pub(crate) fn domain(d: &DomainStatus) -> DomainState {
    DomainState {
        outcome: serde_json::to_value(d.outcome)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "other".into()),
        last_ok_at: d.last_ok_at.map(|t| t.0),
        last_error_at: d.last_error_at.map(|t| t.0),
    }
}

/// The account's status as the API shows it, from the engine's status record.
pub(crate) async fn status_of(
    core: &Core,
    account: &AccountId,
) -> (Health, Option<DomainState>, Option<DomainState>) {
    let Ok(id) = skein_core::AccountId::new(account.as_str()) else {
        return (Health::Unknown, None, None);
    };
    match skein_engine::load_status(&*core.storage.control, &core.tenant, &id).await {
        Ok(Some(s)) => (
            health(s.health()),
            s.mail.as_ref().map(domain),
            s.send.as_ref().map(domain),
        ),
        _ => (Health::Unknown, None, None),
    }
}

async fn housekeeping(
    core: Arc<Core>,
    mut chores: mpsc::Receiver<Chore>,
    every: Duration,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            chore = chores.recv() => match chore {
                Some(Chore::SendDone { command, sent }) => {
                    if let Err(e) = crate::api::settle_draft(&core, &command, sent).await {
                        warn!(command = %command, error = %e, "settling a draft failed");
                    }
                    if let Ok(r) = core.replication() {
                        r.forget_send(&command).await;
                    }
                }
                Some(Chore::Settled { account, command, sent }) => {
                    if core.leads(account.as_str())
                        && let Err(e) = crate::api::settle_draft(&core, &command, sent).await
                    {
                        warn!(command = %command, error = %e, "settling a draft failed");
                    }
                }
                Some(Chore::Accepted { account, command, done }) => {
                    let settled = crate::proposals::settle_accept(
                        &*core.local.control,
                        &core.tenant,
                        &account,
                        &command,
                        done,
                    )
                    .await;
                    if let Err(e) = settled {
                        warn!(command = %command, error = %e, "settling an accept failed");
                    }
                }
                Some(Chore::Arrived { account, checkpoint, added }) => {
                    crate::notify::arrived(&core, account, checkpoint, added).await;
                }
                Some(Chore::Filled { .. }) => crate::notify::release(&core).await,
                None => break,
            },
            _ = tick.tick() => {
                core.overlay.expire(core.clock.now_ms());
                refresh_statuses(&core).await;
            }
        }
        if *stop.borrow() {
            break;
        }
    }
}

async fn refresh_statuses(core: &Core) {
    for meta in crate::api::all_metas(core).await.unwrap_or_default() {
        if meta.removing {
            continue;
        }
        let (health, mail, send) = status_of(core, &meta.account).await;
        let fingerprint = format!("{health:?}{mail:?}{send:?}");
        let changed = {
            let mut cache = core.statuses.lock().unwrap_or_else(|e| e.into_inner());
            cache.insert(meta.account.to_string(), fingerprint.clone()) != Some(fingerprint)
        };
        if changed {
            core.hub.send(NodeEvent::AccountStatus {
                account: meta.account.clone(),
                health,
                mail,
                send,
            });
        }
    }
}

/// Finishes removing an account in the background, once the engine let go of it.
pub(crate) fn spawn_removal(core: Arc<Core>, account: AccountId) {
    if !core
        .removing
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(account.to_string())
    {
        return;
    }
    let task_core = core.clone();
    task_core.background.spawn(async move {
        if let (Some(engine), Ok(id)) = (
            core.engine.get(),
            skein_core::AccountId::new(account.as_str()),
        ) {
            engine.let_go(&core.tenant, &id).await;
        }
        match remove_now(&core, &account).await {
            Ok(blobs) => info!(account = %account, blobs, "account removed"),
            Err(e) => {
                warn!(account = %account, error = %e, "removing an account failed; retried on the next start")
            }
        }
        core.removing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(account.as_str());
        core.hub.send(NodeEvent::AccountsChanged);
    });
}

async fn remove_now(core: &Core, account: &AccountId) -> Result<u64, rowboat_api::NodeError> {
    let id = skein_core::AccountId::new(account.as_str())
        .map_err(|_| rowboat_api::NodeError::Internal)?;
    let store = core.store.clone();
    let name = account.to_string();
    let mut named = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let s = store.clone();
        let n = name.clone();
        let a = after.clone();
        let page = tokio::task::spawn_blocking(move || s.blobs_of(&n, a.as_deref(), 1000))
            .await
            .map_err(|_| rowboat_api::NodeError::Internal)?
            .map_err(crate::errors::view)?;
        let full = page.len() == 1000;
        after = page.last().cloned();
        named.extend(page);
        if !full {
            break;
        }
    }
    match skein_accounts::admin::delete_account(&core.accounts, &core.tokens, &core.tenant, &id)
        .await
    {
        Ok(()) | Err(skein_accounts::admin::AdminError::NotFound) => {}
        Err(_) => return Err(rowboat_api::NodeError::Storage),
    }
    core.keyring
        .destroy(&KeyScope::account_of(&core.tenant, &id))
        .await
        .map_err(|_| rowboat_api::NodeError::Storage)?;
    core.local
        .log
        .purge_account(&core.tenant, &id)
        .await
        .map_err(crate::errors::storage)?;
    skein_storage::purge_account(&*core.objects, &core.tenant, &id)
        .await
        .map_err(crate::errors::storage)?;
    crate::push::forget_account(core, id.as_str()).await;
    crate::aliases::forget_account(core, account).await?;
    crate::proposals::forget_account(&*core.local.control, &core.tenant, account).await?;
    {
        let group = skein_core::coordination::group(&core.tenant);
        let key = skein_core::coordination::lease_key(&id);
        let arbiter: &dyn Leases = &*core.arbiter;
        if let Ok(Some(lease)) = arbiter.holder(&group, &key).await
            && lease.node.as_str() == core.node_id
        {
            arbiter
                .release(&lease)
                .await
                .map_err(|_| rowboat_api::NodeError::Storage)?;
        }
        if !core.arbiter.shared() {
            let forgotten = core
                .arbiter
                .local()
                .forget(&group, &key)
                .await
                .map_err(|_| rowboat_api::NodeError::Storage)?;
            if !forgotten {
                warn!(account = %account, "the account's lease is still held; its record stays");
            }
        }
    }
    let s = store.clone();
    let n = name.clone();
    tokio::task::spawn_blocking(move || s.forget_account(&n))
        .await
        .map_err(|_| rowboat_api::NodeError::Internal)?
        .map_err(crate::errors::view)?;

    let mut kept: BTreeSet<String> = BTreeSet::new();
    for meta in crate::api::all_metas(core).await? {
        if meta.account == *account {
            continue;
        }
        let Ok(other) = skein_core::AccountId::new(meta.account.as_str()) else {
            continue;
        };
        for c in core
            .storage
            .commands
            .pending(&core.tenant, &other, 10_000)
            .await
            .map_err(crate::errors::storage)?
        {
            if let CommandBody::Send { blob, .. } | CommandBody::Append { blob, .. } = c.body {
                kept.insert(blob.to_hex());
            }
        }
    }
    let mut swept = 0;
    for blob in named {
        if kept.contains(&blob) {
            continue;
        }
        let s = store.clone();
        let b = blob.clone();
        let known = tokio::task::spawn_blocking(move || s.knows_blob(&b))
            .await
            .map_err(|_| rowboat_api::NodeError::Internal)?
            .map_err(crate::errors::view)?;
        if known {
            continue;
        }
        let Ok(key) = ObjectKey::tenant(&core.tenant)
            .join("blobs")
            .and_then(|k| k.join(&blob))
        else {
            continue;
        };
        core.objects
            .delete(&key, Expect::Any)
            .await
            .map_err(crate::errors::storage)?;
        swept += 1;
    }
    crate::api::delete_meta(core, account).await?;
    Ok(swept)
}
