use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use baton_lease::NodeClass;
use baton_state::StateStore;
use bytes::Bytes;
use rinse_mail::Content;
use rowboat_api::NodeApi;
use rowboat_category::Categorizer;
use rowboat_discover::{DiscoverySource, Prober};
use rowboat_endpoint::Endpoints;
use rowboat_keystore::{KeyClass, KeyName, Keystore, KeystoreError, Secret};
use rowboat_spam::SpamFilter;
use skein_accounts::{Accounts, TenantRegistry};
use skein_core::TenantId;
use skein_keyring::Keyring;
use skein_keyring_local::LocalKeyring;
use skein_storage::{ControlState, Expect, ObjectKey, Objects, Storage, StorageError};
use skein_storage_fs::{FsObjects, OpenError};
use skein_storage_sealed::SealedObjects;
use skein_view::Store;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::info;
use zeroize::Zeroizing;

use crate::clock::{Clock, SystemClock};
use crate::events::{Chore, Hub, Sends};
use crate::overlay::Overlay;
use crate::providers::Providers;
use crate::records::{self, NodeRecord};

const IDENTITY: &str = "rowboat.identity";
const MASTER: &str = "rowboat.master";
pub(crate) const NODE_KEM: &str = "rowboat.node-kem";
pub(crate) const MEMBER: &str = "rowboat.member";
pub(crate) const RECOVERY: &str = "rowboat.recovery-pending";

/// The keystore items a node keeps: its identity and master key, its KEM key, the member key
/// (desktops and phones) and the recovery roots until the person wrote them down. Deleting the
/// identity and master key makes every sealed object of its data directory unreadable: an app
/// starting over deletes all of them first.
pub const KEY_NAMES: [&str; 5] = [IDENTITY, MASTER, NODE_KEM, MEMBER, RECOVERY];
const OBJECTS_CONTEXT: &str = "rowboat-node objects v1";
const KEYRING_CONTEXT: &str = "rowboat-node keyring v1";

/// Timing of the test profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestTiming {
    /// Between engine heartbeats and status reads.
    pub heartbeat: Duration,
    /// Between syncs of an account without push.
    pub interval: Duration,
    /// Between follower rounds.
    pub poll: Duration,
    /// The send undo window in milliseconds.
    pub undo_ms: i64,
    /// How long shutdown waits for the engine's workers before aborting them (the node's other
    /// tasks get twice this).
    pub shutdown: Duration,
    /// A replication round (asking peers for heads) every this many follower polls, the first
    /// poll included; never with 0 (a node that cannot dial its peers).
    pub rounds: u32,
    /// The fallback timing; two lease times-to-live (eight heartbeats each) when `None`.
    pub fallback: Option<crate::FallbackTiming>,
}

/// How the node runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// A desktop: IMAP and SMTP, 10 s heartbeats, syncs every 120 s without push, a 10 s undo
    /// window, at most 2 renders in flight.
    Desktop,
    /// The headless server (`apps/rowboat`, one node per tenant): the desktop's timing, IMAP and
    /// SMTP, discovery from the table only (a server never adds accounts itself).
    Server,
    /// A phone (app MOBILE.md, "The phone node profile"): pairs as `Phone` unless
    /// [`NodeBuilder::class`] says otherwise, 15 s heartbeats (a lease held by a phone suspended
    /// without notice lapses within 45 s), syncs every 300 s without push, 15 s follower polls, a
    /// replication round every 20 polls, a 10 s undo window, a 10 s shutdown budget (the hand-back
    /// on suspension), one render in flight, and a ten-minute takeover delay so desktops take
    /// over a silent server's accounts first. While it cannot run ([`Node::set_can_run`]) it
    /// never arbitrates for the group nor leads.
    Phone,
    /// Tests: providers from [`NodeBuilder::providers`] (Skein's fakes), fast timing.
    Test(TestTiming),
}

impl Profile {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Server => "server",
            Self::Phone => "phone",
            Self::Test(_) => "test",
        }
    }

    pub(crate) fn timing(&self) -> TestTiming {
        match self {
            Self::Desktop | Self::Server => TestTiming {
                heartbeat: Duration::from_secs(10),
                interval: Duration::from_secs(120),
                poll: Duration::from_secs(5),
                undo_ms: 10_000,
                shutdown: Duration::from_secs(30),
                rounds: 150,
                fallback: None,
            },
            Self::Phone => TestTiming {
                heartbeat: Duration::from_secs(15),
                interval: Duration::from_secs(300),
                poll: Duration::from_secs(15),
                undo_ms: 10_000,
                shutdown: Duration::from_secs(10),
                rounds: 20,
                fallback: None,
            },
            Self::Test(t) => *t,
        }
    }

    /// Bytes of Original views kept in memory.
    pub(crate) fn view_cache_bytes(&self) -> usize {
        match self {
            Self::Phone => 16 << 20,
            _ => 64 << 20,
        }
    }

    pub(crate) fn content_workers(&self) -> usize {
        match self {
            Self::Phone => 1,
            _ => 2,
        }
    }

    /// The class a node of this profile pairs as when [`NodeBuilder::class`] was not called.
    pub(crate) fn default_class(&self) -> NodeClass {
        match self {
            Self::Phone => NodeClass::Phone,
            _ => NodeClass::Desktop,
        }
    }

    /// The fallback timing by default: a five-minute takeover delay (ten minutes on a phone), or
    /// two lease times-to-live (eight heartbeats each) in the test profile.
    pub(crate) fn fallback(&self) -> crate::FallbackTiming {
        match self {
            Self::Desktop | Self::Server => crate::FallbackTiming::after(Duration::from_secs(300)),
            Self::Phone => crate::FallbackTiming::after(Duration::from_secs(600)),
            Self::Test(t) => t
                .fallback
                .unwrap_or_else(|| crate::FallbackTiming::after(t.heartbeat * 16)),
        }
    }
}

/// Why the node could not be built. Carries no path, secret or platform text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// A required service was not given.
    #[error("missing {0}")]
    Missing(&'static str),
    /// The data directory cannot be created or used.
    #[error("the data directory is not usable")]
    DataDir,
    /// Another process holds the data directory.
    #[error("the data directory is in use by another process")]
    Locked,
    /// The data directory holds something that is not this node's.
    #[error("the data directory is not empty")]
    NotEmpty,
    /// The node record exists but a key is missing or does not open the data. A new key would
    /// orphan every sealed object, so the node never makes one: the app asks the person to
    /// unlock the keychain and retry, or to start over.
    #[error("the node's keys are lost")]
    KeysLost,
    /// The keystore is locked; retry after the device or keychain is unlocked.
    #[error("the keystore is locked")]
    KeystoreLocked,
    /// The keystore failed or refused.
    #[error("the keystore failed")]
    Keystore,
    /// Storage failed.
    #[error("storage failed")]
    Storage,
    /// The mail database failed.
    #[error("the mail database failed")]
    Database,
    /// A hook could not be built (bento's tables).
    #[error("a hook is unavailable")]
    Hook,
    /// The push gateway's settings are not usable.
    #[error("the push gateway settings are not usable")]
    PushGateway,
    /// The portal ticket settings are not usable (an endpoint that is not an HTTPS origin).
    #[error("the portal ticket settings are not usable")]
    PortalTickets,
}

impl From<StorageError> for BuildError {
    fn from(_: StorageError) -> Self {
        Self::Storage
    }
}

fn default_discovery(profile: Profile) -> Vec<Arc<dyn DiscoverySource>> {
    let mut sources: Vec<Arc<dyn DiscoverySource>> =
        vec![Arc::new(rowboat_discover_table::TableSource)];
    if matches!(profile, Profile::Desktop | Profile::Phone) {
        if let Ok(https) = rowboat_discover_net::Https::new() {
            sources.push(Arc::new(
                rowboat_discover_autoconfig::AutoconfigSource::new(Arc::new(https)),
            ));
        }
        if let Ok(resolver) = rowboat_discover_net::UdpResolver::system() {
            sources.push(Arc::new(rowboat_discover_srv::SrvSource::new(Arc::new(
                resolver,
            ))));
        }
    }
    sources
}

/// Builds a [`Node`]. The app hands in everything platform-specific.
pub struct NodeBuilder {
    profile: Profile,
    data_dir: Option<PathBuf>,
    keystore: Option<Arc<dyn Keystore>>,
    content: Option<Arc<dyn Content>>,
    spam: Option<Arc<dyn SpamFilter>>,
    category: Option<Arc<dyn Categorizer>>,
    discovery: Option<Vec<Arc<dyn DiscoverySource>>>,
    prober: Option<Arc<dyn Prober>>,
    providers: Option<Providers>,
    roots: skein_core::TlsRoots,
    clock: Arc<dyn Clock>,
    endpoints: Option<Arc<dyn Endpoints>>,
    class: Option<NodeClass>,
    on_wipe: Option<crate::lost::WipeHook>,
    self_lock: Option<Duration>,
    monotonic: Option<Arc<dyn Clock>>,
    signal: Option<Arc<dyn baton_signal::Signal>>,
    push: Option<Push>,
    push_senders: crate::push::PushSenders,
    push_gateway: Option<rowboat_push_send_gateway::GatewayConfig>,
    aliases: Vec<Arc<dyn rowboat_aliases::AliasConnector>>,
    remote: Option<Option<Arc<dyn rowboat_remote::RemoteFetcher>>>,
    view_dir: Option<PathBuf>,
    store: Option<Arc<dyn Objects>>,
    blob_cache: Option<crate::BlobCache>,
    blob_backup: Option<Arc<dyn Objects>>,
    fallback: Option<crate::FallbackTiming>,
    label: Option<String>,
    advertise: Vec<std::net::SocketAddr>,
    relay_tickets: Option<crate::RelayTickets>,
    portal_tickets: Option<crate::PortalTickets>,
    blind: Option<crate::BlindSync>,
    blind_timing: Option<crate::BlindTiming>,
    #[cfg(feature = "testing")]
    flush: bool,
}

/// Provider push for the node's accounts: subscriptions are recorded in `registry` (the root
/// object store the host's push receivers read, shared by every node of a host) and providers
/// post to `public_url`. Hints arrive on the node's signal ([`NodeBuilder::signal`]).
#[derive(Clone)]
pub struct Push {
    /// The object store of the host's push registry (`system/push/...`).
    pub registry: Arc<dyn Objects>,
    /// Where providers reach the host's push receivers, such as `https://mail.example.com`.
    pub public_url: String,
    /// The Pub/Sub topic Gmail publishes to, when Gmail push is set up.
    pub gmail_topic: Option<String>,
}

/// Everything the running node shares between its API and its tasks.
pub(crate) struct Core {
    pub profile: Profile,
    pub node_id: String,
    pub tenant: TenantId,
    pub data_dir: PathBuf,
    pub objects: Arc<dyn Objects>,
    pub storage: Storage,
    pub accounts: Accounts,
    pub tokens: Arc<skein_oauth::TokenManager>,
    pub keyring: Arc<dyn Keyring>,
    pub store: Arc<Store>,
    pub signal: Arc<dyn baton_signal::Signal>,
    pub providers: Providers,
    pub discovery: Vec<Arc<dyn DiscoverySource>>,
    pub prober: Option<Arc<dyn Prober>>,
    pub content: Arc<dyn Content>,
    pub spam: Arc<dyn SpamFilter>,
    pub category: Arc<dyn Categorizer>,
    pub hub: Hub,
    pub overlay: Arc<Overlay>,
    pub sends: Arc<Sends>,
    pub accepts: Arc<crate::proposals::Accepts>,
    pub clock: Arc<dyn Clock>,
    pub chores: mpsc::Sender<Chore>,
    pub statuses: Mutex<std::collections::BTreeMap<String, String>>,
    pub removing: Mutex<std::collections::BTreeSet<String>>,
    pub notify_rate: Mutex<bento_notify::RateState>,
    pub notify_held: Mutex<Vec<crate::notify::Held>>,
    pub synced: Arc<Mutex<std::collections::BTreeSet<String>>>,
    pub arbiter: Arc<crate::leases::NodeLeases>,
    pub can_run: std::sync::atomic::AtomicBool,
    pub push: Option<Push>,
    pub notifier: Arc<crate::push::Notifier>,
    pub engine: std::sync::OnceLock<skein_engine::Engine>,
    pub background: crate::tasks::Background,
    pub directory: Arc<FsObjects>,
    pub group: Arc<crate::group::NodeGroup>,
    pub keystore: Arc<dyn Keystore>,
    /// The node's own storage, its journal attested with its node key; `storage` reads through
    /// the peers after it.
    pub local: Storage,
    pub replication: std::sync::OnceLock<Arc<rowboat_sync::Replication>>,
    /// The accounts this node leads (it added them); the others it follows.
    pub led: Mutex<std::collections::BTreeSet<String>>,
    /// Which nodes may lead which account, as the engine asks it.
    pub eligibility: Mutex<crate::leases::Eligibility>,
    /// The last export order given to an offer of this node's state.
    pub offer_seq: std::sync::atomic::AtomicU64,
    /// Accounts being taken back from the group's server.
    pub withdrawals: Mutex<crate::withdraw::Withdrawals>,
    /// The activity signal's switch, stamps, replay guard and subscribers.
    pub activity: crate::activity::Activities,
    /// The blob cache and backup tier, when either is configured.
    pub blobs: Option<Arc<crate::blobs::Blobs>>,
    /// Refetches this node asked for lately.
    pub refetches: crate::blobs::Refetches,
    /// The alias services and the lock their records are written under.
    pub aliases: crate::aliases::Aliases,
    /// The Original view's fetcher, cache and the content permits.
    pub original: crate::original::Original,
    /// The relay ticket source and the ticket it last gave.
    pub relay: crate::relay::Relay,
    /// The blind sync instance and the node's client of it.
    pub blind: crate::blind::Blind,
}

impl Core {
    /// The next export order: above the last one and at least the clock's Unix milliseconds, so
    /// it keeps rising across restarts.
    pub fn next_offer_seq(&self) -> u64 {
        let now = u64::try_from(self.clock.now_ms()).unwrap_or(0);
        let order = std::sync::atomic::Ordering::SeqCst;
        let mut last = self.offer_seq.load(order);
        loop {
            let next = now.max(last.saturating_add(1));
            match self
                .offer_seq
                .compare_exchange_weak(last, next, order, order)
            {
                Ok(_) => return next,
                Err(seen) => last = seen,
            }
        }
    }
    /// Whether this node leads `account` now: with shared leases, whether its engine holds the
    /// account's lease; with the local arbiter, whether this node added it.
    pub(crate) fn leads(&self, account: &str) -> bool {
        if self.arbiter.shared() {
            return match (self.engine.get(), skein_core::AccountId::new(account)) {
                (Some(e), Ok(a)) => e.holds_lease(&self.tenant, &a),
                _ => false,
            };
        }
        self.led
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(account)
    }

    pub(crate) async fn led_accounts(&self) -> Vec<String> {
        if self.arbiter.shared() {
            return crate::api::all_metas(self)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|m| m.account.to_string())
                .filter(|a| self.leads(a))
                .collect();
        }
        self.led
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub(crate) fn replication(
        &self,
    ) -> Result<&Arc<rowboat_sync::Replication>, rowboat_api::NodeError> {
        self.replication
            .get()
            .ok_or(rowboat_api::NodeError::Internal)
    }
}

/// A built node: [`Node::api`] answers at once; [`Node::start`] runs the engine and the
/// follower; [`Node::shutdown`] stops them and releases every lease.
pub struct Node {
    pub(crate) core: Arc<Core>,
    pub(crate) stop: watch::Sender<bool>,
    pub(crate) tasks: Mutex<Vec<JoinHandle<()>>>,
    pub(crate) chores: Mutex<Option<mpsc::Receiver<Chore>>>,
}

impl Node {
    /// A builder with the desktop profile.
    pub fn builder() -> NodeBuilder {
        NodeBuilder {
            profile: Profile::Desktop,
            data_dir: None,
            keystore: None,
            content: None,
            spam: None,
            category: None,
            discovery: None,
            prober: None,
            providers: None,
            roots: skein_core::TlsRoots::default(),
            clock: Arc::new(SystemClock),
            endpoints: None,
            class: None,
            on_wipe: None,
            self_lock: None,
            monotonic: None,
            signal: None,
            push: None,
            push_senders: crate::push::PushSenders::default(),
            push_gateway: None,
            aliases: Vec::new(),
            remote: None,
            view_dir: None,
            store: None,
            blob_cache: None,
            blob_backup: None,
            fallback: None,
            #[cfg(feature = "testing")]
            flush: true,
            label: None,
            advertise: Vec::new(),
            relay_tickets: None,
            portal_tickets: None,
            blind: None,
            blind_timing: None,
        }
    }

    /// Lets a member device adopt this server node (GROUP.md, "The server's first run"): opens
    /// a pairing endpoint and returns the invite to show. Only a node built with
    /// [`NodeBuilder::class`] `Server`, alone in its group, may call it. When a device adopts it,
    /// the node record moves to the device's group, the member key of the placeholder group is
    /// deleted and [`ServerInvite::adopted`](crate::ServerInvite::adopted) resolves: rebuild the
    /// node then.
    pub async fn server_invite(&self) -> Result<crate::ServerInvite, rowboat_api::NodeError> {
        self.server_invite_asking(false).await
    }

    /// [`Node::server_invite`] where the fingerprint must also be confirmed here: a
    /// `GroupEvent::PairingCheck { confirm: true }` waits for `confirm_pairing` (the server's
    /// console asking the operator) before the adoption completes.
    pub async fn server_invite_confirmed(
        &self,
    ) -> Result<crate::ServerInvite, rowboat_api::NodeError> {
        self.server_invite_asking(true).await
    }

    async fn server_invite_asking(
        &self,
        ask: bool,
    ) -> Result<crate::ServerInvite, rowboat_api::NodeError> {
        let (invite, adoption, done) = self.core.group.server_invite(ask).await?;
        let core = self.core.clone();
        self.core.background.spawn(async move {
            let r = match adoption.await {
                Ok(Ok(joined)) => switch_group(&core, joined).await,
                Ok(Err(e)) => Err(e),
                Err(_) => Err(rowboat_api::NodeError::Internal),
            };
            let _ = done.send(r);
        });
        Ok(invite)
    }

    /// Announces whether this node can lead now: `false` before a phone is suspended or to
    /// move a server's accounts back to the person's devices; it then hands over what it leads
    /// at a clean point, takes nothing and never arbitrates for the group while its server is
    /// silent, until set back to `true`. `true` at start.
    pub fn set_can_run(&self, can_run: bool) {
        self.core
            .can_run
            .store(can_run, std::sync::atomic::Ordering::SeqCst);
        self.core.arbiter.set_runnable(can_run);
        if let Some(e) = self.core.engine.get() {
            e.set_can_run(can_run);
        }
    }

    /// Whether this node leads `account` now.
    pub fn leads(&self, account: &rowboat_api::AccountId) -> bool {
        self.core.leads(account.as_str())
    }

    /// The node id of the holder of `account`'s lease as the group's arbiter records it, `None`
    /// when nobody holds it or the arbiter cannot be asked. On a server that arbitrates, this is
    /// its own record; elsewhere it asks the arbiter.
    pub async fn lease_holder(&self, account: &rowboat_api::AccountId) -> Option<String> {
        use baton_lease::Leases;
        let id = skein_core::AccountId::new(account.as_str()).ok()?;
        let group = skein_core::coordination::group(&self.core.tenant);
        let key = skein_core::coordination::lease_key(&id);
        self.core
            .arbiter
            .holder(&group, &key)
            .await
            .ok()
            .flatten()
            .map(|l| l.node.to_string())
    }

    /// The node's surface for the app.
    pub fn api(&self) -> Arc<dyn NodeApi> {
        Arc::new(crate::api::Api(self.core.clone()))
    }

    /// The node id.
    pub fn node_id(&self) -> &str {
        &self.core.node_id
    }

    /// The group id (Skein's tenant).
    pub fn group_id(&self) -> &str {
        self.core.tenant.as_str()
    }

    /// The hash of the group log's genesis entry, the group's fingerprint: what a server tenant
    /// is bound to once adopted.
    pub fn genesis_hash(&self) -> Result<[u8; 32], rowboat_api::NodeError> {
        self.core.group.genesis_hash()
    }

    /// Whether a member device adopted this server node: it holds no member key of its own, and
    /// its group is the adopting device's.
    pub fn adopted(&self) -> bool {
        self.core.group.is_adopted()
    }
}

impl NodeBuilder {
    /// The profile; [`Profile::Desktop`] by default.
    pub fn profile(mut self, profile: Profile) -> Self {
        self.profile = profile;
        self
    }

    /// How long the group's server must be silent before this device takes over its accounts,
    /// and how long it must answer again before the device goes back to it (GROUP.md, "When the
    /// server is silent"). By default [`Profile`]'s: five minutes and a quarter of that, or 16
    /// heartbeats in the test profile. On a server it sets how long a device must have been
    /// silent before the server believes its fallback grants (half the takeover delay).
    pub fn fallback(mut self, timing: crate::FallbackTiming) -> Self {
        self.fallback = Some(timing);
        self
    }

    /// The directory the node owns: `objects/` and `view/` inside it. Required.
    pub fn data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(dir.into());
        self
    }

    /// The device secret store. Required.
    pub fn keystore(mut self, keystore: Arc<dyn Keystore>) -> Self {
        self.keystore = Some(keystore);
        self
    }

    /// The content pipeline (the app's sandboxed workers). Required.
    pub fn content(mut self, content: Arc<dyn Content>) -> Self {
        self.content = Some(content);
        self
    }

    /// The spam hook; `rowboat-spam-signals` by default.
    pub fn spam(mut self, spam: Arc<dyn SpamFilter>) -> Self {
        self.spam = Some(spam);
        self
    }

    /// The category hook; `rowboat-category-bento` by default.
    pub fn category(mut self, category: Arc<dyn Categorizer>) -> Self {
        self.category = Some(category);
        self
    }

    /// Discovery sources in order. By default the table (`rowboat-discover-table`) for every
    /// profile, and for the desktop also the domain's own autoconfig file
    /// (`rowboat-discover-autoconfig` over HTTPS) and its DNS SRV records
    /// (`rowboat-discover-srv` over the system's name servers). Never a third-party database.
    pub fn discovery(mut self, sources: Vec<Arc<dyn DiscoverySource>>) -> Self {
        self.discovery = Some(sources);
        self
    }

    /// Probes every server not from the table before `discover` returns it. The desktop profile
    /// uses [`ServerProber`](crate::ServerProber) by default; without a prober (the test profile
    /// unless one is given) such candidates are returned unverified.
    pub fn prober(mut self, prober: Arc<dyn Prober>) -> Self {
        self.prober = Some(prober);
        self
    }

    /// The provider factories. IMAP and SMTP by default; required for [`Profile::Test`].
    pub fn providers(mut self, providers: Providers) -> Self {
        self.providers = Some(providers);
        self
    }

    /// Trusts `roots` (a test CA) besides the web roots in the default IMAP and SMTP providers
    /// and the default [`ServerProber`](crate::ServerProber); with [`Profile::Test`] and no
    /// [`providers`](Self::providers), the test profile then runs real IMAP and SMTP. Certificates
    /// are still verified and plain text is still refused.
    #[cfg(feature = "testing")]
    pub fn test_roots(mut self, roots: skein_core::TlsRoots) -> Self {
        self.roots = roots;
        self
    }

    /// Where the node binds its link and its pairing endpoints. The desktop profile binds iroh
    /// endpoints (`rowboat-endpoint-iroh`, no relay, no discovery) by default; the test profile
    /// has no network unless one is given (`rowboat-endpoint-memory` in tests).
    pub fn endpoints(mut self, endpoints: Arc<dyn Endpoints>) -> Self {
        self.endpoints = Some(endpoints);
        self
    }

    /// The name this node gives when it pairs (display only, cut to one line of 64
    /// characters); the profile's name by default. A name the person gave it later
    /// (`rename_node`) takes its place.
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Where the node gets relay tickets for its link and the edge key they must verify under
    /// (NODE.md, "Relays"). The node fetches one at start, checks it with
    /// `rowboat_relay::accept` under Peleda's edge domain, hands it to its endpoints (which show
    /// it to Peleda's fleet relays, never to the group's own) and renews it before it expires.
    /// Without it, or with endpoints that have no relays, the node uses relays on their free tier.
    /// Replaces an earlier [`NodeBuilder::portal_tickets`].
    pub fn relay_tickets(mut self, tickets: crate::RelayTickets) -> Self {
        self.relay_tickets = Some(tickets);
        self.portal_tickets = None;
        self
    }

    /// Gets relay and blind sync tickets from the portal API's device routes
    /// (`rowboat-relay-http`, NODE.md "Relays"): the node signs with its link key, registers it
    /// with the lent session when the portal does not know it (or knows it under another group),
    /// renews before expiry and verifies every ticket under `portal.config.signer`. The group is
    /// the group log's genesis hash. Replaces an earlier [`NodeBuilder::relay_tickets`].
    pub fn portal_tickets(mut self, portal: crate::PortalTickets) -> Self {
        self.portal_tickets = Some(portal);
        self.relay_tickets = None;
        self
    }

    /// The blind sync instance for the group (docs/BLIND.md): `enable_blind_sync` certifies it in
    /// the group's log and enrolls the group, `blind_sync_status` reports it. Without it the
    /// blind sync calls answer `Off` or `Unavailable`.
    pub fn blind_sync(mut self, blind: crate::BlindSync) -> Self {
        self.blind = Some(blind);
        self
    }

    /// How often the node works through the blind sync instance, how long a command waits for
    /// its owner before it is parked there and how often the leader writes a journal snapshot
    /// ([`crate::BlindTiming`]; its defaults, with the heartbeat as the tick in the test
    /// profile).
    pub fn blind_timing(mut self, timing: crate::BlindTiming) -> Self {
        self.blind_timing = Some(timing);
        self
    }

    /// Addresses of this device on its local network to put in invite and link hints of the
    /// default iroh endpoints (question 59); ports of `0` take the endpoint's port. Ignored when
    /// [`NodeBuilder::endpoints`] is given. Relays and discovery stay off.
    pub fn advertise(mut self, addrs: Vec<std::net::SocketAddr>) -> Self {
        self.advertise = addrs;
        self
    }

    /// The class the node pairs as: `Desktop` by default, `Phone` with [`Profile::Phone`],
    /// `Server` for the headless server, which is adopted by a member device
    /// ([`Node::server_invite`]) instead of joining. Once certified, the certificate's class decides the node's lease priority.
    pub fn class(mut self, class: NodeClass) -> Self {
        self.class = Some(class);
        self
    }

    /// Called when the group revoked this node and a wipe for it verified against its own log
    /// (see [`crate::WipeHook`]). On learning it was revoked the node stops leading whether a wipe
    /// came or not.
    pub fn on_wipe(mut self, hook: crate::lost::WipeHook) -> Self {
        self.on_wipe = Some(hook);
        self
    }

    /// A cap on how long the node may go without a verified contact with its group before reads
    /// and commands fail with `MembershipLocked` (question 53). The limit itself is kept in the
    /// node's state store and changed only through `NodeApi::set_self_lock`: 14 days by default
    /// on devices, off on a server, or this value on a node's first start. This value only lowers
    /// the stored limit (it turns a limit stored as off back on); `Duration::ZERO` sets no cap.
    /// Counted on the monotonic clock ([`NodeBuilder::monotonic`]) and kept across restarts. A
    /// node with no other nodes never locks.
    pub fn self_lock(mut self, after: Duration) -> Self {
        self.self_lock = Some(after);
        self
    }

    /// The monotonic clock the self-lock counts silence on; the process's monotonic clock by
    /// default. Only differences between its readings matter.
    pub fn monotonic(mut self, clock: Arc<dyn Clock>) -> Self {
        self.monotonic = Some(clock);
        self
    }

    /// The signal bus the node's engine, follower and push hints use; a new
    /// `baton-signal-local` bus by default. Topics are scoped to the node's group, so the nodes
    /// of one host may share one bus (the server's push receivers publish into it).
    pub fn signal(mut self, signal: Arc<dyn baton_signal::Signal>) -> Self {
        self.signal = Some(signal);
        self
    }

    /// Keeps provider push subscriptions of the node's accounts alive (see [`Push`]). Off by
    /// default: accounts are synced every interval.
    pub fn push(mut self, push: Push) -> Self {
        self.push = Some(push);
        self
    }

    /// The push services this node delivers notifications through (PUSH.md), besides the link
    /// to online devices, which is always on. None by default.
    pub fn push_senders(mut self, senders: crate::push::PushSenders) -> Self {
        self.push_senders = senders;
        self
    }

    /// The push gateway (PUSH.md "Push gateway") this node uses: as a device, to enroll its push
    /// target and publish a capability in its registration; as any node, to deliver to devices
    /// whose registration carries a capability for this gateway when the node has no push
    /// service of its own for their platform. None by default.
    pub fn push_gateway(mut self, config: rowboat_push_send_gateway::GatewayConfig) -> Self {
        self.push_gateway = Some(config);
        self
    }

    /// The alias services the node can connect accounts to (docs/ALIASES.md); none by default.
    /// A connector whose description fails `rowboat_aliases::check::info`, or a second one of the
    /// same kind, is left out.
    pub fn alias_services(
        mut self,
        connectors: Vec<Arc<dyn rowboat_aliases::AliasConnector>>,
    ) -> Self {
        self.aliases = connectors;
        self
    }

    /// The fetcher the Original view loads remote images through, for senders the person
    /// allowed (`NodeApi::set_remote_content`); `None` turns remote images off on this node.
    /// By default `rowboat-remote-http` over the system resolver, and none in the test profile.
    pub fn remote_fetcher(
        mut self,
        fetcher: Option<Arc<dyn rowboat_remote::RemoteFetcher>>,
    ) -> Self {
        self.remote = Some(fetcher);
        self
    }

    /// Where the mail database lives, instead of `<data_dir>/view`. The database is rebuilt
    /// from the journal when the directory is empty, so a server may keep it in a cache it
    /// clears on every start.
    pub fn view_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.view_dir = Some(dir.into());
        self
    }

    /// Keeps every object in `store` (an S3 bucket's prefix for this node) instead of
    /// `<data_dir>/objects`, sealed exactly as on disk. The data directory still holds the lock
    /// that keeps a second node of this process or another one out of it; nothing else locks
    /// the store, so one store must serve one node.
    pub fn store(mut self, store: Arc<dyn Objects>) -> Self {
        self.store = Some(store);
        self
    }

    /// Keeps blobs as a cache within `limits`: past the size cap or the maximum age a blob is
    /// evicted, but only one that comes back (held by the backup tier, or a message this node
    /// leads in an account whose provider refetches it, and named by no pending command). Off
    /// by default: every blob stays.
    pub fn blob_cache(mut self, limits: crate::BlobCache) -> Self {
        self.blob_cache = Some(limits);
        self
    }

    /// Copies every blob to `backup` (an S3 bucket's prefix for this node), sealed with the
    /// node's objects key so the bucket sees only ciphertext, and reads blobs missing locally
    /// from it after the peers, checked against their hash.
    pub fn blob_backup(mut self, backup: Arc<dyn Objects>) -> Self {
        self.blob_backup = Some(backup);
        self
    }

    /// Tests only: the data directory's objects are not flushed to disk, so a crash of the
    /// machine may lose them (`FsObjects::without_flush`).
    #[cfg(feature = "testing")]
    pub fn without_flush(mut self) -> Self {
        self.flush = false;
        self
    }

    /// The clock for the node's own decisions; the system clock by default.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Opens or creates the node. On an empty directory: a new identity and master key in the
    /// keystore, a new group, then the node record last. Later: the record and both keys, or
    /// [`BuildError::KeysLost`]. Never creates a new key over existing data.
    pub async fn build(self) -> Result<Node, BuildError> {
        let data_dir = self.data_dir.ok_or(BuildError::Missing("data directory"))?;
        let keystore = self.keystore.ok_or(BuildError::Missing("keystore"))?;
        let content = self.content.ok_or(BuildError::Missing("content"))?;
        let trusting = !self.roots.is_empty();
        let providers = match (self.providers, self.profile) {
            (Some(p), _) => p,
            (None, Profile::Test(_)) if !trusting => return Err(BuildError::Missing("providers")),
            (None, _) => Providers::over(crate::ImapSmtp::with_roots(self.roots.clone())),
        };
        let spam: Arc<dyn SpamFilter> = self
            .spam
            .unwrap_or_else(|| Arc::new(rowboat_spam_signals::SignalsFilter));
        let category: Arc<dyn Categorizer> = match self.category {
            Some(c) => c,
            None => Arc::new(
                rowboat_category_bento::BentoCategorizer::new().map_err(|_| BuildError::Hook)?,
            ),
        };
        let discovery = self
            .discovery
            .unwrap_or_else(|| default_discovery(self.profile));
        let prober = self.prober.or_else(|| match self.profile {
            Profile::Test(_) if !trusting => None,
            _ => Some(Arc::new(crate::ServerProber::trusting(
                self.roots.clone(),
                crate::probe::PROBE_TIMEOUT,
            )) as Arc<dyn Prober>),
        });

        private_dir(&data_dir)?;
        let objects_dir = data_dir.join("objects");
        let view_dir = self.view_dir.unwrap_or_else(|| data_dir.join("view"));
        let fresh_dir = is_empty_dir(&data_dir)?;
        private_dir(&objects_dir)?;
        let directory = FsObjects::open(&objects_dir).map_err(|e| match e {
            OpenError::Locked { .. } => BuildError::Locked,
            OpenError::Io(_) => BuildError::DataDir,
        })?;
        #[cfg(feature = "testing")]
        let directory = if self.flush {
            directory
        } else {
            directory.without_flush()
        };
        let directory = Arc::new(directory);
        let fs: Arc<dyn Objects> = match self.store {
            Some(store) => store,
            None => directory.clone(),
        };
        let record_key = ObjectKey::parse("system/node").expect("constant");
        let group_key = ObjectKey::parse("system/group").expect("constant");
        let has_record = fs.get(&record_key).await?.is_some();

        let identity_name = KeyName::new(IDENTITY).expect("constant");
        let master_name = KeyName::new(MASTER).expect("constant");
        let keystore_err = |e: KeystoreError| match e {
            KeystoreError::Locked => BuildError::KeystoreLocked,
            _ => BuildError::Keystore,
        };
        let mut identity = keystore.get(&identity_name).await.map_err(keystore_err)?;
        let mut master = keystore.get(&master_name).await.map_err(keystore_err)?;
        if has_record {
            if identity.is_none() || master.is_none() {
                return Err(BuildError::KeysLost);
            }
        } else if identity.is_none() || master.is_none() {
            let other = !fresh_dir || !is_empty_store(&*fs).await?;
            if other {
                return Err(BuildError::NotEmpty);
            }
            let id = Secret::new(random::bytes::<32>().to_vec());
            let key = Secret::new(random::bytes::<32>().to_vec());
            keystore
                .put(&identity_name, &id, KeyClass::Background)
                .await
                .map_err(keystore_err)?;
            keystore
                .put(&master_name, &key, KeyClass::Background)
                .await
                .map_err(keystore_err)?;
            identity = Some(id);
            master = Some(key);
        }
        let identity = key32(identity.as_ref()).ok_or(BuildError::KeysLost)?;
        let master = key32(master.as_ref()).ok_or(BuildError::KeysLost)?;
        let objects_key = Zeroizing::new(blake3::derive_key(OBJECTS_CONTEXT, &master[..]));
        let keyring_key = Zeroizing::new(blake3::derive_key(KEYRING_CONTEXT, &master[..]));
        let remote = match self.remote {
            Some(chosen) => chosen,
            None if matches!(self.profile, Profile::Test(_)) => None,
            None => rowboat_remote_http::HttpFetcher::new()
                .ok()
                .map(|f| Arc::new(f) as Arc<dyn rowboat_remote::RemoteFetcher>),
        };
        let blobs = (self.blob_cache.is_some() || self.blob_backup.is_some()).then(|| {
            Arc::new(crate::blobs::Blobs::new(
                self.blob_cache,
                self.blob_backup.clone().map(|b| {
                    Arc::new(SealedObjects::new(b, objects_key.clone())) as Arc<dyn Objects>
                }),
                self.clock.clone(),
            ))
        });
        let objects: Arc<dyn Objects> = Arc::new(SealedObjects::new(fs.clone(), objects_key));
        let me = baton_identity::Identity::from_secret_bytes(&identity);
        let node_id = me.node_id().to_string();

        let mut record = if has_record {
            let (bytes, _) = objects
                .get(&record_key)
                .await
                .map_err(|e| match e {
                    StorageError::Corrupt(_) => BuildError::KeysLost,
                    _ => BuildError::Storage,
                })?
                .ok_or(BuildError::Storage)?;
            let record = records::decode_node_record(&bytes).map_err(|_| BuildError::Storage)?;
            if record.node != node_id {
                return Err(BuildError::KeysLost);
            }
            record
        } else {
            let group = match objects.get(&group_key).await {
                Ok(Some((g, _))) => {
                    String::from_utf8(g.to_vec()).map_err(|_| BuildError::Storage)?
                }
                Ok(None) => {
                    let g = random::base32_id('g');
                    objects
                        .put(&group_key, Bytes::from(g.clone()), Expect::Any)
                        .await?;
                    g
                }
                Err(StorageError::Corrupt(_)) => return Err(BuildError::NotEmpty),
                Err(_) => return Err(BuildError::Storage),
            };
            let tenant = TenantId::new(group.clone()).map_err(|_| BuildError::Storage)?;
            TenantRegistry::new(objects.clone()).add(&tenant).await?;
            NodeRecord {
                v: 0,
                node: node_id.clone(),
                group,
                profile: self.profile.name().into(),
                created_at: self.clock.now_ms(),
            }
        };
        let tenant = TenantId::new(record.group.clone()).map_err(|_| BuildError::Storage)?;
        let storage = Storage::over(objects.clone());
        let state: Arc<dyn StateStore> = Arc::new(ControlState::new(storage.control.clone()));
        let clock = self.clock.clone();
        let now: rowboat_group::Now = Arc::new(move || baton_core::Timestamp(clock.now_ms()));
        let class = self.class.unwrap_or_else(|| self.profile.default_class());
        let group_id =
            baton_core::GroupId::new(record.group.clone()).map_err(|_| BuildError::Storage)?;
        let fresh_group = record.v < records::NODE_FORMAT;
        let kem = secret_key(&*keystore, NODE_KEM, fresh_group).await?;
        let member = match keystore.get(&KeyName::new(MEMBER).expect("constant")).await {
            Ok(Some(m)) => Some(key32(Some(&m)).ok_or(BuildError::KeysLost)?),
            Ok(None) if fresh_group => Some(secret_key(&*keystore, MEMBER, true).await?),
            Ok(None) => None,
            Err(KeystoreError::Locked) => return Err(BuildError::KeystoreLocked),
            Err(_) => return Err(BuildError::Keystore),
        };
        let keys = rowboat_group::NodeKeys {
            identity: me.clone(),
            kem: baton_keys::KemSecret::from_bytes(&kem).map_err(|_| BuildError::KeysLost)?,
            member: member.map(|m| baton_identity::Identity::from_secret_bytes(&m)),
        };
        let membership = if fresh_group {
            let membership =
                found_or_open(&*keystore, state.clone(), group_id, keys, now.clone()).await?;
            for account in account_ids(&storage, &tenant).await? {
                let Some(resource) = rowboat_group::account_resource(&account) else {
                    continue;
                };
                membership
                    .ensure_resource(&resource, &crate::group::class_names())
                    .await
                    .map_err(|_| BuildError::Storage)?;
            }
            objects
                .delete(
                    &ObjectKey::parse("system/roster").expect("constant"),
                    Expect::Any,
                )
                .await?;
            let created = record.v == 0;
            record.v = records::NODE_FORMAT;
            objects
                .put(
                    &record_key,
                    Bytes::from(records::encode_node_record(&record)),
                    if created { Expect::Absent } else { Expect::Any },
                )
                .await?;
            if created {
                info!(node = %node_id, "node created");
            } else {
                info!(node = %node_id, "node upgraded to the group log");
            }
            membership
        } else {
            rowboat_group::Membership::open(state.clone(), group_id, keys, now.clone())
                .await
                .map_err(|e| match e {
                    rowboat_group::MembershipError::Storage => BuildError::Storage,
                    _ => BuildError::KeysLost,
                })?
        };
        let membership = Arc::new(membership);
        let attestor = Arc::new(rowboat_sync::NodeAttestor::new(membership.clone()));
        let mut local = Storage::over_attested(objects.clone(), attestor.clone());
        if let Some(b) = &blobs {
            local.blobs = b.track(local.blobs.clone());
        }
        let peers = Arc::new(rowboat_sync::Peers::new(membership.clone()));
        let mut tiered = skein_storage_tiered::Tiered::new(local.clone())
            .with_tier(Arc::new(rowboat_sync::PeerTier::new(peers.clone())));
        if let Some(backup) = blobs.as_ref().and_then(|b| b.backup.clone()) {
            tiered = tiered.with_tier(Arc::new(skein_storage_tiered::StorageTier::new(backup)));
        }
        let storage = tiered.build();
        let hub = Hub::new();
        let relay_tickets = match self.portal_tickets.clone() {
            Some(p) => Some(crate::relay::portal(p, &membership, self.clock.clone())?),
            None => self.relay_tickets.clone(),
        };
        let endpoints = self.endpoints.or_else(|| match self.profile {
            Profile::Desktop | Profile::Server | Profile::Phone => Some(Arc::new(
                rowboat_endpoint_iroh::IrohEndpoints::new(baton_link_iroh::IrohConfig::default())
                    .advertise(self.advertise.clone()),
            )
                as Arc<dyn Endpoints>),
            Profile::Test(_) => None,
        });
        let group = crate::group::NodeGroup::new(
            membership.clone(),
            endpoints,
            state,
            class,
            match self.profile {
                Profile::Test(_) => rowboat_group::pairing::Limits {
                    step: Duration::from_secs(300),
                    handshake: Duration::from_secs(300),
                    confirm: Duration::from_secs(300),
                    fail_delay: Duration::ZERO,
                    ..rowboat_group::pairing::Limits::default()
                },
                _ => rowboat_group::pairing::Limits::default(),
            },
            now,
            self.label
                .clone()
                .filter(|l| !l.trim().is_empty())
                .unwrap_or_else(|| self.profile.name().into()),
            crate::lost::Lost::new(
                self.monotonic
                    .clone()
                    .unwrap_or_else(|| Arc::new(crate::clock::MonotonicClock::new())),
                self.clock.clone(),
                self.self_lock.map_or(
                    if class == NodeClass::Server {
                        0
                    } else {
                        crate::lost::DEFAULT_SELF_LOCK_MS
                    },
                    |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
                ),
                self.self_lock
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                self.on_wipe.clone(),
            ),
        );
        group
            .lost
            .load(&group.store(), &membership)
            .await
            .map_err(|_| BuildError::Storage)?;
        let timing = self.profile.timing();
        let arbiter = Arc::new(crate::leases::NodeLeases::new(
            group.clone(),
            Arc::new(ControlState::new(storage.control.clone())),
            match self.profile {
                Profile::Test(_) => timing.heartbeat.as_millis() as u64 * 8,
                _ => timing.heartbeat.as_millis() as u64 * 3,
            },
            match self.profile {
                Profile::Test(_) => Duration::from_secs(30),
                _ => Duration::from_secs(5),
            },
            timing.heartbeat,
            self.fallback.unwrap_or_else(|| self.profile.fallback()),
            match self.profile {
                Profile::Test(_) => rowboat_group::records::TakeoverDelay::MIN,
                _ => Duration::from_millis(rowboat_api::MIN_TAKEOVER_DELAY_MS),
            },
            local.clone(),
            tenant.clone(),
        ));
        attestor.set_grants(arbiter.clone());

        private_dir(&view_dir)?;
        let store =
            Arc::new(Store::open(&view_dir.join("view.sqlite")).map_err(|_| BuildError::Database)?);
        let keyring: Arc<dyn Keyring> = Arc::new(LocalKeyring::from_master(
            *keyring_key,
            storage.control.clone(),
        ));
        let tokens = Arc::new(skein_oauth::TokenManager::new(
            Arc::new(crate::run::NoTokens),
            storage.control.clone(),
            keyring.clone(),
        ));
        let accounts = Accounts::new(storage.control.clone(), keyring.clone());
        let signal: Arc<dyn baton_signal::Signal> = self
            .signal
            .unwrap_or_else(|| Arc::new(baton_signal_local::LocalSignal::new()));
        let (chores_tx, chores_rx) = mpsc::channel(1024);
        let push_group = group.clone();
        let push_gateway = match self.push_gateway {
            Some(c) => {
                Some(crate::push::gateway::Gateway::new(c).map_err(|_| BuildError::PushGateway)?)
            }
            None => None,
        };
        let core = Arc::new(Core {
            profile: self.profile,
            node_id,
            tenant,
            data_dir,
            objects,
            storage,
            accounts,
            tokens,
            keyring,
            store,
            signal,
            providers,
            discovery,
            prober,
            content,
            spam,
            category,
            hub,
            group,
            keystore,
            overlay: Arc::new(Overlay::default()),
            sends: Arc::new(Sends::default()),
            accepts: Arc::default(),
            clock: self.clock,
            chores: chores_tx,
            statuses: Mutex::default(),
            removing: Mutex::default(),
            notify_rate: Mutex::default(),
            notify_held: Mutex::default(),
            synced: Arc::default(),
            arbiter,
            can_run: std::sync::atomic::AtomicBool::new(true),
            push: self.push,
            notifier: Arc::new(crate::push::Notifier::new(
                &push_group,
                self.push_senders,
                push_gateway,
            )),
            engine: std::sync::OnceLock::new(),
            background: crate::tasks::Background::default(),
            directory,
            local: local.clone(),
            replication: std::sync::OnceLock::new(),
            led: Mutex::default(),
            eligibility: Mutex::default(),
            offer_seq: std::sync::atomic::AtomicU64::new(0),
            withdrawals: Mutex::default(),
            activity: crate::activity::Activities::default(),
            blobs,
            refetches: crate::blobs::Refetches::default(),
            aliases: crate::aliases::Aliases::new(self.aliases),
            original: crate::original::Original::new(
                remote,
                self.profile.content_workers(),
                self.profile.view_cache_bytes(),
            ),
            relay: crate::relay::Relay::new(relay_tickets),
            blind: crate::blind::Blind::new(
                self.blind,
                self.blind_timing.unwrap_or_else(|| match self.profile {
                    Profile::Test(t) => crate::BlindTiming {
                        tick: t.heartbeat,
                        ..crate::BlindTiming::default()
                    },
                    _ => crate::BlindTiming::default(),
                }),
            ),
        });
        crate::activity::load(&core).await;
        if let Some(g) = core.notifier.gateway.as_ref() {
            g.bind(&core);
        }
        let _ = core
            .group
            .lost
            .wipes
            .set(crate::lost::source(Arc::downgrade(&core)));
        let led: std::collections::BTreeSet<String> = crate::api::all_metas(&core)
            .await
            .map_err(|_| BuildError::Storage)?
            .into_iter()
            .filter(|m| m.owner.is_none() && !m.removing)
            .map(|m| m.account.to_string())
            .collect();
        *core.led.lock().unwrap_or_else(|e| e.into_inner()) = led;
        let clock = core.clock.clone();
        let replication = Arc::new(rowboat_sync::Replication::new(
            core.tenant.clone(),
            peers,
            local,
            core.storage.clone(),
            core.signal.clone(),
            Arc::new(crate::sync::NodeHost {
                core: Arc::downgrade(&core),
            }),
            Arc::new(move || baton_core::Timestamp(clock.now_ms())),
            rowboat_sync::Config::default(),
        ));
        replication.load().await.map_err(|_| BuildError::Storage)?;
        let _ = core.replication.set(replication.clone());
        let _ = core.group.replication.set(replication);
        let (stop, _) = watch::channel(false);
        Ok(Node {
            core,
            stop,
            tasks: Mutex::new(Vec::new()),
            chores: Mutex::new(Some(chores_rx)),
        })
    }
}

use crate::random;

async fn secret_key(
    keystore: &dyn Keystore,
    name: &str,
    create: bool,
) -> Result<Zeroizing<[u8; 32]>, BuildError> {
    let name = KeyName::new(name).expect("constant");
    match keystore.get(&name).await {
        Ok(Some(s)) => key32(Some(&s)).ok_or(BuildError::KeysLost),
        Ok(None) if create => {
            let key = Secret::new(random::bytes::<32>().to_vec());
            keystore
                .put(&name, &key, KeyClass::Background)
                .await
                .map_err(|e| match e {
                    KeystoreError::Locked => BuildError::KeystoreLocked,
                    _ => BuildError::Keystore,
                })?;
            key32(Some(&key)).ok_or(BuildError::Keystore)
        }
        Ok(None) => Err(BuildError::KeysLost),
        Err(KeystoreError::Locked) => Err(BuildError::KeystoreLocked),
        Err(_) => Err(BuildError::Keystore),
    }
}

/// Opens the group a crashed upgrade or first run already founded, or founds it: the recovery
/// roots are generated and kept in the keystore until the app has shown them.
async fn found_or_open(
    keystore: &dyn Keystore,
    state: Arc<dyn StateStore>,
    group: baton_core::GroupId,
    keys: rowboat_group::NodeKeys,
    now: rowboat_group::Now,
) -> Result<rowboat_group::Membership, BuildError> {
    let first = baton_state::RecordName::new(format!("group/{:020}", 0)).expect("constant");
    if state
        .get(&group, &first)
        .await
        .map_err(|_| BuildError::Storage)?
        .is_some()
    {
        return rowboat_group::Membership::open(state, group, keys, now)
            .await
            .map_err(|_| BuildError::KeysLost);
    }
    let name = KeyName::new(RECOVERY).expect("constant");
    let roots = match keystore
        .get(&name)
        .await
        .map_err(|_| BuildError::Keystore)?
    {
        Some(s) if s.len() == 64 => s,
        _ => {
            let s = Secret::new(random::bytes::<64>().to_vec());
            keystore
                .put(&name, &s, KeyClass::Background)
                .await
                .map_err(|_| BuildError::Keystore)?;
            s
        }
    };
    let owner: [u8; 32] = roots.expose()[..32].try_into().expect("64 bytes");
    let shared: [u8; 32] = roots.expose()[32..].try_into().expect("64 bytes");
    let owner = baton_keys::RecoveryRoot::from_bytes(owner);
    let shared = baton_keys::RecoveryRoot::from_bytes(shared);
    let expires = now().plus_ms(400 * rowboat_group::DAY_MS);
    rowboat_group::Membership::found(
        state,
        group,
        keys,
        owner.public(),
        shared.public(),
        NodeClass::Desktop,
        expires,
        now,
    )
    .await
    .map_err(|e| match e {
        rowboat_group::MembershipError::Storage => BuildError::Storage,
        _ => BuildError::KeysLost,
    })
}

async fn account_ids(storage: &Storage, tenant: &TenantId) -> Result<Vec<String>, BuildError> {
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = storage
            .control
            .list(tenant, "rowboat/accounts", after.as_deref(), 1000)
            .await?;
        for path in &page {
            if let Some((bytes, _)) = storage.control.get(tenant, path).await?
                && let Ok(meta) = records::decode_account_meta(&bytes)
                && !meta.removing
            {
                out.push(meta.account.to_string());
            }
        }
        if page.len() < 1000 {
            return Ok(out);
        }
        after = page.last().cloned();
    }
}

fn key32(secret: Option<&Secret>) -> Option<Zeroizing<[u8; 32]>> {
    let bytes = secret?.expose();
    let array: [u8; 32] = bytes.try_into().ok()?;
    Some(Zeroizing::new(array))
}

fn private_dir(dir: &Path) -> Result<(), BuildError> {
    std::fs::create_dir_all(dir).map_err(|_| BuildError::DataDir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| BuildError::DataDir)?;
    }
    Ok(())
}

fn is_empty_dir(dir: &Path) -> Result<bool, BuildError> {
    let mut entries = std::fs::read_dir(dir).map_err(|_| BuildError::DataDir)?;
    Ok(entries.all(|e| {
        e.ok()
            .is_some_and(|e| matches!(e.file_name().to_str(), Some("objects" | "view")))
    }))
}

async fn is_empty_store(objects: &dyn Objects) -> Result<bool, BuildError> {
    for root in ["system", "tenants"] {
        let prefix = ObjectKey::root(root).expect("constant");
        if !objects.list(&prefix, None, 1).await?.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// After joining another group: the member key received (or none), the recovery roots of the
/// abandoned group deleted, the new group registered as a tenant, and the node record moved to
/// it, written last. The running node keeps answering for the old group until it is rebuilt.
pub(crate) async fn switch_group(
    core: &Core,
    joined: crate::group::JoinedGroup,
) -> Result<(), rowboat_api::NodeError> {
    use rowboat_api::NodeError;
    let keystore_err = |e: KeystoreError| match e {
        KeystoreError::Locked => NodeError::Busy,
        _ => NodeError::KeysLost,
    };
    let member = KeyName::new(MEMBER).expect("constant");
    match &joined.member {
        Some(m) => core
            .keystore
            .put(
                &member,
                &Secret::new(m.secret_bytes().to_vec()),
                KeyClass::Background,
            )
            .await
            .map_err(keystore_err)?,
        None => {
            core.keystore.delete(&member).await.map_err(keystore_err)?;
        }
    }
    core.keystore
        .delete(&KeyName::new(RECOVERY).expect("constant"))
        .await
        .map_err(keystore_err)?;
    let tenant = TenantId::new(joined.group.clone()).map_err(|_| NodeError::Internal)?;
    TenantRegistry::new(core.objects.clone())
        .add(&tenant)
        .await
        .map_err(|_| NodeError::Storage)?;
    let record_key = ObjectKey::parse("system/node").expect("constant");
    let (bytes, _) = core
        .objects
        .get(&record_key)
        .await
        .map_err(|_| NodeError::Storage)?
        .ok_or(NodeError::Storage)?;
    let mut record = records::decode_node_record(&bytes).map_err(|_| NodeError::Storage)?;
    let old = core.tenant.clone();
    let moved = old.as_str() != joined.group;
    record.group = joined.group;
    record.v = records::NODE_FORMAT;
    core.objects
        .put(
            &record_key,
            Bytes::from(records::encode_node_record(&record)),
            Expect::Any,
        )
        .await
        .map_err(|_| NodeError::Storage)?;
    if moved {
        let removed = forget_tenant(&core.objects, &old)
            .await
            .map_err(|_| NodeError::Storage)?;
        info!(objects = removed, "the old group's local data was deleted");
    }
    info!(node = %core.node_id, "node moved to the group it joined");
    Ok(())
}

/// Deletes everything `tenant` keeps in `objects` and takes it off the tenant registry. Only for
/// a group this node leaves for good: joining runs only on a node with no accounts and no other
/// nodes, so nothing of it lives anywhere else.
pub(crate) async fn forget_tenant(
    objects: &Arc<dyn Objects>,
    tenant: &TenantId,
) -> Result<u64, StorageError> {
    let prefix = ObjectKey::tenant(tenant);
    let mut removed = 0;
    loop {
        let keys = objects.list(&prefix, None, 512).await?;
        if keys.is_empty() {
            break;
        }
        for k in keys {
            objects.delete(&k, Expect::Any).await?;
            removed += 1;
        }
    }
    TenantRegistry::new(objects.clone()).remove(tenant).await?;
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_phone_profile_follows_the_mobile_table() {
        let t = Profile::Phone.timing();
        assert_eq!(t.heartbeat, Duration::from_secs(15));
        assert_eq!(t.interval, Duration::from_secs(300));
        assert_eq!(t.poll, Duration::from_secs(15));
        assert_eq!(t.undo_ms, 10_000);
        assert_eq!(t.shutdown, Duration::from_secs(10));
        assert_eq!(t.poll * t.rounds, Duration::from_secs(300));
        assert_eq!(Profile::Phone.content_workers(), 1);
        assert_eq!(Profile::Phone.default_class(), NodeClass::Phone);
        assert_eq!(Profile::Phone.name(), "phone");
        let f = Profile::Phone.fallback();
        assert_eq!(f.takeover, Duration::from_secs(600));
        assert_eq!(f.return_after, Duration::from_secs(150));
    }

    #[test]
    fn a_phone_waits_longer_than_a_desktop_before_taking_a_silent_servers_accounts() {
        assert!(Profile::Phone.fallback().takeover > Profile::Desktop.fallback().takeover);
        assert!(Profile::Phone.timing().shutdown < Profile::Desktop.timing().shutdown);
        assert_eq!(Profile::Desktop.default_class(), NodeClass::Desktop);
        assert_eq!(Profile::Server.default_class(), NodeClass::Desktop);
        assert_eq!(Profile::Desktop.content_workers(), 2);
    }
}
