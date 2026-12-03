//! The test profile's pieces: Skein's fake providers behind the node's factories, and a whole
//! test node over a temporary directory, the in-memory keystore and `rinse-mail-direct`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rinse_mail::Content;
use rowboat_keystore::Keystore;
use rowboat_keystore_memory::MemoryKeystore;
use skein_accounts::{AccountRecord, ProviderFactory, SenderFactory, SenderKind};
use skein_core::Credentials;
use skein_mail::testing::FakeMail;
use skein_mail::{MailError, MailProvider, MailSession};
use skein_send::testing::FakeSender;
use skein_send::{SendError, Sender};

use crate::{BuildError, Node, Profile, Providers, TestTiming};

/// The credential the fake alias service ([`FakeProviders::aliases`]) takes.
pub const ALIAS_KEY: &str = "alias-test-key-1";

/// One [`FakeMail`] per account (created on first use, with an `INBOX`, `Sent`, `Trash` and
/// `Archive`), one [`skein_pim::testing::FakePim`] per user name (created on first use with its
/// standard calendar and address book), one shared [`FakeSender`] and one alias service in memory (kind `memory`, taking
/// [`ALIAS_KEY`]) that every test node built from these fakes can connect accounts to. Sign-in
/// succeeds only with the password set by [`FakeProviders::require_password`] (any password when
/// none is set).
#[derive(Clone)]
pub struct FakeProviders {
    by_user: Arc<Mutex<BTreeMap<String, FakeMail>>>,
    pim_by_user: Arc<Mutex<BTreeMap<String, skein_pim::testing::FakePim>>>,
    password: Arc<Mutex<Option<String>>>,
    pim_password: Arc<Mutex<Option<String>>>,
    pim_gate: Arc<Mutex<Option<Arc<PimGate>>>>,
    sender: FakeSender,
    aliases: rowboat_aliases_memory::MemoryAliases,
}

impl Default for FakeProviders {
    fn default() -> Self {
        Self {
            by_user: Arc::default(),
            pim_by_user: Arc::default(),
            password: Arc::default(),
            pim_password: Arc::default(),
            pim_gate: Arc::default(),
            sender: FakeSender::default(),
            aliases: rowboat_aliases_memory::MemoryAliases::new(ALIAS_KEY),
        }
    }
}

impl FakeProviders {
    /// No servers yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The alias service the test nodes reach, to inspect and script it.
    pub fn aliases(&self) -> rowboat_aliases_memory::MemoryAliases {
        self.aliases.clone()
    }

    fn alias_services(&self) -> Vec<Arc<dyn rowboat_aliases::AliasConnector>> {
        vec![Arc::new(self.aliases.clone())]
    }

    /// Only `password` signs in from now on.
    pub fn require_password(&self, password: &str) {
        *self.password.lock().unwrap() = Some(password.to_owned());
    }

    /// The fake server for the user name `username` (accounts are matched by the user name of
    /// their setup), created with the standard mailboxes on first use.
    pub fn server(&self, username: &str) -> FakeMail {
        self.by_user
            .lock()
            .unwrap()
            .entry(username.to_owned())
            .or_insert_with(|| {
                let fake = FakeMail::new();
                for m in ["Sent", "Trash", "Archive"] {
                    fake.fill(m, 0, 0);
                }
                fake
            })
            .clone()
    }

    /// Calendars and contacts sign in only with `password` from now on (any password when none
    /// is set).
    pub fn require_pim_password(&self, password: &str) {
        *self.pim_password.lock().unwrap() = Some(password.to_owned());
    }

    /// Holds every calendars and contacts sign-in until the returned gate is opened.
    pub fn hold_pim_sign_ins(&self) -> Arc<PimGate> {
        let gate = Arc::new(PimGate {
            open: tokio::sync::Semaphore::new(0),
            waiting: std::sync::atomic::AtomicUsize::new(0),
        });
        *self.pim_gate.lock().unwrap() = Some(gate.clone());
        gate
    }

    /// The fake calendars and contacts server for the user name `username` (the setup's user
    /// name, else the account's), created with [`skein_pim::testing::FakePim::standard`].
    pub fn pim(&self, username: &str) -> skein_pim::testing::FakePim {
        self.pim_by_user
            .lock()
            .unwrap()
            .entry(username.to_owned())
            .or_insert_with(skein_pim::testing::FakePim::standard)
            .clone()
    }

    /// The shared sender, to read what was sent.
    pub fn sender(&self) -> FakeSender {
        self.sender.clone()
    }

    /// The factories for [`crate::NodeBuilder::providers`].
    pub fn providers(&self) -> Providers {
        Providers {
            mail: Arc::new(self.clone()),
            send: Arc::new(self.clone()),
            pim: Arc::new(self.clone()),
        }
    }

    fn admits(&self, credentials: &Credentials) -> bool {
        match (&*self.password.lock().unwrap(), credentials) {
            (None, _) => true,
            (Some(want), Credentials::Password { secret }) => want == secret,
            _ => false,
        }
    }

    fn username(record: &AccountRecord) -> String {
        record
            .settings
            .get("username")
            .and_then(|u| u.as_str())
            .unwrap_or_default()
            .to_owned()
    }
}

struct Refusing;

#[async_trait]
impl MailProvider for Refusing {
    async fn connect(&self) -> Result<Box<dyn MailSession>, MailError> {
        Err(MailError::Auth)
    }
}

#[async_trait]
impl Sender for Refusing {
    async fn check(&self) -> Result<skein_send::Limits, SendError> {
        Err(SendError::Auth("refused by the fake".into()))
    }

    async fn send(
        &self,
        _: &skein_send::Envelope,
        _: &[u8],
    ) -> Result<skein_send::SendReport, SendError> {
        Err(SendError::Auth("refused by the fake".into()))
    }

    fn saves_to_sent(&self) -> bool {
        false
    }
}

impl ProviderFactory for FakeProviders {
    fn build(
        &self,
        record: &AccountRecord,
        credentials: Credentials,
    ) -> Result<Arc<dyn MailProvider>, MailError> {
        if !self.admits(&credentials) {
            return Ok(Arc::new(Refusing));
        }
        Ok(Arc::new(self.server(&Self::username(record))))
    }
}

struct RefusingPim;

/// A gate calendars and contacts sign-ins wait at ([`FakeProviders::hold_pim_sign_ins`]).
pub struct PimGate {
    open: tokio::sync::Semaphore,
    waiting: std::sync::atomic::AtomicUsize,
}

impl PimGate {
    /// How many sign-ins wait at the gate now.
    pub fn waiting(&self) -> usize {
        self.waiting.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Lets every sign-in through, now and later.
    pub fn open(&self) {
        self.open
            .add_permits(tokio::sync::Semaphore::MAX_PERMITS / 2);
    }
}

struct GatedPim {
    gate: Arc<PimGate>,
    inner: Arc<dyn skein_pim::PimProvider>,
}

#[async_trait]
impl skein_pim::PimProvider for GatedPim {
    async fn connect(&self) -> Result<Box<dyn skein_pim::PimSession>, skein_pim::PimError> {
        self.gate
            .waiting
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let permit = self.gate.open.acquire().await;
        self.gate
            .waiting
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        drop(permit);
        self.inner.connect().await
    }
}

#[async_trait]
impl skein_pim::PimProvider for RefusingPim {
    async fn connect(&self) -> Result<Box<dyn skein_pim::PimSession>, skein_pim::PimError> {
        Err(skein_pim::PimError::Auth)
    }
}

impl skein_accounts::PimFactory for FakeProviders {
    fn build(
        &self,
        record: &AccountRecord,
        settings: &skein_accounts::PimSettings,
        credentials: Credentials,
    ) -> Result<Arc<dyn skein_pim::PimProvider>, skein_pim::PimError> {
        let wanted = self.pim_password.lock().unwrap().clone();
        let admitted = match (wanted, &credentials) {
            (None, _) => self.admits(&credentials),
            (Some(want), Credentials::Password { secret }) => &want == secret,
            _ => false,
        };
        if !admitted {
            return Ok(Arc::new(RefusingPim));
        }
        if matches!(
            settings.kind,
            skein_accounts::PimKind::Google | skein_accounts::PimKind::Graph
        ) {
            return Err(skein_pim::PimError::Config("needs OAuth".into()));
        }
        let user = settings
            .settings
            .get("username")
            .and_then(|u| u.as_str())
            .filter(|u| !u.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| Self::username(record));
        let inner: Arc<dyn skein_pim::PimProvider> = Arc::new(self.pim(&user));
        Ok(match self.pim_gate.lock().unwrap().clone() {
            Some(gate) => Arc::new(GatedPim { gate, inner }),
            None => inner,
        })
    }
}

impl SenderFactory for FakeProviders {
    fn build(
        &self,
        _: &AccountRecord,
        _: SenderKind,
        _: &serde_json::Value,
        credentials: Credentials,
    ) -> Result<Arc<dyn Sender>, SendError> {
        if !self.admits(&credentials) {
            return Ok(Arc::new(Refusing));
        }
        Ok(Arc::new(self.sender.clone()))
    }
}

/// A test node with its pieces, removed with its temporary directory when dropped.
pub struct TestNode {
    /// The node.
    pub node: Node,
    /// The fake servers and sender.
    pub fakes: FakeProviders,
    /// The keystore.
    pub keystore: MemoryKeystore,
    /// The data directory.
    pub dir: Arc<tempfile::TempDir>,
}

/// Fast timing for tests: 50 ms engine interval and heartbeat, 50 ms follower poll, the given
/// undo window.
pub fn fast(undo_ms: i64) -> TestTiming {
    TestTiming {
        heartbeat: Duration::from_millis(50),
        interval: Duration::from_millis(50),
        poll: Duration::from_millis(50),
        undo_ms,
        shutdown: Duration::from_secs(30),
        rounds: 1,
        fallback: None,
    }
}

/// Builds and starts a test node in a new temporary directory.
pub async fn test_node(undo_ms: i64) -> Result<TestNode, BuildError> {
    test_node_with_clock(undo_ms, Arc::new(crate::SystemClock)).await
}

/// [`test_node`] with the node's clock given, for decisions that depend on the time (the
/// freshness of arrivals: the fake servers date messages near the epoch).
pub async fn test_node_with_clock(
    undo_ms: i64,
    clock: Arc<dyn crate::Clock>,
) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let fakes = FakeProviders::new();
    let keystore = MemoryKeystore::new();
    let node = reopen_with_clock(&dir, &fakes, &keystore, undo_ms, clock).await?;
    Ok(TestNode {
        node,
        fakes,
        keystore,
        dir,
    })
}

/// Builds and starts a test node over an existing directory, fakes and keystore.
pub async fn reopen(
    dir: &tempfile::TempDir,
    fakes: &FakeProviders,
    keystore: &MemoryKeystore,
    undo_ms: i64,
) -> Result<Node, BuildError> {
    reopen_with_clock(dir, fakes, keystore, undo_ms, Arc::new(crate::SystemClock)).await
}

/// [`reopen`] with the node's clock given.
pub async fn reopen_with_clock(
    dir: &tempfile::TempDir,
    fakes: &FakeProviders,
    keystore: &MemoryKeystore,
    undo_ms: i64,
    clock: Arc<dyn crate::Clock>,
) -> Result<Node, BuildError> {
    reopen_on(dir, fakes, keystore, undo_ms, clock, None).await
}

/// [`reopen_with_clock`] with the endpoints the node binds its link and pairing endpoints on
/// (`rowboat-endpoint-memory` or loopback iroh in tests; none means no network).
pub async fn reopen_on(
    dir: &tempfile::TempDir,
    fakes: &FakeProviders,
    keystore: &MemoryKeystore,
    undo_ms: i64,
    clock: Arc<dyn crate::Clock>,
    endpoints: Option<Arc<dyn rowboat_endpoint::Endpoints>>,
) -> Result<Node, BuildError> {
    reopen_timed(dir, fakes, keystore, fast(undo_ms), clock, endpoints).await
}

/// A started test node with the given timing in a new temporary directory, without network.
pub async fn test_node_timed(timing: TestTiming) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let fakes = FakeProviders::new();
    let keystore = MemoryKeystore::new();
    let node = reopen_timed(
        &dir,
        &fakes,
        &keystore,
        timing,
        Arc::new(crate::SystemClock),
        None,
    )
    .await?;
    Ok(TestNode {
        node,
        fakes,
        keystore,
        dir,
    })
}

/// How a node of a multi-node test is built: its class, the fakes it shares with the other nodes
/// (one fake server per user name for all of them), its network and its revocation hook.
#[derive(Clone)]
pub struct Spec {
    /// The class it pairs as.
    pub class: baton_lease::NodeClass,
    /// The fake servers, shared between the nodes.
    pub fakes: FakeProviders,
    /// The network.
    pub endpoints: Arc<dyn rowboat_endpoint::Endpoints>,
    /// Timing.
    pub timing: TestTiming,
    /// Called when a wipe for the node verified after its revocation.
    pub on_wipe: Option<crate::WipeHook>,
    /// The self-lock: after how long, counted on which manual monotonic clock; the profile's
    /// default on the process's monotonic clock when `None`.
    pub lock: Option<SelfLock>,
}

/// The self-lock of a test node.
#[derive(Clone)]
pub struct SelfLock {
    /// The silence after which the node locks.
    pub after: Duration,
    /// The monotonic clock it counts on.
    pub clock: crate::ManualClock,
}

/// Timing for multi-node tests: 1 s heartbeats (the test profile's leases live eight heartbeats,
/// so a loaded machine does not make holders lapse), syncs every 100 ms, 100 ms follower polls and
/// replication rounds.
pub fn group_timing() -> TestTiming {
    TestTiming {
        heartbeat: Duration::from_secs(1),
        interval: Duration::from_millis(100),
        poll: Duration::from_millis(100),
        undo_ms: 0,
        shutdown: Duration::from_secs(30),
        rounds: 1,
        fallback: None,
    }
}

/// The phone's test profile: [`group_timing`] with the phone's proportions to a desktop's
/// ([`Profile::Phone`]): its takeover delay is twice the desktop's (32 heartbeats against 16), so
/// desktops of a group take a silent server's accounts first.
pub fn phone_timing() -> TestTiming {
    let desktop = group_timing();
    TestTiming {
        fallback: Some(crate::FallbackTiming::after(desktop.heartbeat * 32)),
        ..desktop
    }
}

/// A started node built from `spec` in a new temporary directory.
pub async fn test_node_as(spec: &Spec) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let keystore = MemoryKeystore::new();
    let node = reopen_as(&dir, &keystore, spec).await?;
    Ok(TestNode {
        node,
        fakes: spec.fakes.clone(),
        keystore,
        dir,
    })
}

/// [`test_node_as`] with the push services the node delivers through.
pub async fn test_node_as_with_push(
    spec: &Spec,
    senders: crate::PushSenders,
) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let keystore = MemoryKeystore::new();
    let node = reopen_as_with_push(&dir, &keystore, spec, senders).await?;
    Ok(TestNode {
        node,
        fakes: spec.fakes.clone(),
        keystore,
        dir,
    })
}

/// Builds and starts the node of `dir` and `keystore` from `spec`.
pub async fn reopen_as(
    dir: &tempfile::TempDir,
    keystore: &MemoryKeystore,
    spec: &Spec,
) -> Result<Node, BuildError> {
    reopen_as_with_push(dir, keystore, spec, crate::PushSenders::default()).await
}

/// [`reopen_as`] with the push services the node delivers through.
pub async fn reopen_as_with_push(
    dir: &tempfile::TempDir,
    keystore: &MemoryKeystore,
    spec: &Spec,
    senders: crate::PushSenders,
) -> Result<Node, BuildError> {
    reopen_as_built(dir, keystore, spec, senders, None, None, None).await
}

/// [`reopen_as`] with a blind sync instance ([`crate::NodeBuilder::blind_sync`]).
pub async fn reopen_as_with_blind(
    dir: &tempfile::TempDir,
    keystore: &MemoryKeystore,
    spec: &Spec,
    blind: crate::BlindSync,
) -> Result<Node, BuildError> {
    reopen_as_built(
        dir,
        keystore,
        spec,
        crate::PushSenders::default(),
        None,
        None,
        Some(blind),
    )
    .await
}

/// [`test_node_as`] with a blind sync instance.
pub async fn test_node_as_with_blind(
    spec: &Spec,
    blind: crate::BlindSync,
) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let keystore = MemoryKeystore::new();
    let node = reopen_as_with_blind(&dir, &keystore, spec, blind).await?;
    Ok(TestNode {
        node,
        fakes: spec.fakes.clone(),
        keystore,
        dir,
    })
}

/// [`reopen_as_with_push`] with a push gateway.
pub async fn reopen_as_with_gateway(
    dir: &tempfile::TempDir,
    keystore: &MemoryKeystore,
    spec: &Spec,
    senders: crate::PushSenders,
    gateway: rowboat_push_send_gateway::GatewayConfig,
) -> Result<Node, BuildError> {
    reopen_as_built(dir, keystore, spec, senders, None, Some(gateway), None).await
}

/// [`test_node_as_with_push`] with a push gateway.
pub async fn test_node_as_with_gateway(
    spec: &Spec,
    senders: crate::PushSenders,
    gateway: rowboat_push_send_gateway::GatewayConfig,
) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let keystore = MemoryKeystore::new();
    let node = reopen_as_with_gateway(&dir, &keystore, spec, senders, gateway).await?;
    Ok(TestNode {
        node,
        fakes: spec.fakes.clone(),
        keystore,
        dir,
    })
}

/// [`reopen_as`] with a blob cache.
pub async fn reopen_as_with_blobs(
    dir: &tempfile::TempDir,
    keystore: &MemoryKeystore,
    spec: &Spec,
    cache: crate::BlobCache,
) -> Result<Node, BuildError> {
    reopen_as_built(
        dir,
        keystore,
        spec,
        crate::PushSenders::default(),
        Some(cache),
        None,
        None,
    )
    .await
}

async fn reopen_as_built(
    dir: &tempfile::TempDir,
    keystore: &MemoryKeystore,
    spec: &Spec,
    senders: crate::PushSenders,
    cache: Option<crate::BlobCache>,
    gateway: Option<rowboat_push_send_gateway::GatewayConfig>,
    blind: Option<crate::BlindSync>,
) -> Result<Node, BuildError> {
    let content: Arc<dyn Content> = Arc::new(rinse_mail_direct::DirectContent::new());
    let ks: Arc<dyn Keystore> = Arc::new(keystore.clone());
    let mut builder = Node::builder()
        .profile(Profile::Test(spec.timing))
        .data_dir(dir.path().join("node"))
        .keystore(ks)
        .content(content)
        .providers(spec.fakes.providers())
        .alias_services(spec.fakes.alias_services())
        .endpoints(spec.endpoints.clone())
        .push_senders(senders)
        .class(spec.class)
        .without_flush();
    if let Some(h) = &spec.on_wipe {
        builder = builder.on_wipe(h.clone());
    }
    if let Some(l) = &spec.lock {
        builder = builder
            .self_lock(l.after)
            .monotonic(Arc::new(l.clock.clone()));
    }
    if let Some(c) = cache {
        builder = builder.blob_cache(c);
    }
    if let Some(g) = gateway {
        builder = builder.push_gateway(g);
    }
    if let Some(b) = blind {
        builder = builder.blind_sync(b);
    }
    let node = builder.build().await?;
    node.start().await;
    Ok(node)
}

/// A started test node with a blob cache, a backup tier or both, on `clock`.
pub async fn test_node_with_blobs(
    clock: Arc<dyn crate::Clock>,
    cache: Option<crate::BlobCache>,
    backup: Option<Arc<dyn skein_storage::Objects>>,
) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let fakes = FakeProviders::new();
    let keystore = MemoryKeystore::new();
    let node = reopen_with_blobs(&dir, &fakes, &keystore, clock, cache, backup).await?;
    Ok(TestNode {
        node,
        fakes,
        keystore,
        dir,
    })
}

/// Builds and starts the node of an existing directory with a blob cache, a backup tier, both or
/// neither, on `clock`.
pub async fn reopen_with_blobs(
    dir: &tempfile::TempDir,
    fakes: &FakeProviders,
    keystore: &MemoryKeystore,
    clock: Arc<dyn crate::Clock>,
    cache: Option<crate::BlobCache>,
    backup: Option<Arc<dyn skein_storage::Objects>>,
) -> Result<Node, BuildError> {
    let content: Arc<dyn Content> = Arc::new(rinse_mail_direct::DirectContent::new());
    let mut builder = Node::builder()
        .profile(Profile::Test(fast(0)))
        .data_dir(dir.path().join("node"))
        .keystore(Arc::new(keystore.clone()))
        .content(content)
        .providers(fakes.providers())
        .clock(clock)
        .without_flush();
    if let Some(c) = cache {
        builder = builder.blob_cache(c);
    }
    if let Some(b) = backup {
        builder = builder.blob_backup(b);
    }
    let node = builder.build().await?;
    node.start().await;
    Ok(node)
}

async fn reopen_timed(
    dir: &tempfile::TempDir,
    fakes: &FakeProviders,
    keystore: &MemoryKeystore,
    timing: TestTiming,
    clock: Arc<dyn crate::Clock>,
    endpoints: Option<Arc<dyn rowboat_endpoint::Endpoints>>,
) -> Result<Node, BuildError> {
    reopen_full(dir, fakes, keystore, timing, clock, endpoints, None).await
}

/// [`reopen_on`] with a relay ticket source ([`crate::NodeBuilder::relay_tickets`]).
pub async fn reopen_with_tickets(
    dir: &tempfile::TempDir,
    fakes: &FakeProviders,
    keystore: &MemoryKeystore,
    clock: Arc<dyn crate::Clock>,
    endpoints: Arc<dyn rowboat_endpoint::Endpoints>,
    tickets: crate::RelayTickets,
) -> Result<Node, BuildError> {
    reopen_full(
        dir,
        fakes,
        keystore,
        fast(0),
        clock,
        Some(endpoints),
        Some(tickets),
    )
    .await
}

async fn reopen_full(
    dir: &tempfile::TempDir,
    fakes: &FakeProviders,
    keystore: &MemoryKeystore,
    timing: TestTiming,
    clock: Arc<dyn crate::Clock>,
    endpoints: Option<Arc<dyn rowboat_endpoint::Endpoints>>,
    tickets: Option<crate::RelayTickets>,
) -> Result<Node, BuildError> {
    let content: Arc<dyn Content> = Arc::new(rinse_mail_direct::DirectContent::new());
    let keystore: Arc<dyn Keystore> = Arc::new(keystore.clone());
    let mut builder = Node::builder()
        .profile(Profile::Test(timing))
        .data_dir(dir.path().join("node"))
        .keystore(keystore)
        .content(content)
        .providers(fakes.providers())
        .alias_services(fakes.alias_services())
        .clock(clock)
        .without_flush();
    if let Some(e) = endpoints {
        builder = builder.endpoints(e);
    }
    if let Some(t) = tickets {
        builder = builder.relay_tickets(t);
    }
    let node = builder.build().await?;
    node.start().await;
    Ok(node)
}

/// A started test node in a new temporary directory, on `endpoints`.
pub async fn test_node_on(
    clock: Arc<dyn crate::Clock>,
    endpoints: Arc<dyn rowboat_endpoint::Endpoints>,
) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let fakes = FakeProviders::new();
    let keystore = MemoryKeystore::new();
    let node = reopen_on(&dir, &fakes, &keystore, 0, clock, Some(endpoints)).await?;
    Ok(TestNode {
        node,
        fakes,
        keystore,
        dir,
    })
}

/// A started test node in a new temporary directory using the blind sync instance `blind`
/// ([`crate::NodeBuilder::blind_sync`]).
pub async fn test_node_with_blind(
    clock: Arc<dyn crate::Clock>,
    blind: crate::BlindSync,
) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let fakes = FakeProviders::new();
    let keystore = MemoryKeystore::new();
    let content: Arc<dyn Content> = Arc::new(rinse_mail_direct::DirectContent::new());
    let ks: Arc<dyn Keystore> = Arc::new(keystore.clone());
    let node = Node::builder()
        .profile(Profile::Test(fast(0)))
        .data_dir(dir.path().join("node"))
        .keystore(ks)
        .content(content)
        .providers(fakes.providers())
        .alias_services(fakes.alias_services())
        .clock(clock)
        .without_flush()
        .blind_sync(blind)
        .build()
        .await?;
    node.start().await;
    Ok(TestNode {
        node,
        fakes,
        keystore,
        dir,
    })
}

/// A started test node in a new temporary directory on `clock` (and `endpoints`, if any), its
/// builder passed through `edit` before it is built.
pub async fn test_node_built(
    clock: Arc<dyn crate::Clock>,
    endpoints: Option<Arc<dyn rowboat_endpoint::Endpoints>>,
    edit: impl FnOnce(crate::NodeBuilder) -> crate::NodeBuilder,
) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let fakes = FakeProviders::new();
    let keystore = MemoryKeystore::new();
    let content: Arc<dyn Content> = Arc::new(rinse_mail_direct::DirectContent::new());
    let ks: Arc<dyn Keystore> = Arc::new(keystore.clone());
    let mut builder = Node::builder()
        .profile(Profile::Test(fast(0)))
        .data_dir(dir.path().join("node"))
        .keystore(ks)
        .content(content)
        .providers(fakes.providers())
        .alias_services(fakes.alias_services())
        .clock(clock)
        .without_flush();
    if let Some(e) = endpoints {
        builder = builder.endpoints(e);
    }
    let node = edit(builder).build().await?;
    node.start().await;
    Ok(TestNode {
        node,
        fakes,
        keystore,
        dir,
    })
}

/// A started test node with these alias services instead of the fakes' memory service.
pub async fn test_node_with_aliases(
    connectors: Vec<Arc<dyn rowboat_aliases::AliasConnector>>,
) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let fakes = FakeProviders::new();
    let keystore = MemoryKeystore::new();
    let content: Arc<dyn Content> = Arc::new(rinse_mail_direct::DirectContent::new());
    let ks: Arc<dyn Keystore> = Arc::new(keystore.clone());
    let node = Node::builder()
        .profile(Profile::Test(fast(0)))
        .data_dir(dir.path().join("node"))
        .keystore(ks)
        .content(content)
        .providers(fakes.providers())
        .alias_services(connectors)
        .without_flush()
        .build()
        .await?;
    node.start().await;
    Ok(TestNode {
        node,
        fakes,
        keystore,
        dir,
    })
}

impl Node {
    /// Whether this node still keeps an alias record or an alias credential of `account`.
    pub async fn holds_alias_records_for_tests(&self, account: &rowboat_api::AccountId) -> bool {
        let control = &self.core.local.control;
        let tenant = &self.core.tenant;
        let records = control
            .list(
                tenant,
                &format!("{}/{account}", crate::aliases::RECORDS),
                None,
                10,
            )
            .await
            .unwrap_or_default();
        let credentials = control
            .list(tenant, &format!("credentials/{account}"), None, 100)
            .await
            .unwrap_or_default();
        !records.is_empty() || credentials.iter().any(|p| p.contains("/alias-"))
    }

    /// Whether this node holds a sealed alias credential of `account` for `service` that opens
    /// under its keyring.
    pub async fn opens_alias_credential_for_tests(
        &self,
        account: &rowboat_api::AccountId,
        service: &rowboat_api::ServiceKind,
    ) -> bool {
        let path = format!("credentials/{account}/alias-{service}");
        let Ok(Some((sealed, _))) = self.core.local.control.get(&self.core.tenant, &path).await
        else {
            return false;
        };
        let Ok(id) = skein_core::AccountId::new(account.as_str()) else {
            return false;
        };
        skein_keyring::open_account(&*self.core.keyring, &self.core.tenant, &id, &path, &sealed)
            .await
            .is_ok()
    }

    /// Deletes this node's alias records and alias credentials of `account`, as if it never
    /// had them.
    pub async fn drop_alias_records_for_tests(&self, account: &rowboat_api::AccountId) {
        let control = &self.core.local.control;
        let tenant = &self.core.tenant;
        let mut paths = control
            .list(
                tenant,
                &format!("{}/{account}", crate::aliases::RECORDS),
                None,
                100,
            )
            .await
            .unwrap_or_default();
        paths.extend(
            control
                .list(tenant, &format!("credentials/{account}"), None, 100)
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|p| p.contains("/alias-")),
        );
        for p in paths {
            let _ = control.delete(tenant, &p, skein_storage::Expect::Any).await;
        }
    }

    /// Whether the removal of `account` finished (its node record is gone).
    pub async fn removed_for_tests(&self, account: &rowboat_api::AccountId) -> bool {
        self.core
            .local
            .control
            .get(&self.core.tenant, &format!("rowboat/accounts/{account}"))
            .await
            .is_ok_and(|r| r.is_none())
    }

    /// Saves `draft` as a hostile peer would: sealed for its own account without
    /// `rowboat_api::check::draft`, at `revision`, and carried to the owner of `under` (its own
    /// account unless given). `false` when it could not be issued here.
    pub async fn save_raw_draft_for_tests(
        &self,
        draft: &rowboat_api::Draft,
        revision: u64,
        under: Option<&rowboat_api::AccountId>,
    ) -> bool {
        let Ok(m) = self.core.group.membership() else {
            return false;
        };
        let mut draft = draft.clone();
        draft.revision = revision;
        let own = skein_core::AccountId::new(draft.account.as_str()).unwrap();
        let Ok((entry, body)) =
            rowboat_sync::drafts::seal_unchecked(&m, &own, &draft, self.core.clock.now_ms())
        else {
            return false;
        };
        let target = under.map_or(own, |a| skein_core::AccountId::new(a.as_str()).unwrap());
        let Ok(r) = self.core.replication() else {
            return false;
        };
        r.store_body(&target, bytes::Bytes::from(body))
            .await
            .is_ok()
            && r.save_draft(&target, entry, None).await.is_ok()
    }

    /// Every draft entry this node knows, by id: whether it is a tombstone and the send it waits
    /// behind.
    pub async fn draft_states_for_tests(
        &self,
    ) -> std::collections::BTreeMap<String, (bool, Option<String>)> {
        crate::api::known_drafts(&self.core)
            .await
            .unwrap()
            .into_iter()
            .map(|(id, k)| (id, (k.entry.deleted, k.entry.sending)))
            .collect()
    }

    /// How many sends this node queued, or is still queueing for a caller that may have gone,
    /// and has not seen settle.
    pub fn sends_in_flight_for_tests(&self) -> usize {
        self.core.sends.len()
    }

    /// How many of this node's draft saves wait for the owner's index.
    pub async fn unsent_drafts_for_tests(&self) -> usize {
        match self.core.replication() {
            Ok(r) => r.local_drafts().await.map_or(0, |l| l.len()),
            Err(_) => 0,
        }
    }

    /// Whether this node holds a live wipe record for the node `node_id`.
    pub fn holds_wipe_for_tests(&self, node_id: &str) -> bool {
        let Ok(m) = self.core.group.membership() else {
            return false;
        };
        self.core
            .notifier
            .wipes(&m)
            .iter()
            .any(|(target, _)| target.node_id().as_str() == node_id)
    }

    /// Appends `count` invented events to this node's own journal of `account` under `fence`
    /// (the fence of its local head when `None`), as a holder that still believes it leads
    /// would. Returns the fence used, or the storage's refusal.
    pub async fn write_for_tests(
        &self,
        account: &rowboat_api::AccountId,
        count: u64,
        fence: Option<u64>,
    ) -> Result<u64, skein_storage::StorageError> {
        let core = &self.core;
        let id = skein_core::AccountId::new(account.as_str()).unwrap();
        let head = core.local.log.signed_head(&core.tenant, &id).await?;
        let fence = fence.unwrap_or(head.head.fence.0);
        let events = (0..count)
            .map(|n| skein_core::Event {
                v: skein_core::SCHEMA_VERSION,
                seq: skein_core::Seq(0),
                at: skein_core::Timestamp(n as i64),
                account: id.clone(),
                key: format!("stale-{}-{n}", head.head.seq.0),
                origin: None,
                trace: None,
                body: skein_core::EventBody::ResyncRequired {
                    collection: "INBOX".into(),
                    reason: "test".into(),
                    domain: None,
                },
            })
            .collect();
        core.local
            .log
            .append(&core.tenant, &id, skein_core::FencingToken(fence), events)
            .await?;
        Ok(fence)
    }

    /// Makes this device treat the group's server as silent whatever it observes (`true`), or
    /// go back to judging by its own contact (`false`): a device that claims the server is
    /// silent while it is not.
    pub fn force_fallback_for_tests(&self, on: bool) {
        self.core.arbiter.force_fallback(on);
    }

    /// Why this device arbitrates without the server now: `Some("silence")`,
    /// `Some("leaving")`, or `None` while it follows the server (or is the server).
    pub fn fallback_for_tests(&self) -> Option<&'static str> {
        if !self.core.arbiter.in_fallback() {
            return None;
        }
        self.core.arbiter.fallback_reason().map(|r| match r {
            crate::fallback::Reason::Silence => "silence",
            crate::fallback::Reason::Leaving => "leaving",
        })
    }

    /// Whether this device's fallback arbiter decides its leases now (itself or another device).
    pub fn under_fallback_arbiter_for_tests(&self) -> bool {
        self.core.arbiter.arbiter().fallback()
    }

    /// The kind of grant behind this node's own head of `account`, if it carries one.
    pub async fn grant_for_tests(
        &self,
        account: &rowboat_api::AccountId,
    ) -> Option<rowboat_sync::GrantKind> {
        let id = skein_core::AccountId::new(account.as_str()).unwrap();
        let h = self
            .core
            .local
            .log
            .signed_head(&self.core.tenant, &id)
            .await
            .ok()?;
        rowboat_sync::head_grant(&h).map(|g| g.kind)
    }

    /// Whether this node keeps away from `account` for a fallback holder or a later grant.
    pub fn yields_for_tests(&self, account: &rowboat_api::AccountId) -> bool {
        self.core.arbiter.is_yielded(account.as_str())
    }

    /// This node's own head of `account` as it travels on the head protocol.
    pub async fn wire_head_for_tests(
        &self,
        account: &rowboat_api::AccountId,
    ) -> rowboat_sync::heads::WireHead {
        let id = skein_core::AccountId::new(account.as_str()).unwrap();
        let h = self
            .core
            .local
            .log
            .signed_head(&self.core.tenant, &id)
            .await
            .unwrap();
        rowboat_sync::heads::WireHead::new(&h, None)
    }

    /// Considers `head` as if the node `from` had announced it (verified, admitted, followed).
    pub async fn hear_for_tests(&self, from: &str, head: rowboat_sync::heads::WireHead) {
        let peer = baton_identity::PublicKey::from_node_id(&baton_core::NodeId::new(from).unwrap())
            .unwrap();
        if let Some(r) = self.core.replication.get() {
            r.hear(peer, vec![head]).await;
        }
    }

    /// An activity frame from this node to the node `to`, stamped `at_ms` and sealed as a hostile
    /// peer would, without `rowboat_api::activity::check`.
    pub fn activity_frame_for_tests(
        &self,
        to: &str,
        activity: &rowboat_api::Activity,
        at_ms: i64,
    ) -> Vec<u8> {
        let m = self.core.group.membership().unwrap();
        let to = crate::group::node_key(to).unwrap();
        rowboat_sync::activity::seal_unchecked(&m, &to, activity, at_ms).unwrap()
    }

    /// Sends `frame` to the node `to` on the activity protocol; true when it was acknowledged
    /// (a receiver acknowledges every frame it read, whatever it then does with it).
    pub async fn send_activity_frame_for_tests(&self, to: &str, frame: &[u8]) -> bool {
        let Some(link) = self.core.group.link().await else {
            return false;
        };
        let peer = crate::group::node_key(to).unwrap();
        let protocol =
            baton_link::Protocol::new(rowboat_sync::activity::ACTIVITY_PROTOCOL).unwrap();
        let limit = Duration::from_secs(5);
        let Ok(mut s) = link.open(&peer, &protocol).await else {
            return false;
        };
        rowboat_group::wire::write_frame(&mut *s, frame, limit)
            .await
            .is_ok()
            && rowboat_group::wire::read_frame(&mut *s, 1, limit)
                .await
                .is_ok()
    }

    /// Runs this node's receipt checks on `frame` as if the node `from` had sent it over the
    /// link; true when it raised an activity event.
    pub async fn receive_activity_for_tests(&self, from: &str, frame: &[u8]) -> bool {
        let peer = crate::group::node_key(from).unwrap();
        crate::activity::receive(&self.core, &peer, frame).await
    }

    /// [`rowboat_api::NodeApi::publish_activity`] without its checks, with `between` run after
    /// the activity went out and before the node notes it live; the devices it reached.
    pub async fn publish_activity_with_for_tests(
        &self,
        activity: rowboat_api::Activity,
        between: impl std::future::Future<Output = ()>,
    ) -> u32 {
        crate::activity::publish_with(&self.core, activity, between).await
    }

    /// [`Node::receive_activity_for_tests`] with `between` run after the replica lookups and
    /// before the frame is raised.
    pub async fn receive_activity_with_for_tests(
        &self,
        from: &str,
        frame: &[u8],
        between: impl std::future::Future<Output = ()>,
    ) -> bool {
        let peer = crate::group::node_key(from).unwrap();
        crate::activity::receive_with(&self.core, &peer, frame, between).await
    }

    /// A leaving notice for this node's group, signed by `signer` (this node's key when `None`)
    /// and dated now.
    pub fn leaving_notice_for_tests(&self, signer: Option<&baton_identity::Identity>) -> Vec<u8> {
        let m = self.core.group.membership().unwrap();
        let id = signer.unwrap_or(&m.keys().identity);
        crate::fallback::Leaving::sign(id, m.group().as_str(), self.core.clock.now_ms())
    }

    /// Sends `notice` to the node `to` on the leaving protocol; true when it was acknowledged.
    pub async fn send_leaving_for_tests(&self, to: &str, notice: &[u8]) -> bool {
        let Some(link) = self.core.group.link().await else {
            return false;
        };
        let peer =
            baton_identity::PublicKey::from_node_id(&baton_core::NodeId::new(to).unwrap()).unwrap();
        let protocol = baton_link::Protocol::new(crate::fallback::LEAVING_PROTOCOL).unwrap();
        let limit = Duration::from_secs(5);
        let Ok(mut s) = link.open(&peer, &protocol).await else {
            return false;
        };
        rowboat_group::wire::write_frame(&mut *s, notice, limit)
            .await
            .is_ok()
            && rowboat_group::wire::read_frame(&mut *s, 16, limit)
                .await
                .is_ok()
    }

    /// The head `(seq, fence)` of the offer of `account`'s state this node holds, if any.
    pub async fn offer_head_for_tests(
        &self,
        account: &rowboat_api::AccountId,
    ) -> Option<(u64, u64)> {
        let id = skein_core::AccountId::new(account.as_str()).unwrap();
        let offer = self.core.replication.get()?.staged(&id).await?;
        let h = offer.signed(&self.core.tenant).ok()?;
        Some((h.head.seq.0, h.head.fence.0))
    }

    /// The revision of draft `id` this node gave the blind sync instance, if it did.
    pub fn mirrored_for_tests(&self, id: &str) -> Option<u64> {
        self.core.blind.flows.mirrored_revision(id)
    }

    /// The bytes the blind sync instance charges this node's group for, when it answers.
    pub async fn blind_bytes_for_tests(&self) -> Option<u64> {
        crate::blind::flows::used_bytes(&self.core).await
    }

    /// The sequence number of the last journal snapshot of `account` this node wrote.
    pub fn snapshot_for_tests(&self, account: &rowboat_api::AccountId) -> Option<u64> {
        self.core.blind.flows.snapshot_of(account.as_str())
    }

    /// Whether this node holds an offer of `account`'s state from the node that leads it.
    pub async fn holds_offer_for_tests(&self, account: &rowboat_api::AccountId) -> bool {
        let id = skein_core::AccountId::new(account.as_str()).unwrap();
        match self.core.replication.get() {
            Some(r) => r.staged(&id).await.is_some(),
            None => false,
        }
    }

    /// Whether this node runs a lease server now.
    pub async fn serves_leases_for_tests(&self) -> bool {
        self.core.arbiter.serves().await
    }

    /// Whether this node accepts `head` as a peer's: its attestation verifies against this
    /// node's group log now (the signer counts and may lead the account).
    pub fn accepts_head_for_tests(&self, head: &rowboat_sync::heads::WireHead) -> bool {
        let (Ok(m), Ok((signed, _))) =
            (self.core.group.membership(), head.signed(&self.core.tenant))
        else {
            return false;
        };
        rowboat_sync::verify_remote(&m, &signed, m.now()).is_ok()
    }

    /// Whether this node opens the keys of `account`'s current key epoch.
    pub fn opens_keys_for_tests(&self, account: &rowboat_api::AccountId) -> bool {
        let Ok(m) = self.core.group.membership() else {
            return false;
        };
        let r = rowboat_group::account_resource(account.as_str()).unwrap();
        let epoch = m.with_log(|l| l.state().resource(&r).map_or(0, |x| x.epoch()));
        m.resource_keys(&r, epoch).is_ok()
    }

    /// Asks this node's arbiter for `account`'s lease as its engine would; true when granted.
    pub async fn asks_lease_for_tests(&self, account: &rowboat_api::AccountId) -> bool {
        use baton_lease::Leases;
        let Some(engine) = self.core.engine.get() else {
            return false;
        };
        let id = skein_core::AccountId::new(account.as_str()).unwrap();
        let group = skein_core::coordination::group(&self.core.tenant);
        let key = skein_core::coordination::lease_key(&id);
        matches!(
            self.core
                .arbiter
                .acquire(&group, &key, &engine.profile())
                .await,
            Ok(Some(_))
        )
    }

    /// Whether this node keeps a record of `account` (it replicates or leads it).
    pub async fn keeps_account_for_tests(&self, account: &rowboat_api::AccountId) -> bool {
        crate::api::meta_of(&self.core, account).await.is_some()
    }

    /// Whether this node holds a journal of `account` (a head past the empty one).
    pub async fn has_head_for_tests(&self, account: &rowboat_api::AccountId) -> bool {
        let id = skein_core::AccountId::new(account.as_str()).unwrap();
        self.core
            .local
            .log
            .signed_head(&self.core.tenant, &id)
            .await
            .is_ok_and(|h| h.head.seq.0 > 0)
    }

    /// The tenant this node stores under.
    pub fn tenant_for_tests(&self) -> String {
        self.core.tenant.to_string()
    }

    /// The event at `seq` of this node's journal of `account`, as text.
    pub async fn event_for_tests(
        &self,
        account: &rowboat_api::AccountId,
        seq: u64,
    ) -> Option<String> {
        let id = skein_core::AccountId::new(account.as_str()).unwrap();
        let events = self
            .core
            .local
            .log
            .read(&self.core.tenant, &id, skein_core::Seq(seq), 1)
            .await
            .ok()?;
        events.first().map(|e| format!("{e:?}"))
    }

    /// This device's push gateway grant as the records hold it: the nodes its sender key is
    /// sealed to (node ids), the capability's start and the revoke time it carries.
    pub async fn gateway_grant_for_tests(&self) -> Option<(Vec<String>, i64, Option<i64>)> {
        crate::push::ensure_loaded(&self.core).await;
        let m = self.core.group.membership().ok()?;
        let reg = self.core.notifier.registration(&m, &m.node())?;
        let g = reg.gateway?;
        let cap = rowboat_push_gateway::open_capability(&g.capability).ok()?;
        let nodes = g
            .senders
            .iter()
            .filter_map(|s| baton_identity::PublicKey::from_bytes(&s.node).ok())
            .map(|k| k.node_id().to_string())
            .collect();
        Some((nodes, cap.not_before_ms, g.revoke_before_ms))
    }

    /// The gateway capability and opened sender secret this node holds for the device
    /// `node_id`, as the gateway sender would use them.
    pub async fn gateway_credential_for_tests(&self, node_id: &str) -> Option<(Vec<u8>, [u8; 32])> {
        crate::push::ensure_loaded(&self.core).await;
        let m = self.core.group.membership().ok()?;
        let (device, _) = self
            .core
            .notifier
            .registrations(&m)
            .into_iter()
            .find(|(d, _)| d.node_id().to_string() == node_id)?;
        let c = crate::push::gateway::credential(&self.core, &device.to_bytes())?;
        Some((c.capability, c.sender.to_bytes()))
    }

    /// The push pipeline's ledger of `account` on this node: the last page decided, how many
    /// notification keys it remembers, how many deliveries wait.
    pub async fn push_ledger_for_tests(
        &self,
        account: &rowboat_api::AccountId,
    ) -> (u64, usize, usize) {
        let l = crate::push::pipeline::load(&self.core, account.as_str()).await;
        (l.cursor, l.recent.len(), l.outbox.len())
    }

    /// Pushes this node delivered, and the devices a push service refused for good (node ids).
    pub fn push_counters_for_tests(&self) -> (u64, Vec<String>) {
        let state = self.core.notifier.state.lock().unwrap();
        let gone = state
            .unregistered
            .iter()
            .filter_map(|b| baton_identity::PublicKey::from_bytes(b).ok())
            .map(|k| k.node_id().to_string())
            .collect();
        (state.delivered, gone)
    }

    /// Signs a group record as this node and returns its encoding (attack tests).
    pub fn sign_record_for_tests(
        &self,
        key_device: Option<&str>,
        version: u64,
        body: Option<Vec<u8>>,
    ) -> Vec<u8> {
        let m = self.core.group.membership().unwrap();
        let key = match key_device {
            None => rowboat_group::records::RecordKey::NotifyRules,
            Some(id) => rowboat_group::records::RecordKey::PushRegistration(
                baton_identity::PublicKey::from_node_id(&baton_core::NodeId::new(id).unwrap())
                    .unwrap(),
            ),
        };
        rowboat_group::records::GroupRecord::sign(
            &m.keys().identity,
            m.group(),
            &m.genesis_hash(),
            key,
            version,
            self.core.clock.now_ms(),
            body,
        )
        .unwrap()
        .encode()
    }

    /// Signs a takeover delay record as this node and returns its encoding (attack tests).
    pub fn sign_takeover_for_tests(&self, version: u64, delay_ms: u64) -> Vec<u8> {
        let m = self.core.group.membership().unwrap();
        let body = rowboat_group::records::TakeoverDelay::new(Duration::from_millis(delay_ms))
            .unwrap()
            .encode();
        rowboat_group::records::GroupRecord::sign(
            &m.keys().identity,
            m.group(),
            &m.genesis_hash(),
            rowboat_group::records::RecordKey::TakeoverDelay,
            version,
            self.core.clock.now_ms(),
            Some(body),
        )
        .unwrap()
        .encode()
    }

    /// While `on`, this node handles commands from other nodes but never answers them.
    pub fn mute_command_replies_for_tests(&self, on: bool) {
        if let Some(r) = self.core.replication.get() {
            r.mute_replies(on);
        }
    }

    /// The takeover point this node keeps for `account`: the fallback grant's fence.
    pub async fn takeover_point_for_tests(&self, account: &rowboat_api::AccountId) -> Option<u64> {
        crate::handover::takeover(&self.core, account.as_str())
            .await
            .map(|t| t.fence)
    }

    /// Offers encoded group records to this node as a peer would; returns how many it took.
    pub async fn take_records_for_tests(&self, records: Vec<Vec<u8>>) -> usize {
        let m = self.core.group.membership().unwrap();
        crate::push::ensure_loaded(&self.core).await;
        let decoded = records
            .iter()
            .filter_map(|b| rowboat_group::records::GroupRecord::decode(b).ok())
            .collect();
        crate::push::take(&self.core, &m, decoded).await
    }

    /// Runs one round of the push task now (records exchange and the pipeline's tick).
    pub async fn push_round_for_tests(&self) {
        crate::push::exchange_all(&self.core).await;
        crate::notify::release(&self.core).await;
        crate::push::pipeline::tick(&self.core).await;
    }

    /// Stops this node's push pipeline for `account` as before an offer: its pages are kept, not
    /// decided, until it leads the account again.
    pub async fn stop_pushing_for_tests(&self, account: &rowboat_api::AccountId) {
        crate::push::pipeline::stop(&self.core, account.as_str()).await;
    }

    /// While `on`, this node serves journal segments to its peers but no message originals.
    pub fn withhold_blobs_for_tests(&self, on: bool) {
        if let Some(r) = self.core.replication.get() {
            r.withhold_blobs(on);
        }
    }

    /// This node's own signed head of `account`: `(seq, fence, digest)`.
    pub async fn head_for_tests(&self, account: &rowboat_api::AccountId) -> (u64, u64, [u8; 32]) {
        let id = skein_core::AccountId::new(account.as_str()).unwrap();
        let h = self
            .core
            .local
            .log
            .signed_head(&self.core.tenant, &id)
            .await
            .unwrap();
        (h.head.seq.0, h.head.fence.0, h.head.digest())
    }

    /// This node's own journal head of `account`.
    pub async fn journal_head_for_tests(
        &self,
        account: &rowboat_api::AccountId,
    ) -> skein_storage::JournalHead {
        let id = skein_core::AccountId::new(account.as_str()).unwrap();
        self.core
            .local
            .log
            .signed_head(&self.core.tenant, &id)
            .await
            .unwrap()
            .head
    }

    /// Replaces the command classes this node's member holds on `account` with `classes` (read,
    /// lead and admin stay). For the capability tests.
    pub async fn set_member_classes_for_tests(
        &self,
        account: &rowboat_api::AccountId,
        classes: &[&str],
    ) {
        use baton_group::{Capability, Op, Principal};
        let m = self.core.group.membership().unwrap();
        let member = m.member_key().unwrap().public();
        let mut caps: std::collections::BTreeSet<Capability> =
            [Capability::Read, Capability::Lead, Capability::Admin].into();
        caps.extend(classes.iter().map(|c| Capability::Command((*c).to_owned())));
        m.append(vec![Op::Grant {
            resource: rowboat_group::account_resource(account.as_str()).unwrap(),
            principal: Principal::Member(member),
            capabilities: caps,
        }])
        .await
        .unwrap();
    }

    /// Turns the node's directory back into what a phase 1 build left: a format 1 record, a
    /// roster of one at `system/roster`, no group log and none of the group's keys. For the
    /// upgrade tests; it shuts the node down itself, then reopen.
    pub async fn regress_to_phase1_for_tests(&self, keystore: &MemoryKeystore) {
        self.stop_tasks().await;
        use rowboat_keystore::KeyName;
        use skein_storage::{Expect, ObjectKey};
        let core = &self.core;
        let key = ObjectKey::parse("system/node").unwrap();
        let (bytes, _) = core.objects.get(&key).await.unwrap().unwrap();
        let mut record = crate::records::decode_node_record(&bytes).unwrap();
        record.v = 1;
        core.objects
            .put(
                &key,
                bytes::Bytes::from(crate::records::encode_node_record(&record)),
                Expect::Any,
            )
            .await
            .unwrap();
        let state = skein_storage::ControlState::new(core.storage.control.clone());
        let group = baton_core::GroupId::new(record.group.clone()).unwrap();
        let prefix = baton_state::RecordName::new("group").unwrap();
        use baton_state::StateStore;
        for name in state.list(&group, &prefix, None, 10_000).await.unwrap() {
            state
                .delete(&group, &name, baton_state::Expect::Any)
                .await
                .unwrap();
        }
        let me = baton_identity::Identity::from_secret_bytes(
            &keystore
                .get(&KeyName::new("rowboat.identity").unwrap())
                .await
                .unwrap()
                .unwrap()
                .expose()
                .try_into()
                .unwrap(),
        );
        let roster = baton_identity::Roster::genesis(&me, group);
        core.objects
            .put(
                &ObjectKey::parse("system/roster").unwrap(),
                bytes::Bytes::from(roster.to_bytes()),
                Expect::Any,
            )
            .await
            .unwrap();
        for name in [
            crate::boot::NODE_KEM,
            crate::boot::MEMBER,
            crate::boot::RECOVERY,
        ] {
            keystore.delete(&KeyName::new(name).unwrap()).await.unwrap();
        }
        core.directory.close().await;
    }
}

/// A started test node whose Original view loads remote images through `fetcher` and renders
/// through `content` (`rinse-mail-direct` when `None`).
pub async fn test_node_with_remote(
    fetcher: Option<Arc<dyn rowboat_remote::RemoteFetcher>>,
    content: Option<Arc<dyn Content>>,
) -> Result<TestNode, BuildError> {
    let dir = Arc::new(tempfile::tempdir().map_err(|_| BuildError::DataDir)?);
    let fakes = FakeProviders::new();
    let keystore = MemoryKeystore::new();
    let content = content.unwrap_or_else(|| Arc::new(rinse_mail_direct::DirectContent::new()) as _);
    let ks: Arc<dyn Keystore> = Arc::new(keystore.clone());
    let node = Node::builder()
        .profile(Profile::Test(fast(0)))
        .data_dir(dir.path().join("node"))
        .keystore(ks)
        .content(content)
        .providers(fakes.providers())
        .remote_fetcher(fetcher)
        .without_flush()
        .build()
        .await?;
    node.start().await;
    Ok(TestNode {
        node,
        fakes,
        keystore,
        dir,
    })
}
