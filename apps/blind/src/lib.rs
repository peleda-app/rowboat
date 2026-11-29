//! The blind sync server: `rowboat-blind`'s rules over a redb store, with baton's drop service
//! beside it for the outbox and wake boxes, served over HTTP/1.1 by `baton-drop-http`'s
//! connection handling, with optional TLS, upkeep and graceful shutdown.
//!
//! [`start`] runs it in the current tokio runtime (the `rowboat-blind` binary and tests use it).

pub mod config;
pub mod http;
pub mod store;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use baton_core::Timestamp;
use baton_drop::admission::{AdmissionConfig, BoxGate};
use baton_drop::{Clock, DropService, DropStore};
use baton_identity::{Identity, PublicKey};
use baton_keys::{KemPublic, KemSecret};
use baton_mailbox::BoxId;
use baton_ticket::Verifier;
use rowboat_blind::{BlindService, Instance, Random, TicketPolicy};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};

pub use config::Config;
pub use store::RedbBlindStore;

/// The blind store's file inside the data directory.
pub const BLIND_FILE: &str = "blind.redb";
/// The drop store's file inside the data directory.
pub const DROP_FILE: &str = "drop.redb";
/// The instance's node key seed (32 bytes, `0600`).
pub const KEY_FILE: &str = "instance.key";
/// The instance's KEM public key (its secret is never written).
pub const KEM_FILE: &str = "instance.kem";

const FLOOR_SETTING: &str = "revocations_floor";
const MIN_UPKEEP_GAP: Duration = Duration::from_secs(1);

/// Why the server could not start.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    /// The configuration is invalid.
    #[error("configuration: {0}")]
    Config(String),
    /// A store failed.
    #[error("store: {0}")]
    Store(String),
    /// A file or socket operation failed.
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
}

fn config_err(e: impl std::fmt::Display) -> ServiceError {
    ServiceError::Config(e.to_string())
}

fn store_err(e: impl std::fmt::Display) -> ServiceError {
    ServiceError::Store(e.to_string())
}

#[cfg(unix)]
fn private_dir(path: &Path) -> Result<(), ServiceError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn private_dir(path: &Path) -> Result<(), ServiceError> {
    std::fs::create_dir_all(path)?;
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), ServiceError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

/// The instance's identity in `dir`, created on first use: a fresh node key (kept `0600`) and the
/// public half of a fresh KEM key whose secret is dropped at once.
pub fn load_instance(dir: &Path) -> Result<Instance, ServiceError> {
    private_dir(dir)?;
    let key_path = dir.join(KEY_FILE);
    let kem_path = dir.join(KEM_FILE);
    if !key_path.exists() {
        let id = Identity::generate();
        let kem = KemSecret::generate().public();
        write_private(&key_path, &id.secret_bytes()[..])?;
        write_private(&kem_path, kem.as_bytes())?;
    }
    let seed = baton_drop_service::read_secret_file(&key_path).map_err(config_err)?;
    let seed: [u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| ServiceError::Config("instance.key must hold 32 bytes".into()))?;
    let kem = KemPublic::from_bytes(&std::fs::read(&kem_path)?)
        .map_err(|_| ServiceError::Config("instance.kem is not a KEM public key".into()))?;
    Ok(Instance::new(Identity::from_secret_bytes(&seed), kem))
}

/// The instance's node key, as the `identity` command prints it.
pub fn instance_key(dir: &Path) -> Result<PublicKey, ServiceError> {
    Ok(load_instance(dir)?.public())
}

struct Gate(Arc<BlindService>);

impl BoxGate for Gate {
    fn admits(&self, id: &BoxId, reader: &PublicKey, _: Timestamp) -> bool {
        self.0.box_admits(id.as_bytes(), reader)
    }
}

fn os_random() -> Random {
    Arc::new(|buf: &mut [u8]| {
        getrandom::fill(buf).expect("the operating system provides randomness")
    })
}

fn ticket_policy(config: &Config, blind: &RedbBlindStore) -> Result<TicketPolicy, ServiceError> {
    let Some(t) = &config.tickets else {
        return Ok(TicketPolicy::Open);
    };
    let signer: [u8; 32] = data_encoding::HEXLOWER_PERMISSIVE
        .decode(t.signer.as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| ServiceError::Config("tickets.signer must be 64 hex characters".into()))?;
    let floor = blind
        .setting(FLOOR_SETTING)
        .map_err(store_err)?
        .and_then(|b| b.try_into().ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0);
    let v = Verifier::with_floor(&rowboat_edge::domain(), &signer, floor).map_err(config_err)?;
    Ok(TicketPolicy::Required(Box::new(v)))
}

fn install_revocations(
    service: &BlindService,
    blind: &RedbBlindStore,
    file: Option<&PathBuf>,
) -> Result<(), ServiceError> {
    let Some(file) = file else { return Ok(()) };
    let bytes = std::fs::read(file)?;
    service
        .install_revocations(&bytes)
        .map_err(|e| ServiceError::Config(format!("revocations: {e}")))?;
    blind
        .set_setting(FLOOR_SETTING, &service.revocations_number().to_be_bytes())
        .map_err(store_err)
}

/// A running server.
pub struct Running {
    /// The address it listens on.
    pub addr: SocketAddr,
    /// The blind service.
    pub blind: Arc<BlindService>,
    /// The drop service beside it.
    pub drop: Arc<DropService>,
    /// The drop store.
    pub drop_store: Arc<baton_drop_service::RedbDropStore>,
    upkeep: Arc<Upkeep>,
    stop: watch::Sender<bool>,
    server: JoinHandle<()>,
    sweeper: JoinHandle<()>,
}

impl Running {
    /// Runs one round of upkeep now (see [`upkeep_once`]).
    pub async fn upkeep_now(&self) -> Result<usize, ServiceError> {
        upkeep_once(&self.upkeep).await
    }

    /// Stops accepting, lets requests in flight finish and returns once the server is down.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.server.await;
        self.sweeper.abort();
        let _ = self.sweeper.await;
    }
}

/// Opens both stores in `config.data_dir` (created `0700`), loads or creates the instance's
/// identity, checks the configuration, binds `config.listen` and serves until
/// [`Running::stop`]. `clock` judges freshness, expiry and rate limits.
pub async fn start(config: &Config, clock: Clock) -> Result<Running, ServiceError> {
    private_dir(&config.data_dir)?;
    let instance = load_instance(&config.data_dir)?;
    let blind_path = config.data_dir.join(BLIND_FILE);
    let drop_path = config.data_dir.join(DROP_FILE);
    let (blind_store, drop_store) = tokio::task::spawn_blocking(move || {
        let b = RedbBlindStore::open(&blind_path).map_err(store_err)?;
        let d = baton_drop_service::RedbDropStore::open(&drop_path, Default::default())
            .map_err(store_err)?;
        Ok::<_, ServiceError>((b, d))
    })
    .await
    .map_err(|e| ServiceError::Io(std::io::Error::other(e)))??;
    let blind_store = Arc::new(blind_store);
    let drop_store = Arc::new(drop_store);
    let tickets = ticket_policy(config, &blind_store)?;
    let blind = Arc::new(
        BlindService::new(
            blind_store.clone(),
            config.blind_config()?,
            instance,
            tickets,
            clock.clone(),
            os_random(),
        )
        .map_err(config_err)?,
    );
    let revocations = config
        .tickets
        .as_ref()
        .and_then(|t| t.revocations_file.clone());
    install_revocations(&blind, &blind_store, revocations.as_ref())?;
    let drop_cfg = config.drop_service_config();
    let admission = AdmissionConfig::closed().with_gate(Arc::new(Gate(blind.clone())));
    let mut dc = baton_drop_service::drop_config(&drop_cfg, admission);
    dc.untrusted = baton_drop::service::BoxLimits {
        max_box_bytes: dc.max_box_bytes,
        max_box_messages: dc.max_box_messages,
        max_ttl_ms: dc.max_ttl_ms,
    };
    let drop =
        Arc::new(DropService::new(drop_store.clone(), dc, clock.clone()).map_err(config_err)?);
    let tls = drop_cfg
        .tls
        .as_ref()
        .map(baton_drop_service::tls_config)
        .transpose()
        .map_err(config_err)?;
    let http = baton_drop_service::http_config(&drop_cfg);
    let listener = TcpListener::bind(config.listen).await?;
    let addr = listener.local_addr()?;
    let router = baton_drop_http::router(drop.clone(), http.clone(), clock.clone())
        .merge(http::router(blind.clone(), http::Limits::from_http(&http)));
    let (stop, rx) = watch::channel(false);
    let mut server_rx = rx.clone();
    let server = tokio::spawn(async move {
        baton_drop_http::serve(listener, router, &http, tls, async move {
            let _ = server_rx.wait_for(|s| *s).await;
        })
        .await
    });
    let upkeep_state = Arc::new(Upkeep {
        blind: blind.clone(),
        blind_store,
        drop: drop.clone(),
        drop_store: drop_store.clone(),
        revocations,
        clock,
    });
    let wake = Arc::new(Notify::new());
    let w = wake.clone();
    blind.set_release_hook(Arc::new(move || w.notify_one()));
    let sweeper = tokio::spawn(upkeep(upkeep_state.clone(), config.sweep_every(), wake, rx));
    Ok(Running {
        addr,
        blind,
        drop,
        drop_store,
        upkeep: upkeep_state,
        stop,
        server,
        sweeper,
    })
}

/// What one upkeep round works on.
pub struct Upkeep {
    /// The blind service.
    pub blind: Arc<BlindService>,
    /// Its store (for the revocation floor).
    pub blind_store: Arc<RedbBlindStore>,
    /// The drop service.
    pub drop: Arc<DropService>,
    /// The drop store.
    pub drop_store: Arc<baton_drop_service::RedbDropStore>,
    /// The revocation snapshot file, if any.
    pub revocations: Option<PathBuf>,
    /// The clock.
    pub clock: Clock,
}

/// One round of upkeep: the revocation snapshot if it changed, the blind service's sweep until
/// it has no more work (at most 64 steps), released boxes deleted from the drop store, and the
/// drop service's own sweep. Returns how many boxes were deleted.
pub async fn upkeep_once(u: &Upkeep) -> Result<usize, ServiceError> {
    let blind = u.blind.clone();
    let store = u.blind_store.clone();
    let revocations = u.revocations.clone();
    let released = tokio::task::spawn_blocking(move || {
        if let Err(e) = install_revocations(&blind, &store, revocations.as_ref()) {
            warn!(error = %e, "revocation snapshot not installed");
        }
        for _ in 0..64 {
            if !blind.sweep().map_err(store_err)?.more {
                break;
            }
        }
        blind.released_boxes(1024).map_err(store_err)
    })
    .await
    .map_err(|e| ServiceError::Io(std::io::Error::other(e)))??;
    let now = (u.clock)();
    let mut done = Vec::new();
    for b in &released {
        match u.drop_store.delete(&BoxId(*b), now).await {
            Ok(()) | Err(baton_drop::StoreError::Missing) => done.push(*b),
            Err(e) => warn!(error = %e, "released box not deleted"),
        }
    }
    let blind = u.blind.clone();
    let n = done.len();
    tokio::task::spawn_blocking(move || blind.forget_released(&done))
        .await
        .map_err(|e| ServiceError::Io(std::io::Error::other(e)))?
        .map_err(store_err)?;
    u.drop.sweep().await.map_err(store_err)?;
    Ok(n)
}

async fn upkeep(
    u: Arc<Upkeep>,
    every: Duration,
    wake: Arc<Notify>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            () = wake.notified() => {}
            _ = stop.wait_for(|s| *s) => return,
        }
        match upkeep_once(&u).await {
            Ok(n) => info!(boxes = n, "upkeep done"),
            Err(e) => warn!(error = %e, "upkeep failed"),
        }
        tokio::select! {
            () = tokio::time::sleep(MIN_UPKEEP_GAP) => {}
            _ = stop.wait_for(|s| *s) => return,
        }
    }
}
