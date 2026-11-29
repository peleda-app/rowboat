//! Blind sync through the node's surface: a device certifies the instance in its group's log,
//! enrolls the group, shows its usage, keeps the instance's log current and turns it off again,
//! after which the instance holds nothing for the group and never takes it back.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use baton_core::Timestamp;
use baton_drop::admission::{AdmissionConfig, BoxGate};
use baton_drop::{DropConfig, DropService, MemoryDropStore};
use baton_identity::{Identity, PublicKey};
use baton_keys::KemSecret;
use baton_mailbox::{BoxId, Mailbox};
use baton_mailbox_memory::MemoryMailbox;
use rowboat_api::{BlindState, NodeError};
use rowboat_blind::{BlindConfig, BlindService, Instance, MemoryStore, TicketPolicy};
use rowboat_blind_client::{InProcess, Transport, TransportError};
use rowboat_node::testing::{test_node, test_node_with_blind};
use rowboat_node::{BlindSync, Clock, ManualClock};

const REALM: &str = "sync.example.com";
const START: i64 = 1_800_000_000_000;

struct Gate(Arc<BlindService>);

impl BoxGate for Gate {
    fn admits(&self, id: &BoxId, reader: &PublicKey, _: Timestamp) -> bool {
        self.0.box_admits(id.as_bytes(), reader)
    }
}

const DAY: i64 = 24 * 60 * 60 * 1000;

struct Switch {
    inner: InProcess,
    down: AtomicBool,
    proof_down: AtomicBool,
}

#[async_trait::async_trait]
impl Transport for Switch {
    async fn info(&self) -> Result<Vec<u8>, TransportError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(TransportError::Unreachable);
        }
        self.inner.info().await
    }

    async fn request(&self, raw: Vec<u8>) -> Result<Vec<u8>, TransportError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(TransportError::Unreachable);
        }
        self.inner.request(raw).await
    }

    async fn proof(&self, request: Vec<u8>) -> Result<Vec<u8>, TransportError> {
        if self.down.load(Ordering::SeqCst) || self.proof_down.load(Ordering::SeqCst) {
            return Err(TransportError::Unreachable);
        }
        self.inner.proof(request).await
    }
}

struct Instance_ {
    service: Arc<BlindService>,
    store: Arc<MemoryStore>,
    blind: BlindSync,
    switch: Arc<Switch>,
}

async fn instance(clock: &ManualClock, realm: &str) -> Instance_ {
    let c = clock.clone();
    let blind_clock: rowboat_blind::Clock = Arc::new(move || Timestamp(c.now_ms()));
    let store = Arc::new(MemoryStore::new());
    let service = Arc::new(
        BlindService::new(
            store.clone(),
            BlindConfig::new(REALM),
            Instance::new(Identity::generate(), KemSecret::generate().public()),
            TicketPolicy::Open,
            blind_clock.clone(),
            Arc::new(|b: &mut [u8]| getrandom::fill(b).unwrap()),
        )
        .unwrap(),
    );
    let drop = Arc::new(
        DropService::new(
            Arc::new(MemoryDropStore::new()),
            DropConfig::new(
                REALM,
                AdmissionConfig::closed().with_gate(Arc::new(Gate(service.clone()))),
            ),
            blind_clock.clone(),
        )
        .unwrap(),
    );
    let mailbox: Arc<dyn Mailbox> = Arc::new(MemoryMailbox::over(drop, blind_clock).await.unwrap());
    let switch = Arc::new(Switch {
        inner: InProcess(service.clone()),
        down: AtomicBool::new(false),
        proof_down: AtomicBool::new(false),
    });
    let transport: Arc<dyn Transport> = switch.clone();
    Instance_ {
        service,
        store,
        switch,
        blind: BlindSync {
            transport,
            mailbox,
            realm: realm.to_owned(),
        },
    }
}

#[tokio::test]
async fn a_device_turns_blind_sync_on_and_off() {
    let clock = ManualClock::at(START);
    let i = instance(&clock, REALM).await;
    let t = test_node_with_blind(Arc::new(clock.clone()), i.blind.clone())
        .await
        .unwrap();
    let api = t.node.api();
    let s = api.blind_sync_status().await.unwrap();
    assert_eq!(s.state, BlindState::Off);
    assert_eq!(s.realm.as_deref(), Some(REALM));
    assert_eq!(
        api.enable_blind_sync(Some(&[])).await.unwrap_err(),
        NodeError::InvalidInput
    );

    let on = api.enable_blind_sync(None).await.unwrap();
    assert_eq!(on.state, BlindState::Active);
    assert!(on.max_bytes > 0 && on.max_items > 0);
    assert_eq!(i.service.tenant_count().unwrap(), 1);
    let again = api.enable_blind_sync(None).await.unwrap();
    assert_eq!(
        again.state,
        BlindState::Active,
        "enabling twice is harmless"
    );

    clock.advance(60 * 60 * 1000);
    assert_eq!(
        api.blind_sync_status().await.unwrap().state,
        BlindState::Active
    );

    let off = api.disable_blind_sync().await.unwrap();
    assert_eq!(off.state, BlindState::Gone);
    assert_eq!(
        api.blind_sync_status().await.unwrap().state,
        BlindState::Gone
    );
    assert_eq!(
        api.enable_blind_sync(None).await.unwrap_err(),
        NodeError::Forbidden,
        "a revoked instance is never certified again"
    );
    i.service.sweep().unwrap();
    assert_eq!(i.service.tenant_count().unwrap(), 0);
    assert!(
        i.store.dump().len() < 8,
        "only the tenant's tombstone stays: {}",
        i.store.dump().len()
    );
}

#[tokio::test]
async fn an_instance_of_another_realm_is_refused() {
    let clock = ManualClock::at(START);
    let i = instance(&clock, "other.example.com").await;
    let t = test_node_with_blind(Arc::new(clock.clone()), i.blind.clone())
        .await
        .unwrap();
    let api = t.node.api();
    assert_eq!(
        api.blind_sync_status().await.unwrap().state,
        BlindState::Unreachable
    );
    assert_eq!(
        api.enable_blind_sync(None).await.unwrap_err(),
        NodeError::Forbidden
    );
    assert_eq!(i.service.tenant_count().unwrap(), 0);
}

#[tokio::test]
async fn a_node_without_an_instance_reports_off() {
    let t = test_node(0).await.unwrap();
    let api = t.node.api();
    let s = api.blind_sync_status().await.unwrap();
    assert_eq!((s.state, s.realm), (BlindState::Off, None));
    assert_eq!(
        api.enable_blind_sync(None).await.unwrap_err(),
        NodeError::Unavailable
    );
    assert_eq!(
        api.disable_blind_sync().await.unwrap_err(),
        NodeError::Unavailable
    );
}

#[tokio::test]
async fn a_revocation_the_instance_missed_reaches_it_later() {
    let clock = ManualClock::at(START);
    let i = instance(&clock, REALM).await;
    let t = test_node_with_blind(Arc::new(clock.clone()), i.blind.clone())
        .await
        .unwrap();
    let api = t.node.api();
    api.enable_blind_sync(None).await.unwrap();
    i.switch.down.store(true, Ordering::SeqCst);
    assert_eq!(
        api.disable_blind_sync().await.unwrap().state,
        BlindState::Revoking,
        "revoked in the log, not yet heard by the instance"
    );
    assert_eq!(
        api.blind_sync_status().await.unwrap().state,
        BlindState::Revoking
    );
    i.service.sweep().unwrap();
    assert_eq!(
        i.service.tenant_count().unwrap(),
        1,
        "it still holds the group"
    );
    i.switch.down.store(false, Ordering::SeqCst);
    assert_eq!(
        api.blind_sync_status().await.unwrap().state,
        BlindState::Gone
    );
    i.service.sweep().unwrap();
    assert_eq!(i.service.tenant_count().unwrap(), 0);
    assert_eq!(
        api.blind_sync_status().await.unwrap().state,
        BlindState::Gone
    );
    assert_eq!(
        api.disable_blind_sync().await.unwrap().state,
        BlindState::Gone,
        "disabling again is harmless"
    );
}

#[tokio::test]
async fn the_instance_certificate_is_renewed_before_it_expires() {
    let clock = ManualClock::at(START);
    let i = instance(&clock, REALM).await;
    let t = test_node_with_blind(Arc::new(clock.clone()), i.blind.clone())
        .await
        .unwrap();
    let api = t.node.api();
    api.enable_blind_sync(None).await.unwrap();
    for _ in 0..3 {
        clock.advance(100 * DAY);
        assert_eq!(
            api.blind_sync_status().await.unwrap().state,
            BlindState::Active
        );
    }
    clock.advance(40 * DAY);
    assert_eq!(
        api.blind_sync_status().await.unwrap().state,
        BlindState::Active
    );
    clock.advance(30 * DAY);
    assert_eq!(
        api.blind_sync_status().await.unwrap().state,
        BlindState::Active,
        "renewed inside the last 30 days, so it never lapsed"
    );
}

#[tokio::test]
async fn an_expired_instance_certificate_shows_suspended_until_renewed() {
    let clock = ManualClock::at(START);
    let i = instance(&clock, REALM).await;
    let t = test_node_with_blind(Arc::new(clock.clone()), i.blind.clone())
        .await
        .unwrap();
    let api = t.node.api();
    api.enable_blind_sync(None).await.unwrap();
    for _ in 0..3 {
        clock.advance(100 * DAY);
        api.blind_sync_status().await.unwrap();
    }
    i.switch.proof_down.store(true, Ordering::SeqCst);
    clock.advance(70 * DAY);
    assert_eq!(
        api.blind_sync_status().await.unwrap().state,
        BlindState::Suspended
    );
    i.switch.proof_down.store(false, Ordering::SeqCst);
    assert_eq!(
        api.blind_sync_status().await.unwrap().state,
        BlindState::Active
    );
    assert_eq!(i.service.tenant_count().unwrap(), 1);
}
