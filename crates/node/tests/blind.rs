//! Blind sync through the node's surface: a device certifies the instance in its group's log,
//! enrolls the group, shows its usage, keeps the instance's log current and turns it off again,
//! after which the instance holds nothing for the group and never takes it back.

use std::sync::Arc;

use baton_core::Timestamp;
use baton_drop::admission::{AdmissionConfig, BoxGate};
use baton_drop::{DropConfig, DropService, MemoryDropStore};
use baton_identity::{Identity, PublicKey};
use baton_keys::KemSecret;
use baton_mailbox::{BoxId, Mailbox};
use baton_mailbox_memory::MemoryMailbox;
use rowboat_api::{BlindState, NodeError};
use rowboat_blind::{BlindConfig, BlindService, Instance, MemoryStore, TicketPolicy};
use rowboat_blind_client::{InProcess, Transport};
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

struct Instance_ {
    service: Arc<BlindService>,
    store: Arc<MemoryStore>,
    blind: BlindSync,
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
    let transport: Arc<dyn Transport> = Arc::new(InProcess(service.clone()));
    Instance_ {
        service,
        store,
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
