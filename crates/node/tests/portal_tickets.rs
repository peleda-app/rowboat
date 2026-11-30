//! Tickets from the portal API through the node (`NodeBuilder::portal_tickets`): against the
//! loopback portal of `rowboat-relay-http`, the node registers its link key with the lent
//! session under its group, keeps a verified relay ticket for its link, hands the blind sync
//! instance a sync ticket when it needs one, and refuses a portal that answers for another key.

use std::sync::Arc;
use std::time::Duration;

use baton_core::Timestamp;
use baton_drop::admission::{AdmissionConfig, BoxGate};
use baton_drop::{DropConfig, DropService, MemoryDropStore};
use baton_identity::{Identity, PublicKey};
use baton_keys::KemSecret;
use baton_link_iroh::IrohConfig;
use baton_mailbox::{BoxId, Mailbox};
use baton_mailbox_memory::MemoryMailbox;
use baton_relay_local::{Admit, LocalRelay};
use baton_ticket::Verifier;
use rowboat_api::{BlindState, RelayTicket};
use rowboat_blind::{BlindConfig, BlindService, Instance, MemoryStore, TicketPolicy};
use rowboat_blind_client::{InProcess, Transport};
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_iroh::IrohEndpoints;
use rowboat_node::testing::test_node_built;
use rowboat_node::{BlindSync, Clock, ManualClock, PortalTickets};
use rowboat_relay_http::PortalConfig;
use rowboat_relay_http::testing::{MockPortal, Mode, session};

const PATIENCE: Duration = Duration::from_secs(60);
const REALM: &str = "sync.example.com";

async fn until(what: &str, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn key_of(api_id: &str) -> [u8; 32] {
    PublicKey::from_node_id(&baton_core::NodeId::new(api_id).unwrap())
        .unwrap()
        .to_bytes()
}

async fn portal(clock: &ManualClock) -> Arc<MockPortal> {
    let c = clock.clone();
    let mock = MockPortal::spawn(Arc::new(move || u64::try_from(c.now_ms()).unwrap())).await;
    mock.pending_polls
        .store(0, std::sync::atomic::Ordering::SeqCst);
    mock
}

fn tickets(mock: &MockPortal) -> PortalTickets {
    PortalTickets {
        config: PortalConfig::new(mock.endpoint(), mock.signer()),
        session: Some(session()),
    }
}

fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_registers_its_link_key_and_keeps_a_relay_ticket_from_the_portal() {
    let manual = ManualClock::at(now_ms());
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    let mock = portal(&manual).await;
    let relay = LocalRelay::spawn(Arc::new(|_, _| Admit::Allow("any".into()))).await;
    let net: Arc<dyn Endpoints> = Arc::new(IrohEndpoints::new(IrohConfig {
        relays: vec![],
        fleet_relays: vec![relay.url().clone()],
        direct: false,
        ..IrohConfig::default()
    }));
    let t = test_node_built(clock, Some(net), |b| b.portal_tickets(tickets(&mock)))
        .await
        .unwrap();
    let api = t.node.api();
    until("a valid relay ticket", async || {
        matches!(
            api.link_status().await.unwrap().ticket,
            RelayTicket::Valid { .. }
        )
    })
    .await;
    let key = key_of(&api.node_info().await.unwrap().node_id);
    let regs = mock.registrations.lock().unwrap().clone();
    assert_eq!(regs.len(), 1);
    assert_eq!(regs[0]["kind"], "node");
    assert_eq!(
        mock.devices.lock().unwrap().get(&key),
        Some(&t.node.genesis_hash().unwrap()),
        "the link key, under the group's genesis hash"
    );
    t.node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_portal_answering_for_another_key_leaves_the_node_without_a_ticket() {
    let manual = ManualClock::at(now_ms());
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    let mock = portal(&manual).await;
    mock.set_mode(Mode::WrongSubject);
    let relay = LocalRelay::spawn(Arc::new(|_, _| Admit::Allow("any".into()))).await;
    let net: Arc<dyn Endpoints> = Arc::new(IrohEndpoints::new(IrohConfig {
        relays: vec![],
        fleet_relays: vec![relay.url().clone()],
        direct: false,
        ..IrohConfig::default()
    }));
    let t = test_node_built(clock, Some(net), |b| b.portal_tickets(tickets(&mock)))
        .await
        .unwrap();
    let api = t.node.api();
    until("the refusal to show", async || {
        api.link_status().await.unwrap().ticket == RelayTicket::Refused
    })
    .await;
    t.node.shutdown().await;
}

struct Gate(Arc<BlindService>);

impl BoxGate for Gate {
    fn admits(&self, id: &BoxId, reader: &PublicKey, _: Timestamp) -> bool {
        self.0.box_admits(id.as_bytes(), reader)
    }
}

async fn instance(edge: [u8; 32]) -> BlindSync {
    let clock: rowboat_blind::Clock = Arc::new(Timestamp::now);
    let verifier = Verifier::new(&rowboat_edge::domain(), &edge).unwrap();
    let service = Arc::new(
        BlindService::new(
            Arc::new(MemoryStore::new()),
            BlindConfig::new(REALM),
            Instance::new(Identity::generate(), KemSecret::generate().public()),
            TicketPolicy::Required(Box::new(verifier)),
            clock.clone(),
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
            clock.clone(),
        )
        .unwrap(),
    );
    let mailbox: Arc<dyn Mailbox> = Arc::new(MemoryMailbox::over(drop, clock).await.unwrap());
    let transport: Arc<dyn Transport> = Arc::new(InProcess(service));
    BlindSync {
        transport,
        mailbox,
        realm: REALM.into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blind_sync_on_peledas_instance_takes_its_ticket_from_the_portal() {
    let manual = ManualClock::at(now_ms());
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    let mock = portal(&manual).await;
    let blind = instance(mock.signer()).await;
    let t = test_node_built(clock, None, |b| {
        b.portal_tickets(tickets(&mock)).blind_sync(blind)
    })
    .await
    .unwrap();
    let status = t.node.api().enable_blind_sync(None).await.unwrap();
    assert_eq!(status.state, BlindState::Active);
    assert!(
        status.ticket_expires_at.is_some(),
        "enrolled with the portal's sync ticket"
    );
    t.node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blind_sync_without_an_entitlement_is_refused_on_peledas_instance() {
    let manual = ManualClock::at(now_ms());
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    let mock = portal(&manual).await;
    *mock.plan.lock().unwrap() = vec!["relay"];
    let blind = instance(mock.signer()).await;
    let t = test_node_built(clock, None, |b| {
        b.portal_tickets(tickets(&mock)).blind_sync(blind)
    })
    .await
    .unwrap();
    assert!(t.node.api().enable_blind_sync(None).await.is_err());
    t.node.shutdown().await;
}
