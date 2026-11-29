//! Relays through the node's own surface: two devices on separate "networks" (no UDP, no
//! direct address, only a relay on loopback) pair by invite through the group's relay, and a
//! node keeps a relay ticket from its source, presents it to the fleet relay (never from a pairing
//! endpoint), renews it before it expires and drops to the free tier when the entitlement ends.
//! CPace and the fingerprint check still decide pairing.

use std::sync::Arc;
use std::time::Duration;

use baton_identity::PublicKey;
use baton_link::RelayUrl;
use baton_link_iroh::IrohConfig;
use baton_relay_local::{Admit, LocalRelay, Policy};
use baton_ticket::{Subject, Verifier, service};
use ed25519_dalek::SigningKey;
use futures::StreamExt;
use rowboat_api::{GroupEvent, NodeApi, PeerPath, RelayKind, RelayTicket};
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_iroh::IrohEndpoints;
use rowboat_group::invite::Invite;
use rowboat_node::testing::{TestNode, reopen_on, reopen_with_tickets, test_node_on};
use rowboat_node::{Clock, ManualClock, RelayTickets};
use rowboat_relay_memory::MemoryTickets;

const PATIENCE: Duration = Duration::from_secs(60);
const DAY: i64 = 24 * 60 * 60 * 1000;
const START: i64 = 1_800_000_000_000;

async fn until(what: &str, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn network(own: Vec<RelayUrl>, fleet: Vec<RelayUrl>) -> Arc<dyn Endpoints> {
    Arc::new(IrohEndpoints::new(IrohConfig {
        relays: own,
        fleet_relays: fleet,
        direct: false,
        open_timeout: Duration::from_secs(20),
        ..IrohConfig::default()
    }))
}

fn confirm_first_check(api: Arc<dyn NodeApi>) {
    let mut events = api.group_events();
    tokio::spawn(async move {
        while let Some(e) = events.next().await {
            if let GroupEvent::PairingCheck {
                pairing, confirm, ..
            } = e
                && confirm
            {
                let _ = api.confirm_pairing(&pairing, true).await;
                break;
            }
        }
    });
}

async fn restart(t: &mut TestNode, endpoints: &Arc<dyn Endpoints>, clock: Arc<dyn Clock>) {
    t.node.shutdown().await;
    let placeholder = rowboat_node::testing::test_node(0).await.unwrap();
    let old = std::mem::replace(&mut t.node, placeholder.node);
    drop(old);
    t.node = reopen_on(
        &t.dir,
        &t.fakes,
        &t.keystore,
        0,
        clock,
        Some(endpoints.clone()),
    )
    .await
    .unwrap();
}

/// A invites, B joins over the relay only; returns the relay the invite carried.
async fn pair_over_relay(
    a: &TestNode,
    b: &mut TestNode,
    b_net: &Arc<dyn Endpoints>,
    clock: Arc<dyn Clock>,
) -> RelayUrl {
    confirm_first_check(a.node.api());
    let invite = a.node.api().create_invite().await.unwrap();
    let parsed = Invite::from_qr(&invite.qr).unwrap();
    assert!(
        parsed.hint.direct.is_empty(),
        "nothing but the relay is known about the inviter's network"
    );
    let carried = RelayUrl::new(
        parsed
            .hint
            .relay
            .as_deref()
            .expect("the invite carries a relay"),
    )
    .unwrap();
    let result = tokio::time::timeout(PATIENCE, b.node.api().accept_invite(&invite.qr, None))
        .await
        .expect("paired in time")
        .unwrap();
    assert!(result.restart_required);
    restart(b, b_net, clock).await;
    assert_eq!(
        b.node.api().node_info().await.unwrap().group_id,
        a.node.api().node_info().await.unwrap().group_id
    );
    carried
}

fn key_of(node_id: &str) -> [u8; 32] {
    let id = baton_core::NodeId::new(node_id).unwrap();
    PublicKey::from_node_id(&id).unwrap().to_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_on_separate_networks_pair_through_the_groups_own_relay() {
    let relay = LocalRelay::spawn_open().await;
    let clock: Arc<dyn Clock> = Arc::new(rowboat_node::SystemClock);
    let a_net = network(vec![relay.url().clone()], vec![]);
    let b_net = network(vec![relay.url().clone()], vec![]);
    let a = test_node_on(clock.clone(), a_net.clone()).await.unwrap();
    let mut b = test_node_on(clock.clone(), b_net.clone()).await.unwrap();
    let carried = pair_over_relay(&a, &mut b, &b_net, clock).await;
    assert_eq!(&carried, relay.url());
    for t in [&a, &b] {
        assert_eq!(t.node.api().list_nodes().await.unwrap().len(), 2);
    }
    let b_id = b.node.api().node_info().await.unwrap().node_id;
    until("a sees b through the relay", async || {
        let s = a.node.api().link_status().await.unwrap();
        s.relay_connected
            && s.peers
                .iter()
                .any(|p| p.node_id == b_id && p.path == PeerPath::Relay)
    })
    .await;
    let s = a.node.api().link_status().await.unwrap();
    assert_eq!(s.relay, RelayKind::Own);
    assert_eq!(s.relay_url.as_deref(), Some(relay.url().as_str()));
    assert_eq!(s.ticket, RelayTicket::None);
    assert!(s.peers.iter().all(|p| p.path != PeerPath::Direct));
    a.node.shutdown().await;
    b.node.shutdown().await;
}

fn checking(signer: [u8; 32], clock: ManualClock) -> Policy {
    Arc::new(move |key, token| {
        let Some(token) = token else {
            return Admit::Allow("free".into());
        };
        let Ok(bytes) = data_encoding::BASE64URL_NOPAD.decode(token.as_bytes()) else {
            return Admit::Allow("free".into());
        };
        let verifier = Verifier::new(&rowboat_edge::domain(), &signer).unwrap();
        let now = u64::try_from(clock.now_ms()).unwrap();
        if verifier
            .check(&bytes, &Subject::Node(*key), service::RELAY, now)
            .is_ok()
        {
            return Admit::Allow("paid".into());
        }
        Admit::Allow("free".into())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_keeps_presents_and_renews_its_relay_ticket_and_falls_back_when_it_ends() {
    let manual = ManualClock::at(START);
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    let source = {
        let m = manual.clone();
        Arc::new(MemoryTickets::new(
            rowboat_edge::domain(),
            SigningKey::from_bytes(&[7; 32]),
            Arc::new(move || u64::try_from(m.now_ms()).unwrap()),
            4 * DAY as u64,
        ))
    };
    let relay = LocalRelay::spawn(checking(source.signer(), manual.clone())).await;
    let a_net = network(vec![], vec![relay.url().clone()]);
    let b_net = network(vec![], vec![relay.url().clone()]);

    let dir = Arc::new(tempfile::tempdir().unwrap());
    let fakes = rowboat_node::testing::FakeProviders::new();
    let keystore = rowboat_keystore_memory::MemoryKeystore::new();
    let node = reopen_with_tickets(
        &dir,
        &fakes,
        &keystore,
        clock.clone(),
        a_net.clone(),
        RelayTickets {
            source: source.clone(),
            signer: source.signer(),
        },
    )
    .await
    .unwrap();
    let a = TestNode {
        node,
        fakes,
        keystore,
        dir,
    };
    let a_id = a.node.api().node_info().await.unwrap().node_id;
    until("no entitlement yet", async || {
        a.node.api().link_status().await.unwrap().ticket == RelayTicket::NoEntitlement
    })
    .await;

    source.entitle(key_of(&a_id));
    manual.advance(rowboat_relay::RETRY_MAX_MS as i64 + 1);
    until("a valid ticket", async || {
        matches!(
            a.node.api().link_status().await.unwrap().ticket,
            RelayTicket::Valid { .. }
        )
    })
    .await;
    let RelayTicket::Valid { expires_at: first } = a.node.api().link_status().await.unwrap().ticket
    else {
        unreachable!()
    };
    assert_eq!(source.issued(), 1);

    let mut b = test_node_on(clock.clone(), b_net.clone()).await.unwrap();
    let carried = pair_over_relay(&a, &mut b, &b_net, clock.clone()).await;
    assert_eq!(&carried, relay.url(), "the invite carries the fleet relay");
    let b_id = b.node.api().node_info().await.unwrap().node_id;

    until("a is admitted as paid", async || {
        relay
            .admissions_of(&key_of(&a_id))
            .iter()
            .any(|x| x.decision == Admit::Allow("paid".into()))
    })
    .await;
    assert!(
        relay
            .admissions_of(&key_of(&b_id))
            .iter()
            .all(|x| x.token.is_none() && x.decision == Admit::Allow("free".into())),
        "b has no ticket and stays free"
    );
    let a_key = key_of(&a_id);
    let b_key = key_of(&b_id);
    assert!(
        relay
            .admissions()
            .iter()
            .filter(|x| x.key != a_key && x.key != b_key)
            .all(|x| x.token.is_none()),
        "pairing endpoints never present the node's ticket"
    );
    let s = a.node.api().link_status().await.unwrap();
    assert_eq!(s.relay, RelayKind::Fleet);
    assert!(s.peers.iter().any(|p| p.node_id == b_id));

    let renew = first - START - DAY;
    manual.advance(renew);
    until("renewed before expiry", async || {
        matches!(
            a.node.api().link_status().await.unwrap().ticket,
            RelayTicket::Valid { expires_at } if expires_at > first
        )
    })
    .await;
    assert_eq!(source.issued(), 2);
    let renewed_token = |x: &&baton_relay_local::Admission| {
        x.decision == Admit::Allow("paid".into()) && x.token.is_some()
    };
    until("the relay saw the renewed ticket", async || {
        relay
            .admissions_of(&a_key)
            .iter()
            .filter(renewed_token)
            .map(|x| x.token.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            >= 2
    })
    .await;

    source.revoke(&a_key);
    manual.advance(4 * DAY);
    until("the entitlement ended", async || {
        let s = a.node.api().link_status().await.unwrap();
        matches!(s.ticket, RelayTicket::NoEntitlement | RelayTicket::Expired)
    })
    .await;
    until("back on the free tier", async || {
        relay
            .admissions_of(&a_key)
            .last()
            .is_some_and(|x| x.token.is_none() && x.decision == Admit::Allow("free".into()))
    })
    .await;
    a.node.shutdown().await;
    b.node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ticket_the_node_refuses_is_reported_and_never_presented() {
    let manual = ManualClock::at(START);
    let clock: Arc<dyn Clock> = Arc::new(manual.clone());
    let pinned = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
    let impostor = {
        let m = manual.clone();
        Arc::new(MemoryTickets::new(
            rowboat_edge::domain(),
            SigningKey::from_bytes(&[9; 32]),
            Arc::new(move || u64::try_from(m.now_ms()).unwrap()),
            4 * DAY as u64,
        ))
    };
    let relay = LocalRelay::spawn(checking(pinned, manual.clone())).await;
    let net = network(vec![], vec![relay.url().clone()]);
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let fakes = rowboat_node::testing::FakeProviders::new();
    let keystore = rowboat_keystore_memory::MemoryKeystore::new();
    let node = reopen_with_tickets(
        &dir,
        &fakes,
        &keystore,
        clock.clone(),
        net.clone(),
        RelayTickets {
            source: impostor.clone(),
            signer: pinned,
        },
    )
    .await
    .unwrap();
    let id = node.api().node_info().await.unwrap().node_id;
    until("no entitlement yet", async || {
        node.api().link_status().await.unwrap().ticket == RelayTicket::NoEntitlement
    })
    .await;
    impostor.entitle(key_of(&id));
    manual.advance(rowboat_relay::RETRY_MAX_MS as i64 + 1);
    until("refused by the node's own check", async || {
        node.api().link_status().await.unwrap().ticket == RelayTicket::Refused
    })
    .await;
    assert!(impostor.issued() >= 1);
    assert!(
        relay.admissions().iter().all(|x| x.token.is_none()),
        "a ticket the node refuses never reaches a relay"
    );
    node.shutdown().await;
}
