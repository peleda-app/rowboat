use std::time::Duration;

use baton_fleet::{FLEET_VERSION, Region, Server};
use baton_link::RelayUrl;
use baton_relay_local::LocalRelay;

use super::*;

fn relay_only(relays: Vec<RelayUrl>) -> IrohEndpoints {
    IrohEndpoints::new(IrohConfig {
        relays,
        direct: false,
        open_timeout: Duration::from_secs(20),
        relay_failover: Duration::from_secs(2),
        ..IrohConfig::default()
    })
}

fn fleet(hosts: &[(&str, &str)]) -> Fleet {
    Fleet {
        version: FLEET_VERSION,
        serial: 1,
        issued_at: 1,
        regions: vec![Region {
            id: "eu".into(),
            servers: hosts
                .iter()
                .map(|(id, host)| Server {
                    id: (*id).into(),
                    host: (*host).into(),
                    healthy: true,
                })
                .collect(),
        }],
    }
}

fn domain() -> Domain {
    Domain::new("example-edge").unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conformance_on_loopback() {
    rowboat_endpoint::testing::endpoints(&IrohEndpoints::loopback()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conformance_through_a_local_relay_with_no_direct_paths() {
    let relay = LocalRelay::spawn_open().await;
    rowboat_endpoint::testing::endpoints(&relay_only(vec![relay.url().clone()])).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_conformance_through_a_local_relay() {
    let relay = LocalRelay::spawn_open().await;
    let factory = relay_only(vec![relay.url().clone()]);
    rowboat_endpoint::testing::relays(&factory).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relays_conformance_on_loopback_with_a_relay() {
    let relay = LocalRelay::spawn_open().await;
    let factory = IrohEndpoints::new(IrohConfig {
        relays: vec![relay.url().clone()],
        bind: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        open_timeout: Duration::from_secs(10),
        ..IrohConfig::default()
    });
    rowboat_endpoint::testing::relays(&factory).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hint_carries_the_relay_in_use_and_status_says_relay() {
    let relay = LocalRelay::spawn_open().await;
    let factory = relay_only(vec![relay.url().clone()]);
    let a = factory
        .bind(
            &Identity::generate(),
            Arc::new(baton_link::PinnedKeys::default()),
        )
        .await
        .unwrap();
    assert!(
        a.hint.direct.is_empty(),
        "no direct address without direct paths"
    );
    assert_eq!(a.hint.relay.as_ref(), Some(relay.url()));
    let relays = factory.relays().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !relays.status().connected {
        assert!(tokio::time::Instant::now() < deadline, "connected in time");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let s = relays.status();
    assert!(s.own);
    assert_eq!(s.relay.as_deref(), Some(relay.url().as_str()));
    assert_eq!(s.ticket, TicketUse::None);
    a.link.close().await;
}

#[test]
fn a_fleet_follows_the_own_relays_and_the_group_picks_the_server() {
    let own = RelayUrl::new("https://own.example.net").unwrap();
    let f = fleet(&[
        ("eu1", "eu1.relay.example.net"),
        ("eu2", "eu2.relay.example.net"),
        ("eu3", "eu3.relay.example.net"),
    ]);
    let factory = IrohEndpoints::new(IrohConfig {
        relays: vec![own.clone()],
        ..IrohConfig::default()
    })
    .with_fleet(FleetRelays {
        domain: domain(),
        fleet: f.clone(),
        latencies: vec![("eu".into(), 30)],
    })
    .unwrap();
    let before = factory.relay_plan();
    assert_eq!(before.own, vec![own]);
    assert_eq!(before.fleet.len(), 3);
    let expected = |group: &[u8]| -> String {
        let s = baton_fleet::rank(&domain(), group, &f.regions[0].servers)[0];
        format!("https://{}", s.host)
    };
    assert_eq!(before.fleet[0].as_str(), expected(b""));
    factory.hub.lock().unwrap().group = b"group-7".to_vec();
    assert_eq!(factory.relay_plan().fleet[0].as_str(), expected(b"group-7"));
    let twin = IrohEndpoints::new(IrohConfig::default())
        .with_fleet(FleetRelays {
            domain: domain(),
            fleet: f,
            latencies: vec![],
        })
        .unwrap();
    twin.hub.lock().unwrap().group = b"group-7".to_vec();
    assert_eq!(
        twin.relay_plan().fleet,
        factory.relay_plan().fleet,
        "two devices of one group agree"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_fleet_the_configured_order_holds_for_any_group() {
    let a = LocalRelay::spawn_open().await;
    let b = LocalRelay::spawn_open().await;
    let factory = IrohEndpoints::new(IrohConfig {
        fleet_relays: vec![a.url().clone(), b.url().clone()],
        direct: false,
        ..IrohConfig::default()
    });
    let e = factory
        .bind(
            &Identity::generate(),
            Arc::new(baton_link::PinnedKeys::default()),
        )
        .await
        .unwrap();
    assert_eq!(e.hint.relay.as_ref(), Some(a.url()));
    let relays = factory.relays().unwrap();
    relays.set_group(b"group-1").await.unwrap();
    assert_eq!(
        factory.relay_plan().fleet,
        vec![a.url().clone(), b.url().clone()]
    );
    relays
        .set_ticket(&baton_link::Link::local(&*e.link), Some(b"t".to_vec()))
        .await
        .unwrap();
    assert!(relays.status().ticket_held);
    e.link.close().await;
}

#[tokio::test]
async fn latencies_are_measured_per_region_and_silent_regions_left_out() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let f = Fleet {
        version: FLEET_VERSION,
        serial: 1,
        issued_at: 1,
        regions: vec![
            Region {
                id: "here".into(),
                servers: vec![Server {
                    id: "h1".into(),
                    host: "127.0.0.1".into(),
                    healthy: true,
                }],
            },
            Region {
                id: "down".into(),
                servers: vec![Server {
                    id: "d1".into(),
                    host: "127.0.0.1".into(),
                    healthy: false,
                }],
            },
        ],
    };
    assert!(f.check().is_ok());
    let measured = measure_latencies(&f, port, Duration::from_secs(2)).await;
    assert_eq!(measured.len(), 1);
    assert_eq!(measured[0].0, "here");
    drop(listener);
}

#[test]
fn hints_skip_unspecified_addresses_and_fill_ports() {
    let bound = vec![
        "0.0.0.0:4100".parse().unwrap(),
        "127.0.0.1:4101".parse().unwrap(),
    ];
    let h = hint(
        &bound,
        &[
            "192.0.2.7:0".parse().unwrap(),
            "127.0.0.1:4101".parse().unwrap(),
        ],
        Some(RelayUrl::new("https://relay.example.com").unwrap()),
    );
    assert_eq!(
        h.direct,
        vec![
            "127.0.0.1:4101".parse::<SocketAddr>().unwrap(),
            "192.0.2.7:4100".parse().unwrap()
        ]
    );
    assert_eq!(h.relay.unwrap().as_str(), "https://relay.example.com");
    let relay_only = hint(&[], &["192.0.2.7:0".parse().unwrap()], None);
    assert!(
        relay_only.direct.is_empty(),
        "no advertised address without a socket"
    );
}

#[test]
fn the_prefix_is_peleda() {
    let e = IrohEndpoints::new(IrohConfig::default());
    assert_eq!(e.config.alpn_prefix.as_str(), "peleda");
}

#[test]
fn a_ticket_in_the_configuration_is_dropped_since_it_names_no_key() {
    let e = IrohEndpoints::new(IrohConfig {
        relay_ticket: Some(vec![1, 2]),
        ..IrohConfig::default()
    });
    assert!(e.config.relay_ticket.is_none());
    assert!(!e.status().ticket_held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_endpoint_of_the_tickets_key_presents_it() {
    let relay = LocalRelay::spawn_open().await;
    let factory = IrohEndpoints::new(IrohConfig {
        fleet_relays: vec![relay.url().clone()],
        direct: false,
        ..IrohConfig::default()
    });
    let node = Identity::generate();
    let relays = factory.relays().unwrap();
    relays
        .set_ticket(&node.public(), Some(b"node ticket".to_vec()))
        .await
        .unwrap();
    let pairing_id = Identity::generate();
    let pairing = factory
        .bind(&pairing_id, Arc::new(baton_link::PinnedKeys::default()))
        .await
        .unwrap();
    let link = factory
        .bind(&node, Arc::new(baton_link::PinnedKeys::default()))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let seen = relay.admissions();
        let node_in = seen
            .iter()
            .any(|a| a.key == node.public().to_bytes() && a.token.is_some());
        let pairing_in = seen.iter().any(|a| a.key == pairing_id.public().to_bytes());
        if node_in && pairing_in {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "both connected in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        relay
            .admissions_of(&pairing_id.public().to_bytes())
            .iter()
            .all(|a| a.token.is_none()),
        "a pairing endpoint never shows the node's ticket"
    );
    pairing.link.close().await;
    link.link.close().await;
}

fn relays_of(f: Fleet) -> FleetRelays {
    FleetRelays {
        domain: domain(),
        fleet: f,
        latencies: vec![],
    }
}

fn serial(mut f: Fleet, serial: u64) -> Fleet {
    f.serial = serial;
    f
}

#[tokio::test]
async fn an_older_fleet_is_refused_and_leaves_the_plan_as_it_was() {
    let current = serial(fleet(&[("eu1", "eu1.relay.example.net")]), 5);
    let factory = IrohEndpoints::new(IrohConfig::default())
        .with_fleet(relays_of(current.clone()))
        .unwrap();
    let before = factory.relay_plan();
    let mut replayed = serial(fleet(&[("eu9", "eu9.relay.example.net")]), 4);
    assert_eq!(
        factory.set_fleet(relays_of(replayed.clone())).await,
        Err(SetFleetError::Rollback)
    );
    replayed.serial = 5;
    assert_eq!(
        factory.set_fleet(relays_of(replayed)).await,
        Err(SetFleetError::Conflict),
        "the applied serial with other content"
    );
    let mut unhealthy = current.clone();
    unhealthy.regions[0].servers[0].healthy = false;
    assert_eq!(
        factory.set_fleet(relays_of(unhealthy)).await,
        Err(SetFleetError::Conflict)
    );
    assert_eq!(factory.relay_plan(), before);
    assert_eq!(factory.fleet_serial(), 5);
    factory
        .set_fleet(FleetRelays {
            latencies: vec![("eu".into(), 12)],
            ..relays_of(current.clone())
        })
        .await
        .expect("the same document with new latencies");
    let newer = serial(fleet(&[("eu2", "eu2.relay.example.net")]), 6);
    factory.set_fleet(relays_of(newer)).await.unwrap();
    assert_eq!(factory.fleet_serial(), 6);
    assert_eq!(
        factory.relay_plan().fleet[0].as_str(),
        "https://eu2.relay.example.net"
    );
    assert_eq!(
        factory.set_fleet(relays_of(current)).await,
        Err(SetFleetError::Rollback)
    );
}

#[test]
fn the_floor_refuses_a_replayed_fleet_from_the_first_document_on() {
    let old = serial(fleet(&[("eu1", "eu1.relay.example.net")]), 3);
    let factory = IrohEndpoints::new(IrohConfig::default()).fleet_floor(7);
    assert!(matches!(
        factory.clone().with_fleet(relays_of(old)),
        Err(SetFleetError::Rollback)
    ));
    assert_eq!(factory.fleet_serial(), 0);
    assert!(factory.relay_plan().is_empty());
    let current = serial(fleet(&[("eu1", "eu1.relay.example.net")]), 7);
    let factory = factory.with_fleet(relays_of(current)).unwrap();
    assert_eq!(factory.fleet_serial(), 7);
}

fn everyone() -> Arc<dyn baton_link::Trust> {
    struct Everyone;
    impl baton_link::Trust for Everyone {
        fn allows(&self, _: &PublicKey) -> bool {
            true
        }
    }
    Arc::new(Everyone)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hint_follows_a_failover_and_a_peer_reaches_the_device_through_the_new_relay() {
    use futures::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut first = LocalRelay::spawn_open().await;
    let second = LocalRelay::spawn_open().await;
    let factory = relay_only(vec![first.url().clone(), second.url().clone()]);
    let relays = factory.relays().unwrap();
    let device_id = Identity::generate();
    let device = factory.bind(&device_id, everyone()).await.unwrap();
    assert_eq!(device.hint.relay.as_ref(), Some(first.url()));
    assert_eq!(relays.hint(&device_id.public()), Some(device.hint.clone()));
    first.stop().await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while relays
        .hint(&device_id.public())
        .and_then(|h| h.relay)
        .as_ref()
        != Some(second.url())
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "failed over in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_ne!(
        relays.hint(&device_id.public()),
        Some(device.hint.clone()),
        "the bind-time hint is stale"
    );

    let peer = relay_only(vec![second.url().clone()])
        .bind(&Identity::generate(), everyone())
        .await
        .unwrap();
    let protocol = baton_link::Protocol::new("moved").unwrap();
    let mut incoming = device.link.listen(&protocol).await.unwrap();
    let serve = tokio::spawn(async move {
        let mut inc = incoming.next().await.expect("an incoming stream");
        let mut buf = [0u8; 4];
        inc.stream.read_exact(&mut buf).await.unwrap();
        inc.stream.write_all(&buf).await.unwrap();
        inc.stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    device
        .link
        .add_hint(&peer.link.local(), peer.hint.clone())
        .unwrap();
    peer.link
        .add_hint(
            &device_id.public(),
            relays.hint(&device_id.public()).unwrap(),
        )
        .unwrap();
    let mut s = tokio::time::timeout(
        Duration::from_secs(30),
        peer.link.open(&device_id.public(), &protocol),
    )
    .await
    .expect("open in time")
    .expect("open through the new relay");
    s.write_all(b"ping").await.unwrap();
    s.flush().await.unwrap();
    let mut back = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(30), s.read_exact(&mut back))
        .await
        .expect("echo in time")
        .unwrap();
    assert_eq!(&back, b"ping");
    serve.await.unwrap();
    peer.link.close().await;
    device.link.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fleet_reaches_an_endpoint_bound_before_it_without_relays() {
    let factory = IrohEndpoints::loopback();
    let id = Identity::generate();
    let e = factory.bind(&id, everyone()).await.unwrap();
    let relays = factory.relays().unwrap();
    assert_eq!(relays.hint(&id.public()).unwrap().relay, None);
    factory
        .set_fleet(relays_of(fleet(&[("lo", "127.0.0.1")])))
        .await
        .unwrap();
    assert_eq!(
        relays.hint(&id.public()).unwrap().relay.unwrap().as_str(),
        "https://127.0.0.1"
    );
    assert_eq!(
        relays.hint(&id.public()).unwrap().direct,
        e.hint.direct,
        "the same sockets"
    );
    e.link.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_endpoint_does_not_keep_the_ticket_from_the_others() {
    let relay = LocalRelay::spawn_open().await;
    let factory = IrohEndpoints::new(IrohConfig {
        fleet_relays: vec![relay.url().clone()],
        direct: false,
        ..IrohConfig::default()
    });
    let relays = factory.relays().unwrap();
    let closed = factory
        .bind(&Identity::generate(), everyone())
        .await
        .unwrap();
    let node = Identity::generate();
    let link = factory.bind(&node, everyone()).await.unwrap();
    closed.link.close().await;
    assert_eq!(
        relays
            .set_ticket(&node.public(), Some(b"node ticket".to_vec()))
            .await,
        Err(EndpointError::Unavailable),
        "the closed endpoint is reported"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !relay
        .admissions_of(&node.public().to_bytes())
        .iter()
        .any(|a| a.token.is_some())
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the node's endpoint got the ticket anyway"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    link.link.close().await;
}
