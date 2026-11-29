use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use baton_fleet::{FLEET_VERSION, Fleet, Region, Server};
use baton_link::{PinnedKeys, RelayUrl};
use baton_relay_local::{Admit, LocalRelay};
use baton_ticket::Domain;
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

const PATIENCE: Duration = Duration::from_secs(30);

fn url(s: &str) -> RelayUrl {
    RelayUrl::new(s).unwrap()
}

async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while !cond() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn everyone() -> Arc<dyn Trust> {
    struct Everyone;
    impl Trust for Everyone {
        fn allows(&self, _: &PublicKey) -> bool {
            true
        }
    }
    Arc::new(Everyone)
}

fn relay_only(own: Vec<RelayUrl>, fleet: Vec<RelayUrl>, ticket: Option<Vec<u8>>) -> IrohConfig {
    IrohConfig {
        relays: own,
        fleet_relays: fleet,
        relay_ticket: ticket,
        direct: false,
        open_timeout: Duration::from_secs(20),
        relay_failover: Duration::from_millis(800),
        ..IrohConfig::default()
    }
}

async fn bind(config: IrohConfig) -> (Identity, IrohLink) {
    let id = Identity::generate();
    let link = IrohLink::bind(&id, everyone(), config).await.unwrap();
    (id, link)
}

fn key_of(link: &IrohLink) -> [u8; 32] {
    link.local().to_bytes()
}

async fn echo(a: &IrohLink, b: &IrohLink) {
    let protocol = Protocol::new("echo").unwrap();
    let mut listener = b.listen(&protocol).await.unwrap();
    let serve = tokio::spawn(async move {
        let mut inc = listener.next_incoming().await;
        let mut buf = [0u8; 4];
        inc.stream.read_exact(&mut buf).await.unwrap();
        inc.stream.write_all(&buf).await.unwrap();
        inc.stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let mut s = tokio::time::timeout(PATIENCE, a.open(&b.local(), &protocol))
        .await
        .expect("open in time")
        .expect("open");
    s.write_all(b"ping").await.unwrap();
    s.flush().await.unwrap();
    let mut back = [0u8; 4];
    tokio::time::timeout(PATIENCE, s.read_exact(&mut back))
        .await
        .expect("echo in time")
        .unwrap();
    assert_eq!(&back, b"ping");
    serve.await.unwrap();
}

trait NextIncoming {
    async fn next_incoming(&mut self) -> Incoming;
}

impl NextIncoming for BoxStream<'static, Incoming> {
    async fn next_incoming(&mut self) -> Incoming {
        use futures::StreamExt;
        tokio::time::timeout(PATIENCE, self.next())
            .await
            .expect("an incoming stream in time")
            .expect("an incoming stream")
    }
}

fn introduce(a: &IrohLink, b: &IrohLink) {
    a.add_hint(
        &b.local(),
        PeerHint {
            direct: Vec::new(),
            relay: b.current_relay(),
        },
    )
    .unwrap();
    b.add_hint(
        &a.local(),
        PeerHint {
            direct: Vec::new(),
            relay: a.current_relay(),
        },
    )
    .unwrap();
}

fn server(id: &str, healthy: bool) -> Server {
    Server {
        id: id.into(),
        host: format!("{id}.relay.example.net"),
        healthy,
    }
}

fn fleet() -> Fleet {
    Fleet {
        version: FLEET_VERSION,
        serial: 1,
        issued_at: 1,
        regions: vec![
            Region {
                id: "eu".into(),
                servers: vec![
                    server("eu1", true),
                    server("eu2", false),
                    server("eu3", true),
                ],
            },
            Region {
                id: "us".into(),
                servers: vec![server("us1", true)],
            },
        ],
    }
}

#[test]
fn the_plan_puts_own_relays_first_and_keeps_an_own_relay_free_when_the_fleet_repeats_it() {
    let own = url("https://own.example.net");
    let a = url("https://a.example.net");
    let plan = RelayPlan {
        own: vec![own.clone()],
        fleet: vec![a.clone(), own.clone(), a.clone()],
    };
    let order = plan.order();
    assert_eq!(
        order,
        vec![
            PlannedRelay {
                url: own,
                fleet: false
            },
            PlannedRelay {
                url: a,
                fleet: true
            },
        ]
    );
    assert!(RelayPlan::default().is_empty());
}

#[test]
fn a_plan_from_the_fleet_follows_latency_then_rendezvous_and_skips_unhealthy_servers() {
    let domain = Domain::new("example-edge").unwrap();
    let own = url("https://own.example.net");
    let f = fleet();
    let plan = RelayPlan::from_fleet(vec![own.clone()], &domain, &f, b"group-1", &[("us", 5)]);
    assert_eq!(plan.own, vec![own]);
    assert_eq!(
        plan.fleet[0].as_str().trim_end_matches('/'),
        "https://us1.relay.example.net"
    );
    assert_eq!(plan.fleet.len(), 3, "eu2 is unhealthy");
    let eu: Vec<&str> = baton_fleet::rank(&domain, b"group-1", &f.regions[0].servers)
        .iter()
        .map(|s| s.host.as_str())
        .collect();
    assert_eq!(
        plan.fleet[1..]
            .iter()
            .map(|u| u
                .as_str()
                .trim_start_matches("https://")
                .trim_end_matches('/'))
            .collect::<Vec<_>>(),
        eu
    );
    let other = RelayPlan::from_fleet(vec![], &domain, &f, b"group-1", &[("us", 5)]);
    assert_eq!(
        other.fleet, plan.fleet,
        "every device of the group gets the same order"
    );
}

#[test]
fn the_token_is_unpadded_base64url_of_the_ticket() {
    assert_eq!(relay_token(&[0xfb, 0xff]), "-_8");
    assert_eq!(relay_token(b""), "");
}

proptest! {
    #[test]
    fn plan_order_is_own_then_fleet_without_duplicates(
        own in prop::collection::vec(0u8..6, 0..5),
        fleet in prop::collection::vec(0u8..6, 0..8),
    ) {
        let u = |i: &u8| url(&format!("https://r{i}.example.net"));
        let plan = RelayPlan { own: own.iter().map(u).collect(), fleet: fleet.iter().map(u).collect() };
        let order = plan.order();
        let mut seen = std::collections::BTreeSet::new();
        for p in &order {
            prop_assert!(seen.insert(p.url.as_str().to_owned()), "a duplicate");
            prop_assert_eq!(p.fleet, !plan.own.contains(&p.url));
        }
        let first_fleet = order.iter().position(|p| p.fleet).unwrap_or(order.len());
        prop_assert!(order[first_fleet..].iter().all(|p| p.fleet), "own relays come first");
        for x in own.iter().chain(fleet.iter()) {
            prop_assert!(order.iter().any(|p| p.url == u(x)));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_only_links_talk_through_a_local_relay_and_say_so() {
    let relay = LocalRelay::spawn_open().await;
    let (_, a) = bind(relay_only(vec![relay.url().clone()], vec![], None)).await;
    let (_, b) = bind(relay_only(vec![relay.url().clone()], vec![], None)).await;
    assert!(
        a.bound_addrs().is_empty(),
        "no UDP socket without direct paths"
    );
    until("both connected", || {
        a.relay_status().connected && b.relay_status().connected
    })
    .await;
    introduce(&a, &b);
    echo(&a, &b).await;
    assert_eq!(a.path(&b.local()), Some(PathKind::Relay));
    let status = a.relay_status();
    assert_eq!(status.relay.as_ref(), Some(relay.url()));
    assert!(status.own);
    assert_eq!(status.ticket, TicketUse::None);
    assert!(!status.ticket_held);
    assert_eq!(status.position, 0);
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_on_one_network_report_a_direct_path() {
    let cfg = || IrohConfig {
        bind: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
        open_timeout: Duration::from_secs(5),
        ..IrohConfig::default()
    };
    let (_, a) = bind(cfg()).await;
    let (_, b) = bind(cfg()).await;
    a.add_hint(
        &b.local(),
        PeerHint {
            direct: b.bound_addrs(),
            relay: None,
        },
    )
    .unwrap();
    assert_eq!(a.path(&b.local()), None, "no connection yet");
    echo(&a, &b).await;
    assert_eq!(a.path(&b.local()), Some(PathKind::Direct));
    assert_eq!(a.relay_status(), RelayStatus::default());
    assert_eq!(a.current_relay(), None);
    a.close().await;
    b.close().await;
}

fn tiered(ticket: &'static [u8]) -> baton_relay_local::Policy {
    Arc::new(move |_, token| match token {
        None => Admit::Allow("free".into()),
        Some(t) if t == relay_token(ticket) => Admit::Allow("paid".into()),
        Some(_) => Admit::Deny("ticket refused".into()),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ticket_goes_to_fleet_relays_and_never_to_an_own_relay() {
    const TICKET: &[u8] = b"a ticket";
    let relay = LocalRelay::spawn(tiered(TICKET)).await;
    let (_, paid) = bind(relay_only(
        vec![],
        vec![relay.url().clone()],
        Some(TICKET.to_vec()),
    ))
    .await;
    let (_, own) = bind(relay_only(
        vec![relay.url().clone()],
        vec![],
        Some(TICKET.to_vec()),
    ))
    .await;
    until("both connected", || {
        paid.relay_status().connected && own.relay_status().connected
    })
    .await;
    let p = relay.admissions_of(&key_of(&paid));
    assert_eq!(
        p.last().unwrap().token.as_deref(),
        Some(relay_token(TICKET).as_str())
    );
    assert_eq!(p.last().unwrap().decision, Admit::Allow("paid".into()));
    assert_eq!(paid.relay_status().ticket, TicketUse::Presented);
    assert!(!paid.relay_status().own);
    let o = relay.admissions_of(&key_of(&own));
    assert!(
        o.iter().all(|a| a.token.is_none()),
        "an own relay never sees the ticket"
    );
    assert_eq!(own.relay_status().ticket, TicketUse::None);
    assert!(own.relay_status().ticket_held);
    introduce(&paid, &own);
    echo(&paid, &own).await;
    assert_eq!(paid.path(&own.local()), Some(PathKind::Relay));
    paid.close().await;
    own.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_ticket_falls_back_to_the_free_tier() {
    let relay = LocalRelay::spawn(tiered(b"the real one")).await;
    let (_, link) = bind(relay_only(
        vec![],
        vec![relay.url().clone()],
        Some(b"forged".to_vec()),
    ))
    .await;
    until("connected on the free tier", || {
        let s = link.relay_status();
        s.connected && s.ticket == TicketUse::Refused
    })
    .await;
    let seen = relay.admissions_of(&key_of(&link));
    assert!(matches!(seen[0].decision, Admit::Deny(_)));
    assert_eq!(seen.last().unwrap().decision, Admit::Allow("free".into()));
    assert!(seen.last().unwrap().token.is_none());
    assert_eq!(
        link.current_relay().as_ref(),
        Some(relay.url()),
        "no failover for a refusal"
    );
    link.set_relay_ticket(Some(b"the real one".to_vec()))
        .await
        .unwrap();
    until("reconnected as paid", || {
        relay
            .admissions_of(&key_of(&link))
            .last()
            .is_some_and(|a| a.decision == Admit::Allow("paid".into()))
            && link.relay_status().connected
    })
    .await;
    assert_eq!(link.relay_status().ticket, TicketUse::Presented);
    link.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn setting_and_clearing_a_ticket_reconnects_with_and_without_it() {
    const TICKET: &[u8] = b"renewed";
    let relay = LocalRelay::spawn(tiered(TICKET)).await;
    let (_, link) = bind(relay_only(vec![], vec![relay.url().clone()], None)).await;
    until("connected free", || link.relay_status().connected).await;
    assert_eq!(link.relay_status().ticket, TicketUse::None);
    link.set_relay_ticket(Some(TICKET.to_vec())).await.unwrap();
    until("paid", || {
        relay
            .admissions_of(&key_of(&link))
            .last()
            .is_some_and(|a| a.token.is_some())
            && link.relay_status().connected
    })
    .await;
    link.set_relay_ticket(None).await.unwrap();
    until("free again", || {
        relay
            .admissions_of(&key_of(&link))
            .last()
            .is_some_and(|a| a.token.is_none())
            && link.relay_status().connected
    })
    .await;
    assert!(!link.relay_status().ticket_held);
    link.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_relay_fails_over_to_the_next_in_order_and_wraps_around() {
    let mut first = LocalRelay::spawn_open().await;
    let second = LocalRelay::spawn_open().await;
    let plan = vec![first.url().clone(), second.url().clone()];
    let (_, link) = bind(relay_only(vec![], plan, None)).await;
    until("on the first", || link.relay_status().connected).await;
    assert_eq!(link.relay_status().position, 0);
    first.stop().await;
    until("moved to the second", || {
        let s = link.relay_status();
        s.connected && s.position == 1
    })
    .await;
    assert_eq!(link.current_relay().as_ref(), Some(second.url()));

    let mut dead = LocalRelay::spawn_open().await;
    let dead_url = dead.url().clone();
    dead.stop().await;
    let alive = LocalRelay::spawn_open().await;
    link.set_relay_plan(RelayPlan {
        own: vec![alive.url().clone()],
        fleet: vec![dead_url.clone()],
    })
    .await
    .unwrap();
    until("on the own relay", || {
        let s = link.relay_status();
        s.connected && s.own && s.position == 0
    })
    .await;
    link.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_relay_down_at_bind_sends_the_link_to_the_second() {
    let mut dead = LocalRelay::spawn_open().await;
    let dead_url = dead.url().clone();
    dead.stop().await;
    let alive = LocalRelay::spawn_open().await;
    let (_, link) = bind(relay_only(
        vec![],
        vec![dead_url, alive.url().clone()],
        None,
    ))
    .await;
    until("on the second", || {
        let s = link.relay_status();
        s.connected && s.position == 1
    })
    .await;
    link.close().await;
}

#[tokio::test]
async fn a_link_bound_without_relays_refuses_a_plan() {
    let link = IrohLink::bind(
        &Identity::generate(),
        Arc::new(PinnedKeys::default()),
        IrohConfig {
            bind: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],
            ..IrohConfig::default()
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        link.set_relay_plan(RelayPlan {
            own: vec![url("https://own.example.net")],
            fleet: vec![],
        })
        .await,
        Err(LinkError::InvalidHint)
    ));
    assert!(link.set_relay_ticket(Some(vec![1])).await.is_ok());
    assert!(link.relay_status().ticket_held);
    assert_eq!(link.relay_status().relay, None);
    link.close().await;
}

#[tokio::test]
async fn plain_http_fleet_relays_off_loopback_are_refused_at_bind() {
    let r = IrohLink::bind(
        &Identity::generate(),
        Arc::new(PinnedKeys::default()),
        IrohConfig {
            fleet_relays: vec![url("http://relay.example.net")],
            ..IrohConfig::default()
        },
    )
    .await;
    assert!(matches!(r, Err(LinkError::InvalidHint)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewed_ticket_reaches_the_relay_with_its_new_bytes() {
    const OLD: &[u8] = b"ticket one";
    const NEW: &[u8] = b"ticket two";
    let relay = LocalRelay::spawn(Arc::new(|_, token| match token {
        Some(t) if t == relay_token(OLD) || t == relay_token(NEW) => Admit::Allow("paid".into()),
        Some(_) => Admit::Deny("refused".into()),
        None => Admit::Allow("free".into()),
    }))
    .await;
    let (_, link) = bind(relay_only(
        vec![],
        vec![relay.url().clone()],
        Some(OLD.to_vec()),
    ))
    .await;
    until("paid with the first", || {
        link.relay_status().connected
            && relay
                .admissions_of(&key_of(&link))
                .last()
                .is_some_and(|a| a.token.as_deref() == Some(relay_token(OLD).as_str()))
    })
    .await;
    link.set_relay_ticket(Some(NEW.to_vec())).await.unwrap();
    until("paid with the renewal", || {
        link.relay_status().connected
            && relay
                .admissions_of(&key_of(&link))
                .last()
                .is_some_and(|a| a.token.as_deref() == Some(relay_token(NEW).as_str()))
    })
    .await;
    link.close().await;
}
