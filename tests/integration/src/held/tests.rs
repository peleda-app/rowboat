use std::sync::Arc;
use std::time::Duration;

use baton_identity::{Identity, PublicKey};
use baton_link::{Protocol, Trust};
use futures::StreamExt;
use rowboat_endpoint::{Endpoint, Endpoints};
use rowboat_endpoint_memory::MemoryEndpoints;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

struct Everyone;

impl Trust for Everyone {
    fn allows(&self, _: &PublicKey) -> bool {
        true
    }
}

fn protocol() -> Protocol {
    Protocol::new("held-test").unwrap()
}

async fn bind(e: &dyn Endpoints) -> Endpoint {
    e.bind(&Identity::generate(), Arc::new(Everyone))
        .await
        .unwrap()
}

fn id(e: &Endpoint) -> String {
    e.link.local().node_id().to_string()
}

async fn echo(server: &Endpoint) -> tokio::task::JoinHandle<usize> {
    let mut listener = server.link.listen(&protocol()).await.unwrap();
    tokio::spawn(async move {
        let mut served = 0;
        while let Some(mut inc) = listener.next().await {
            let mut buf = [0u8; 2];
            inc.stream.read_exact(&mut buf).await.unwrap();
            inc.stream.write_all(&buf).await.unwrap();
            served += 1;
        }
        served
    })
}

async fn round_trip(client: &Endpoint, server: &Endpoint) {
    let mut s = client
        .link
        .open(&server.link.local(), &protocol())
        .await
        .unwrap();
    s.write_all(b"hi").await.unwrap();
    let mut back = [0u8; 2];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"hi");
}

#[tokio::test(start_paused = true)]
async fn a_held_dial_sends_nothing_and_fails_like_a_silent_peer() {
    let held = HeldDials::new(Arc::new(MemoryEndpoints::new()));
    let client = bind(&held).await;
    let server = bind(&held).await;
    let served = echo(&server).await;
    held.hold(&id(&server)[..6]);
    let started = tokio::time::Instant::now();
    let r = client.link.open(&server.link.local(), &protocol()).await;
    assert!(matches!(r, Err(LinkError::Unreachable)));
    assert_eq!(started.elapsed(), HELD_DIAL);
    server.link.close().await;
    assert_eq!(served.await.unwrap(), 0, "nothing reached the held peer");
}

#[tokio::test(start_paused = true)]
async fn a_waiting_dial_goes_through_once_released() {
    let held = Arc::new(HeldDials::new(Arc::new(MemoryEndpoints::new())));
    let client = bind(&*held).await;
    let server = bind(&*held).await;
    let _served = echo(&server).await;
    held.hold(&id(&server));
    let release = {
        let held = held.clone();
        tokio::spawn(async move {
            tokio::time::sleep(HELD_DIAL - Duration::from_secs(1)).await;
            held.release();
        })
    };
    let started = tokio::time::Instant::now();
    round_trip(&client, &server).await;
    assert_eq!(
        started.elapsed(),
        HELD_DIAL - Duration::from_secs(1),
        "the dial waited for the release"
    );
    release.await.unwrap();
    round_trip(&client, &server).await;
}

#[tokio::test(start_paused = true)]
async fn other_peers_and_links_bound_later_follow_the_gate() {
    let held = HeldDials::new(Arc::new(MemoryEndpoints::new()));
    let client = bind(&held).await;
    let server = bind(&held).await;
    let other = bind(&held).await;
    let _s = echo(&server).await;
    let _o = echo(&other).await;
    held.hold(&id(&server));
    let started = tokio::time::Instant::now();
    round_trip(&client, &other).await;
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "another peer is not held"
    );
    let late = bind(&held).await;
    assert!(matches!(
        late.link.open(&server.link.local(), &protocol()).await,
        Err(LinkError::Unreachable)
    ));
    held.release();
    round_trip(&late, &server).await;
}

const PROC_NET_UDP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  412: 0B00007F:8D3A 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2211 2 0000000000000000 0
";

const PROC_NET_UDP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  925: 00000000000000000000000000000000:C101 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3115 2 0000000000000000 0
";

#[test]
fn a_udp_port_listens_only_inside_the_range() {
    let link = 49400..=49409;
    assert!(!udp_listens("", link.clone()));
    assert!(
        !udp_listens(PROC_NET_UDP, link.clone()),
        "port 36154 is outside"
    );
    assert!(
        udp_listens(PROC_NET_UDP6, link.clone()),
        "port 49409 over IPv6"
    );
    assert!(udp_listens(
        &PROC_NET_UDP.replace("0B00007F:8D3A", "00000000:C0F8"),
        link.clone()
    ));
    assert!(
        !udp_listens(
            &PROC_NET_UDP.replace("0B00007F:8D3A 00000000:0000", "0B00007F:8D3A 0100007F:C0F8"),
            link.clone()
        ),
        "a remote port in the range is not a listener"
    );
    assert!(
        !udp_listens(
            &PROC_NET_UDP.replace("0B00007F:8D3A", "00000000:C102"),
            link.clone()
        ),
        "49410 is past the range"
    );
    assert!(!udp_listens("garbage\n 1: nonsense:ZZZZ x 07\n", link));
}

#[test]
#[should_panic(expected = "every peer")]
fn an_empty_prefix_is_refused() {
    HeldDials::new(Arc::new(MemoryEndpoints::new())).hold("");
}
