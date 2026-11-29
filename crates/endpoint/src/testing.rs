//! The conformance suite every [`Endpoints`] runs.
//!
//! ```ignore
//! #[tokio::test(flavor = "multi_thread")]
//! async fn conformance() {
//!     rowboat_endpoint::testing::endpoints(&MyEndpoints::new()).await;
//! }
//! ```

use std::sync::Arc;
use std::time::Duration;

use baton_identity::{Identity, PublicKey};
use baton_link::{LinkError, PinnedKeys, Protocol, Trust};
use futures::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{Endpoint, Endpoints};

const PATIENCE: Duration = Duration::from_secs(20);

struct Everyone;

impl Trust for Everyone {
    fn allows(&self, _: &PublicKey) -> bool {
        true
    }
}

async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
    tokio::time::timeout(PATIENCE, f)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"))
}

async fn echo_once(server: &Endpoint, protocol: &Protocol) -> tokio::task::JoinHandle<PublicKey> {
    let mut listener = server.link.listen(protocol).await.unwrap();
    tokio::spawn(async move {
        let mut inc = listener.next().await.expect("an incoming stream");
        let mut buf = [0u8; 5];
        inc.stream.read_exact(&mut buf).await.unwrap();
        inc.stream.write_all(&buf).await.unwrap();
        inc.stream.shutdown().await.unwrap();
        inc.peer
    })
}

async fn round_trip(client: &Endpoint, server: &Endpoint, protocol: &Protocol) {
    client
        .link
        .add_hint(&server.link.local(), server.hint.clone())
        .unwrap();
    let mut s = within("open", client.link.open(&server.link.local(), protocol))
        .await
        .unwrap();
    s.write_all(b"hello").await.unwrap();
    let mut back = [0u8; 5];
    within("echo", s.read_exact(&mut back)).await.unwrap();
    assert_eq!(&back, b"hello");
}

/// Runs the whole suite.
pub async fn endpoints(factory: &dyn Endpoints) {
    let protocol = Protocol::new("conformance").unwrap();
    let a_id = Identity::generate();
    let b_id = Identity::generate();
    let a_pins = Arc::new(PinnedKeys::new([b_id.public()]));
    let b_pins = Arc::new(PinnedKeys::new([a_id.public()]));
    let a = factory.bind(&a_id, a_pins.clone()).await.unwrap();
    let b = factory.bind(&b_id, b_pins).await.unwrap();
    assert_eq!(
        a.link.local(),
        a_id.public(),
        "local() is the identity's key"
    );
    assert_eq!(b.link.local(), b_id.public());

    let served = echo_once(&a, &protocol).await;
    round_trip(&b, &a, &protocol).await;
    assert_eq!(within("served", served).await.unwrap(), b_id.public());

    let open_id = Identity::generate();
    let open = factory.bind(&open_id, Arc::new(Everyone)).await.unwrap();
    let stranger_id = Identity::generate();
    let stranger = factory
        .bind(
            &stranger_id,
            Arc::new(PinnedKeys::new([open_id.public(), a_id.public()])),
        )
        .await
        .unwrap();
    let served = echo_once(&open, &protocol).await;
    round_trip(&stranger, &open, &protocol).await;
    assert_eq!(
        within("served", served).await.unwrap(),
        stranger_id.public()
    );

    let _listener = a
        .link
        .listen(&Protocol::new("other").unwrap())
        .await
        .unwrap();
    stranger
        .link
        .add_hint(&a.link.local(), a.hint.clone())
        .unwrap();
    let refused = within(
        "refusal",
        stranger
            .link
            .open(&a.link.local(), &Protocol::new("other").unwrap()),
    )
    .await;
    assert!(
        matches!(refused, Err(LinkError::Rejected)),
        "an endpoint refuses a peer its trust does not allow"
    );

    open.link.close().await;
    let served = echo_once(&a, &protocol).await;
    round_trip(&b, &a, &protocol).await;
    assert_eq!(
        within("served after another endpoint closed", served)
            .await
            .unwrap(),
        b_id.public()
    );

    for e in [a, b, stranger] {
        e.link.close().await;
    }
}

/// The suite for a factory with relays ([`Endpoints::relays`] is `Some`): `status` and `path`
/// answer at once, `hint` gives a bound endpoint's hint and nothing for an unknown key, a round trip between two of its endpoints leaves a path to the peer, setting
/// and clearing a ticket and setting a group are idempotent and keep the endpoints usable, and a
/// ticket stays held while other endpoints are bound (`ticket_held`).
pub async fn relays(factory: &dyn Endpoints) {
    let relays = factory.relays().expect("a factory with relays");
    let protocol = Protocol::new("relays-suite").unwrap();
    let a_id = Identity::generate();
    let b_id = Identity::generate();
    let trust: Arc<dyn Trust> = Arc::new(Everyone);
    let a = within("bind a", factory.bind(&a_id, trust.clone()))
        .await
        .unwrap();
    let b = within("bind b", factory.bind(&b_id, trust.clone()))
        .await
        .unwrap();
    let _ = relays.status();
    assert_eq!(relays.path(&Identity::generate().public()), None);
    assert_eq!(relays.hint(&Identity::generate().public()), None);
    assert_eq!(relays.hint(&a_id.public()), Some(a.hint.clone()));
    assert_eq!(relays.hint(&b_id.public()), Some(b.hint.clone()));

    a.link.add_hint(&b.link.local(), b.hint.clone()).unwrap();
    b.link.add_hint(&a.link.local(), a.hint.clone()).unwrap();
    let served = echo_once(&b, &protocol).await;
    round_trip(&a, &b, &protocol).await;
    within("served", served).await.unwrap();
    assert!(
        relays.path(&b_id.public()).is_some(),
        "a live connection has a path"
    );

    within(
        "set ticket",
        relays.set_ticket(&a_id.public(), Some(b"suite ticket".to_vec())),
    )
    .await
    .unwrap();
    within(
        "set ticket again",
        relays.set_ticket(&a_id.public(), Some(b"suite ticket".to_vec())),
    )
    .await
    .unwrap();
    assert!(relays.status().ticket_held);
    within("set group", relays.set_group(b"suite-group"))
        .await
        .unwrap();
    within("set group again", relays.set_group(b"suite-group"))
        .await
        .unwrap();
    let c_id = Identity::generate();
    let c = within("bind c", factory.bind(&c_id, trust.clone()))
        .await
        .unwrap();
    assert!(
        relays.status().ticket_held,
        "the ticket stays for later endpoints"
    );
    within("clear ticket", relays.set_ticket(&a_id.public(), None))
        .await
        .unwrap();
    assert!(!relays.status().ticket_held);
    assert_eq!(relays.status().ticket, crate::TicketUse::None);

    let b_now = relays.hint(&b_id.public()).expect("b's hint");
    a.link.add_hint(&b.link.local(), b_now).unwrap();
    let served = echo_once(&b, &Protocol::new("relays-after").unwrap()).await;
    round_trip(&a, &b, &Protocol::new("relays-after").unwrap()).await;
    within("served after changes", served).await.unwrap();

    for e in [a, b, c] {
        e.link.close().await;
    }
    assert_eq!(
        relays.hint(&a_id.public()),
        None,
        "a closed endpoint has no hint"
    );
}
