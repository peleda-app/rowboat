//! The conformance suite every [`TicketSource`] runs.
//!
//! ```ignore
//! #[tokio::test(flavor = "multi_thread")]
//! async fn conformance() {
//!     let (source, setup) = my_source();
//!     rowboat_relay::testing::ticket_source(&source, &setup).await;
//! }
//! ```

use std::sync::Arc;

use baton_ticket::Domain;

use crate::{TicketSource, TicketSourceError, accept};

/// What the suite needs to know about the source under test.
#[derive(Debug, Clone)]
pub struct Setup {
    /// The domain tickets are signed under.
    pub domain: Domain,
    /// The public key of the source's signer.
    pub signer: [u8; 32],
    /// A key the source has an entitlement for.
    pub entitled: [u8; 32],
    /// A key the source has no entitlement for.
    pub stranger: [u8; 32],
    /// The time, in milliseconds since the Unix epoch, the source's clock reads during the suite.
    pub now: u64,
}

/// Runs the suite: tickets pass [`accept`] for the asking key and only for it, a stranger gets
/// `NoEntitlement`, 32 concurrent callers all get valid tickets, and every ticket is bound to the
/// key that asked even when two keys ask at once.
pub async fn ticket_source(source: &Arc<dyn TicketSource>, setup: &Setup) {
    let bytes = source.ticket(&setup.entitled).await.expect("a ticket");
    let t = accept(
        &setup.domain,
        &setup.signer,
        &setup.entitled,
        &bytes,
        setup.now,
    )
    .expect("the ticket passes accept");
    assert_eq!(t.subject.key(), &setup.entitled);
    assert!(
        accept(
            &setup.domain,
            &setup.signer,
            &setup.stranger,
            &bytes,
            setup.now
        )
        .is_err(),
        "a ticket never admits another key"
    );
    assert_eq!(
        source.ticket(&setup.stranger).await,
        Err(TicketSourceError::NoEntitlement)
    );
    let calls = (0..32).map(|i| {
        let source = source.clone();
        let key = if i % 2 == 0 {
            setup.entitled
        } else {
            setup.stranger
        };
        async move { (key, source.ticket(&key).await) }
    });
    for (key, result) in futures::future::join_all(calls).await {
        if key == setup.entitled {
            let bytes = result.expect("a ticket under load");
            accept(&setup.domain, &setup.signer, &key, &bytes, setup.now)
                .expect("valid under load");
        } else {
            assert_eq!(result, Err(TicketSourceError::NoEntitlement));
        }
    }
}
