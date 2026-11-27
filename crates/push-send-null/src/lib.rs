//! A push sender that accepts every well-formed delivery for every platform and drops it,
//! remembering only how many it took and the last payload (for tests).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use rowboat_push_send::{Delivery, Platform, PushSendError, PushSender, check_delivery};

const ALL: [Platform; 5] = [
    Platform::Apns,
    Platform::ApnsSandbox,
    Platform::Fcm,
    Platform::UnifiedPush,
    Platform::Link,
];

/// Drops every delivery after [`check_delivery`].
#[derive(Debug, Default)]
pub struct NullSender {
    taken: AtomicU64,
    last: Mutex<Option<Vec<u8>>>,
}

impl NullSender {
    /// A sender that has taken nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many deliveries it took.
    pub fn taken(&self) -> u64 {
        self.taken.load(Ordering::SeqCst)
    }

    /// The last payload it took.
    pub fn last(&self) -> Option<Vec<u8>> {
        self.last.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait]
impl PushSender for NullSender {
    fn platforms(&self) -> &[Platform] {
        &ALL
    }

    async fn deliver(&self, delivery: &Delivery<'_>) -> Result<(), PushSendError> {
        check_delivery(delivery)?;
        self.taken.fetch_add(1, Ordering::SeqCst);
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(delivery.payload.to_vec());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use rowboat_push_send::testing::{Harness, Reply, TestDevice, conformance};

    use super::*;

    struct H(Arc<NullSender>);

    #[async_trait]
    impl Harness for H {
        fn sender(&self) -> Arc<dyn PushSender> {
            self.0.clone()
        }
        fn device(&self) -> TestDevice {
            TestDevice {
                platform: Platform::Fcm,
                token: "t".into(),
                topic: None,
                node: [1; 32],
            }
        }
        fn supports(&self, reply: Reply) -> bool {
            reply == Reply::Accept
        }
        async fn reply_next(&self, _: Reply) {}
        async fn received(&self) -> Vec<Vec<u8>> {
            (0..self.0.taken())
                .map(|_| self.0.last().unwrap_or_default())
                .collect()
        }
    }

    #[tokio::test]
    async fn the_null_sender_conforms() {
        let s = Arc::new(NullSender::new());
        conformance(&H(s.clone())).await;
        assert_eq!(s.taken(), 2);
    }
}
