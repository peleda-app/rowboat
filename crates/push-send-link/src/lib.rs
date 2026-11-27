//! Push delivery straight to an online device of the group over the node's link (`push`), with
//! no push service in between. The link admits only nodes the group log counts, both ways, so a
//! payload never reaches a stranger and a stranger never delivers one.
//!
//! Wire: the opener writes `u32be(len) || version (1) || payload`, the device answers one byte,
//! `1` when it took the payload and `0` when it refused it. A device the link cannot reach is
//! [`PushSendError::Offline`]; the node then falls back to the device's push service.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use baton_identity::PublicKey;
use baton_link::{Duplex, Link, Protocol};
use rowboat_push_send::{
    Delivery, MAX_PAYLOAD, Platform, PushSendError, PushSender, check_delivery,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The link protocol.
pub const PUSH_PROTOCOL: &str = "push";
/// The wire version.
pub const LINK_PUSH_VERSION: u8 = 1;

/// Where the sender finds the node's link; `None` while the node has no link up.
#[async_trait]
pub trait LinkSource: Send + Sync {
    /// The node's link now.
    async fn link(&self) -> Option<Arc<dyn Link>>;
}

/// Delivers over the link to whichever device a delivery names, for every platform: a device
/// that is online takes its pushes this way first.
pub struct LinkSender {
    source: Arc<dyn LinkSource>,
    limit: Duration,
}

impl LinkSender {
    /// A sender over `source`'s link, each delivery bounded by `limit`.
    pub fn new(source: Arc<dyn LinkSource>, limit: Duration) -> Self {
        Self { source, limit }
    }
}

const ALL: [Platform; 5] = [
    Platform::Apns,
    Platform::ApnsSandbox,
    Platform::Fcm,
    Platform::UnifiedPush,
    Platform::Link,
];

fn protocol() -> Protocol {
    Protocol::new(PUSH_PROTOCOL).expect("constant")
}

#[async_trait]
impl PushSender for LinkSender {
    fn platforms(&self) -> &[Platform] {
        &ALL
    }

    async fn deliver(&self, delivery: &Delivery<'_>) -> Result<(), PushSendError> {
        check_delivery(delivery)?;
        let peer =
            PublicKey::from_bytes(&delivery.device.node).map_err(|_| PushSendError::Rejected)?;
        let link = self.source.link().await.ok_or(PushSendError::Offline)?;
        let run = async {
            let mut stream = link
                .open(&peer, &protocol())
                .await
                .map_err(|_| PushSendError::Offline)?;
            let len = (delivery.payload.len() + 1) as u32;
            let mut frame = Vec::with_capacity(4 + len as usize);
            frame.extend_from_slice(&len.to_be_bytes());
            frame.push(LINK_PUSH_VERSION);
            frame.extend_from_slice(delivery.payload);
            stream
                .write_all(&frame)
                .await
                .map_err(|_| PushSendError::Offline)?;
            stream.flush().await.map_err(|_| PushSendError::Offline)?;
            let mut ack = [0u8; 1];
            stream
                .read_exact(&mut ack)
                .await
                .map_err(|_| PushSendError::Offline)?;
            match ack[0] {
                1 => Ok(()),
                _ => Err(PushSendError::Rejected),
            }
        };
        tokio::time::timeout(self.limit, run)
            .await
            .map_err(|_| PushSendError::Offline)?
    }
}

/// Why [`receive`] gave up. Kinds only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveError {
    /// The frame breaks the format or a cap.
    Malformed,
    /// The stream ended, failed or took longer than the limit.
    Stream,
}

/// Reads one payload from an accepted `push` stream within `limit`; the caller answers with
/// [`ack`]. Never panics on any input.
pub async fn receive(stream: &mut dyn Duplex, limit: Duration) -> Result<Vec<u8>, ReceiveError> {
    let read = async {
        let mut len = [0u8; 4];
        stream
            .read_exact(&mut len)
            .await
            .map_err(|_| ReceiveError::Stream)?;
        let len = u32::from_be_bytes(len) as usize;
        if !(2..=MAX_PAYLOAD + 1).contains(&len) {
            return Err(ReceiveError::Malformed);
        }
        let mut buf = vec![0u8; len];
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|_| ReceiveError::Stream)?;
        body(&buf)
    };
    tokio::time::timeout(limit, read)
        .await
        .map_err(|_| ReceiveError::Stream)?
}

fn body(buf: &[u8]) -> Result<Vec<u8>, ReceiveError> {
    match buf.split_first() {
        Some((&LINK_PUSH_VERSION, payload))
            if !payload.is_empty() && payload.len() <= MAX_PAYLOAD =>
        {
            Ok(payload.to_vec())
        }
        _ => Err(ReceiveError::Malformed),
    }
}

/// Reads a whole frame from bytes, as [`receive`] reads it from a stream (fuzz target and tests).
pub fn decode_frame(frame: &[u8]) -> Result<Vec<u8>, ReceiveError> {
    let (len, rest) = frame.split_at_checked(4).ok_or(ReceiveError::Malformed)?;
    let len = u32::from_be_bytes(len.try_into().expect("four bytes")) as usize;
    if len != rest.len() || !(2..=MAX_PAYLOAD + 1).contains(&len) {
        return Err(ReceiveError::Malformed);
    }
    body(rest)
}

/// Answers a received payload: taken (`true`) or refused.
pub async fn ack(stream: &mut dyn Duplex, taken: bool) {
    let _ = stream.write_all(&[u8::from(taken)]).await;
    let _ = stream.flush().await;
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use baton_identity::Identity;
    use baton_link::PinnedKeys;
    use baton_link_memory::MemoryLinkHub;
    use futures::StreamExt;
    use rowboat_push_send::testing::{Harness, Reply, TestDevice, conformance};
    use rowboat_push_send::{Device, Priority};

    use super::*;

    struct Fixed(Option<Arc<dyn Link>>);

    #[async_trait]
    impl LinkSource for Fixed {
        async fn link(&self) -> Option<Arc<dyn Link>> {
            self.0.clone()
        }
    }

    struct H {
        sender: Arc<dyn PushSender>,
        device: [u8; 32],
        next: Arc<Mutex<Reply>>,
        got: Arc<Mutex<Vec<Vec<u8>>>>,
        _task: tokio::task::JoinHandle<()>,
    }

    async fn harness() -> (H, MemoryLinkHub, Identity, Identity) {
        let hub = MemoryLinkHub::new();
        let me = Identity::generate();
        let device = Identity::generate();
        let trust_me = Arc::new(PinnedKeys::new([device.public()]));
        let trust_device = Arc::new(PinnedKeys::new([me.public()]));
        let my_link: Arc<dyn Link> = Arc::new(hub.join(me.public(), trust_me));
        let device_link = hub.join(device.public(), trust_device);
        let mut incoming = device_link.listen(&protocol()).await.unwrap();
        let next = Arc::new(Mutex::new(Reply::Accept));
        let got = Arc::new(Mutex::new(Vec::new()));
        let (n, g) = (next.clone(), got.clone());
        let task = tokio::spawn(async move {
            let _keep = device_link;
            while let Some(mut inc) = incoming.next().await {
                if let Ok(p) = receive(&mut *inc.stream, Duration::from_secs(5)).await {
                    g.lock().unwrap().push(p);
                    let taken = *n.lock().unwrap() == Reply::Accept;
                    ack(&mut *inc.stream, taken).await;
                }
            }
        });
        let sender: Arc<dyn PushSender> = Arc::new(LinkSender::new(
            Arc::new(Fixed(Some(my_link))),
            Duration::from_secs(5),
        ));
        (
            H {
                sender,
                device: device.public().to_bytes(),
                next,
                got,
                _task: task,
            },
            hub,
            me,
            device,
        )
    }

    #[async_trait]
    impl Harness for H {
        fn sender(&self) -> Arc<dyn PushSender> {
            self.sender.clone()
        }
        fn device(&self) -> TestDevice {
            TestDevice {
                platform: Platform::Link,
                token: String::new(),
                topic: None,
                node: self.device,
            }
        }
        fn supports(&self, reply: Reply) -> bool {
            matches!(reply, Reply::Accept | Reply::BadRequest)
        }
        async fn reply_next(&self, reply: Reply) {
            *self.next.lock().unwrap() = reply;
        }
        async fn received(&self) -> Vec<Vec<u8>> {
            self.got.lock().unwrap().clone()
        }
    }

    fn delivery(node: [u8; 32]) -> Delivery<'static> {
        Delivery {
            device: Device {
                platform: Platform::Apns,
                token: "",
                topic: None,
                node,
            },
            payload: b"sealed",
            collapse_id: None,
            priority: Priority::High,
            ttl_secs: 60,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_link_sender_conforms() {
        let (h, _hub, _, _) = harness().await;
        conformance(&h).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unreachable_or_untrusted_device_is_offline() {
        let (h, hub, _, device) = harness().await;
        let stranger = Identity::generate().public().to_bytes();
        assert_eq!(
            h.sender.deliver(&delivery(stranger)).await,
            Err(PushSendError::Offline),
            "a node this node does not trust gets nothing"
        );
        hub.partition(&[&[device.public()]]);
        assert_eq!(
            h.sender.deliver(&delivery(h.device)).await,
            Err(PushSendError::Offline)
        );
        let none = LinkSender::new(Arc::new(Fixed(None)), Duration::from_secs(1));
        assert_eq!(
            none.deliver(&delivery(h.device)).await,
            Err(PushSendError::Offline)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn hostile_frames_are_refused() {
        for frame in [
            vec![0, 0, 0, 0],
            vec![0, 0, 0, 1, LINK_PUSH_VERSION],
            vec![0xff, 0xff, 0xff, 0xff],
            vec![0, 0, 0, 2, 9, 1],
        ] {
            let (mut a, mut b) = tokio::io::duplex(64);
            a.write_all(&frame).await.unwrap();
            drop(a);
            assert!(
                receive(&mut b, Duration::from_secs(1)).await.is_err(),
                "{frame:?}"
            );
        }
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0, 0, 0, 3, LINK_PUSH_VERSION, 7, 8])
            .await
            .unwrap();
        assert_eq!(
            receive(&mut b, Duration::from_secs(1)).await,
            Ok(vec![7, 8])
        );
    }
}
