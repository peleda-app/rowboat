use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use rowboat_push_gateway::{
    CAPABILITY_VERSION, Capability, Confirm, REGISTER_VERSION, REVOKE_VERSION, Register, Revoke,
    decode_challenge,
};
use rowboat_push_gateway_mock::{GatewayMock, Scripted};
use rowboat_push_send::Device;
use rowboat_push_send::testing::{Harness, Reply, TestDevice, conformance};

use super::*;

const AUD: &str = "alerts.example";
const NOW: i64 = 1_800_000_000_000;
const TOKEN: &str = "fcm-token-canary";
const DAY: i64 = 86_400_000;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn device_key() -> SigningKey {
    key(1)
}

fn node() -> [u8; 32] {
    device_key().verifying_key().to_bytes()
}

fn target() -> Target {
    Target {
        platform: GatewayPlatform::Fcm,
        token: TOKEN.into(),
        topic: None,
    }
}

struct ManualPace {
    now: AtomicI64,
    slept: Mutex<Vec<u64>>,
}

impl ManualPace {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            now: AtomicI64::new(NOW),
            slept: Mutex::new(Vec::new()),
        })
    }
    fn slept(&self) -> Vec<u64> {
        self.slept.lock().unwrap().clone()
    }
}

#[async_trait]
impl Pace for ManualPace {
    fn now_ms(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
    async fn sleep(&self, d: Duration) {
        self.slept.lock().unwrap().push(d.as_millis() as u64);
        self.now.fetch_add(d.as_millis() as i64, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Book {
    current: Option<(Vec<u8>, [u8; 32])>,
    next: Option<(Vec<u8>, [u8; 32])>,
    problems: Vec<CapabilityProblem>,
}

#[derive(Default)]
struct Held(Mutex<Book>);

impl Held {
    fn set(&self, cap: Vec<u8>, sender: &SigningKey) {
        self.0.lock().unwrap().current = Some((cap, sender.to_bytes()));
    }
    fn renew_with(&self, cap: Vec<u8>, sender: &SigningKey) {
        self.0.lock().unwrap().next = Some((cap, sender.to_bytes()));
    }
    fn problems(&self) -> Vec<CapabilityProblem> {
        self.0.lock().unwrap().problems.clone()
    }
}

#[async_trait]
impl Credentials for Held {
    async fn credential(&self, device: &[u8; 32]) -> Option<GatewayCredential> {
        if device != &node() {
            return None;
        }
        let book = self.0.lock().unwrap();
        book.current.as_ref().map(|(c, s)| GatewayCredential {
            capability: c.clone(),
            sender: SigningKey::from_bytes(s),
        })
    }
    async fn problem(&self, _device: &[u8; 32], problem: CapabilityProblem) {
        let mut book = self.0.lock().unwrap();
        book.problems.push(problem);
        if let Some(n) = book.next.take() {
            book.current = Some(n);
        }
    }
}

fn config(mock: &GatewayMock) -> GatewayConfig {
    GatewayConfig {
        allow_loopback_http: true,
        ..GatewayConfig::new(&mock.url(), AUD)
    }
}

async fn enroll(mock: &GatewayMock) -> Receipt {
    let client = GatewayClient::new(config(mock)).unwrap();
    let d = device_key();
    let reg = Register {
        v: REGISTER_VERSION,
        audience: AUD.into(),
        device: node(),
        target: target(),
        at_ms: NOW,
    };
    client.register(&reg.sign(&d)).await.unwrap();
    let ch = decode_challenge(&mock.delivered().last().unwrap().payload).unwrap();
    let confirm = Confirm {
        v: REGISTER_VERSION,
        audience: AUD.into(),
        device: node(),
        target: target(),
        issued_ms: ch.issued_ms,
        code: ch.code,
    };
    client.confirm(&confirm.sign(&d)).await.unwrap()
}

fn capability(receipt: Receipt, sender: &SigningKey, not_before: i64, expires: i64) -> Vec<u8> {
    Capability {
        v: CAPABILITY_VERSION,
        audience: AUD.into(),
        group: [7; 32],
        device: node(),
        sender: sender.verifying_key().to_bytes(),
        target: target(),
        receipt,
        not_before_ms: not_before,
        expires_ms: expires,
    }
    .sign(&device_key())
}

struct Setup {
    mock: GatewayMock,
    held: Arc<Held>,
    pace: Arc<ManualPace>,
    sender: GatewaySender,
    receipt: Receipt,
}

async fn setup(lenient: bool, max_wait: Duration) -> Setup {
    let mock = GatewayMock::start_with(AUD, [42; 32], NOW, lenient).await;
    let receipt = enroll(&mock).await;
    let held = Arc::new(Held::default());
    held.set(
        capability(receipt, &key(2), NOW - 1000, NOW + 30 * DAY),
        &key(2),
    );
    let pace = ManualPace::new();
    let sender = GatewaySender::with_pace(
        GatewayConfig {
            max_wait,
            ..config(&mock)
        },
        held.clone(),
        pace.clone(),
    )
    .unwrap();
    Setup {
        mock,
        held,
        pace,
        sender,
        receipt,
    }
}

fn sealed() -> Vec<u8> {
    let secret = rowboat_push::PushSecret::generate();
    let n = rowboat_push::Notification::new(
        "acct-1",
        &"ab".repeat(32),
        None,
        None,
        rowboat_push::Attention::Alert,
        NOW,
    )
    .unwrap();
    rowboat_push::seal(&secret.public(), &node(), &n).unwrap()
}

fn delivery(payload: &[u8]) -> Delivery<'_> {
    Delivery {
        device: Device {
            platform: Platform::Fcm,
            token: TOKEN,
            topic: None,
            node: node(),
        },
        payload,
        collapse_id: Some("thread-1"),
        priority: Priority::High,
        ttl_secs: 600,
    }
}

struct GatewayHarness {
    s: Setup,
}

#[async_trait]
impl Harness for GatewayHarness {
    fn sender(&self) -> Arc<dyn PushSender> {
        Arc::new(
            GatewaySender::with_pace(
                GatewayConfig {
                    max_wait: Duration::ZERO,
                    ..config(&self.s.mock)
                },
                self.s.held.clone(),
                self.s.pace.clone(),
            )
            .unwrap(),
        )
    }
    fn device(&self) -> TestDevice {
        TestDevice {
            platform: Platform::Fcm,
            token: TOKEN.into(),
            topic: None,
            node: node(),
        }
    }
    fn supports(&self, reply: Reply) -> bool {
        !matches!(reply, Reply::AuthFailed)
    }
    async fn reply_next(&self, reply: Reply) {
        let sc = match reply {
            Reply::Accept => return,
            Reply::Unregistered => Scripted::new(410, "gone", None),
            Reply::RateLimited(s) => Scripted::new(429, "upstream-rate-limited", Some(s)),
            Reply::RateLimitedNoHint => Scripted::new(429, "rate-limited", None),
            Reply::TooLarge => Scripted::new(413, "upstream-too-large", None),
            Reply::BadRequest => Scripted::new(422, "upstream-rejected", None),
            Reply::AuthFailed => Scripted::new(502, "upstream-auth", None),
            Reply::ServerError => Scripted::new(503, "upstream-unavailable", None),
            Reply::Unavailable(s) => Scripted::new(503, "busy", Some(s)),
        };
        self.s.mock.script(sc);
    }
    fn payload(&self) -> Vec<u8> {
        sealed()
    }
    async fn received(&self) -> Vec<Vec<u8>> {
        self.s
            .mock
            .delivered()
            .into_iter()
            .filter(|d| d.payload.first() != Some(&rowboat_push_gateway::CHALLENGE_KIND))
            .map(|d| d.payload)
            .collect()
    }
}

#[tokio::test]
async fn the_gateway_sender_passes_the_conformance_suite() {
    let s = setup(false, Duration::ZERO).await;
    conformance(&GatewayHarness { s }).await;
}

#[tokio::test]
async fn a_sealed_payload_and_a_wake_reach_the_gateway_unchanged() {
    let s = setup(false, Duration::ZERO).await;
    let payload = sealed();
    s.sender.deliver(&delivery(&payload)).await.unwrap();
    s.sender.deliver(&delivery(&WAKE_PAYLOAD)).await.unwrap();
    let got = s.mock.delivered();
    let n = got.len();
    assert_eq!(got[n - 2].payload, payload);
    assert!(!got[n - 2].wake);
    assert!(got[n - 1].wake);
    assert_eq!(got[n - 1].collapse_id.as_deref(), Some("thread-1"));
    assert_eq!(got[n - 1].device, node());
}

#[tokio::test]
async fn a_short_rate_limit_is_waited_out_with_the_same_bytes() {
    let s = setup(false, Duration::from_secs(15)).await;
    s.mock.script(Scripted::new(429, "rate-limited", Some(2)));
    s.sender.deliver(&delivery(&sealed())).await.unwrap();
    assert_eq!(s.pace.slept(), vec![2000]);
    assert_eq!(s.mock.counts().push, 2);
    assert_eq!(s.mock.delivered().len(), 2, "the challenge and one push");
}

#[tokio::test]
async fn a_long_rate_limit_goes_back_to_the_node() {
    let s = setup(false, Duration::from_secs(15)).await;
    s.mock.limit(1, 120_000);
    s.sender.deliver(&delivery(&sealed())).await.unwrap();
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::RateLimited {
            retry_after_ms: 120_000
        })
    );
    assert!(s.pace.slept().is_empty());
}

#[tokio::test]
async fn an_unavailable_gateway_is_retried_a_bounded_number_of_times() {
    let s = setup(false, Duration::from_secs(15)).await;
    for _ in 0..4 {
        s.mock.script(Scripted::new(503, "busy", Some(1)));
    }
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::Unavailable {
            retry_after_ms: Some(1000)
        })
    );
    assert_eq!(s.mock.counts().push, 4);
    assert_eq!(s.pace.slept(), vec![1000, 1000, 1000]);
}

#[tokio::test]
async fn retries_stop_at_the_end_of_the_window() {
    let s = setup(false, Duration::from_secs(15)).await;
    let sender = GatewaySender::with_pace(
        GatewayConfig {
            max_attempts: 1000,
            ..config(&s.mock)
        },
        s.held.clone(),
        s.pace.clone(),
    )
    .unwrap();
    for _ in 0..40 {
        s.mock.script(Scripted::new(503, "busy", Some(10)));
    }
    assert_eq!(
        sender.deliver(&delivery(&WAKE_PAYLOAD)).await,
        Err(PushSendError::Unavailable {
            retry_after_ms: Some(10_000)
        })
    );
    let slept: u64 = s.pace.slept().iter().sum();
    assert!(slept < RETRY_WINDOW_MS as u64);
    assert_eq!(s.pace.slept().len(), 23);
    assert_eq!(
        s.mock.counts().push,
        24,
        "the same bytes until the window closes"
    );
}

#[tokio::test]
async fn an_unreachable_gateway_is_unavailable() {
    let held = Arc::new(Held::default());
    held.set(
        capability(
            Receipt {
                v: 1,
                issued_ms: NOW,
                mac: [0; 32],
            },
            &key(2),
            NOW,
            NOW + DAY,
        ),
        &key(2),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let sender = GatewaySender::with_pace(
        GatewayConfig {
            allow_loopback_http: true,
            max_wait: Duration::ZERO,
            ..GatewayConfig::new(&url, AUD)
        },
        held,
        ManualPace::new(),
    )
    .unwrap();
    assert_eq!(
        sender.deliver(&delivery(&WAKE_PAYLOAD)).await,
        Err(PushSendError::Unavailable {
            retry_after_ms: None
        })
    );
}

#[tokio::test]
async fn a_gone_target_is_unregistered_and_stays_gone() {
    let s = setup(false, Duration::ZERO).await;
    s.mock.script(Scripted::gone());
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::Unregistered)
    );
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::Unregistered),
        "the gateway remembers the gone target for older receipts"
    );
    assert_eq!(s.mock.delivered().len(), 1, "only the challenge");
}

#[tokio::test]
async fn a_replay_answer_counts_as_delivered() {
    let s = setup(false, Duration::ZERO).await;
    s.mock.script(Scripted::new(409, "replay", None));
    assert_eq!(s.sender.deliver(&delivery(&sealed())).await, Ok(()));
}

#[tokio::test]
async fn an_expired_capability_is_never_posted() {
    let s = setup(false, Duration::ZERO).await;
    s.pace.now.store(NOW + 31 * DAY, Ordering::SeqCst);
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::Rejected)
    );
    assert_eq!(s.mock.counts().push, 0);
    assert_eq!(s.held.problems(), vec![CapabilityProblem::Expired]);
}

#[tokio::test]
async fn an_expired_capability_is_renewed_from_the_group() {
    let s = setup(false, Duration::ZERO).await;
    let later = NOW + 31 * DAY;
    s.pace.now.store(later, Ordering::SeqCst);
    s.mock.set_now(later);
    s.held.renew_with(
        capability(s.receipt, &key(3), later - 1000, later + 30 * DAY),
        &key(3),
    );
    s.sender.deliver(&delivery(&WAKE_PAYLOAD)).await.unwrap();
    assert_eq!(s.held.problems(), vec![CapabilityProblem::Expired]);
    assert_eq!(s.mock.counts().push, 1);
}

#[tokio::test]
async fn an_expiry_the_gateway_sees_first_asks_for_renewal() {
    let s = setup(false, Duration::ZERO).await;
    s.mock.set_now(NOW + 30 * DAY + 1000);
    s.pace.now.store(NOW + 30 * DAY - 1000, Ordering::SeqCst);
    assert_eq!(
        s.sender.deliver(&delivery(&WAKE_PAYLOAD)).await,
        Err(PushSendError::Unavailable {
            retry_after_ms: Some(RENEWAL_WAIT_MS)
        })
    );
    assert_eq!(s.held.problems(), vec![CapabilityProblem::Expired]);
    assert_eq!(s.mock.counts().push, 1);
}

async fn revoke(s: &Setup, before_ms: i64) {
    let client = GatewayClient::new(config(&s.mock)).unwrap();
    let rv = Revoke {
        v: REVOKE_VERSION,
        audience: AUD.into(),
        group: [7; 32],
        device: node(),
        target: target(),
        receipt: s.receipt,
        before_ms,
        at_ms: NOW,
    };
    client.revoke(&rv.sign(&device_key())).await.unwrap();
}

#[tokio::test]
async fn a_revoked_capability_waits_for_the_rotated_one_without_a_newer_one() {
    let s = setup(false, Duration::ZERO).await;
    revoke(&s, NOW).await;
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::Unavailable {
            retry_after_ms: Some(RENEWAL_WAIT_MS)
        }),
        "the pipeline keeps the push while the rotated record spreads"
    );
    assert_eq!(s.held.problems(), vec![CapabilityProblem::Revoked]);
    assert_eq!(s.mock.counts().push, 1);
    assert!(
        s.mock
            .delivered()
            .iter()
            .all(|d| d.payload[0] == rowboat_push_gateway::CHALLENGE_KIND)
    );
    s.held
        .set(capability(s.receipt, &key(4), NOW, NOW + 30 * DAY), &key(4));
    s.sender.deliver(&delivery(&sealed())).await.unwrap();
    assert_eq!(s.mock.counts().push, 2);
}

#[tokio::test]
async fn refusals_a_new_record_cannot_fix_are_final() {
    for kind in ["bad-signature", "bad-receipt", "wrong-audience"] {
        let s = setup(false, Duration::ZERO).await;
        s.mock.script(Scripted::new(403, kind, None));
        assert_eq!(
            s.sender.deliver(&delivery(&sealed())).await,
            Err(PushSendError::Rejected),
            "{kind}"
        );
        assert_eq!(
            s.held.problems(),
            vec![CapabilityProblem::Refused],
            "{kind}"
        );
    }
}

#[tokio::test]
async fn a_payload_that_is_not_sealed_is_never_posted() {
    let s = setup(false, Duration::ZERO).await;
    let plain = b"From: ada@example.com Subject: hi".to_vec();
    let mut forged_shape = sealed();
    forged_shape.truncate(forged_shape.len() - 1);
    for payload in [plain, vec![7u8; 40], forged_shape, vec![0, 0]] {
        assert_eq!(
            s.sender.deliver(&delivery(&payload)).await,
            Err(PushSendError::Rejected)
        );
    }
    assert_eq!(s.mock.counts().push, 0);
    assert!(s.held.problems().is_empty());
}

#[tokio::test]
async fn a_revoked_capability_is_replaced_by_the_rotated_one() {
    let s = setup(false, Duration::ZERO).await;
    revoke(&s, NOW).await;
    s.held
        .renew_with(capability(s.receipt, &key(4), NOW, NOW + 30 * DAY), &key(4));
    s.sender.deliver(&delivery(&sealed())).await.unwrap();
    assert_eq!(s.held.problems(), vec![CapabilityProblem::Revoked]);
    assert_eq!(s.mock.counts().push, 2);
    let stale = capability(s.receipt, &key(2), NOW - 1000, NOW + 30 * DAY);
    s.held.set(stale, &key(2));
    let delivered = s.mock.delivered().len();
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::Unavailable {
            retry_after_ms: Some(RENEWAL_WAIT_MS)
        }),
        "the former member's capability stays refused"
    );
    assert_eq!(s.mock.delivered().len(), delivered);
    assert_eq!(s.mock.counts().push, 3);
}

#[tokio::test]
async fn a_forged_or_foreign_capability_is_never_posted() {
    let s = setup(false, Duration::ZERO).await;
    let mut forged = Capability {
        v: CAPABILITY_VERSION,
        audience: AUD.into(),
        group: [7; 32],
        device: node(),
        sender: key(2).verifying_key().to_bytes(),
        target: target(),
        receipt: s.receipt,
        not_before_ms: NOW,
        expires_ms: NOW + DAY,
    };
    s.held.set(forged.sign(&key(9)), &key(2));
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::Rejected)
    );
    forged.target.token = "another-token".into();
    s.held.set(forged.sign(&device_key()), &key(2));
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::Rejected)
    );
    forged.target = target();
    forged.audience = "other.example".into();
    s.held.set(forged.sign(&device_key()), &key(2));
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::Rejected)
    );
    forged.audience = AUD.into();
    s.held.set(forged.sign(&device_key()), &key(5));
    assert_eq!(
        s.sender.deliver(&delivery(&sealed())).await,
        Err(PushSendError::Rejected),
        "a sender key the capability does not name"
    );
    let problems = s.held.problems();
    assert!(problems.contains(&CapabilityProblem::Unreadable));
    assert!(problems.contains(&CapabilityProblem::Mismatch));
    assert_eq!(s.mock.counts().push, 0);
}

#[tokio::test]
async fn a_device_without_a_capability_is_unsupported() {
    let s = setup(false, Duration::ZERO).await;
    let mut d = delivery(&WAKE_PAYLOAD);
    d.device.node = key(8).verifying_key().to_bytes();
    assert_eq!(s.sender.deliver(&d).await, Err(PushSendError::Unsupported));
    d.device.platform = Platform::Link;
    assert_eq!(s.sender.deliver(&d).await, Err(PushSendError::Unsupported));
}

#[tokio::test]
async fn a_hostile_gateway_answer_is_bounded_and_kinds_only() {
    let s = setup(false, Duration::ZERO).await;
    let client = GatewayClient::new(config(&s.mock)).unwrap();
    let a = client.post(Route::Push, b"junk").await.unwrap();
    assert_eq!(a.status, 400);
    assert_eq!(a.kind, "malformed");
    assert!(matches!(
        client.confirm(b"junk").await,
        Err(GatewayError::Refused { status: 400 })
    ));
    assert_eq!(kind_of(b"Bad Kind"), "");
    assert_eq!(kind_of(&[b'a'; 65]), "");
}

#[test]
fn configurations_are_checked() {
    assert_eq!(GatewayConfig::default().check(), Ok(()));
    let bad = |url: &str, audience: &str| GatewayConfig::new(url, audience).check().is_err();
    assert!(bad("http://alerts.example", AUD));
    assert!(
        bad("http://127.0.0.1:1", AUD),
        "loopback http only when allowed"
    );
    assert!(bad("https://alerts.example/v1", AUD));
    assert!(bad("https://user@alerts.example", AUD));
    assert!(bad("https://alerts.example?x=1", AUD));
    assert!(bad("https://alerts.example", "Alerts"));
    assert!(bad("https://alerts.example", ""));
    assert!(bad("not a url", AUD));
    let mut c = GatewayConfig::new("http://127.0.0.1:1", AUD);
    c.allow_loopback_http = true;
    assert_eq!(c.check(), Ok(()));
    c.url = "http://alerts.example".into();
    assert!(c.check().is_err());
    c.url = "https://alerts.example".into();
    c.max_attempts = 0;
    assert!(c.check().is_err());
}

#[test]
fn nothing_secret_shows_in_debug_or_errors() {
    let c = GatewayCredential {
        capability: vec![7; 10],
        sender: key(2),
    };
    let shown = format!("{c:?}");
    assert!(!shown.contains("7, 7") && !shown.contains("capability"));
    for e in [
        GatewayError::Malformed,
        GatewayError::Refused { status: 403 },
        GatewayError::RateLimited { retry_after_ms: 1 },
    ] {
        assert!(!e.to_string().contains(TOKEN));
    }
    assert_eq!(problem_of("revoked"), CapabilityProblem::Revoked);
    assert_eq!(problem_of("expired"), CapabilityProblem::Expired);
    assert_eq!(problem_of("bad-receipt"), CapabilityProblem::Refused);
}
