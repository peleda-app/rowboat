//! Push across the group (PUSH.md): the person's rules and device registrations spread to every
//! node as signed records, exactly one node pushes for an account and a handover neither repeats
//! nor drops a notification, a removed device gets nothing, forged and replayed registrations are
//! refused, and a push service's answers (gone, rate limited) are acted on.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use baton_lease::NodeClass;
use futures::StreamExt;
use rowboat_api::*;
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_memory::MemoryEndpoints;
use rowboat_node::PushSenders;
use rowboat_node::testing::{
    FakeProviders, Spec, TestNode, group_timing, reopen_as, reopen_as_with_push, test_node_as,
    test_node_as_with_push,
};
use rowboat_push_send::{Delivery, Platform, PushSendError, PushSender};
use skein_core::{Flags, Timestamp};

use common::{add, message, seed, until, within};

const FCM_TOKEN: &str = "phone-fcm-token:APA91b-example";

fn spec(class: NodeClass, fakes: &FakeProviders, endpoints: &Arc<dyn Endpoints>) -> Spec {
    Spec {
        class,
        fakes: fakes.clone(),
        endpoints: endpoints.clone(),
        timing: group_timing(),
        on_wipe: None,
        lock: None,
    }
}

/// An FCM stand-in that records what it was given and answers from a script.
#[derive(Default)]
struct Capture {
    got: Mutex<Vec<Vec<u8>>>,
    script: Mutex<Vec<PushSendError>>,
    calls: Mutex<u32>,
}

#[async_trait]
impl PushSender for Capture {
    fn platforms(&self) -> &[Platform] {
        &[Platform::Fcm]
    }

    async fn deliver(&self, d: &Delivery<'_>) -> Result<(), PushSendError> {
        rowboat_push_send::check_delivery(d)?;
        *self.calls.lock().unwrap() += 1;
        assert_eq!(d.device.token, FCM_TOKEN);
        if let Some(e) = self.script.lock().unwrap().pop() {
            return Err(e);
        }
        self.got.lock().unwrap().push(d.payload.to_vec());
        Ok(())
    }
}

impl Capture {
    fn payloads(&self) -> Vec<Vec<u8>> {
        self.got.lock().unwrap().clone()
    }
}

fn senders(c: &Arc<Capture>) -> PushSenders {
    PushSenders {
        fcm: Some(c.clone()),
        ..PushSenders::default()
    }
}

fn confirm_next(on: &TestNode) -> tokio::task::JoinHandle<()> {
    let api = on.node.api();
    let mut events = api.group_events();
    tokio::spawn(async move {
        while let Some(e) = events.next().await {
            if let GroupEvent::PairingCheck {
                pairing,
                confirm: true,
                ..
            } = e
            {
                let _ = api.confirm_pairing(&pairing, true).await;
                break;
            }
        }
    })
}

async fn rebuild(t: &mut TestNode, spec: &Spec, push: PushSenders) {
    t.node.shutdown().await;
    let node = reopen_as_with_push(&t.dir, &t.keystore, spec, push)
        .await
        .unwrap();
    let old = std::mem::replace(&mut t.node, node);
    drop(old);
}

async fn join(inviter: &TestNode, joiner: &mut TestNode, spec: &Spec) {
    let answer = confirm_next(inviter);
    let invite = inviter.node.api().create_invite().await.unwrap();
    let r = joiner
        .node
        .api()
        .accept_invite(&invite.qr, None)
        .await
        .unwrap();
    assert!(r.restart_required);
    answer.await.unwrap();
    joiner.node.shutdown().await;
    let node = reopen_as(&joiner.dir, &joiner.keystore, spec)
        .await
        .unwrap();
    let old = std::mem::replace(&mut joiner.node, node);
    drop(old);
}

async fn adopt(desktop: &TestNode, server: &mut TestNode, spec: &Spec, push: PushSenders) {
    let answer = confirm_next(desktop);
    let invite = server.node.server_invite().await.unwrap();
    desktop
        .node
        .api()
        .accept_invite(&invite.qr, None)
        .await
        .unwrap();
    answer.await.unwrap();
    within("the adoption", invite.adopted)
        .await
        .unwrap()
        .unwrap();
    rebuild(server, spec, push).await;
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

async fn fresh_mail(fakes: &FakeProviders, user: &str, n: usize) {
    fakes.server(user).add_received(
        "INBOX",
        &message(n, &format!("Secret subject {n}")),
        Flags::default(),
        Timestamp(now_ms() - 1_000),
    );
}

async fn knows_device(t: &TestNode, device: &str) {
    let api = t.node.api();
    let what = format!("{device} registered on {}", t.node.node_id());
    until(&what, || async {
        api.push_devices()
            .await
            .is_ok_and(|d| d.iter().any(|d| d.node_id == device))
    })
    .await;
}

async fn register_fcm(t: &TestNode) {
    t.node
        .api()
        .register_push(PushRegistrationRequest {
            platform: PushPlatform::Fcm,
            token: FCM_TOKEN.into(),
            topic: None,
        })
        .await
        .unwrap();
}

/// Collects what reached the phone: over the link (push events) and through the FCM stand-ins,
/// opened with the phone's key, as message ids.
struct Inbox {
    linked: Arc<Mutex<Vec<Vec<u8>>>>,
    _task: tokio::task::JoinHandle<()>,
}

fn inbox(phone: &TestNode) -> Inbox {
    let linked = Arc::new(Mutex::new(Vec::new()));
    let l = linked.clone();
    let mut events = phone.node.api().push_events();
    let task = tokio::spawn(async move {
        while let Some(e) = events.next().await {
            if let PushEvent::Received { sealed } = e {
                l.lock().unwrap().push(sealed);
            }
        }
    });
    Inbox {
        linked,
        _task: task,
    }
}

async fn opened(phone: &TestNode, payloads: Vec<Vec<u8>>) -> Vec<String> {
    let api = phone.node.api();
    let mut out = Vec::new();
    for p in payloads {
        let n = api.open_notification(&p).await.expect("opens on the phone");
        assert!(n.alert);
        assert!(
            n.sender
                .as_deref()
                .is_none_or(|s| !s.contains("Secret subject"))
        );
        out.push(n.message.to_string());
    }
    out
}

async fn all_received(phone: &TestNode, inbox: &Inbox, captures: &[&Arc<Capture>]) -> Vec<String> {
    let mut payloads = inbox.linked.lock().unwrap().clone();
    for c in captures {
        payloads.extend(c.payloads());
    }
    opened(phone, payloads).await
}

#[tokio::test(start_paused = true)]
async fn rules_and_registrations_reach_every_node() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let desktop = test_node_as(&desktop_spec).await.unwrap();
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    join(&desktop, &mut phone, &phone_spec).await;
    assert_eq!(
        desktop.node.api().notify_rules().await.unwrap(),
        NotifyRules::default()
    );
    register_fcm(&phone).await;
    knows_device(&desktop, phone.node.node_id()).await;
    let rules = NotifyRules {
        muted_senders: vec!["News.Example.org".into()],
        quiet_hours: vec![QuietHours {
            days: 0x1f,
            start_minute: 22 * 60,
            end_minute: 7 * 60,
        }],
        utc_offset_minutes: 60,
        ..NotifyRules::default()
    };
    desktop
        .node
        .api()
        .set_notify_rules(rules.clone())
        .await
        .unwrap();
    let phone_api = phone.node.api();
    until("the rules on the phone", || async {
        phone_api
            .notify_rules()
            .await
            .is_ok_and(|r| r.muted_senders == ["news.example.org"] && r.utc_offset_minutes == 60)
    })
    .await;
    let devices = phone_api.push_devices().await.unwrap();
    assert_eq!(devices.len(), 1);
    assert!(devices[0].own && devices[0].platform == PushPlatform::Fcm);
    let broken = NotifyRules {
        utc_offset_minutes: 15 * 60,
        ..NotifyRules::default()
    };
    assert_eq!(
        desktop.node.api().set_notify_rules(broken).await,
        Err(NodeError::InvalidInput)
    );
    assert_eq!(
        phone_api
            .register_push(PushRegistrationRequest {
                platform: PushPlatform::Apns,
                token: "not-hex".into(),
                topic: Some("app.example.peleda".into()),
            })
            .await
            .unwrap_err(),
        NodeError::InvalidInput
    );
    assert!(phone_api.unregister_push().await.unwrap());
    let desktop_api = desktop.node.api();
    until("the withdrawal on the desktop", || async {
        desktop_api.push_devices().await.is_ok_and(|d| d.is_empty())
    })
    .await;
    assert!(!phone_api.unregister_push().await.unwrap());
    desktop.node.shutdown().await;
    phone.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn exactly_one_node_pushes_and_a_handover_neither_repeats_nor_drops() {
    exactly_one_node_pushes_and_a_handover_neither_repeats_nor_drops_run().await;
}

/// The same on real time and four worker threads, where its tasks interleave freely.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exactly_one_node_pushes_and_a_handover_neither_repeats_nor_drops_on_threads() {
    exactly_one_node_pushes_and_a_handover_neither_repeats_nor_drops_run().await;
}

async fn exactly_one_node_pushes_and_a_handover_neither_repeats_nor_drops_run() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let server_spec = spec(NodeClass::Server, &fakes, &endpoints);
    let at_desktop = Arc::new(Capture::default());
    let at_server = Arc::new(Capture::default());
    let desktop = test_node_as_with_push(&desktop_spec, senders(&at_desktop))
        .await
        .unwrap();
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    join(&desktop, &mut phone, &phone_spec).await;
    register_fcm(&phone).await;
    knows_device(&desktop, phone.node.node_id()).await;
    let inbox = inbox(&phone);

    seed(&desktop, "ada", "INBOX", 2).await;
    let account = add(&desktop, "ada").await;
    until("the first sync", || async {
        desktop
            .node
            .api()
            .list_accounts()
            .await
            .is_ok_and(|a| a.iter().any(|a| a.first_sync_completed))
    })
    .await;
    fresh_mail(&fakes, "ada", 10).await;
    until("the desktop's push", || async {
        !all_received(&phone, &inbox, &[&at_desktop, &at_server])
            .await
            .is_empty()
    })
    .await;

    let mut server = test_node_as_with_push(&server_spec, senders(&at_server))
        .await
        .unwrap();
    adopt(&desktop, &mut server, &server_spec, senders(&at_server)).await;
    until("the server's lease", || async {
        server.node.leads(&account)
    })
    .await;
    knows_device(&server, phone.node.node_id()).await;
    for n in [11, 12] {
        fresh_mail(&fakes, "ada", n).await;
    }
    until("the server's pushes", || async {
        all_received(&phone, &inbox, &[&at_desktop, &at_server])
            .await
            .len()
            >= 3
    })
    .await;

    server.node.set_can_run(false);
    until("the desktop's lease", || async {
        desktop.node.leads(&account)
    })
    .await;
    for n in [13, 14] {
        fresh_mail(&fakes, "ada", n).await;
    }
    until("the desktop's pushes after the handover", || async {
        all_received(&phone, &inbox, &[&at_desktop, &at_server])
            .await
            .len()
            >= 5
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;

    let got = all_received(&phone, &inbox, &[&at_desktop, &at_server]).await;
    let mut unique = got.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(
        unique.len(),
        got.len(),
        "a notification came twice: {got:?}"
    );
    assert_eq!(got.len(), 5, "one push per fresh message, none dropped");
    let api = desktop.node.api();
    until("the desktop's view of every pushed message", || async {
        let mut all = true;
        for id in &unique {
            let m = api
                .get_message(&account, &MessageId::new(id.clone()).unwrap())
                .await;
            all &= m.is_ok_and(|m| m.envelope.subject.is_some());
        }
        all
    })
    .await;
    for id in &unique {
        let m = api
            .get_message(&account, &MessageId::new(id.clone()).unwrap())
            .await
            .unwrap();
        let subject = m.envelope.subject.unwrap_or_default();
        assert!(subject.starts_with("Secret subject 1"), "{subject}");
    }
    let (cursor, recent, outbox) = desktop.node.push_ledger_for_tests(&account).await;
    assert!(
        cursor > 0 && recent >= 5 && outbox == 0,
        "{cursor} {recent} {outbox}"
    );
    for t in [&desktop, &server, &phone] {
        t.node.shutdown().await;
    }
}

async fn listed(t: &TestNode, account: &AccountId) -> Vec<Envelope> {
    t.node
        .api()
        .list_messages(ListQuery {
            scope: Scope::All {
                account: Some(account.clone()),
            },
            unread_only: false,
            cursor: None,
            limit: 200,
        })
        .await
        .map(|p| p.items)
        .unwrap_or_default()
}

/// A replica that installed a head without its originals keeps the pages of mail it cannot
/// read yet. After it takes the account over, it decides them once the originals come, from
/// what they say: the muted sender's mail never pushes, the other mail pushes once.
#[tokio::test(start_paused = true)]
async fn after_a_handover_mail_whose_original_came_late_is_decided_when_it_comes() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let server_spec = spec(NodeClass::Server, &fakes, &endpoints);
    let at_desktop = Arc::new(Capture::default());
    let at_server = Arc::new(Capture::default());
    let desktop = test_node_as_with_push(&desktop_spec, senders(&at_desktop))
        .await
        .unwrap();
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    join(&desktop, &mut phone, &phone_spec).await;
    register_fcm(&phone).await;
    knows_device(&desktop, phone.node.node_id()).await;
    let inbox = inbox(&phone);
    desktop
        .node
        .api()
        .set_notify_rules(NotifyRules {
            muted_senders: vec!["sender20@example.org".into()],
            ..NotifyRules::default()
        })
        .await
        .unwrap();

    seed(&desktop, "ada", "INBOX", 2).await;
    let account = add(&desktop, "ada").await;
    until("the first sync", || async {
        desktop
            .node
            .api()
            .list_accounts()
            .await
            .is_ok_and(|a| a.iter().any(|a| a.first_sync_completed))
    })
    .await;
    let mut server = test_node_as_with_push(&server_spec, senders(&at_server))
        .await
        .unwrap();
    adopt(&desktop, &mut server, &server_spec, senders(&at_server)).await;
    until("the server's lease", || async {
        server.node.leads(&account)
    })
    .await;
    knows_device(&server, phone.node.node_id()).await;
    let server_api = server.node.api();
    until("the rules on the server", || async {
        server_api
            .notify_rules()
            .await
            .is_ok_and(|r| r.muted_senders == ["sender20@example.org"])
    })
    .await;
    let before = all_received(&phone, &inbox, &[&at_desktop, &at_server])
        .await
        .len();

    server.node.stop_pushing_for_tests(&account).await;
    server.node.withhold_blobs_for_tests(true);
    for n in [20, 21] {
        fresh_mail(&fakes, "ada", n).await;
    }
    until(
        "the desktop's replica without the new originals",
        || async {
            let all = listed(&desktop, &account).await;
            all.len() == 4 && all.iter().filter(|e| e.subject.is_none()).count() == 2
        },
    )
    .await;
    server.node.set_can_run(false);
    until("the desktop's lease", || async {
        desktop.node.leads(&account)
    })
    .await;
    server.node.withhold_blobs_for_tests(false);

    until("the desktop's view filled", || async {
        let all = listed(&desktop, &account).await;
        all.len() == 4 && all.iter().all(|e| e.subject.is_some())
    })
    .await;
    until("the push of the mail that came late", || async {
        all_received(&phone, &inbox, &[&at_desktop, &at_server])
            .await
            .len()
            > before
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    let id = |subject: &str| {
        let subject = subject.to_owned();
        let desktop = &desktop;
        let account = &account;
        async move {
            listed(desktop, account)
                .await
                .into_iter()
                .find(|e| e.subject.as_deref() == Some(subject.as_str()))
                .map(|e| e.id.to_string())
                .unwrap()
        }
    };
    let muted = id("Secret subject 20").await;
    let wanted = id("Secret subject 21").await;
    let got = all_received(&phone, &inbox, &[&at_desktop, &at_server]).await;
    assert_eq!(got.len(), before + 1, "{got:?}");
    assert_eq!(got.iter().filter(|m| **m == wanted).count(), 1);
    assert!(
        !got.contains(&muted),
        "the muted sender's mail never pushes"
    );
    let (_, recent, outbox) = desktop.node.push_ledger_for_tests(&account).await;
    assert!(recent >= 2 && outbox == 0, "{recent} {outbox}");
    for t in [&desktop, &server, &phone] {
        t.node.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_removed_device_gets_nothing() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let capture = Arc::new(Capture::default());
    let desktop = test_node_as_with_push(&desktop_spec, senders(&capture))
        .await
        .unwrap();
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    join(&desktop, &mut phone, &phone_spec).await;
    register_fcm(&phone).await;
    knows_device(&desktop, phone.node.node_id()).await;
    let removed = phone.node.node_id().to_owned();
    desktop
        .node
        .api()
        .revoke_node(&removed, None)
        .await
        .unwrap();
    assert!(desktop.node.api().push_devices().await.unwrap().is_empty());
    phone.node.shutdown().await;

    seed(&desktop, "ada", "INBOX", 1).await;
    let account = add(&desktop, "ada").await;
    until("the first sync", || async {
        desktop
            .node
            .api()
            .list_accounts()
            .await
            .is_ok_and(|a| a.iter().any(|a| a.first_sync_completed))
    })
    .await;
    fresh_mail(&fakes, "ada", 20).await;
    until("the page decided", || async {
        desktop.node.push_ledger_for_tests(&account).await.1 >= 1
    })
    .await;
    desktop.node.push_round_for_tests().await;
    assert_eq!(
        *capture.calls.lock().unwrap(),
        0,
        "nothing went to the removed device"
    );
    assert_eq!(desktop.node.push_ledger_for_tests(&account).await.2, 0);
    desktop.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn forged_and_replayed_registrations_are_refused() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let desktop = test_node_as(&desktop_spec).await.unwrap();
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    let mut other = test_node_as(&phone_spec).await.unwrap();
    join(&desktop, &mut phone, &phone_spec).await;
    join(&desktop, &mut other, &phone_spec).await;
    let phone_id = phone.node.node_id().to_owned();
    let other_id = other.node.node_id().to_owned();

    let forged = other
        .node
        .sign_record_for_tests(Some(&phone_id), 50, Some(b"forged".to_vec()));
    assert_eq!(
        desktop.node.take_records_for_tests(vec![forged]).await,
        0,
        "a device registering for another"
    );
    let mut flipped =
        phone
            .node
            .sign_record_for_tests(Some(&phone_id), 1, Some(b"genuine".to_vec()));
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert_eq!(
        desktop.node.take_records_for_tests(vec![flipped]).await,
        0,
        "a broken signature"
    );
    let stranger = test_node_as(&phone_spec).await.unwrap();
    let foreign =
        stranger
            .node
            .sign_record_for_tests(None, 1, Some(NotifyRules::default().encode()));
    assert_eq!(
        desktop.node.take_records_for_tests(vec![foreign]).await,
        0,
        "another group"
    );

    register_fcm(&phone).await;
    knows_device(&desktop, &phone_id).await;
    let old = phone
        .node
        .sign_record_for_tests(Some(&phone_id), 1, Some(b"old".to_vec()));
    phone
        .node
        .api()
        .register_push(PushRegistrationRequest {
            platform: PushPlatform::UnifiedPush,
            token: "https://ntfy.example.com/upPhone?up=1".into(),
            topic: None,
        })
        .await
        .unwrap();
    let desktop_api = desktop.node.api();
    until("the new registration", || async {
        desktop_api.push_devices().await.is_ok_and(|d| {
            d.iter()
                .any(|d| d.node_id == phone_id && d.platform == PushPlatform::UnifiedPush)
        })
    })
    .await;
    assert_eq!(
        desktop.node.take_records_for_tests(vec![old]).await,
        0,
        "a replay"
    );
    assert!(
        desktop_api
            .push_devices()
            .await
            .unwrap()
            .iter()
            .any(|d| d.node_id == phone_id && d.platform == PushPlatform::UnifiedPush)
    );

    let late = other
        .node
        .sign_record_for_tests(Some(&other_id), 9, Some(b"late".to_vec()));
    desktop
        .node
        .api()
        .revoke_node(&other_id, None)
        .await
        .unwrap();
    assert_eq!(
        desktop.node.take_records_for_tests(vec![late]).await,
        0,
        "a record of a removed device"
    );
    for t in [&desktop, &phone, &other, &stranger] {
        t.node.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_gone_token_is_withdrawn_and_a_rate_limit_is_waited_out() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let capture = Arc::new(Capture::default());
    let desktop = test_node_as_with_push(&desktop_spec, senders(&capture))
        .await
        .unwrap();
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    join(&desktop, &mut phone, &phone_spec).await;
    register_fcm(&phone).await;
    knows_device(&desktop, phone.node.node_id()).await;
    phone.node.shutdown().await;

    seed(&desktop, "ada", "INBOX", 1).await;
    let account = add(&desktop, "ada").await;
    until("the first sync", || async {
        desktop
            .node
            .api()
            .list_accounts()
            .await
            .is_ok_and(|a| a.iter().any(|a| a.first_sync_completed))
    })
    .await;

    capture
        .script
        .lock()
        .unwrap()
        .push(PushSendError::RateLimited {
            retry_after_ms: 60 * 60 * 1000,
        });
    fresh_mail(&fakes, "ada", 30).await;
    until("the rate limited attempt", || async {
        *capture.calls.lock().unwrap() >= 1
    })
    .await;
    for _ in 0..5 {
        desktop.node.push_round_for_tests().await;
    }
    assert_eq!(
        *capture.calls.lock().unwrap(),
        1,
        "the device is left alone while limited"
    );
    assert_eq!(
        desktop.node.push_ledger_for_tests(&account).await.2,
        1,
        "kept, not dropped"
    );

    let capture2 = Arc::new(Capture::default());
    capture2
        .script
        .lock()
        .unwrap()
        .push(PushSendError::Unregistered);
    let mut desktop2 = desktop;
    rebuild(&mut desktop2, &desktop_spec, senders(&capture2)).await;
    fresh_mail(&fakes, "ada", 31).await;
    until("the gone token's attempt", || async {
        *capture2.calls.lock().unwrap() >= 1
    })
    .await;
    let api = desktop2.node.api();
    until("the registration withdrawn", || async {
        api.push_devices().await.is_ok_and(|d| d.is_empty())
    })
    .await;
    let (_, gone) = desktop2.node.push_counters_for_tests();
    assert_eq!(gone, vec![phone.node.node_id().to_owned()]);
    until("every delivery to the gone device dropped", || async {
        desktop2.node.push_ledger_for_tests(&account).await.2 == 0
    })
    .await;
    desktop2.node.shutdown().await;
}
