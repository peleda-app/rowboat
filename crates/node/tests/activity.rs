//! "Continue on another device" (GROUP.md, "Hooks for Continue on another device"): a device's
//! activity reaches the group's other devices as an `ActivityEvent` only after the receipt
//! checks, on controlled time (tokio's paused clock moves every node's clock).

mod common;

use std::sync::Arc;
use std::time::Duration;

use baton_lease::NodeClass;
use futures::StreamExt;
use rowboat_api::*;
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_memory::MemoryEndpoints;
use rowboat_node::testing::{FakeProviders, Spec, TestNode, group_timing, reopen_as, test_node_as};

use common::{add, seed, until, wait_messages, within};

fn spec(fakes: &FakeProviders, endpoints: &Arc<dyn Endpoints>) -> Spec {
    Spec {
        class: NodeClass::Desktop,
        fakes: fakes.clone(),
        endpoints: endpoints.clone(),
        timing: group_timing(),
        on_wipe: None,
        lock: None,
    }
}

fn now() -> i64 {
    baton_core::Timestamp::now().0
}

async fn rebuild(t: &mut TestNode, spec: &Spec) {
    t.node.shutdown().await;
    let node = reopen_as(&t.dir, &t.keystore, spec).await.unwrap();
    let old = std::mem::replace(&mut t.node, node);
    drop(old);
}

async fn join(inviter: &TestNode, joiner: &mut TestNode, spec: &Spec) {
    let api = inviter.node.api();
    let mut events = api.group_events();
    let answer = tokio::spawn(async move {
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
    });
    let invite = inviter.node.api().create_invite().await.unwrap();
    joiner
        .node
        .api()
        .accept_invite(&invite.qr, None)
        .await
        .unwrap();
    answer.await.unwrap();
    rebuild(joiner, spec).await;
}

async fn messages(api: &dyn NodeApi, account: &AccountId) -> Vec<MessageId> {
    api.list_messages(ListQuery {
        scope: Scope::All {
            account: Some(account.clone()),
        },
        unread_only: false,
        cursor: None,
        limit: 200,
    })
    .await
    .unwrap()
    .items
    .into_iter()
    .map(|e| e.id)
    .collect()
}

struct World {
    spec_a: Spec,
    a: TestNode,
    b: TestNode,
    ada: AccountId,
    bob: AccountId,
    ada_messages: Vec<MessageId>,
    bob_messages: Vec<MessageId>,
    inbox: MailboxId,
}

async fn world() -> World {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let spec_a = spec(&fakes, &endpoints);
    let spec_b = spec(&fakes, &endpoints);
    let a = test_node_as(&spec_a).await.unwrap();
    seed(&a, "ada", "INBOX", 3).await;
    seed(&a, "bob", "INBOX", 2).await;
    let ada = add(&a, "ada").await;
    let bob = add(&a, "bob").await;
    let mut b = test_node_as(&spec_b).await.unwrap();
    join(&a, &mut b, &spec_b).await;
    wait_messages(&*b.node.api(), &ada, 3).await;
    wait_messages(&*b.node.api(), &bob, 2).await;
    let api = b.node.api();
    let ada_messages = messages(&*api, &ada).await;
    let bob_messages = messages(&*api, &bob).await;
    let inbox = api
        .list_mailboxes(&ada)
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.role == Some(MailboxRole::Inbox))
        .unwrap()
        .id;
    World {
        spec_a,
        a,
        b,
        ada,
        bob,
        ada_messages,
        bob_messages,
        inbox,
    }
}

impl World {
    fn a_id(&self) -> String {
        self.a.node.node_id().to_owned()
    }

    fn b_id(&self) -> String {
        self.b.node.node_id().to_owned()
    }

    fn message(&self) -> ActivityView {
        ActivityView::Message {
            account: self.ada.clone(),
            message: self.ada_messages[0].clone(),
        }
    }

    async fn shutdown(self) {
        self.a.node.shutdown().await;
        self.b.node.shutdown().await;
    }
}

async fn next(events: &mut ActivityEventStream) -> ActivityEvent {
    within("an activity event", events.next()).await.unwrap()
}

/// Nothing arrives for a while; the positive check after it shows the next event is the expected
/// one.
async fn quiet(events: &mut ActivityEventStream, what: &str) {
    if let Ok(e) = tokio::time::timeout(Duration::from_secs(2), events.next()).await {
        panic!("{what}: unexpected {e:?}");
    }
}

fn received(e: ActivityEvent) -> (String, Option<ActivityView>, i64) {
    match e {
        ActivityEvent::Received {
            from,
            view,
            expires_at,
        } => (from, view, expires_at),
        other => panic!("expected an activity, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn every_view_makes_the_round_trip_and_ends() {
    let w = world().await;
    let draft =
        w.a.node
            .api()
            .save_draft(Draft {
                id: None,
                account: w.ada.clone(),
                to: vec![],
                cc: vec![],
                bcc: vec![],
                subject: "Plans".into(),
                text: "Half done.".into(),
                reply: None,
                attachments: vec![],
                cursor: None,
                revision: 0,
            })
            .await
            .unwrap();
    until("the draft to reach the other device", || async {
        w.b.node.api().get_draft(&draft).await.is_ok()
    })
    .await;
    let mut events = w.b.node.api().activity_events();
    let views = vec![
        w.message(),
        ActivityView::Mailbox {
            account: w.ada.clone(),
            mailbox: w.inbox.clone(),
            anchor: Some(w.ada_messages[1].clone()),
        },
        ActivityView::Role {
            account: None,
            role: MailboxRole::Inbox,
            anchor: Some(w.bob_messages[0].clone()),
        },
        ActivityView::Role {
            account: Some(w.bob.clone()),
            role: MailboxRole::Inbox,
            anchor: None,
        },
        ActivityView::Draft {
            account: w.ada.clone(),
            draft: draft.clone(),
        },
        ActivityView::Search {
            account: None,
            query: "garden notes".into(),
        },
    ];
    for view in views {
        let before = now();
        let reached =
            w.a.node
                .api()
                .publish_activity(Activity::new(view.clone(), 120))
                .await
                .unwrap();
        assert_eq!(reached, 1);
        let (from, got, expires_at) = received(next(&mut events).await);
        assert_eq!(from, w.a_id());
        assert_eq!(got, Some(view));
        assert!(
            expires_at > now() && expires_at <= before + 120_000,
            "by the receiver's clock, never extended"
        );
    }
    assert!(
        w.a.node
            .api()
            .publish_activity(Activity::end())
            .await
            .unwrap()
            == 1,
        "an end goes out too"
    );
    let (from, got, _) = received(next(&mut events).await);
    assert_eq!((from, got), (w.a_id(), None));
    assert_eq!(
        w.b.node
            .api()
            .publish_activity(Activity::new(w.message(), 60))
            .await
            .unwrap(),
        1,
        "both ways"
    );
    let mut on_a = w.a.node.api().activity_events();
    w.b.node
        .api()
        .publish_activity(Activity::new(w.message(), 60))
        .await
        .unwrap();
    assert_eq!(received(next(&mut on_a).await).0, w.b_id());
    w.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_revoked_sender_is_dropped() {
    let w = world().await;
    let mut events = w.a.node.api().activity_events();
    let frame =
        w.b.node
            .activity_frame_for_tests(&w.a_id(), &Activity::new(w.message(), 120), now());
    w.a.node.api().revoke_node(&w.b_id(), None).await.unwrap();
    assert!(
        !w.a.node.receive_activity_for_tests(&w.b_id(), &frame).await,
        "a frame made before the revocation"
    );
    let later =
        w.b.node
            .activity_frame_for_tests(&w.a_id(), &Activity::new(w.message(), 120), now() + 1);
    assert!(!w.a.node.receive_activity_for_tests(&w.b_id(), &later).await);
    let _ =
        w.b.node
            .send_activity_frame_for_tests(&w.a_id(), &later)
            .await;
    let _ =
        w.b.node
            .api()
            .publish_activity(Activity::new(w.message(), 120))
            .await;
    quiet(&mut events, "a revoked device's activity").await;
    w.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn an_expired_activity_never_raises() {
    let w = world().await;
    let mut events = w.b.node.api().activity_events();
    let ttl = Activity::new(w.message(), 60);
    let stale =
        w.a.node
            .activity_frame_for_tests(&w.b_id(), &ttl, now() - 60_000);
    assert!(
        w.a.node
            .send_activity_frame_for_tests(&w.b_id(), &stale)
            .await
    );
    quiet(&mut events, "an activity stamped a time-to-live ago").await;

    let held = w.a.node.activity_frame_for_tests(&w.b_id(), &ttl, now());
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        w.a.node
            .send_activity_frame_for_tests(&w.b_id(), &held)
            .await
    );
    quiet(&mut events, "an activity delivered after its time-to-live").await;

    let ahead =
        w.a.node
            .activity_frame_for_tests(&w.b_id(), &ttl, now() + 61_000);
    assert!(
        !w.b.node.receive_activity_for_tests(&w.a_id(), &ahead).await,
        "stamped too far ahead of the receiver's clock"
    );
    let mut forever = ttl.clone();
    forever.ttl_secs = MAX_ACTIVITY_TTL_SECS + 1;
    let long =
        w.a.node
            .activity_frame_for_tests(&w.b_id(), &forever, now());
    assert!(!w.b.node.receive_activity_for_tests(&w.a_id(), &long).await);

    let before = now();
    let soon =
        w.a.node
            .activity_frame_for_tests(&w.b_id(), &ttl, before + 30_000);
    assert!(
        w.a.node
            .send_activity_frame_for_tests(&w.b_id(), &soon)
            .await
    );
    let (_, _, expires_at) = received(next(&mut events).await);
    assert!(
        expires_at <= now() + 60_000 && expires_at >= before + 60_000,
        "a stamp ahead counts from the receiver's now, never later"
    );
    w.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_replay_is_dropped_before_and_after_expiry() {
    let w = world().await;
    let mut events = w.b.node.api().activity_events();
    let frame =
        w.a.node
            .activity_frame_for_tests(&w.b_id(), &Activity::new(w.message(), 60), now());
    assert!(
        w.a.node
            .send_activity_frame_for_tests(&w.b_id(), &frame)
            .await
    );
    assert_eq!(received(next(&mut events).await).1, Some(w.message()));
    assert!(
        w.a.node
            .send_activity_frame_for_tests(&w.b_id(), &frame)
            .await
    );
    assert!(!w.b.node.receive_activity_for_tests(&w.a_id(), &frame).await);
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert!(
        w.a.node
            .send_activity_frame_for_tests(&w.b_id(), &frame)
            .await
    );
    assert!(!w.b.node.receive_activity_for_tests(&w.a_id(), &frame).await);
    quiet(&mut events, "a replayed activity").await;
    w.a.node
        .api()
        .publish_activity(Activity::new(w.message(), 60))
        .await
        .unwrap();
    assert_eq!(
        received(next(&mut events).await).1,
        Some(w.message()),
        "a new one still arrives"
    );
    w.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn ids_of_another_group_or_account_or_missing_here_are_dropped() {
    let w = world().await;
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let z = test_node_as(&spec(&fakes, &endpoints)).await.unwrap();
    seed(&z, "zed", "INBOX", 1).await;
    let zed = add(&z, "zed").await;
    wait_messages(&*z.node.api(), &zed, 1).await;
    let zed_message = messages(&*z.node.api(), &zed).await[0].clone();
    let zed_inbox = z.node.api().list_mailboxes(&zed).await.unwrap()[0]
        .id
        .clone();

    let ghost_message = MessageId::new("0".repeat(64)).unwrap();
    let ghost_draft = DraftId::new("01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();
    let dropped = vec![
        ActivityView::Message {
            account: zed.clone(),
            message: zed_message.clone(),
        },
        ActivityView::Mailbox {
            account: zed.clone(),
            mailbox: zed_inbox,
            anchor: None,
        },
        ActivityView::Search {
            account: Some(zed.clone()),
            query: "anything".into(),
        },
        ActivityView::Role {
            account: Some(zed.clone()),
            role: MailboxRole::Inbox,
            anchor: None,
        },
        ActivityView::Role {
            account: None,
            role: MailboxRole::Inbox,
            anchor: Some(zed_message),
        },
        ActivityView::Message {
            account: w.ada.clone(),
            message: w.bob_messages[0].clone(),
        },
        ActivityView::Role {
            account: Some(w.ada.clone()),
            role: MailboxRole::Inbox,
            anchor: Some(w.bob_messages[0].clone()),
        },
        ActivityView::Message {
            account: w.ada.clone(),
            message: ghost_message.clone(),
        },
        ActivityView::Mailbox {
            account: w.ada.clone(),
            mailbox: MailboxId::new("Nowhere").unwrap(),
            anchor: None,
        },
        ActivityView::Mailbox {
            account: w.ada.clone(),
            mailbox: w.inbox.clone(),
            anchor: Some(ghost_message.clone()),
        },
        ActivityView::Role {
            account: None,
            role: MailboxRole::Inbox,
            anchor: Some(ghost_message),
        },
        ActivityView::Draft {
            account: w.ada.clone(),
            draft: ghost_draft,
        },
    ];
    let mut events = w.b.node.api().activity_events();
    for view in dropped {
        let frame =
            w.a.node
                .activity_frame_for_tests(&w.b_id(), &Activity::new(view.clone(), 60), now());
        assert!(
            !w.b.node.receive_activity_for_tests(&w.a_id(), &frame).await,
            "{view:?}"
        );
        assert_eq!(
            w.a.node
                .api()
                .publish_activity(Activity::new(view, 60))
                .await
                .unwrap(),
            1,
            "the receiver answers whatever it drops"
        );
    }
    quiet(&mut events, "ids the receiver does not hold").await;
    w.a.node
        .api()
        .publish_activity(Activity::new(w.message(), 60))
        .await
        .unwrap();
    assert_eq!(received(next(&mut events).await).1, Some(w.message()));
    z.node.shutdown().await;
    w.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn publishing_off_sends_nothing_and_ends_the_live_activity() {
    let mut w = world().await;
    let mut events = w.b.node.api().activity_events();
    w.a.node
        .api()
        .publish_activity(Activity::new(w.message(), 120))
        .await
        .unwrap();
    assert_eq!(received(next(&mut events).await).1, Some(w.message()));
    w.a.node.api().set_activity_publishing(false).await.unwrap();
    let (from, view, _) = received(next(&mut events).await);
    assert_eq!((from, view), (w.a_id(), None), "turning off ends it");
    assert_eq!(
        w.a.node
            .api()
            .publish_activity(Activity::new(w.message(), 120))
            .await
            .unwrap(),
        0
    );
    w.a.node.api().set_activity_publishing(false).await.unwrap();
    quiet(&mut events, "publishing is off").await;

    let spec_a = w.spec_a.clone();
    rebuild(&mut w.a, &spec_a).await;
    assert!(
        !w.a.node.api().activity_publishing().await.unwrap(),
        "the switch survives a restart"
    );
    assert_eq!(
        w.a.node
            .api()
            .publish_activity(Activity::new(w.message(), 120))
            .await
            .unwrap(),
        0
    );
    quiet(&mut events, "publishing is still off").await;
    w.a.node.api().set_activity_publishing(true).await.unwrap();
    until("the link back after the restart", || async {
        w.a.node
            .api()
            .publish_activity(Activity::new(w.message(), 120))
            .await
            .unwrap()
            == 1
    })
    .await;
    assert_eq!(received(next(&mut events).await).1, Some(w.message()));
    w.shutdown().await;
}

/// Regression (review): a publication still on its way when publishing is turned off left its
/// view live on the other devices, since the switch saw no live activity to end.
#[tokio::test(start_paused = true)]
async fn turning_publishing_off_during_a_publication_still_ends_it() {
    let w = world().await;
    let api = w.a.node.api();
    let mut events = w.b.node.api().activity_events();
    let off = std::sync::Arc::new(tokio::sync::Mutex::new(None));
    let slot = off.clone();
    let reached =
        w.a.node
            .publish_activity_with_for_tests(Activity::new(w.message(), 120), async move {
                *slot.lock().await = Some(tokio::spawn(async move {
                    api.set_activity_publishing(false).await
                }));
                for _ in 0..50 {
                    tokio::task::yield_now().await;
                }
            })
            .await;
    assert_eq!(reached, 1, "the view reached the other device");
    let switched = off.lock().await.take().unwrap();
    switched.await.unwrap().unwrap();
    assert!(!w.a.node.api().activity_publishing().await.unwrap());
    let mut last = None;
    while let Ok(Some(e)) = tokio::time::timeout(Duration::from_secs(5), events.next()).await {
        last = Some(received(e));
    }
    let (from, view, _) = last.expect("the view and its end");
    assert_eq!(
        (from, view),
        (w.a_id(), None),
        "the view stayed live with publishing off"
    );
    w.shutdown().await;
}

/// Regression (review): the sender was checked again after the replica lookups against the
/// membership read before them, so a revocation meanwhile still raised the activity.
#[tokio::test(start_paused = true)]
async fn a_sender_revoked_while_its_frame_is_checked_is_dropped() {
    let w = world().await;
    let control =
        w.b.node
            .activity_frame_for_tests(&w.a_id(), &Activity::new(w.message(), 120), now());
    assert!(
        w.a.node
            .receive_activity_with_for_tests(&w.b_id(), &control, async {})
            .await,
        "a frame from a member"
    );
    let frame =
        w.b.node
            .activity_frame_for_tests(&w.a_id(), &Activity::new(w.message(), 120), now() + 1);
    let api = w.a.node.api();
    let b = w.b_id();
    let raised =
        w.a.node
            .receive_activity_with_for_tests(&w.b_id(), &frame, async move {
                api.revoke_node(&b, None).await.unwrap();
            })
            .await;
    assert!(!raised, "a frame from a node revoked during its checks");
    w.shutdown().await;
}
