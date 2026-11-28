use std::sync::Arc;

use baton_core::{GroupId, Timestamp};
use baton_group::NodeCert;
use baton_identity::Identity;
use baton_keys::{KemSecret, RecoveryRoot};
use baton_state_memory::MemoryState;
use proptest::prelude::*;
use rowboat_group::{DAY_MS, NodeKeys, Now};

use super::*;

const T0: i64 = 1_800_000_000_000;

fn now() -> Now {
    Arc::new(|| Timestamp(T0))
}

fn keys(member: Option<&Identity>) -> NodeKeys {
    NodeKeys {
        identity: Identity::generate(),
        kem: KemSecret::generate(),
        member: member.cloned(),
    }
}

async fn found(group: &str, member: &Identity) -> Membership {
    Membership::found(
        Arc::new(MemoryState::new()),
        GroupId::new(group).unwrap(),
        keys(Some(member)),
        RecoveryRoot::generate().public(),
        RecoveryRoot::generate().public(),
        NodeClass::Desktop,
        Timestamp(T0 + 400 * DAY_MS),
        now(),
    )
    .await
    .unwrap()
}

async fn join(a: &Membership, member: &Identity, class: NodeClass) -> Membership {
    let k = keys((class != NodeClass::Server).then_some(member));
    let cert = NodeCert::new(
        member,
        &k.identity,
        k.kem.public(),
        class,
        Timestamp(T0 + 400 * DAY_MS),
    );
    a.certify(cert).await.unwrap();
    Membership::adopt(Arc::new(MemoryState::new()), a.log(), k, Vec::new(), now())
        .await
        .unwrap()
}

struct World {
    member: Identity,
    a: Membership,
    b: Membership,
}

async fn world() -> World {
    let member = Identity::generate();
    let a = found("gtestgroup", &member).await;
    let b = join(&a, &member, NodeClass::Phone).await;
    World { member, a, b }
}

fn account() -> AccountId {
    AccountId::new(format!("a{}", "q".repeat(26))).unwrap()
}

fn message_view() -> ActivityView {
    ActivityView::Message {
        account: account(),
        message: MessageId::new("ab".repeat(32)).unwrap(),
    }
}

fn views() -> Vec<ActivityView> {
    vec![
        ActivityView::Role {
            account: None,
            role: MailboxRole::Inbox,
            anchor: Some(MessageId::new("cd".repeat(32)).unwrap()),
        },
        ActivityView::Mailbox {
            account: account(),
            mailbox: MailboxId::new("Archive/2026").unwrap(),
            anchor: None,
        },
        message_view(),
        ActivityView::Draft {
            account: account(),
            draft: DraftId::new("01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap(),
        },
        ActivityView::Search {
            account: Some(account()),
            query: "garden invoices from may".into(),
        },
    ]
}

fn received(from: PublicKey, at_ms: i64, ttl_secs: u32) -> Received {
    Received {
        from,
        at_ms,
        activity: Activity::new(message_view(), ttl_secs),
    }
}

#[tokio::test]
async fn every_view_and_an_end_make_the_round_trip() {
    let w = world().await;
    let mut all: Vec<Activity> = views().into_iter().map(|v| Activity::new(v, 180)).collect();
    all.push(Activity::end());
    for activity in all {
        let frame = seal(&w.b, &w.a.node(), &activity, T0).unwrap();
        assert!(frame.len() <= MAX_ACTIVITY_FRAME);
        let got = open(&w.a, &w.b.node(), &frame).unwrap();
        assert_eq!(got.from, w.b.node());
        assert_eq!(got.at_ms, T0);
        assert_eq!(got.activity, activity);
    }
}

#[tokio::test]
async fn the_words_of_a_search_are_not_in_the_frame() {
    let w = world().await;
    let canary = "canary-words-7f3a";
    let activity = Activity::new(
        ActivityView::Search {
            account: None,
            query: canary.into(),
        },
        60,
    );
    let frame = seal(&w.b, &w.a.node(), &activity, T0).unwrap();
    assert!(
        !frame.windows(canary.len()).any(|w| w == canary.as_bytes()),
        "sealed"
    );
}

#[tokio::test]
async fn the_largest_activity_fits_a_frame() {
    let w = world().await;
    let activity = Activity::new(
        ActivityView::Mailbox {
            account: account(),
            mailbox: MailboxId::new("\u{4e00}".repeat(341)).unwrap(),
            anchor: Some(MessageId::new("ef".repeat(32)).unwrap()),
        },
        MAX_ACTIVITY_TTL_SECS,
    );
    let frame = seal(&w.b, &w.a.node(), &activity, T0).unwrap();
    assert_eq!(open(&w.a, &w.b.node(), &frame).unwrap().activity, activity);
    let search = Activity::new(
        ActivityView::Search {
            account: Some(account()),
            query: "\u{1F600}".repeat(rowboat_api::MAX_QUERY_CHARS),
        },
        MAX_ACTIVITY_TTL_SECS,
    );
    let frame = seal(&w.b, &w.a.node(), &search, T0).unwrap();
    assert_eq!(open(&w.a, &w.b.node(), &frame).unwrap().activity, search);
}

#[tokio::test]
async fn a_bit_flip_anywhere_is_dropped() {
    let w = world().await;
    let frame = seal(&w.b, &w.a.node(), &Activity::new(message_view(), 60), T0).unwrap();
    for i in 0..frame.len() {
        let mut bad = frame.clone();
        bad[i] ^= 0x01;
        assert!(open(&w.a, &w.b.node(), &bad).is_none(), "byte {i}");
    }
    for cut in [0, 1, frame.len() / 2, frame.len() - 1] {
        assert!(
            open(&w.a, &w.b.node(), &frame[..cut]).is_none(),
            "cut {cut}"
        );
    }
    let mut long = frame.clone();
    long.push(0);
    assert!(open(&w.a, &w.b.node(), &long).is_none(), "trailing byte");
    assert!(open(&w.a, &w.b.node(), &vec![0; MAX_ACTIVITY_FRAME + 1]).is_none());
}

#[tokio::test]
async fn only_the_sender_itself_to_this_node_of_this_group_is_heard() {
    let member = Identity::generate();
    let a = found("gtestgroup", &member).await;
    let c = join(&a, &member, NodeClass::Desktop).await;
    let w = World {
        b: join(&a, &member, NodeClass::Phone).await,
        a,
        member,
    };
    let b = &w.b;
    let activity = Activity::new(message_view(), 60);
    let to_a = seal(b, &w.a.node(), &activity, T0).unwrap();
    assert!(open(&w.a, &b.node(), &to_a).is_some());
    assert!(
        open(&w.a, &c.node(), &to_a).is_none(),
        "another peer passing on the sender's frame"
    );
    assert!(
        open(&c, &b.node(), &to_a).is_none(),
        "a frame for another node"
    );
    let to_c = seal(b, &c.node(), &activity, T0).unwrap();
    assert!(
        open(&w.a, &b.node(), &to_c).is_none(),
        "sealed for another node"
    );
    let mut redirected: Frame = wire::decode(&to_c).unwrap();
    redirected.to = w.a.node();
    assert!(
        open(&w.a, &b.node(), &wire::encode(&redirected)).is_none(),
        "the receiver rewritten"
    );
    let mut regrouped: Frame = wire::decode(&to_a).unwrap();
    regrouped.group = "gothergroup".into();
    assert!(open(&w.a, &b.node(), &wire::encode(&regrouped)).is_none());
    let mine = seal(&w.a, &w.a.node(), &activity, T0).unwrap();
    assert!(open(&w.a, &w.a.node(), &mine).is_none(), "this node's own");
}

#[tokio::test]
async fn another_group_cannot_reach_this_one() {
    let w = world().await;
    let stranger_member = Identity::generate();
    let z = found("gothergroup", &stranger_member).await;
    assert_eq!(
        seal(&z, &w.a.node(), &Activity::new(message_view(), 60), T0),
        Err(SyncError::NotAuthorized),
        "no certificate to seal to"
    );
    let zb = join(&z, &stranger_member, NodeClass::Desktop).await;
    let theirs = seal(&z, &zb.node(), &Activity::new(message_view(), 60), T0).unwrap();
    assert!(open(&w.a, &z.node(), &theirs).is_none());
    let mut moved: Frame = wire::decode(&theirs).unwrap();
    moved.group = w.a.group().as_str().to_owned();
    moved.to = w.a.node();
    assert!(open(&w.a, &z.node(), &wire::encode(&moved)).is_none());
}

#[tokio::test]
async fn a_revoked_sender_is_dropped() {
    let w = world().await;
    let activity = Activity::new(message_view(), 60);
    let before = seal(&w.b, &w.a.node(), &activity, T0).unwrap();
    assert!(open(&w.a, &w.b.node(), &before).is_some());
    w.a.revoke(&w.b.node()).await.unwrap();
    assert!(
        open(&w.a, &w.b.node(), &before).is_none(),
        "a frame made before"
    );
    let after = seal(&w.b, &w.a.node(), &activity, T0 + 1).unwrap();
    assert!(open(&w.a, &w.b.node(), &after).is_none());
}

#[tokio::test]
async fn a_server_sends_no_activity() {
    let w = world().await;
    let s = join(&w.a, &w.member, NodeClass::Server).await;
    let frame = seal(&s, &w.a.node(), &Activity::new(message_view(), 60), T0).unwrap();
    assert!(open(&w.a, &s.node(), &frame).is_none());
}

fn craft(
    from: &Membership,
    to: &Membership,
    signer: &Identity,
    activity: &Activity,
    v: u8,
    signed_v: u8,
) -> Vec<u8> {
    let group = from.group().as_str();
    let source = from.node();
    let target = to.node();
    let view = activity.view.as_ref().map(WireView::from);
    let signed = wire::encode(&Signed {
        v: signed_v,
        group,
        from: &source,
        to: &target,
        at_ms: T0,
        ttl_secs: activity.ttl_secs,
        view: &view,
    });
    let payload = wire::encode(&Payload {
        v,
        at_ms: T0,
        ttl_secs: activity.ttl_secs,
        signature: signer.sign(ACTIVITY_CONTEXT, &signed),
        view,
    });
    let sealed = baton_keys::seal_box(
        &to.keys().kem.public(),
        &aad(group, &source, &target),
        &payload,
    )
    .unwrap();
    wire::encode(&Frame {
        v: VERSION,
        group: group.to_owned(),
        from: source,
        to: target,
        sealed,
    })
}

#[tokio::test]
async fn forged_or_broken_payloads_are_dropped() {
    let w = world().await;
    let ok = Activity::new(message_view(), 60);
    let me = &w.b.keys().identity;
    assert!(
        open(
            &w.a,
            &w.b.node(),
            &craft(&w.b, &w.a, me, &ok, VERSION, VERSION)
        )
        .is_some()
    );
    let stranger = Identity::generate();
    assert!(
        open(
            &w.a,
            &w.b.node(),
            &craft(&w.b, &w.a, &stranger, &ok, VERSION, VERSION)
        )
        .is_none(),
        "signed by another key"
    );
    assert!(
        open(&w.a, &w.b.node(), &craft(&w.b, &w.a, me, &ok, 2, 2)).is_none(),
        "another version"
    );
    assert!(
        open(&w.a, &w.b.node(), &craft(&w.b, &w.a, me, &ok, VERSION, 2)).is_none(),
        "the signature over other fields"
    );
    for bad in [
        Activity::new(message_view(), 0),
        Activity::new(message_view(), MAX_ACTIVITY_TTL_SECS + 1),
        Activity::new(message_view(), u32::MAX),
        Activity {
            view: None,
            ttl_secs: 30,
        },
        Activity::new(
            ActivityView::Search {
                account: None,
                query: "a\r\nb".into(),
            },
            30,
        ),
        Activity::new(
            ActivityView::Search {
                account: None,
                query: "w".repeat(rowboat_api::MAX_QUERY_CHARS + 1),
            },
            30,
        ),
    ] {
        assert_eq!(seal(&w.b, &w.a.node(), &bad, T0), Err(SyncError::Malformed));
        let hostile = seal_unchecked(&w.b, &w.a.node(), &bad, T0).unwrap();
        assert!(open(&w.a, &w.b.node(), &hostile).is_none(), "{bad:?}");
        let crafted = craft(&w.b, &w.a, me, &bad, VERSION, VERSION);
        assert!(open(&w.a, &w.b.node(), &crafted).is_none(), "{bad:?}");
    }
}

#[test]
fn a_fresh_signal_expires_by_the_receivers_clock_and_never_later() {
    let from = Identity::generate().public();
    let replay = Replay::default();
    assert_eq!(replay.fresh(&received(from, T0, 60), T0), Some(T0 + 60_000));
    assert_eq!(
        replay.fresh(&received(from, T0 - 10_000, 60), T0),
        Some(T0 + 50_000),
        "the time it spent on the way counts"
    );
    assert_eq!(
        replay.fresh(&received(from, T0 + ACTIVITY_SKEW_MS, 60), T0),
        Some(T0 + 60_000),
        "a stamp ahead never extends it"
    );
    assert_eq!(
        replay.fresh(&received(from, T0 + ACTIVITY_SKEW_MS + 1, 60), T0),
        None,
        "too far ahead"
    );
    assert_eq!(
        replay.fresh(&received(from, T0 - 60_000, 60), T0),
        None,
        "expired exactly now"
    );
    assert_eq!(
        replay.fresh(&received(from, T0 - 60_001 + 2, 60), T0),
        Some(T0 + 1)
    );
    let mut forever = received(from, T0, MAX_ACTIVITY_TTL_SECS);
    forever.activity.ttl_secs = u32::MAX;
    assert_eq!(
        replay.fresh(&forever, T0),
        Some(T0 + i64::from(MAX_ACTIVITY_TTL_SECS) * 1000),
        "capped whatever it says"
    );
    let end = Received {
        from,
        at_ms: T0,
        activity: Activity::end(),
    };
    assert_eq!(replay.fresh(&end, T0 + 1_000), Some(T0 + 1_000));
    assert_eq!(
        replay.fresh(&end, T0 + i64::from(MAX_ACTIVITY_TTL_SECS) * 1000),
        None,
        "an end as old as the longest activity"
    );
}

#[test]
fn replays_are_dropped_before_and_after_expiry() {
    let from = Identity::generate().public();
    let other = Identity::generate().public();
    let mut replay = Replay::default();
    let first = received(from, T0, 60);
    assert_eq!(replay.record(&first, T0), Some(T0 + 60_000));
    assert_eq!(replay.fresh(&first, T0), None, "the same signal again");
    assert_eq!(replay.record(&first, T0 + 1), None);
    assert_eq!(replay.record(&first, T0 + 120_000), None, "after expiry");
    assert_eq!(
        replay.record(&received(from, T0 - 1, 60), T0),
        None,
        "an older one delivered late"
    );
    assert!(
        replay.record(&received(other, T0, 60), T0).is_some(),
        "another sender's stamps are its own"
    );
    assert_eq!(
        replay.record(&received(from, T0 + 1, 60), T0 + 1),
        Some(T0 + 60_001)
    );
}

#[test]
fn senders_are_bounded_and_old_ones_make_room() {
    let mut replay = Replay::default();
    for _ in 0..MAX_SENDERS {
        let r = received(Identity::generate().public(), T0, 60);
        assert!(replay.record(&r, T0).is_some());
    }
    let late = received(Identity::generate().public(), T0, 60);
    assert_eq!(replay.record(&late, T0), None, "full");
    let horizon = T0 + i64::from(MAX_ACTIVITY_TTL_SECS) * 1000 + ACTIVITY_SKEW_MS + 1;
    let fresh = received(Identity::generate().public(), horizon, 60);
    assert!(replay.record(&fresh, horizon).is_some(), "stale ones go");
    assert_eq!(replay.newest.len(), 1);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn hostile_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        fuzz_activity(&bytes);
    }

    #[test]
    fn the_newest_stamp_only_rises(stamps in proptest::collection::vec(-400_000i64..400_000, 1..40)) {
        let from = Identity::generate().public();
        let mut replay = Replay::default();
        let mut newest: Option<i64> = None;
        for s in stamps {
            let r = received(from, T0 + s, 300);
            let took = replay.record(&r, T0).is_some();
            if took {
                prop_assert!(newest.is_none_or(|n| T0 + s > n));
                prop_assert!(s <= ACTIVITY_SKEW_MS && s > -300_000);
                newest = Some(T0 + s);
            }
            prop_assert_eq!(replay.newest.get(&from).copied(), newest);
        }
    }
}

#[tokio::test]
async fn hostile_frames_never_open() {
    let w = world().await;
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(128));
    runner
        .run(&proptest::collection::vec(any::<u8>(), 0..2048), |bytes| {
            prop_assert!(open(&w.a, &w.b.node(), &bytes).is_none());
            Ok(())
        })
        .unwrap();
}
