//! A lost device's self-lock (GROUP.md, "Lost devices", question 53): after the configured
//! silence without a verified contact with its group a device refuses reads and commands, keeps
//! refusing across a restart, and unlocks once another node of the group answers with a valid
//! head.

mod common;

use std::sync::Arc;
use std::time::Duration;

use baton_lease::NodeClass;
use futures::StreamExt;
use rowboat_api::*;
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_memory::MemoryEndpoints;
use rowboat_node::ManualClock;
use rowboat_node::testing::{
    FakeProviders, SelfLock, Spec, TestNode, group_timing, reopen_as, test_node_as,
};

use common::{add, seed, until};

const LIMIT: Duration = Duration::from_secs(14 * 24 * 60 * 60);

fn spec(fakes: &FakeProviders, endpoints: &Arc<dyn Endpoints>, clock: &ManualClock) -> Spec {
    Spec {
        class: NodeClass::Desktop,
        fakes: fakes.clone(),
        endpoints: endpoints.clone(),
        timing: group_timing(),
        on_wipe: None,
        lock: Some(SelfLock {
            after: LIMIT,
            clock: clock.clone(),
        }),
    }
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

async fn status(t: &TestNode) -> MembershipStatus {
    t.node.api().membership_status().await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_silent_device_locks_at_the_limit_and_a_valid_head_unlocks_it() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let clock_a = ManualClock::at(0);
    let clock_b = ManualClock::at(1_000);
    let spec_a = spec(&fakes, &endpoints, &clock_a);
    let spec_b = spec(&fakes, &endpoints, &clock_b);
    let mut a = test_node_as(&spec_a).await.unwrap();
    seed(&a, "ada", "INBOX", 1).await;
    add(&a, "ada").await;
    clock_a.advance(LIMIT.as_millis() as i64 * 3);
    assert!(
        !status(&a).await.locked,
        "a node alone in its group never locks"
    );
    let mut b = test_node_as(&spec_b).await.unwrap();
    join(&a, &mut b, &spec_b).await;
    until("the second device to confirm", || async {
        status(&b).await.confirmed
    })
    .await;

    a.node.shutdown().await;
    let limit = LIMIT.as_millis() as i64;
    clock_b.advance(limit - 1);
    let s = status(&b).await;
    assert!(!s.locked, "not before the limit: {s:?}");
    assert!(b.node.api().list_accounts().await.is_ok());
    clock_b.advance(1);
    let s = status(&b).await;
    assert!(s.locked, "at exactly the limit");
    assert_eq!(s.days_since, 14);
    assert!(!s.revoked);
    for r in [
        b.node.api().list_accounts().await.map(|_| ()),
        b.node.api().list_drafts().await.map(|_| ()),
        b.node.api().sync_now(None).await,
    ] {
        assert_eq!(r, Err(NodeError::MembershipLocked));
    }
    assert!(
        b.node.api().list_nodes().await.is_ok(),
        "the group surface still answers"
    );

    rebuild(&mut b, &spec_b).await;
    assert!(status(&b).await.locked, "the lock survives a restart");
    assert_eq!(
        b.node.api().list_accounts().await.unwrap_err(),
        NodeError::MembershipLocked
    );

    a.node = reopen_as(&a.dir, &a.keystore, &spec_a).await.unwrap();
    until(
        "a valid head from the other device to unlock it",
        || async { !status(&b).await.locked },
    )
    .await;
    let s = status(&b).await;
    assert!(s.confirmed && s.days_since == 0);
    assert!(b.node.api().list_accounts().await.is_ok());
    a.node.shutdown().await;
    b.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_locked_device_cannot_pair_a_node_or_change_the_group() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let clock_a = ManualClock::at(0);
    let clock_b = ManualClock::at(1_000);
    let spec_a = spec(&fakes, &endpoints, &clock_a);
    let spec_b = spec(&fakes, &endpoints, &clock_b);
    let a = test_node_as(&spec_a).await.unwrap();
    let mut b = test_node_as(&spec_b).await.unwrap();
    join(&a, &mut b, &spec_b).await;
    until("the second device to confirm", || async {
        status(&b).await.confirmed
    })
    .await;
    a.node.shutdown().await;
    clock_b.advance(LIMIT.as_millis() as i64);
    assert!(status(&b).await.locked);

    let api = b.node.api();
    let other = a.node.node_id().to_string();
    assert_eq!(
        api.create_invite().await.map(|_| ()),
        Err(NodeError::MembershipLocked),
        "a locked device pairs nothing that could unlock it"
    );
    let c = test_node_as(&spec(&fakes, &endpoints, &ManualClock::at(0)))
        .await
        .unwrap();
    let invite = c.node.api().create_invite().await.unwrap();
    assert_eq!(
        api.accept_invite(&invite.qr, None).await.map(|_| ()),
        Err(NodeError::MembershipLocked)
    );
    assert_eq!(
        api.revoke_node(&other, Some(WipeMode::KeysAndData))
            .await
            .map(|_| ()),
        Err(NodeError::MembershipLocked),
        "a locked device never revokes or wipes the owner's devices"
    );
    assert_eq!(
        api.take_over_from(&other).await.map(|_| ()),
        Err(NodeError::MembershipLocked)
    );
    assert_eq!(
        api.rename_node(&other, Some("mine")).await,
        Err(NodeError::MembershipLocked)
    );
    assert_eq!(
        api.set_takeover_delay(60_000).await,
        Err(NodeError::MembershipLocked)
    );
    assert_eq!(
        api.push_secret().await.map(|_| ()),
        Err(NodeError::MembershipLocked)
    );
    assert!(api.list_nodes().await.is_ok());
    assert!(api.group_status().await.is_ok());
    assert!(status(&b).await.locked, "still locked");
    c.node.shutdown().await;
    b.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn the_silence_limit_lives_in_the_node_and_cannot_be_lifted_while_silent() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let clock_a = ManualClock::at(0);
    let clock_b = ManualClock::at(1_000);
    let spec_a = spec(&fakes, &endpoints, &clock_a);
    let spec_b = spec(&fakes, &endpoints, &clock_b);
    let a = test_node_as(&spec_a).await.unwrap();
    let mut b = test_node_as(&spec_b).await.unwrap();
    join(&a, &mut b, &spec_b).await;
    until("the second device to confirm", || async {
        status(&b).await.confirmed
    })
    .await;
    let day = 24 * 60 * 60 * 1000u64;
    let api = b.node.api();
    assert_eq!(status(&b).await.limit_ms, 14 * day);
    assert_eq!(api.set_self_lock(1).await, Err(NodeError::InvalidInput));
    assert_eq!(
        api.set_self_lock(366 * day).await,
        Err(NodeError::InvalidInput)
    );
    api.set_self_lock(30 * day).await.unwrap();
    assert_eq!(
        status(&b).await.limit_ms,
        14 * day,
        "the builder's cap still lowers what is stored"
    );

    a.node.shutdown().await;
    clock_b.advance(2 * day as i64);
    assert_eq!(
        api.set_self_lock(0).await,
        Err(NodeError::Forbidden),
        "turning it off needs a recent contact with the group"
    );
    api.set_self_lock(7 * day).await.unwrap();
    assert_eq!(status(&b).await.limit_ms, 7 * day, "lowering always works");
    assert_eq!(api.set_self_lock(14 * day).await, Err(NodeError::Forbidden));
    clock_b.advance(5 * day as i64);
    assert!(status(&b).await.locked);
    assert_eq!(
        api.set_self_lock(day).await,
        Err(NodeError::MembershipLocked)
    );

    rebuild(&mut b, &spec_b).await;
    let s = status(&b).await;
    assert!(s.locked, "the stored limit survives a restart");
    assert_eq!(s.limit_ms, 7 * day);
    b.node.shutdown().await;
}

/// Regression (review): an activity frame raised after its checks awaited the replica was not
/// checked again against the self-lock, so a device that locked meanwhile still raised it.
#[tokio::test(start_paused = true)]
async fn a_device_that_locks_while_checking_an_activity_raises_nothing() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let clock_a = ManualClock::at(1_000);
    let clock_b = ManualClock::at(1_000);
    let spec_a = spec(&fakes, &endpoints, &clock_a);
    let spec_b = spec(&fakes, &endpoints, &clock_b);
    let a = test_node_as(&spec_a).await.unwrap();
    let mut b = test_node_as(&spec_b).await.unwrap();
    join(&a, &mut b, &spec_b).await;
    until("the second device to confirm", || async {
        status(&b).await.confirmed
    })
    .await;
    let a_id = a.node.node_id().to_owned();
    let b_id = b.node.node_id().to_owned();
    a.node.shutdown().await;
    let search = |n: usize| {
        Activity::new(
            ActivityView::Search {
                account: None,
                query: format!("garden {n}"),
            },
            120,
        )
    };
    let control =
        a.node
            .activity_frame_for_tests(&b_id, &search(1), baton_core::Timestamp::now().0);
    assert!(
        b.node
            .receive_activity_with_for_tests(&a_id, &control, async {})
            .await,
        "a frame from a member while unlocked"
    );
    let frame =
        a.node
            .activity_frame_for_tests(&b_id, &search(2), baton_core::Timestamp::now().0 + 1);
    let clock = clock_b.clone();
    let raised = b
        .node
        .receive_activity_with_for_tests(&a_id, &frame, async move {
            clock.advance(LIMIT.as_millis() as i64);
        })
        .await;
    assert!(status(&b).await.locked);
    assert!(
        !raised,
        "a frame raised on a device that locked during its checks"
    );
    b.node.shutdown().await;
}
