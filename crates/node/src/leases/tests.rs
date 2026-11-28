use std::sync::Arc;

use baton_core::{GroupId, LeaseKey, NodeId, Timestamp};
use baton_group::NodeCert;
use baton_identity::Identity;
use baton_keys::{KemSecret, RecoveryRoot};
use baton_lease::{NodeClass, NodeProfile};
use baton_lease_server::Authorize;
use baton_state_memory::MemoryState;
use rowboat_group::{DAY_MS, Membership, NodeKeys, Now, account_resource};

use super::GroupAuthority;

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

fn profile(key: &Identity, class: NodeClass) -> NodeProfile {
    NodeProfile {
        node: NodeId::new(key.public().node_id().to_string()).unwrap(),
        class,
        weight: 1,
        can_run: true,
    }
}

#[tokio::test]
async fn the_lease_server_admits_only_what_the_group_log_grants() {
    let member = Identity::generate();
    let group = GroupId::new("gleasegroup").unwrap();
    let founder = Arc::new(
        Membership::found(
            Arc::new(MemoryState::new()),
            group.clone(),
            keys(Some(&member)),
            RecoveryRoot::generate().public(),
            RecoveryRoot::generate().public(),
            NodeClass::Desktop,
            Timestamp(T0 + 400 * DAY_MS),
            now(),
        )
        .await
        .unwrap(),
    );
    let led = format!("a{}", "k".repeat(26));
    let kept = format!("a{}", "m".repeat(26));
    for a in [&led, &kept] {
        founder
            .ensure_resource(&account_resource(a).unwrap(), &[])
            .await
            .unwrap();
    }
    let certify = |class| {
        let k = keys(Some(&member));
        let cert = NodeCert::new(
            &member,
            &k.identity,
            k.kem.public(),
            class,
            Timestamp(T0 + 90 * DAY_MS),
        );
        (k, cert)
    };
    let (server, cert) = certify(NodeClass::Server);
    founder.certify(cert).await.unwrap();
    founder
        .grant_server(
            &server.identity.public(),
            &[account_resource(&led).unwrap()],
        )
        .await
        .unwrap();
    let (desktop, cert) = certify(NodeClass::Desktop);
    founder.certify(cert).await.unwrap();
    let authority = GroupAuthority {
        membership: founder.clone(),
        group: group.clone(),
    };
    let s = server.identity.public();
    let d = desktop.identity.public();
    let key = |a: &str| LeaseKey::new(a).unwrap();

    assert!(authority.lease(&s, &group, &key(&led)));
    assert!(
        !authority.lease(&s, &group, &key(&kept)),
        "a node without lead on the account may not take its lease"
    );
    assert!(authority.lease(&d, &group, &key(&kept)));
    assert!(!authority.lease(&d, &group, &key("not-an-account")));
    assert!(authority.profile(&s, &group, &profile(&server.identity, NodeClass::Server)));
    assert!(
        !authority.profile(&d, &group, &profile(&desktop.identity, NodeClass::Server)),
        "a desktop cannot announce a server's priority"
    );
    let other = GroupId::new("gothergroup").unwrap();
    assert!(!authority.member(&d, &other), "another group");
    let stranger = Identity::generate().public();
    assert!(!authority.member(&stranger, &group));
    assert!(!authority.lease(&stranger, &group, &key(&led)));

    founder.revoke(&d).await.unwrap();
    assert!(!authority.member(&d, &group));
    assert!(
        !authority.lease(&d, &group, &key(&kept)),
        "a revoked node keeps no lease: renewing is taking"
    );
}

#[test]
fn every_node_takes_the_groups_takeover_delay_and_a_phone_a_multiple_of_it() {
    use super::{PHONE_FACTOR, effective_timing};
    use crate::FallbackTiming;
    use std::time::Duration;
    let desktop = FallbackTiming::after(Duration::from_secs(300));
    let server = FallbackTiming::after(Duration::from_secs(16));
    let group = Some(Duration::from_secs(4));
    assert_eq!(
        effective_timing(group, desktop, false).takeover,
        Duration::from_secs(4)
    );
    assert_eq!(
        effective_timing(group, server, false).takeover,
        Duration::from_secs(4)
    );
    assert_eq!(
        effective_timing(group, desktop, true).takeover,
        Duration::from_secs(4) * PHONE_FACTOR
    );
    assert_eq!(effective_timing(None, server, false), server);
    assert_eq!(effective_timing(None, desktop, true), desktop);
}

/// Question 84 on paused time: a desktop and the server that both follow a four-second group
/// delay agree on when the devices took over, and the server's yield to the desktop ends the
/// moment the desktop's answer no longer carries a fallback grant above the server's last
/// grant, well inside one lease time-to-live, instead of when the yield runs out.
#[tokio::test(start_paused = true)]
async fn with_one_group_delay_a_dropped_fallback_journal_ends_the_servers_yield_at_once() {
    use super::effective_timing;
    use crate::FallbackTiming;
    use crate::fallback::{Change, Reason, ServerWatch, Yields};
    use rowboat_sync::GrantKind;
    use std::time::Duration;
    let group = Some(Duration::from_secs(4));
    let device = effective_timing(
        group,
        FallbackTiming::after(Duration::from_secs(300)),
        false,
    );
    let server = effective_timing(group, FallbackTiming::after(Duration::from_secs(16)), false);
    assert_eq!(device, server);
    let ttl = Duration::from_secs(8);
    let start = tokio::time::Instant::now();
    let ms = || start.elapsed().as_millis() as u64;
    let mut watch = ServerWatch::new(ms(), device);
    let mut took_over = None;
    while took_over.is_none() {
        tokio::time::advance(Duration::from_millis(250)).await;
        if watch.tick(ms()) == Some(Change::Fallback(Reason::Silence)) {
            took_over = Some(start.elapsed());
        }
    }
    assert_eq!(took_over, Some(device.takeover));

    let holder = Identity::generate().public();
    let mut yields = Yields::default();
    yields.see("acct", 40, ms());
    yields.set_holder("acct", 40, holder);
    let server_last_grant = 30;
    let stale_ms = ttl.as_millis() as u64 * 2;
    let yield_ms = server.yield_for().as_millis() as u64;
    assert!(!yields.dropped(
        "acct",
        &holder,
        Some((40, Some(GrantKind::Fallback))),
        server_last_grant
    ));
    assert!(
        !yields.dropped(
            "acct",
            &Identity::generate().public(),
            None,
            server_last_grant
        ),
        "only the holder's own answer counts"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    let dropped_at = start.elapsed();
    assert!(yields.dropped(
        "acct",
        &holder,
        Some((30, Some(GrantKind::Server))),
        server_last_grant
    ));
    assert!(yields.dropped("acct", &holder, None, server_last_grant));
    assert!(
        !yields.expired("acct", ms(), yield_ms, stale_ms),
        "without the answer the yield would still hold"
    );
    yields.end("acct");
    assert!(!yields.contains("acct"));
    assert!(dropped_at - took_over.unwrap() < ttl);
}

#[test]
fn a_group_record_below_the_floor_is_followed_at_the_floor() {
    use super::{effective_timing, floored};
    use std::time::Duration;
    let minute = Duration::from_secs(60);
    assert_eq!(floored(None, minute), None);
    assert_eq!(floored(Some(Duration::from_secs(1)), minute), Some(minute));
    assert_eq!(
        floored(Some(Duration::from_secs(600)), minute),
        Some(Duration::from_secs(600))
    );
    let t = effective_timing(
        floored(Some(Duration::from_secs(1)), minute),
        crate::fallback::FallbackTiming::after(minute * 5),
        false,
    );
    assert_eq!(t.takeover, minute);
}

#[test]
fn the_writer_is_the_newer_of_the_own_head_and_the_staged_offer() {
    use super::newer_writer;
    let desktop = Identity::generate().public();
    let phone = Identity::generate().public();
    assert_eq!(newer_writer(None, None), (None, 0));
    assert_eq!(
        newer_writer(Some((Some(phone), 5, 40)), Some((Some(desktop), 7, 41))),
        (Some(desktop), 7),
        "a newer offer from the desktop wins over the phone's own older head"
    );
    assert_eq!(
        newer_writer(Some((Some(phone), 7, 40)), Some((Some(desktop), 7, 45))),
        (Some(desktop), 7),
        "same fence, further seq"
    );
    assert_eq!(
        newer_writer(Some((Some(phone), 8, 1)), Some((Some(desktop), 7, 99))),
        (Some(phone), 8)
    );
    assert_eq!(
        newer_writer(None, Some((Some(desktop), 3, 3))),
        (Some(desktop), 3)
    );
}
