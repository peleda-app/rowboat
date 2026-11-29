use std::sync::Arc;

use baton_core::Timestamp;
use baton_group::NodeCert;
use baton_identity::Identity;
use baton_lease::NodeClass;
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_memory::MemoryEndpoints;

use super::*;
use crate::fixtures::{Clock, found, keys, store};
use crate::{DAY_MS, NodeKeys};

const LIMIT: Duration = Duration::from_secs(300);

async fn certify(a: &Membership, member: &Identity, clock: &Clock, class: NodeClass) -> NodeKeys {
    let k = keys(Some(member));
    let expires = Timestamp(clock.now()().0 + 400 * DAY_MS);
    let proof = NodeCert::node_proof(
        &k.identity,
        &k.kem.public(),
        class,
        &member.public(),
        expires,
    );
    a.certify(
        NodeCert::assemble(
            member,
            k.identity.public(),
            k.kem.public(),
            class,
            expires,
            proof,
        )
        .unwrap(),
    )
    .await
    .unwrap();
    k
}

async fn view(a: &Membership, k: NodeKeys, clock: &Clock) -> Arc<Membership> {
    Arc::new(
        Membership::adopt(store(), a.log(), k, Vec::new(), clock.now())
            .await
            .unwrap(),
    )
}

fn record(
    m: &Membership,
    id: &Identity,
    key: RecordKey,
    version: u64,
    body: Option<&[u8]>,
) -> GroupRecord {
    GroupRecord::sign(
        id,
        m.group(),
        &m.genesis_hash(),
        key,
        version,
        1,
        body.map(<[u8]>::to_vec),
    )
    .unwrap()
}

struct World {
    clock: Clock,
    a: Arc<Membership>,
    member: Identity,
    phone: NodeKeys,
    server: NodeKeys,
}

async fn world() -> World {
    let clock = Clock::new();
    let (a, member, _) = found(&clock).await;
    let phone = certify(&a, &member, &clock, NodeClass::Phone).await;
    let server = certify(&a, &member, &clock, NodeClass::Server).await;
    World {
        clock,
        a,
        member,
        phone,
        server,
    }
}

#[tokio::test]
async fn a_device_writes_its_own_registration_only() {
    let w = world().await;
    let phone = w.phone.identity.public();
    let own = record(
        &w.a,
        &w.phone.identity,
        RecordKey::PushRegistration(phone),
        1,
        Some(b"r"),
    );
    assert_eq!(own.check(&w.a), Ok(()));
    let forged = record(
        &w.a,
        &w.server.identity,
        RecordKey::PushRegistration(phone),
        2,
        Some(b"x"),
    );
    assert_eq!(forged.check(&w.a), Err(RecordError::NotAllowed));
    let tombstone = record(
        &w.a,
        &w.server.identity,
        RecordKey::PushRegistration(phone),
        2,
        None,
    );
    assert_eq!(
        tombstone.check(&w.a),
        Ok(()),
        "any counting node may withdraw a dead token"
    );
}

#[tokio::test]
async fn rules_come_from_devices_never_from_a_server() {
    let w = world().await;
    let by_phone = record(
        &w.a,
        &w.phone.identity,
        RecordKey::NotifyRules,
        1,
        Some(b"r"),
    );
    assert_eq!(by_phone.check(&w.a), Ok(()));
    let by_desktop = record(
        &w.a,
        &w.a.keys().identity,
        RecordKey::NotifyRules,
        1,
        Some(b"r"),
    );
    assert_eq!(by_desktop.check(&w.a), Ok(()));
    let by_server = record(
        &w.a,
        &w.server.identity,
        RecordKey::NotifyRules,
        1,
        Some(b"r"),
    );
    assert_eq!(by_server.check(&w.a), Err(RecordError::NotAllowed));
}

#[tokio::test]
async fn forged_bit_flipped_and_foreign_records_are_refused() {
    let w = world().await;
    let phone = w.phone.identity.public();
    let mut flipped = record(
        &w.a,
        &w.phone.identity,
        RecordKey::PushRegistration(phone),
        1,
        Some(b"r"),
    );
    flipped.body = Some(b"s".to_vec());
    assert_eq!(flipped.check(&w.a), Err(RecordError::BadSignature));
    let mut bumped = record(
        &w.a,
        &w.phone.identity,
        RecordKey::PushRegistration(phone),
        1,
        Some(b"r"),
    );
    bumped.version = 99;
    assert_eq!(
        bumped.check(&w.a),
        Err(RecordError::BadSignature),
        "a replay cannot raise its version"
    );
    let stranger = Identity::generate();
    let unknown = record(
        &w.a,
        &stranger,
        RecordKey::PushRegistration(stranger.public()),
        1,
        Some(b"r"),
    );
    assert_eq!(
        unknown.check(&w.a),
        Err(RecordError::NotAllowed),
        "a node the log never certified"
    );

    let other_clock = Clock::new();
    let (other, _, _) = found(&other_clock).await;
    let elsewhere = record(
        &other,
        &other.keys().identity,
        RecordKey::NotifyRules,
        1,
        Some(b"r"),
    );
    assert_eq!(
        elsewhere.check(&w.a),
        Err(RecordError::BadSignature),
        "another group's record"
    );

    let mut wrong_version = record(
        &w.a,
        &w.phone.identity,
        RecordKey::NotifyRules,
        1,
        Some(b"r"),
    );
    wrong_version.v = 2;
    assert_eq!(wrong_version.check(&w.a), Err(RecordError::Malformed));
    assert!(
        GroupRecord::sign(
            &w.phone.identity,
            w.a.group(),
            &w.a.genesis_hash(),
            RecordKey::NotifyRules,
            1,
            1,
            Some(vec![0; MAX_RECORD_BODY + 1]),
        )
        .is_err()
    );
}

#[tokio::test]
async fn the_newest_record_wins_in_any_order_and_replays_lose() {
    let w = world().await;
    let me = &w.a.keys().identity;
    let v1 = record(&w.a, me, RecordKey::NotifyRules, 1, Some(b"one"));
    let v2 = record(&w.a, me, RecordKey::NotifyRules, 2, Some(b"two"));
    let tie = record(
        &w.a,
        &w.phone.identity,
        RecordKey::NotifyRules,
        2,
        Some(b"tie"),
    );
    let mut forward = RecordSet::new();
    let mut backward = RecordSet::new();
    for r in [&v1, &v2, &tie] {
        forward.merge(r.clone(), &w.a).unwrap();
    }
    for r in [&tie, &v2, &v1] {
        backward.merge(r.clone(), &w.a).unwrap();
    }
    assert_eq!(forward, backward);
    assert_eq!(
        forward.merge(v1.clone(), &w.a),
        Ok(Merged::Kept),
        "a replayed old record"
    );
    assert_eq!(forward.next_version(&RecordKey::NotifyRules), 3);
}

#[tokio::test]
async fn a_removed_device_and_its_records_stop_counting() {
    let w = world().await;
    let phone = w.phone.identity.public();
    let reg = record(
        &w.a,
        &w.phone.identity,
        RecordKey::PushRegistration(phone),
        1,
        Some(b"r"),
    );
    let rules = record(
        &w.a,
        &w.phone.identity,
        RecordKey::NotifyRules,
        1,
        Some(b"rules"),
    );
    let mut set = RecordSet::new();
    set.merge(reg.clone(), &w.a).unwrap();
    set.merge(rules.clone(), &w.a).unwrap();
    assert_eq!(set.live(&w.a).len(), 2);
    w.a.revoke(&phone).await.unwrap();
    assert!(
        set.live(&w.a).is_empty(),
        "never applied once the device is gone"
    );
    assert!(set.get(&RecordKey::NotifyRules, &w.a).is_none());
    let replayed = record(
        &w.a,
        &w.phone.identity,
        RecordKey::PushRegistration(phone),
        7,
        Some(b"late"),
    );
    assert_eq!(
        set.clone().merge(replayed, &w.a),
        Err(RecordError::NotAllowed)
    );
    assert_eq!(set.prune(&w.a), 2);
    assert!(set.all().is_empty());
    let _ = w.clock;
    let _ = w.member;
}

#[tokio::test]
async fn a_tombstone_hides_a_registration() {
    let w = world().await;
    let phone = w.phone.identity.public();
    let key = RecordKey::PushRegistration(phone);
    let mut set = RecordSet::new();
    set.merge(
        record(&w.a, &w.phone.identity, key.clone(), 1, Some(b"r")),
        &w.a,
    )
    .unwrap();
    set.merge(record(&w.a, &w.server.identity, key.clone(), 1, None), &w.a)
        .unwrap();
    assert!(set.get(&key, &w.a).is_none());
    set.merge(
        record(&w.a, &w.phone.identity, key.clone(), 2, Some(b"new")),
        &w.a,
    )
    .unwrap();
    assert_eq!(
        set.get(&key, &w.a).unwrap().body.as_deref(),
        Some(&b"new"[..])
    );
}

#[tokio::test]
async fn the_set_is_bounded_and_survives_its_stored_form() {
    let w = world().await;
    let mut set = RecordSet::new();
    set.merge(
        record(
            &w.a,
            &w.phone.identity,
            RecordKey::NotifyRules,
            1,
            Some(b"r"),
        ),
        &w.a,
    )
    .unwrap();
    let stored = set.encode();
    let mut back = RecordSet::new();
    for r in RecordSet::decode_stored(&stored) {
        back.merge(r, &w.a).unwrap();
    }
    assert_eq!(back, set);
    assert!(RecordSet::decode_stored(&[0xff; 64]).is_empty());
    let mut full = RecordSet::new();
    for _ in 0..MAX_RECORDS {
        let id = Identity::generate();
        let r = record(&w.a, &id, RecordKey::PushRegistration(id.public()), 1, None);
        full.records.insert(r.key.clone(), r);
    }
    let one_more = record(
        &w.a,
        &w.phone.identity,
        RecordKey::NotifyRules,
        1,
        Some(b"r"),
    );
    assert_eq!(full.merge(one_more, &w.a), Err(RecordError::Full));
}

#[tokio::test]
async fn two_nodes_exchange_their_records() {
    let endpoints = MemoryEndpoints::new();
    let w = world().await;
    let b = view(
        &w.a,
        certify(&w.a, &w.member, &w.clock, NodeClass::Desktop).await,
        &w.clock,
    )
    .await;
    let a_link = endpoints
        .bind(&w.a.keys().identity, w.a.trust())
        .await
        .unwrap()
        .link;
    let b_link = endpoints
        .bind(&b.keys().identity, b.trust())
        .await
        .unwrap()
        .link;
    let a_rules = record(
        &w.a,
        &w.a.keys().identity,
        RecordKey::NotifyRules,
        1,
        Some(b"a"),
    );
    let b_reg = record(
        &b,
        &b.keys().identity,
        RecordKey::PushRegistration(b.node()),
        1,
        Some(b"b"),
    );
    let mut incoming = a_link.listen(&protocol()).await.unwrap();
    let a = w.a.clone();
    let ours = vec![a_rules.clone()];
    let served = tokio::spawn(async move {
        use futures::StreamExt;
        let mut inc = incoming.next().await.unwrap();
        answer(&a, &mut *inc.stream, &ours, LIMIT).await.unwrap()
    });
    let got = exchange(
        &b,
        &*b_link,
        &w.a.node(),
        std::slice::from_ref(&b_reg),
        LIMIT,
    )
    .await
    .unwrap();
    assert_eq!(got, vec![a_rules]);
    assert_eq!(served.await.unwrap(), vec![b_reg]);
}

#[test]
fn hostile_bytes_never_panic_the_decoders() {
    for bytes in [&[][..], &[0x01], &[0xff; 300], &[0x01, 0x00, 0x00]] {
        fuzz_decoders(bytes);
    }
}

#[tokio::test]
async fn a_flood_of_withdrawals_for_unknown_devices_is_refused() {
    let w = world().await;
    let mut set = RecordSet::new();
    for _ in 0..MAX_RECORDS + 4 {
        let stranger = Identity::generate().public();
        let r = record(
            &w.a,
            &w.server.identity,
            RecordKey::PushRegistration(stranger),
            1,
            None,
        );
        assert_eq!(r.check(&w.a), Err(RecordError::NotAllowed));
        assert_eq!(set.merge(r, &w.a), Err(RecordError::NotAllowed));
    }
    let phone = w.phone.identity.public();
    assert_eq!(
        set.merge(
            record(
                &w.a,
                &w.phone.identity,
                RecordKey::PushRegistration(phone),
                1,
                Some(b"r"),
            ),
            &w.a,
        ),
        Ok(Merged::Taken)
    );
    assert_eq!(
        set.merge(
            record(
                &w.a,
                &w.phone.identity,
                RecordKey::NotifyRules,
                1,
                Some(b"r"),
            ),
            &w.a,
        ),
        Ok(Merged::Taken)
    );
}

#[tokio::test]
async fn a_withdrawal_at_a_far_version_cannot_lock_a_device_out() {
    let w = world().await;
    let phone = w.phone.identity.public();
    let key = RecordKey::PushRegistration(phone);
    let mut set = RecordSet::new();
    set.merge(
        record(&w.a, &w.phone.identity, key.clone(), 1, Some(b"r")),
        &w.a,
    )
    .unwrap();
    let far = record(&w.a, &w.server.identity, key.clone(), u64::MAX, None);
    assert_eq!(set.merge(far.clone(), &w.a), Err(RecordError::NotAllowed));
    let mut empty = RecordSet::new();
    assert_eq!(empty.merge(far, &w.a), Err(RecordError::NotAllowed));
    assert_eq!(set.next_version(&key), 2);
    assert_eq!(
        set.merge(
            record(&w.a, &w.phone.identity, key.clone(), 2, Some(b"new")),
            &w.a
        ),
        Ok(Merged::Taken)
    );
    assert_eq!(
        set.get(&key, &w.a).unwrap().body.as_deref(),
        Some(&b"new"[..])
    );
}

#[tokio::test]
async fn a_withdrawal_never_beats_a_fresh_registration_of_the_same_version() {
    let w = world().await;
    let phone = w.phone.identity.public();
    let key = RecordKey::PushRegistration(phone);
    let old = record(&w.a, &w.phone.identity, key.clone(), 1, Some(b"old"));
    let fresh = record(&w.a, &w.phone.identity, key.clone(), 2, Some(b"fresh"));
    let mut base = RecordSet::new();
    base.merge(old.clone(), &w.a).unwrap();
    let withdrawal = record(
        &w.a,
        &w.server.identity,
        key.clone(),
        base.withdrawal_version(&phone, &w.a).unwrap(),
        None,
    );
    for order in [[&fresh, &withdrawal], [&withdrawal, &fresh]] {
        let mut set = base.clone();
        for r in order {
            let _ = set.merge(r.clone(), &w.a);
        }
        assert_eq!(
            set.get(&key, &w.a).unwrap().body.as_deref(),
            Some(&b"fresh"[..]),
            "the device's new registration survives"
        );
    }
    let mut set = base.clone();
    assert_eq!(set.merge(withdrawal.clone(), &w.a), Ok(Merged::Taken));
    assert!(set.get(&key, &w.a).is_none(), "the withdrawn token is gone");
    assert_eq!(set.merge(old, &w.a), Ok(Merged::Kept), "a replay loses");
    assert_eq!(set.next_version(&key), 2);
}

#[tokio::test]
async fn prune_drops_keys_of_nodes_that_never_were_members() {
    let w = world().await;
    let mut set = RecordSet::new();
    let stranger = Identity::generate();
    let r = record(
        &w.a,
        &w.server.identity,
        RecordKey::PushRegistration(stranger.public()),
        1,
        None,
    );
    set.records.insert(r.key.clone(), r);
    set.merge(
        record(
            &w.a,
            &w.phone.identity,
            RecordKey::NotifyRules,
            1,
            Some(b"r"),
        ),
        &w.a,
    )
    .unwrap();
    assert_eq!(set.prune(&w.a), 1);
    assert_eq!(set.all().len(), 1);
}

#[tokio::test]
async fn the_takeover_delay_comes_from_a_counting_device_never_from_a_server_or_a_revoked_one() {
    let w = world().await;
    let body = TakeoverDelay::new(Duration::from_secs(120))
        .unwrap()
        .encode();
    let by_desktop = record(
        &w.a,
        &w.a.keys().identity,
        RecordKey::TakeoverDelay,
        1,
        Some(&body),
    );
    assert_eq!(by_desktop.check(&w.a), Ok(()));
    let by_server = record(
        &w.a,
        &w.server.identity,
        RecordKey::TakeoverDelay,
        2,
        Some(&body),
    );
    assert_eq!(by_server.check(&w.a), Err(RecordError::NotAllowed));
    let mut set = RecordSet::new();
    assert_eq!(set.merge(by_server, &w.a), Err(RecordError::NotAllowed));
    let by_phone = record(
        &w.a,
        &w.phone.identity,
        RecordKey::TakeoverDelay,
        2,
        Some(&body),
    );
    assert_eq!(set.merge(by_phone.clone(), &w.a), Ok(Merged::Taken));
    w.a.revoke(&w.phone.identity.public()).await.unwrap();
    assert!(
        set.get(&RecordKey::TakeoverDelay, &w.a).is_none(),
        "a revoked device's delay is never applied"
    );
    let late = record(
        &w.a,
        &w.phone.identity,
        RecordKey::TakeoverDelay,
        3,
        Some(&body),
    );
    assert_eq!(set.merge(late, &w.a), Err(RecordError::NotAllowed));
    assert_eq!(set.prune(&w.a), 1);
}

#[test]
fn takeover_delays_are_bounded_and_have_one_encoding() {
    assert!(TakeoverDelay::new(Duration::from_millis(999)).is_none());
    assert!(TakeoverDelay::new(TakeoverDelay::MAX + Duration::from_millis(1)).is_none());
    assert!(TakeoverDelay::new(Duration::from_micros(1_500_100)).is_none());
    let d = TakeoverDelay::new(Duration::from_secs(300)).unwrap();
    assert_eq!(TakeoverDelay::decode(&d.encode()), Ok(d));
    assert_eq!(d.delay(), Duration::from_secs(300));
    let low = wire::encode(&TakeoverDelay {
        v: TakeoverDelay::VERSION,
        takeover_ms: 10,
    });
    assert_eq!(TakeoverDelay::decode(&low), Err(RecordError::Malformed));
    let other = wire::encode(&TakeoverDelay {
        v: 2,
        takeover_ms: 300_000,
    });
    assert_eq!(TakeoverDelay::decode(&other), Err(RecordError::Malformed));
    let mut long = d.encode();
    long.push(0);
    assert_eq!(TakeoverDelay::decode(&long), Err(RecordError::Malformed));
    assert_eq!(
        TakeoverDelay::decode(&[0xff; 64]),
        Err(RecordError::Malformed)
    );
}

proptest::proptest! {
    #[test]
    fn any_bytes_decode_as_a_takeover_delay_without_panicking(
        bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..32)
    ) {
        fuzz_takeover(&bytes);
    }
}

#[tokio::test]
async fn remote_content_consent_comes_from_counting_devices_never_from_a_server() {
    let w = world().await;
    let body = b"senders";
    let by_server = record(
        &w.a,
        &w.server.identity,
        RecordKey::RemoteContent,
        1,
        Some(body),
    );
    assert_eq!(by_server.check(&w.a), Err(RecordError::NotAllowed));
    let mut set = RecordSet::new();
    assert_eq!(set.merge(by_server, &w.a), Err(RecordError::NotAllowed));
    let by_phone = record(
        &w.a,
        &w.phone.identity,
        RecordKey::RemoteContent,
        1,
        Some(body),
    );
    assert_eq!(set.merge(by_phone, &w.a), Ok(Merged::Taken));
    assert!(set.get(&RecordKey::RemoteContent, &w.a).is_some());
    w.a.revoke(&w.phone.identity.public()).await.unwrap();
    assert!(
        set.get(&RecordKey::RemoteContent, &w.a).is_none(),
        "a revoked device's consent is never applied"
    );
}
