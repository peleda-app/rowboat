use std::sync::Arc;
use std::time::Duration;

use baton_command::CommandError;
use baton_core::Timestamp;
use baton_group::NodeCert;
use baton_identity::Identity;
use baton_keys::RecoveryRoot;
use baton_lease::NodeClass;
use baton_link::Link;
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_memory::MemoryEndpoints;

use super::*;
use crate::fixtures::{Clock, found, keys, store};
use crate::notice::{self, Noticed};
use crate::records::{GroupRecord, RecordError, RecordKey, RecordSet};
use crate::{DAY_MS, NodeKeys};

const LIMIT: Duration = Duration::from_secs(300);

async fn certify(a: &Membership, member: &Identity, clock: &Clock) -> NodeKeys {
    let k = keys(Some(member));
    let expires = Timestamp(clock.now()().0 + 400 * DAY_MS);
    a.certify(NodeCert::new(
        member,
        &k.identity,
        k.kem.public(),
        NodeClass::Desktop,
        expires,
    ))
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

/// What a revocation notice gives `target`: `from`'s entries after its head, up to its
/// `RevokeNode`.
async fn notice_to(from: &Membership, target: &Membership) {
    let me = target.node();
    let entries = from.with_log(|l| {
        let end = l
            .entries()
            .iter()
            .position(|e| matches!(e.op(), Op::RevokeNode { node } if node == &me))
            .unwrap_or(l.entries().len() - 1);
        l.entries()[(target.head().0 + 1) as usize..=end].to_vec()
    });
    target.apply_remote(entries).await.unwrap();
}

async fn catch_up(from: &Membership, to: &Membership) {
    let entries = from.with_log(|l| l.entries()[(to.head().0 + 1) as usize..].to_vec());
    to.apply_remote(entries).await.unwrap();
}

struct Group {
    clock: Clock,
    member: Identity,
    a: Arc<Membership>,
    b: Arc<Membership>,
}

async fn group() -> Group {
    let clock = Clock::new();
    let (a, member, _) = found(&clock).await;
    let kb = certify(&a, &member, &clock).await;
    let b = view(&a, kb, &clock).await;
    Group {
        clock,
        member,
        a,
        b,
    }
}

async fn wiped(g: &Group, mode: WipeMode) -> Command {
    prepare(&g.a, &g.b.node()).await.unwrap();
    g.a.revoke(&g.b.node()).await.unwrap();
    issue(&g.a, &g.b.node(), mode).unwrap()
}

fn forge(
    by: &Identity,
    log: &GroupLog,
    target: &PublicKey,
    epoch: u64,
    key: &baton_seal::Key,
    payload: &WipePayload,
    now: Timestamp,
) -> Vec<u8> {
    let resource = node_resource(target.node_id().as_str()).unwrap();
    Command::issue(
        by,
        log,
        Request {
            resource: &resource,
            epoch,
            data_key: key,
            class: WIPE_CLASS,
            idempotency_key: "k",
            payload: &payload.encode(),
        },
        now,
        WIPE_TTL_MS,
    )
    .unwrap()
    .encode()
}

fn prefix(m: &Membership, target: &PublicKey) -> GroupLog {
    m.with_log(|l| {
        let at = l
            .entries()
            .iter()
            .position(|e| matches!(e.op(), Op::RevokeNode { node } if node == target))
            .unwrap();
        GroupLog::verify(l.entries()[..=at].to_vec()).unwrap()
    })
}

fn epoch_of(m: &Membership, target: &PublicKey) -> u64 {
    let resource = node_resource(target.node_id().as_str()).unwrap();
    m.with_log(|l| {
        (1..=l.state().resource(&resource).unwrap().epoch())
            .rev()
            .find(|e| recipient_of(l, &resource, *e, target))
            .unwrap()
    })
}

#[tokio::test]
async fn a_valid_wipe_opens_with_its_mode() {
    for mode in [WipeMode::Keys, WipeMode::KeysAndData] {
        let g = group().await;
        let cmd = wiped(&g, mode).await;
        notice_to(&g.a, &g.b).await;
        assert!(g.b.is_revoked());
        assert_eq!(check(&g.b, &cmd.encode()), Ok(mode));
        assert_eq!(
            target_of(&cmd.encode()).as_deref(),
            Some(g.b.node().node_id().as_str())
        );
    }
}

#[tokio::test]
async fn a_wipe_is_issued_only_for_a_revoked_prepared_node() {
    let g = group().await;
    let k = certify(&g.a, &g.member, &g.clock).await;
    let unprepared = k.identity.public();
    g.a.revoke(&unprepared).await.unwrap();
    assert_eq!(
        issue(&g.a, &unprepared, WipeMode::Keys).unwrap_err(),
        MembershipError::NotAuthorized,
        "its node resource was never prepared"
    );
    assert_eq!(
        prepare(&g.a, &unprepared).await.unwrap_err(),
        MembershipError::Invalid,
        "a revoked node can no longer be prepared"
    );
    prepare(&g.a, &g.b.node()).await.unwrap();
    assert_eq!(
        issue(&g.a, &g.b.node(), WipeMode::Keys).unwrap_err(),
        MembershipError::Invalid,
        "not revoked"
    );
}

#[tokio::test]
async fn a_node_that_is_not_revoked_ignores_a_wipe() {
    let g = group().await;
    prepare(&g.a, &g.b.node()).await.unwrap();
    catch_up(&g.a, &g.b).await;
    g.a.revoke(&g.b.node()).await.unwrap();
    let cmd = issue(&g.a, &g.b.node(), WipeMode::Keys).unwrap();
    assert_eq!(check(&g.b, &cmd.encode()), Err(WipeError::NotRevoked));
}

#[tokio::test]
async fn a_wipe_signed_by_a_revoked_node_is_refused() {
    let g = group().await;
    let kc = certify(&g.a, &g.member, &g.clock).await;
    let c = kc.identity.clone();
    g.a.revoke(&kc.identity.public()).await.unwrap();
    prepare(&g.a, &g.b.node()).await.unwrap();
    g.a.revoke(&g.b.node()).await.unwrap();
    let epoch = epoch_of(&g.a, &g.b.node());
    let resource = node_resource(g.b.node().node_id().as_str()).unwrap();
    let key = g.a.resource_keys(&resource, epoch).unwrap();
    let bytes = forge(
        &c,
        &prefix(&g.a, &g.b.node()),
        &g.b.node(),
        epoch,
        &key.data,
        &WipePayload::new(g.b.node(), WipeMode::KeysAndData),
        g.a.now(),
    );
    notice_to(&g.a, &g.b).await;
    assert_eq!(
        check(&g.b, &bytes),
        Err(WipeError::Command(CommandError::NotAuthorized))
    );
}

#[tokio::test]
async fn a_wipe_from_another_group_is_refused() {
    let g = group().await;
    prepare(&g.a, &g.b.node()).await.unwrap();
    g.a.revoke(&g.b.node()).await.unwrap();
    let (stranger, stranger_member, _) = found(&g.clock).await;
    let target = view(
        &stranger,
        certify(&stranger, &stranger_member, &g.clock).await,
        &g.clock,
    )
    .await;
    prepare(&stranger, &target.node()).await.unwrap();
    stranger.revoke(&target.node()).await.unwrap();
    let theirs = issue(&stranger, &target.node(), WipeMode::Keys).unwrap();
    notice_to(&g.a, &g.b).await;
    assert_eq!(
        check(&g.b, &theirs.encode()),
        Err(WipeError::NotForThisNode),
        "another group's wipe names another node"
    );
    let epoch = epoch_of(&g.a, &g.b.node());
    let resource = node_resource(g.b.node().node_id().as_str()).unwrap();
    let key = g.a.resource_keys(&resource, epoch).unwrap();
    let bytes = forge(
        &stranger.keys().identity,
        &stranger.log(),
        &g.b.node(),
        epoch,
        &key.data,
        &WipePayload::new(g.b.node(), WipeMode::Keys),
        g.a.now(),
    );
    assert!(matches!(
        check(&g.b, &bytes),
        Err(WipeError::Command(
            CommandError::WrongGroup | CommandError::CatchUp | CommandError::Fork
        ))
    ));
}

#[tokio::test]
async fn a_member_without_admin_cannot_wipe() {
    let g = group().await;
    let plain = Identity::generate();
    g.a.append(vec![Op::AddMember {
        member: plain.public(),
        recovery: RecoveryRoot::generate().public(),
        role: Role::Member,
    }])
    .await
    .unwrap();
    let kd = certify(&g.a, &plain, &g.clock).await;
    let d = view(&g.a, kd, &g.clock).await;
    assert_eq!(
        prepare(&d, &g.b.node()).await.unwrap_err(),
        MembershipError::NotAuthorized
    );
    prepare(&g.a, &g.b.node()).await.unwrap();
    let resource = node_resource(g.b.node().node_id().as_str()).unwrap();
    g.a.append(vec![Op::Grant {
        resource: resource.clone(),
        principal: Principal::Member(plain.public()),
        capabilities: [Capability::Read, Capability::Command(WIPE_CLASS.to_owned())].into(),
    }])
    .await
    .unwrap();
    g.a.revoke(&g.b.node()).await.unwrap();
    catch_up(&g.a, &d).await;
    assert_eq!(
        issue(&d, &g.b.node(), WipeMode::Keys).unwrap_err(),
        MembershipError::NotAuthorized
    );
    let epoch = epoch_of(&g.a, &g.b.node());
    let key = g.a.resource_keys(&resource, epoch).unwrap();
    let payload = WipePayload::new(g.b.node(), WipeMode::KeysAndData);
    let with_class = forge(
        &d.keys().identity,
        &prefix(&g.a, &g.b.node()),
        &g.b.node(),
        epoch,
        &key.data,
        &payload,
        g.a.now(),
    );
    notice_to(&g.a, &g.b).await;
    assert_eq!(
        check(&g.b, &with_class),
        Err(WipeError::NotAuthorized),
        "the wipe class alone is not enough"
    );
}

#[tokio::test]
async fn a_wipe_for_another_node_is_refused() {
    let g = group().await;
    let ke = certify(&g.a, &g.member, &g.clock).await;
    let e = view(&g.a, ke, &g.clock).await;
    catch_up(&g.a, &g.b).await;
    prepare(&g.a, &g.b.node()).await.unwrap();
    prepare(&g.a, &e.node()).await.unwrap();
    g.a.revoke(&e.node()).await.unwrap();
    g.a.revoke(&g.b.node()).await.unwrap();
    let for_e = issue(&g.a, &e.node(), WipeMode::KeysAndData).unwrap();
    notice_to(&g.a, &g.b).await;
    assert_eq!(check(&g.b, &for_e.encode()), Err(WipeError::NotForThisNode));

    let epoch = epoch_of(&g.a, &g.b.node());
    let resource = node_resource(g.b.node().node_id().as_str()).unwrap();
    let key = g.a.resource_keys(&resource, epoch).unwrap();
    let naming_e = forge(
        &g.a.keys().identity,
        &prefix(&g.a, &g.b.node()),
        &g.b.node(),
        epoch,
        &key.data,
        &WipePayload::new(e.node(), WipeMode::KeysAndData),
        g.a.now(),
    );
    assert_eq!(check(&g.b, &naming_e), Err(WipeError::NotForThisNode));
}

#[tokio::test]
async fn an_expired_wipe_is_refused_and_due_for_renewal() {
    let g = group().await;
    let cmd = wiped(&g, WipeMode::Keys).await;
    notice_to(&g.a, &g.b).await;
    assert!(!due(&g.a, &cmd.encode()));
    g.clock.advance(WIPE_TTL_MS / 2);
    assert!(due(&g.a, &cmd.encode()));
    assert_eq!(check(&g.b, &cmd.encode()), Ok(WipeMode::Keys));
    g.clock.advance(WIPE_TTL_MS / 2 + 1);
    assert_eq!(
        check(&g.b, &cmd.encode()),
        Err(WipeError::Command(CommandError::Expired))
    );
    let fresh = issue(&g.a, &g.b.node(), WipeMode::Keys).unwrap();
    assert_eq!(
        check(&g.b, &fresh.encode()),
        Ok(WipeMode::Keys),
        "a wipe signed again after the rotation still opens and chains"
    );
}

#[tokio::test]
async fn a_wipe_replayed_after_re_pairing_is_refused() {
    let g = group().await;
    let cmd = wiped(&g, WipeMode::KeysAndData).await;
    let again = certify(&g.a, &g.member, &g.clock).await;
    let fresh = view(&g.a, again, &g.clock).await;
    assert_eq!(check(&fresh, &cmd.encode()), Err(WipeError::NotForThisNode));
    prepare(&g.a, &fresh.node()).await.unwrap();
    g.a.revoke(&fresh.node()).await.unwrap();
    notice_to(&g.a, &fresh).await;
    assert_eq!(
        check(&fresh, &cmd.encode()),
        Err(WipeError::NotForThisNode),
        "even once the new node is revoked too"
    );
}

#[tokio::test]
async fn tampered_wipes_are_refused() {
    let g = group().await;
    let cmd = wiped(&g, WipeMode::KeysAndData).await;
    notice_to(&g.a, &g.b).await;
    let bytes = cmd.encode();
    for i in [0, bytes.len() / 3, bytes.len() / 2, bytes.len() - 1] {
        let mut flipped = bytes.clone();
        flipped[i] ^= 0x40;
        assert!(check(&g.b, &flipped).is_err(), "byte {i}");
    }
    assert_eq!(check(&g.b, &[]), Err(WipeError::Malformed));
}

#[tokio::test]
async fn a_server_target_reads_its_node_resource() {
    let clock = Clock::new();
    let (a, member, _) = found(&clock).await;
    let k = keys(None);
    let expires = Timestamp(clock.now()().0 + 400 * DAY_MS);
    a.certify(NodeCert::new(
        &member,
        &k.identity,
        k.kem.public(),
        NodeClass::Server,
        expires,
    ))
    .await
    .unwrap();
    let server = view(&a, k, &clock).await;
    prepare(&a, &server.node()).await.unwrap();
    a.revoke(&server.node()).await.unwrap();
    let cmd = issue(&a, &server.node(), WipeMode::Keys).unwrap();
    notice_to(&a, &server).await;
    assert_eq!(check(&server, &cmd.encode()), Ok(WipeMode::Keys));
}

#[tokio::test]
async fn wipe_records_follow_the_issuer_rules() {
    let g = group().await;
    let cmd = wiped(&g, WipeMode::KeysAndData).await;
    let body = WipeRecord::new(WipeMode::KeysAndData, &cmd).encode();
    let sign = |by: &Identity, key: RecordKey, body: Vec<u8>| {
        GroupRecord::sign(by, g.a.group(), &g.a.genesis_hash(), key, 1, 0, Some(body)).unwrap()
    };
    let mut set = RecordSet::new();
    let good = sign(
        &g.a.keys().identity,
        RecordKey::Wipe(g.b.node()),
        body.clone(),
    );
    set.merge(good, &g.a).unwrap();
    assert!(set.get(&RecordKey::Wipe(g.b.node()), &g.a).is_some());
    let other = Identity::generate().public();
    let misnamed = sign(&g.a.keys().identity, RecordKey::Wipe(other), body.clone());
    assert_eq!(
        RecordSet::new().merge(misnamed, &g.a),
        Err(RecordError::Malformed)
    );
    let by_target = sign(&g.b.keys().identity, RecordKey::Wipe(g.b.node()), body);
    assert_eq!(
        RecordSet::new().merge(by_target, &g.a),
        Err(RecordError::NotAllowed),
        "the revoked node cannot write its own wipe"
    );
    assert_eq!(
        set.prune(&g.a),
        0,
        "a wipe outlives its target's revocation"
    );
}

#[tokio::test]
async fn the_notice_carries_the_wipe_and_a_broken_chain_carries_nothing() {
    let endpoints = MemoryEndpoints::new();
    let g = group().await;
    let cmd = wiped(&g, WipeMode::KeysAndData).await;
    let a_link = endpoints
        .bind(&g.a.keys().identity, g.a.trust())
        .await
        .unwrap()
        .link;
    let b_link: Arc<dyn Link> = endpoints
        .bind(&g.b.keys().identity, g.b.trust())
        .await
        .unwrap()
        .link;

    let entries: Vec<Vec<u8>> = g.a.with_log(|l| {
        let me = g.b.node();
        let end = l
            .entries()
            .iter()
            .position(|e| matches!(e.op(), Op::RevokeNode { node } if node == &me))
            .unwrap();
        l.entries()[(g.b.head().0 + 1) as usize..=end]
            .iter()
            .map(|e| e.encode())
            .collect()
    });
    let unchained = notice::notice_frames(&entries[1..], Some(&cmd.encode()));
    assert!(notice::fuzz_receive(&g.b, &unchained).await.is_err());
    assert!(!g.b.is_revoked());

    let bytes = cmd.encode();
    let wipes: notice::WipeSource = Arc::new(move |_| Some(bytes.clone()));
    let serving = notice::serve(g.a.clone(), a_link, Some(wipes), LIMIT)
        .await
        .unwrap();
    let got = notice::ask(&g.b, &b_link, &g.a.node(), LIMIT)
        .await
        .unwrap();
    assert!(
        matches!(got, Noticed::Wipe { entries, mode: WipeMode::KeysAndData } if entries > 0),
        "{got:?}"
    );
    assert_eq!(
        notice::ask(&g.b, &b_link, &g.a.node(), LIMIT)
            .await
            .unwrap(),
        Noticed::Wipe {
            entries: 0,
            mode: WipeMode::KeysAndData
        },
        "every notice carries the wipe"
    );
    serving.abort();
}

#[test]
fn hostile_wipe_bytes_never_panic() {
    for bytes in [&[][..], &[0xff; 64][..], &[1, 0, 0, 0][..], &[1; 200][..]] {
        fuzz_decoders(bytes);
    }
    let p = WipePayload::new(Identity::generate().public(), WipeMode::Keys);
    assert_eq!(WipePayload::decode(&p.encode()), Ok(p));
}

proptest::proptest! {
    #[test]
    fn wipe_decoders_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..300)) {
        fuzz_decoders(&bytes);
    }
}
