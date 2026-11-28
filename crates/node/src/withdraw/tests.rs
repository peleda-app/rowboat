use baton_core::{GroupId, Timestamp};
use baton_group::{NodeCert, Op};
use baton_keys::{KemSecret, RecoveryRoot};
use baton_state_memory::MemoryState;
use proptest::prelude::*;
use rowboat_group::{DAY_MS, NodeKeys};

use super::*;

const T0: i64 = 1_800_000_000_000;
const ACCOUNT: &str = "abbbbbbbbbbbbbbbbbbbbbbbbbb";

fn keys(member: Option<&Identity>) -> NodeKeys {
    NodeKeys {
        identity: Identity::generate(),
        kem: KemSecret::generate(),
        member: member.cloned(),
    }
}

fn now() -> rowboat_group::Now {
    Arc::new(|| Timestamp(T0))
}

struct Group {
    m: Arc<Membership>,
    member: Identity,
}

impl Group {
    async fn new() -> Self {
        let member = Identity::generate();
        let m = Membership::found(
            Arc::new(MemoryState::new()),
            GroupId::new("gwithdraw").unwrap(),
            keys(Some(&member)),
            RecoveryRoot::generate().public(),
            RecoveryRoot::generate().public(),
            NodeClass::Desktop,
            Timestamp(T0 + 400 * DAY_MS),
            now(),
        )
        .await
        .unwrap();
        Self {
            m: Arc::new(m),
            member,
        }
    }

    async fn add(&self, member: &Identity, class: NodeClass) -> NodeKeys {
        let k = keys(None);
        let cert = NodeCert::new(
            member,
            &k.identity,
            k.kem.public(),
            class,
            Timestamp(T0 + 90 * DAY_MS),
        );
        self.m.certify(cert).await.unwrap();
        k
    }

    async fn view(&self, k: NodeKeys) -> Membership {
        Membership::adopt(
            Arc::new(MemoryState::new()),
            self.m.log(),
            k,
            Vec::new(),
            now(),
        )
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn a_request_verifies_only_from_a_device_of_the_servers_member_for_its_account() {
    let g = Group::new().await;
    let resource = account_resource(ACCOUNT).unwrap();
    g.m.ensure_resource(&resource, &["mail-send"])
        .await
        .unwrap();
    let server_keys = g.add(&g.member, NodeClass::Server).await;
    let server = server_keys.identity.public();
    let other_server = g.add(&g.member, NodeClass::Server).await.identity;
    let phone = g.add(&g.member, NodeClass::Phone).await.identity;
    g.m.grant_server(&server, std::slice::from_ref(&resource))
        .await
        .unwrap();
    let desktop = g.m.keys().identity.clone();
    let group = g.m.group().as_str().to_owned();
    let on_server = g.view(server_keys).await;
    let sign = |who: &Identity, release: bool, at: i64| {
        Request::sign(who, &group, server, ACCOUNT, release, at)
    };

    let good = sign(&desktop, true, T0);
    assert!(Request::verify(&good, &desktop.public(), &on_server, T0 + 1000).is_some());
    assert!(Request::verify(&sign(&phone, true, T0), &phone.public(), &on_server, T0).is_some());
    assert!(
        Request::verify(&good, &phone.public(), &on_server, T0).is_none(),
        "relayed by another device"
    );
    assert!(
        Request::verify(
            &sign(&other_server, true, T0),
            &other_server.public(),
            &on_server,
            T0
        )
        .is_none(),
        "a server asks nothing"
    );
    let stranger = Identity::generate();
    assert!(
        Request::verify(
            &sign(&stranger, true, T0),
            &stranger.public(),
            &on_server,
            T0
        )
        .is_none()
    );
    let to_other = Request::sign(&desktop, &group, other_server.public(), ACCOUNT, true, T0);
    assert!(
        Request::verify(&to_other, &desktop.public(), &on_server, T0).is_none(),
        "meant for another server"
    );
    let elsewhere = Request::sign(&desktop, "gother", server, ACCOUNT, true, T0);
    assert!(Request::verify(&elsewhere, &desktop.public(), &on_server, T0).is_none());
    assert!(
        Request::verify(
            &good,
            &desktop.public(),
            &on_server,
            T0 + WITHDRAW_SKEW_MS + 1
        )
        .is_none(),
        "a replayed old request"
    );
    let unknown = Request::sign(
        &desktop,
        &group,
        server,
        "acccccccccccccccccccccccccc",
        true,
        T0,
    );
    assert!(Request::verify(&unknown, &desktop.public(), &on_server, T0).is_none());
    let mut flipped = good.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(Request::verify(&flipped, &desktop.public(), &on_server, T0).is_none());
    let mut r: Request = rowboat_group::wire::decode(&good).unwrap();
    r.release = false;
    let swapped = rowboat_group::wire::encode(&r);
    assert!(
        Request::verify(&swapped, &desktop.public(), &on_server, T0).is_none(),
        "the kind is signed"
    );
    assert!(Request::verify(&[0; MAX_WITHDRAW + 1], &desktop.public(), &on_server, T0).is_none());
    assert!(
        Request::verify(&good, &desktop.public(), &g.m, T0).is_none(),
        "a device does not take requests"
    );

    let other = Identity::generate();
    g.m.append(vec![Op::AddMember {
        member: other.public(),
        recovery: RecoveryRoot::generate().public(),
        role: baton_group::Role::Member,
    }])
    .await
    .unwrap();
    let theirs = g.add(&other, NodeClass::Desktop).await.identity;
    let on_server = g.view(keys_of(&on_server)).await;
    assert!(
        Request::verify(&sign(&theirs, true, T0), &theirs.public(), &on_server, T0).is_none(),
        "another member's device"
    );

    g.m.withdraw_server(&server, std::slice::from_ref(&resource))
        .await
        .unwrap();
    let on_server = g.view(keys_of(&on_server)).await;
    assert!(
        Request::verify(&good, &desktop.public(), &on_server, T0).is_none(),
        "nothing left to release"
    );
    assert!(
        Request::verify(
            &sign(&desktop, false, T0),
            &desktop.public(),
            &on_server,
            T0
        )
        .is_some(),
        "asking it to lead again changes nothing it may not do"
    );
    g.m.revoke(&phone.public()).await.unwrap();
    let on_server = g.view(keys_of(&on_server)).await;
    assert!(
        Request::verify(&sign(&phone, false, T0), &phone.public(), &on_server, T0).is_none(),
        "a revoked device"
    );
}

fn keys_of(m: &Membership) -> NodeKeys {
    NodeKeys {
        identity: m.keys().identity.clone(),
        kem: KemSecret::from_bytes(m.keys().kem.expose()).unwrap(),
        member: None,
    }
}

#[test]
fn marks_keep_the_right_nodes_away_and_expire() {
    let me = Identity::generate().public();
    let server = Identity::generate().public();
    let other = Identity::generate().public();
    let mut w = Withdrawals::default();
    let later = Instant::now() + Duration::from_secs(60);
    assert!(w.mark(
        "a",
        Mark {
            server,
            role: Role::Taker,
            until: later
        }
    ));
    assert!(w.keeps_from("a", &server, &me));
    assert!(w.keeps_from("a", &other, &me));
    assert!(!w.keeps_from("a", &me, &me));
    assert_eq!(w.taking_from("a"), Some(server));
    assert!(w.mark(
        "b",
        Mark {
            server: me,
            role: Role::Released,
            until: later
        }
    ));
    assert!(w.keeps_from("b", &me, &me));
    assert!(!w.keeps_from("b", &other, &me));
    assert_eq!(w.taking_from("b"), None);
    assert!(w.mark(
        "c",
        Mark {
            server,
            role: Role::Taker,
            until: Instant::now()
        }
    ));
    assert!(!w.keeps_from("c", &other, &me), "an expired mark");
    w.clear("a");
    assert!(!w.keeps_from("a", &other, &me));
    for n in 0..MAX_MARKS * 2 {
        w.mark(
            &format!("x{n}"),
            Mark {
                server,
                role: Role::Taker,
                until: later,
            },
        );
    }
    assert!(w.marks.len() <= MAX_MARKS, "bounded");
}

proptest! {
    #[test]
    fn request_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..600)) {
        fuzz_withdraw(&bytes);
    }
}
