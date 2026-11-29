use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use baton_core::{GroupId, Timestamp};
use baton_group::{Founding, GroupLog, NodeCert, Op as GroupOp};
use baton_identity::{Identity, Signature};
use baton_keys::{KemSecret, RecoveryRoot};
use baton_lease::NodeClass;
use baton_ticket::{Domain, Grant, Limit, Revocations, Subject, Ticket, Verifier, limit, service};
use ed25519_dalek::SigningKey;
use proptest::prelude::*;

use crate::service::{BlindConfig, BlindService, Instance, TicketPolicy};
use crate::store::MemoryStore;
use crate::wire::{self, Body, CONTEXT, Head, Kind, Op, ProofRequest, Reply, Scope};
use crate::{BlindError, Clock, Random};

const REALM: &str = "sync.example.com";
const T0: i64 = 1_800_000_000_000;
const DAY: i64 = 86_400_000;
const LATER: Timestamp = Timestamp(T0 + 400 * DAY);

struct Device {
    id: Identity,
    kem: KemSecret,
}

impl Device {
    fn new() -> Self {
        Self {
            id: Identity::generate(),
            kem: KemSecret::generate(),
        }
    }
}

struct World {
    owner: Identity,
    laptop: Device,
    phone: Device,
    log: GroupLog,
    tenant: [u8; 32],
    instance: Identity,
    instance_kem: baton_keys::KemPublic,
    _roots: (RecoveryRoot, RecoveryRoot),
}

fn founded(
    name: &str,
    at: Timestamp,
) -> (Identity, Device, GroupLog, (RecoveryRoot, RecoveryRoot)) {
    let owner = Identity::generate();
    let laptop = Device::new();
    let roots = (RecoveryRoot::generate(), RecoveryRoot::generate());
    let log = GroupLog::genesis(
        GroupId::new(name).unwrap(),
        Founding {
            owner: &owner,
            owner_recovery: roots.0.public(),
            group_recovery: roots.1.public(),
            node: &laptop.id,
            node_kem: laptop.kem.public(),
            class: NodeClass::Desktop,
            expires: LATER,
        },
        at,
    )
    .unwrap();
    (owner, laptop, log, roots)
}

fn world() -> World {
    world_with(LATER)
}

fn world_with(instance_expires: Timestamp) -> World {
    let at = Timestamp(T0 - DAY);
    let (owner, laptop, mut log, roots) = founded("family", at);
    let phone = Device::new();
    log.append(
        &laptop.id,
        GroupOp::CertifyNode {
            cert: NodeCert::new(
                &owner,
                &phone.id,
                phone.kem.public(),
                NodeClass::Phone,
                LATER,
            ),
        },
        at,
    )
    .unwrap();
    let instance = Identity::generate();
    let instance_kem = KemSecret::generate().public();
    let proof = NodeCert::node_proof(
        &instance,
        &instance_kem,
        NodeClass::Blind,
        &owner.public(),
        instance_expires,
    );
    let cert = NodeCert::assemble(
        &owner,
        instance.public(),
        instance_kem.clone(),
        NodeClass::Blind,
        instance_expires,
        proof,
    )
    .unwrap();
    log.append(&laptop.id, GroupOp::CertifyNode { cert }, at)
        .unwrap();
    World {
        tenant: log.genesis_hash(),
        owner,
        laptop,
        phone,
        log,
        instance,
        instance_kem,
        _roots: roots,
    }
}

fn raw_log(log: &GroupLog) -> Vec<Vec<u8>> {
    log.entries().iter().map(|e| e.encode()).collect()
}

struct Env {
    svc: Arc<BlindService>,
    store: Arc<MemoryStore>,
    now: Arc<AtomicI64>,
}

fn manual() -> (Arc<AtomicI64>, Clock) {
    let a = Arc::new(AtomicI64::new(T0));
    let b = a.clone();
    (a, Arc::new(move || Timestamp(b.load(Ordering::SeqCst))))
}

fn counter_random() -> Random {
    let n = Arc::new(AtomicU64::new(1));
    Arc::new(move |buf: &mut [u8]| {
        let v = n.fetch_add(1, Ordering::SeqCst).to_be_bytes();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = v[(i + 3) % 8];
        }
    })
}

fn env_for(w: &World, tickets: TicketPolicy, edit: impl FnOnce(&mut BlindConfig)) -> Env {
    let (now, clock) = manual();
    let mut config = BlindConfig::new(REALM);
    edit(&mut config);
    let store = Arc::new(MemoryStore::new());
    let instance = Identity::from_secret_bytes(&w.instance.secret_bytes());
    let svc = BlindService::new(
        store.clone(),
        config,
        Instance::new(instance, w.instance_kem.clone()),
        tickets,
        clock,
        counter_random(),
    )
    .unwrap();
    Env {
        svc: Arc::new(svc),
        store,
        now,
    }
}

fn env(w: &World) -> Env {
    env_for(w, TicketPolicy::Open, |_| {})
}

impl Env {
    fn at(&self) -> Timestamp {
        Timestamp(self.now.load(Ordering::SeqCst))
    }

    fn advance(&self, ms: i64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    fn req(&self, key: &Identity, scope: Scope, body: &Body) -> Vec<u8> {
        let mut nonce = [0u8; 16];
        nonce[..8].copy_from_slice(&rand_u64().to_le_bytes());
        wire::seal(REALM, key, scope, body, self.at(), nonce)
    }

    fn run(&self, key: &Identity, t: [u8; 32], body: Body) -> Result<Reply, BlindError> {
        self.svc.execute(&self.req(key, Scope::Tenant(t), &body))
    }

    fn enroll(&self, w: &World) -> Result<Reply, BlindError> {
        self.run(
            &w.laptop.id,
            w.tenant,
            Body::Enroll {
                log: raw_log(&w.log),
                ticket: None,
            },
        )
    }

    fn put(
        &self,
        w: &World,
        kind: Kind,
        key: u8,
        rev: u64,
        bytes: &[u8],
    ) -> Result<Reply, BlindError> {
        self.run(
            &w.laptop.id,
            w.tenant,
            Body::Put {
                kind,
                key: [key; 32],
                rev,
                ttl_ms: 0,
                bytes: bytes.to_vec(),
            },
        )
    }

    fn get(&self, w: &World, kind: Kind, key: u8) -> Option<Vec<u8>> {
        match self
            .run(
                &w.phone.id,
                w.tenant,
                Body::Get {
                    kind,
                    key: [key; 32],
                },
            )
            .unwrap()
        {
            Reply::Record(r) => r.map(|r| r.bytes),
            r => panic!("unexpected {r:?}"),
        }
    }

    fn usage(&self, w: &World) -> wire::Usage {
        match self.run(&w.laptop.id, w.tenant, Body::Usage).unwrap() {
            Reply::Usage(u) => u,
            r => panic!("unexpected {r:?}"),
        }
    }

    fn sweep_all(&self) {
        for _ in 0..1000 {
            if !self.svc.sweep().unwrap().more {
                return;
            }
        }
        panic!("sweep never finished");
    }
}

fn reader(seed: u8) -> Identity {
    Identity::from_secret_bytes(&[seed; 32])
}

fn box_of(r: &Identity) -> [u8; 32] {
    baton_mailbox::BoxId::of_reader(&r.public()).0
}

fn reserve(r: &Identity, t: [u8; 32]) -> Body {
    let box_id = box_of(r);
    Body::ReserveBox {
        box_id,
        reader: r.public(),
        proof: r.sign(
            wire::RESERVE_CONTEXT,
            &wire::reserve_message(REALM, &t, &box_id),
        ),
    }
}

fn rand_u64() -> u64 {
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let h = blake3::hash(&n.to_le_bytes());
    u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap())
}

#[test]
fn memory_store_conformance() {
    crate::testing::store(&MemoryStore::new());
}

#[test]
fn configurations_out_of_range_are_refused() {
    type Edit = Box<dyn Fn(&mut BlindConfig)>;
    let edits: Vec<Edit> = vec![
        Box::new(|c| c.realm = String::new()),
        Box::new(|c| c.realm = "x".repeat(129)),
        Box::new(|c| c.freshness_ms = 10),
        Box::new(|c| c.max_record = c.max_request),
        Box::new(|c| c.default_quota.max_bytes = 0),
        Box::new(|c| c.max_quota.max_items = 1),
        Box::new(|c| c.cache_percent = 101),
        Box::new(|c| c.draft_ttl_ms = 1),
        Box::new(|c| c.max_slot_ttl_ms = 1),
        Box::new(|c| c.replay_capacity = 0),
    ];
    for edit in edits {
        let mut c = BlindConfig::new(REALM);
        edit(&mut c);
        assert!(c.check().is_err());
    }
    BlindConfig::new(REALM).check().unwrap();
}

#[test]
fn a_member_enrolls_and_round_trips_sealed_records() {
    let w = world();
    let e = env(&w);
    assert!(matches!(e.enroll(&w), Ok(Reply::Usage(_))));
    assert_eq!(e.svc.tenant_count().unwrap(), 1);
    e.put(&w, Kind::Draft, 1, 1, b"sealed-1").unwrap();
    assert_eq!(e.get(&w, Kind::Draft, 1), Some(b"sealed-1".to_vec()));
    e.put(&w, Kind::Draft, 1, 2, b"sealed-2").unwrap();
    assert_eq!(e.get(&w, Kind::Draft, 1), Some(b"sealed-2".to_vec()));
    e.put(&w, Kind::Snapshot, 1, 1, b"snap").unwrap();
    assert_eq!(
        e.get(&w, Kind::Snapshot, 1),
        Some(b"snap".to_vec()),
        "kinds are apart"
    );
    match e
        .run(
            &w.phone.id,
            w.tenant,
            Body::List {
                kind: Kind::Draft,
                after: None,
                limit: 10,
            },
        )
        .unwrap()
    {
        Reply::Listed(l) => {
            assert_eq!(l.len(), 1);
            assert_eq!(
                (l[0].key, l[0].rev, l[0].len, l[0].deleted),
                ([1; 32], 2, 8, false)
            );
        }
        r => panic!("unexpected {r:?}"),
    }
    let u = e.usage(&w);
    assert_eq!(u.items, 2);
    assert_eq!(u.bytes, 8 + 4 + 2 * crate::service::RECORD_OVERHEAD);
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Delete {
            kind: Kind::Draft,
            key: [1; 32],
            rev: 3,
        },
    )
    .unwrap();
    assert_eq!(e.get(&w, Kind::Draft, 1), None);
    match e
        .run(
            &w.phone.id,
            w.tenant,
            Body::List {
                kind: Kind::Draft,
                after: None,
                limit: 10,
            },
        )
        .unwrap()
    {
        Reply::Listed(l) => assert!(l[0].deleted && l[0].rev == 3, "deletions are listed"),
        r => panic!("unexpected {r:?}"),
    }
    assert_eq!(e.enroll(&w), Err(BlindError::Exists));
}

#[test]
fn listing_pages_by_key() {
    let w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    for k in 1..=5 {
        e.put(&w, Kind::Cache, k, 1, b"c").unwrap();
    }
    let page = |after: Option<[u8; 32]>| match e
        .run(
            &w.phone.id,
            w.tenant,
            Body::List {
                kind: Kind::Cache,
                after,
                limit: 2,
            },
        )
        .unwrap()
    {
        Reply::Listed(l) => l.iter().map(|x| x.key[0]).collect::<Vec<_>>(),
        r => panic!("unexpected {r:?}"),
    };
    assert_eq!(page(None), vec![1, 2]);
    assert_eq!(page(Some([2; 32])), vec![3, 4]);
    assert_eq!(page(Some([4; 32])), vec![5]);
}

#[test]
fn stale_revisions_cannot_overwrite_or_resurrect() {
    let w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    e.put(&w, Kind::Draft, 1, 5, b"v5").unwrap();
    assert_eq!(
        e.put(&w, Kind::Draft, 1, 5, b"x"),
        Err(BlindError::Conflict)
    );
    assert_eq!(
        e.put(&w, Kind::Draft, 1, 4, b"x"),
        Err(BlindError::Conflict)
    );
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Delete {
            kind: Kind::Draft,
            key: [1; 32],
            rev: 6,
        },
    )
    .unwrap();
    assert_eq!(
        e.put(&w, Kind::Draft, 1, 5, b"v5"),
        Err(BlindError::Conflict),
        "no resurrection"
    );
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::Delete {
                kind: Kind::Draft,
                key: [1; 32],
                rev: 6
            }
        ),
        Err(BlindError::Conflict)
    );
    e.put(&w, Kind::Draft, 1, 7, b"v7").unwrap();
}

#[test]
fn forged_requests_are_refused_and_change_nothing() {
    let w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    let body = Body::Put {
        kind: Kind::Draft,
        key: [1; 32],
        rev: 1,
        ttl_ms: 0,
        bytes: b"x".to_vec(),
    };
    let bytes = postcard::to_stdvec(&body).unwrap();
    let head = Head {
        op: Op::Put,
        scope: Scope::Tenant(w.tenant),
        key: w.laptop.id.public(),
        at: e.at(),
        nonce: [7; 16],
        body_hash: *blake3::hash(&bytes).as_bytes(),
    };
    let unsigned = wire::seal_parts(REALM, CONTEXT, None, &head, bytes.clone());
    assert_eq!(e.svc.execute(&unsigned), Err(BlindError::BadSignature));
    let wrong_context = wire::seal_parts(
        REALM,
        "rowboat/blind/request/2",
        Some(&w.laptop.id),
        &head,
        bytes.clone(),
    );
    assert_eq!(e.svc.execute(&wrong_context), Err(BlindError::BadSignature));
    let wrong_realm = wire::seal_parts(
        "other.example.com",
        CONTEXT,
        Some(&w.laptop.id),
        &head,
        bytes.clone(),
    );
    assert_eq!(e.svc.execute(&wrong_realm), Err(BlindError::BadSignature));
    let stranger = Identity::generate();
    let by_stranger = wire::seal_parts(REALM, CONTEXT, Some(&stranger), &head, bytes.clone());
    assert_eq!(
        e.svc.execute(&by_stranger),
        Err(BlindError::BadSignature),
        "a key signing for another"
    );
    let mut wrong_op = head.clone();
    wrong_op.op = Op::Delete;
    let r = wire::seal_parts(REALM, CONTEXT, Some(&w.laptop.id), &wrong_op, bytes.clone());
    assert_eq!(e.svc.execute(&r), Err(BlindError::Malformed));
    let mut wrong_hash = head.clone();
    wrong_hash.body_hash = [0; 32];
    let r = wire::seal_parts(
        REALM,
        CONTEXT,
        Some(&w.laptop.id),
        &wrong_hash,
        bytes.clone(),
    );
    assert_eq!(e.svc.execute(&r), Err(BlindError::Malformed));
    let good = wire::seal_parts(REALM, CONTEXT, Some(&w.laptop.id), &head, bytes);
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(e.svc.execute(&trailing), Err(BlindError::Malformed));
    let mut v2 = good.clone();
    v2[0] = 2;
    assert_eq!(e.svc.execute(&v2), Err(BlindError::Version));
    assert_eq!(e.svc.execute(&[]), Err(BlindError::Malformed));
    assert_eq!(
        e.svc.execute(&vec![1; e.svc.config().max_request + 1]),
        Err(BlindError::TooLarge)
    );
    for i in 0..good.len() * 8 {
        let mut flipped = good.clone();
        flipped[i / 8] ^= 1 << (i % 8);
        assert!(e.svc.execute(&flipped).is_err(), "bit {i}");
    }
    for n in 0..good.len() {
        assert!(e.svc.execute(&good[..n]).is_err(), "truncated to {n}");
    }
    assert_eq!(e.get(&w, Kind::Draft, 1), None, "nothing was stored");
    assert!(
        e.svc.execute(&good).is_ok(),
        "the genuine request still works after the attempts"
    );
}

#[test]
fn replayed_stale_and_future_requests_are_refused() {
    let w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    let r = e.req(&w.laptop.id, Scope::Tenant(w.tenant), &Body::Usage);
    e.svc.execute(&r).unwrap();
    assert_eq!(e.svc.execute(&r), Err(BlindError::Replayed));
    let put = e.req(
        &w.laptop.id,
        Scope::Tenant(w.tenant),
        &Body::Put {
            kind: Kind::Cache,
            key: [1; 32],
            rev: 1,
            ttl_ms: 0,
            bytes: vec![1],
        },
    );
    e.svc.execute(&put).unwrap();
    assert!(e.svc.execute(&put).is_err());
    let fresh = e.svc.config().freshness_ms as i64;
    let old = e.req(&w.laptop.id, Scope::Tenant(w.tenant), &Body::Usage);
    e.advance(fresh);
    e.svc.execute(&old).unwrap();
    let old = e.req(&w.laptop.id, Scope::Tenant(w.tenant), &Body::Usage);
    e.advance(fresh + 1);
    assert_eq!(e.svc.execute(&old), Err(BlindError::Stale));
    e.advance(fresh + 1);
    let future = e.req(&w.laptop.id, Scope::Tenant(w.tenant), &Body::Usage);
    e.advance(-(fresh + 1));
    assert_eq!(e.svc.execute(&future), Err(BlindError::Stale));
}

#[test]
fn a_full_replay_cache_refuses_instead_of_forgetting() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Open, |c| {
        c.replay_capacity = 3;
        c.replay_per_scope = 3;
        c.default_quota.requests_per_hour = 18;
        c.max_quota.requests_per_hour = 18;
    });
    e.enroll(&w).unwrap();
    e.run(&w.laptop.id, w.tenant, Body::Usage).unwrap();
    let kept = e.req(&w.laptop.id, Scope::Tenant(w.tenant), &Body::Usage);
    e.svc.execute(&kept).unwrap();
    assert_eq!(
        e.run(&w.laptop.id, w.tenant, Body::Usage),
        Err(BlindError::Busy)
    );
    assert_eq!(e.svc.execute(&kept), Err(BlindError::Replayed));
}

#[test]
fn strangers_foreign_groups_and_blind_nodes_are_not_members() {
    let w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    let stranger = Identity::generate();
    assert_eq!(
        e.run(&stranger, w.tenant, Body::Usage),
        Err(BlindError::NotMember)
    );
    let other = world();
    assert_eq!(
        e.run(&other.laptop.id, w.tenant, Body::Usage),
        Err(BlindError::NotMember),
        "a node of another group"
    );
    assert_eq!(
        e.run(&w.owner, w.tenant, Body::Usage),
        Err(BlindError::NotMember),
        "a member key is not a node"
    );
    assert_eq!(
        e.run(&w.instance, w.tenant, Body::Usage),
        Err(BlindError::NotMember),
        "a blind node acts for nobody"
    );
    assert_eq!(
        e.run(&w.laptop.id, other.tenant, Body::Usage),
        Err(BlindError::UnknownTenant)
    );
}

#[test]
fn enrollment_needs_a_genuine_log_that_certifies_this_instance() {
    let w = world();
    let e = env(&w);
    let other = world();
    assert_eq!(
        e.run(
            &other.laptop.id,
            w.tenant,
            Body::Enroll {
                log: raw_log(&other.log),
                ticket: None
            }
        ),
        Err(BlindError::Log),
        "another group's log under this tenant id"
    );
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::Enroll {
                log: raw_log(&w.log)[..2].to_vec(),
                ticket: None
            }
        ),
        Err(BlindError::Log),
        "a log that does not certify the instance"
    );
    let mut tampered = raw_log(&w.log);
    let last = tampered.len() - 1;
    let n = tampered[last].len();
    tampered[last][n - 1] ^= 1;
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::Enroll {
                log: tampered,
                ticket: None
            }
        ),
        Err(BlindError::Log)
    );
    let mut reordered = raw_log(&w.log);
    reordered.swap(1, 2);
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::Enroll {
                log: reordered,
                ticket: None
            }
        ),
        Err(BlindError::Log)
    );
    assert_eq!(
        e.run(
            &Identity::generate(),
            w.tenant,
            Body::Enroll {
                log: raw_log(&w.log),
                ticket: None
            }
        ),
        Err(BlindError::NotMember),
        "a stranger presenting the group's log"
    );

    let (owner, laptop, mut desk_log, _roots) = founded("desk", Timestamp(T0 - DAY));
    let proof = NodeCert::node_proof(
        &w.instance,
        &w.instance_kem,
        NodeClass::Desktop,
        &owner.public(),
        LATER,
    );
    let cert = NodeCert::assemble(
        &owner,
        w.instance.public(),
        w.instance_kem.clone(),
        NodeClass::Desktop,
        LATER,
        proof,
    )
    .unwrap();
    desk_log
        .append(
            &laptop.id,
            GroupOp::CertifyNode { cert },
            Timestamp(T0 - DAY),
        )
        .unwrap();
    assert_eq!(
        e.run(
            &laptop.id,
            desk_log.genesis_hash(),
            Body::Enroll {
                log: raw_log(&desk_log),
                ticket: None
            }
        ),
        Err(BlindError::Log),
        "the instance certified as anything but a blind node"
    );

    let (owner, laptop, mut future_log, _roots) = founded("future", Timestamp(T0 - DAY));
    let proof = NodeCert::node_proof(
        &w.instance,
        &w.instance_kem,
        NodeClass::Blind,
        &owner.public(),
        LATER,
    );
    let cert = NodeCert::assemble(
        &owner,
        w.instance.public(),
        w.instance_kem.clone(),
        NodeClass::Blind,
        LATER,
        proof,
    )
    .unwrap();
    future_log
        .append(
            &laptop.id,
            GroupOp::CertifyNode { cert },
            Timestamp(T0 + DAY),
        )
        .unwrap();
    assert_eq!(
        e.run(
            &laptop.id,
            future_log.genesis_hash(),
            Body::Enroll {
                log: raw_log(&future_log),
                ticket: None
            }
        ),
        Err(BlindError::Log),
        "entries from the future"
    );
    assert_eq!(e.svc.tenant_count().unwrap(), 0);
}

#[test]
fn a_revoked_node_is_refused_once_the_log_says_so() {
    let mut w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    e.run(&w.phone.id, w.tenant, Body::Usage).unwrap();
    let revoke = w
        .log
        .append(
            &w.laptop.id,
            GroupOp::RevokeNode {
                node: w.phone.id.public(),
            },
            Timestamp(T0),
        )
        .unwrap();
    assert_eq!(
        e.run(
            &w.phone.id,
            w.tenant,
            Body::AppendLog {
                entries: vec![revoke.encode()]
            }
        ),
        Err(BlindError::NotMember),
        "the revoked node cannot even deliver its own revocation"
    );
    assert!(
        e.run(&w.phone.id, w.tenant, Body::Usage).is_ok(),
        "it counts until the log arrives"
    );
    assert_eq!(
        e.run(
            &Identity::generate(),
            w.tenant,
            Body::AppendLog {
                entries: vec![revoke.encode()]
            }
        ),
        Err(BlindError::NotMember),
        "a stranger cannot deliver entries"
    );
    match e
        .run(
            &w.laptop.id,
            w.tenant,
            Body::AppendLog {
                entries: raw_log(&w.log),
            },
        )
        .unwrap()
    {
        Reply::Usage(u) => assert_eq!(u.head_seq, w.log.head_seq()),
        r => panic!("unexpected {r:?}"),
    }
    assert_eq!(
        e.run(&w.phone.id, w.tenant, Body::Usage),
        Err(BlindError::NotMember)
    );
    assert_eq!(
        e.run(
            &w.phone.id,
            w.tenant,
            Body::Get {
                kind: Kind::Draft,
                key: [0; 32]
            }
        ),
        Err(BlindError::NotMember)
    );
}

#[test]
fn a_new_node_delivers_the_entry_that_certifies_it() {
    let mut w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    let tablet = Device::new();
    let entry = w
        .log
        .append(
            &w.laptop.id,
            GroupOp::CertifyNode {
                cert: NodeCert::new(
                    &w.owner,
                    &tablet.id,
                    tablet.kem.public(),
                    NodeClass::Phone,
                    LATER,
                ),
            },
            Timestamp(T0),
        )
        .unwrap();
    assert_eq!(
        e.run(&tablet.id, w.tenant, Body::Usage),
        Err(BlindError::NotMember)
    );
    e.run(
        &tablet.id,
        w.tenant,
        Body::AppendLog {
            entries: vec![entry.encode()],
        },
    )
    .unwrap();
    e.run(&tablet.id, w.tenant, Body::Usage).unwrap();
}

#[test]
fn log_updates_refuse_forks_gaps_and_the_future() {
    let mut w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    let certify = |w: &World, log: &mut GroupLog, at: Timestamp| {
        let d = Device::new();
        log.append(
            &w.laptop.id,
            GroupOp::CertifyNode {
                cert: NodeCert::new(&w.owner, &d.id, d.kem.public(), NodeClass::Phone, LATER),
            },
            at,
        )
        .unwrap()
    };
    let mut fork = w.log.clone();
    let forked = certify(&w, &mut fork, Timestamp(T0));
    let mut log = w.log.clone();
    let genuine = certify(&w, &mut log, Timestamp(T0));
    w.log = log;
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::AppendLog {
            entries: vec![genuine.encode()],
        },
    )
    .unwrap();
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::AppendLog {
                entries: vec![forked.encode()]
            }
        ),
        Err(BlindError::Log),
        "a fork at a known position"
    );
    let mut ahead = w.log.clone();
    let _skipped = certify(&w, &mut ahead, Timestamp(T0));
    let after_gap = certify(&w, &mut ahead, Timestamp(T0));
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::AppendLog {
                entries: vec![after_gap.encode()]
            }
        ),
        Err(BlindError::Log),
        "a gap"
    );
    let mut out_of_order: Vec<Vec<u8>> = ahead.entries()[4..].iter().map(|e| e.encode()).collect();
    out_of_order.reverse();
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::AppendLog {
                entries: out_of_order
            }
        ),
        Err(BlindError::Log),
        "out of order"
    );
    let mut future = w.log.clone();
    let late = certify(&w, &mut future, Timestamp(T0 + DAY));
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::AppendLog {
                entries: vec![late.encode()]
            }
        ),
        Err(BlindError::Log),
        "an entry from the future"
    );
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::AppendLog {
                entries: vec![vec![1, 2, 3]]
            }
        ),
        Err(BlindError::Log),
        "garbage"
    );
    assert_eq!(e.usage(&w).head_seq, 3, "only the genuine entry was kept");
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::AppendLog {
            entries: raw_log(&ahead),
        },
    )
    .unwrap();
    assert_eq!(
        e.usage(&w).head_seq,
        5,
        "known entries are skipped, new ones applied"
    );
}

#[test]
fn revoking_the_instance_deletes_the_tenant_for_good() {
    let mut w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    e.put(&w, Kind::Draft, 1, 1, b"sealed-draft").unwrap();
    e.run(&w.laptop.id, w.tenant, reserve(&reader(9), w.tenant))
        .unwrap();
    let old_log = raw_log(&w.log);
    let revoke = w
        .log
        .append(
            &w.laptop.id,
            GroupOp::RevokeNode {
                node: w.instance.public(),
            },
            Timestamp(T0),
        )
        .unwrap();
    assert_eq!(
        e.run(
            &w.phone.id,
            w.tenant,
            Body::AppendLog {
                entries: vec![revoke.encode()]
            }
        ),
        Err(BlindError::Gone)
    );
    assert_eq!(
        e.run(&w.laptop.id, w.tenant, Body::Usage),
        Err(BlindError::Gone)
    );
    assert!(
        !e.svc.box_admits(&box_of(&reader(9)), &reader(9).public()),
        "its boxes are closed at once"
    );
    assert_eq!(e.svc.tenant_count().unwrap(), 0);
    e.sweep_all();
    assert_eq!(e.svc.released_boxes(10).unwrap(), vec![box_of(&reader(9))]);
    let dump = e.store.dump();
    assert!(
        dump.iter()
            .all(|(k, _)| k[0] == b'G' || k[0] == b'Q' || k[0] == b'N'),
        "only the gone marker, the release and counters stay"
    );
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::Enroll {
                log: old_log,
                ticket: None
            }
        ),
        Err(BlindError::Gone),
        "an older copy of the log cannot bring it back"
    );
    e.svc.forget_released(&[box_of(&reader(9))]).unwrap();
    assert!(e.svc.released_boxes(10).unwrap().is_empty());
}

#[test]
fn removing_the_instances_member_deletes_the_tenant() {
    let mut w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    let member = Identity::generate();
    let root = RecoveryRoot::generate();
    w.log
        .append(
            &w.laptop.id,
            GroupOp::AddMember {
                member: member.public(),
                recovery: root.public(),
                role: baton_group::Role::Owner,
            },
            Timestamp(T0),
        )
        .unwrap();
    let device = Device::new();
    w.log
        .append(
            &w.laptop.id,
            GroupOp::CertifyNode {
                cert: NodeCert::new(
                    &member,
                    &device.id,
                    device.kem.public(),
                    NodeClass::Desktop,
                    LATER,
                ),
            },
            Timestamp(T0),
        )
        .unwrap();
    w.log
        .append(
            &device.id,
            GroupOp::RemoveMember {
                member: w.owner.public(),
            },
            Timestamp(T0),
        )
        .unwrap();
    assert_eq!(
        e.run(
            &device.id,
            w.tenant,
            Body::AppendLog {
                entries: raw_log(&w.log)
            }
        ),
        Err(BlindError::Gone)
    );
}

#[test]
fn an_expired_instance_certificate_suspends_until_renewed() {
    let short = Timestamp(T0 + DAY);
    let w = world_with(short);
    let e = env(&w);
    e.enroll(&w).unwrap();
    e.advance(DAY + 1);
    assert_eq!(
        e.put(&w, Kind::Draft, 1, 1, b"x"),
        Err(BlindError::Suspended)
    );
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::Get {
                kind: Kind::Draft,
                key: [1; 32]
            }
        ),
        Err(BlindError::Suspended)
    );
    assert!(
        e.run(&w.laptop.id, w.tenant, Body::Usage).is_ok(),
        "usage stays readable"
    );
    assert_eq!(e.svc.tenant_count().unwrap(), 1, "suspended, not deleted");

    let mut w = world_with(short);
    let e = env(&w);
    e.enroll(&w).unwrap();
    let renewed = NodeCert::assemble(
        &w.owner,
        w.instance.public(),
        w.instance_kem.clone(),
        NodeClass::Blind,
        LATER,
        NodeCert::node_proof(
            &w.instance,
            &w.instance_kem,
            NodeClass::Blind,
            &w.owner.public(),
            LATER,
        ),
    )
    .unwrap();
    let entry = w
        .log
        .append(
            &w.laptop.id,
            GroupOp::RenewNode { cert: renewed },
            Timestamp(T0),
        )
        .unwrap();
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::AppendLog {
            entries: vec![entry.encode()],
        },
    )
    .unwrap();
    e.advance(DAY + 1);
    e.put(&w, Kind::Draft, 1, 1, b"x").unwrap();
}

fn ticket_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn domain() -> Domain {
    Domain::new("test-edge").unwrap()
}

fn verifier() -> Verifier {
    Verifier::new(&domain(), &ticket_key().verifying_key().to_bytes()).unwrap()
}

fn ticket(subject: Subject, holder: u8, grants: Vec<Grant>, expires_at: i64) -> Vec<u8> {
    baton_ticket::sign_ticket(
        &domain(),
        &ticket_key(),
        &Ticket {
            version: 1,
            id: [holder.wrapping_add(rand_u64() as u8); 16],
            holder: [holder; 16],
            subject,
            plan: "sync".into(),
            grants,
            issued_at: (expires_at.min(T0) - 2 * DAY) as u64,
            not_before: (expires_at.min(T0) - 2 * DAY) as u64,
            expires_at: expires_at as u64,
        },
    )
    .unwrap()
}

fn sync(bytes: u64) -> Vec<Grant> {
    vec![Grant {
        service: service::SYNC,
        limits: vec![Limit {
            code: limit::STORAGE_BYTES,
            value: bytes,
        }],
    }]
}

#[test]
fn tickets_admit_with_their_limits_and_refuse_everything_else() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Required(Box::new(verifier())), |_| {});
    let member = Subject::Member(w.owner.public().to_bytes());
    let enroll = |t: Option<Vec<u8>>| {
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::Enroll {
                log: raw_log(&w.log),
                ticket: t,
            },
        )
    };
    assert_eq!(enroll(None), Err(BlindError::Ticket));
    let forged = baton_ticket::sign_ticket(
        &domain(),
        &SigningKey::from_bytes(&[8; 32]),
        &Ticket {
            version: 1,
            id: [1; 16],
            holder: [1; 16],
            subject: member,
            plan: "sync".into(),
            grants: sync(1 << 20),
            issued_at: (T0 - DAY) as u64,
            not_before: (T0 - DAY) as u64,
            expires_at: (T0 + DAY) as u64,
        },
    )
    .unwrap();
    assert_eq!(
        enroll(Some(forged)),
        Err(BlindError::Ticket),
        "another signer"
    );
    assert_eq!(
        enroll(Some(ticket(
            Subject::Member(Identity::generate().public().to_bytes()),
            1,
            sync(1 << 20),
            T0 + DAY
        ))),
        Err(BlindError::Ticket),
        "another subject"
    );
    assert_eq!(
        enroll(Some(ticket(
            Subject::Node(w.phone.id.public().to_bytes()),
            1,
            sync(1 << 20),
            T0 + DAY
        ))),
        Err(BlindError::Ticket),
        "another node of the group"
    );
    assert_eq!(
        enroll(Some(ticket(
            member,
            1,
            vec![Grant {
                service: service::RELAY,
                limits: vec![]
            }],
            T0 + DAY
        ))),
        Err(BlindError::Ticket),
        "no sync grant"
    );
    assert_eq!(
        enroll(Some(ticket(member, 1, sync(1 << 20), T0 - 1))),
        Err(BlindError::Ticket),
        "expired"
    );
    match enroll(Some(ticket(member, 1, sync(1 << 20), T0 + DAY))).unwrap() {
        Reply::Usage(u) => {
            assert_eq!(u.max_bytes, 1 << 20);
            assert_eq!(u.max_items, e.svc.config().default_quota.max_items);
        }
        r => panic!("unexpected {r:?}"),
    }
    let big = ticket(member, 2, sync(u64::MAX), T0 + DAY);
    match e
        .run(&w.phone.id, w.tenant, Body::Renew { ticket: big })
        .unwrap()
    {
        Reply::Usage(u) => assert_eq!(
            u.max_bytes,
            e.svc.config().max_quota.max_bytes,
            "limits are capped"
        ),
        r => panic!("unexpected {r:?}"),
    }
}

#[test]
fn a_lapsed_ticket_allows_reads_until_the_grace_period_ends() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Required(Box::new(verifier())), |_| {});
    let node = Subject::Node(w.laptop.id.public().to_bytes());
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Enroll {
            log: raw_log(&w.log),
            ticket: Some(ticket(node, 1, sync(1 << 20), T0 + DAY)),
        },
    )
    .unwrap();
    e.put(&w, Kind::Draft, 1, 1, b"d").unwrap();
    e.run(&w.laptop.id, w.tenant, reserve(&reader(3), w.tenant))
        .unwrap();
    assert!(e.svc.box_admits(&box_of(&reader(3)), &reader(3).public()));
    e.advance(DAY);
    assert!(
        !e.svc.box_admits(&box_of(&reader(3)), &reader(3).public()),
        "no new boxes once the ticket ended, noticed or not"
    );
    assert_eq!(e.put(&w, Kind::Draft, 2, 1, b"d"), Err(BlindError::Lapsed));
    assert_eq!(
        e.get(&w, Kind::Draft, 1),
        Some(b"d".to_vec()),
        "reads still work"
    );
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Delete {
            kind: Kind::Draft,
            key: [1; 32],
            rev: 2,
        },
    )
    .expect("deleting stays possible while lapsed");
    assert_eq!(e.get(&w, Kind::Draft, 1), None);
    assert_eq!(e.usage(&w).lapsed_at, Some(Timestamp(T0 + DAY)));
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Renew {
            ticket: ticket(node, 1, sync(1 << 20), T0 + 3 * DAY),
        },
    )
    .unwrap();
    e.put(&w, Kind::Draft, 2, 1, b"d").unwrap();
    e.advance(2 * DAY);
    e.svc.sweep().unwrap();
    assert!(
        e.usage(&w).lapsed_at.is_some(),
        "the sweep notices the lapse"
    );
    e.advance(e.svc.config().grace_ms as i64 - 1);
    e.sweep_all();
    assert!(e.run(&w.laptop.id, w.tenant, Body::Usage).is_ok());
    e.advance(1);
    e.sweep_all();
    assert_eq!(
        e.run(&w.laptop.id, w.tenant, Body::Usage),
        Err(BlindError::UnknownTenant),
        "deleted after the grace period"
    );
    assert_eq!(e.svc.released_boxes(10).unwrap(), vec![box_of(&reader(3))]);
    let fresh = baton_ticket::sign_ticket(
        &domain(),
        &ticket_key(),
        &Ticket {
            version: 1,
            id: [77; 16],
            holder: [1; 16],
            subject: node,
            plan: "sync".into(),
            grants: sync(1 << 20),
            issued_at: e.at().0 as u64,
            not_before: e.at().0 as u64,
            expires_at: (e.at().0 + DAY) as u64,
        },
    )
    .unwrap();
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Enroll {
            log: raw_log(&w.log),
            ticket: Some(fresh),
        },
    )
    .expect("a lapsed group may come back with a new ticket");
}

#[test]
fn a_revoked_ticket_lapses_the_tenant() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Required(Box::new(verifier())), |_| {});
    let node = Subject::Node(w.laptop.id.public().to_bytes());
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Enroll {
            log: raw_log(&w.log),
            ticket: Some(ticket(node, 5, sync(1 << 20), T0 + DAY)),
        },
    )
    .unwrap();
    let snapshot = baton_ticket::sign_revocations(
        &domain(),
        &ticket_key(),
        &Revocations {
            version: 1,
            number: 1,
            issued_at: T0 as u64,
            tickets: vec![],
            holders: vec![([5; 16], (T0 + DAY) as u64)],
        },
    )
    .unwrap();
    e.svc.install_revocations(&snapshot).unwrap();
    assert_eq!(e.svc.revocations_number(), 1);
    assert_eq!(e.put(&w, Kind::Draft, 1, 1, b"d"), Err(BlindError::Lapsed));
}

#[test]
fn one_holder_cannot_enroll_unbounded_groups() {
    let e_world = world();
    let e = env_for(
        &e_world,
        TicketPolicy::Required(Box::new(verifier())),
        |c| c.max_tenants_per_holder = 1,
    );
    let enroll_group = |name: &str| {
        let (owner, laptop, mut log, _r) = founded(name, Timestamp(T0 - DAY));
        let proof = NodeCert::node_proof(
            &e_world.instance,
            &e_world.instance_kem,
            NodeClass::Blind,
            &owner.public(),
            LATER,
        );
        let cert = NodeCert::assemble(
            &owner,
            e_world.instance.public(),
            e_world.instance_kem.clone(),
            NodeClass::Blind,
            LATER,
            proof,
        )
        .unwrap();
        log.append(
            &laptop.id,
            GroupOp::CertifyNode { cert },
            Timestamp(T0 - DAY),
        )
        .unwrap();
        let t = ticket(
            Subject::Node(laptop.id.public().to_bytes()),
            9,
            sync(1 << 20),
            T0 + DAY,
        );
        e.run(
            &laptop.id,
            log.genesis_hash(),
            Body::Enroll {
                log: raw_log(&log),
                ticket: Some(t),
            },
        )
    };
    enroll_group("one").unwrap();
    assert_eq!(enroll_group("two"), Err(BlindError::Quota));
}

#[test]
fn quotas_hold_and_the_cache_makes_room_for_itself_only() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Open, |c| {
        c.default_quota.max_bytes = 10_000;
        c.default_quota.max_items = 20;
        c.max_record = 5000;
        c.cache_percent = 25;
    });
    e.enroll(&w).unwrap();
    assert_eq!(
        e.put(&w, Kind::Draft, 1, 1, &[0; 5001]),
        Err(BlindError::TooLarge)
    );
    e.put(&w, Kind::Draft, 1, 1, &[0; 4000]).unwrap();
    e.put(&w, Kind::Snapshot, 1, 1, &[0; 4000]).unwrap();
    assert_eq!(
        e.put(&w, Kind::Draft, 2, 1, &[0; 2000]),
        Err(BlindError::Quota)
    );
    e.put(&w, Kind::Cache, 1, 1, &[0; 1000]).unwrap();
    e.put(&w, Kind::Cache, 2, 1, &[0; 1000]).unwrap();
    assert_eq!(
        e.get(&w, Kind::Cache, 1),
        None,
        "the oldest cache entry made room"
    );
    assert!(e.get(&w, Kind::Cache, 2).is_some());
    assert!(
        e.get(&w, Kind::Draft, 1).is_some(),
        "drafts are never evicted"
    );
    assert_eq!(
        e.put(&w, Kind::Cache, 3, 1, &[0; 2500]),
        Err(BlindError::Quota),
        "larger than the cache share"
    );
    let u = e.usage(&w);
    assert!(u.bytes <= 10_000 && u.cache_bytes <= 2500, "{u:?}");
    let e = env_for(&w, TicketPolicy::Open, |c| c.default_quota.max_items = 3);
    e.enroll(&w).unwrap();
    for k in 1..=3 {
        e.put(&w, Kind::Draft, k, 1, b"x").unwrap();
    }
    assert_eq!(e.put(&w, Kind::Draft, 4, 1, b"x"), Err(BlindError::Quota));
    assert_eq!(
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::Delete {
                kind: Kind::Draft,
                key: [9; 32],
                rev: 1
            }
        ),
        Err(BlindError::Quota),
        "deleted revisions count too"
    );
    e.put(&w, Kind::Draft, 1, 2, b"replaced").unwrap();
}

#[test]
fn records_expire_and_the_sweep_frees_their_quota() {
    let w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Put {
            kind: Kind::Draft,
            key: [1; 32],
            rev: 1,
            ttl_ms: 60_000,
            bytes: b"short".to_vec(),
        },
    )
    .unwrap();
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Put {
            kind: Kind::Cache,
            key: [2; 32],
            rev: 1,
            ttl_ms: u64::MAX,
            bytes: b"capped".to_vec(),
        },
    )
    .unwrap();
    e.advance(59_999);
    assert!(e.get(&w, Kind::Draft, 1).is_some());
    e.advance(1);
    assert_eq!(
        e.get(&w, Kind::Draft, 1),
        None,
        "expired to the millisecond"
    );
    e.sweep_all();
    assert_eq!(e.usage(&w).items, 1);
    e.advance(e.svc.config().cache_ttl_ms as i64);
    assert_eq!(
        e.get(&w, Kind::Cache, 2),
        None,
        "time-to-lives are capped per kind"
    );
    e.sweep_all();
    let u = e.usage(&w);
    assert_eq!((u.items, u.bytes, u.cache_bytes), (0, 0, 0));
}

#[test]
fn an_idle_tenant_is_deleted() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Open, |c| c.idle_ms = 10 * DAY as u64);
    e.enroll(&w).unwrap();
    e.put(&w, Kind::Snapshot, 1, 1, b"s").unwrap();
    e.advance(10 * DAY - 1);
    e.sweep_all();
    assert_eq!(e.svc.tenant_count().unwrap(), 1);
    e.advance(1);
    e.sweep_all();
    assert_eq!(e.svc.tenant_count().unwrap(), 0);
    assert!(e.store.dump().iter().all(|(k, _)| k[0] == b'N'));
}

#[test]
fn the_hourly_rate_is_enforced() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Open, |c| {
        c.default_quota.requests_per_hour = 3
    });
    e.enroll(&w).unwrap();
    e.run(&w.laptop.id, w.tenant, Body::Usage).unwrap();
    e.run(&w.laptop.id, w.tenant, Body::Usage).unwrap();
    assert_eq!(
        e.run(&w.laptop.id, w.tenant, Body::Usage),
        Err(BlindError::RateLimited)
    );
    e.advance(3_600_000);
    e.run(&w.laptop.id, w.tenant, Body::Usage).unwrap();
}

#[test]
fn the_instance_and_tenant_caps_hold() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Open, |c| c.max_tenants = 0);
    assert_eq!(e.enroll(&w), Err(BlindError::Busy));
    let e = env_for(&w, TicketPolicy::Open, |c| c.max_log_entries = 2);
    assert_eq!(e.enroll(&w), Err(BlindError::Log));
}

#[test]
fn boxes_are_reserved_per_tenant_and_gated() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Open, |c| c.max_boxes = 2);
    e.enroll(&w).unwrap();
    assert!(!e.svc.box_admits(&box_of(&reader(1)), &reader(1).public()));
    e.run(&w.laptop.id, w.tenant, reserve(&reader(1), w.tenant))
        .unwrap();
    e.run(&w.phone.id, w.tenant, reserve(&reader(1), w.tenant))
        .unwrap();
    assert!(e.svc.box_admits(&box_of(&reader(1)), &reader(1).public()));
    e.run(&w.laptop.id, w.tenant, reserve(&reader(2), w.tenant))
        .unwrap();
    assert_eq!(
        e.run(&w.laptop.id, w.tenant, reserve(&reader(3), w.tenant)),
        Err(BlindError::Quota)
    );
    let other = world();
    let o = Env {
        svc: e.svc.clone(),
        store: e.store.clone(),
        now: e.now.clone(),
    };
    let mut other_world = other;
    let proof = NodeCert::node_proof(
        &w.instance,
        &w.instance_kem,
        NodeClass::Blind,
        &other_world.owner.public(),
        LATER,
    );
    let cert = NodeCert::assemble(
        &other_world.owner,
        w.instance.public(),
        w.instance_kem.clone(),
        NodeClass::Blind,
        LATER,
        proof,
    )
    .unwrap();
    other_world
        .log
        .append(
            &other_world.laptop.id,
            GroupOp::CertifyNode { cert },
            Timestamp(T0 - DAY),
        )
        .unwrap();
    o.run(
        &other_world.laptop.id,
        other_world.tenant,
        Body::Enroll {
            log: raw_log(&other_world.log),
            ticket: None,
        },
    )
    .unwrap();
    assert_eq!(
        o.run(
            &other_world.laptop.id,
            other_world.tenant,
            reserve(&reader(1), other_world.tenant)
        ),
        Err(BlindError::Denied),
        "another tenant's box"
    );
    assert_eq!(
        o.run(
            &other_world.laptop.id,
            other_world.tenant,
            Body::ReleaseBox {
                box_id: box_of(&reader(1))
            }
        ),
        Err(BlindError::NotFound)
    );
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::ReleaseBox {
            box_id: box_of(&reader(1)),
        },
    )
    .unwrap();
    assert!(!e.svc.box_admits(&box_of(&reader(1)), &reader(1).public()));
    assert_eq!(e.svc.released_boxes(10).unwrap(), vec![box_of(&reader(1))]);
    assert_eq!(e.usage(&w).boxes, 1);
}

#[test]
fn the_rendezvous_binds_one_joiner_and_keeps_sides_apart() {
    let w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    let (locator, expires_at) = match e
        .run(&w.laptop.id, w.tenant, Body::Open { ttl_ms: 60_000 })
        .unwrap()
    {
        Reply::Opened {
            locator,
            expires_at,
        } => (locator, expires_at),
        r => panic!("unexpected {r:?}"),
    };
    assert_eq!(expires_at, Timestamp(T0 + 60_000));
    let joiner = Identity::generate();
    let squatter = Identity::generate();
    let join = |key: &Identity, body: Body| {
        e.svc
            .execute(&e.req(key, Scope::Rendezvous(locator), &body))
    };
    assert_eq!(
        join(&joiner, Body::Read { locator, after: 0 }),
        Err(BlindError::Denied),
        "not bound yet"
    );
    join(
        &joiner,
        Body::Post {
            locator,
            bytes: b"pake-1".to_vec(),
        },
    )
    .unwrap();
    assert_eq!(
        join(
            &squatter,
            Body::Post {
                locator,
                bytes: b"x".to_vec()
            }
        ),
        Err(BlindError::Denied)
    );
    assert_eq!(
        join(&squatter, Body::Read { locator, after: 0 }),
        Err(BlindError::Denied)
    );
    assert_eq!(join(&joiner, Body::Usage), Err(BlindError::Malformed));
    assert_eq!(
        join(
            &joiner,
            Body::Post {
                locator: [0; 5],
                bytes: vec![]
            }
        ),
        Err(BlindError::Malformed),
        "the locator of another slot"
    );
    assert_eq!(
        e.svc.execute(&e.req(
            &joiner,
            Scope::Rendezvous([0; 5]),
            &Body::Post {
                locator: [0; 5],
                bytes: vec![]
            }
        )),
        Err(BlindError::NotFound)
    );
    match e
        .run(&w.laptop.id, w.tenant, Body::Read { locator, after: 0 })
        .unwrap()
    {
        Reply::Messages(m) => assert_eq!(m[0].bytes, b"pake-1".to_vec()),
        r => panic!("unexpected {r:?}"),
    }
    assert_eq!(
        e.run(&w.phone.id, w.tenant, Body::Read { locator, after: 0 }),
        Err(BlindError::Denied),
        "only the opener"
    );
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Post {
            locator,
            bytes: b"pake-2".to_vec(),
        },
    )
    .unwrap();
    match join(&joiner, Body::Read { locator, after: 0 }).unwrap() {
        Reply::Messages(m) => assert_eq!(m.len(), 1),
        r => panic!("unexpected {r:?}"),
    }
    match join(&joiner, Body::Read { locator, after: 1 }).unwrap() {
        Reply::Messages(m) => assert!(m.is_empty()),
        r => panic!("unexpected {r:?}"),
    }
    assert_eq!(
        join(
            &joiner,
            Body::Post {
                locator,
                bytes: vec![0; 4097]
            }
        ),
        Err(BlindError::TooLarge)
    );
    for _ in 1..8 {
        join(
            &joiner,
            Body::Post {
                locator,
                bytes: vec![1],
            },
        )
        .unwrap();
    }
    assert_eq!(
        join(
            &joiner,
            Body::Post {
                locator,
                bytes: vec![1]
            }
        ),
        Err(BlindError::Quota)
    );
    e.advance(60_000);
    assert_eq!(
        join(&joiner, Body::Read { locator, after: 0 }),
        Err(BlindError::NotFound),
        "expired"
    );
    e.sweep_all();
    assert_eq!(e.usage(&w).slots, 0);
}

#[test]
fn slots_are_capped_and_closed_by_their_opener_only() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Open, |c| c.max_slots_per_tenant = 2);
    e.enroll(&w).unwrap();
    let open = || match e.run(&w.laptop.id, w.tenant, Body::Open { ttl_ms: 0 }) {
        Ok(Reply::Opened {
            locator,
            expires_at,
        }) => {
            assert_eq!(
                expires_at.0 - e.at().0,
                e.svc.config().max_slot_ttl_ms as i64
            );
            Ok(locator)
        }
        Ok(r) => panic!("unexpected {r:?}"),
        Err(err) => Err(err),
    };
    let a = open().unwrap();
    open().unwrap();
    assert_eq!(open(), Err(BlindError::Quota));
    assert_eq!(
        e.run(&w.phone.id, w.tenant, Body::Close { locator: a }),
        Err(BlindError::Denied)
    );
    e.run(&w.laptop.id, w.tenant, Body::Close { locator: a })
        .unwrap();
    open().unwrap();
}

#[test]
fn the_proof_is_always_for_a_blind_node() {
    let w = world();
    let e = env(&w);
    let member = Identity::generate();
    let sig = e
        .svc
        .proof(&ProofRequest {
            member: member.public(),
            expires: LATER,
        })
        .unwrap();
    let cert = NodeCert::assemble(
        &member,
        w.instance.public(),
        w.instance_kem.clone(),
        NodeClass::Blind,
        LATER,
        Signature::from_bytes(&sig),
    );
    assert!(cert.is_ok());
    for class in [NodeClass::Server, NodeClass::Desktop, NodeClass::Phone] {
        assert!(
            NodeCert::assemble(
                &member,
                w.instance.public(),
                w.instance_kem.clone(),
                class,
                LATER,
                Signature::from_bytes(&sig)
            )
            .is_err()
        );
    }
    assert_eq!(
        e.svc.proof(&ProofRequest {
            member: member.public(),
            expires: Timestamp(T0)
        }),
        Err(BlindError::Malformed)
    );
    let info = wire::decode_info(&wire::encode_info(&e.svc.info())).unwrap();
    assert_eq!(info.node, w.instance.public());
    assert!(!info.tickets);
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_dump_of_the_store_reveals_no_plaintext_and_no_key() {
    use baton_identity::{Pake, PakeRole};
    let mut w = world();
    let inbox = baton_core::ResourceId::new("inbox").unwrap();
    let at = Timestamp(T0 - DAY);
    w.log
        .append(
            &w.laptop.id,
            GroupOp::CreateResource {
                resource: inbox.clone(),
            },
            at,
        )
        .unwrap();
    let (epoch, keys) = baton_group::epochs::new_epoch(w.log.state(), &inbox, at).unwrap();
    w.log.append(&w.laptop.id, epoch, at).unwrap();
    let e = env(&w);
    e.enroll(&w).unwrap();
    let secrets: Vec<&[u8]> = vec![
        b"Lunch with Alice on Thursday",
        b"Subject: quarterly invoice 4471",
        b"bob@example.com",
    ];
    for (i, s) in secrets.iter().enumerate() {
        let sealed =
            baton_seal::seal(&keys.data, baton_seal::Context::new("draft", &[i as u8]), s).unwrap();
        let kind = [Kind::Draft, Kind::Snapshot, Kind::Cache][i % 3];
        let record_key = *blake3::keyed_hash(&[1; 32], &[i as u8]).as_bytes();
        e.run(
            &w.laptop.id,
            w.tenant,
            Body::Put {
                kind,
                key: record_key,
                rev: 1,
                ttl_ms: 0,
                bytes: sealed,
            },
        )
        .unwrap();
    }
    let locator = match e
        .run(&w.laptop.id, w.tenant, Body::Open { ttl_ms: 0 })
        .unwrap()
    {
        Reply::Opened { locator, .. } => locator,
        r => panic!("unexpected {r:?}"),
    };
    let password = b"7KQ2X9";
    let code = crate::code::format_code(&locator, password);
    let (_, secret) = crate::code::parse_code(&code).unwrap();
    let opener = Pake::start(
        PakeRole::Initiator,
        &secret,
        b"channel",
        &locator,
        b"opener",
    );
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::Post {
            locator,
            bytes: opener.message().to_vec(),
        },
    )
    .unwrap();
    let joiner_key = Identity::generate();
    let joiner = Pake::start(
        PakeRole::Responder,
        &secret,
        b"channel",
        &locator,
        b"joiner",
    );
    e.svc
        .execute(&e.req(
            &joiner_key,
            Scope::Rendezvous(locator),
            &Body::Post {
                locator,
                bytes: joiner.message().to_vec(),
            },
        ))
        .unwrap();
    let dump = e.store.dump();
    let all: Vec<u8> = dump
        .iter()
        .flat_map(|(k, v)| k.iter().chain(v.iter()).copied())
        .collect();
    assert!(
        contains(&all, &opener.message()),
        "the slot holds the raw PAKE messages"
    );
    for s in &secrets {
        assert!(!contains(&all, s), "plaintext in the store");
    }
    assert!(!contains(&all, password), "the pairing secret in the store");
    for k in [
        &keys.data.expose()[..],
        &keys.secret.as_ref().unwrap().expose()[..],
        &w.owner.secret_bytes()[..],
        &w.laptop.id.secret_bytes()[..],
        &w.phone.id.secret_bytes()[..],
        &w.laptop.kem.expose()[..],
        &w.phone.kem.expose()[..],
        &w._roots.0.expose()[..],
        &w._roots.1.expose()[..],
        &joiner_key.secret_bytes()[..],
    ] {
        assert!(!contains(&all, k), "a secret key in the store");
    }
}

#[test]
fn a_store_failure_reports_unavailable_and_applies_nothing() {
    struct Failing;
    impl crate::store::BlindStore for Failing {
        fn read(
            &self,
            _: &mut dyn FnMut(&dyn crate::store::ReadTxn) -> Result<(), crate::StoreError>,
        ) -> Result<(), crate::StoreError> {
            Err(crate::StoreError::backend("down"))
        }
        fn write(
            &self,
            _: &mut dyn FnMut(&mut dyn crate::store::WriteTxn) -> Result<(), crate::StoreError>,
        ) -> Result<(), crate::StoreError> {
            Err(crate::StoreError::backend("down"))
        }
    }
    let w = world();
    let (_, clock) = manual();
    let svc = BlindService::new(
        Arc::new(Failing),
        BlindConfig::new(REALM),
        Instance::new(
            Identity::from_secret_bytes(&w.instance.secret_bytes()),
            w.instance_kem.clone(),
        ),
        TicketPolicy::Open,
        clock,
        counter_random(),
    )
    .unwrap();
    let r = wire::seal(
        REALM,
        &w.laptop.id,
        Scope::Tenant(w.tenant),
        &Body::Enroll {
            log: raw_log(&w.log),
            ticket: None,
        },
        Timestamp(T0),
        [1; 16],
    );
    assert_eq!(svc.execute(&r), Err(BlindError::Unavailable));
    assert!(!svc.box_admits(&box_of(&reader(0)), &reader(0).public()));
}

#[test]
fn replies_and_info_decode_strictly() {
    let r = Ok(Reply::Done);
    let raw = wire::encode_reply(&r);
    assert_eq!(wire::decode_reply(&raw, 100).unwrap(), r);
    assert_eq!(wire::decode_reply(&raw, 1), Err(BlindError::TooLarge));
    let mut t = raw.clone();
    t.push(0);
    assert_eq!(wire::decode_reply(&t, 100), Err(BlindError::Malformed));
    let mut v = raw;
    v[0] = 9;
    assert_eq!(wire::decode_reply(&v, 100), Err(BlindError::Version));
    let p = ProofRequest {
        member: Identity::generate().public(),
        expires: LATER,
    };
    assert_eq!(
        wire::decode_proof_request(&wire::encode_proof_request(&p)).unwrap(),
        p
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn arbitrary_bytes_never_panic_the_service(raw in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let w = WORLD.with(|w| w.clone());
        let _ = w.svc.execute(&raw);
        let _ = wire::decode_reply(&raw, 4096);
        let _ = wire::decode_info(&raw);
        let _ = wire::decode_proof_request(&raw);
    }
}

thread_local! {
    static WORLD: Arc<Env> = {
        let w = world();
        let e = env(&w);
        e.enroll(&w).unwrap();
        Arc::new(e)
    };
}

mod review;
