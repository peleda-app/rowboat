use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use baton_core::{GroupId, Timestamp};
use baton_drop::admission::{AdmissionConfig, BoxGate};
use baton_drop::{DropConfig, DropService, DropStore, MemoryDropStore};
use baton_group::{Founding, GroupLog, NodeCert, Op as GroupOp};
use baton_identity::{Identity, PublicKey};
use baton_keys::{KemSecret, RecoveryRoot};
use baton_lease::NodeClass;
use baton_mailbox::{BoxId, BoxKey, Mailbox, MailboxError};
use baton_mailbox_memory::MemoryMailbox;
use baton_seal::Key;
use bytes::Bytes;
use rowboat_blind::wire::{self, Body, Kind, Scope};
use rowboat_blind::{BlindConfig, BlindError, BlindService, Instance, MemoryStore, TicketPolicy};

use crate::drafts::{DraftMirror, Saved};
use crate::enroll::{CaughtUp, catch_up, certificate};
use crate::outbox::{Collected, Handler, Outbox, Ran, Replies, Settle, reply_seed};
use crate::pairing::{CodeInvite, CodeJoin, CodeParams, InviteStep};
use crate::snapshots::{Snapshots, Written};
use crate::{BlindClient, ClientError, Clock, InProcess, Random, Sealer, Transport};

mod blobs;
mod outbox;
mod pairing;
mod snapshots;

const REALM: &str = "sync.example.com";
const T0: i64 = 1_800_000_000_000;
const DAY: i64 = 86_400_000;
const LATER: Timestamp = Timestamp(T0 + 400 * DAY);
const SECRET: &[u8] = b"Draft: lunch with Carol at the harbour on Friday";

static STREAMS: AtomicU64 = AtomicU64::new(0);

fn counter_random(seed: u64) -> Random {
    let stream = STREAMS.fetch_add(1, Ordering::SeqCst);
    let n = Arc::new(AtomicU64::new(seed ^ (stream << 32)));
    Arc::new(move |buf: &mut [u8]| {
        let i = n.fetch_add(1, Ordering::SeqCst);
        let mut x = blake3::Hasher::new();
        x.update(&i.to_le_bytes());
        x.finalize_xof().fill(buf);
    })
}

pub(crate) enum Fault {
    Pass,
    Refuse(BlindError),
    LoseReply,
}

type Rule = Box<dyn FnMut(&Body) -> Fault + Send>;

pub(crate) struct Faulty {
    inner: InProcess,
    rule: Mutex<Option<Rule>>,
    pub yields: std::sync::atomic::AtomicBool,
}

impl Faulty {
    pub fn set(&self, rule: impl FnMut(&Body) -> Fault + Send + 'static) {
        *self.rule.lock().unwrap() = Some(Box::new(rule));
    }

    pub fn clear(&self) {
        *self.rule.lock().unwrap() = None;
    }
}

#[async_trait]
impl Transport for Faulty {
    async fn info(&self) -> Result<Vec<u8>, crate::TransportError> {
        self.inner.info().await
    }

    async fn request(&self, raw: Vec<u8>) -> Result<Vec<u8>, crate::TransportError> {
        if self.yields.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        let fault = match wire::open(&raw, REALM, Timestamp(0), i64::MAX, usize::MAX) {
            Ok(o) => self
                .rule
                .lock()
                .unwrap()
                .as_mut()
                .map_or(Fault::Pass, |r| r(&o.body)),
            Err(_) => Fault::Pass,
        };
        match fault {
            Fault::Pass => self.inner.request(raw).await,
            Fault::Refuse(e) => Ok(wire::encode_reply(&Err(e))),
            Fault::LoseReply => {
                let _ = self.inner.request(raw).await;
                Err(crate::TransportError::Unreachable)
            }
        }
    }

    async fn proof(&self, request: Vec<u8>) -> Result<Vec<u8>, crate::TransportError> {
        self.inner.proof(request).await
    }
}

struct Gate(Arc<BlindService>);

impl BoxGate for Gate {
    fn admits(&self, id: &BoxId, reader: &PublicKey, _: Timestamp) -> bool {
        self.0.box_admits(id.as_bytes(), reader)
    }
}

pub(crate) struct World {
    pub now: Arc<AtomicI64>,
    pub clock: Clock,
    pub store: Arc<MemoryStore>,
    pub service: Arc<BlindService>,
    pub drop: Arc<DropService>,
    pub drop_store: Arc<MemoryDropStore>,
    pub owner: Identity,
    pub laptop: Identity,
    pub phone: Identity,
    pub tablet: Identity,
    pub log: GroupLog,
    pub tenant: [u8; 32],
    pub transport: Arc<dyn Transport>,
    pub faulty: Arc<Faulty>,
    _roots: (RecoveryRoot, RecoveryRoot),
}

impl World {
    pub fn advance(&self, ms: i64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    pub async fn client(&self, node: &Identity) -> Arc<BlindClient> {
        Arc::new(
            BlindClient::connect(
                self.transport.clone(),
                REALM,
                Some(&self.service.instance_key()),
                Identity::from_secret_bytes(&node.secret_bytes()),
                self.tenant,
                self.clock.clone(),
                counter_random(u64::from(node.public().to_bytes()[0]) << 40),
            )
            .await
            .unwrap(),
        )
    }

    pub async fn mailbox(&self) -> Arc<dyn Mailbox> {
        Arc::new(
            MemoryMailbox::over(self.drop.clone(), self.clock.clone())
                .await
                .unwrap(),
        )
    }
}

pub(crate) async fn world_with(max_record: usize) -> World {
    let now = Arc::new(AtomicI64::new(T0));
    let n = now.clone();
    let clock: Clock = Arc::new(move || Timestamp(n.load(Ordering::SeqCst)));
    let store = Arc::new(MemoryStore::new());
    let mut config = BlindConfig::new(REALM);
    config.max_record = max_record;
    let instance = Instance::new(Identity::generate(), KemSecret::generate().public());
    let service = Arc::new(
        BlindService::new(
            store.clone(),
            config,
            instance,
            TicketPolicy::Open,
            clock.clone(),
            counter_random(1 << 60),
        )
        .unwrap(),
    );
    let drop_store = Arc::new(MemoryDropStore::new());
    let drop = Arc::new(
        DropService::new(
            drop_store.clone(),
            DropConfig::new(
                REALM,
                AdmissionConfig::closed().with_gate(Arc::new(Gate(service.clone()))),
            ),
            clock.clone(),
        )
        .unwrap(),
    );
    let faulty = Arc::new(Faulty {
        inner: InProcess(service.clone()),
        rule: Mutex::new(None),
        yields: std::sync::atomic::AtomicBool::new(false),
    });
    let transport: Arc<dyn Transport> = faulty.clone();
    let owner = Identity::generate();
    let laptop = Identity::generate();
    let phone = Identity::generate();
    let tablet = Identity::generate();
    let roots = (RecoveryRoot::generate(), RecoveryRoot::generate());
    let at = Timestamp(T0 - DAY);
    let mut log = GroupLog::genesis(
        GroupId::new("family").unwrap(),
        Founding {
            owner: &owner,
            owner_recovery: roots.0.public(),
            group_recovery: roots.1.public(),
            node: &laptop,
            node_kem: KemSecret::generate().public(),
            class: NodeClass::Desktop,
            expires: LATER,
        },
        at,
    )
    .unwrap();
    for (node, class) in [(&phone, NodeClass::Phone), (&tablet, NodeClass::Phone)] {
        log.append(
            &laptop,
            GroupOp::CertifyNode {
                cert: NodeCert::new(&owner, node, KemSecret::generate().public(), class, LATER),
            },
            at,
        )
        .unwrap();
    }
    let info = wire::decode_info(&transport.info().await.unwrap()).unwrap();
    let cert = certificate(&*transport, &info, &owner, LATER)
        .await
        .unwrap();
    log.append(&laptop, GroupOp::CertifyNode { cert }, at)
        .unwrap();
    let w = World {
        now,
        clock,
        store,
        service,
        drop,
        drop_store,
        tenant: log.genesis_hash(),
        owner,
        laptop,
        phone,
        tablet,
        log,
        transport,
        faulty,
        _roots: roots,
    };
    let c = w.client(&w.laptop).await;
    assert!(matches!(
        catch_up(&c, &w.log, None).await.unwrap(),
        CaughtUp::Enrolled(_)
    ));
    w
}

pub(crate) async fn world() -> World {
    world_with(1024 * 1024).await
}

pub(crate) fn account_key() -> Sealer {
    Sealer::new(2, Key::from_bytes([7; 32]))
}

fn plaintext_absent(w: &World, needle: &[u8]) {
    for (k, v) in w.store.dump() {
        assert!(
            !k.windows(needle.len()).any(|x| x == needle)
                && !v.windows(needle.len()).any(|x| x == needle),
            "the store holds plaintext"
        );
    }
}

#[tokio::test]
async fn enrollment_catches_up_and_refuses_forks_and_strangers() {
    let mut w = world().await;
    let c = w.client(&w.phone).await;
    assert_eq!(
        catch_up(&c, &w.log, None).await.unwrap(),
        CaughtUp::Appended {
            sent: 0,
            usage: c.usage().await.unwrap()
        }
    );
    let extra = Identity::generate();
    w.log
        .append(
            &w.laptop,
            GroupOp::CertifyNode {
                cert: NodeCert::new(
                    &w.owner,
                    &extra,
                    KemSecret::generate().public(),
                    NodeClass::Desktop,
                    LATER,
                ),
            },
            Timestamp(T0),
        )
        .unwrap();
    match catch_up(&c, &w.log, None).await.unwrap() {
        CaughtUp::Appended { sent, usage } => {
            assert_eq!(sent, 1);
            assert_eq!(usage.head_seq, w.log.head_seq());
            assert_eq!(usage.head_hash, w.log.head_hash());
        }
        other => panic!("{other:?}"),
    }
    let older = GroupLog::verify(w.log.entries()[..w.log.entries().len() - 1].to_vec()).unwrap();
    assert!(matches!(
        catch_up(&c, &older, None).await.unwrap(),
        CaughtUp::Behind(_)
    ));

    let mut fork = GroupLog::verify(w.log.entries()[..w.log.entries().len() - 1].to_vec()).unwrap();
    let other = Identity::generate();
    fork.append(
        &w.laptop,
        GroupOp::CertifyNode {
            cert: NodeCert::new(
                &w.owner,
                &other,
                KemSecret::generate().public(),
                NodeClass::Desktop,
                LATER,
            ),
        },
        Timestamp(T0),
    )
    .unwrap();
    assert_eq!(fork.head_seq(), w.log.head_seq());
    assert_eq!(
        catch_up(&c, &fork, None).await,
        Err(ClientError::Refused(BlindError::Log)),
        "a fork at the instance's head is refused"
    );

    let stranger = Identity::generate();
    let s = w.client(&stranger).await;
    assert_eq!(
        s.usage().await,
        Err(ClientError::Refused(BlindError::NotMember))
    );
}

#[tokio::test]
async fn a_client_refuses_another_instance_or_realm() {
    let w = world().await;
    let wrong = Identity::generate().public();
    let r = BlindClient::connect(
        w.transport.clone(),
        REALM,
        Some(&wrong),
        Identity::generate(),
        w.tenant,
        w.clock.clone(),
        counter_random(9),
    )
    .await;
    assert_eq!(r.unwrap_err(), ClientError::WrongInstance);
    let r = BlindClient::connect(
        w.transport.clone(),
        "other.example.com",
        None,
        Identity::generate(),
        w.tenant,
        w.clock.clone(),
        counter_random(9),
    )
    .await;
    assert_eq!(r.unwrap_err(), ClientError::WrongInstance);
}

#[tokio::test]
async fn a_draft_typed_while_the_owner_is_away_waits_for_it() {
    let w = world().await;
    let phone = DraftMirror::new(w.client(&w.phone).await, account_key(), b"acct-1");
    assert_eq!(
        phone.save("01J0000000000000000000DRFT", 10, SECRET).await,
        Ok(Saved::Stored)
    );
    assert_eq!(
        phone
            .save("01J0000000000000000000DRFT", 12, b"newer text")
            .await,
        Ok(Saved::Stored)
    );
    w.advance(3 * DAY);
    let laptop = DraftMirror::new(w.client(&w.laptop).await, account_key(), b"acct-1");
    let restored = laptop.restore().await.unwrap().drafts;
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].revision, 12);
    assert_eq!(restored[0].payload, b"newer text");
    assert_eq!(
        laptop.save("01J0000000000000000000DRFT", 11, SECRET).await,
        Ok(Saved::Superseded),
        "an older revision never overwrites a newer one"
    );
    assert_eq!(
        laptop.remove("01J0000000000000000000DRFT", 13).await,
        Ok(Saved::Stored)
    );
    assert_eq!(
        phone.save("01J0000000000000000000DRFT", 12, SECRET).await,
        Ok(Saved::Superseded),
        "a deleted draft does not come back"
    );
    let got = phone
        .get("01J0000000000000000000DRFT")
        .await
        .unwrap()
        .unwrap();
    assert!(got.deleted && got.payload.is_empty() && got.revision == 13);
    assert_eq!(
        laptop
            .remove_with("01J0000000000000000000DRFT", 14, b"who deleted it")
            .await,
        Ok(Saved::Stored)
    );
    let got = phone
        .get("01J0000000000000000000DRFT")
        .await
        .unwrap()
        .unwrap();
    assert!(got.deleted && got.payload == b"who deleted it" && got.revision == 14);
    assert_eq!(
        laptop
            .remove_with(
                "01J0000000000000000000DRFT",
                15,
                &[0; crate::drafts::MAX_TOMBSTONE_PAYLOAD + 1]
            )
            .await,
        Err(ClientError::TooLarge),
        "a tombstone never carries a draft"
    );
    let other = DraftMirror::new(w.client(&w.laptop).await, account_key(), b"acct-2");
    assert!(
        other.restore().await.unwrap().drafts.is_empty(),
        "scopes stay apart"
    );
    plaintext_absent(&w, b"newer text");
    plaintext_absent(&w, b"01J0000000000000000000DRFT");
}

#[tokio::test]
async fn drafts_the_instance_moved_or_forged_do_not_open() {
    let w = world().await;
    let c = w.client(&w.phone).await;
    let m = DraftMirror::new(c.clone(), account_key(), b"acct-1");
    m.save("01J0000000000000000000AAAA", 5, SECRET)
        .await
        .unwrap();
    m.save("01J0000000000000000000BBBB", 5, b"other")
        .await
        .unwrap();
    let a = m.key("01J0000000000000000000AAAA");
    let b = m.key("01J0000000000000000000BBBB");
    let bytes_a = c.get(Kind::Draft, a).await.unwrap().unwrap().bytes;
    c.put(Kind::Draft, b, 6, 0, bytes_a.clone()).await.unwrap();
    assert_eq!(
        m.get("01J0000000000000000000BBBB").await.unwrap(),
        None,
        "a record moved to another key does not open"
    );
    c.put(Kind::Draft, a, 9, 0, bytes_a).await.unwrap();
    assert_eq!(
        m.get("01J0000000000000000000AAAA").await.unwrap(),
        None,
        "a record relabelled with another revision does not open"
    );
    let forged = Sealer::new(2, Key::from_bytes([9; 32]));
    let f = DraftMirror::new(c.clone(), forged, b"acct-1");
    f.save("01J0000000000000000000CCCC", 5, b"forged")
        .await
        .unwrap();
    let restored = m.restore().await.unwrap().drafts;
    assert!(restored.is_empty(), "nothing above opens: {restored:?}");
    let big = vec![0u8; m.max_payload() + 1];
    assert_eq!(
        m.save("01J0000000000000000000DDDD", 1, &big).await,
        Err(ClientError::TooLarge)
    );
}

#[tokio::test]
async fn drafts_sealed_at_an_older_epoch_still_restore() {
    let w = world().await;
    let c = w.client(&w.phone).await;
    let old = Sealer::new(1, Key::from_bytes([1; 32]));
    DraftMirror::new(c.clone(), old, b"acct-1")
        .save("01J0000000000000000000OLD0", 3, b"old epoch")
        .await
        .unwrap();
    let both = account_key().with_older(1, Key::from_bytes([1; 32]));
    let restored = DraftMirror::new(c.clone(), both, b"acct-1")
        .restore()
        .await
        .unwrap()
        .drafts;
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].payload, b"old epoch");
    assert!(
        DraftMirror::new(c, account_key(), b"acct-1")
            .restore()
            .await
            .unwrap()
            .drafts
            .is_empty(),
        "without the old key it does not open"
    );
}

#[tokio::test]
async fn records_of_an_older_epoch_stay_readable_after_a_rotation() {
    let w = world_with(4096).await;
    let c = w.client(&w.laptop).await;
    let old = account_key();
    DraftMirror::new(c.clone(), old.clone(), b"acct-1")
        .save("01J0000000000000000000ROT0", 4, b"before")
        .await
        .unwrap();
    Snapshots::new(c.clone(), old, b"acct-1")
        .write(9, b"journal at 9")
        .await
        .unwrap();
    let rotated = Sealer::new(3, Key::from_bytes([11; 32])).with_older(2, Key::from_bytes([7; 32]));
    let drafts = DraftMirror::new(c.clone(), rotated.clone(), b"acct-1");
    assert_eq!(
        drafts
            .get("01J0000000000000000000ROT0")
            .await
            .unwrap()
            .unwrap()
            .payload,
        b"before"
    );
    drafts
        .save("01J0000000000000000000ROT0", 5, b"after")
        .await
        .unwrap();
    let got = drafts
        .get("01J0000000000000000000ROT0")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (got.revision, got.payload.as_slice()),
        (5, b"after".as_slice())
    );
    let restored = drafts.restore().await.unwrap().drafts;
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].revision, 5);
    let snaps = Snapshots::new(c.clone(), rotated, b"acct-1");
    assert_eq!(
        snaps.read(9).await.unwrap(),
        Some((9, b"journal at 9".to_vec()))
    );
    assert_eq!(snaps.write(8, b"older").await, Ok(Written::Superseded));
    assert_eq!(snaps.write(12, b"journal at 12").await, Ok(Written::Stored));
    assert_eq!(
        snaps.read(12).await.unwrap(),
        Some((12, b"journal at 12".to_vec()))
    );
}

#[tokio::test]
async fn a_restore_reads_only_its_own_scope() {
    let w = world().await;
    let c = w.client(&w.laptop).await;
    let other = DraftMirror::new(c.clone(), account_key(), b"acct-2");
    for i in 0..30 {
        other
            .save(&format!("01J00000000000000000000X{i:02}"), 1, b"x")
            .await
            .unwrap();
    }
    let mine = DraftMirror::new(c.clone(), account_key(), b"acct-1");
    mine.save("01J0000000000000000000MINE", 1, b"mine")
        .await
        .unwrap();
    let before = c.usage().await.unwrap();
    let restored = mine.restore().await.unwrap();
    assert_eq!((restored.drafts.len(), restored.truncated), (1, false));
    let capped = other.restore_at_most(29).await.unwrap();
    assert_eq!(
        (capped.drafts.len(), capped.truncated),
        (29, true),
        "a restore that stops early says so"
    );
    let all = other.restore_at_most(30).await.unwrap();
    assert_eq!((all.drafts.len(), all.truncated), (30, false));
    let listed = c.list_all(Kind::Draft, 1000).await.unwrap();
    assert_eq!(listed.len(), 31);
    assert_eq!(before.items, 31);
}

#[tokio::test]
async fn a_new_device_catches_up_from_a_chunked_snapshot() {
    let w = world_with(4096).await;
    let laptop = Snapshots::new(w.client(&w.laptop).await, account_key(), b"acct-1");
    let size = laptop.chunk_size();
    let journal: Vec<u8> = (0..size * 5 / 2).map(|i| (i % 251) as u8).collect();
    assert_eq!(laptop.write(40, &journal).await, Ok(Written::Stored));
    let old_chunks = laptop.chunk_keys().await.unwrap();
    assert_eq!(old_chunks.len(), 3);
    w.advance(20 * DAY);
    let tablet = Snapshots::new(w.client(&w.tablet).await, account_key(), b"acct-1");
    assert_eq!(tablet.read(30).await.unwrap(), Some((40, journal.clone())));
    assert_eq!(tablet.read(41).await, Err(ClientError::Stale));
    assert_eq!(
        laptop.write(39, b"older").await,
        Ok(Written::Superseded),
        "an older snapshot never replaces a newer one"
    );
    let newer = b"journal at 50".to_vec();
    assert_eq!(laptop.write(50, &newer).await, Ok(Written::Stored));
    assert_eq!(tablet.read(0).await.unwrap(), Some((50, newer)));
    let c = w.client(&w.laptop).await;
    for old in old_chunks {
        assert_eq!(
            c.get(Kind::Snapshot, old).await.unwrap(),
            None,
            "the previous chunks are deleted"
        );
    }
    w.advance(31 * DAY);
    w.service.sweep().unwrap();
    assert_eq!(tablet.read(0).await, Ok(None), "snapshots expire");
    assert_eq!(tablet.read(1).await, Err(ClientError::Stale));
}

#[tokio::test]
async fn a_snapshot_with_a_missing_or_tampered_chunk_is_refused() {
    let w = world_with(4096).await;
    let c = w.client(&w.laptop).await;
    let s = Snapshots::new(c.clone(), account_key(), b"acct-1");
    let journal = vec![5u8; s.chunk_size() * 2];
    s.write(7, &journal).await.unwrap();
    let keys = s.chunk_keys().await.unwrap();
    let chunk = |i: u32| keys[i as usize];
    let first = c
        .get(Kind::Snapshot, chunk(0))
        .await
        .unwrap()
        .unwrap()
        .bytes;
    c.put(Kind::Snapshot, chunk(1), 8, 0, first).await.unwrap();
    assert_eq!(s.read(0).await, Err(ClientError::Sealed), "swapped chunk");
    c.delete(Kind::Snapshot, chunk(1), 9).await.unwrap();
    assert_eq!(s.read(0).await, Err(ClientError::Stale), "missing chunk");
    let other = Snapshots::new(c, account_key(), b"acct-2");
    assert_eq!(other.read(0).await, Ok(None));
    plaintext_absent(&w, &journal[..64]);
}

#[tokio::test]
async fn a_revoked_instance_holds_nothing_for_the_group() {
    let mut w = world().await;
    let c = w.client(&w.laptop).await;
    let m = DraftMirror::new(c.clone(), account_key(), b"acct-1");
    m.save("01J0000000000000000000DRFT", 1, SECRET)
        .await
        .unwrap();
    w.log
        .append(
            &w.laptop,
            GroupOp::RevokeNode {
                node: w.service.instance_key(),
            },
            Timestamp(T0),
        )
        .unwrap();
    assert_eq!(
        catch_up(&c, &w.log, None).await,
        Err(ClientError::Refused(BlindError::Gone))
    );
    assert_eq!(
        m.restore().await,
        Err(ClientError::Refused(BlindError::Gone))
    );
}

#[test]
fn sealed_values_are_bound_to_purpose_object_and_epoch() {
    let s = account_key();
    let sealed = s.seal("p", b"o", SECRET);
    assert_eq!(&*s.open("p", b"o", &sealed).unwrap(), SECRET);
    assert_eq!(s.open("q", b"o", &sealed), Err(ClientError::Sealed));
    assert_eq!(s.open("p", b"x", &sealed), Err(ClientError::Sealed));
    let mut epoch = sealed.clone();
    epoch[8] ^= 1;
    assert_eq!(s.open("p", b"o", &epoch), Err(ClientError::Sealed));
    for i in 0..sealed.len() {
        let mut b = sealed.clone();
        b[i] ^= 0x40;
        assert!(s.open("p", b"o", &b).is_err(), "bit {i}");
    }
    for n in 0..sealed.len() {
        assert!(s.open("p", b"o", &sealed[..n]).is_err());
    }
    assert_ne!(s.key("a", b"x"), s.key("b", b"x"));
    assert_ne!(
        s.key("a", b"x"),
        Sealer::new(3, Key::from_bytes([8; 32])).key("a", b"x")
    );
}

proptest::proptest! {
    #[test]
    fn opening_any_bytes_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..200)) {
        let _ = account_key().open("p", b"o", &bytes);
        crate::pairing::fuzz_message(&bytes);
    }
}

pub(crate) struct Ledger {
    pub lead: Mutex<Option<PublicKey>>,
    pub records: Mutex<BTreeMap<String, Vec<u8>>>,
    pub sent: AtomicU32,
}

impl Ledger {
    pub fn new(lead: &Identity) -> Arc<Self> {
        Arc::new(Self {
            lead: Mutex::new(Some(lead.public())),
            records: Mutex::new(BTreeMap::new()),
            sent: AtomicU32::new(0),
        })
    }

    pub fn run(&self, queue: &str, command: &[u8]) -> Vec<u8> {
        let mut r = self.records.lock().unwrap();
        if let Some(have) = r.get(queue) {
            return have.clone();
        }
        self.sent.fetch_add(1, Ordering::SeqCst);
        let mut answer = b"applied:".to_vec();
        answer.extend_from_slice(command);
        r.insert(queue.to_owned(), answer.clone());
        answer
    }
}

pub(crate) struct Owner {
    pub node: PublicKey,
    pub ledger: Arc<Ledger>,
    pub ignore_lease: bool,
}

#[async_trait]
impl Handler for Owner {
    async fn run(&self, queue: &str, command: &[u8]) -> Ran {
        if !self.ignore_lease && *self.ledger.lead.lock().unwrap() != Some(self.node) {
            return Ran::Later;
        }
        Ran::Answered(self.ledger.run(queue, command))
    }
}

#[derive(Default)]
pub(crate) struct Issuer {
    pub got: Mutex<Vec<(String, Vec<u8>)>>,
    pub refuse: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl Settle for Issuer {
    async fn settle(&self, scope: &[u8], queue: &str, reply: &[u8]) -> bool {
        if self.refuse.load(Ordering::SeqCst) {
            return false;
        }
        assert_eq!(scope, b"acct-1");
        self.got
            .lock()
            .unwrap()
            .push((queue.to_owned(), reply.to_vec()));
        true
    }
}

pub(crate) async fn replies_of(w: &World, node: &Identity, seed: u8) -> Arc<Replies> {
    Arc::new(Replies::new(
        w.client(node).await,
        w.mailbox().await,
        &reply_seed(&[seed; 32]),
    ))
}

pub(crate) async fn outbox_with(
    w: &World,
    node: &Identity,
    sealer: Sealer,
    scope: &[u8],
    replies: Arc<Replies>,
) -> Outbox {
    Outbox::new(
        w.client(node).await,
        w.mailbox().await,
        sealer,
        scope,
        replies,
    )
}

pub(crate) async fn outbox_of(w: &World, node: &Identity, seed: u8) -> Outbox {
    let replies = replies_of(w, node, seed).await;
    outbox_with(w, node, account_key(), b"acct-1", replies).await
}

pub(crate) async fn collect(outbox: &Outbox, settle: &dyn Settle) -> Collected {
    let key = account_key();
    outbox
        .replies()
        .collect(&[(b"acct-1".as_slice(), &key)], settle)
        .await
        .unwrap()
}

#[allow(dead_code)]
pub(crate) fn raw_put(w: &World, key: &Identity, body: Body) -> Result<wire::Reply, BlindError> {
    let raw = wire::seal(
        REALM,
        key,
        Scope::Tenant(w.tenant),
        &body,
        Timestamp(w.now.load(Ordering::SeqCst)),
        [3; 16],
    );
    w.service.execute(&raw)
}

#[allow(dead_code)]
pub(crate) async fn put_garbage(
    w: &World,
    outbox: &Outbox,
    writer: &BoxKey,
) -> Result<(), MailboxError> {
    w.mailbox()
        .await
        .put(&outbox.box_id(), writer, Bytes::from_static(b"\x01garbage"))
        .await
        .map(|_| ())
}

#[allow(dead_code)]
pub(crate) async fn invite_and_join(w: &World, code: &str) -> Result<CodeJoin, ClientError> {
    CodeJoin::new(
        w.transport.clone(),
        REALM,
        code,
        w.clock.clone(),
        counter_random(77),
    )
    .await
}

#[allow(dead_code)]
pub(crate) fn params() -> CodeParams {
    CodeParams::default()
}

#[allow(dead_code)]
pub(crate) async fn open_invite(w: &World, invite: &[u8]) -> CodeInvite {
    CodeInvite::open(w.client(&w.laptop).await, invite, params())
        .await
        .unwrap()
}

#[allow(dead_code)]
pub(crate) fn delivered(s: InviteStep) -> bool {
    s == InviteStep::Delivered
}
