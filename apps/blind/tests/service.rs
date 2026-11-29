//! The whole server on 127.0.0.1: enrollment through the HTTP routes with the instance's proof,
//! sealed records, drop boxes gated by reservations through `mailbox-drop`, a restart, revocation
//! deleting the tenant and its boxes, HTTP limits, and the files on disk holding no plaintext.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use baton_core::{GroupId, Timestamp};
use baton_drop::{Clock, DropStore};
use baton_group::{Founding, GroupLog, NodeCert, Op as GroupOp};
use baton_identity::{Identity, Signature};
use baton_keys::{KemPublic, KemSecret, RecoveryRoot};
use baton_lease::NodeClass;
use baton_mailbox::{Admission, BoxId, BoxKey, BoxPolicy, Mailbox, MailboxError};
use baton_mailbox_drop::{ClientConfig, connect};
use bytes::Bytes;
use rowboat_blind::BlindError;
use rowboat_blind::wire::{self, Body, Kind, ProofRequest, Reply, Scope};
use rowboat_blind_server::{Config, Running, start};
use url::Url;

const REALM: &str = "sync.example.com";
const T0: i64 = 1_800_000_000_000;
const LATER: Timestamp = Timestamp(T0 + 400 * 86_400_000);
const SECRET: &[u8] = b"Draft: meet Carol at the harbour, 9 am";

fn manual() -> (Arc<AtomicI64>, Clock) {
    let now = Arc::new(AtomicI64::new(T0));
    let n = now.clone();
    (now, Arc::new(move || Timestamp(n.load(Ordering::SeqCst))))
}

fn config(dir: &Path) -> Config {
    Config::parse(&format!(
        "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\nrealm = \"{REALM}\"\n[tenants]\nopen = true\n",
        dir.join("data")
    ))
    .unwrap()
}

struct Group {
    owner: Identity,
    laptop: Identity,
    log: GroupLog,
    tenant: [u8; 32],
    _roots: (RecoveryRoot, RecoveryRoot),
}

async fn group_with_instance(base: &Url, http: &reqwest::Client) -> Group {
    let info = wire::decode_info(
        &http
            .get(base.join("blind/v1/info").unwrap())
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(info.realm, REALM);
    let owner = Identity::generate();
    let laptop = Identity::generate();
    let roots = (RecoveryRoot::generate(), RecoveryRoot::generate());
    let at = Timestamp(T0 - 1000);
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
    let req = wire::encode_proof_request(&ProofRequest {
        member: owner.public(),
        expires: LATER,
    });
    let proof = http
        .post(base.join("blind/v1/proof").unwrap())
        .body(req)
        .send()
        .await
        .unwrap();
    assert_eq!(proof.status(), 200);
    let proof: [u8; 64] = proof.bytes().await.unwrap().as_ref().try_into().unwrap();
    let cert = NodeCert::assemble(
        &owner,
        info.node,
        KemPublic::from_bytes(&info.kem).unwrap(),
        NodeClass::Blind,
        LATER,
        Signature::from_bytes(&proof),
    )
    .unwrap();
    log.append(&laptop, GroupOp::CertifyNode { cert }, at)
        .unwrap();
    Group {
        tenant: log.genesis_hash(),
        owner,
        laptop,
        log,
        _roots: roots,
    }
}

async fn call(
    http: &reqwest::Client,
    base: &Url,
    key: &Identity,
    now: &AtomicI64,
    scope: Scope,
    body: Body,
) -> Result<Reply, BlindError> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).unwrap();
    let raw = wire::seal(
        REALM,
        key,
        scope,
        &body,
        Timestamp(now.load(Ordering::SeqCst)),
        nonce,
    );
    let r = http
        .post(base.join("blind/v1/request").unwrap())
        .body(raw)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    wire::decode_reply(&r.bytes().await.unwrap(), 4 << 20).unwrap()
}

fn base(r: &Running) -> Url {
    Url::parse(&format!("http://{}/", r.addr)).unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_whole_server_serves_tenants_blind() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let (now, clock) = manual();
    let running = start(&cfg, clock.clone()).await.unwrap();
    let url = base(&running);
    let http = reqwest::Client::new();
    let mut g = group_with_instance(&url, &http).await;
    let t = Scope::Tenant(g.tenant);
    let log: Vec<Vec<u8>> = g.log.entries().iter().map(|e| e.encode()).collect();
    assert!(matches!(
        call(
            &http,
            &url,
            &g.laptop,
            &now,
            t,
            Body::Enroll { log, ticket: None }
        )
        .await,
        Ok(Reply::Usage(_))
    ));

    let key = baton_seal::Key::from_bytes([5; 32]);
    let sealed = baton_seal::seal(&key, baton_seal::Context::new("draft", b"1"), SECRET).unwrap();
    call(
        &http,
        &url,
        &g.laptop,
        &now,
        t,
        Body::Put {
            kind: Kind::Draft,
            key: [1; 32],
            rev: 1,
            ttl_ms: 0,
            bytes: sealed.clone(),
        },
    )
    .await
    .unwrap();

    let reader = BoxKey::generate();
    let writer = BoxKey::generate();
    let box_id = BoxId::of_reader(&reader.public());
    let policy = BoxPolicy {
        reader: reader.public(),
        writers: vec![writer.public()],
        max_bytes: 1 << 20,
        max_messages: 100,
        ttl_ms: 86_400_000,
    };
    let mb = connect(&url, REALM, clock.clone(), &ClientConfig::default())
        .await
        .unwrap();
    assert!(
        matches!(
            mb.create(&box_id, &policy, &reader, &Admission::None).await,
            Err(MailboxError::Admission)
        ),
        "an unreserved box"
    );
    call(
        &http,
        &url,
        &g.laptop,
        &now,
        t,
        Body::ReserveBox {
            box_id: box_id.0,
            reader: reader.public(),
            proof: reader.sign(
                wire::RESERVE_CONTEXT,
                &wire::reserve_message(REALM, &g.tenant, &box_id.0),
            ),
        },
    )
    .await
    .unwrap();
    mb.create(&box_id, &policy, &reader, &Admission::None)
        .await
        .unwrap();
    mb.put(&box_id, &writer, Bytes::from_static(b"sealed outbox entry"))
        .await
        .unwrap();
    let got = mb
        .take(&box_id, &reader, None, 10, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(got.len(), 1);

    let big = vec![1u8; running.blind.config().max_request + 1];
    let r = http
        .post(url.join("blind/v1/request").unwrap())
        .body(big)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    let r = http
        .post(url.join("blind/v1/admin").unwrap())
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404, "no management route");
    let r = http
        .post(url.join("blind/v1/proof").unwrap())
        .body(vec![9u8; 3])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    running.stop().await;
    let running = start(&cfg, clock.clone()).await.unwrap();
    let url = base(&running);
    match call(
        &http,
        &url,
        &g.laptop,
        &now,
        t,
        Body::Get {
            kind: Kind::Draft,
            key: [1; 32],
        },
    )
    .await
    .unwrap()
    {
        Reply::Record(Some(r)) => assert_eq!(r.bytes, sealed, "kept across a restart, unchanged"),
        r => panic!("unexpected {r:?}"),
    }

    let files: Vec<u8> = ["data/blind.redb", "data/drop.redb"]
        .iter()
        .flat_map(|f| std::fs::read(dir.path().join(f)).unwrap())
        .collect();
    assert!(!contains(&files, SECRET), "plaintext on disk");
    assert!(!contains(&files, &key.expose()[..]), "a key on disk");
    assert!(!contains(&files, &g.owner.secret_bytes()[..]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("data/instance.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "the instance key is private");
    }

    let revoke = g
        .log
        .append(
            &g.laptop,
            GroupOp::RevokeNode {
                node: running.blind.instance_key(),
            },
            Timestamp(T0),
        )
        .unwrap();
    assert_eq!(
        call(
            &http,
            &url,
            &g.laptop,
            &now,
            t,
            Body::AppendLog {
                entries: vec![revoke.encode()]
            }
        )
        .await,
        Err(BlindError::Gone)
    );
    tokio::time::timeout(Duration::from_secs(30), async {
        while running
            .drop_store
            .get(&box_id, clock())
            .await
            .unwrap()
            .is_some()
        {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the tenant's box is deleted without waiting for the upkeep interval");
    let mb = connect(&url, REALM, clock.clone(), &ClientConfig::default())
        .await
        .unwrap();
    let again = mb.create(&box_id, &policy, &reader, &Admission::None).await;
    assert!(
        matches!(again, Err(MailboxError::Admission)),
        "and cannot be created again: {again:?}"
    );
    running.stop().await;
}

fn snapshot(number: u64) -> Vec<u8> {
    baton_ticket::sign_revocations(
        &rowboat_edge::domain(),
        &ed25519_dalek::SigningKey::from_bytes(&[3; 32]),
        &baton_ticket::Revocations {
            version: 1,
            number,
            issued_at: T0 as u64,
            tickets: vec![],
            holders: vec![],
        },
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peledas_instance_requires_tickets_and_never_rolls_revocations_back() {
    let dir = tempfile::tempdir().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
    let revocations = dir.path().join("revocations.bin");
    std::fs::write(&revocations, snapshot(2)).unwrap();
    let cfg = Config::parse(&format!(
        "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\nrealm = \"{REALM}\"\n[tickets]\nsigner = \"{}\"\nrevocations_file = {:?}\n",
        dir.path().join("data"),
        data_encoding::HEXLOWER.encode(signer.verifying_key().as_bytes()),
        revocations,
    ))
    .unwrap();
    let (now, clock) = manual();
    let running = start(&cfg, clock.clone()).await.unwrap();
    assert_eq!(running.blind.revocations_number(), 2);
    assert!(running.blind.info().tickets);
    let url = base(&running);
    let http = reqwest::Client::new();
    let g = group_with_instance(&url, &http).await;
    let t = Scope::Tenant(g.tenant);
    let log: Vec<Vec<u8>> = g.log.entries().iter().map(|e| e.encode()).collect();
    assert_eq!(
        call(
            &http,
            &url,
            &g.laptop,
            &now,
            t,
            Body::Enroll {
                log: log.clone(),
                ticket: None
            }
        )
        .await,
        Err(BlindError::Ticket)
    );
    let ticket = baton_ticket::sign_ticket(
        &rowboat_edge::domain(),
        &signer,
        &baton_ticket::Ticket {
            version: 1,
            id: [1; 16],
            holder: [2; 16],
            subject: baton_ticket::Subject::Member(g.owner.public().to_bytes()),
            plan: "sync".into(),
            grants: vec![baton_ticket::Grant {
                service: baton_ticket::service::SYNC,
                limits: vec![],
            }],
            issued_at: (T0 - 1000) as u64,
            not_before: (T0 - 1000) as u64,
            expires_at: (T0 + 86_400_000) as u64,
        },
    )
    .unwrap();
    call(
        &http,
        &url,
        &g.laptop,
        &now,
        t,
        Body::Enroll {
            log,
            ticket: Some(ticket),
        },
    )
    .await
    .unwrap();
    running.stop().await;

    std::fs::write(&revocations, snapshot(1)).unwrap();
    assert!(
        start(&cfg, clock.clone()).await.is_err(),
        "an older snapshot is refused after a restart"
    );
    std::fs::write(&revocations, snapshot(3)).unwrap();
    let running = start(&cfg, clock).await.unwrap();
    assert_eq!(running.blind.revocations_number(), 3);
    running.stop().await;
}

#[test]
fn bad_ticket_signers_are_refused_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::parse(&format!(
        "listen = \"127.0.0.1:0\"\ndata_dir = {:?}\nrealm = \"{REALM}\"\n[tickets]\nsigner = \"abcd\"\n",
        dir.path().join("data")
    ))
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (_, clock) = manual();
    assert!(rt.block_on(start(&cfg, clock)).is_err());
}
