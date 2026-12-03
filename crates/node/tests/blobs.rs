//! The blob cache and the backup tier on a controlled clock.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use rowboat_api::*;
use rowboat_node::testing::{TestNode, reopen_with_blobs, test_node_with_blobs};
use rowboat_node::{BlobCache, BlobCacheReport, ManualClock};
use skein_storage::{Expect, ObjectKey, Objects, StorageError, Version};
use skein_storage_memory::MemoryObjects;

use common::*;

const DAY_MS: i64 = 86_400_000;
const START: i64 = 1_800_000_000_000;

fn limits(max_bytes: u64, days: u64) -> BlobCache {
    BlobCache {
        max_bytes,
        max_age: Duration::from_secs(days * 86_400),
        every: Duration::from_secs(365 * 86_400),
    }
}

async fn ids(api: &dyn NodeApi, account: &AccountId) -> Vec<MessageId> {
    let mut ids: Vec<MessageId> = api
        .list_messages(ListQuery {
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
        .collect();
    ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    ids
}

async fn ready(t: &TestNode, user: &str, count: usize) -> (AccountId, Vec<MessageId>) {
    seed(t, user, "INBOX", count).await;
    let account = add(t, user).await;
    let api = t.node.api();
    wait_messages(&*api, &account, count).await;
    until("first sync", || async {
        api.list_accounts()
            .await
            .unwrap()
            .iter()
            .any(|a| a.first_sync_completed)
    })
    .await;
    let ids = ids(&*api, &account).await;
    for id in &ids {
        api.message_raw(&account, id).await.unwrap();
    }
    (account, ids)
}

async fn pass(t: &TestNode) -> BlobCacheReport {
    t.node.maintain_blobs().await.unwrap().unwrap()
}

fn blob_file(t: &TestNode, id: &MessageId) -> std::path::PathBuf {
    fn walk(dir: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(found) = walk(&path, name) {
                    return Some(found);
                }
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(name))
            {
                return Some(path);
            }
        }
        None
    }
    walk(&t.dir.path().join("node").join("objects"), id.as_str()).expect("the blob's file")
}

fn damage(t: &TestNode, id: &MessageId) {
    let path = blob_file(t, id);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&path, bytes).unwrap();
}

async fn journal(t: &TestNode, account: &AccountId) -> Vec<String> {
    let (head, _, _) = t.node.head_for_tests(account).await;
    let mut out = Vec::new();
    for seq in 1..=head {
        if let Some(e) = t.node.event_for_tests(account, seq).await {
            out.push(e);
        }
    }
    out
}

async fn backed_node(clock: &ManualClock, bucket: &Arc<MemoryObjects>) -> TestNode {
    let t = test_node_with_blobs(
        Arc::new(clock.clone()),
        Some(limits(u64::MAX, 1)),
        Some(bucket.clone() as Arc<dyn Objects>),
    )
    .await
    .unwrap();
    t.fakes.server("ada").set_refetch(false);
    t
}

#[tokio::test(start_paused = true)]
async fn a_cache_reopened_without_its_backup_evicts_nothing_it_cannot_bring_back() {
    let clock = ManualClock::at(START);
    let bucket = Arc::new(MemoryObjects::new());
    let mut t = backed_node(&clock, &bucket).await;
    let (account, ids) = ready(&t, "ada", 3).await;
    assert_eq!(pass(&t).await.backed_up, 3);

    t.node.shutdown().await;
    let node = reopen_with_blobs(
        &t.dir,
        &t.fakes,
        &t.keystore,
        Arc::new(clock.clone()),
        Some(limits(u64::MAX, 1)),
        None,
    )
    .await
    .unwrap();
    drop(std::mem::replace(&mut t.node, node));
    clock.advance(2 * DAY_MS);
    let report = pass(&t).await;
    assert_eq!(
        (report.evicted, report.kept, report.blobs),
        (0, 3, 3),
        "no tier reads the old bucket back: {report:?}"
    );
    let api = t.node.api();
    for id in &ids {
        api.message_raw(&account, id).await.unwrap();
    }
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_copy_the_bucket_lost_or_never_held_is_kept_and_uploaded_again() {
    let clock = ManualClock::at(START);
    let bucket = Arc::new(MemoryObjects::new());
    let t = backed_node(&clock, &bucket).await;
    let api = t.node.api();
    let (account, ids) = ready(&t, "ada", 2).await;
    let root = ObjectKey::parse("tenants").unwrap();

    let first = pass(&t).await;
    assert_eq!(first.backed_up, 2, "{first:?}");
    let keys = bucket.list(&root, None, 1000).await.unwrap();
    let lost = keys
        .iter()
        .find(|k| k.as_str().ends_with(ids[0].as_str()))
        .unwrap();
    let replaced = keys
        .iter()
        .find(|k| k.as_str().ends_with(ids[1].as_str()))
        .unwrap();
    bucket.delete(lost, Expect::Any).await.unwrap();
    bucket
        .put(replaced, Bytes::from_static(b"not ours"), Expect::Any)
        .await
        .unwrap();

    clock.advance(2 * DAY_MS);
    let aged = pass(&t).await;
    assert_eq!(
        (aged.evicted, aged.kept),
        (0, 2),
        "a copy that is gone or does not open counts for nothing: {aged:?}"
    );
    let again = pass(&t).await;
    assert_eq!(
        (again.backed_up, again.evicted),
        (2, 2),
        "both are copied again, then go: {again:?}"
    );
    for id in &ids {
        let bytes = api.message_raw(&account, id).await.unwrap();
        assert_eq!(skein_core::BlobHash::of(&bytes).to_hex(), id.as_str());
    }
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_foreign_object_under_the_name_is_replaced_by_the_backup() {
    let clock = ManualClock::at(START);
    let bucket = Arc::new(MemoryObjects::new());
    let t = backed_node(&clock, &bucket).await;
    let api = t.node.api();
    let (account, ids) = ready(&t, "ada", 1).await;
    let tenant = t.node.tenant_for_tests();
    let key = ObjectKey::parse(&format!("tenants/{tenant}/blobs/{}", ids[0].as_str())).unwrap();
    bucket
        .put(&key, Bytes::from_static(b"planted"), Expect::Absent)
        .await
        .unwrap();
    assert_eq!(pass(&t).await.backed_up, 1);
    clock.advance(2 * DAY_MS);
    assert_eq!(pass(&t).await.evicted, 1);
    let bytes = api.message_raw(&account, &ids[0]).await.unwrap();
    assert_eq!(skein_core::BlobHash::of(&bytes).to_hex(), ids[0].as_str());
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_damaged_local_blob_is_repaired_by_its_refetch() {
    let clock = ManualClock::at(START);
    let t = test_node_with_blobs(Arc::new(clock.clone()), None, None)
        .await
        .unwrap();
    let api = t.node.api();
    let (account, ids) = ready(&t, "ada", 1).await;
    damage(&t, &ids[0]);
    assert_eq!(
        api.message_raw(&account, &ids[0]).await.unwrap_err(),
        NodeError::Unavailable
    );
    until("the repaired blob", || async {
        api.message_raw(&account, &ids[0]).await.is_ok()
    })
    .await;
    let bytes = api.message_raw(&account, &ids[0]).await.unwrap();
    assert_eq!(skein_core::BlobHash::of(&bytes).to_hex(), ids[0].as_str());
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn one_blob_that_does_not_open_stops_no_pass() {
    let clock = ManualClock::at(START);
    let bucket = Arc::new(MemoryObjects::new());
    let t = backed_node(&clock, &bucket).await;
    let (_, ids) = ready(&t, "ada", 3).await;
    damage(&t, &ids[1]);
    let first = pass(&t).await;
    assert_eq!(first.backed_up, 2, "{first:?}");
    clock.advance(2 * DAY_MS);
    let aged = pass(&t).await;
    assert_eq!((aged.evicted, aged.kept), (2, 1), "{aged:?}");
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_provider_that_cannot_refetch_is_never_asked() {
    let clock = ManualClock::at(START);
    let t = test_node_with_blobs(Arc::new(clock.clone()), Some(limits(u64::MAX, 365)), None)
        .await
        .unwrap();
    t.fakes.server("ada").set_refetch(false);
    let api = t.node.api();
    let (account, ids) = ready(&t, "ada", 1).await;
    std::fs::remove_file(blob_file(&t, &ids[0])).unwrap();
    let before = journal(&t, &account).await.len();
    assert_eq!(
        api.message_raw(&account, &ids[0]).await.unwrap_err(),
        NodeError::Unavailable
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    let after = journal(&t, &account).await;
    assert!(
        !after[before..]
            .iter()
            .any(|e| e.contains("Refetch") || e.contains("unsupported")),
        "{:?}",
        &after[before..]
    );
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn blobs_unused_past_the_age_are_evicted_and_refetched_by_hash() {
    let clock = ManualClock::at(START);
    let t = test_node_with_blobs(Arc::new(clock.clone()), Some(limits(u64::MAX, 30)), None)
        .await
        .unwrap();
    let api = t.node.api();
    let (account, ids) = ready(&t, "ada", 3).await;

    let first = pass(&t).await;
    assert_eq!((first.blobs, first.evicted), (3, 0), "{first:?}");
    clock.advance(30 * DAY_MS);
    assert_eq!(pass(&t).await.evicted, 0, "exactly the age is kept");

    clock.advance(DAY_MS);
    api.message_raw(&account, &ids[0]).await.unwrap();
    let aged = pass(&t).await;
    assert_eq!((aged.evicted, aged.blobs), (2, 1), "{aged:?}");
    api.message_raw(&account, &ids[0]).await.unwrap();

    let gone: Vec<&MessageId> = ids[1..].iter().collect();
    for id in &gone {
        assert_eq!(
            api.message_raw(&account, id).await.unwrap_err(),
            NodeError::Unavailable
        );
    }
    for id in gone {
        until("the refetched blob", || async {
            api.message_raw(&account, id).await.is_ok()
        })
        .await;
        let bytes = api.message_raw(&account, id).await.unwrap();
        assert_eq!(
            skein_core::BlobHash::of(&bytes).to_hex(),
            id.as_str(),
            "only the recorded bytes come back"
        );
    }
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_provider_that_changed_the_bytes_brings_nothing_back() {
    let clock = ManualClock::at(START);
    let t = test_node_with_blobs(Arc::new(clock.clone()), Some(limits(u64::MAX, 1)), None)
        .await
        .unwrap();
    let api = t.node.api();
    let (account, ids) = ready(&t, "ada", 1).await;
    clock.advance(2 * DAY_MS);
    assert_eq!(pass(&t).await.evicted, 1);

    let original = message(0, "Note 0 for ada");
    let forged = b"From: mallory@example.net\r\nSubject: Note 0 for ada\r\n\r\nforged\r\n";
    t.fakes.server("ada").swap_bytes("INBOX", &original, forged);
    assert_eq!(
        api.message_raw(&account, &ids[0]).await.unwrap_err(),
        NodeError::Unavailable
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        api.message_raw(&account, &ids[0]).await.unwrap_err(),
        NodeError::Unavailable,
        "the provider's other bytes are never stored"
    );
    assert_eq!(pass(&t).await.blobs, 0, "nothing was stored");
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn past_the_size_cap_the_least_recently_used_go_first() {
    let clock = ManualClock::at(START);
    let size = message(0, "Note 0 for ada").len() as u64;
    let t = test_node_with_blobs(
        Arc::new(clock.clone()),
        Some(limits(2 * size + 2, 365)),
        None,
    )
    .await
    .unwrap();
    let api = t.node.api();
    let (account, ids) = ready(&t, "ada", 3).await;
    clock.advance(60_000);
    api.message_raw(&account, &ids[2]).await.unwrap();
    clock.advance(60_000);
    api.message_raw(&account, &ids[0]).await.unwrap();

    let report = pass(&t).await;
    assert_eq!(report.evicted, 1, "{report:?}");
    assert!(report.bytes <= 2 * size + 2, "{report:?}");
    let left = pass(&t).await;
    assert_eq!((left.evicted, left.blobs), (0, 2), "{left:?}");
    for id in [&ids[0], &ids[2]] {
        api.message_raw(&account, id).await.unwrap();
    }
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_blob_without_a_way_back_is_never_evicted() {
    let clock = ManualClock::at(START);
    let t = test_node_with_blobs(Arc::new(clock.clone()), Some(limits(0, 1)), None)
        .await
        .unwrap();
    t.fakes.server("ada").set_refetch(false);
    let api = t.node.api();
    let (account, ids) = ready(&t, "ada", 2).await;
    clock.advance(10 * DAY_MS);
    let report = pass(&t).await;
    assert_eq!(
        (report.evicted, report.kept, report.blobs),
        (0, 2, 2),
        "{report:?}"
    );
    for id in &ids {
        api.message_raw(&account, id).await.unwrap();
    }
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn the_backup_tier_holds_only_ciphertext_and_serves_evicted_blobs() {
    let clock = ManualClock::at(START);
    let bucket = Arc::new(MemoryObjects::new());
    let t = test_node_with_blobs(
        Arc::new(clock.clone()),
        Some(limits(u64::MAX, 1)),
        Some(bucket.clone() as Arc<dyn Objects>),
    )
    .await
    .unwrap();
    t.fakes.server("ada").set_refetch(false);
    let api = t.node.api();
    let (account, ids) = ready(&t, "ada", 3).await;

    let first = pass(&t).await;
    assert_eq!((first.backed_up, first.evicted), (3, 0), "{first:?}");
    assert_eq!(pass(&t).await.backed_up, 0, "each blob is copied once");
    let root = ObjectKey::parse("tenants").unwrap();
    let keys = bucket.list(&root, None, 1000).await.unwrap();
    assert_eq!(keys.len(), 3, "{keys:?}");
    for key in &keys {
        let (stored, _) = bucket.get(key).await.unwrap().unwrap();
        for n in 0..3 {
            let plain = message(n, &format!("Note {n} for ada"));
            assert!(
                !stored
                    .windows(12)
                    .any(|w| plain.windows(12).any(|p| p == w)),
                "the bucket sees no plaintext"
            );
        }
        assert!(!stored.windows(7).any(|w| w == b"gardens"));
    }

    clock.advance(2 * DAY_MS);
    let aged = pass(&t).await;
    assert_eq!((aged.evicted, aged.kept), (3, 0), "{aged:?}");
    for id in &ids[..2] {
        let bytes = api.message_raw(&account, id).await.unwrap();
        assert_eq!(skein_core::BlobHash::of(&bytes).to_hex(), id.as_str());
    }

    let target = keys
        .iter()
        .find(|k| k.as_str().ends_with(ids[2].as_str()))
        .unwrap();
    let (mut sealed, _) = bucket
        .get(target)
        .await
        .unwrap()
        .map(|(b, v)| (b.to_vec(), v))
        .unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    bucket
        .put(target, Bytes::from(sealed), Expect::Any)
        .await
        .unwrap();
    assert_eq!(
        api.message_raw(&account, &ids[2]).await.unwrap_err(),
        NodeError::Unavailable,
        "a tampered copy in the bucket is refused"
    );
    let other = keys.iter().find(|k| *k != target).unwrap();
    let (moved, _) = bucket.get(other).await.unwrap().unwrap();
    bucket.put(target, moved, Expect::Any).await.unwrap();
    assert_eq!(
        api.message_raw(&account, &ids[2]).await.unwrap_err(),
        NodeError::Unavailable,
        "another blob's sealed copy under this name is refused"
    );
    t.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_blob_a_pending_command_needs_stays_even_when_the_bucket_holds_it() {
    let clock = ManualClock::at(START);
    let bucket = Arc::new(MemoryObjects::new());
    let t = test_node_with_blobs(
        Arc::new(clock.clone()),
        Some(limits(u64::MAX, 1)),
        Some(bucket as Arc<dyn Objects>),
    )
    .await
    .unwrap();
    let api = t.node.api();
    let (account, _) = ready(&t, "ada", 1).await;
    let server = t.fakes.server("ada");
    let hold = server.hold();
    until("the account's run waits on the held server", || async {
        server.waiting() >= 1
    })
    .await;
    let draft = Draft {
        id: None,
        account: account.clone(),
        to: vec![Recipient {
            name: None,
            address: EmailAddress::new("sam@example.org").unwrap(),
        }],
        cc: vec![],
        bcc: vec![],
        subject: "Plans".into(),
        text: "See you at the garden.".into(),
        reply: None,
        attachments: vec![],
        cursor: None,
        revision: 0,
    };
    api.send(draft).await.unwrap();
    let first = pass(&t).await;
    assert_eq!((first.blobs, first.backed_up), (2, 2), "{first:?}");
    clock.advance(2 * DAY_MS);
    let aged = pass(&t).await;
    assert_eq!(
        (aged.evicted, aged.kept, aged.blobs),
        (1, 1, 1),
        "the queued send keeps its message: {aged:?}"
    );
    assert_eq!(t.fakes.sender().calls(), 0, "the send is still queued");
    drop(hold);
    t.node.shutdown().await;
}

struct Pausing {
    inner: MemoryObjects,
    target: Mutex<Option<String>>,
    paused: AtomicBool,
    reached: tokio::sync::Notify,
    go: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl Objects for Pausing {
    async fn get(&self, key: &ObjectKey) -> Result<Option<(Bytes, Version)>, StorageError> {
        let hit = self
            .target
            .lock()
            .unwrap()
            .as_deref()
            .is_some_and(|t| key.as_str().ends_with(t));
        if hit && !self.paused.swap(true, Ordering::SeqCst) {
            self.reached.notify_one();
            self.go.notified().await;
        }
        self.inner.get(key).await
    }

    async fn put(
        &self,
        key: &ObjectKey,
        value: Bytes,
        expect: Expect,
    ) -> Result<Version, StorageError> {
        self.inner.put(key, value, expect).await
    }

    async fn delete(&self, key: &ObjectKey, expect: Expect) -> Result<(), StorageError> {
        self.inner.delete(key, expect).await
    }

    async fn list(
        &self,
        prefix: &ObjectKey,
        start_after: Option<&ObjectKey>,
        limit: usize,
    ) -> Result<Vec<ObjectKey>, StorageError> {
        self.inner.list(prefix, start_after, limit).await
    }
}

#[tokio::test(start_paused = true)]
async fn a_blob_used_while_its_pass_decides_is_not_evicted() {
    let clock = ManualClock::at(START);
    let bucket = Arc::new(Pausing {
        inner: MemoryObjects::new(),
        target: Mutex::new(None),
        paused: AtomicBool::new(false),
        reached: tokio::sync::Notify::new(),
        go: tokio::sync::Notify::new(),
    });
    let t = test_node_with_blobs(
        Arc::new(clock.clone()),
        Some(limits(u64::MAX, 1)),
        Some(bucket.clone() as Arc<dyn Objects>),
    )
    .await
    .unwrap();
    t.fakes.server("ada").set_refetch(false);
    let api = t.node.api();
    let (account, ids) = ready(&t, "ada", 1).await;
    assert_eq!(pass(&t).await.backed_up, 1);

    clock.advance(2 * DAY_MS);
    *bucket.target.lock().unwrap() = Some(ids[0].as_str().to_owned());
    let (raced, ()) = tokio::join!(pass(&t), async {
        bucket.reached.notified().await;
        api.message_raw(&account, &ids[0]).await.unwrap();
        bucket.go.notify_one();
    });
    assert_eq!(
        (raced.evicted, raced.kept, raced.blobs),
        (0, 0, 1),
        "a blob read after the pass took its snapshot stays: {raced:?}"
    );
    blob_file(&t, &ids[0]);

    clock.advance(2 * DAY_MS);
    let later = pass(&t).await;
    assert_eq!((later.evicted, later.blobs), (1, 0), "{later:?}");
    t.node.shutdown().await;
}
