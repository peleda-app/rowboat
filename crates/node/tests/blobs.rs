//! The blob cache and the backup tier on a controlled clock.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rowboat_api::*;
use rowboat_node::testing::{TestNode, test_node_with_blobs};
use rowboat_node::{BlobCache, BlobCacheReport, ManualClock};
use skein_storage::{Expect, ObjectKey, Objects};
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
    let hold = t.fakes.server("ada").hold();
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
    drop(hold);
    t.node.shutdown().await;
}
