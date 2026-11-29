use super::*;
use crate::blobs::{MAX_BLOB, ParkedBlobs};

#[tokio::test]
async fn a_parked_blob_comes_back_whole_to_another_node_of_the_account() {
    let w = world_with(4096).await;
    let issuer = ParkedBlobs::new(w.client(&w.phone).await, account_key(), b"acct-1");
    let owner = ParkedBlobs::new(w.client(&w.laptop).await, account_key(), b"acct-1");
    let message: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
    let hash = issuer.put(&message, DAY as u64).await.unwrap();
    assert_eq!(hash, *blake3::hash(&message).as_bytes());
    assert_eq!(
        issuer.put(&message, DAY as u64).await.unwrap(),
        hash,
        "parking the same blob twice changes nothing"
    );
    assert_eq!(owner.get(&hash).await.unwrap(), Some(message.clone()));
    assert_eq!(
        owner.get(&[9; 32]).await.unwrap(),
        None,
        "a hash nobody parked"
    );
    let empty = issuer.put(b"", DAY as u64).await.unwrap();
    assert_eq!(owner.get(&empty).await.unwrap(), Some(Vec::new()));
    plaintext_absent(&w, &message[..64]);
}

#[tokio::test]
async fn a_parked_blob_opens_only_for_its_account_and_key_and_expires() {
    let w = world_with(4096).await;
    let issuer = ParkedBlobs::new(w.client(&w.phone).await, account_key(), b"acct-1");
    let hash = issuer.put(SECRET, 60_000).await.unwrap();
    let other_account = ParkedBlobs::new(w.client(&w.laptop).await, account_key(), b"acct-2");
    assert_eq!(other_account.get(&hash).await.unwrap(), None);
    let stranger = ParkedBlobs::new(
        w.client(&w.laptop).await,
        Sealer::new(2, Key::from_bytes([9; 32])),
        b"acct-1",
    );
    assert_eq!(stranger.get(&hash).await.unwrap(), None);
    let rotated = ParkedBlobs::new(
        w.client(&w.laptop).await,
        Sealer::new(3, Key::from_bytes([11; 32])).with_older(2, Key::from_bytes([7; 32])),
        b"acct-1",
    );
    assert_eq!(
        rotated.get(&hash).await.unwrap(),
        Some(SECRET.to_vec()),
        "a node after a rotation still opens an older epoch's blob"
    );
    w.advance(60_001);
    assert_eq!(
        rotated.get(&hash).await.unwrap(),
        None,
        "expired with its command"
    );
    assert_eq!(
        issuer.put(&vec![0; MAX_BLOB + 1], 1).await,
        Err(ClientError::TooLarge)
    );
}

#[tokio::test]
async fn a_chunk_swapped_or_dropped_by_the_instance_is_caught() {
    let w = world_with(4096).await;
    let c = w.client(&w.phone).await;
    let issuer = ParkedBlobs::new(c.clone(), account_key(), b"acct-1");
    let message: Vec<u8> = (0..10_000).map(|i| (i % 7) as u8).collect();
    let hash = issuer.put(&message, DAY as u64).await.unwrap();
    let first = c
        .get(Kind::Draft, issuer.chunk_key(&hash, 0))
        .await
        .unwrap()
        .unwrap()
        .bytes;
    c.put(Kind::Draft, issuer.chunk_key(&hash, 1), 2, 0, first)
        .await
        .unwrap();
    let owner = ParkedBlobs::new(w.client(&w.laptop).await, account_key(), b"acct-1");
    assert_eq!(
        owner.get(&hash).await,
        Err(ClientError::Sealed),
        "swapped chunk"
    );
    c.delete(Kind::Draft, issuer.chunk_key(&hash, 1), 3)
        .await
        .unwrap();
    assert_eq!(
        owner.get(&hash).await,
        Err(ClientError::Stale),
        "missing chunk"
    );
}

#[tokio::test]
async fn a_removed_blob_is_gone_and_frees_its_bytes() {
    let w = world_with(4096).await;
    let c = w.client(&w.phone).await;
    let issuer = ParkedBlobs::new(c.clone(), account_key(), b"acct-1");
    let before = c.usage().await.unwrap().bytes;
    let message: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
    let hash = issuer.put(&message, DAY as u64).await.unwrap();
    let kept = issuer.put(b"another send", DAY as u64).await.unwrap();
    let full = c.usage().await.unwrap().bytes;
    assert!(full > before + message.len() as u64);
    issuer.remove(&hash).await.unwrap();
    let owner = ParkedBlobs::new(w.client(&w.laptop).await, account_key(), b"acct-1");
    assert_eq!(owner.get(&hash).await.unwrap(), None);
    assert_eq!(
        owner.get(&kept).await.unwrap(),
        Some(b"another send".to_vec()),
        "only that blob"
    );
    assert!(
        c.usage().await.unwrap().bytes + message.len() as u64 <= full,
        "its bytes no longer count toward the quota"
    );
    issuer.remove(&hash).await.unwrap();
    issuer.remove(&[9; 32]).await.unwrap();
    let rotated = ParkedBlobs::new(
        c.clone(),
        Sealer::new(3, Key::from_bytes([11; 32])).with_older(2, Key::from_bytes([7; 32])),
        b"acct-1",
    );
    rotated.remove(&kept).await.unwrap();
    assert_eq!(
        owner.get(&kept).await.unwrap(),
        None,
        "removed under the older epoch it was parked at"
    );
}
