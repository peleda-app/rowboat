use super::*;

fn snapshot_puts(
    fail_at: u32,
    fault: impl Fn() -> Fault + Send + 'static,
) -> impl FnMut(&Body) -> Fault + Send + 'static {
    let mut n = 0u32;
    move |b| match b {
        Body::Put {
            kind: Kind::Snapshot,
            ..
        } => {
            n += 1;
            if n == fail_at { fault() } else { Fault::Pass }
        }
        _ => Fault::Pass,
    }
}

#[tokio::test]
async fn a_retry_after_a_refused_chunk_keeps_both_snapshots_readable() {
    let w = world_with(4096).await;
    let s = Snapshots::new(w.client(&w.laptop).await, account_key(), b"acct-1");
    let size = s.chunk_size();
    let first: Vec<u8> = (0..size * 3).map(|i| (i % 241) as u8).collect();
    let second: Vec<u8> = (0..size * 3).map(|i| (i % 239) as u8).collect();
    assert_eq!(s.write(10, &first).await, Ok(Written::Stored));
    w.faulty
        .set(snapshot_puts(2, || Fault::Refuse(BlindError::Quota)));
    assert_eq!(
        s.write(20, &second).await,
        Err(ClientError::Refused(BlindError::Quota))
    );
    w.faulty.clear();
    assert_eq!(s.read(0).await.unwrap(), Some((10, first)));
    assert_eq!(s.write(20, &second).await, Ok(Written::Stored));
    assert_eq!(s.read(0).await.unwrap(), Some((20, second.clone())));
    assert_eq!(
        s.write(20, &second).await,
        Ok(Written::Superseded),
        "the journal has not moved"
    );
    assert_eq!(s.read(20).await.unwrap(), Some((20, second)));
}

#[tokio::test]
async fn a_manifest_stored_whose_reply_was_lost_stays_readable() {
    let w = world_with(4096).await;
    let s = Snapshots::new(w.client(&w.laptop).await, account_key(), b"acct-1");
    let journal: Vec<u8> = (0..s.chunk_size() * 2).map(|i| (i % 233) as u8).collect();
    assert_eq!(s.write(5, b"older").await, Ok(Written::Stored));
    w.faulty.set(snapshot_puts(3, || Fault::LoseReply));
    assert_eq!(s.write(9, &journal).await, Err(ClientError::Unreachable));
    w.faulty.clear();
    assert_eq!(s.read(9).await.unwrap(), Some((9, journal.clone())));
    assert_eq!(s.write(9, &journal).await, Ok(Written::Superseded));
    assert_eq!(s.read(0).await.unwrap(), Some((9, journal)));
}

#[tokio::test]
async fn two_writers_at_the_same_sequence_number_leave_one_readable_snapshot() {
    let w = world_with(4096).await;
    let a = Snapshots::new(w.client(&w.laptop).await, account_key(), b"acct-1");
    let b = Snapshots::new(w.client(&w.tablet).await, account_key(), b"acct-1");
    let size = a.chunk_size();
    let x: Vec<u8> = (0..size * 3).map(|i| (i % 227) as u8).collect();
    let y: Vec<u8> = (0..size * 3).map(|i| (i % 223) as u8).collect();
    assert_eq!(
        a.write(3, b"before the takeover").await,
        Ok(Written::Stored)
    );
    w.faulty.yields.store(true, Ordering::SeqCst);
    let (rx, ry) = tokio::join!(a.write(30, &x), b.write(30, &y));
    w.faulty.yields.store(false, Ordering::SeqCst);
    let won = match (rx, ry) {
        (Ok(Written::Stored), Ok(Written::Superseded)) => x,
        (Ok(Written::Superseded), Ok(Written::Stored)) => y,
        other => panic!("one writer wins: {other:?}"),
    };
    assert_eq!(a.read(30).await.unwrap(), Some((30, won.clone())));
    assert_eq!(b.read(30).await.unwrap(), Some((30, won)));
    let live = w
        .client(&w.laptop)
        .await
        .list_all(Kind::Snapshot, 1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|l| !l.deleted)
        .count();
    assert_eq!(live, 4, "the manifest and its three chunks, nothing else");
}
