use super::*;

async fn fresh(w: &World) -> Node {
    third(w).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_node_catches_up_from_a_snapshot_without_a_peer() {
    let w = world().await;
    write(&w.a, &w.account, 1, 6, 3, 1).await;
    assert_eq!(
        w.b.r.journal_snapshot(&w.account).await,
        Err(SyncError::NotHere),
        "only the leader writes snapshots"
    );
    let (seq, bytes) = w.a.r.journal_snapshot(&w.account).await.unwrap().unwrap();
    assert_eq!(seq, 6);
    let c = fresh(&w).await;
    w.hub
        .partition(&[&[c.m.node()], &[w.a.m.node(), w.b.m.node()]]);
    assert_eq!(
        c.r.install_snapshot(&bytes).await,
        Ok(Caught::Installed { seq: 6 })
    );
    assert_eq!(head(&c, &w.account).await, head(&w.a, &w.account).await);
    assert_eq!(c.r.install_snapshot(&bytes).await, Ok(Caught::Current));

    write(&w.a, &w.account, 7, 4, 2, 1).await;
    let (newer_seq, newer) = w.a.r.journal_snapshot(&w.account).await.unwrap().unwrap();
    assert_eq!(newer_seq, 10);
    assert_eq!(
        c.r.install_snapshot(&newer).await,
        Ok(Caught::Installed { seq: 10 })
    );
    assert_eq!(
        c.r.install_snapshot(&bytes).await,
        Ok(Caught::Stale),
        "an older snapshot never rolls a replica back"
    );
    assert_eq!(head(&c, &w.account).await.head.seq.0, 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_unsigned_and_foreign_snapshots_change_nothing() {
    let w = world().await;
    write(&w.a, &w.account, 1, 6, 3, 1).await;
    let (_, bytes) = w.a.r.journal_snapshot(&w.account).await.unwrap().unwrap();
    let c = fresh(&w).await;
    w.hub
        .partition(&[&[c.m.node()], &[w.a.m.node(), w.b.m.node()]]);

    let mut s = crate::snapshot::decode(&bytes).unwrap();
    let last = s.segments[1].len() - 1;
    s.segments[1][last] ^= 1;
    assert!(
        c.r.install_snapshot(&crate::snapshot::encode(&s))
            .await
            .is_err()
    );

    let signed = head(&w.a, &w.account).await;
    let unsigned = crate::snapshot::Snapshot {
        head: crate::heads::WireHead::new(
            &SignedHead {
                head: signed.head.clone(),
                attestation: None,
            },
            None,
        ),
        ..crate::snapshot::decode(&bytes).unwrap()
    };
    assert!(
        c.r.install_snapshot(&crate::snapshot::encode(&unsigned))
            .await
            .is_err()
    );
    assert!(
        c.r.install_snapshot(&bytes[..bytes.len() - 1])
            .await
            .is_err()
    );
    assert!(c.r.install_snapshot(b"").await.is_err());
    assert_eq!(
        head(&c, &w.account).await.head.seq.0,
        0,
        "nothing was installed"
    );
    w.a.host.leads.lock().unwrap().remove(&w.account);
    c.host.leads.lock().unwrap().insert(w.account.clone());
    assert_eq!(
        c.r.install_snapshot(&bytes).await,
        Err(SyncError::NotHere),
        "never over an account the node leads"
    );
}

fn sealed_with_body(w: &World, text: &str, revision: u64) -> (crate::drafts::DraftEntry, Bytes) {
    let (entry, body) = crate::drafts::seal(
        &w.b.m,
        &w.account,
        &a_draft(&w.account, text, revision),
        (w.clock.now())().0,
        None,
    )
    .unwrap();
    (entry, Bytes::from(body))
}

#[tokio::test]
async fn a_mirrored_draft_merges_into_the_owners_index_where_the_tombstone_wins() {
    let w = world().await;
    let (typed, body) = sealed_with_body(&w, "typed while the owner was away", T0 as u64 + 5);
    assert_eq!(
        w.b.r
            .merge_mirrored(&w.account, typed.clone(), Some(body.clone()))
            .await,
        Err(SyncError::NotHere)
    );
    assert_eq!(
        w.a.r
            .merge_mirrored(
                &w.account,
                typed.clone(),
                Some(Bytes::from_static(b"other"))
            )
            .await,
        Err(SyncError::Unverified)
    );
    assert_eq!(
        w.a.r
            .merge_mirrored(&w.account, typed.clone(), Some(body.clone()))
            .await,
        Ok(true)
    );
    let index = w.a.r.draft_entries(&w.account).await.unwrap();
    assert_eq!(index.len(), 1);
    assert_eq!(index[0].revision, typed.revision);
    assert_eq!(
        w.a.r
            .merge_mirrored(&w.account, typed.clone(), Some(body.clone()))
            .await,
        Ok(false),
        "the same revision again changes nothing"
    );
    let stone = crate::drafts::DraftEntry::tombstone(DRAFT_ID, T0 as u64 + 9, T0);
    assert_eq!(
        w.a.r.merge_mirrored(&w.account, stone.clone(), None).await,
        Ok(true)
    );
    let (later, later_body) =
        sealed_with_body(&w, "an older copy a dishonest instance kept", T0 as u64 + 7);
    assert_eq!(
        w.a.r
            .merge_mirrored(&w.account, later, Some(later_body))
            .await,
        Ok(false),
        "a replayed revision never brings a deleted draft back"
    );
    let (revived, revived_body) = sealed_with_body(&w, "after the delete", T0 as u64 + 20);
    assert_eq!(
        w.a.r
            .merge_mirrored(&w.account, revived, Some(revived_body))
            .await,
        Ok(false),
        "the tombstone wins over a newer save too"
    );
    let unknown = crate::drafts::DraftEntry::tombstone("01ARZ3NDEKTSV4RRFFQ69G5FAW", T0 as u64, T0);
    assert_eq!(
        w.a.r.merge_mirrored(&w.account, unknown, None).await,
        Ok(false),
        "a tombstone of a draft the index never held is skipped"
    );
    let e = w.a.r.draft_entries(&w.account).await.unwrap();
    assert!(e.len() == 1 && e[0].deleted);
}
