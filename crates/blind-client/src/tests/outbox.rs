use super::*;

#[tokio::test]
async fn a_send_parked_while_the_owner_is_away_runs_once_and_settles_back() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let phone = outbox_of(&w, &w.phone, 1).await;
    phone
        .park("01J00000000000000000000Q01", b"send-1")
        .await
        .unwrap();
    phone
        .park("01J00000000000000000000Q01", b"send-1")
        .await
        .unwrap();
    w.advance(6 * 3_600_000);
    let laptop = outbox_of(&w, &w.laptop, 2).await;
    let owner = Owner {
        node: w.laptop.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    let d = laptop.drain(&owner).await.unwrap();
    assert_eq!((d.answered, d.dropped, d.left), (2, 0, 0));
    assert_eq!(
        ledger.sent.load(Ordering::SeqCst),
        1,
        "parked twice, sent once"
    );
    assert_eq!(
        laptop.drain(&owner).await.unwrap().answered,
        0,
        "acknowledged"
    );
    let issuer = Issuer::default();
    let c = phone.collect(&issuer).await.unwrap();
    assert_eq!(c.settled, 2);
    let got = issuer.got.lock().unwrap().clone();
    assert!(
        got.iter()
            .all(|(q, r)| q == "01J00000000000000000000Q01" && r == b"applied:send-1")
    );
    assert_eq!(phone.collect(&issuer).await.unwrap().settled, 0);
    plaintext_absent(&w, b"send-1");
}

#[tokio::test]
async fn a_node_that_does_not_lead_leaves_the_commands_in_place() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let phone = outbox_of(&w, &w.phone, 1).await;
    phone
        .park("01J00000000000000000000Q02", b"send-2")
        .await
        .unwrap();
    let tablet = outbox_of(&w, &w.tablet, 3).await;
    let not_owner = Owner {
        node: w.tablet.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    let d = tablet.drain(&not_owner).await.unwrap();
    assert_eq!((d.answered, d.left), (0, 1));
    assert_eq!(ledger.sent.load(Ordering::SeqCst), 0);
    let owner = Owner {
        node: w.laptop.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    let laptop = outbox_of(&w, &w.laptop, 2).await;
    assert_eq!(laptop.drain(&owner).await.unwrap().answered, 1);
}

#[tokio::test]
async fn no_double_send_across_a_takeover_after_a_crash_before_the_ack() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let phone = outbox_of(&w, &w.phone, 1).await;
    phone
        .park("01J00000000000000000000Q03", b"send-3")
        .await
        .unwrap();
    ledger.run("01J00000000000000000000Q03", b"send-3");
    *ledger.lead.lock().unwrap() = Some(w.tablet.public());
    w.advance(10 * 60_000);
    let tablet = outbox_of(&w, &w.tablet, 3).await;
    let owner = Owner {
        node: w.tablet.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    assert_eq!(tablet.drain(&owner).await.unwrap().answered, 1);
    assert_eq!(
        ledger.sent.load(Ordering::SeqCst),
        1,
        "answered from the record"
    );
    let issuer = Issuer::default();
    phone.collect(&issuer).await.unwrap();
    assert_eq!(issuer.got.lock().unwrap()[0].1, b"applied:send-3");
}

#[tokio::test]
async fn two_devices_racing_to_drain_send_once() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let phone = outbox_of(&w, &w.phone, 1).await;
    for i in 0..10 {
        phone
            .park(
                &format!("01J00000000000000000000R{i:02}"),
                format!("send-{i}").as_bytes(),
            )
            .await
            .unwrap();
    }
    let laptop = outbox_of(&w, &w.laptop, 2).await;
    let tablet = outbox_of(&w, &w.tablet, 3).await;
    let a = Owner {
        node: w.laptop.public(),
        ledger: ledger.clone(),
        ignore_lease: true,
    };
    let b = Owner {
        node: w.tablet.public(),
        ledger: ledger.clone(),
        ignore_lease: true,
    };
    let (x, y) = tokio::join!(laptop.drain(&a), tablet.drain(&b));
    let (x, y) = (x.unwrap(), y.unwrap());
    assert!(x.answered + y.answered >= 10);
    assert_eq!(
        ledger.sent.load(Ordering::SeqCst),
        10,
        "each command sent once"
    );
    let issuer = Issuer::default();
    loop {
        if phone.collect(&issuer).await.unwrap().settled == 0 {
            break;
        }
    }
    let queues: std::collections::BTreeSet<String> = issuer
        .got
        .lock()
        .unwrap()
        .iter()
        .map(|(q, _)| q.clone())
        .collect();
    assert_eq!(queues.len(), 10);
}

#[tokio::test]
async fn an_answer_not_taken_stays_for_the_next_collect() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let phone = outbox_of(&w, &w.phone, 1).await;
    phone
        .park("01J00000000000000000000Q04", b"send-4")
        .await
        .unwrap();
    let owner = Owner {
        node: w.laptop.public(),
        ledger,
        ignore_lease: false,
    };
    let laptop = outbox_of(&w, &w.laptop, 2).await;
    laptop.drain(&owner).await.unwrap();
    let issuer = Issuer::default();
    issuer.refuse.store(true, Ordering::SeqCst);
    assert_eq!(phone.collect(&issuer).await.unwrap().left, 1);
    issuer.refuse.store(false, Ordering::SeqCst);
    assert_eq!(phone.collect(&issuer).await.unwrap().settled, 1);
}

#[tokio::test]
async fn strangers_cannot_park_and_garbage_never_reaches_the_owner() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let phone = outbox_of(&w, &w.phone, 1).await;
    phone
        .park("01J00000000000000000000Q05", b"send-5")
        .await
        .unwrap();
    let stranger = BoxKey::generate();
    assert!(
        matches!(
            put_garbage(&w, &phone, &stranger).await,
            Err(MailboxError::Denied)
        ),
        "only the account's writer key puts"
    );
    let other_group = Outbox::new(
        w.client(&w.phone).await,
        w.mailbox().await,
        Sealer::new(2, Key::from_bytes([9; 32])),
        b"acct-1",
        &reply_seed(&[1; 32]),
    );
    assert_ne!(
        other_group.box_id(),
        phone.box_id(),
        "another key, another box"
    );
    let writer = BoxKey::derive(
        &account_key().derive("rowboat/blind/outbox/writer"),
        &phone.box_id(),
        baton_mailbox::BoxRole::Writer,
    );
    put_garbage(&w, &phone, &writer).await.unwrap();
    let owner = Owner {
        node: w.laptop.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    let laptop = outbox_of(&w, &w.laptop, 2).await;
    let d = laptop.drain(&owner).await.unwrap();
    assert_eq!((d.answered, d.dropped), (1, 1));
    assert_eq!(ledger.sent.load(Ordering::SeqCst), 1);
    let big = vec![0u8; phone.max_command() + 1];
    assert_eq!(
        phone.park("01J00000000000000000000Q06", &big).await,
        Err(ClientError::TooLarge)
    );
    assert_eq!(phone.park("", b"x").await, Err(ClientError::Sealed));
}

#[tokio::test]
async fn a_box_of_another_reader_cannot_be_reserved_and_revocation_closes_the_boxes() {
    let mut w = world().await;
    let phone = outbox_of(&w, &w.phone, 1).await;
    phone
        .park("01J00000000000000000000Q07", b"send-7")
        .await
        .unwrap();
    let reader = BoxKey::generate();
    let r = raw_put(
        &w,
        &w.phone,
        Body::ReserveBox {
            box_id: *phone.box_id().as_bytes(),
            reader: reader.public(),
            proof: reader.sign("rowboat/blind/reserve/1", b"anything"),
        },
    );
    assert!(r.is_err(), "a box id bound to another reader is refused");
    w.log
        .append(
            &w.laptop,
            GroupOp::RevokeNode {
                node: w.service.instance_key(),
            },
            Timestamp(T0),
        )
        .unwrap();
    let c = w.client(&w.laptop).await;
    assert!(catch_up(&c, &w.log, None).await.is_err());
    let now = (w.clock)();
    for id in w.service.released_boxes(64).unwrap() {
        let _ = w.drop_store.delete(&BoxId(id), now).await;
    }
    assert!(
        phone
            .park("01J00000000000000000000Q08", b"send-8")
            .await
            .is_err()
    );
    assert!(
        phone
            .park("01J00000000000000000000Q09", b"send-9")
            .await
            .is_err(),
        "the boxes cannot be reserved again for a deleted tenant"
    );
}

#[tokio::test]
async fn after_a_rotation_the_owner_drains_the_older_epochs_outbox() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let phone = outbox_of(&w, &w.phone, 1).await;
    phone
        .park("01J00000000000000000000Q10", b"send-10")
        .await
        .unwrap();
    let rotated = Sealer::new(3, Key::from_bytes([11; 32])).with_older(2, Key::from_bytes([7; 32]));
    let new_epoch = Outbox::new(
        w.client(&w.laptop).await,
        w.mailbox().await,
        rotated.clone(),
        b"acct-1",
        &reply_seed(&[2; 32]),
    );
    assert_ne!(new_epoch.box_id(), phone.box_id());
    let owner = Owner {
        node: w.laptop.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    assert_eq!(new_epoch.drain(&owner).await.unwrap().answered, 0);
    let older = Outbox::new(
        w.client(&w.laptop).await,
        w.mailbox().await,
        rotated.at(2).unwrap(),
        b"acct-1",
        &reply_seed(&[2; 32]),
    );
    assert_eq!(older.box_id(), phone.box_id());
    let d = older.drain(&owner).await.unwrap();
    assert_eq!((d.answered, d.undelivered), (1, 0));
    let issuer = Issuer::default();
    assert_eq!(phone.collect(&issuer).await.unwrap().settled, 1);
    assert!(rotated.at(7).is_none());
}

#[tokio::test]
async fn an_answer_for_a_reply_box_that_is_gone_is_counted() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let phone = outbox_of(&w, &w.phone, 1).await;
    phone
        .park("01J00000000000000000000Q11", b"send-11")
        .await
        .unwrap();
    phone.release_reply().await.unwrap();
    let owner = Owner {
        node: w.laptop.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    let laptop = outbox_of(&w, &w.laptop, 2).await;
    let d = laptop.drain(&owner).await.unwrap();
    assert_eq!((d.answered, d.undelivered), (1, 1));
    assert_eq!(ledger.sent.load(Ordering::SeqCst), 1);
}
