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
    let c = collect(&phone, &issuer).await;
    assert_eq!(c.settled, 2);
    let got = issuer.got.lock().unwrap().clone();
    assert!(
        got.iter()
            .all(|(q, r)| q == "01J00000000000000000000Q01" && r == b"applied:send-1")
    );
    assert_eq!(collect(&phone, &issuer).await.settled, 0);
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
    collect(&phone, &issuer).await;
    assert_eq!(issuer.got.lock().unwrap()[0].1, b"applied:send-3");
}

#[tokio::test]
async fn concurrent_drains_answer_and_settle_every_command_and_leave_dedup_to_the_handler() {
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
    w.faulty.yields.store(true, Ordering::SeqCst);
    let (x, y) = tokio::join!(laptop.drain(&a), tablet.drain(&b));
    w.faulty.yields.store(false, Ordering::SeqCst);
    let (x, y) = (x.unwrap(), y.unwrap());
    let answered = x.answered + y.answered;
    assert!(answered >= 10);
    assert_eq!(x.undelivered + y.undelivered, 0);
    assert_eq!(
        ledger.sent.load(Ordering::SeqCst),
        10,
        "the handler's record keeps each command to one send"
    );
    let issuer = Issuer::default();
    let mut settled = 0;
    loop {
        let c = collect(&phone, &issuer).await;
        assert_eq!((c.dropped, c.left), (0, 0));
        if c.settled == 0 {
            break;
        }
        settled += c.settled;
    }
    assert_eq!(
        settled, answered,
        "every answer, duplicates too, is settled and acknowledged"
    );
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
    assert_eq!(collect(&phone, &issuer).await.left, 1);
    issuer.refuse.store(false, Ordering::SeqCst);
    assert_eq!(collect(&phone, &issuer).await.settled, 1);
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
    let other_group = outbox_with(
        &w,
        &w.phone,
        Sealer::new(2, Key::from_bytes([9; 32])),
        b"acct-1",
        phone.replies().clone(),
    )
    .await;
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
    let laptop_replies = replies_of(&w, &w.laptop, 2).await;
    let new_epoch = outbox_with(
        &w,
        &w.laptop,
        rotated.clone(),
        b"acct-1",
        laptop_replies.clone(),
    )
    .await;
    assert_ne!(new_epoch.box_id(), phone.box_id());
    let owner = Owner {
        node: w.laptop.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    assert_eq!(new_epoch.drain(&owner).await.unwrap().answered, 0);
    let older = outbox_with(
        &w,
        &w.laptop,
        rotated.at(2).unwrap(),
        b"acct-1",
        laptop_replies,
    )
    .await;
    assert_eq!(older.box_id(), phone.box_id());
    let d = older.drain(&owner).await.unwrap();
    assert_eq!((d.answered, d.undelivered), (1, 0));
    let issuer = Issuer::default();
    assert_eq!(collect(&phone, &issuer).await.settled, 1);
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
    phone.replies().release().await.unwrap();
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

struct FullBox {
    inner: Arc<dyn Mailbox>,
    full: BoxId,
}

#[async_trait]
impl Mailbox for FullBox {
    fn limits(&self) -> baton_mailbox::MailboxLimits {
        self.inner.limits()
    }

    async fn create(
        &self,
        id: &BoxId,
        policy: &baton_mailbox::BoxPolicy,
        reader: &BoxKey,
        admission: &baton_mailbox::Admission,
    ) -> Result<(), MailboxError> {
        self.inner.create(id, policy, reader, admission).await
    }

    async fn put(
        &self,
        id: &BoxId,
        writer: &BoxKey,
        bytes: Bytes,
    ) -> Result<baton_mailbox::MessageId, MailboxError> {
        if *id == self.full {
            return Err(MailboxError::Quota);
        }
        self.inner.put(id, writer, bytes).await
    }

    async fn take(
        &self,
        id: &BoxId,
        reader: &BoxKey,
        after: Option<baton_mailbox::MessageId>,
        max: u32,
        wait: std::time::Duration,
    ) -> Result<Vec<baton_mailbox::Message>, MailboxError> {
        self.inner.take(id, reader, after, max, wait).await
    }

    async fn ack(
        &self,
        id: &BoxId,
        reader: &BoxKey,
        up_to: baton_mailbox::MessageId,
    ) -> Result<(), MailboxError> {
        self.inner.ack(id, reader, up_to).await
    }

    async fn set_writers(
        &self,
        id: &BoxId,
        reader: &BoxKey,
        writers: &[PublicKey],
    ) -> Result<(), MailboxError> {
        self.inner.set_writers(id, reader, writers).await
    }

    async fn delete_box(&self, id: &BoxId, reader: &BoxKey) -> Result<(), MailboxError> {
        self.inner.delete_box(id, reader).await
    }
}

#[tokio::test]
async fn a_full_reply_box_does_not_hold_up_another_issuers_command() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let phone = outbox_of(&w, &w.phone, 1).await;
    let tablet = outbox_of(&w, &w.tablet, 3).await;
    phone
        .park("01J00000000000000000000Q20", b"send-20")
        .await
        .unwrap();
    tablet
        .park("01J00000000000000000000Q21", b"send-21")
        .await
        .unwrap();
    let full: Arc<dyn Mailbox> = Arc::new(FullBox {
        inner: w.mailbox().await,
        full: phone.replies().box_id(),
    });
    let laptop = Outbox::new(
        w.client(&w.laptop).await,
        full,
        account_key(),
        b"acct-1",
        replies_of(&w, &w.laptop, 2).await,
    );
    let owner = Owner {
        node: w.laptop.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    let d = laptop.drain(&owner).await.unwrap();
    assert_eq!((d.answered, d.undelivered, d.left), (2, 1, 0));
    assert_eq!(ledger.sent.load(Ordering::SeqCst), 2);
    let issuer = Issuer::default();
    assert_eq!(collect(&tablet, &issuer).await.settled, 1);
    assert_eq!(issuer.got.lock().unwrap()[0].1, b"applied:send-21");
    assert_eq!(
        laptop.drain(&owner).await.unwrap().answered,
        0,
        "acknowledged"
    );
}

#[tokio::test]
async fn a_lapsed_tenant_still_drains_and_collects_after_a_restart() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let phone = outbox_of(&w, &w.phone, 1).await;
    phone
        .park("01J00000000000000000000Q22", b"send-22")
        .await
        .unwrap();
    w.faulty.set(|b| match b {
        Body::ReserveBox { .. } | Body::Put { .. } => Fault::Refuse(BlindError::Lapsed),
        _ => Fault::Pass,
    });
    let laptop = outbox_of(&w, &w.laptop, 2).await;
    let owner = Owner {
        node: w.laptop.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    let d = laptop.drain(&owner).await.unwrap();
    assert_eq!((d.answered, d.undelivered), (1, 0));
    let restarted = outbox_of(&w, &w.phone, 1).await;
    let issuer = Issuer::default();
    assert_eq!(collect(&restarted, &issuer).await.settled, 1);
    assert_eq!(
        restarted
            .park("01J00000000000000000000Q23", b"send-23")
            .await,
        Err(ClientError::Refused(BlindError::Lapsed)),
        "parking is a write"
    );
}

#[tokio::test]
async fn five_accounts_on_three_devices_fit_the_box_quota_across_a_rotation() {
    let w = world().await;
    let ledger = Ledger::new(&w.laptop);
    let devices = [(&w.laptop, 2u8), (&w.phone, 1), (&w.tablet, 3)];
    let mut replies = Vec::new();
    for (node, seed) in devices {
        replies.push(replies_of(&w, node, seed).await);
    }
    let key = |acct: u8, epoch: u64| {
        Key::from_bytes([acct.wrapping_mul(16).wrapping_add(epoch as u8); 32])
    };
    let scopes: Vec<Vec<u8>> = (0..5u8).map(|a| format!("acct-{a}").into_bytes()).collect();
    for (a, scope) in scopes.iter().enumerate() {
        for (d, (node, _)) in devices.iter().enumerate() {
            outbox_with(
                &w,
                node,
                Sealer::new(2, key(a as u8, 2)),
                scope,
                replies[d].clone(),
            )
            .await
            .park(&format!("01J0000000000000000000A{a}D{d}"), b"old")
            .await
            .unwrap();
        }
    }
    let c = w.client(&w.laptop).await;
    assert_eq!(c.usage().await.unwrap().boxes, 5 + 3);
    for (a, scope) in scopes.iter().enumerate() {
        let rotated = Sealer::new(3, key(a as u8, 3)).with_older(2, key(a as u8, 2));
        for (d, (node, _)) in devices.iter().enumerate() {
            outbox_with(&w, node, rotated.clone(), scope, replies[d].clone())
                .await
                .park(&format!("01J0000000000000000000B{a}D{d}"), b"new")
                .await
                .unwrap();
        }
    }
    assert_eq!(c.usage().await.unwrap().boxes, 2 * 5 + 3);
    let owner = Owner {
        node: w.laptop.public(),
        ledger: ledger.clone(),
        ignore_lease: false,
    };
    for (a, scope) in scopes.iter().enumerate() {
        let rotated = Sealer::new(3, key(a as u8, 3)).with_older(2, key(a as u8, 2));
        let older = outbox_with(
            &w,
            &w.laptop,
            rotated.at(2).unwrap(),
            scope,
            replies[0].clone(),
        )
        .await;
        let d = older.drain(&owner).await.unwrap();
        assert_eq!((d.answered, d.left, d.undelivered), (3, 0, 0));
        older.release().await.unwrap();
        let current = outbox_with(&w, &w.laptop, rotated, scope, replies[0].clone()).await;
        assert_eq!(current.drain(&owner).await.unwrap().answered, 3);
    }
    assert_eq!(c.usage().await.unwrap().boxes, 5 + 3);
    let sealers: Vec<Sealer> = (0..5u8)
        .map(|a| Sealer::new(3, key(a, 3)).with_older(2, key(a, 2)))
        .collect();
    let accounts: Vec<(&[u8], &Sealer)> = scopes
        .iter()
        .map(Vec::as_slice)
        .zip(sealers.iter())
        .collect();
    let issuer = AnyAccount::default();
    let got = replies[1].collect(&accounts, &issuer).await.unwrap();
    assert_eq!((got.settled, got.dropped, got.left), (10, 0, 0));
    let only_one = replies[2].collect(&accounts[..1], &issuer).await.unwrap();
    assert_eq!(
        (only_one.settled, only_one.dropped),
        (2, 8),
        "answers under accounts not given are removed"
    );
}

#[derive(Default)]
struct AnyAccount {
    got: std::sync::Mutex<Vec<(Vec<u8>, String)>>,
}

#[async_trait]
impl Settle for AnyAccount {
    async fn settle(&self, scope: &[u8], queue: &str, _: &[u8]) -> bool {
        self.got
            .lock()
            .unwrap()
            .push((scope.to_vec(), queue.to_owned()));
        true
    }
}
