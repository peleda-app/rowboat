use super::*;
use crate::{Parking, Pending};

#[derive(Default)]
struct Instance {
    parked: Mutex<Vec<(AccountId, String, Vec<u8>)>>,
    blobs: Mutex<std::collections::BTreeMap<[u8; 32], Bytes>>,
    forgotten: Mutex<Vec<[u8; 32]>>,
    down: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl Parking for Instance {
    async fn park(
        &self,
        account: &AccountId,
        queue: &str,
        command: &[u8],
        blob: Option<Bytes>,
    ) -> Result<(), SyncError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(SyncError::Unreachable);
        }
        if let Some(b) = blob {
            self.blobs
                .lock()
                .unwrap()
                .insert(*BlobHash::of(&b).as_bytes(), b);
        }
        self.parked
            .lock()
            .unwrap()
            .push((account.clone(), queue.to_owned(), command.to_vec()));
        Ok(())
    }

    async fn parked_blob(&self, _: &AccountId, hash: &BlobHash) -> Option<Bytes> {
        self.blobs.lock().unwrap().get(hash.as_bytes()).cloned()
    }

    async fn forget(&self, _: &AccountId, hash: &BlobHash) {
        self.blobs.lock().unwrap().remove(hash.as_bytes());
        self.forgotten.lock().unwrap().push(*hash.as_bytes());
    }
}

const WAIT: Duration = Duration::from_secs(300);

fn parking(n: &Node) -> Arc<Instance> {
    let i = Arc::new(Instance::default());
    n.r.set_parking(Some((i.clone(), WAIT)));
    i
}

fn taken(i: &Instance) -> Vec<(AccountId, String, Vec<u8>)> {
    std::mem::take(&mut *i.parked.lock().unwrap())
}

fn parked_at(n: &Node, queue: &str) -> Option<i64> {
    n.r.pending()
        .into_iter()
        .find(|p: &Pending| p.queue == queue)
        .and_then(|p| p.parked_at)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_is_parked_after_the_wait_and_settled_through_the_instance_once() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    w.b.r.round().await;
    let instance = parking(&w.b);
    let (id, _) = parked(&w.b, &w.account, flags(&w.account)).await;
    assert_eq!(w.b.r.park_due().await, 0, "the owner may still answer");
    w.clock.advance(WAIT.as_millis() as i64 - 1);
    assert_eq!(w.b.r.park_due().await, 0, "not a millisecond early");
    w.clock.advance(1);
    assert_eq!(w.b.r.park_due().await, 1);
    assert_eq!(w.b.r.park_due().await, 0, "parked once");
    assert_eq!(parked_at(&w.b, id.as_str()), Some((w.clock.now())().0));
    let mut box_ = taken(&instance);
    assert_eq!(box_.len(), 1);
    let (account, queue, command) = box_.remove(0);
    assert_eq!((&account, queue.as_str()), (&w.account, id.as_str()));

    assert_eq!(
        w.b.r.answer_parked(&command).await,
        None,
        "a node that does not lead leaves it parked"
    );
    let first = w.a.r.answer_parked(&command).await.expect("answered");
    let again =
        w.a.r
            .answer_parked(&command)
            .await
            .expect("answered from the record");
    assert_eq!(pending(&w.a, &w.account).await.len(), 1, "run once");
    assert!(w.b.r.settle_parked(&w.account, &queue, &first).await);
    assert!(w.b.r.pending().is_empty());
    assert!(
        w.b.r.settle_parked(&w.account, &queue, &again).await,
        "a second answer for a settled command is taken"
    );
    assert!(w.b.host.settled.lock().unwrap().is_empty(), "applied");
    assert_eq!(w.b.r.park_due().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_parked_while_its_issuer_is_gone_runs_from_the_parked_blob() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    w.b.r.round().await;
    let instance = parking(&w.b);
    let message = Bytes::from_static(b"From: ada@example.com\r\nTo: bob@example.org\r\n\r\nhi\r\n");
    let blob =
        w.b.local
            .blobs
            .put(&tenant(), message.clone())
            .await
            .unwrap();
    w.b.r.detach().await;
    let id =
        w.b.r
            .submit(&w.account, send_body(blob, "ada@example.com"))
            .await
            .unwrap();
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(w.b.r.park_due().await, 1);
    let (_, queue, command) = taken(&instance).remove(0);
    w.hub.partition(&[&[w.a.m.node()], &[w.b.m.node()]]);
    w.a.r.set_parking(Some((instance.clone(), WAIT)));
    let answer = Arc::new(Mutex::new(None));
    eventually("the owner to run the parked send", || {
        let answer = answer.clone();
        let (r, command) = (w.a.r.clone(), command.clone());
        async move {
            let got = r.answer_parked(&command).await;
            let done = got.is_some();
            *answer.lock().unwrap() = got;
            done
        }
    })
    .await;
    let answer = answer.lock().unwrap().take();
    assert_eq!(
        w.a.local.blobs.get(&tenant(), &blob).await.unwrap(),
        Some(message),
        "the message came from the instance"
    );
    let queued = pending(&w.a, &w.account).await;
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, id);
    w.hub.heal();
    assert!(
        w.b.r
            .settle_parked(&w.account, &queue, &answer.unwrap())
            .await
    );
    assert_eq!(w.b.r.outbox_len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_during_a_drain_answers_from_the_moved_record() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    let c = third(&w).await;
    c.r.round().await;
    let instance = parking(&c);
    let (id, _) = parked(&c, &w.account, flags(&w.account)).await;
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(c.r.park_due().await, 1);
    let (_, queue, command) = taken(&instance).remove(0);
    assert!(
        w.a.r.answer_parked(&command).await.is_some(),
        "the first owner ran it, then went away before acknowledging"
    );
    let ring_a = keyring(&w.a, 1);
    let ring_b = keyring(&w.b, 2);
    holder_state(&w, &ring_a).await;
    let offer = crate::handover::export(
        &tenant(),
        &w.a.local,
        &ring_a,
        &w.a.m,
        &w.account,
        SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
    )
    .await
    .unwrap();
    assert_eq!(w.a.r.hand_over(&offer).await, 1);
    crate::handover::import(&tenant(), &w.b.local, &ring_b, &w.b.m, &offer)
        .await
        .unwrap();
    w.a.host.leads.lock().unwrap().remove(&w.account);
    w.b.host.leads.lock().unwrap().insert(w.account.clone());
    *w.b.host.about.lock().unwrap() = w.a.host.about.lock().unwrap().clone();
    let before = pending(&w.b, &w.account).await.len();
    let answer = w.b.r.answer_parked(&command).await.expect("answered");
    assert_eq!(
        pending(&w.b, &w.account).await.len(),
        before,
        "the next holder answers from the record and queues nothing again"
    );
    assert_eq!(
        get(&w.b, &format!("rowboat/cmdkeys/{}/{id}", w.account))
            .await
            .map(|k| serde_json::from_slice::<CmdKey>(&k).unwrap().state),
        Some(CmdState::Queued)
    );
    assert!(c.r.settle_parked(&w.account, &queue, &answer).await);
    assert_eq!(c.r.outbox_len(), 0);
    assert!(c.host.settled.lock().unwrap().is_empty(), "applied");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_garbage_and_misplaced_answers_settle_nothing() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    w.b.r.round().await;
    let instance = parking(&w.b);
    let (id, bytes) = parked(&w.b, &w.account, flags(&w.account)).await;
    let (other, other_bytes) = parked(&w.b, &w.account, flags(&w.account)).await;
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(w.b.r.park_due().await, 2);
    let _ = taken(&instance);
    let q = id.as_str();
    assert!(w.b.r.settle_parked(&w.account, q, b"garbage").await);
    let refusal = rowboat_group::wire::encode(&CmdMsg::Refused {
        reason: "expired".into(),
    });
    assert!(
        w.b.r
            .settle_parked(&acct("zzzzzzzzzzzzzzzzzzzzzzzzzzz"), q, &refusal)
            .await
    );
    assert!(
        w.b.r
            .settle_parked(&w.account, q, &rowboat_group::wire::encode(&CmdMsg::Later))
            .await
    );
    assert_eq!(w.b.r.outbox_len(), 2, "nothing settled");

    let result_for_other = w.a.r.answer_parked(&other_bytes).await.unwrap();
    assert!(w.b.r.settle_parked(&w.account, q, &result_for_other).await);
    assert_eq!(
        w.b.r.outbox_len(),
        2,
        "a result of another command settles nothing"
    );
    assert_eq!(
        parked_at(&w.b, q),
        None,
        "it is parked again after the wait"
    );
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(w.b.r.park_due().await, 1);
    assert_eq!(taken(&instance)[0].1, q);
    let right = w.a.r.answer_parked(&bytes).await.unwrap();
    assert!(w.b.r.settle_parked(&w.account, q, &right).await);
    assert!(
        w.b.r
            .settle_parked(&w.account, other.as_str(), &result_for_other)
            .await
    );
    assert_eq!(w.b.r.outbox_len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parking_survives_a_restart_and_a_down_instance_parks_later() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    w.b.r.round().await;
    let instance = parking(&w.b);
    instance.down.store(true, Ordering::SeqCst);
    let (id, _) = parked(&w.b, &w.account, flags(&w.account)).await;
    let (draft_queue, _) = {
        let entry = sealed(&w, "keep me", T0 as u64 + 1, None).await;
        w.b.r.save_draft(&w.account, entry, None).await.unwrap();
        let locals = w.b.r.local_drafts().await.unwrap();
        (locals[0].queue.clone().unwrap(), ())
    };
    w.clock
        .advance(WAIT.as_millis() as i64 + crate::drafts::DRAFT_TTL_MS / 2);
    assert_eq!(w.b.r.park_due().await, 0, "the instance is down");
    instance.down.store(false, Ordering::SeqCst);
    assert_eq!(w.b.r.park_due().await, 1, "draft saves are not parked");
    assert!(taken(&instance).iter().all(|(_, q, _)| *q != draft_queue));
    let at = parked_at(&w.b, id.as_str()).unwrap();
    w.b.r.detach().await;
    let again = Replication::new(
        tenant(),
        w.b.r.peers().clone(),
        w.b.local.clone(),
        w.b.local.clone(),
        Arc::new(LocalSignal::new()),
        w.b.host.clone(),
        w.clock.now(),
        config(),
    );
    again.load().await.unwrap();
    again.set_parking(Some((instance.clone(), WAIT)));
    assert_eq!(
        again
            .pending()
            .into_iter()
            .find(|p| p.queue == id.as_str())
            .and_then(|p| p.parked_at),
        Some(at)
    );
    assert_eq!(
        again.park_due().await,
        0,
        "not parked twice after a restart"
    );
}

fn settled(n: &Node) -> Vec<(String, Settled)> {
    n.host.settled.lock().unwrap().clone()
}

fn now(w: &World) -> i64 {
    (w.clock.now())().0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vuln_a_parked_command_the_owner_ran_before_it_expired_is_never_reported_failed() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    w.b.r.round().await;
    let instance = parking(&w.b);
    let (id, _) = parked(&w.b, &w.account, flags(&w.account)).await;
    let expires_at = w.b.r.pending()[0].expires_at;
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(w.b.r.park_due().await, 1);
    let (_, queue, command) = taken(&instance).remove(0);
    w.clock.advance(expires_at - 1 - now(&w));
    let answer = w.a.r.answer_parked(&command).await.expect("run at T-1");
    w.clock.advance(2);
    w.b.r.flush().await;
    assert_eq!(
        w.b.r.outbox_len(),
        1,
        "kept until a collect after the expiry"
    );
    assert!(settled(&w.b).is_empty(), "never reported expired");
    assert!(w.b.r.settle_parked(&w.account, &queue, &answer).await);
    w.b.r.collected(Timestamp(now(&w)));
    assert_eq!(w.b.r.outbox_len(), 0);
    assert!(settled(&w.b).is_empty(), "applied, as the owner ran it");
    assert_eq!(queue, id.as_str());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parked_command_nobody_answered_settles_uncertain_after_a_collect_or_the_grace() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    w.b.r.round().await;
    let _instance = parking(&w.b);
    let (id, _) = parked(&w.b, &w.account, flags(&w.account)).await;
    let expires_at = w.b.r.pending()[0].expires_at;
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(w.b.r.park_due().await, 1);
    w.clock.advance(expires_at + 1 - now(&w));
    w.b.r.flush().await;
    assert_eq!(w.b.r.outbox_len(), 1);
    w.b.r.collected(Timestamp(now(&w)));
    w.b.r.flush().await;
    assert_eq!(
        w.b.r.outbox_len(),
        1,
        "a collect within the owner's clock skew of the expiry may miss its answer"
    );
    w.clock.advance(baton_command::MAX_SKEW_MS);
    w.b.r.collected(Timestamp(now(&w)));
    w.b.r.flush().await;
    assert_eq!(w.b.r.outbox_len(), 0);
    assert_eq!(settled(&w.b), vec![(id.to_string(), Settled::Uncertain)]);

    let (again, _) = parked(&w.b, &w.account, flags(&w.account)).await;
    let expires_at = w.b.r.pending()[0].expires_at;
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(w.b.r.park_due().await, 1);
    w.clock
        .advance(expires_at + super::super::parking::PARKED_GRACE_MS - now(&w));
    w.b.r.flush().await;
    assert_eq!(w.b.r.outbox_len(), 1, "no collect since, within the grace");
    w.clock.advance(1);
    w.b.r.flush().await;
    assert_eq!(w.b.r.outbox_len(), 0);
    assert_eq!(
        settled(&w.b).last(),
        Some(&(again.to_string(), Settled::Uncertain)),
        "uncertain, never failed: the owner may have run it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parked_command_with_no_answer_is_parked_again() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    w.b.r.round().await;
    let instance = parking(&w.b);
    let (id, _) = parked(&w.b, &w.account, flags(&w.account)).await;
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(w.b.r.park_due().await, 1);
    let _ = taken(&instance);
    w.clock.advance(super::super::parking::REPARK_MIN_MS - 1);
    assert_eq!(w.b.r.park_due().await, 0);
    w.clock.advance(1);
    assert_eq!(
        w.b.r.park_due().await,
        1,
        "the outbox message or its answer may be lost"
    );
    assert_eq!(taken(&instance)[0].1, id.as_str());
    assert_eq!(parked_at(&w.b, id.as_str()), Some(now(&w)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vuln_an_unsigned_refusal_through_the_instance_settles_nothing() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    w.b.r.round().await;
    let instance = parking(&w.b);
    let (id, _) = parked(&w.b, &w.account, flags(&w.account)).await;
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(w.b.r.park_due().await, 1);
    let _ = taken(&instance);
    let refusal = rowboat_group::wire::encode(&CmdMsg::Refused {
        reason: "not_authorized".into(),
    });
    assert!(w.b.r.settle_parked(&w.account, id.as_str(), &refusal).await);
    assert_eq!(
        w.b.r.outbox_len(),
        1,
        "anyone holding the account key could write it"
    );
    assert!(settled(&w.b).is_empty());
    assert_eq!(parked_at(&w.b, id.as_str()), Some(now(&w)), "still parked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_refuses_a_parked_command_with_a_signed_result() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    w.b.r.round().await;
    let instance = parking(&w.b);
    let (id, _) = parked(&w.b, &w.account, flags(&w.account)).await;
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(w.b.r.park_due().await, 1);
    let (_, queue, command) = taken(&instance).remove(0);
    w.clock
        .advance(COMMAND_TTL_MS + baton_command::MAX_SKEW_MS + 1);
    let answer = w.a.r.answer_parked(&command).await.expect("refused");
    assert!(
        matches!(decode_msg(&answer), Ok(CmdMsg::Result { .. })),
        "a refusal through the instance is a signed result"
    );
    assert!(w.b.r.settle_parked(&w.account, &queue, &answer).await);
    assert_eq!(w.b.r.outbox_len(), 0);
    assert_eq!(
        settled(&w.b),
        vec![(
            id.to_string(),
            Settled::Failed {
                reason: "expired".into()
            }
        )]
    );
}

async fn answered(w: &World, command: Vec<u8>) -> Vec<u8> {
    let answer = Arc::new(Mutex::new(None));
    eventually("the owner to run the parked send", || {
        let answer = answer.clone();
        let (r, command) = (w.a.r.clone(), command.clone());
        async move {
            let got = r.answer_parked(&command).await;
            let done = got.is_some();
            *answer.lock().unwrap() = got;
            done
        }
    })
    .await;
    answer.lock().unwrap().take().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parked_blob_is_forgotten_once_no_command_carries_it() {
    let w = world().await;
    write(&w.a, &w.account, 1, 2, 2, 1).await;
    w.b.r.round().await;
    let instance = parking(&w.b);
    let message = Bytes::from_static(b"From: ada@example.com\r\nTo: bob@example.org\r\n\r\nhi\r\n");
    let blob =
        w.b.local
            .blobs
            .put(&tenant(), message.clone())
            .await
            .unwrap();
    w.b.r.detach().await;
    let first =
        w.b.r
            .submit(&w.account, send_body(blob, "ada@example.com"))
            .await
            .unwrap();
    let second =
        w.b.r
            .submit(&w.account, send_body(blob, "ada@example.com"))
            .await
            .unwrap();
    w.clock.advance(WAIT.as_millis() as i64);
    assert_eq!(w.b.r.park_due().await, 2);
    let parked_commands = taken(&instance);
    let command = |q: &CommandId| {
        parked_commands
            .iter()
            .find(|(_, queue, _)| queue == q.as_str())
            .unwrap()
            .2
            .clone()
    };
    w.a.r.set_parking(Some((instance.clone(), WAIT)));
    let answer = answered(&w, command(&first)).await;
    assert!(
        w.b.r
            .settle_parked(&w.account, first.as_str(), &answer)
            .await
    );
    assert!(
        instance.forgotten.lock().unwrap().is_empty(),
        "another parked send still carries it"
    );
    let answer = answered(&w, command(&second)).await;
    assert!(
        w.b.r
            .settle_parked(&w.account, second.as_str(), &answer)
            .await
    );
    assert_eq!(
        instance.forgotten.lock().unwrap().as_slice(),
        &[*blob.as_bytes()]
    );
    assert!(instance.blobs.lock().unwrap().is_empty());
}
