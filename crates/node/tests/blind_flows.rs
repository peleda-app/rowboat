//! The node's own flows through the blind sync instance (docs/BLIND.md, "The node's side"), on
//! tokio's paused clock: a send parked while its owner is offline runs once when the owner is
//! back, a draft typed while the owner is away reaches its index, a new device catches up from a
//! journal snapshot without a peer, and a device joins by a short code while wrong codes burn it.

mod common;

use std::sync::Arc;
use std::time::Duration;

use baton_core::Timestamp;
use baton_drop::admission::{AdmissionConfig, BoxGate};
use baton_drop::{DropConfig, DropService, MemoryDropStore};
use baton_identity::{Identity, PublicKey};
use baton_keys::KemSecret;
use baton_lease::NodeClass;
use baton_mailbox::{BoxId, Mailbox};
use baton_mailbox_memory::MemoryMailbox;
use futures::StreamExt;
use rowboat_api::*;
use rowboat_blind::{BlindConfig, BlindService, Instance, MemoryStore, TicketPolicy};
use rowboat_blind_client::{InProcess, Transport};
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_memory::MemoryEndpoints;
use rowboat_node::BlindSync;
use rowboat_node::testing::{
    FakeProviders, Spec, TestNode, group_timing, phone_timing, reopen_as_with_blind,
    test_node_as_with_blind,
};

use common::{add, seed, until, within};

const REALM: &str = "sync.example.com";

fn log() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

struct Gate(Arc<BlindService>);

impl BoxGate for Gate {
    fn admits(&self, id: &BoxId, reader: &PublicKey, _: Timestamp) -> bool {
        self.0.box_admits(id.as_bytes(), reader)
    }
}

async fn instance() -> (Arc<BlindService>, BlindSync) {
    let clock: rowboat_blind::Clock = Arc::new(Timestamp::now);
    let service = Arc::new(
        BlindService::new(
            Arc::new(MemoryStore::new()),
            BlindConfig::new(REALM),
            Instance::new(Identity::generate(), KemSecret::generate().public()),
            TicketPolicy::Open,
            clock.clone(),
            Arc::new(|b: &mut [u8]| getrandom::fill(b).unwrap()),
        )
        .unwrap(),
    );
    let drop = Arc::new(
        DropService::new(
            Arc::new(MemoryDropStore::new()),
            DropConfig::new(
                REALM,
                AdmissionConfig::closed().with_gate(Arc::new(Gate(service.clone()))),
            ),
            clock.clone(),
        )
        .unwrap(),
    );
    let mailbox: Arc<dyn Mailbox> = Arc::new(MemoryMailbox::over(drop, clock).await.unwrap());
    let transport: Arc<dyn Transport> = Arc::new(InProcess(service.clone()));
    (
        service,
        BlindSync {
            transport,
            mailbox,
            realm: REALM.into(),
        },
    )
}

fn spec(class: NodeClass, fakes: &FakeProviders, endpoints: &Arc<dyn Endpoints>) -> Spec {
    Spec {
        class,
        fakes: fakes.clone(),
        endpoints: endpoints.clone(),
        timing: if class == NodeClass::Phone {
            phone_timing()
        } else {
            group_timing()
        },
        on_wipe: None,
        lock: None,
    }
}

fn confirm_next(on: &TestNode) -> tokio::task::JoinHandle<bool> {
    let api = on.node.api();
    let mut events = api.group_events();
    tokio::spawn(async move {
        while let Some(e) = events.next().await {
            if let GroupEvent::PairingCheck {
                pairing,
                confirm: true,
                ..
            } = e
            {
                return api.confirm_pairing(&pairing, true).await.is_ok();
            }
        }
        false
    })
}

async fn rebuilt(t: &mut TestNode, spec: &Spec, blind: &BlindSync) {
    t.node.shutdown().await;
    let node = reopen_as_with_blind(&t.dir, &t.keystore, spec, blind.clone())
        .await
        .unwrap();
    let old = std::mem::replace(&mut t.node, node);
    drop(old);
}

async fn join(inviter: &TestNode, joiner: &mut TestNode, spec: &Spec, blind: &BlindSync) {
    let answer = confirm_next(inviter);
    let invite = inviter.node.api().create_invite().await.unwrap();
    joiner
        .node
        .api()
        .accept_invite(&invite.qr, None)
        .await
        .unwrap();
    assert!(answer.await.unwrap());
    rebuilt(joiner, spec, blind).await;
}

fn key(t: &TestNode) -> PublicKey {
    PublicKey::from_node_id(&baton_core::NodeId::new(t.node.node_id()).unwrap()).unwrap()
}

async fn count(api: &dyn NodeApi, account: &AccountId) -> usize {
    api.list_messages(ListQuery {
        scope: Scope::All {
            account: Some(account.clone()),
        },
        unread_only: false,
        cursor: None,
        limit: 200,
    })
    .await
    .map(|p| p.items.len())
    .unwrap_or_default()
}

async fn shows(t: &TestNode, account: &AccountId, n: usize) {
    let api = t.node.api();
    let what = format!("{n} messages to show on {}", t.node.node_id());
    until(&what, || async { count(&*api, account).await >= n }).await;
}

fn draft(account: &AccountId, subject: &str, text: &str) -> Draft {
    Draft {
        id: None,
        account: account.clone(),
        to: vec![Recipient {
            name: None,
            address: EmailAddress::new("sam@example.org").unwrap(),
        }],
        cc: vec![],
        bcc: vec![],
        subject: subject.into(),
        text: text.into(),
        reply: None,
        attachments: vec![],
        cursor: None,
        revision: 0,
    }
}

struct Two {
    memory: MemoryEndpoints,
    fakes: FakeProviders,
    blind: BlindSync,
    desktop_spec: Spec,
    desktop: TestNode,
    phone: TestNode,
    account: AccountId,
}

/// A desktop that leads an account and a phone in its group, both with the instance, blind sync
/// turned on by the desktop.
async fn two() -> Two {
    two_with_undo(0).await
}

async fn two_with_undo(desktop_undo_ms: i64) -> Two {
    let memory = MemoryEndpoints::new();
    let endpoints: Arc<dyn Endpoints> = Arc::new(memory.clone());
    let fakes = FakeProviders::new();
    let (_, blind) = instance().await;
    let mut desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    desktop_spec.timing.undo_ms = desktop_undo_ms;
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let desktop = test_node_as_with_blind(&desktop_spec, blind.clone())
        .await
        .unwrap();
    seed(&desktop, "ada", "INBOX", 3).await;
    let account = add(&desktop, "ada").await;
    shows(&desktop, &account, 3).await;
    let mut phone = test_node_as_with_blind(&phone_spec, blind.clone())
        .await
        .unwrap();
    join(&desktop, &mut phone, &phone_spec, &blind).await;
    shows(&phone, &account, 3).await;
    until("the desktop to lead", || async {
        desktop.node.leads(&account)
    })
    .await;
    let on = desktop.node.api().enable_blind_sync(None).await.unwrap();
    assert_eq!(on.state, BlindState::Active);
    let phone_api = phone.node.api();
    until("the phone to learn of the instance", || async {
        phone_api
            .blind_sync_status()
            .await
            .is_ok_and(|s| s.state == BlindState::Active)
    })
    .await;
    Two {
        memory,
        fakes,
        blind,
        desktop_spec,
        desktop,
        phone,
        account,
    }
}

async fn sent_mailbox(t: &TestNode, account: &AccountId) {
    let api = t.node.api();
    until("the Sent mailbox", || async {
        api.list_mailboxes(account)
            .await
            .unwrap_or_default()
            .iter()
            .any(|m| m.role == Some(MailboxRole::Sent))
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_send_parked_while_the_owner_is_offline_runs_once_when_it_is_back() {
    log();
    let mut t = two().await;
    sent_mailbox(&t.phone, &t.account).await;
    let (desktop, phone) = (key(&t.desktop), key(&t.phone));
    t.memory.hub().partition(&[&[desktop], &[phone]]);
    t.desktop.node.kill_for_tests().await;

    let phone_api = t.phone.node.api();
    let mut events = phone_api.events();
    let sent = phone_api
        .send(draft(&t.account, "Parked", "Sent once from the phone."))
        .await
        .unwrap();
    let sends = || async {
        phone_api
            .outbox_holds()
            .await
            .unwrap()
            .into_iter()
            .filter(|h| h.send)
            .collect::<Vec<_>>()
    };
    let holds = sends().await;
    assert_eq!(holds.len(), 1);
    assert!(holds[0].send && holds[0].command == sent.command);
    assert_eq!(holds[0].parked_at, None, "it waits on the phone first");
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(
        sends().await[0].parked_at,
        None,
        "not parked before the takeover delay"
    );
    until("the phone to park the send", || async {
        sends().await.first().is_some_and(|h| h.parked_at.is_some())
    })
    .await;
    assert!(t.fakes.sender().deliveries().is_empty());

    let desktop = reopen_as_with_blind(
        &t.desktop.dir,
        &t.desktop.keystore,
        &t.desktop_spec,
        t.blind.clone(),
    )
    .await
    .unwrap();
    let old = std::mem::replace(&mut t.desktop.node, desktop);
    drop(old);
    until("the owner back to run the parked send", || async {
        !t.fakes.sender().deliveries().is_empty()
    })
    .await;
    t.memory.hub().heal();
    let outcome = within("the send to settle on the phone", async {
        while let Some(e) = events.next().await {
            if let NodeEvent::SendSettled {
                command, outcome, ..
            } = e
                && command == sent.command
                && !matches!(outcome, SendOutcome::Waiting { .. })
            {
                return outcome;
            }
        }
        panic!("events ended");
    })
    .await;
    assert_eq!(outcome, SendOutcome::Sent { refused: 0 });
    until("the phone's outbox to empty", || async {
        sends().await.is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        t.fakes.sender().deliveries().len(),
        1,
        "parked, delivered again on heal, sent once"
    );
}

async fn held(api: &dyn NodeApi, ours: &[CommandId]) -> Vec<(String, bool, Option<i64>)> {
    let mut h: Vec<(String, bool, Option<i64>)> = api
        .outbox_holds()
        .await
        .unwrap()
        .into_iter()
        .filter(|h| h.send || ours.contains(&h.command))
        .map(|h| (h.command.to_string(), h.send, h.parked_at))
        .collect();
    h.sort();
    h
}

#[tokio::test(start_paused = true)]
async fn held_sends_survive_a_restart_of_the_device_with_their_state_and_settle_once() {
    log();
    let mut t = two().await;
    sent_mailbox(&t.phone, &t.account).await;
    t.memory
        .hub()
        .partition(&[&[key(&t.desktop)], &[key(&t.phone)]]);
    t.desktop.node.kill_for_tests().await;

    let phone_api = t.phone.node.api();
    let parked = phone_api
        .send(draft(&t.account, "Parked", "Parked before the restart."))
        .await
        .unwrap();
    until("the phone to park the first send", || async {
        phone_api
            .outbox_holds()
            .await
            .unwrap()
            .iter()
            .any(|h| h.command == parked.command && h.parked_at.is_some())
    })
    .await;
    let queued = phone_api
        .send(draft(&t.account, "Queued", "Queued before the restart."))
        .await
        .unwrap();
    let ours = [parked.command.clone(), queued.command.clone()];
    let before = held(&*phone_api, &ours).await;
    assert_eq!(before.len(), 2);
    assert!(before.iter().all(|(_, send, _)| *send));
    let state = |c: &CommandId| {
        before
            .iter()
            .find(|(id, _, _)| id == c.as_str())
            .map(|(_, _, at)| *at)
            .unwrap()
    };
    assert!(state(&parked.command).is_some());
    assert_eq!(
        state(&queued.command),
        None,
        "the second still waits on the phone"
    );
    drop(phone_api);

    let endpoints: Arc<dyn Endpoints> = Arc::new(t.memory.clone());
    let phone_spec = spec(NodeClass::Phone, &t.fakes, &endpoints);
    rebuilt(&mut t.phone, &phone_spec, &t.blind).await;
    let phone_api = t.phone.node.api();
    let mut events = phone_api.events();
    assert_eq!(
        held(&*phone_api, &ours).await,
        before,
        "both sends are still held as sends, in the state they had"
    );

    let desktop = reopen_as_with_blind(
        &t.desktop.dir,
        &t.desktop.keystore,
        &t.desktop_spec,
        t.blind.clone(),
    )
    .await
    .unwrap();
    let old = std::mem::replace(&mut t.desktop.node, desktop);
    drop(old);
    t.memory.hub().heal();
    let settled = within("both sends to settle on the phone", async {
        let mut settled = Vec::new();
        while let Some(e) = events.next().await {
            if let NodeEvent::SendSettled {
                command, outcome, ..
            } = e
                && !matches!(outcome, SendOutcome::Waiting { .. })
            {
                settled.push((command.to_string(), outcome));
                if settled.len() == 2 {
                    return settled;
                }
            }
        }
        panic!("events ended");
    })
    .await;
    let mut ids: Vec<&str> = settled.iter().map(|(c, _)| c.as_str()).collect();
    ids.sort();
    let mut want = vec![parked.command.as_str(), queued.command.as_str()];
    want.sort();
    assert_eq!(ids, want);
    assert!(
        settled
            .iter()
            .all(|(_, o)| *o == SendOutcome::Sent { refused: 0 })
    );
    until("the phone's outbox to empty", || async {
        held(&*phone_api, &ours).await.is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(t.fakes.sender().deliveries().len(), 2, "each sent once");
    let mut again = 0;
    while let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(10), events.next()).await {
        if let NodeEvent::SendSettled { outcome, .. } = e
            && !matches!(outcome, SendOutcome::Waiting { .. })
        {
            again += 1;
        }
    }
    assert_eq!(again, 0, "each settles once");
}

#[tokio::test(start_paused = true)]
async fn a_send_the_owner_accepted_still_settles_as_a_send_after_the_device_restarts() {
    log();
    let mut t = two_with_undo(20_000).await;
    sent_mailbox(&t.phone, &t.account).await;
    let phone_api = t.phone.node.api();
    let queued = phone_api
        .send(draft(
            &t.account,
            "Accepted",
            "Accepted before the restart.",
        ))
        .await
        .unwrap();
    let ours = [queued.command.clone()];
    until("the owner to accept the send", || async {
        held(&*phone_api, &ours).await.is_empty()
    })
    .await;
    assert!(
        t.fakes.sender().deliveries().is_empty(),
        "still in the undo window"
    );
    drop(phone_api);

    let endpoints: Arc<dyn Endpoints> = Arc::new(t.memory.clone());
    let phone_spec = spec(NodeClass::Phone, &t.fakes, &endpoints);
    rebuilt(&mut t.phone, &phone_spec, &t.blind).await;
    let phone_api = t.phone.node.api();
    let mut events = phone_api.events();
    assert!(
        t.fakes.sender().deliveries().is_empty(),
        "restarted before the send ran"
    );

    let mut commands = 0;
    let outcome = within("the send to settle on the phone", async {
        while let Some(e) = events.next().await {
            match e {
                NodeEvent::SendSettled {
                    command, outcome, ..
                } if command == queued.command
                    && !matches!(outcome, SendOutcome::Waiting { .. }) =>
                {
                    return outcome;
                }
                NodeEvent::CommandSettled { command, .. } if command == queued.command => {
                    commands += 1;
                }
                _ => {}
            }
        }
        panic!("events ended");
    })
    .await;
    assert_eq!(outcome, SendOutcome::Sent { refused: 0 });
    tokio::time::sleep(Duration::from_secs(60)).await;
    while let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(10), events.next()).await {
        match e {
            NodeEvent::CommandSettled { command, .. } if command == queued.command => {
                commands += 1;
            }
            NodeEvent::SendSettled {
                command, outcome, ..
            } if command == queued.command => {
                panic!("settled again: {outcome:?}");
            }
            _ => {}
        }
    }
    assert_eq!(commands, 0, "never settled as a plain command");
    assert_eq!(t.fakes.sender().deliveries().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_parked_send_frees_its_blob_on_the_instance_once_it_settles() {
    log();
    let mut t = two().await;
    sent_mailbox(&t.phone, &t.account).await;
    t.memory
        .hub()
        .partition(&[&[key(&t.desktop)], &[key(&t.phone)]]);
    t.desktop.node.kill_for_tests().await;
    let phone_api = t.phone.node.api();
    let before = t.phone.node.blind_bytes_for_tests().await.unwrap();
    let text: String = (0..300_000u32)
        .map(|i| char::from(b'a' + (i.wrapping_mul(7919) % 26) as u8))
        .collect();
    let sent = phone_api
        .send(draft(&t.account, "Large", &text))
        .await
        .unwrap();
    until("the phone to park the send", || async {
        phone_api
            .outbox_holds()
            .await
            .unwrap()
            .iter()
            .any(|h| h.command == sent.command && h.parked_at.is_some())
    })
    .await;
    let parked = t.phone.node.blind_bytes_for_tests().await.unwrap();
    assert!(
        parked >= before + 300_000,
        "the message waits on the instance"
    );

    let desktop = reopen_as_with_blind(
        &t.desktop.dir,
        &t.desktop.keystore,
        &t.desktop_spec,
        t.blind.clone(),
    )
    .await
    .unwrap();
    let old = std::mem::replace(&mut t.desktop.node, desktop);
    drop(old);
    until("the owner back to run the parked send", || async {
        !t.fakes.sender().deliveries().is_empty()
    })
    .await;
    until("the phone's outbox to empty", || async {
        phone_api
            .outbox_holds()
            .await
            .unwrap()
            .iter()
            .all(|h| h.command != sent.command)
    })
    .await;
    until("the parked message to leave the instance", || async {
        t.phone
            .node
            .blind_bytes_for_tests()
            .await
            .is_some_and(|now| now + 250_000 <= parked)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_draft_typed_while_the_owner_is_away_reaches_its_index() {
    log();
    let mut t = two().await;
    t.memory
        .hub()
        .partition(&[&[key(&t.desktop)], &[key(&t.phone)]]);
    t.desktop.node.kill_for_tests().await;
    let phone_api = t.phone.node.api();
    let id = phone_api
        .save_draft(draft(
            &t.account,
            "Harbour lunch",
            "Friday at noon, by the boats.",
        ))
        .await
        .unwrap();
    until("the phone to mirror the draft", || async {
        t.phone.node.mirrored_for_tests(id.as_str()).is_some()
    })
    .await;
    t.phone.node.shutdown().await;

    let desktop = reopen_as_with_blind(
        &t.desktop.dir,
        &t.desktop.keystore,
        &t.desktop_spec,
        t.blind.clone(),
    )
    .await
    .unwrap();
    let old = std::mem::replace(&mut t.desktop.node, desktop);
    drop(old);
    let api = t.desktop.node.api();
    until("the owner to merge the draft from the instance", || async {
        api.list_drafts()
            .await
            .unwrap_or_default()
            .iter()
            .any(|d| d.id == id)
    })
    .await;
    let back = api.get_draft(&id).await.unwrap();
    assert_eq!(back.subject, "Harbour lunch");
    assert_eq!(back.text, "Friday at noon, by the boats.");

    assert!(api.delete_draft(&id).await.unwrap());
    until("the tombstone to reach the instance", || async {
        t.desktop
            .node
            .mirrored_for_tests(id.as_str())
            .is_some_and(|r| r > back.revision)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        api.list_drafts().await.unwrap().iter().all(|d| d.id != id),
        "the merge never brings a deleted draft back"
    );
}

#[tokio::test(start_paused = true)]
async fn a_new_device_catches_up_from_a_snapshot_without_a_peer() {
    let memory = MemoryEndpoints::new();
    let endpoints: Arc<dyn Endpoints> = Arc::new(memory.clone());
    let fakes = FakeProviders::new();
    let (_, blind) = instance().await;
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let desktop = test_node_as_with_blind(&desktop_spec, blind.clone())
        .await
        .unwrap();
    seed(&desktop, "ada", "INBOX", 12).await;
    let account = add(&desktop, "ada").await;
    shows(&desktop, &account, 12).await;
    desktop.node.api().enable_blind_sync(None).await.unwrap();
    let (seq, _, _) = desktop.node.head_for_tests(&account).await;
    until("the leader to write a snapshot", || async {
        desktop.node.snapshot_for_tests(&account) == Some(seq)
    })
    .await;

    let mut phone = test_node_as_with_blind(&phone_spec, blind.clone())
        .await
        .unwrap();
    let answer = confirm_next(&desktop);
    let invite = desktop.node.api().create_invite().await.unwrap();
    phone
        .node
        .api()
        .accept_invite(&invite.qr, None)
        .await
        .unwrap();
    assert!(answer.await.unwrap());
    phone.node.shutdown().await;
    memory.hub().partition(&[&[key(&desktop)], &[key(&phone)]]);
    rebuilt(&mut phone, &phone_spec, &blind).await;
    until("the new device to install the snapshot", || async {
        phone.node.head_for_tests(&account).await.0 == seq
    })
    .await;
    let caught = phone.node.journal_head_for_tests(&account).await;
    until(
        "the leader to claim a token under the group's arbiter",
        || async { desktop.node.journal_head_for_tests(&account).await.fence > caught.fence },
    )
    .await;
    let leader = desktop.node.journal_head_for_tests(&account).await;
    assert_eq!(
        (caught.seq, &caught.tip),
        (leader.seq, &leader.tip),
        "the same journal, from the instance alone"
    );
    assert!(
        caught.check_successor(&leader).is_ok(),
        "the leader's head follows the installed one, whatever token it claimed since"
    );
    assert!(!phone.node.leads(&account));
}

#[tokio::test(start_paused = true)]
async fn a_device_joins_by_a_short_code_and_wrong_codes_burn_it() {
    let memory = MemoryEndpoints::new();
    let endpoints: Arc<dyn Endpoints> = Arc::new(memory.clone());
    let fakes = FakeProviders::new();
    let (_, blind) = instance().await;
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let desktop = test_node_as_with_blind(&desktop_spec, blind.clone())
        .await
        .unwrap();
    let api = desktop.node.api();
    let plain = api.create_invite().await.unwrap();
    assert_eq!(
        plain.short_code, None,
        "no code before the group uses the instance"
    );
    api.cancel_invite(&plain.invite).await.unwrap();
    api.enable_blind_sync(None).await.unwrap();

    let invite = api.create_invite().await.unwrap();
    let code = invite.short_code.clone().expect("a short code");
    assert_eq!(invite.address, None);
    let mut phone = test_node_as_with_blind(&phone_spec, blind.clone())
        .await
        .unwrap();
    let phone_api = phone.node.api();
    assert_eq!(
        phone_api.inspect_invite(&code, None).await.unwrap().kind,
        InviteKind::Device
    );
    let last = code.chars().last().unwrap();
    let wrong = format!(
        "{}{}",
        &code[..code.len() - 1],
        if last == '0' { '1' } else { '0' }
    );
    let stranger = test_node_as_with_blind(&phone_spec, blind.clone())
        .await
        .unwrap();
    assert_eq!(
        stranger
            .node
            .api()
            .accept_invite(&wrong, None)
            .await
            .unwrap_err(),
        NodeError::PairingCodeRejected
    );
    assert_eq!(
        phone_api.accept_invite(&code, None).await.unwrap_err(),
        NodeError::PairingCodeRejected,
        "one wrong guess used the code up"
    );
    for guess in [
        "00000000-0000-0000",
        "ZZZZZZZZ-ZZZZ-ZZZZ",
        "7K3P9QRW-XM4T-2HDN",
    ] {
        assert_eq!(
            phone_api.accept_invite(guess, None).await.unwrap_err(),
            NodeError::PairingCodeRejected
        );
    }
    assert_eq!(devices(&*api).await, 1, "nobody joined");

    let invite = api.create_invite().await.unwrap();
    let code = invite.short_code.clone().expect("a fresh code");
    let answer = confirm_next(&desktop);
    let joined = phone_api.accept_invite(&code, None).await.unwrap();
    assert!(joined.restart_required);
    assert!(answer.await.unwrap(), "the fingerprints were compared");
    rebuilt(&mut phone, &phone_spec, &blind).await;
    let phone_id = phone.node.node_id().to_string();
    until("the group to hold both devices", || async {
        api.list_nodes()
            .await
            .is_ok_and(|n| n.iter().any(|n| n.node_id == phone_id))
    })
    .await;
    assert_eq!(devices(&*api).await, 2);
    assert_eq!(devices(&*phone.node.api()).await, 2);
}

async fn devices(api: &dyn NodeApi) -> usize {
    api.list_nodes()
        .await
        .unwrap()
        .iter()
        .filter(|n| n.class != "blind")
        .count()
}
