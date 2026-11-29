//! Groups without a server (question 47): a device hosts the group's arbiter, a desktop hands its
//! accounts to the phone before sleeping and takes them back when it wakes, a desktop that
//! vanished keeps its accounts until the phone takes them over by hand, a phone in the background
//! never takes them, and a revoked device's grants count for nothing.

mod common;

use std::sync::Arc;
use std::time::Duration;

use baton_lease::NodeClass;
use futures::StreamExt;
use rowboat_api::*;
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_memory::MemoryEndpoints;
use rowboat_node::testing::{
    FakeProviders, Spec, TestNode, group_timing, phone_timing, reopen_as, test_node_as,
};
use rowboat_sync::GrantKind;
use skein_mail::testing::ServerControl;

use common::{HANG, add, message, seed, until, within};

fn log() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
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

fn confirm_next(on: &TestNode) -> tokio::task::JoinHandle<()> {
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
                let _ = api.confirm_pairing(&pairing, true).await;
                break;
            }
        }
    })
}

async fn join(inviter: &TestNode, joiner: &mut TestNode, spec: &Spec) {
    let answer = confirm_next(inviter);
    let invite = inviter.node.api().create_invite().await.unwrap();
    joiner
        .node
        .api()
        .accept_invite(&invite.qr, None)
        .await
        .unwrap();
    answer.await.unwrap();
    joiner.node.shutdown().await;
    let node = reopen_as(&joiner.dir, &joiner.keystore, spec)
        .await
        .unwrap();
    let old = std::mem::replace(&mut joiner.node, node);
    drop(old);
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

async fn leads(t: &TestNode, account: &AccountId) {
    let what = format!("{} to lead", t.node.node_id());
    until(&what, || async { t.node.leads(account) }).await;
}

async fn lets_go(t: &TestNode, account: &AccountId) {
    let what = format!("{} to let go", t.node.node_id());
    until(&what, || async { !t.node.leads(account) }).await;
}

async fn add_mail(fakes: &FakeProviders, user: &str, from: usize, n: usize) {
    let server = fakes.server(user);
    for i in from..from + n {
        server
            .add(
                "INBOX",
                &message(i, &format!("Note {i}")),
                Default::default(),
            )
            .await;
    }
}

fn key(t: &TestNode) -> baton_identity::PublicKey {
    baton_identity::PublicKey::from_node_id(&baton_core::NodeId::new(t.node.node_id()).unwrap())
        .unwrap()
}

fn draft(account: &AccountId, subject: &str) -> Draft {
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
        text: "Once only.".into(),
        reply: None,
        attachments: vec![],
        cursor: None,
        revision: 0,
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

async fn settled(events: &mut EventStream, command: &CommandId) -> SendOutcome {
    within("the send to settle", async {
        while let Some(e) = events.next().await {
            if let NodeEvent::SendSettled {
                command: c,
                outcome,
                ..
            } = e
                && &c == command
                && !matches!(outcome, SendOutcome::Waiting { .. })
            {
                return outcome;
            }
        }
        panic!("events ended");
    })
    .await
}

/// Fails if `t` leads `account` or hosts the group's arbiter at any point of `heartbeats`.
async fn stays_out(t: &TestNode, account: &AccountId, heartbeats: u32, why: &str) {
    let step = Duration::from_millis(100);
    let rounds = group_timing().heartbeat.as_millis() as u32 * heartbeats / 100;
    for _ in 0..rounds {
        assert!(!t.node.leads(account), "{why}: it leads");
        tokio::time::sleep(step).await;
    }
}

struct Two {
    memory: MemoryEndpoints,
    fakes: FakeProviders,
    desktop: TestNode,
    phone: TestNode,
    account: AccountId,
}

/// A desktop that adds an account and a phone that joins it: the desktop hosts the group's
/// arbiter and leads, and the phone holds its newest state.
async fn two() -> Two {
    let memory = MemoryEndpoints::new();
    let endpoints: Arc<dyn Endpoints> = Arc::new(memory.clone());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let desktop = test_node_as(&desktop_spec).await.unwrap();
    seed(&desktop, "ada", "INBOX", 3).await;
    let account = add(&desktop, "ada").await;
    shows(&desktop, &account, 3).await;
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    join(&desktop, &mut phone, &phone_spec).await;
    shows(&phone, &account, 3).await;
    until("the desktop to host the group's arbiter", || async {
        desktop.node.serves_leases_for_tests().await
    })
    .await;
    leads(&desktop, &account).await;
    until("the desktop to write under its own grant", || async {
        desktop.node.grant_for_tests(&account).await == Some(GrantKind::Fallback)
    })
    .await;
    until("the phone to hold the desktop's newest state", || async {
        let (seq, fence, _) = desktop.node.head_for_tests(&account).await;
        phone.node.offer_head_for_tests(&account).await == Some((seq, fence))
    })
    .await;
    assert!(!phone.node.leads(&account), "the desktop goes first");
    assert!(!phone.node.serves_leases_for_tests().await);
    Two {
        memory,
        fakes,
        desktop,
        phone,
        account,
    }
}

#[tokio::test(start_paused = true)]
async fn a_desktop_hands_its_accounts_to_the_phone_before_sleeping_and_takes_them_back() {
    log();
    let t = two().await;
    sent_mailbox(&t.phone, &t.account).await;

    assert!(t.desktop.node.prepare_sleep(HANG).await);
    assert!(!t.desktop.node.leads(&t.account));
    let hub = t.memory.hub();
    hub.partition(&[&[key(&t.desktop)], &[key(&t.phone)]]);

    leads(&t.phone, &t.account).await;
    assert!(t.phone.node.serves_leases_for_tests().await);
    until("the phone to write under its own grant", || async {
        t.phone.node.grant_for_tests(&t.account).await == Some(GrantKind::Fallback)
    })
    .await;
    add_mail(&t.fakes, "ada", 3, 2).await;
    shows(&t.phone, &t.account, 5).await;
    let phone_api = t.phone.node.api();
    let mut events = phone_api.events();
    let sent = phone_api
        .send(draft(&t.account, "From the phone"))
        .await
        .unwrap();
    assert!(matches!(
        settled(&mut events, &sent.command).await,
        SendOutcome::Sent { .. }
    ));
    assert_eq!(t.fakes.sender().deliveries().len(), 1);

    let (phone_seq, phone_fence, _) = t.phone.node.head_for_tests(&t.account).await;
    hub.partition(&[&[key(&t.desktop), key(&t.phone)]]);
    t.desktop.node.wake(HANG).await;
    leads(&t.desktop, &t.account).await;
    lets_go(&t.phone, &t.account).await;
    until("the desktop to continue the phone's journal", || async {
        t.desktop.node.head_for_tests(&t.account).await.1 > phone_fence
    })
    .await;
    shows(&t.desktop, &t.account, 5).await;
    let (desktop_seq, _, _) = t.desktop.node.head_for_tests(&t.account).await;
    assert!(
        desktop_seq >= phone_seq && desktop_seq - phone_seq < 5,
        "the desktop continues from the phone's head without fetching the mailbox again"
    );
    assert_eq!(
        count(&*t.desktop.node.api(), &t.account).await,
        6,
        "five in the inbox and the phone's send, nothing twice"
    );
    add_mail(&t.fakes, "ada", 5, 1).await;
    shows(&t.phone, &t.account, 7).await;
    assert_eq!(
        t.fakes.sender().deliveries().len(),
        1,
        "the phone's send went out once"
    );
}

#[tokio::test(start_paused = true)]
async fn a_vanished_desktop_keeps_its_accounts_until_the_phone_takes_them_over_by_hand() {
    log();
    let t = two().await;
    sent_mailbox(&t.phone, &t.account).await;
    t.fakes
        .sender()
        .script(Err(skein_send::SendError::Throttled {
            retry_after: Some(Duration::from_secs(40)),
        }));
    let phone_api = t.phone.node.api();
    let mut events = phone_api.events();
    let sent = phone_api
        .send(draft(&t.account, "Queued on the desktop"))
        .await
        .unwrap();
    until("the desktop to try it once", || async {
        t.fakes.sender().calls() == 1
    })
    .await;
    add_mail(&t.fakes, "ada", 3, 1).await;
    shows(&t.desktop, &t.account, 4).await;
    until("the phone to hold the desktop's newest state", || async {
        let (seq, fence, _) = t.desktop.node.head_for_tests(&t.account).await;
        t.phone.node.offer_head_for_tests(&t.account).await == Some((seq, fence))
    })
    .await;
    let desktop_id = t.desktop.node.node_id().to_string();
    assert_eq!(
        phone_api.take_over_from(&desktop_id).await,
        Err(NodeError::Busy),
        "a desktop that still runs is not gone"
    );
    t.desktop.node.kill_for_tests().await;

    until("the phone to host the group's arbiter", || async {
        t.phone.node.serves_leases_for_tests().await
    })
    .await;
    stays_out(
        &t.phone,
        &t.account,
        12,
        "the desktop vanished without releasing",
    )
    .await;

    assert_eq!(
        phone_api.take_over_from(t.phone.node.node_id()).await,
        Err(NodeError::InvalidInput)
    );
    assert_eq!(
        phone_api.take_over_from("not a node").await,
        Err(NodeError::InvalidInput)
    );
    let taken = phone_api.take_over_from(&desktop_id).await.unwrap();
    assert_eq!(taken, vec![t.account.clone()]);
    leads(&t.phone, &t.account).await;
    assert_eq!(
        settled(&mut events, &sent.command).await,
        SendOutcome::Uncertain
    );
    assert!(
        t.fakes.sender().deliveries().is_empty(),
        "the phone never repeats what the vanished desktop may have sent"
    );
    assert_eq!(t.fakes.sender().calls(), 1);
    add_mail(&t.fakes, "ada", 4, 1).await;
    shows(&t.phone, &t.account, 5).await;
}

#[tokio::test(start_paused = true)]
async fn a_phone_in_the_background_never_takes_the_accounts_or_hosts_the_arbiter() {
    log();
    let t = two().await;
    t.phone.node.set_can_run(false);
    assert!(t.desktop.node.prepare_sleep(HANG).await);
    for _ in 0..12 {
        tokio::time::sleep(group_timing().heartbeat).await;
        assert!(
            !t.phone.node.leads(&t.account),
            "a phone in the background leads"
        );
        assert!(
            !t.phone.node.serves_leases_for_tests().await,
            "a phone in the background hosts the group's arbiter"
        );
    }
    assert_eq!(
        t.phone
            .node
            .api()
            .take_over_from(t.desktop.node.node_id())
            .await,
        Err(NodeError::Busy),
        "a phone that cannot run takes nothing over"
    );
    t.phone.node.set_can_run(true);
    leads(&t.phone, &t.account).await;
    add_mail(&t.fakes, "ada", 3, 1).await;
    shows(&t.phone, &t.account, 4).await;
}

#[tokio::test(start_paused = true)]
async fn grants_from_a_revoked_device_are_refused() {
    log();
    let t = two().await;
    assert!(t.desktop.node.prepare_sleep(HANG).await);
    leads(&t.phone, &t.account).await;
    until("the phone to write under its own grant", || async {
        t.phone.node.grant_for_tests(&t.account).await == Some(GrantKind::Fallback)
    })
    .await;
    let granted = t.phone.node.wire_head_for_tests(&t.account).await;
    assert!(t.desktop.node.accepts_head_for_tests(&granted));

    t.desktop
        .node
        .api()
        .revoke_node(t.phone.node.node_id(), None)
        .await
        .unwrap();
    assert!(
        !t.desktop.node.accepts_head_for_tests(&granted),
        "a head under a revoked device's grant is refused"
    );
    t.desktop.node.wake(HANG).await;
    leads(&t.desktop, &t.account).await;
    lets_go(&t.phone, &t.account).await;
    t.phone.node.set_can_run(true);
    for _ in 0..6 {
        tokio::time::sleep(group_timing().heartbeat).await;
        assert!(
            t.desktop.node.leads(&t.account),
            "the desktop keeps leading"
        );
        assert!(
            !t.phone.node.serves_leases_for_tests().await,
            "a revoked device hosts nothing for the group"
        );
    }
    add_mail(&t.fakes, "ada", 3, 1).await;
    shows(&t.desktop, &t.account, 4).await;
}

#[tokio::test(start_paused = true)]
async fn a_desktop_that_wakes_out_of_reach_of_the_phone_never_continues_its_stale_head() {
    log();
    let t = two().await;
    sent_mailbox(&t.phone, &t.account).await;
    t.phone.node.set_can_run(false);
    assert!(t.desktop.node.prepare_sleep(HANG).await);
    let hub = t.memory.hub();
    hub.partition(&[&[key(&t.desktop)], &[key(&t.phone)]]);
    t.phone.node.set_can_run(true);
    leads(&t.phone, &t.account).await;
    let phone_api = t.phone.node.api();
    let mut events = phone_api.events();
    let sent = phone_api
        .send(draft(&t.account, "From the phone"))
        .await
        .unwrap();
    assert!(matches!(
        settled(&mut events, &sent.command).await,
        SendOutcome::Sent { .. }
    ));
    let (_, phone_fence, _) = t.phone.node.head_for_tests(&t.account).await;

    t.desktop.node.wake(Duration::from_secs(2)).await;
    stays_out(
        &t.desktop,
        &t.account,
        12,
        "the phone led meanwhile and is out of reach",
    )
    .await;

    hub.partition(&[&[key(&t.desktop), key(&t.phone)]]);
    leads(&t.desktop, &t.account).await;
    lets_go(&t.phone, &t.account).await;
    until("the desktop to continue the phone's journal", || async {
        t.desktop.node.head_for_tests(&t.account).await.1 > phone_fence
    })
    .await;
    assert_eq!(
        t.fakes.sender().deliveries().len(),
        1,
        "the phone's send went out once"
    );
}

#[tokio::test(start_paused = true)]
async fn a_phone_restarted_while_the_desktop_sleeps_keeps_its_accounts() {
    log();
    let mut t = two().await;
    t.phone.node.set_can_run(false);
    assert!(t.desktop.node.prepare_sleep(HANG).await);
    let hub = t.memory.hub();
    hub.partition(&[&[key(&t.desktop)], &[key(&t.phone)]]);
    stays_out(&t.phone, &t.account, 2, "a phone in the background").await;

    let phone_spec = spec(
        NodeClass::Phone,
        &t.fakes,
        &(Arc::new(t.memory.clone()) as Arc<dyn Endpoints>),
    );
    t.phone.node.shutdown().await;
    let node = reopen_as(&t.phone.dir, &t.phone.keystore, &phone_spec)
        .await
        .unwrap();
    drop(std::mem::replace(&mut t.phone.node, node));
    leads(&t.phone, &t.account).await;
    add_mail(&t.fakes, "ada", 3, 1).await;
    shows(&t.phone, &t.account, 4).await;
}

#[tokio::test(start_paused = true)]
async fn a_desktop_wakes_and_leads_again_when_the_phone_answers_it_led_nothing() {
    log();
    let t = two().await;
    t.phone.node.set_can_run(false);
    assert!(t.desktop.node.prepare_sleep(HANG).await);
    stays_out(&t.phone, &t.account, 2, "a phone in the background").await;
    t.desktop.node.wake(HANG).await;
    leads(&t.desktop, &t.account).await;
    add_mail(&t.fakes, "ada", 3, 1).await;
    shows(&t.desktop, &t.account, 4).await;
}

async fn calendar_items(api: &dyn NodeApi, account: &AccountId) -> Vec<String> {
    let collection = CollectionId::new(skein_pim::testing::CALENDAR).unwrap();
    api.list_events(ObjectQuery {
        account: account.clone(),
        collection,
        range: TimeRange::default(),
        after: None,
        limit: 100,
    })
    .await
    .map(|p| {
        p.items
            .into_iter()
            .map(|e| e.object.item.to_string())
            .collect()
    })
    .unwrap_or_default()
}

fn event_bytes(tag: &str) -> Vec<u8> {
    skein_pim::testing::sample(skein_core::CollectionKind::Calendar, tag)
}

#[tokio::test(start_paused = true)]
async fn calendars_follow_the_account_lease_between_devices() {
    use skein_pim::testing::{CALENDAR, PimServerControl};
    log();
    let t = two().await;
    let pim = t.fakes.pim("ada");
    pim.put(CALENDAR, "one.ics", &event_bytes("one")).await;
    let desktop = t.desktop.node.api();
    let phone = t.phone.node.api();
    let setup = PimSetup {
        kind: PimKind::Dav,
        calendars: Some("https://dav.example.com/".into()),
        contacts: None,
        username: None,
    };
    assert_eq!(
        phone
            .set_calendars(&t.account, Some(setup.clone()), None)
            .await,
        Err(NodeError::Unavailable),
        "only the account's leader stores the setup"
    );
    desktop
        .set_calendars(&t.account, Some(setup), None)
        .await
        .unwrap();
    until("the phone to read the desktop's calendar", || async {
        calendar_items(&*phone, &t.account).await.len() == 1
    })
    .await;

    let written = phone
        .put_object(
            PutObject {
                account: t.account.clone(),
                collection: CollectionId::new(CALENDAR).unwrap(),
                item: None,
                if_version: None,
                notify: false,
            },
            bytes::Bytes::from(event_bytes("from-phone")),
        )
        .await
        .unwrap();
    assert!(!written.as_str().is_empty());
    until(
        "the phone's write to reach the server through the desktop",
        || async { pim.contents(CALENDAR).await.len() == 2 },
    )
    .await;
    until("the phone to read its own write back", || async {
        calendar_items(&*phone, &t.account).await.len() == 2
    })
    .await;
    assert!(
        phone
            .list_collections(&t.account)
            .await
            .unwrap()
            .iter()
            .any(|c| c.kind == CollectionKind::Calendar)
    );

    assert!(t.desktop.node.prepare_sleep(HANG).await);
    let hub = t.memory.hub();
    hub.partition(&[&[key(&t.desktop)], &[key(&t.phone)]]);
    leads(&t.phone, &t.account).await;
    let before = pim.connects();
    pim.put(CALENDAR, "three.ics", &event_bytes("three")).await;
    phone.sync_now(Some(&t.account)).await.unwrap();
    until(
        "the phone to sync the calendar with the moved credentials",
        || async { calendar_items(&*phone, &t.account).await.len() == 3 },
    )
    .await;
    assert!(pim.connects() > before, "the phone itself asked the server");
    let items = calendar_items(&*phone, &t.account).await;
    let mut unique = items.clone();
    unique.dedup();
    assert_eq!(unique, items, "the moved cursor journals nothing twice");
}
