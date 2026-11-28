//! Taking an account back from the group's server onto a device (app question 3): the device
//! takes it over cooperatively with the server's state, then the server's grant goes and the
//! account's keys move to an epoch the server cannot open; the server drops its copy and can no
//! longer lead, attest or open anything of the account. A withdrawal that cannot finish changes
//! nothing.

mod common;

use std::sync::Arc;

use baton_lease::NodeClass;
use futures::StreamExt;
use rowboat_api::*;
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_memory::MemoryEndpoints;
use rowboat_keystore::{KeyName, Keystore};
use rowboat_node::testing::{
    FakeProviders, Spec, TestNode, group_timing, phone_timing, reopen_as, test_node_as,
};
use skein_mail::testing::ServerControl;

use common::{add, message, seed, until, within};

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

async fn rebuild(t: &mut TestNode, spec: &Spec) {
    t.node.shutdown().await;
    let node = reopen_as(&t.dir, &t.keystore, spec).await.unwrap();
    let old = std::mem::replace(&mut t.node, node);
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
    .unwrap_or(0)
}

async fn count_in(api: &dyn NodeApi, account: &AccountId, role: MailboxRole) -> usize {
    api.list_messages(ListQuery {
        scope: Scope::Role {
            account: Some(account.clone()),
            role,
        },
        unread_only: false,
        cursor: None,
        limit: 200,
    })
    .await
    .map(|p| p.items.len())
    .unwrap_or(0)
}

async fn shows(t: &TestNode, account: &AccountId, n: usize) {
    let api = t.node.api();
    let what = format!("{n} messages to show on {}", t.node.node_id());
    until(&what, || async { count(&*api, account).await >= n }).await;
}

async fn leads(t: &TestNode, account: &AccountId) {
    until("the lease", || async { t.node.leads(account) }).await;
}

async fn may_lead(on: &TestNode, node: &str) -> Vec<AccountId> {
    on.node
        .api()
        .list_nodes()
        .await
        .unwrap()
        .into_iter()
        .find(|n| n.node_id == node)
        .map(|n| n.may_lead)
        .unwrap_or_default()
}

struct Hosted {
    fakes: FakeProviders,
    endpoints: Arc<dyn Endpoints>,
    desktop: TestNode,
    server: TestNode,
    account: AccountId,
    server_id: String,
}

/// A desktop with one account, and a server it adopted that leads the account now.
async fn hosted() -> Hosted {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let server_spec = spec(NodeClass::Server, &fakes, &endpoints);
    let desktop = test_node_as(&desktop_spec).await.unwrap();
    seed(&desktop, "ada", "INBOX", 3).await;
    let account = add(&desktop, "ada").await;
    shows(&desktop, &account, 3).await;
    let mut server = test_node_as(&server_spec).await.unwrap();
    let answer = confirm_next(&desktop);
    let invite = server.node.server_invite().await.unwrap();
    desktop
        .node
        .api()
        .adopt_server(&invite.qr, None, std::slice::from_ref(&account))
        .await
        .unwrap();
    answer.await.unwrap();
    within("the adoption", invite.adopted)
        .await
        .unwrap()
        .unwrap();
    rebuild(&mut server, &server_spec).await;
    leads(&server, &account).await;
    until("the desktop to let go", || async {
        !desktop.node.leads(&account)
    })
    .await;
    shows(&server, &account, 3).await;
    let server_id = server.node.node_id().to_string();
    Hosted {
        fakes,
        endpoints,
        desktop,
        server,
        account,
        server_id,
    }
}

fn draft(account: &AccountId) -> Draft {
    Draft {
        id: None,
        account: account.clone(),
        to: vec![Recipient {
            name: None,
            address: EmailAddress::new("sam@example.org").unwrap(),
        }],
        cc: vec![],
        bcc: vec![],
        subject: "Queued on the server".into(),
        text: "Once only.".into(),
        reply: None,
        attachments: vec![],
        cursor: None,
        revision: 0,
    }
}

#[tokio::test(start_paused = true)]
async fn an_account_taken_back_continues_its_journal_and_sends_its_queue_once() {
    log();
    let h = hosted().await;
    let api = h.desktop.node.api();
    until("the Sent mailbox", || async {
        api.list_mailboxes(&h.account)
            .await
            .unwrap_or_default()
            .iter()
            .any(|m| m.role == Some(MailboxRole::Sent))
    })
    .await;
    h.fakes
        .sender()
        .script(Err(skein_send::SendError::Throttled {
            retry_after: Some(std::time::Duration::from_secs(3)),
        }));
    let mut events = api.events();
    let sent = api.send(draft(&h.account)).await.unwrap();
    until("the server to try the send once", || async {
        h.fakes.sender().calls() == 1
    })
    .await;
    assert!(h.server.node.leads(&h.account));
    let (seq, fence, _) = h.server.node.head_for_tests(&h.account).await;
    let servers_head = h.server.node.wire_head_for_tests(&h.account).await;
    assert!(h.desktop.node.accepts_head_for_tests(&servers_head));

    let withdrawn = api
        .withdraw_from_server(&h.server_id, std::slice::from_ref(&h.account))
        .await
        .unwrap();
    assert_eq!(
        withdrawn.secrets_rotation_required,
        vec![h.account.clone()],
        "the server held the password"
    );
    assert!(
        h.desktop.node.leads(&h.account),
        "the desktop leads at once"
    );

    let (back_seq, back_fence, _) = h.desktop.node.head_for_tests(&h.account).await;
    assert!(
        back_seq >= seq,
        "the journal continues from the server's head"
    );
    assert!(back_fence > fence);
    assert_eq!(count(&*api, &h.account).await, 3, "nothing fetched again");
    assert!(may_lead(&h.desktop, &h.server_id).await.is_empty());

    let outcome = within("the send to settle", async {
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

    assert_eq!(h.fakes.sender().deliveries().len(), 1, "sent exactly once");
    assert_eq!(h.fakes.sender().calls(), 2);

    assert!(
        !h.desktop.node.accepts_head_for_tests(&servers_head),
        "the server's attestations are refused"
    );
    until("the server to learn it lost the account", || async {
        h.desktop.node.api().sync_now(None).await.ok();
        !h.server.node.opens_keys_for_tests(&h.account)
    })
    .await;
    assert!(!h.server.node.asks_lease_for_tests(&h.account).await);

    assert!(!h.server.node.leads(&h.account));
    until("the server to drop its copy", || async {
        !h.server.node.keeps_account_for_tests(&h.account).await
            && !h.server.node.has_head_for_tests(&h.account).await
    })
    .await;
    assert!(h.desktop.node.opens_keys_for_tests(&h.account));

    let fake = h.fakes.server("ada");
    fake.add("INBOX", &message(3, "Note 3"), Default::default())
        .await;
    until("the new message in the inbox and the Sent copy", || async {
        count_in(&*api, &h.account, MailboxRole::Inbox).await >= 4
            && count_in(&*api, &h.account, MailboxRole::Sent).await >= 1
    })
    .await;
    assert_eq!(count_in(&*api, &h.account, MailboxRole::Inbox).await, 4);
    assert_eq!(count_in(&*api, &h.account, MailboxRole::Sent).await, 1);
    assert_eq!(count(&*api, &h.account).await, 5, "nothing imported twice");
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    assert_eq!(h.fakes.sender().deliveries().len(), 1, "never sent again");
    assert_eq!(count_in(&*api, &h.account, MailboxRole::Inbox).await, 4);
    assert_eq!(count_in(&*api, &h.account, MailboxRole::Sent).await, 1);
    assert_eq!(count(&*api, &h.account).await, 5, "nothing imported twice");
    assert!(h.desktop.node.leads(&h.account));
    assert!(!h.server.node.leads(&h.account));

    h.desktop.node.shutdown().await;
    h.server.node.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_withdrawal_nobody_can_take_is_busy_and_changes_nothing() {
    log();
    let h = hosted().await;
    let api = h.desktop.node.api();
    h.desktop.node.set_can_run(false);
    assert_eq!(
        api.withdraw_from_server(&h.server_id, std::slice::from_ref(&h.account))
            .await,
        Err(NodeError::Busy)
    );
    assert_eq!(
        may_lead(&h.desktop, &h.server_id).await,
        vec![h.account.clone()]
    );
    assert!(h.server.node.leads(&h.account));
    assert!(h.server.node.opens_keys_for_tests(&h.account));

    h.desktop.node.set_can_run(true);
    h.server.node.kill_for_tests().await;
    assert_eq!(
        api.withdraw_from_server(&h.server_id, std::slice::from_ref(&h.account))
            .await,
        Err(NodeError::Busy),
        "a server that does not answer cannot hand the account over"
    );
    assert_eq!(
        may_lead(&h.desktop, &h.server_id).await,
        vec![h.account.clone()]
    );
    h.desktop.node.shutdown().await;
    drop(h.endpoints);
}

#[tokio::test(start_paused = true)]
async fn only_a_member_device_withdraws_and_only_its_own_accounts() {
    log();
    let h = hosted().await;
    let api = h.desktop.node.api();
    let stranger = AccountId::new("aaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    assert_eq!(
        api.withdraw_from_server(&h.server_id, std::slice::from_ref(&stranger))
            .await,
        Err(NodeError::NotFound),
        "an account this member never created"
    );
    let me = h.desktop.node.node_id().to_string();
    assert_eq!(
        api.withdraw_from_server(&me, std::slice::from_ref(&h.account))
            .await,
        Err(NodeError::NotFound),
        "a device is no server"
    );
    assert_eq!(
        h.server
            .node
            .api()
            .withdraw_from_server(&h.server_id, std::slice::from_ref(&h.account))
            .await,
        Err(NodeError::Forbidden),
        "the server holds no member key"
    );

    let phone_spec = spec(NodeClass::Phone, &h.fakes, &h.endpoints);
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    let answer = confirm_next(&h.desktop);
    let invite = api.create_invite().await.unwrap();
    phone
        .node
        .api()
        .accept_invite(&invite.qr, None)
        .await
        .unwrap();
    answer.await.unwrap();
    rebuild(&mut phone, &phone_spec).await;
    phone
        .keystore
        .delete(&KeyName::new("rowboat.member").unwrap())
        .await
        .unwrap();
    rebuild(&mut phone, &phone_spec).await;
    assert_eq!(
        phone
            .node
            .api()
            .withdraw_from_server(&h.server_id, std::slice::from_ref(&h.account))
            .await,
        Err(NodeError::Forbidden),
        "a phone without the member key"
    );
    assert_eq!(
        may_lead(&h.desktop, &h.server_id).await,
        vec![h.account.clone()]
    );
    assert!(h.server.node.leads(&h.account));

    phone.node.shutdown().await;
    h.desktop.node.shutdown().await;
    h.server.node.shutdown().await;
}
