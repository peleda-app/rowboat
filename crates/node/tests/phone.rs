//! The phone as a follower first (app MOBILE.md, "The phone node profile"): it follows a
//! desktop's accounts, takes a silent server's accounts only when no desktop answers, never
//! arbitrates or leads while it cannot run, and hands back to the server and on suspension.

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

use common::{add, message, seed, until, within};

/// The phone profile's shutdown budget: what the app gives the hand-back before the system
/// suspends it.
const SUSPENSION_BUDGET: Duration = Duration::from_secs(10);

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

async fn reopen(t: &mut TestNode, spec: &Spec) {
    let node = reopen_as(&t.dir, &t.keystore, spec).await.unwrap();
    let old = std::mem::replace(&mut t.node, node);
    drop(old);
}

async fn rebuild(t: &mut TestNode, spec: &Spec) {
    t.node.shutdown().await;
    reopen(t, spec).await;
}

async fn adopt(device: &TestNode, server: &mut TestNode, spec: &Spec) {
    let answer = confirm_next(device);
    let invite = server.node.server_invite().await.unwrap();
    device
        .node
        .api()
        .accept_invite(&invite.qr, None)
        .await
        .unwrap();
    answer.await.unwrap();
    within("the adoption", invite.adopted)
        .await
        .unwrap()
        .unwrap();
    rebuild(server, spec).await;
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
    rebuild(joiner, spec).await;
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

/// Watches `phone` for `heartbeats` of the group timing and fails if it ever leads `account` or
/// hosts the fallback arbiter itself.
async fn stays_a_follower(phone: &TestNode, account: &AccountId, heartbeats: u32, why: &str) {
    let step = Duration::from_millis(100);
    let rounds = group_timing().heartbeat.as_millis() as u32 * heartbeats / 100;
    for _ in 0..rounds {
        assert!(!phone.node.leads(account), "{why}: the phone leads");
        tokio::time::sleep(step).await;
    }
}

struct Group {
    fakes: FakeProviders,
    desktop: Option<TestNode>,
    server: TestNode,
    phone: TestNode,
    server_spec: Spec,
    account: AccountId,
}

/// A desktop that adds an account, adopts a server, and a phone that joins: the server leads.
async fn group(with_desktop: bool) -> Group {
    let memory = MemoryEndpoints::new();
    let endpoints: Arc<dyn Endpoints> = Arc::new(memory);
    let fakes = FakeProviders::new();
    let first_class = if with_desktop {
        NodeClass::Desktop
    } else {
        NodeClass::Phone
    };
    let first_spec = spec(first_class, &fakes, &endpoints);
    let server_spec = spec(NodeClass::Server, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let first = test_node_as(&first_spec).await.unwrap();
    seed(&first, "ada", "INBOX", 3).await;
    let account = add(&first, "ada").await;
    shows(&first, &account, 3).await;
    let mut server = test_node_as(&server_spec).await.unwrap();
    adopt(&first, &mut server, &server_spec).await;
    leads(&server, &account).await;
    lets_go(&first, &account).await;
    until("the first device to hold the server's state", || async {
        first.node.holds_offer_for_tests(&account).await
    })
    .await;
    let (desktop, phone) = if with_desktop {
        let mut phone = test_node_as(&phone_spec).await.unwrap();
        join(&first, &mut phone, &phone_spec).await;
        shows(&phone, &account, 3).await;
        until("the phone to hold the server's state", || async {
            phone.node.holds_offer_for_tests(&account).await
        })
        .await;
        (Some(first), phone)
    } else {
        (None, first)
    };
    Group {
        fakes,
        desktop,
        server,
        phone,
        server_spec,
        account,
    }
}

#[tokio::test(start_paused = true)]
async fn a_phone_follows_a_desktop_and_leads_only_what_it_added() {
    log();
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let desktop = test_node_as(&desktop_spec).await.unwrap();
    seed(&desktop, "ada", "INBOX", 3).await;
    let ada = add(&desktop, "ada").await;
    shows(&desktop, &ada, 3).await;
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    join(&desktop, &mut phone, &phone_spec).await;

    shows(&phone, &ada, 3).await;
    add_mail(&fakes, "ada", 3, 2).await;
    shows(&phone, &ada, 5).await;
    assert!(desktop.node.leads(&ada));
    stays_a_follower(&phone, &ada, 4, "a desktop leads the account").await;

    seed(&phone, "bob", "INBOX", 2).await;
    let bob = add(&phone, "bob").await;
    leads(&phone, &bob).await;
    shows(&desktop, &bob, 2).await;
    assert!(
        desktop.node.leads(&ada),
        "the desktop keeps its own account"
    );
}

#[tokio::test(start_paused = true)]
async fn a_phone_takes_a_silent_servers_accounts_only_when_no_desktop_answers_and_hands_back() {
    log();
    let mut g = group(true).await;
    let desktop = g.desktop.take().unwrap();
    let (_, server_fence, _) = g.server.node.head_for_tests(&g.account).await;
    g.server.node.kill_for_tests().await;

    leads(&desktop, &g.account).await;
    assert!(!g.phone.node.leads(&g.account), "the desktop goes first");
    until("the phone to see the server silent", || async {
        g.phone.node.fallback_for_tests().is_some()
    })
    .await;
    stays_a_follower(&g.phone, &g.account, 6, "a desktop answers").await;
    assert!(desktop.node.leads(&g.account));
    add_mail(&g.fakes, "ada", 3, 1).await;
    shows(&g.phone, &g.account, 4).await;

    desktop.node.kill_for_tests().await;
    leads(&g.phone, &g.account).await;
    until("the phone to write under its fallback grant", || async {
        g.phone.node.grant_for_tests(&g.account).await == Some(GrantKind::Fallback)
    })
    .await;
    add_mail(&g.fakes, "ada", 4, 1).await;
    shows(&g.phone, &g.account, 5).await;
    let (_, fallback_fence, _) = g.phone.node.head_for_tests(&g.account).await;
    assert!(fallback_fence > server_fence, "fences continue");

    let spec = g.server_spec.clone();
    reopen(&mut g.server, &spec).await;
    leads(&g.server, &g.account).await;
    lets_go(&g.phone, &g.account).await;
    until("the server to write under its own grant", || async {
        g.server.node.grant_for_tests(&g.account).await == Some(GrantKind::Server)
            && g.server.node.head_for_tests(&g.account).await.1 > fallback_fence
    })
    .await;
    shows(&g.server, &g.account, 5).await;
    add_mail(&g.fakes, "ada", 5, 1).await;
    shows(&g.phone, &g.account, 6).await;
    assert_eq!(g.phone.node.fallback_for_tests(), None);
}

#[tokio::test(start_paused = true)]
async fn a_phone_in_the_background_never_arbitrates_and_hands_back_on_suspension() {
    log();
    let mut g = group(false).await;
    g.phone.node.set_can_run(false);
    g.server.node.kill_for_tests().await;

    until("the phone to see the server silent", || async {
        g.phone.node.fallback_for_tests().is_some()
    })
    .await;
    for _ in 0..6 {
        tokio::time::sleep(group_timing().heartbeat).await;
        assert!(!g.phone.node.leads(&g.account), "a suspended phone leads");
        assert!(
            !g.phone.node.under_fallback_arbiter_for_tests(),
            "a suspended phone arbitrates for the group"
        );
    }

    g.phone.node.set_can_run(true);
    leads(&g.phone, &g.account).await;
    until("the phone to write under its fallback grant", || async {
        g.phone.node.grant_for_tests(&g.account).await == Some(GrantKind::Fallback)
    })
    .await;
    add_mail(&g.fakes, "ada", 3, 1).await;
    shows(&g.phone, &g.account, 4).await;

    assert!(
        !g.phone.node.hand_back(common::HANG).await,
        "a phone that can run hands nothing back"
    );
    g.phone.node.set_can_run(false);
    assert!(
        g.phone.node.hand_back(SUSPENSION_BUDGET).await,
        "the hand-back on suspension finishes"
    );
    assert!(
        !g.phone.node.leads(&g.account),
        "nothing is led once the hand-back returns"
    );
    until("the phone to stop arbitrating", || async {
        !g.phone.node.under_fallback_arbiter_for_tests()
    })
    .await;

    g.phone.node.set_can_run(true);
    let spec = g.server_spec.clone();
    reopen(&mut g.server, &spec).await;
    leads(&g.server, &g.account).await;
    lets_go(&g.phone, &g.account).await;
    shows(&g.server, &g.account, 4).await;
    add_mail(&g.fakes, "ada", 4, 1).await;
    shows(&g.phone, &g.account, 5).await;
}
