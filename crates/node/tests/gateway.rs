//! The push gateway across the group (PUSH.md "Push gateway"): a device enrolls with a loopback
//! copy of the gateway, publishes a capability in its registration, and a node without push
//! services of its own reaches it through the gateway while it is offline; a node leaving the
//! group rotates the sender key and revokes the old capabilities; hostile challenges are refused.

mod common;

use std::sync::Arc;
use std::time::Duration;

use baton_lease::NodeClass;
use futures::StreamExt;
use rowboat_api::*;
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_memory::MemoryEndpoints;
use rowboat_node::PushSenders;
use rowboat_node::testing::{
    FakeProviders, Spec, TestNode, group_timing, reopen_as, reopen_as_with_gateway, test_node_as,
    test_node_as_with_gateway,
};
use rowboat_push_gateway::{
    CHALLENGE_KIND, Content, PUSH_VERSION, Platform, Priority, Push, open_capability,
};
use rowboat_push_gateway_mock::GatewayMock;
use rowboat_push_send_gateway::{GatewayClient, GatewayConfig, Route};
use skein_core::{Flags, Timestamp};

use common::{add, message, seed, until, within};

const AUD: &str = "alerts.example";
const AUD2: &str = "push.other.example";
const FCM_TOKEN: &str = "phone-fcm-token:APA91b-example";

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

async fn post_push(mock: &GatewayMock, capability: &[u8], sender: &[u8; 32]) -> (u16, String) {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).unwrap();
    let push = Push {
        v: PUSH_VERSION,
        capability: capability.to_vec(),
        id,
        at_ms: now_ms(),
        content: Content::Wake,
        priority: Priority::High,
        ttl_secs: 600,
        collapse_id: None,
    }
    .sign(&ed25519_dalek::SigningKey::from_bytes(sender));
    let a = GatewayClient::new(config(mock))
        .unwrap()
        .post(Route::Push, &push)
        .await
        .unwrap();
    (a.status, a.kind)
}

fn spec(class: NodeClass, fakes: &FakeProviders, endpoints: &Arc<dyn Endpoints>) -> Spec {
    Spec {
        class,
        fakes: fakes.clone(),
        endpoints: endpoints.clone(),
        timing: group_timing(),
        on_wipe: None,
        lock: None,
    }
}

fn config(mock: &GatewayMock) -> GatewayConfig {
    GatewayConfig {
        allow_loopback_http: true,
        timeout: Duration::from_secs(5),
        ..GatewayConfig::new(&mock.url(), AUD)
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

async fn join(inviter: &TestNode, joiner: &mut TestNode, spec: &Spec, gateway: &GatewayConfig) {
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
    let node = reopen_as_with_gateway(
        &joiner.dir,
        &joiner.keystore,
        spec,
        PushSenders::default(),
        gateway.clone(),
    )
    .await
    .unwrap();
    let old = std::mem::replace(&mut joiner.node, node);
    drop(old);
}

async fn enroll(phone: &TestNode, mock: &GatewayMock) {
    let before = mock.delivered().len();
    phone
        .node
        .api()
        .register_push(PushRegistrationRequest {
            platform: PushPlatform::Fcm,
            token: FCM_TOKEN.into(),
            topic: None,
        })
        .await
        .unwrap();
    let delivered = mock.delivered();
    assert_eq!(delivered.len(), before + 1, "a challenge went to the phone");
    let challenge = delivered.last().unwrap();
    assert_eq!(challenge.platform, Platform::Fcm);
    assert_eq!(challenge.token, FCM_TOKEN);
    assert_eq!(challenge.payload[0], CHALLENGE_KIND);
    phone
        .node
        .api()
        .push_gateway_challenge(&challenge.payload)
        .await
        .unwrap();
    let own = phone.node.api().push_devices().await.unwrap();
    assert!(own.iter().any(|d| d.own && d.via_gateway));
}

async fn knows_enrolled(t: &TestNode, device: &str) {
    let api = t.node.api();
    until("the enrolled registration", || async {
        api.push_devices()
            .await
            .is_ok_and(|d| d.iter().any(|d| d.node_id == device && d.via_gateway))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_push_services_reaches_an_offline_phone_through_the_gateway() {
    let mock = GatewayMock::start(AUD, [42; 32], now_ms()).await;
    let gateway = config(&mock);
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let desktop = test_node_as_with_gateway(&desktop_spec, PushSenders::default(), gateway.clone())
        .await
        .unwrap();
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    join(&desktop, &mut phone, &phone_spec, &gateway).await;
    mock.set_now(now_ms());
    enroll(&phone, &mock).await;
    let phone_id = phone.node.node_id().to_owned();
    knows_enrolled(&desktop, &phone_id).await;
    phone.node.shutdown().await;

    seed(&desktop, "ada", "INBOX", 2).await;
    let account = add(&desktop, "ada").await;
    until("the first sync", || async {
        desktop
            .node
            .api()
            .list_accounts()
            .await
            .is_ok_and(|a| a.iter().any(|a| a.first_sync_completed))
    })
    .await;
    mock.set_now(now_ms());
    fakes.server("ada").add_received(
        "INBOX",
        &message(10, "Secret subject 10"),
        Flags::default(),
        Timestamp(now_ms() - 1_000),
    );
    until("a push through the gateway", || async {
        mock.set_now(now_ms());
        mock.delivered()
            .iter()
            .any(|d| d.payload[0] != CHALLENGE_KIND)
    })
    .await;
    let pushes: Vec<Vec<u8>> = mock
        .delivered()
        .into_iter()
        .filter(|d| d.payload[0] != CHALLENGE_KIND)
        .inspect(|d| {
            assert_eq!(d.token, FCM_TOKEN);
            assert!(!d.wake);
        })
        .map(|d| d.payload)
        .collect();
    assert_eq!(pushes.len(), 1, "one message, one push");
    until("the outbox emptied", || async {
        desktop.node.push_ledger_for_tests(&account).await.2 == 0
    })
    .await;

    let node = reopen_as(&phone.dir, &phone.keystore, &phone_spec)
        .await
        .unwrap();
    let old = std::mem::replace(&mut phone.node, node);
    drop(old);
    let n = phone
        .node
        .api()
        .open_notification(&pushes[0])
        .await
        .expect("the phone opens what the gateway carried");
    assert!(n.alert);
    assert!(
        n.sender
            .as_deref()
            .is_none_or(|s| !s.contains("Secret subject"))
    );
    desktop.node.shutdown().await;
    phone.node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_leaving_rotates_the_sender_key_and_revokes_the_old_capabilities() {
    let mock = GatewayMock::start(AUD, [42; 32], now_ms()).await;
    let gateway = config(&mock);
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let desktop = test_node_as_with_gateway(&desktop_spec, PushSenders::default(), gateway.clone())
        .await
        .unwrap();
    let mut laptop = test_node_as(&desktop_spec).await.unwrap();
    join(&desktop, &mut laptop, &desktop_spec, &gateway).await;
    let mut phone = test_node_as(&phone_spec).await.unwrap();
    join(&desktop, &mut phone, &phone_spec, &gateway).await;
    let desktop_id = desktop.node.node_id().to_owned();
    let laptop_id = laptop.node.node_id().to_owned();
    until("the phone counts both nodes", || async {
        phone
            .node
            .api()
            .list_nodes()
            .await
            .is_ok_and(|n| n.len() >= 3)
    })
    .await;
    mock.set_now(now_ms());
    enroll(&phone, &mock).await;
    let (sealed_to, first_start, revoke) = phone.node.gateway_grant_for_tests().await.unwrap();
    let phone_id = phone.node.node_id().to_owned();
    knows_enrolled(&desktop, &phone_id).await;
    let (old_cap, old_sender) = desktop
        .node
        .gateway_credential_for_tests(&phone_id)
        .await
        .expect("the desktop opens the first sender key");
    let phone_key = open_capability(&old_cap).unwrap().device;
    mock.set_now(now_ms());
    assert_eq!(post_push(&mock, &old_cap, &old_sender).await.0, 202);
    assert!(sealed_to.contains(&desktop_id) && sealed_to.contains(&laptop_id));
    assert!(!sealed_to.contains(&phone.node.node_id().to_owned()));
    assert_eq!(revoke, None);

    desktop
        .node
        .api()
        .revoke_node(&laptop_id, None)
        .await
        .unwrap();
    laptop.node.shutdown().await;
    until("the phone re-signed without the laptop", || async {
        mock.set_now(now_ms());
        phone
            .node
            .gateway_grant_for_tests()
            .await
            .is_some_and(|(to, _, r)| !to.contains(&laptop_id) && r.is_some())
    })
    .await;
    let (sealed_to, start, revoke) = phone.node.gateway_grant_for_tests().await.unwrap();
    assert_eq!(sealed_to, vec![desktop_id.clone()]);
    assert!(start >= first_start);
    assert_eq!(
        revoke,
        Some(start),
        "the revoke covers every older capability"
    );
    until("the gateway took the revoke", || async {
        mock.set_now(now_ms());
        mock.revoked_before(&phone_key) == Some(start)
    })
    .await;
    mock.set_now(now_ms());
    assert_eq!(
        post_push(&mock, &old_cap, &old_sender).await,
        (403, "revoked".to_owned()),
        "the former member's capability is refused"
    );
    until("the desktop holds the rotated capability", || async {
        desktop
            .node
            .gateway_credential_for_tests(&phone_id)
            .await
            .is_some_and(|(c, _)| c != old_cap)
    })
    .await;
    let (new_cap, new_sender) = desktop
        .node
        .gateway_credential_for_tests(&phone_id)
        .await
        .unwrap();
    assert_eq!(open_capability(&new_cap).unwrap().not_before_ms, start);
    mock.set_now(now_ms());
    assert_eq!(
        post_push(&mock, &new_cap, &new_sender).await.0,
        202,
        "the rotated capability is not revoked by its own revoke"
    );

    mock.forget_revocations();
    phone.node.shutdown().await;
    let node = reopen_as_with_gateway(
        &phone.dir,
        &phone.keystore,
        &phone_spec,
        PushSenders::default(),
        gateway.clone(),
    )
    .await
    .unwrap();
    let old = std::mem::replace(&mut phone.node, node);
    drop(old);
    until("the restarted phone posted the revoke again", || async {
        mock.set_now(now_ms());
        mock.revoked_before(&phone_key) == Some(start)
    })
    .await;
    mock.set_now(now_ms());
    assert_eq!(post_push(&mock, &old_cap, &old_sender).await.0, 403);
    within("shutdown", async {
        desktop.node.shutdown().await;
        phone.node.shutdown().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_challenges_are_refused() {
    let mock = GatewayMock::start(AUD, [42; 32], now_ms()).await;
    let gateway = config(&mock);
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let plain = test_node_as(&phone_spec).await.unwrap();
    assert_eq!(
        plain
            .node
            .api()
            .push_gateway_challenge(&[CHALLENGE_KIND; 41])
            .await,
        Err(NodeError::Unsupported),
        "a node without a gateway"
    );
    plain.node.shutdown().await;

    let phone = test_node_as_with_gateway(&phone_spec, PushSenders::default(), gateway)
        .await
        .unwrap();
    let api = phone.node.api();
    assert_eq!(
        api.push_gateway_challenge(&[CHALLENGE_KIND; 41]).await,
        Err(NodeError::NotFound),
        "no registration yet"
    );
    api.register_push(PushRegistrationRequest {
        platform: PushPlatform::Fcm,
        token: FCM_TOKEN.into(),
        topic: None,
    })
    .await
    .unwrap();
    let real = mock.delivered().last().unwrap().payload.clone();
    for junk in [
        vec![],
        vec![1, 2, 3],
        vec![CHALLENGE_KIND; 40],
        vec![0; 4096],
    ] {
        assert_eq!(
            api.push_gateway_challenge(&junk).await,
            Err(NodeError::InvalidInput)
        );
    }
    let mut forged = real.clone();
    forged[20] ^= 1;
    assert_eq!(
        api.push_gateway_challenge(&forged).await,
        Err(NodeError::ServerRefused),
        "a code the gateway did not issue"
    );
    mock.set_now(now_ms() + 11 * 60 * 1000);
    assert_eq!(
        api.push_gateway_challenge(&real).await,
        Err(NodeError::ServerRefused),
        "a challenge past its ten minutes"
    );
    assert!(phone.node.gateway_grant_for_tests().await.is_none());
    mock.set_now(now_ms());
    api.push_gateway_challenge(&real).await.unwrap();
    assert!(phone.node.gateway_grant_for_tests().await.is_some());
    api.register_push(PushRegistrationRequest {
        platform: PushPlatform::Fcm,
        token: FCM_TOKEN.into(),
        topic: None,
    })
    .await
    .unwrap();
    assert!(
        phone.node.gateway_grant_for_tests().await.is_some(),
        "the same token keeps its grant"
    );
    api.register_push(PushRegistrationRequest {
        platform: PushPlatform::Fcm,
        token: "another-token".into(),
        topic: None,
    })
    .await
    .unwrap();
    assert!(
        phone.node.gateway_grant_for_tests().await.is_none(),
        "a new token needs a new enrollment"
    );
    phone.node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unregistering_during_a_slow_confirm_is_never_undone() {
    let mock = GatewayMock::start(AUD, [42; 32], now_ms()).await;
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let phone = test_node_as_with_gateway(&phone_spec, PushSenders::default(), config(&mock))
        .await
        .unwrap();
    let api = phone.node.api();
    api.register_push(PushRegistrationRequest {
        platform: PushPlatform::Fcm,
        token: FCM_TOKEN.into(),
        topic: None,
    })
    .await
    .unwrap();
    let challenge = mock.delivered().last().unwrap().payload.clone();
    mock.stall_next(Duration::from_millis(1500));
    let pending = {
        let api = phone.node.api();
        tokio::spawn(async move { api.push_gateway_challenge(&challenge).await })
    };
    until("the confirm is at the gateway", || async {
        mock.counts().confirm >= 1
    })
    .await;
    assert!(api.unregister_push().await.unwrap());
    assert_eq!(pending.await.unwrap(), Err(NodeError::NotFound));
    assert!(phone.node.gateway_grant_for_tests().await.is_none());
    assert!(
        api.push_devices().await.unwrap().iter().all(|d| !d.own),
        "the device stays unregistered"
    );

    api.register_push(PushRegistrationRequest {
        platform: PushPlatform::Fcm,
        token: FCM_TOKEN.into(),
        topic: None,
    })
    .await
    .unwrap();
    let challenge = mock.delivered().last().unwrap().payload.clone();
    mock.stall_next(Duration::from_millis(1500));
    let pending = {
        let api = phone.node.api();
        tokio::spawn(async move { api.push_gateway_challenge(&challenge).await })
    };
    until("the second confirm is at the gateway", || async {
        mock.counts().confirm >= 2
    })
    .await;
    api.register_push(PushRegistrationRequest {
        platform: PushPlatform::Fcm,
        token: "a-newer-token".into(),
        topic: None,
    })
    .await
    .unwrap();
    assert_eq!(pending.await.unwrap(), Err(NodeError::NotFound));
    assert!(
        phone.node.gateway_grant_for_tests().await.is_none(),
        "the old target's grant does not replace the new token"
    );
    phone.node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_the_gateway_enrolls_again() {
    let first = GatewayMock::start(AUD, [42; 32], now_ms()).await;
    let second = GatewayMock::start(AUD2, [43; 32], now_ms()).await;
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let phone_spec = spec(NodeClass::Phone, &fakes, &endpoints);
    let mut phone = test_node_as_with_gateway(&phone_spec, PushSenders::default(), config(&first))
        .await
        .unwrap();
    enroll(&phone, &first).await;
    phone.node.shutdown().await;
    let other = GatewayConfig {
        allow_loopback_http: true,
        timeout: Duration::from_secs(5),
        ..GatewayConfig::new(&second.url(), AUD2)
    };
    let node = reopen_as_with_gateway(
        &phone.dir,
        &phone.keystore,
        &phone_spec,
        PushSenders::default(),
        other,
    )
    .await
    .unwrap();
    let old = std::mem::replace(&mut phone.node, node);
    drop(old);
    until("the upkeep registered with the new gateway", || async {
        second.counts().register >= 1
    })
    .await;
    let before = second.delivered().len();
    let device = phone
        .node
        .api()
        .register_push(PushRegistrationRequest {
            platform: PushPlatform::Fcm,
            token: FCM_TOKEN.into(),
            topic: None,
        })
        .await
        .unwrap();
    assert!(!device.via_gateway, "another gateway's grant is not kept");
    assert_eq!(
        second.delivered().len(),
        before + 1,
        "a challenge from the new gateway"
    );
    assert!(phone.node.gateway_grant_for_tests().await.is_none());
    let challenge = second.delivered().last().unwrap().payload.clone();
    phone
        .node
        .api()
        .push_gateway_challenge(&challenge)
        .await
        .unwrap();
    assert_eq!(second.counts().confirm, 1);
    assert_eq!(first.counts().register, 1, "the old gateway is left alone");
    assert!(phone.node.gateway_grant_for_tests().await.is_some());
    phone.node.shutdown().await;
}
