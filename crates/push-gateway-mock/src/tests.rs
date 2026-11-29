use ed25519_dalek::SigningKey;
use rowboat_push_gateway::*;

use super::*;

const AUD: &str = "alerts.example";
const NOW: i64 = 1_800_000_000_000;

fn target() -> Target {
    Target {
        platform: Platform::Fcm,
        token: "fcm-token-1".into(),
        topic: None,
    }
}

async fn post(mock: &GatewayMock, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
    let r = reqwest::Client::new()
        .post(format!("{}{path}", mock.url()))
        .body(body)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
}

#[tokio::test]
async fn it_plays_the_whole_flow_with_the_gateways_answers() {
    let mock = GatewayMock::start(AUD, [42; 32], NOW).await;
    let device = SigningKey::from_bytes(&[1; 32]);
    let sender = SigningKey::from_bytes(&[2; 32]);
    let reg = Register {
        v: REGISTER_VERSION,
        audience: AUD.into(),
        device: device.verifying_key().to_bytes(),
        target: target(),
        at_ms: NOW,
    };
    assert_eq!(post(&mock, "/v1/register", reg.sign(&device)).await.0, 202);
    let ch = decode_challenge(&mock.delivered()[0].payload).unwrap();
    let confirm = Confirm {
        v: REGISTER_VERSION,
        audience: AUD.into(),
        device: reg.device,
        target: target(),
        issued_ms: ch.issued_ms,
        code: ch.code,
    };
    let (status, body) = post(&mock, "/v1/confirm", confirm.sign(&device)).await;
    assert_eq!(status, 200);
    let receipt = decode_receipt(&body).unwrap();
    let cap = Capability {
        v: CAPABILITY_VERSION,
        audience: AUD.into(),
        group: [7; 32],
        device: reg.device,
        sender: sender.verifying_key().to_bytes(),
        target: target(),
        receipt,
        not_before_ms: NOW,
        expires_ms: NOW + 86_400_000,
    }
    .sign(&device);
    let p = Push {
        v: PUSH_VERSION,
        capability: cap.clone(),
        id: [1; 16],
        at_ms: NOW,
        content: Content::Wake,
        priority: Priority::High,
        ttl_secs: 60,
        collapse_id: None,
    }
    .sign(&sender);
    assert_eq!(
        post(&mock, "/v1/push", p.clone()).await,
        (202, b"accepted".to_vec())
    );
    assert_eq!(post(&mock, "/v1/push", p).await, (409, b"replay".to_vec()));
    assert!(mock.delivered()[1].wake);

    let forged = Push {
        v: PUSH_VERSION,
        capability: cap.clone(),
        id: [2; 16],
        at_ms: NOW,
        content: Content::Wake,
        priority: Priority::High,
        ttl_secs: 60,
        collapse_id: None,
    }
    .sign(&device);
    assert_eq!(post(&mock, "/v1/push", forged).await.0, 401);

    let rv = Revoke {
        v: REVOKE_VERSION,
        audience: AUD.into(),
        group: [7; 32],
        device: reg.device,
        target: target(),
        receipt,
        before_ms: NOW + 1,
        at_ms: NOW,
    }
    .sign(&device);
    assert_eq!(post(&mock, "/v1/revoke", rv).await.0, 200);
    let again = Push {
        v: PUSH_VERSION,
        capability: cap,
        id: [3; 16],
        at_ms: NOW,
        content: Content::Wake,
        priority: Priority::High,
        ttl_secs: 60,
        collapse_id: None,
    }
    .sign(&sender);
    assert_eq!(
        post(&mock, "/v1/push", again).await,
        (403, b"revoked".to_vec())
    );
    assert_eq!(post(&mock, "/v1/push", vec![0; MAX_BODY + 1]).await.0, 413);
    assert_eq!(
        mock.counts().push,
        4,
        "an oversized body never reaches the handler"
    );
}

#[tokio::test]
async fn a_stalled_answer_waits_once() {
    let mock = GatewayMock::start(AUD, [42; 32], NOW).await;
    let device = SigningKey::from_bytes(&[1; 32]);
    let reg = Register {
        v: REGISTER_VERSION,
        audience: AUD.into(),
        device: device.verifying_key().to_bytes(),
        target: target(),
        at_ms: NOW,
    };
    mock.stall_next(std::time::Duration::from_millis(400));
    let started = std::time::Instant::now();
    assert_eq!(post(&mock, "/v1/register", reg.sign(&device)).await.0, 202);
    assert!(started.elapsed() >= std::time::Duration::from_millis(400));
    let again = std::time::Instant::now();
    assert_eq!(post(&mock, "/v1/register", reg.sign(&device)).await.0, 202);
    assert!(again.elapsed() < std::time::Duration::from_millis(400));
}
