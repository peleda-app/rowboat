use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use jsonwebtoken::{DecodingKey, Validation};
use rowboat_push_mock::{MockServer, Reply as Mock};
use rowboat_push_send::Device;
use rowboat_push_send::testing::{Harness, Reply, TestDevice, conformance};

use super::*;

const TOKEN: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";
const TOPIC: &str = "app.example.peleda";

struct Key {
    pem: String,
    public_pem: String,
    _dir: tempfile::TempDir,
    path: PathBuf,
}

fn key() -> Key {
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("AuthKey_TESTKEY001.p8");
    std::fs::write(&path, pair.serialize_pem()).unwrap();
    Key {
        pem: pair.serialize_pem(),
        public_pem: pair.public_key_pem(),
        _dir: dir,
        path,
    }
}

fn config(key: &Key, server: &MockServer) -> ApnsConfig {
    ApnsConfig {
        production: server.url(),
        sandbox: format!("{}/sandbox", server.url()),
        topics: vec![TOPIC.to_owned()],
        ..ApnsConfig::new(&key.path, "TESTKEY001", "TEAMID0001")
    }
}

struct H {
    server: MockServer,
    sender: Arc<ApnsSender>,
    _key: Key,
}

async fn harness() -> H {
    let server = MockServer::start().await;
    let key = key();
    let sender = Arc::new(ApnsSender::from_config(config(&key, &server)).unwrap());
    H {
        server,
        sender,
        _key: key,
    }
}

fn payload_of(body: &[u8]) -> Vec<u8> {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap();
    STANDARD.decode(v["p"].as_str().unwrap()).unwrap()
}

#[async_trait]
impl Harness for H {
    fn sender(&self) -> Arc<dyn PushSender> {
        self.sender.clone()
    }
    fn device(&self) -> TestDevice {
        TestDevice {
            platform: Platform::Apns,
            token: TOKEN.into(),
            topic: Some(TOPIC.into()),
            node: [3; 32],
        }
    }
    fn supports(&self, _: Reply) -> bool {
        true
    }
    async fn reply_next(&self, reply: Reply) {
        let r = match reply {
            Reply::Accept => Mock::new(200, ""),
            Reply::Unregistered => Mock::new(410, r#"{"reason":"Unregistered","timestamp":1}"#),
            Reply::RateLimited(s) => Mock::new(429, r#"{"reason":"TooManyRequests"}"#)
                .header("retry-after", &s.to_string()),
            Reply::RateLimitedNoHint => Mock::new(429, r#"{"reason":"TooManyRequests"}"#),
            Reply::TooLarge => Mock::new(413, r#"{"reason":"PayloadTooLarge"}"#),
            Reply::BadRequest => Mock::new(400, r#"{"reason":"BadTopic"}"#),
            Reply::AuthFailed => Mock::new(403, r#"{"reason":"InvalidProviderToken"}"#),
            Reply::ServerError => Mock::new(500, r#"{"reason":"InternalServerError"}"#),
            Reply::Unavailable(s) => Mock::new(503, r#"{"reason":"ServiceUnavailable"}"#)
                .header("retry-after", &s.to_string()),
        };
        self.server.reply_next(r);
    }
    async fn received(&self) -> Vec<Vec<u8>> {
        self.server
            .requests()
            .iter()
            .map(|r| payload_of(&r.body))
            .collect()
    }
}

fn delivery(priority: Priority, platform: Platform) -> Delivery<'static> {
    Delivery {
        device: Device {
            platform,
            token: TOKEN,
            topic: Some(TOPIC),
            node: [3; 32],
        },
        payload: b"sealed-bytes",
        collapse_id: Some("a1-t9"),
        priority,
        ttl_secs: 600,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_apns_sender_conforms() {
    conformance(&harness().await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_alert_carries_a_signed_provider_token_and_nothing_readable() {
    let h = harness().await;
    h.sender
        .deliver(&delivery(Priority::High, Platform::Apns))
        .await
        .unwrap();
    let r = &h.server.requests()[0];
    assert_eq!(r.method, "POST");
    assert_eq!(r.path, format!("/3/device/{TOKEN}"));
    assert_eq!(r.header("apns-topic"), Some(TOPIC));
    assert_eq!(r.header("apns-push-type"), Some("alert"));
    assert_eq!(r.header("apns-priority"), Some("10"));
    assert_eq!(r.header("apns-collapse-id"), Some("a1-t9"));
    let jwt = r
        .header("authorization")
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    let header = jsonwebtoken::decode_header(jwt).unwrap();
    assert_eq!(header.alg, Algorithm::ES256);
    assert_eq!(header.kid.as_deref(), Some("TESTKEY001"));
    let mut v = Validation::new(Algorithm::ES256);
    v.required_spec_claims = HashSet::new();
    v.validate_exp = false;
    let claims = jsonwebtoken::decode::<serde_json::Value>(
        jwt,
        &DecodingKey::from_ec_pem(h._key.public_pem.as_bytes()).unwrap(),
        &v,
    )
    .unwrap()
    .claims;
    assert_eq!(claims["iss"], "TEAMID0001");
    let iat = claims["iat"].as_u64().unwrap();
    assert!(iat.abs_diff(now_secs()) < 120);
    let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(doc["aps"]["alert"]["body"], "New mail");
    assert_eq!(doc["aps"]["mutable-content"], 1);
    assert_eq!(payload_of(&r.body), b"sealed-bytes");
    let keys: Vec<&String> = doc.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        ["aps", "p"],
        "nothing but the fixed alert and the sealed payload"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_update_is_a_background_push_and_the_sandbox_has_its_own_endpoint() {
    let h = harness().await;
    h.sender
        .deliver(&delivery(Priority::Normal, Platform::ApnsSandbox))
        .await
        .unwrap();
    let r = &h.server.requests()[0];
    assert!(r.path.starts_with("/sandbox/3/device/"));
    assert_eq!(r.header("apns-push-type"), Some("background"));
    assert_eq!(r.header("apns-priority"), Some("5"));
    let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(doc["aps"]["content-available"], 1);
    assert!(doc["aps"].get("alert").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_token_is_reused_and_renewed_after_apns_refuses_it() {
    let h = harness().await;
    for _ in 0..2 {
        h.sender
            .deliver(&delivery(Priority::High, Platform::Apns))
            .await
            .unwrap();
    }
    let auth: Vec<String> = h
        .server
        .requests()
        .iter()
        .map(|r| r.header("authorization").unwrap().to_owned())
        .collect();
    assert_eq!(auth[0], auth[1], "one token for many requests");
    h.server
        .reply_next(Mock::new(403, r#"{"reason":"ExpiredProviderToken"}"#));
    assert_eq!(
        h.sender
            .deliver(&delivery(Priority::High, Platform::Apns))
            .await,
        Err(PushSendError::Auth)
    );
    assert!(h.sender.token.lock().unwrap().is_none(), "forgotten");
    h.sender
        .deliver(&delivery(Priority::High, Platform::Apns))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_device_token_removes_the_registration_and_a_bad_token_is_never_sent() {
    let h = harness().await;
    h.server
        .reply_next(Mock::new(400, r#"{"reason":"BadDeviceToken"}"#));
    assert_eq!(
        h.sender
            .deliver(&delivery(Priority::High, Platform::Apns))
            .await,
        Err(PushSendError::Unregistered)
    );
    let mut d = delivery(Priority::High, Platform::Apns);
    d.device.token = "../../admin";
    assert_eq!(h.sender.deliver(&d).await, Err(PushSendError::Rejected));
    d.device.token = TOKEN;
    d.device.topic = None;
    assert_eq!(h.sender.deliver(&d).await, Err(PushSendError::Rejected));
    assert_eq!(
        h.server.requests().len(),
        1,
        "no request for a malformed device"
    );
    h.server
        .reply_next(Mock::new(500, "x".repeat(MAX_ERROR_BODY * 4)));
    assert!(matches!(
        h.sender
            .deliver(&delivery(Priority::High, Platform::Apns))
            .await,
        Err(PushSendError::Unavailable { .. })
    ));
}

#[test]
fn the_configuration_is_checked_and_names_the_key_file_only() {
    let k = key();
    let good = ApnsConfig::new(&k.path, "TESTKEY001", "TEAMID0001");
    assert!(ApnsSender::from_config(good.clone()).is_ok());
    assert_eq!(
        ApnsSender::from_config(ApnsConfig::new(
            "/nonexistent/AuthKey.p8",
            "TESTKEY001",
            "TEAMID0001"
        ))
        .err(),
        Some(ApnsSetupError::KeyFile)
    );
    assert_eq!(
        ApnsSender::with_key(good.clone(), b"not a key").err(),
        Some(ApnsSetupError::Key)
    );
    let rsa = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
    assert!(ApnsSender::with_key(good.clone(), rsa.serialize_pem().as_bytes()).is_err());
    let bad_id = ApnsConfig::new(&k.path, "short", "TEAMID0001");
    assert_eq!(
        ApnsSender::from_config(bad_id).err(),
        Some(ApnsSetupError::Config)
    );
    let plain_http = ApnsConfig {
        production: "http://api.push.example.com".into(),
        ..good.clone()
    };
    assert_eq!(
        ApnsSender::with_key(plain_http, k.pem.as_bytes()).err(),
        Some(ApnsSetupError::Config)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_topic_the_operator_did_not_list_is_refused() {
    let h = harness().await;
    let mut d = delivery(Priority::High, Platform::Apns);
    d.device.topic = Some("org.example.someone-else");
    assert_eq!(h.sender.deliver(&d).await, Err(PushSendError::Rejected));
    assert!(
        h.server.requests().is_empty(),
        "nothing reached the service"
    );
    assert_eq!(
        ApnsConfig::new("/k.p8", "TESTKEY001", "TEAMID0001").topics,
        vec![DEFAULT_TOPIC.to_owned()]
    );
    let k = key();
    let none = ApnsConfig {
        topics: Vec::new(),
        ..ApnsConfig::new(&k.path, "TESTKEY001", "TEAMID0001")
    };
    assert_eq!(
        ApnsSender::with_key(none, k.pem.as_bytes()).err(),
        Some(ApnsSetupError::Config)
    );
}
