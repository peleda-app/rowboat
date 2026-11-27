use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use jsonwebtoken::{DecodingKey, Validation};
use rowboat_push_mock::{MockServer, Reply as Mock};
use rowboat_push_send::Device;
use rowboat_push_send::testing::{Harness, Reply, TestDevice, conformance};

use super::*;

const TOKEN: &str = "dEvIcE:APA91b-test_token.example";

fn rsa() -> &'static (String, String) {
    static KEY: OnceLock<(String, String)> = OnceLock::new();
    KEY.get_or_init(|| {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
        (pair.serialize_pem(), pair.public_key_pem())
    })
}

fn account(token_uri: &str) -> String {
    serde_json::json!({
        "type": "service_account",
        "project_id": "peleda-test",
        "private_key_id": "kid-1",
        "private_key": rsa().0,
        "client_email": "push@peleda-test.iam.example.com",
        "token_uri": token_uri,
    })
    .to_string()
}

struct H {
    server: MockServer,
    sender: Arc<FcmSender>,
    _dir: tempfile::TempDir,
}

async fn harness() -> H {
    let server = MockServer::start().await;
    server.reply_always(
        Mock::new(
            200,
            r#"{"access_token":"ya29.test-access","expires_in":3599,"token_type":"Bearer"}"#,
        )
        .on("/token"),
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("service-account.json");
    std::fs::write(&path, account(&format!("{}/token", server.url()))).unwrap();
    let config = FcmConfig {
        endpoint: server.url(),
        ..FcmConfig::new(&path)
    };
    let sender = Arc::new(FcmSender::from_config(config).unwrap());
    H {
        server,
        sender,
        _dir: dir,
    }
}

fn sends(server: &MockServer) -> Vec<rowboat_push_mock::Request> {
    server
        .requests()
        .into_iter()
        .filter(|r| r.path.starts_with("/v1/"))
        .collect()
}

fn token_requests(server: &MockServer) -> Vec<rowboat_push_mock::Request> {
    server
        .requests()
        .into_iter()
        .filter(|r| r.path == "/token")
        .collect()
}

fn error(code: u16, status: &str, error_code: &str) -> String {
    serde_json::json!({"error": {"code": code, "message": "x", "status": status, "details": [
        {"@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError", "errorCode": error_code}
    ]}})
    .to_string()
}

#[async_trait]
impl Harness for H {
    fn sender(&self) -> Arc<dyn PushSender> {
        self.sender.clone()
    }
    fn device(&self) -> TestDevice {
        TestDevice {
            platform: Platform::Fcm,
            token: TOKEN.into(),
            topic: None,
            node: [4; 32],
        }
    }
    fn supports(&self, _: Reply) -> bool {
        true
    }
    async fn reply_next(&self, reply: Reply) {
        let r = match reply {
            Reply::Accept => Mock::new(200, r#"{"name":"projects/peleda-test/messages/1"}"#),
            Reply::Unregistered => Mock::new(404, error(404, "NOT_FOUND", "UNREGISTERED")),
            Reply::RateLimited(s) => {
                Mock::new(429, error(429, "RESOURCE_EXHAUSTED", "QUOTA_EXCEEDED"))
                    .header("retry-after", &s.to_string())
            }
            Reply::RateLimitedNoHint => {
                Mock::new(429, error(429, "RESOURCE_EXHAUSTED", "QUOTA_EXCEEDED"))
            }
            Reply::TooLarge => Mock::new(413, "{}"),
            Reply::BadRequest => Mock::new(400, error(400, "INVALID_ARGUMENT", "INVALID_ARGUMENT")),
            Reply::AuthFailed => {
                Mock::new(401, error(401, "UNAUTHENTICATED", "THIRD_PARTY_AUTH_ERROR"))
            }
            Reply::ServerError => Mock::new(500, error(500, "INTERNAL", "INTERNAL")),
            Reply::Unavailable(s) => Mock::new(503, error(503, "UNAVAILABLE", "UNAVAILABLE"))
                .header("retry-after", &s.to_string()),
        };
        self.server.reply_next(r.on("/v1/"));
    }
    async fn received(&self) -> Vec<Vec<u8>> {
        sends(&self.server)
            .iter()
            .map(|r| {
                let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                STANDARD
                    .decode(v["message"]["data"]["p"].as_str().unwrap())
                    .unwrap()
            })
            .collect()
    }
}

fn delivery(priority: Priority) -> Delivery<'static> {
    Delivery {
        device: Device {
            platform: Platform::Fcm,
            token: TOKEN,
            topic: None,
            node: [4; 32],
        },
        payload: b"sealed-bytes",
        collapse_id: Some("a1-t9"),
        priority,
        ttl_secs: 600,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fcm_sender_conforms() {
    conformance(&harness().await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_service_account_assertion_is_signed_and_traded_once() {
    let h = harness().await;
    h.sender.deliver(&delivery(Priority::High)).await.unwrap();
    h.sender.deliver(&delivery(Priority::Normal)).await.unwrap();
    let tokens = token_requests(&h.server);
    assert_eq!(tokens.len(), 1, "the access token is cached");
    let form = String::from_utf8(tokens[0].body.to_vec()).unwrap();
    assert!(form.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"));
    let jwt = form.split("assertion=").nth(1).unwrap();
    let header = jsonwebtoken::decode_header(jwt).unwrap();
    assert_eq!(header.alg, Algorithm::RS256);
    assert_eq!(header.kid.as_deref(), Some("kid-1"));
    let mut v = Validation::new(Algorithm::RS256);
    v.required_spec_claims = HashSet::new();
    v.validate_aud = false;
    let claims = jsonwebtoken::decode::<serde_json::Value>(
        jwt,
        &DecodingKey::from_rsa_pem(rsa().1.as_bytes()).unwrap(),
        &v,
    )
    .unwrap()
    .claims;
    assert_eq!(claims["iss"], "push@peleda-test.iam.example.com");
    assert_eq!(claims["scope"], SCOPE);
    assert_eq!(claims["aud"], format!("{}/token", h.server.url()));
    assert_eq!(
        claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
        3600
    );

    let sent = sends(&h.server);
    assert_eq!(sent[0].path, "/v1/projects/peleda-test/messages:send");
    assert_eq!(
        sent[0].header("authorization"),
        Some("Bearer ya29.test-access")
    );
    let doc: serde_json::Value = serde_json::from_slice(&sent[0].body).unwrap();
    let m = &doc["message"];
    assert_eq!(m["token"], TOKEN);
    assert_eq!(m["android"]["priority"], "HIGH");
    assert_eq!(m["android"]["ttl"], "600s");
    assert_eq!(m["android"]["collapse_key"], "a1-t9");
    assert!(
        m.get("notification").is_none(),
        "data only: nothing readable"
    );
    let keys: Vec<&String> = m["data"].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["p"]);
    let doc: serde_json::Value = serde_json::from_slice(&sent[1].body).unwrap();
    assert_eq!(doc["message"]["android"]["priority"], "NORMAL");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_access_token_is_forgotten_and_traded_again() {
    let h = harness().await;
    h.sender.deliver(&delivery(Priority::High)).await.unwrap();
    h.server.reply_next(
        Mock::new(401, error(401, "UNAUTHENTICATED", "THIRD_PARTY_AUTH_ERROR")).on("/v1/"),
    );
    assert_eq!(
        h.sender.deliver(&delivery(Priority::High)).await,
        Err(PushSendError::Auth)
    );
    h.sender.deliver(&delivery(Priority::High)).await.unwrap();
    assert_eq!(token_requests(&h.server).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn token_endpoint_failures_are_reported_and_never_send() {
    let server = MockServer::start().await;
    let config = FcmConfig {
        endpoint: server.url(),
        ..FcmConfig::new("/unused")
    };
    let sender = FcmSender::with_service_account(
        config,
        account(&format!("{}/token", server.url())).as_bytes(),
    )
    .unwrap();
    server.reply_next(Mock::new(503, "").on("/token").header("retry-after", "9"));
    assert_eq!(
        sender.deliver(&delivery(Priority::High)).await,
        Err(PushSendError::Unavailable {
            retry_after_ms: Some(9_000)
        })
    );
    server.reply_next(Mock::new(400, r#"{"error":"invalid_grant"}"#).on("/token"));
    assert_eq!(
        sender.deliver(&delivery(Priority::High)).await,
        Err(PushSendError::Auth)
    );
    server.reply_next(Mock::new(200, r#"{"access_token":"bad token\n"}"#).on("/token"));
    assert_eq!(
        sender.deliver(&delivery(Priority::High)).await,
        Err(PushSendError::Auth)
    );
    assert!(sends(&server).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_token_is_never_sent_and_an_unregistered_one_is_reported() {
    let h = harness().await;
    let mut d = delivery(Priority::High);
    d.device.token = "\"},\"x\":{";
    assert_eq!(h.sender.deliver(&d).await, Err(PushSendError::Rejected));
    assert!(sends(&h.server).is_empty());
    h.server
        .reply_next(Mock::new(400, error(400, "INVALID_ARGUMENT", "UNREGISTERED")).on("/v1/"));
    assert_eq!(
        h.sender.deliver(&delivery(Priority::High)).await,
        Err(PushSendError::Unregistered)
    );
}

#[test]
fn the_configuration_is_checked_and_names_the_file_only() {
    let token = "https://oauth2.example.com/token";
    assert!(
        FcmSender::with_service_account(FcmConfig::new("/x"), account(token).as_bytes()).is_ok()
    );
    assert_eq!(
        FcmSender::from_config(FcmConfig::new("/nonexistent/service-account.json")).err(),
        Some(FcmSetupError::File)
    );
    assert_eq!(
        FcmSender::with_service_account(FcmConfig::new("/x"), b"{}").err(),
        Some(FcmSetupError::ServiceAccount)
    );
    let not_service = account(token).replace("service_account", "authorized_user");
    assert_eq!(
        FcmSender::with_service_account(FcmConfig::new("/x"), not_service.as_bytes()).err(),
        Some(FcmSetupError::ServiceAccount)
    );
    let plain = account("http://oauth2.example.com/token");
    assert_eq!(
        FcmSender::with_service_account(FcmConfig::new("/x"), plain.as_bytes()).err(),
        Some(FcmSetupError::Config)
    );
    let bad_project = FcmConfig {
        project_id: Some("../other".into()),
        ..FcmConfig::new("/x")
    };
    assert_eq!(
        FcmSender::with_service_account(bad_project, account(token).as_bytes()).err(),
        Some(FcmSetupError::Config)
    );
}
