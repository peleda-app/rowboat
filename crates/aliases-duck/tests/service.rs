//! The DuckDuckGo connector against a loopback server that answers as the service does.

mod server;

use std::sync::Arc;
use std::time::Duration;

use rowboat_aliases::testing::{Fixture, service};
use rowboat_aliases::{
    AliasAddress, AliasConnector, AliasError, AliasId, AliasMode, AliasService, CreateAlias,
    Secret, check,
};
use rowboat_aliases_duck::{Duck, DuckConfig, reverse_for};
use server::{Canned, Mock, TOKEN};

fn config(mock: &Mock) -> DuckConfig {
    DuckConfig {
        endpoint: mock.url.clone(),
        timeout: Duration::from_millis(800),
        ..DuckConfig::default()
    }
}

fn fixture() -> Fixture {
    let mock = Mock::start();
    Fixture {
        connector: Arc::new(Duck::new(config(&mock)).unwrap()),
        good: Secret::from_text(TOKEN),
        bad: Secret::from_text("duck-wrong-token"),
        limit: None,
        custom_domain: None,
    }
}

fn signed_in(mock: &Mock) -> Arc<dyn AliasService> {
    Duck::new(config(mock))
        .unwrap()
        .connect(&Secret::from_text(TOKEN))
        .unwrap()
}

fn random() -> CreateAlias {
    CreateAlias {
        mode: AliasMode::Random,
        note: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn conformance() {
    service(fixture).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn creates_private_addresses_and_counts_them() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let a = s.create(&random()).await.unwrap();
    assert_eq!(a.address.domain(), "duck.com");
    assert_eq!(a.id.as_str(), a.address.local_part());
    assert!(a.enabled && a.note.is_none() && a.mailboxes.is_empty());
    s.create(&random()).await.unwrap();
    let l = s.limits().await.unwrap();
    assert_eq!((l.max_aliases, l.used, l.replies), (None, Some(2), true));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_duck_lacks_never_reaches_it() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let id = AliasId::new("quiet-otter-lamp").unwrap();
    let who = AliasAddress::new("friend@example.org").unwrap();
    assert_eq!(s.list(None).await.err(), Some(AliasError::Unsupported));
    assert_eq!(
        s.set_enabled(&id, false).await.err(),
        Some(AliasError::Unsupported)
    );
    assert_eq!(s.delete(&id).await, Err(AliasError::Unsupported));
    assert_eq!(
        s.reverse_address(&id, &who).await.err(),
        Some(AliasError::Unsupported)
    );
    let custom = CreateAlias {
        mode: AliasMode::Custom {
            local_part: "shop".into(),
            domain: "duck.com".into(),
        },
        note: None,
    };
    assert_eq!(s.create(&custom).await.err(), Some(AliasError::Unsupported));
    let noted = CreateAlias {
        mode: AliasMode::Random,
        note: Some("shop".into()),
    };
    assert_eq!(s.create(&noted).await.err(), Some(AliasError::Unsupported));
    assert!(mock.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_token_travels_only_in_its_header() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    s.create(&random()).await.unwrap();
    s.limits().await.unwrap();
    let seen = mock.seen();
    assert_eq!(seen.len(), 2);
    for r in seen {
        assert_eq!(r.auth.as_deref(), Some(format!("Bearer {TOKEN}").as_str()));
        assert!(!r.uri.contains(TOKEN));
        assert!(r.body.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limits_refusals_and_outages_are_kinds() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.push(Canned::new(429, "{}").header("retry-after", "120"));
    assert_eq!(
        s.create(&random()).await.err(),
        Some(AliasError::Throttled {
            retry_after_secs: Some(120)
        })
    );
    mock.push(Canned::new(429, "{}"));
    assert_eq!(
        s.create(&random()).await.err(),
        Some(AliasError::Throttled {
            retry_after_secs: None
        })
    );
    mock.push(Canned::new(403, r#"{"error": "forbidden"}"#));
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Refused));
    mock.push(Canned::new(502, "bad gateway"));
    assert_eq!(s.limits().await, Err(AliasError::Unreachable));
    mock.push(Canned::new(401, "{}"));
    assert_eq!(s.limits().await, Err(AliasError::AuthFailed));
    assert_eq!(mock.made(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn hostile_answers_are_malformed() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    for hostile in [
        "x".repeat(2 << 20),
        r#"{"address": "john_at_example.com_quiet"}"#.to_owned(),
        r#"{"address": "quiet@evil.example"}"#.to_owned(),
        r#"{"address": "quiet\r\nBcc: x@example.net"}"#.to_owned(),
        r#"{"address": "-quiet"}"#.to_owned(),
        r#"{"address": ""}"#.to_owned(),
        r#"{"address": "a.b"}"#.to_owned(),
        r#"{"address": ["quiet"]}"#.to_owned(),
        format!(r#"{{"address": "{}"}}"#, "q".repeat(65)),
        "[]".to_owned(),
    ] {
        mock.push(Canned::new(201, hostile));
        assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));
    }
    mock.push(Canned::new(201, r#"{"address": "Quiet-Otter"}"#));
    assert_eq!(
        s.create(&random()).await.unwrap().address.as_str(),
        "quiet-otter@duck.com"
    );
    mock.push(Canned::new(
        200,
        r#"{"stats": {"addresses_generated": "many"}}"#,
    ));
    assert_eq!(s.limits().await, Err(AliasError::Malformed));
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_are_never_followed() {
    let elsewhere = Mock::start();
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.push(Canned::new(307, "").header(
        "location",
        &format!("{}/api/email/addresses", elsewhere.url),
    ));
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Refused));
    assert!(elsewhere.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn created_addresses_reply_through_the_reverse_form() {
    let mock = Mock::start();
    let connector = Duck::new(config(&mock)).unwrap();
    let s = connector.connect(&Secret::from_text(TOKEN)).unwrap();
    let a = s.create(&random()).await.unwrap();
    assert!(!check::is_reverse(&connector, &a.address));
    let who = AliasAddress::new("friend@example.org").unwrap();
    let r = reverse_for(&a.address, &who).unwrap();
    assert_eq!(
        r.local_part(),
        format!("friend_at_example.org_{}", a.address.local_part())
    );
    assert!(check::is_reverse(&connector, &r));
    check::reverse(connector.info(), &who, &r).unwrap();
}
