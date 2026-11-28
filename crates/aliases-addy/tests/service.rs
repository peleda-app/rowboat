//! The addy.io connector against a loopback server that follows the documented answers.

mod server;

use std::sync::Arc;
use std::time::Duration;

use rowboat_aliases::testing::{Fixture, service};
use rowboat_aliases::{
    AliasAddress, AliasConnector, AliasError, AliasId, AliasMode, AliasService, CreateAlias,
    PageToken, Secret,
};
use rowboat_aliases_addy::{Addy, AddyConfig};
use server::{Canned, KEY, Mock, SHARED_DOMAIN, USERNAME_DOMAIN, alias_json};

fn config(mock: &Mock) -> AddyConfig {
    AddyConfig {
        endpoint: mock.url.clone(),
        timeout: Duration::from_millis(800),
        ..AddyConfig::default()
    }
}

fn fixture(limit: Option<u32>) -> Fixture {
    let mock = Mock::start();
    mock.set_limit(limit);
    mock.set_page_size(7);
    Fixture {
        connector: Arc::new(Addy::new(config(&mock)).unwrap()),
        good: Secret::from_text(KEY),
        bad: Secret::from_text("addy-wrong-key"),
        limit,
        custom_domain: Some(USERNAME_DOMAIN.into()),
    }
}

fn signed_in(mock: &Mock) -> Arc<dyn AliasService> {
    Addy::new(config(mock))
        .unwrap()
        .connect(&Secret::from_text(KEY))
        .unwrap()
}

fn random() -> CreateAlias {
    CreateAlias {
        mode: AliasMode::Random,
        note: None,
    }
}

fn custom(local: &str, domain: &str) -> CreateAlias {
    CreateAlias {
        mode: AliasMode::Custom {
            local_part: local.into(),
            domain: domain.into(),
        },
        note: None,
    }
}

fn friend() -> AliasAddress {
    AliasAddress::new("friend@example.org").unwrap()
}

fn data(v: serde_json::Value) -> String {
    serde_json::json!({ "data": v }).to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn conformance_with_a_shared_domain_limit() {
    service(|| fixture(Some(5))).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn conformance_without_a_limit() {
    service(|| fixture(None)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn replies_come_with_a_paid_plan() {
    let mock = Mock::start();
    mock.set_limit(Some(10));
    let s = signed_in(&mock);
    s.create(&random()).await.unwrap();
    let l = s.limits().await.unwrap();
    assert_eq!(
        (l.max_aliases, l.used, l.replies),
        (Some(10), Some(1), true)
    );
    for free in [None, Some("free"), Some("")] {
        mock.set_subscription(free);
        assert!(!s.limits().await.unwrap().replies);
    }
    let own = Addy::new(AddyConfig {
        replies_without_subscription: true,
        ..config(&mock)
    })
    .unwrap()
    .connect(&Secret::from_text(KEY))
    .unwrap();
    assert!(own.limits().await.unwrap().replies);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_key_travels_only_in_its_header() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let a = s.create(&random()).await.unwrap();
    s.list(None).await.unwrap();
    s.set_enabled(&a.id, false).await.unwrap();
    s.set_enabled(&a.id, true).await.unwrap();
    s.delete(&a.id).await.unwrap();
    let seen = mock.seen();
    assert!(seen.len() >= 6);
    for r in seen {
        assert_eq!(r.auth.as_deref(), Some(format!("Bearer {KEY}").as_str()));
        assert_eq!(r.requested_with.as_deref(), Some("XMLHttpRequest"));
        assert!(!r.uri.contains(KEY));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limits_alias_limits_and_outages_are_kinds() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.push(Canned::new(429, "{}").header("retry-after", "60"));
    assert_eq!(
        s.list(None).await.err(),
        Some(AliasError::Throttled {
            retry_after_secs: Some(60)
        })
    );
    mock.push(
        Canned::new(429, "{\"message\": \"Too Many Attempts.\"}")
            .header("retry-after", "3600")
            .on("/api/v1/aliases"),
    );
    assert_eq!(
        s.create(&random()).await.err(),
        Some(AliasError::Throttled {
            retry_after_secs: Some(3600)
        })
    );
    mock.set_limit(Some(0));
    assert_eq!(
        s.create(&random()).await.err(),
        Some(AliasError::LimitReached)
    );
    mock.set_limit(None);
    mock.push(Canned::new(503, "maintenance"));
    assert_eq!(s.limits().await, Err(AliasError::Unreachable));
    mock.push(Canned::new(401, "{\"message\": \"Unauthenticated.\"}"));
    assert_eq!(s.limits().await, Err(AliasError::AuthFailed));
    assert!(mock.emails().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_alias_the_service_changes_is_undone() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    assert_eq!(
        s.create(&custom("shop", SHARED_DOMAIN)).await.err(),
        Some(AliasError::Refused)
    );
    assert!(
        mock.emails().is_empty(),
        "the changed alias was left behind"
    );
    let a = s.create(&custom("shop", USERNAME_DOMAIN)).await.unwrap();
    assert_eq!(a.address.as_str(), "shop@johndoe.anonaddy.com");
    assert_eq!(
        s.create(&custom("shop", USERNAME_DOMAIN)).await.err(),
        Some(AliasError::Taken)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn custom_local_parts_in_the_reverse_form_never_leave() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    for bad in ["a+b", "a=b", "shop+friend=example.org"] {
        assert_eq!(
            s.create(&custom(bad, USERNAME_DOMAIN)).await.err(),
            Some(AliasError::InvalidInput)
        );
    }
    assert!(mock.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn ids_and_tokens_that_are_not_addys_never_leave() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    for id in ["../account-details", "a/../../x", "a?page=1", "a%2f"] {
        let id = AliasId::new(id).unwrap();
        assert_eq!(s.delete(&id).await, Err(AliasError::NotFound));
        assert_eq!(
            s.set_enabled(&id, false).await.err(),
            Some(AliasError::NotFound)
        );
        assert_eq!(
            s.set_enabled(&id, true).await.err(),
            Some(AliasError::NotFound)
        );
        assert_eq!(
            s.reverse_address(&id, &friend()).await.err(),
            Some(AliasError::NotFound)
        );
    }
    for t in ["0", "1", "x", "1000000"] {
        let t = PageToken::new(t).unwrap();
        assert_eq!(s.list(Some(&t)).await.err(), Some(AliasError::InvalidInput));
    }
    assert!(mock.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn reverse_addresses_are_built_without_asking_the_service() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let a = s.create(&custom("shop", USERNAME_DOMAIN)).await.unwrap();
    let before = mock.seen().len();
    let r = s.reverse_address(&a.id, &friend()).await.unwrap();
    assert_eq!(r.as_str(), "shop+friend=example.org@johndoe.anonaddy.com");
    let after = mock.seen();
    assert_eq!(after.len(), before + 1);
    assert!(after.last().unwrap().method == "GET");

    let odd = AliasAddress::new("a=b@example.org").unwrap();
    assert_eq!(
        s.reverse_address(&a.id, &odd).await.err(),
        Some(AliasError::Unsupported)
    );
    let own = s.create(&custom("shop", "mydomain.example")).await.unwrap();
    assert_eq!(
        s.reverse_address(&own.id, &friend()).await.err(),
        Some(AliasError::Unsupported)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn hostile_answers_are_malformed() {
    let mock = Mock::start();
    let s = signed_in(&mock);

    mock.push(Canned::new(200, "x".repeat(2 << 20)));
    assert_eq!(s.limits().await, Err(AliasError::Malformed));
    mock.push(Canned::new(200, "[]"));
    assert_eq!(s.limits().await, Err(AliasError::Malformed));

    let page = |current: u32, last: u32, items: Vec<serde_json::Value>| {
        serde_json::json!({"data": items, "meta": {"current_page": current, "last_page": last}})
            .to_string()
    };
    mock.push(Canned::new(
        200,
        page(
            1,
            1,
            vec![
                alias_json("a", "a@anonaddy.me", true, None),
                alias_json("a", "b@anonaddy.me", true, None),
            ],
        ),
    ));
    assert_eq!(s.list(None).await.err(), Some(AliasError::Malformed));
    mock.push(Canned::new(200, page(3, 9, vec![])));
    assert_eq!(s.list(None).await.err(), Some(AliasError::Malformed));
    let many: Vec<_> = (0..101)
        .map(|i| alias_json(&format!("a{i}"), &format!("a{i}@anonaddy.me"), true, None))
        .collect();
    mock.push(Canned::new(200, page(1, 1, many)));
    assert_eq!(s.list(None).await.err(), Some(AliasError::Malformed));

    mock.push(
        Canned::new(
            201,
            data(alias_json(
                "z",
                "a+friend=example.org@anonaddy.me",
                true,
                None,
            )),
        )
        .on("/api/v1/aliases"),
    );
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));
    mock.push(
        Canned::new(201, data(alias_json("z", "off@anonaddy.me", false, None)))
            .on("/api/v1/aliases"),
    );
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));

    let a = s.create(&random()).await.unwrap();
    mock.push(
        Canned::new(200, data(alias_json("other", "x@anonaddy.me", true, None)))
            .on("/api/v1/active-aliases"),
    );
    assert_eq!(
        s.set_enabled(&a.id, true).await.err(),
        Some(AliasError::Malformed)
    );
    mock.push(
        Canned::new(
            200,
            data(alias_json(a.id.as_str(), a.address.as_str(), false, None)),
        )
        .on("/api/v1/active-aliases"),
    );
    assert_eq!(
        s.set_enabled(&a.id, true).await.err(),
        Some(AliasError::Malformed)
    );
    let get = format!("/api/v1/aliases/{}", a.id.as_str());
    mock.push(
        Canned::new(
            200,
            data(alias_json(a.id.as_str(), a.address.as_str(), true, None)),
        )
        .on(&get),
    );
    assert_eq!(
        s.set_enabled(&a.id, false).await.err(),
        Some(AliasError::Malformed)
    );
    assert_eq!(mock.active(a.id.as_str()), Some(false));

    mock.push(
        Canned::new(
            200,
            data(alias_json(
                a.id.as_str(),
                "a@evil.example\r\nbcc: x@example.net",
                true,
                None,
            )),
        )
        .on(&get),
    );
    assert_eq!(
        s.reverse_address(&a.id, &friend()).await.err(),
        Some(AliasError::Malformed)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_are_never_followed() {
    let elsewhere = Mock::start();
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.push(Canned::new(302, "").header(
        "location",
        &format!("{}/api/v1/account-details", elsewhere.url),
    ));
    assert_eq!(s.limits().await, Err(AliasError::Refused));
    assert!(elsewhere.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn listing_follows_every_page_and_skips_deleted_aliases() {
    let mock = Mock::start();
    mock.set_page_size(3);
    let s = signed_in(&mock);
    for _ in 0..7 {
        s.create(&random()).await.unwrap();
    }
    let mut got = Vec::new();
    let mut after = None;
    loop {
        let p = s.list(after.as_ref()).await.unwrap();
        got.extend(p.aliases);
        match p.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    assert_eq!(got.len(), 7);

    let mut deleted = alias_json("d", "gone@anonaddy.me", true, Some("line\nbreak"));
    deleted["deleted_at"] = "2020-01-01 00:00:00".into();
    let kept = alias_json("k", "kept@anonaddy.me", true, Some("line\nbreak"));
    mock.push(Canned::new(
        200,
        serde_json::json!({"data": [deleted, kept], "meta": {"current_page": 1, "last_page": 1}})
            .to_string(),
    ));
    let p = s.list(None).await.unwrap();
    assert_eq!(p.aliases.len(), 1);
    assert_eq!(p.aliases[0].note.as_deref(), Some("line break"));
}

#[tokio::test(flavor = "multi_thread")]
async fn reverse_addresses_carry_long_recipients() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let a = s.create(&random()).await.unwrap();
    let long = AliasAddress::new("noreply-notifications@accounts.examplecorporation.com").unwrap();
    let r = s.reverse_address(&a.id, &long).await.unwrap();
    assert_eq!(
        r.local_part(),
        format!(
            "{}+noreply-notifications=accounts.examplecorporation.com",
            a.address.local_part()
        )
    );
    let sixty = AliasAddress::new(format!("{}@example.org", "n".repeat(60))).unwrap();
    assert!(s.reverse_address(&a.id, &sixty).await.is_ok());
    let uuid = s
        .create(&custom(
            "8c3d2a5e-1f4b-4c6d-9e7f-0a1b2c3d4e5f",
            USERNAME_DOMAIN,
        ))
        .await
        .unwrap();
    assert!(s.reverse_address(&uuid.id, &sixty).await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_created_alias_that_fails_the_checks_is_deleted_again() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.create_next_as("shop+friend=example.org@anonaddy.me");
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));
    assert!(
        mock.emails().is_empty(),
        "the reverse-shaped alias was left"
    );

    mock.create_next_as("evil@anonaddy.me\r\nBcc: x@example.net");
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));
    assert!(mock.emails().is_empty(), "the unreadable alias was left");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_clean_up_is_not_reported_as_a_refusal() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.create_next_as("shop.x@anonaddy.me");
    mock.push(Canned::new(500, "{}").on("/api/v1/aliases/50c9e585-e7f5-41c4-9016-000000000001"));
    assert_eq!(
        s.create(&custom("shop", SHARED_DOMAIN)).await.err(),
        Some(AliasError::Unreachable)
    );
    assert_eq!(mock.emails().len(), 1);
}
