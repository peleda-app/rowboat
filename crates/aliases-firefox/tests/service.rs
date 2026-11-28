//! The Firefox Relay connector against a loopback server that follows the documented answers.

mod server;

use std::sync::Arc;
use std::time::Duration;

use rowboat_aliases::testing::{self, Fixture, service};
use rowboat_aliases::{
    AliasAddress, AliasConnector, AliasError, AliasId, AliasMode, AliasPage, AliasService,
    CreateAlias, PageToken, Secret,
};
use rowboat_aliases_firefox::{Firefox, FirefoxConfig};
use server::{CUSTOM_DOMAIN, Canned, KEY, Mock, mask_json};

fn config(mock: &Mock) -> FirefoxConfig {
    FirefoxConfig {
        endpoint: mock.url.clone(),
        timeout: Duration::from_millis(800),
        page_size: 7,
        ..FirefoxConfig::default()
    }
}

fn fixture_on(mock: &Mock, limit: Option<u32>) -> Fixture {
    Fixture {
        connector: Arc::new(Firefox::new(config(mock)).unwrap()),
        good: Secret::from_text(KEY),
        bad: Secret::from_text("ffffffffffffffffffffffffffffffffffffffff"),
        limit,
        custom_domain: Some(CUSTOM_DOMAIN.into()),
    }
}

fn premium() -> Fixture {
    fixture_on(&Mock::start(), None)
}

fn free() -> Fixture {
    let mock = Mock::start();
    mock.set_premium(false);
    fixture_on(&mock, Some(5))
}

fn signed_in(mock: &Mock) -> Arc<dyn AliasService> {
    Firefox::new(config(mock))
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

async fn all(s: &dyn AliasService) -> Vec<rowboat_aliases::Alias> {
    let mut got = Vec::new();
    let mut after: Option<PageToken> = None;
    for _ in 0..100 {
        let p: AliasPage = s.list(after.as_ref()).await.unwrap();
        got.extend(p.aliases);
        match p.next {
            Some(n) => after = Some(n),
            None => return got,
        }
    }
    panic!("listing never ended");
}

#[tokio::test(flavor = "multi_thread")]
async fn conformance_on_premium() {
    service(premium).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn conformance_on_the_free_plan() {
    testing::describes_itself(&free());
    testing::refuses_bad_credentials(&free()).await;
    testing::lifecycle(&free()).await;
    testing::unsupported_calls(&free()).await;
    testing::limits_hold(&free()).await;
    testing::hostile_requests_never_leave(&free()).await;
    testing::paging(&free()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_plan_decides_limits_replies_and_custom_masks() {
    let mock = Mock::start();
    mock.set_premium(false);
    let s = signed_in(&mock);
    s.create(&random()).await.unwrap();
    let l = s.limits().await.unwrap();
    assert_eq!(
        (l.max_aliases, l.used, l.replies),
        (Some(5), Some(1), false)
    );
    assert_eq!(
        s.create(&custom("shop", CUSTOM_DOMAIN)).await.err(),
        Some(AliasError::LimitReached)
    );
    mock.set_premium(true);
    let l = s.limits().await.unwrap();
    assert_eq!((l.max_aliases, l.used, l.replies), (None, None, true));
    let unlimited = Firefox::new(FirefoxConfig {
        free_masks: None,
        ..config(&mock)
    })
    .unwrap()
    .connect(&Secret::from_text(KEY))
    .unwrap();
    mock.set_premium(false);
    assert_eq!(unlimited.limits().await.unwrap().max_aliases, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_key_travels_only_in_its_header() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let a = s.create(&random()).await.unwrap();
    all(&*s).await;
    s.set_enabled(&a.id, false).await.unwrap();
    s.set_enabled(&a.id, true).await.unwrap();
    s.delete(&a.id).await.unwrap();
    s.limits().await.unwrap();
    let seen = mock.seen();
    assert!(seen.len() >= 7);
    for r in seen {
        assert_eq!(r.auth.as_deref(), Some(format!("Token {KEY}").as_str()));
        assert!(!r.uri.contains(KEY));
        assert!(!r.body.contains(KEY));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limits_refusals_and_outages_are_kinds() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.push(
        Canned::new(429, r#"{"detail": "Request was throttled."}"#).header("retry-after", "42"),
    );
    assert_eq!(
        s.list(None).await.err(),
        Some(AliasError::Throttled {
            retry_after_secs: Some(42)
        })
    );
    mock.push(Canned::new(429, "{}").on("/api/v1/relayaddresses/"));
    assert_eq!(
        s.create(&random()).await.err(),
        Some(AliasError::Throttled {
            retry_after_secs: None
        })
    );
    mock.set_paused(true);
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Refused));
    mock.set_paused(false);
    mock.push(Canned::new(503, "maintenance"));
    assert_eq!(s.limits().await, Err(AliasError::Unreachable));
    mock.push(Canned::new(401, r#"{"detail": "Invalid token."}"#));
    assert_eq!(s.limits().await, Err(AliasError::AuthFailed));
    mock.push(
        Canned::new(400, r#"{"detail": "x", "error_code": "need_subdomain"}"#)
            .on("/api/v1/domainaddresses/"),
    );
    assert_eq!(
        s.create(&custom("shop", CUSTOM_DOMAIN)).await.err(),
        Some(AliasError::Unsupported)
    );
    assert!(mock.addresses().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn custom_masks_go_only_to_the_persons_subdomain() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    for (local, domain) in [
        ("shop", "mozmail.com"),
        ("shop", "a.b.mozmail.com"),
        ("shop", "evil.example"),
        ("shop", "relay.firefox.com"),
        ("sh+op", CUSTOM_DOMAIN),
        ("sh_op", CUSTOM_DOMAIN),
    ] {
        assert_eq!(
            s.create(&custom(local, domain)).await.err(),
            Some(AliasError::InvalidInput)
        );
    }
    let long = CreateAlias {
        mode: AliasMode::Random,
        note: Some("n".repeat(65)),
    };
    assert_eq!(s.create(&long).await.err(), Some(AliasError::InvalidInput));
    assert!(mock.seen().is_empty());

    let a = s.create(&custom("shop", CUSTOM_DOMAIN)).await.unwrap();
    assert_eq!(a.address.as_str(), "shop@gardener.mozmail.com");
    assert!(a.id.as_str().starts_with('d'));
    s.delete(&a.id).await.unwrap();
    assert_eq!(
        s.create(&custom("shop", CUSTOM_DOMAIN)).await.err(),
        Some(AliasError::Taken)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn notes_reach_the_service_as_descriptions() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let a = s
        .create(&CreateAlias {
            mode: AliasMode::Random,
            note: Some("newsletter".into()),
        })
        .await
        .unwrap();
    assert_eq!(a.note.as_deref(), Some("newsletter"));
    let listed = all(&*s).await;
    assert_eq!(listed[0].note.as_deref(), Some("newsletter"));
}

#[tokio::test(flavor = "multi_thread")]
async fn ids_and_tokens_that_are_not_relays_never_leave() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    for id in ["../profiles", "r1/../../x", "r1?x=1", "x1", "r01", "1"] {
        let id = AliasId::new(id).unwrap();
        assert_eq!(s.delete(&id).await, Err(AliasError::NotFound));
        assert_eq!(
            s.set_enabled(&id, false).await.err(),
            Some(AliasError::NotFound)
        );
    }
    for t in [
        "0",
        "x1",
        "r",
        "r01",
        "d-1",
        "r99999999999999999999",
        "r123456789012345678901",
    ] {
        let t = PageToken::new(t).unwrap();
        assert_eq!(s.list(Some(&t)).await.err(), Some(AliasError::InvalidInput));
    }
    assert!(mock.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn both_lists_are_listed_and_numbers_never_collide() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let mut made = Vec::new();
    for i in 0..9 {
        made.push(s.create(&random()).await.unwrap().id);
        made.push(
            s.create(&custom(&format!("c{i}"), CUSTOM_DOMAIN))
                .await
                .unwrap()
                .id,
        );
    }
    let mut got: Vec<AliasId> = all(&*s).await.into_iter().map(|a| a.id).collect();
    got.sort();
    made.sort();
    assert_eq!(got, made);

    mock.push(
        Canned::new(
            200,
            serde_json::json!([mask_json(1, "a@mozmail.com", true, "", false)]).to_string(),
        )
        .on("/api/v1/relayaddresses/"),
    );
    mock.push(
        Canned::new(
            200,
            serde_json::json!([mask_json(1, "b@gardener.mozmail.com", true, "", true)]).to_string(),
        )
        .on("/api/v1/domainaddresses/"),
    );
    let ids: Vec<String> = all(&*s)
        .await
        .into_iter()
        .map(|a| a.id.as_str().to_owned())
        .collect();
    assert_eq!(ids, vec!["r1".to_owned(), "d1".to_owned()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forbidden_custom_list_is_empty() {
    let mock = Mock::start();
    mock.forbid_domain_list();
    let s = signed_in(&mock);
    s.create(&random()).await.unwrap();
    assert_eq!(all(&*s).await.len(), 1);
    mock.push(Canned::new(403, "{}").on("/api/v1/relayaddresses/"));
    assert_eq!(s.list(None).await.err(), Some(AliasError::Refused));
}

#[tokio::test(flavor = "multi_thread")]
async fn replies_have_no_lookup() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let a = s.create(&random()).await.unwrap();
    let who = AliasAddress::new("friend@example.org").unwrap();
    let before = mock.seen().len();
    assert_eq!(
        s.reverse_address(&a.id, &who).await.err(),
        Some(AliasError::Unsupported)
    );
    assert_eq!(mock.seen().len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn hostile_answers_are_malformed() {
    let mock = Mock::start();
    let s = signed_in(&mock);

    mock.push(Canned::new(200, "x".repeat(2 << 20)));
    assert_eq!(s.limits().await, Err(AliasError::Malformed));
    mock.push(Canned::new(200, "{}"));
    assert_eq!(s.limits().await, Err(AliasError::Malformed));

    let list = |items: Vec<serde_json::Value>| serde_json::Value::Array(items).to_string();
    for hostile in [
        list(vec![
            mask_json(1, "a@mozmail.com", true, "", false),
            mask_json(1, "b@mozmail.com", true, "", false),
        ]),
        list(vec![
            mask_json(1, "a@mozmail.com", true, "", false),
            mask_json(2, "a@mozmail.com", true, "", false),
        ]),
        list(vec![mask_json(1, "a@evil.example", true, "", false)]),
        list(vec![mask_json(
            1,
            "replies@relay.firefox.com",
            true,
            "",
            false,
        )]),
        list(vec![mask_json(
            1,
            "a@mozmail.com\r\nbcc: x@example.net",
            true,
            "",
            false,
        )]),
        r#"{"results": []}"#.to_owned(),
    ] {
        mock.push(Canned::new(200, hostile).on("/api/v1/relayaddresses/"));
        assert_eq!(s.list(None).await.err(), Some(AliasError::Malformed));
    }

    mock.create_next_as("replies@relay.firefox.com");
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));
    mock.create_next_as("a@evil.example");
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));
    assert!(mock.addresses().is_empty(), "a hostile mask was left");

    let a = s.create(&random()).await.unwrap();
    let n: u64 = a.id.as_str()[1..].parse().unwrap();
    let path = format!("/api/v1/relayaddresses/{n}/");
    mock.push(
        Canned::new(
            200,
            mask_json(99, a.address.as_str(), false, "", false).to_string(),
        )
        .on(&path),
    );
    assert_eq!(
        s.set_enabled(&a.id, false).await.err(),
        Some(AliasError::Malformed)
    );
    mock.push(
        Canned::new(
            200,
            mask_json(n, a.address.as_str(), true, "", false).to_string(),
        )
        .on(&path),
    );
    assert_eq!(
        s.set_enabled(&a.id, false).await.err(),
        Some(AliasError::Malformed)
    );
    assert_eq!(mock.enabled(false, n), Some(true));
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_are_never_followed() {
    let elsewhere = Mock::start();
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.push(
        Canned::new(302, "").header("location", &format!("{}/api/v1/profiles/", elsewhere.url)),
    );
    assert_eq!(s.limits().await, Err(AliasError::Refused));
    assert!(elsewhere.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_clean_up_is_not_reported_as_a_refusal() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.create_next_as("a@evil.example");
    mock.push(Canned::new(500, "{}").on("/api/v1/relayaddresses/1/"));
    assert_eq!(
        s.create(&random()).await.err(),
        Some(AliasError::Unreachable)
    );
    assert_eq!(mock.addresses().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn pages_follow_both_lists_while_they_move() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    for _ in 0..10 {
        s.create(&random()).await.unwrap();
    }
    let first = s.list(None).await.unwrap();
    assert_eq!(first.aliases.len(), 7);
    let gone = first.aliases[0].id.clone();
    s.delete(&gone).await.unwrap();
    let second = s.list(first.next.as_ref()).await.unwrap();
    assert_eq!(second.aliases.len(), 3);
    assert_eq!(second.next.as_ref().map(PageToken::as_str), Some("d0"));
    let last = s.list(second.next.as_ref()).await.unwrap();
    assert!(last.aliases.is_empty());
    assert!(last.next.is_none());
}

fn custom_posts(mock: &Mock) -> usize {
    mock.seen()
        .iter()
        .filter(|r| r.uri.starts_with("/api/v1/domainaddresses/?"))
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mask_for_another_subdomain_never_burns_the_persons_address() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    for local in ["shop", "moved"] {
        assert_eq!(
            s.create(&custom(local, "other.mozmail.com")).await.err(),
            Some(AliasError::InvalidInput)
        );
    }
    assert_eq!(custom_posts(&mock), 0);
    assert!(mock.addresses().is_empty());
    for local in ["shop", "moved"] {
        let a = s.create(&custom(local, CUSTOM_DOMAIN)).await.unwrap();
        assert_eq!(a.address.as_str(), format!("{local}@{CUSTOM_DOMAIN}"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_subdomain_custom_masks_are_never_asked_for() {
    let mock = Mock::start();
    mock.set_subdomain(None);
    let s = signed_in(&mock);
    assert_eq!(
        s.create(&custom("shop", CUSTOM_DOMAIN)).await.err(),
        Some(AliasError::Unsupported)
    );
    mock.set_premium(false);
    mock.set_subdomain(Some("gardener"));
    assert_eq!(
        s.create(&custom("shop", CUSTOM_DOMAIN)).await.err(),
        Some(AliasError::LimitReached)
    );
    assert_eq!(custom_posts(&mock), 0);

    mock.set_premium(true);
    mock.push(Canned::new(503, "{}").on("/api/v1/profiles/"));
    assert_eq!(
        s.create(&custom("shop", CUSTOM_DOMAIN)).await.err(),
        Some(AliasError::Unreachable)
    );
    mock.push(
        Canned::new(
            200,
            r#"[{"has_premium": true, "subdomain": "gardener.evil\r\nx"}]"#,
        )
        .on("/api/v1/profiles/"),
    );
    assert_eq!(
        s.create(&custom("shop", CUSTOM_DOMAIN)).await.err(),
        Some(AliasError::Malformed)
    );
    assert_eq!(custom_posts(&mock), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_mask_relay_put_elsewhere_is_still_deleted() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.create_next_as("moved@other.mozmail.com");
    assert_eq!(
        s.create(&custom("shop", CUSTOM_DOMAIN)).await.err(),
        Some(AliasError::Refused)
    );
    assert!(mock.addresses().is_empty(), "the moved mask was left");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_between_pages_never_skips_a_mask() {
    let mock = Mock::start();
    let s = Firefox::new(FirefoxConfig {
        page_size: 2,
        ..config(&mock)
    })
    .unwrap()
    .connect(&Secret::from_text(KEY))
    .unwrap();
    let mut made = Vec::new();
    for _ in 0..5 {
        made.push(s.create(&random()).await.unwrap().id);
    }
    let first = s.list(None).await.unwrap();
    assert_eq!(first.aliases.len(), 2);
    s.delete(&first.aliases[0].id).await.unwrap();
    let mut got: Vec<AliasId> = first.aliases.iter().map(|a| a.id.clone()).collect();
    let mut after = first.next;
    while let Some(t) = after {
        let p = s.list(Some(&t)).await.unwrap();
        got.extend(p.aliases.into_iter().map(|a| a.id));
        after = p.next;
    }
    got.sort();
    made.sort();
    assert_eq!(got, made);

    let first = s.list(None).await.unwrap();
    s.create(&random()).await.unwrap();
    let rest = s.list(first.next.as_ref()).await.unwrap();
    assert!(
        first
            .aliases
            .iter()
            .all(|a| rest.aliases.iter().all(|b| b.id != a.id)),
        "a mask was listed twice"
    );
}
