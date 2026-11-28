//! The SimpleLogin connector against a loopback server that follows the documented answers.

mod server;

use std::sync::Arc;
use std::time::Duration;

use rowboat_aliases::testing::{Fixture, service};
use rowboat_aliases::{
    AliasAddress, AliasConnector, AliasError, AliasId, AliasMode, AliasService, CreateAlias,
    PageToken, Secret,
};
use rowboat_aliases_simplelogin::{SimpleLogin, SimpleLoginConfig};
use server::{CUSTOM_DOMAIN, Canned, KEY, Mock};

fn connector(mock: &Mock) -> SimpleLogin {
    SimpleLogin::new(SimpleLoginConfig {
        endpoint: mock.url.clone(),
        timeout: Duration::from_millis(800),
        ..SimpleLoginConfig::default()
    })
    .unwrap()
}

fn fixture(limit: Option<u32>) -> Fixture {
    let mock = Mock::start();
    mock.set_limit(limit);
    Fixture {
        connector: Arc::new(connector(&mock)),
        good: Secret::from_text(KEY),
        bad: Secret::from_text("sl-wrong-key"),
        limit,
        custom_domain: Some(CUSTOM_DOMAIN.into()),
    }
}

fn signed_in(mock: &Mock) -> Arc<dyn AliasService> {
    connector(mock).connect(&Secret::from_text(KEY)).unwrap()
}

fn random() -> CreateAlias {
    CreateAlias {
        mode: AliasMode::Random,
        note: None,
    }
}

fn custom(local: &str) -> CreateAlias {
    CreateAlias {
        mode: AliasMode::Custom {
            local_part: local.into(),
            domain: CUSTOM_DOMAIN.into(),
        },
        note: None,
    }
}

fn friend() -> AliasAddress {
    AliasAddress::new("friend@example.org").unwrap()
}

fn sl_alias(id: u64, email: &str, enabled: bool) -> String {
    serde_json::json!({
        "id": id, "email": email, "enabled": enabled, "note": null,
        "creation_timestamp": 1_700_000_000u64,
        "mailboxes": [{"id": 1, "email": "me@example.com"}],
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn conformance_on_a_free_plan() {
    service(|| fixture(Some(5))).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn conformance_on_a_premium_plan() {
    service(|| fixture(None)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_plan_is_read() {
    let mock = Mock::start();
    mock.set_limit(Some(10));
    let s = signed_in(&mock);
    s.create(&random()).await.unwrap();
    let l = s.limits().await.unwrap();
    assert_eq!(
        (l.max_aliases, l.used, l.replies),
        (Some(10), Some(1), true)
    );
    mock.set_limit(None);
    assert_eq!(s.limits().await.unwrap().max_aliases, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_key_travels_only_in_its_header() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let a = s.create(&random()).await.unwrap();
    s.list(None).await.unwrap();
    s.reverse_address(&a.id, &friend()).await.unwrap();
    s.set_enabled(&a.id, false).await.unwrap();
    s.delete(&a.id).await.unwrap();
    let seen = mock.seen();
    assert!(seen.len() >= 5);
    for r in seen {
        assert_eq!(r.auth.as_deref(), Some(KEY));
        assert!(!r.uri.contains(KEY));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limits_and_outages_are_kinds() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.push(Canned::new(429, "{}").header("retry-after", "30"));
    assert_eq!(
        s.limits().await,
        Err(AliasError::Throttled {
            retry_after_secs: Some(30)
        })
    );
    mock.push(Canned::new(429, "{}").header("retry-after", "999999999"));
    assert_eq!(
        s.list(None).await.err(),
        Some(AliasError::Throttled {
            retry_after_secs: Some(86_400)
        })
    );
    mock.push(Canned::new(429, "{}"));
    assert_eq!(
        s.create(&random()).await.err(),
        Some(AliasError::Throttled {
            retry_after_secs: None
        })
    );
    mock.push(Canned::new(503, "<html>maintenance</html>"));
    assert_eq!(s.limits().await, Err(AliasError::Unreachable));
    mock.push(Canned::new(500, "{\"error\": \"oops\"}"));
    assert_eq!(s.list(None).await.err(), Some(AliasError::Unreachable));
    assert_eq!(mock.alias_count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hanging_or_absent_service_is_unreachable() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.hang();
    assert_eq!(s.limits().await, Err(AliasError::Unreachable));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let gone = SimpleLogin::new(SimpleLoginConfig {
        endpoint: url,
        ..SimpleLoginConfig::default()
    })
    .unwrap()
    .connect(&Secret::from_text(KEY))
    .unwrap();
    assert_eq!(gone.limits().await, Err(AliasError::Unreachable));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_free_plan_at_its_limit_is_limit_reached_and_other_refusals_are_not() {
    let mock = Mock::start();
    mock.set_limit(Some(1));
    let s = signed_in(&mock);
    s.create(&random()).await.unwrap();
    assert_eq!(
        s.create(&random()).await.err(),
        Some(AliasError::LimitReached)
    );
    assert_eq!(
        s.create(&custom("shop")).await.err(),
        Some(AliasError::LimitReached)
    );
    mock.set_limit(None);
    mock.push(Canned::new(400, "{\"error\": \"something else\"}").on("/api/alias/random/new"));
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Refused));
}

#[tokio::test(flavor = "multi_thread")]
async fn custom_aliases_only_on_an_exact_suffix() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let other = CreateAlias {
        mode: AliasMode::Custom {
            local_part: "shop".into(),
            domain: "simplelogin.com".into(),
        },
        note: None,
    };
    assert_eq!(s.create(&other).await.err(), Some(AliasError::InvalidInput));
    for bad in ["me_at_home", "a+b", "ra+x"] {
        let before = mock.seen().len();
        assert_eq!(
            s.create(&custom(bad)).await.err(),
            Some(AliasError::InvalidInput)
        );
        assert_eq!(mock.seen().len(), before, "a reverse-looking prefix left");
    }
    let noted = CreateAlias {
        note: Some("for the shop".into()),
        ..custom("shop")
    };
    let a = s.create(&noted).await.unwrap();
    assert_eq!(a.address.as_str(), "shop@custom.example");
    assert_eq!(a.note.as_deref(), Some("for the shop"));
}

#[tokio::test(flavor = "multi_thread")]
async fn ids_that_are_not_simplelogin_ids_never_leave() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    for id in ["1/../../user_info", "1?page_id=0", "%31", "x"] {
        let id = AliasId::new(id).unwrap();
        assert_eq!(s.delete(&id).await, Err(AliasError::NotFound));
        assert_eq!(
            s.set_enabled(&id, true).await.err(),
            Some(AliasError::NotFound)
        );
        assert_eq!(
            s.reverse_address(&id, &friend()).await.err(),
            Some(AliasError::NotFound)
        );
    }
    for t in ["0", "abc", "1000000", "-1"] {
        let t = PageToken::new(t).unwrap();
        assert_eq!(s.list(Some(&t)).await.err(), Some(AliasError::InvalidInput));
    }
    assert!(mock.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn hostile_answers_are_malformed() {
    let mock = Mock::start();
    let s = signed_in(&mock);

    mock.push(Canned::new(200, "x".repeat(2 << 20)));
    assert_eq!(s.limits().await, Err(AliasError::Malformed));
    mock.push(Canned::new(200, "{not json"));
    assert_eq!(s.limits().await, Err(AliasError::Malformed));

    let dup = format!(
        "{{\"aliases\": [{}, {}]}}",
        sl_alias(1, "a@simplelogin.com", true),
        sl_alias(1, "b@simplelogin.com", true)
    );
    mock.push(Canned::new(200, dup));
    assert_eq!(s.list(None).await.err(), Some(AliasError::Malformed));

    let long: Vec<String> = (0..=rowboat_aliases::MAX_PAGE as u64)
        .map(|i| sl_alias(i, &format!("a{i}@simplelogin.com"), true))
        .collect();
    mock.push(Canned::new(
        200,
        format!("{{\"aliases\": [{}]}}", long.join(",")),
    ));
    assert_eq!(s.list(None).await.err(), Some(AliasError::Malformed));

    let injected = sl_alias(3, "evil@simplelogin.com\r\nBcc: x@example.net", true);
    mock.push(Canned::new(201, injected).on("/api/alias/random/new"));
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));

    mock.push(
        Canned::new(201, sl_alias(4, "ra+x@simplelogin.co", true)).on("/api/alias/random/new"),
    );
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));

    mock.push(
        Canned::new(201, sl_alias(5, "disabled@simplelogin.com", false))
            .on("/api/alias/random/new"),
    );
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));

    mock.push(
        Canned::new(201, sl_alias(6, "other@custom.example", true)).on("/api/v3/alias/custom/new"),
    );
    assert_eq!(
        s.create(&custom("shop")).await.err(),
        Some(AliasError::Malformed)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_toggle_that_lies_is_malformed() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let a = s.create(&random()).await.unwrap();
    let id: u64 = a.id.as_str().parse().unwrap();
    let path = format!("/api/aliases/{id}/toggle");
    mock.push(Canned::new(200, "{\"enabled\": true}").on(&path));
    mock.push(Canned::new(200, "{\"enabled\": true}").on(&path));
    assert_eq!(
        s.set_enabled(&a.id, false).await.err(),
        Some(AliasError::Malformed)
    );
    mock.push(
        Canned::new(200, sl_alias(id + 1, "x@simplelogin.com", true))
            .on(&format!("/api/aliases/{id}")),
    );
    assert_eq!(
        s.set_enabled(&a.id, false).await.err(),
        Some(AliasError::Malformed)
    );
    let off = s.set_enabled(&a.id, false).await.unwrap();
    assert!(!off.enabled);
    assert_eq!(mock.enabled(id), Some(false));
}

#[tokio::test(flavor = "multi_thread")]
async fn hostile_reverse_aliases_are_malformed() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let a = s.create(&random()).await.unwrap();
    let path = format!("/api/aliases/{}/contacts", a.id.as_str());
    for reverse in [
        "friend@example.org",
        "ra+x@evil.example",
        "bob@simplelogin.co",
        "not an address",
    ] {
        mock.push(
            Canned::new(
                201,
                serde_json::json!({"reverse_alias_address": reverse, "existed": false}).to_string(),
            )
            .on(&path),
        );
        assert_eq!(
            s.reverse_address(&a.id, &friend()).await.err(),
            Some(AliasError::Malformed),
            "accepted a hostile reverse alias"
        );
    }
    let good = s.reverse_address(&a.id, &friend()).await.unwrap();
    assert!(good.as_str().starts_with("ra+"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plan_without_reverse_aliases_is_unsupported() {
    let mock = Mock::start();
    mock.forbid_contacts();
    let s = signed_in(&mock);
    let a = s.create(&random()).await.unwrap();
    assert_eq!(
        s.reverse_address(&a.id, &friend()).await.err(),
        Some(AliasError::Unsupported)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_are_never_followed() {
    let elsewhere = Mock::start();
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.push(Canned::new(302, "").header("location", &format!("{}/api/user_info", elsewhere.url)));
    assert_eq!(s.limits().await, Err(AliasError::Refused));
    assert!(elsewhere.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn notes_written_on_the_website_are_one_line() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    let mut alias: serde_json::Value =
        serde_json::from_str(&sl_alias(9, "n@simplelogin.com", true)).unwrap();
    alias["note"] = "first line\nsecond\u{202e} line".into();
    mock.push(Canned::new(
        200,
        serde_json::json!({"aliases": [alias]}).to_string(),
    ));
    let page = s.list(None).await.unwrap();
    assert_eq!(
        page.aliases[0].note.as_deref(),
        Some("first line second line")
    );
    assert_eq!(page.next.as_ref().map(PageToken::as_str), Some("1"));
    assert_eq!(page.total, Some(0));
}

async fn list_all(s: &dyn AliasService) -> Vec<rowboat_aliases::Alias> {
    let mut got = Vec::new();
    let mut after: Option<PageToken> = None;
    for _ in 0..100 {
        let p = s.list(after.as_ref()).await.unwrap();
        got.extend(p.aliases);
        match p.next {
            Some(n) => after = Some(n),
            None => return got,
        }
    }
    panic!("listing never ended");
}

#[tokio::test(flavor = "multi_thread")]
async fn listing_ends_on_an_empty_page_whatever_the_page_size() {
    for size in [10, 20, 25] {
        let mock = Mock::start();
        mock.set_page_size(size);
        let s = signed_in(&mock);
        for _ in 0..45 {
            s.create(&random()).await.unwrap();
        }
        let got = list_all(&*s).await;
        assert_eq!(got.len(), 45, "page size {size}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reverse_aliases_naming_a_long_contact_are_kept() {
    let mock = Mock::start();
    mock.name_contacts_in_reverses();
    let s = signed_in(&mock);
    let a = s.create(&random()).await.unwrap();
    let long = AliasAddress::new(format!("{}@example.org", "n".repeat(60))).unwrap();
    let r = s.reverse_address(&a.id, &long).await.unwrap();
    assert!(r.local_part().len() > 64);
    assert!(r.as_str().ends_with("@simplelogin.co"));
    assert_eq!(s.reverse_address(&a.id, &long).await.unwrap(), r);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_created_alias_that_fails_the_checks_is_deleted_again() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.create_next_as("ra+x@simplelogin.co");
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));
    assert_eq!(mock.alias_count(), 0, "the reverse-shaped alias was left");

    mock.create_next_as("evil@simplelogin.com\r\nBcc: x@example.net");
    assert_eq!(s.create(&random()).await.err(), Some(AliasError::Malformed));
    assert_eq!(mock.alias_count(), 0, "the unreadable alias was left");

    mock.create_next_as("other@custom.example");
    assert_eq!(
        s.create(&custom("shop")).await.err(),
        Some(AliasError::Malformed)
    );
    assert_eq!(mock.alias_count(), 0, "the changed custom alias was left");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_clean_up_is_not_reported_as_a_refusal() {
    let mock = Mock::start();
    let s = signed_in(&mock);
    mock.create_next_as("ra+x@simplelogin.co");
    mock.push(Canned::new(500, "{}").on("/api/aliases/1"));
    assert_eq!(
        s.create(&random()).await.err(),
        Some(AliasError::Unreachable)
    );
    assert_eq!(mock.alias_count(), 1);
}
