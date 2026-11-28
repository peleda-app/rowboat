use proptest::prelude::*;

use super::*;

fn connector() -> Firefox {
    Firefox::new(FirefoxConfig::default()).unwrap()
}

fn addr(s: &str) -> AliasAddress {
    AliasAddress::new(s).unwrap()
}

#[test]
fn the_default_description_passes_the_contract() {
    check::info(&info(&FirefoxConfig::default())).unwrap();
    assert_eq!(connector().info().kind.as_str(), KIND);
    assert_eq!(
        connector().info().capabilities.reply,
        ReplyMode::ReverseAddress
    );
}

#[test]
fn bad_configurations_are_refused() {
    for config in [
        FirefoxConfig {
            endpoint: "http://relay.example.net".into(),
            ..FirefoxConfig::default()
        },
        FirefoxConfig {
            reply_domain: "not a domain".into(),
            ..FirefoxConfig::default()
        },
        FirefoxConfig {
            forwarding_domains: vec!["mozmail.com".into(), "mozmail.com".into()],
            ..FirefoxConfig::default()
        },
        FirefoxConfig {
            alias_domains: vec![],
            ..FirefoxConfig::default()
        },
        FirefoxConfig {
            subdomain_parent: "Mozmail.com".into(),
            ..FirefoxConfig::default()
        },
        FirefoxConfig {
            page_size: 0,
            ..FirefoxConfig::default()
        },
        FirefoxConfig {
            page_size: MAX_PAGE + 1,
            ..FirefoxConfig::default()
        },
    ] {
        assert_eq!(Firefox::new(config).err(), Some(SetupError::Config));
    }
}

#[test]
fn only_the_reply_address_is_a_reverse_address() {
    let c = connector();
    assert!(check::is_reverse(&c, &addr("replies@relay.firefox.com")));
    for not in [
        "bob@relay.firefox.com",
        "replies@mozmail.com",
        "replies@sub.relay.firefox.com",
        "replies@relay.firefox.com.evil.example",
        "replies+x@relay.firefox.com",
        "abc123xyz@mozmail.com",
    ] {
        assert!(!check::is_reverse(&c, &addr(not)));
    }
}

#[test]
fn ids_name_the_list_and_the_number() {
    assert_eq!(parse_id("r1"), Some((MaskKind::Random, 1)));
    assert_eq!(parse_id("d42"), Some((MaskKind::Custom, 42)));
    assert_eq!(parse_id("r0"), Some((MaskKind::Random, 0)));
    for bad in [
        "",
        "r",
        "x1",
        "r01",
        "r-1",
        "r1/",
        "r1/../profiles",
        "R1",
        "d1?x",
        "r99999999999999999999",
        "no-such-alias-0",
    ] {
        assert_eq!(parse_id(bad), None);
    }
}

#[test]
fn page_tokens_are_checked() {
    let t = |s: &str| PageToken::new(s).unwrap();
    assert_eq!(parse_token(&t("r500")), Ok((MaskKind::Random, 500)));
    assert_eq!(parse_token(&t("d0")), Ok((MaskKind::Custom, 0)));
    assert_eq!(
        parse_token(&t("r18446744073709551615")),
        Ok((MaskKind::Random, u64::MAX))
    );
    for bad in [
        "x1",
        "r",
        "r01",
        "r-1",
        "d1/",
        "r18446744073709551616",
        "r123456789012345678901",
    ] {
        assert_eq!(parse_token(&t(bad)), Err(AliasError::InvalidInput));
    }
}

fn mask(id: u64, full: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id, "address": full.split('@').next().unwrap(), "domain": 2,
        "full_address": full, "enabled": true, "block_list_emails": false,
        "block_level_one_trackers": false, "description": "", "generated_for": "",
        "created_at": "2023-06-01T12:30:00.123456Z", "last_modified_at": "2023-06-01T12:30:00Z",
        "last_used_at": null, "num_forwarded": 0, "num_blocked": 0, "num_spam": 0,
        "num_replied": 0, "num_level_one_trackers_blocked": 0, "used_on": "", "mask_type": "random",
    })
}

#[test]
fn masks_decode_and_hostile_ones_are_malformed() {
    let one = |v: serde_json::Value| wire::one(MaskKind::Random, v.to_string().as_bytes());
    let a = one(mask(7, "AbC123xyz@MozMail.com")).unwrap();
    assert_eq!(a.id.as_str(), "r7");
    assert_eq!(a.address.as_str(), "abc123xyz@mozmail.com");
    assert_eq!(a.note, None);
    assert_eq!(a.created_at, Some(1_685_622_600_000));
    let custom = wire::one(
        MaskKind::Custom,
        mask(7, "shop@me.mozmail.com").to_string().as_bytes(),
    )
    .unwrap();
    assert_eq!(custom.id.as_str(), "d7");

    assert_eq!(
        one(mask(1, "a@mozmail.com\r\nbcc: x@example.net")),
        Err(AliasError::Malformed)
    );
    assert_eq!(one(mask(1, "a@b")), Err(AliasError::Malformed));
    let mut negative = mask(1, "a@mozmail.com");
    negative["id"] = (-1).into();
    assert_eq!(one(negative), Err(AliasError::Malformed));
    let mut text_id = mask(1, "a@mozmail.com");
    text_id["id"] = "../profiles".into();
    assert_eq!(one(text_id), Err(AliasError::Malformed));
    let mut noted = mask(1, "a@mozmail.com");
    noted["description"] = "two\nlines\u{202e}".into();
    assert_eq!(one(noted).unwrap().note.as_deref(), Some("two lines"));
    let mut odd_date = mask(1, "a@mozmail.com");
    odd_date["created_at"] = "yesterday".into();
    assert_eq!(one(odd_date).unwrap().created_at, None);
}

#[test]
fn profiles_are_one_profile() {
    let p =
        wire::profile(br#"[{"id": 1, "has_premium": false, "total_masks": 3, "api_token": "x"}]"#)
            .unwrap();
    assert!(!p.premium);
    assert_eq!(p.total_masks, Some(3));
    for bad in [
        &b"[]"[..],
        b"{}",
        br#"[{"has_premium": true}, {"has_premium": true}]"#,
    ] {
        assert!(wire::profile(bad).is_err());
    }
}

#[test]
fn refusals_map_to_kinds() {
    let body = |code: &str| format!(r#"{{"detail": "x", "error_code": "{code}"}}"#);
    assert_eq!(
        create_refusal(403, body("free_tier_limit").as_bytes()),
        AliasError::LimitReached
    );
    assert_eq!(
        create_refusal(403, body("free_tier_no_subdomain_masks").as_bytes()),
        AliasError::LimitReached
    );
    assert_eq!(
        create_refusal(400, body("need_subdomain").as_bytes()),
        AliasError::Unsupported
    );
    assert_eq!(
        create_refusal(409, body("duplicate_address").as_bytes()),
        AliasError::Taken
    );
    assert_eq!(
        create_refusal(400, body("address_unavailable").as_bytes()),
        AliasError::Taken
    );
    assert_eq!(
        create_refusal(403, body("account_is_paused").as_bytes()),
        AliasError::Refused
    );
    assert_eq!(create_refusal(403, b"not json"), AliasError::Refused);
    assert_eq!(
        create_refusal(400, body(&"x".repeat(100)).as_bytes()),
        AliasError::Refused
    );
}

proptest! {
    #[test]
    fn decoders_never_panic(body in proptest::collection::vec(any::<u8>(), 0..512)) {
        fuzz_answers(&body);
    }

    #[test]
    fn ids_round_trip(n in any::<u64>(), custom in any::<bool>()) {
        let kind = if custom { MaskKind::Custom } else { MaskKind::Random };
        prop_assert_eq!(parse_id(&kind.id(n)), Some((kind, n)));
    }

    #[test]
    fn masks_never_have_the_reverse_form(local in "[a-z0-9._-]{1,30}") {
        if let Ok(a) = AliasAddress::new(format!("{local}@mozmail.com")) {
            prop_assert!(!check::is_reverse(&connector(), &a));
        }
    }
}
