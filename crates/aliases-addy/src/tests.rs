use proptest::prelude::*;

use super::*;

fn connector() -> Addy {
    Addy::new(AddyConfig::default()).unwrap()
}

fn addr(s: &str) -> AliasAddress {
    AliasAddress::new(s).unwrap()
}

#[test]
fn the_default_description_passes_the_contract() {
    check::info(&info(&AddyConfig::default())).unwrap();
    assert_eq!(connector().info().kind.as_str(), KIND);
}

#[test]
fn bad_configurations_are_refused() {
    for config in [
        AddyConfig {
            endpoint: "http://app.example.net".into(),
            ..AddyConfig::default()
        },
        AddyConfig {
            reply_domains: vec![],
            ..AddyConfig::default()
        },
        AddyConfig {
            forwarding_domains: vec!["addy.io".into(), "addy.io".into()],
            ..AddyConfig::default()
        },
    ] {
        assert_eq!(Addy::new(config).err(), Some(SetupError::Config));
    }
}

#[test]
fn reverse_addresses_follow_the_documented_form() {
    let shop = addr("shop@johndoe.addy.io");
    assert_eq!(
        reverse_for(&shop, &addr("hello@store.example")),
        Some(addr("shop+hello=store.example@johndoe.addy.io"))
    );
    assert_eq!(
        reverse_for(
            &addr("first@johndoe.anonaddy.com"),
            &addr("hello+whatever@example.com")
        ),
        Some(addr(
            "first+hello+whatever=example.com@johndoe.anonaddy.com"
        ))
    );
    assert_eq!(reverse_for(&shop, &addr("a=b@example.com")), None);
    assert_eq!(
        reverse_for(&addr("a+b@addy.io"), &addr("x@example.com")),
        None
    );
    let sixty = addr(&format!("{}@example.com", "x".repeat(60)));
    let carried = reverse_for(&shop, &sixty).unwrap();
    assert_eq!(
        carried.local_part(),
        format!("shop+{}=example.com", "x".repeat(60))
    );
    let domain = format!(
        "{}.{}.{}.example",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(20)
    );
    let huge = addr(&format!("{}@{domain}", "x".repeat(64)));
    assert_eq!(reverse_for(&shop, &huge), None);
}

#[test]
fn reverse_addresses_are_told_from_aliases() {
    let c = connector();
    assert!(check::is_reverse(
        &c,
        &addr("shop+hello=store.example@johndoe.addy.io")
    ));
    assert!(check::is_reverse(&c, &addr("a+b=c.example@anonaddy.me")));
    assert!(!check::is_reverse(&c, &addr("bob@anonaddy.me")));
    assert!(!check::is_reverse(&c, &addr("bob+tag@anonaddy.me")));
    assert!(!check::is_reverse(&c, &addr("+b=c@anonaddy.me")));
    assert!(!check::is_reverse(&c, &addr("a=b+c@anonaddy.me")));
    assert!(!check::is_reverse(&c, &addr("a+b=c.example@evil.example")));
    assert!(!check::is_reverse(&c, &addr("a+b=c.example@notaddy.io")));
}

#[test]
fn ids_that_are_not_addy_ids_never_reach_a_path() {
    let id = |s: &str| AliasId::new(s).unwrap();
    assert_eq!(
        path_id(&id("50c9e585-e7f5-41c4-9016-9014c15454bc")),
        Ok("50c9e585-e7f5-41c4-9016-9014c15454bc")
    );
    for bad in [
        "../account-details",
        "a/b",
        "a?b",
        "a%2fb",
        "a#b",
        &"a".repeat(65),
    ] {
        assert_eq!(path_id(&id(bad)), Err(AliasError::NotFound));
    }
}

#[test]
fn timestamps_read_as_utc() {
    assert_eq!(wire::timestamp("1970-01-01 00:00:00"), Some(0));
    assert_eq!(
        wire::timestamp("2019-10-01 09:00:00"),
        Some(1_569_920_400_000)
    );
    assert_eq!(
        wire::timestamp("2019-10-01T09:00:00.000000Z"),
        Some(1_569_920_400_000)
    );
    assert_eq!(
        wire::timestamp("2024-02-29 23:59:59"),
        Some(1_709_251_199_000)
    );
    for bad in [
        "",
        "2019-10-01",
        "1969-12-31 23:59:59",
        "2019-13-01 00:00:00",
        "2019-10-01 25:00:00",
        "2019/10/01 09:00:00",
        "+019-10-01 09:00:00",
        "20é9-10-01 09:00:00",
    ] {
        assert_eq!(wire::timestamp(bad), None, "{} accepted", bad.len());
    }
}

fn alias_json(id: &str, email: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id, "user_id": "u", "local_part": "x", "extension": null, "domain": "anonaddy.me",
        "email": email, "active": true, "description": null,
        "recipients": [{"id": "r1", "email": "me@example.com"}],
        "created_at": "2019-10-01 09:00:00", "updated_at": "2019-10-01 09:00:00", "deleted_at": null,
    })
}

#[test]
fn aliases_decode_and_hostile_ones_are_malformed() {
    let one =
        |v: serde_json::Value| wire::one(serde_json::json!({ "data": v }).to_string().as_bytes());
    let a = one(alias_json("abc-1", "Shop@AnonAddy.me")).unwrap();
    assert_eq!(a.address.as_str(), "shop@anonaddy.me");
    assert_eq!(a.mailboxes, vec![addr("me@example.com")]);
    assert_eq!(a.created_at, Some(1_569_920_400_000));

    assert_eq!(
        one(alias_json("../x", "a@anonaddy.me")),
        Err(AliasError::Malformed)
    );
    assert_eq!(one(alias_json("a", "a@b")), Err(AliasError::Malformed));
    assert_eq!(
        one(alias_json("a", "a@anonaddy.me\r\nbcc: x@example.net")),
        Err(AliasError::Malformed)
    );
    let mut many = alias_json("a", "a@anonaddy.me");
    many["recipients"] = (0..17)
        .map(|i| serde_json::json!({"email": format!("r{i}@example.com")}))
        .collect::<Vec<_>>()
        .into();
    assert_eq!(one(many), Err(AliasError::Malformed));
    let mut deleted = alias_json("a", "a@anonaddy.me");
    deleted["deleted_at"] = "2020-01-01 00:00:00".into();
    assert_eq!(one(deleted), Err(AliasError::NotFound));
    let mut noted = alias_json("a", "a@anonaddy.me");
    noted["description"] = "two\nlines\u{2066}".into();
    assert_eq!(one(noted).unwrap().note.as_deref(), Some("two lines"));
    let mut odd_date = alias_json("a", "a@anonaddy.me");
    odd_date["created_at"] = "yesterday".into();
    assert_eq!(one(odd_date).unwrap().created_at, None);
    let mut no_recipients = alias_json("a", "a@anonaddy.me");
    no_recipients["recipients"] = serde_json::Value::Null;
    assert!(one(no_recipients).unwrap().mailboxes.is_empty());
}

#[test]
fn pages_longer_than_asked_are_malformed() {
    let list: Vec<_> = (0..101)
        .map(|i| alias_json(&format!("a{i}"), &format!("a{i}@anonaddy.me")))
        .collect();
    let body = serde_json::json!({"data": list, "meta": {"current_page": 1, "last_page": 2}});
    assert!(matches!(
        wire::page(body.to_string().as_bytes()),
        Err(AliasError::Malformed)
    ));
}

#[test]
fn validation_errors_name_the_local_part() {
    assert!(wire::local_part_refused(
        br#"{"message":"The local part has already been taken.","errors":{"local_part":["taken"]}}"#
    ));
    assert!(!wire::local_part_refused(
        br#"{"message":"bad","errors":{"domain":["bad"]}}"#
    ));
    assert!(!wire::local_part_refused(b"not json"));
}

proptest! {
    #[test]
    fn decoders_never_panic(body in proptest::collection::vec(any::<u8>(), 0..512)) {
        fuzz_answers(&body);
    }

    #[test]
    fn timestamps_never_panic(s in ".{0,40}") {
        let _ = wire::timestamp(&s);
    }

    #[test]
    fn every_reverse_address_has_the_reverse_form(
        alias in "[a-z0-9]{1,20}",
        local in "[a-z0-9.+_-]{1,20}",
        domain in "[a-z]{1,10}\\.example",
    ) {
        let a = addr(&format!("{alias}@johndoe.anonaddy.com"));
        if let Ok(r) = AliasAddress::new(format!("{local}@{domain}"))
            && let Some(rev) = reverse_for(&a, &r)
        {
            prop_assert!(check::is_reverse(&connector(), &rev));
            prop_assert!(check::reverse(connector().info(), &r, &rev).is_ok());
        }
    }

    #[test]
    fn aliases_never_have_the_reverse_form(local in "[a-z0-9._-]{1,30}") {
        if let Ok(a) = AliasAddress::new(format!("{local}@anonaddy.me")) {
            prop_assert!(!check::is_reverse(&connector(), &a));
        }
    }
}
