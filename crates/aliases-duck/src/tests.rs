use proptest::prelude::*;

use super::*;

fn connector() -> Duck {
    Duck::new(DuckConfig::default()).unwrap()
}

fn addr(s: &str) -> AliasAddress {
    AliasAddress::new(s).unwrap()
}

#[test]
fn the_default_description_passes_the_contract() {
    let info = info(&DuckConfig::default());
    check::info(&info).unwrap();
    assert_eq!(connector().info().kind.as_str(), KIND);
    let caps = info.capabilities;
    assert!(caps.create_random);
    assert!(!caps.list && !caps.create_custom && !caps.enable && !caps.delete && !caps.notes);
    assert_eq!(caps.reply, ReplyMode::ReverseAddress);
}

#[test]
fn bad_configurations_are_refused() {
    for config in [
        DuckConfig {
            endpoint: "http://quack.example.net".into(),
            ..DuckConfig::default()
        },
        DuckConfig {
            endpoint: "https://user:pw@quack.example.net".into(),
            ..DuckConfig::default()
        },
        DuckConfig {
            domain: "Duck.com".into(),
            ..DuckConfig::default()
        },
        DuckConfig {
            domain: "com".into(),
            ..DuckConfig::default()
        },
    ] {
        assert_eq!(Duck::new(config).err(), Some(SetupError::Config));
    }
}

#[test]
fn reverse_addresses_follow_the_documented_form() {
    let me = addr("quiet-otter-lamp@duck.com");
    assert_eq!(
        reverse_for(&me, &addr("john@example.com")),
        Some(addr("john_at_example.com_quiet-otter-lamp@duck.com"))
    );
    let tricky = reverse_for(&me, &addr("a_at_b.example_c@example.org")).unwrap();
    assert!(check::is_reverse(&connector(), &tricky));
    assert_eq!(
        reverse_for(&addr("a_b@duck.com"), &addr("x@example.com")),
        None
    );
    let long = addr(&format!("{}@example.org", "n".repeat(64)));
    assert!(reverse_for(&me, &long).is_some());
}

#[test]
fn reverse_addresses_are_told_from_aliases() {
    let c = connector();
    assert!(check::is_reverse(
        &c,
        &addr("john_at_example.com_quiet-otter-lamp@duck.com")
    ));
    for not in [
        "bob@duck.com",
        "quiet-otter-lamp@duck.com",
        "john_at_example.com@duck.com",
        "_at_example.com_bob@duck.com",
        "john_at_nodomain_bob@duck.com",
        "john_at_example.com_@duck.com",
        "john_at_example.com_bob@sub.duck.com",
        "john_at_example.com_bob@evil.example",
        "john_at_example.com_-bob@duck.com",
    ] {
        assert!(!check::is_reverse(&c, &addr(not)), "{} bytes", not.len());
    }
}

#[test]
fn answers_decode_and_hostile_ones_are_malformed() {
    assert_eq!(
        wire::created(br#"{"address": "quiet-otter-lamp"}"#).unwrap(),
        "quiet-otter-lamp"
    );
    for bad in [
        &br#"{}"#[..],
        br#"["quiet"]"#,
        br#"{"address": 5}"#,
        b"not json",
    ] {
        assert_eq!(wire::created(bad), Err(AliasError::Malformed));
    }
    let long = format!(r#"{{"address": "{}"}}"#, "a".repeat(65));
    assert_eq!(wire::created(long.as_bytes()), Err(AliasError::Malformed));
    let d = wire::dashboard(
        br#"{"invites": [], "stats": {"addresses_generated": 12}, "user": {"cohort": "x"}}"#,
    )
    .unwrap();
    assert_eq!(d.generated, Some(12));
    assert_eq!(wire::dashboard(b"{}").unwrap().generated, None);
    assert!(wire::dashboard(b"[]").is_err());
    assert!(wire::dashboard(br#"{"stats": {"addresses_generated": -1}}"#).is_err());
}

#[test]
fn private_address_local_parts_are_strict() {
    assert!(alias_local_ok("quiet-otter-lamp"));
    assert!(alias_local_ok("abc123"));
    for bad in [
        "",
        "-a",
        "a-",
        "a_b",
        "a.b",
        "a+b",
        "A",
        "a\r\nb",
        &"a".repeat(65),
    ] {
        assert!(!alias_local_ok(bad));
    }
}

proptest! {
    #[test]
    fn decoders_never_panic(body in proptest::collection::vec(any::<u8>(), 0..512)) {
        fuzz_answers(&body);
    }

    #[test]
    fn every_reverse_address_has_the_reverse_form(
        alias in "[a-z0-9]{1,8}(-[a-z0-9]{1,8}){0,3}",
        local in "[a-z0-9._+-]{1,20}",
        domain in "[a-z]{1,10}\\.example",
    ) {
        let a = addr(&format!("{alias}@duck.com"));
        if let Ok(r) = AliasAddress::new(format!("{local}@{domain}"))
            && let Some(rev) = reverse_for(&a, &r)
        {
            prop_assert!(check::is_reverse(&connector(), &rev));
            prop_assert!(check::reverse(connector().info(), &r, &rev).is_ok());
        }
    }

    #[test]
    fn private_addresses_never_have_the_reverse_form(local in "[a-z0-9-]{1,40}") {
        if alias_local_ok(&local) {
            let a = addr(&format!("{}@duck.com", local));
            prop_assert!(!check::is_reverse(&connector(), &a));
        }
    }
}
