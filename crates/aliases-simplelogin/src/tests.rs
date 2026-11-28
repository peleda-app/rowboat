use proptest::prelude::*;

use super::*;
use rowboat_aliases::MAX_PAGE;

fn connector() -> SimpleLogin {
    SimpleLogin::new(SimpleLoginConfig::default()).unwrap()
}

fn addr(s: &str) -> AliasAddress {
    AliasAddress::new(s).unwrap()
}

#[test]
fn the_default_description_passes_the_contract() {
    check::info(&info(&SimpleLoginConfig::default())).unwrap();
    assert_eq!(connector().info().kind.as_str(), KIND);
}

#[test]
fn bad_configurations_are_refused() {
    let plain = SimpleLoginConfig {
        endpoint: "http://app.example.net".into(),
        ..SimpleLoginConfig::default()
    };
    assert_eq!(SimpleLogin::new(plain).err(), Some(SetupError::Config));
    let domains = SimpleLoginConfig {
        reply_domains: vec!["Not A Domain".into()],
        ..SimpleLoginConfig::default()
    };
    assert_eq!(SimpleLogin::new(domains).err(), Some(SetupError::Config));
    let no_reply = SimpleLoginConfig {
        reply_domains: vec![],
        ..SimpleLoginConfig::default()
    };
    assert_eq!(SimpleLogin::new(no_reply).err(), Some(SetupError::Config));
}

#[test]
fn reverse_aliases_are_told_from_aliases() {
    let c = connector();
    assert!(check::is_reverse(&c, &addr("ra+abcdef@simplelogin.co")));
    assert!(check::is_reverse(&c, &addr("reply+abcdef@simplelogin.co")));
    assert!(check::is_reverse(
        &c,
        &addr("friend_at_example_org_xyz@simplelogin.co")
    ));
    assert!(!check::is_reverse(&c, &addr("bob@simplelogin.co")));
    assert!(!check::is_reverse(&c, &addr("ra@simplelogin.co")));
    assert!(!check::is_reverse(&c, &addr("ra+@simplelogin.co")));
    assert!(!check::is_reverse(&c, &addr("ra+abc@simplelogin.com")));
    assert!(!check::is_reverse(&c, &addr("ra+abc@evil-simplelogin.co")));
}

#[test]
fn custom_prefixes_follow_simplelogin_and_never_look_reverse() {
    assert!(prefix_ok("garden-shop"));
    assert!(prefix_ok("a.b_c-1"));
    for bad in ["", "UPPER", "a+b", "me_at_home", "a b", &"x".repeat(41)] {
        assert!(!prefix_ok(bad), "{} accepted", bad.len());
    }
}

#[test]
fn ids_are_numbers_or_unknown() {
    let id = |s: &str| AliasId::new(s).unwrap();
    assert_eq!(numeric(&id("42")), Ok(42));
    for bad in [
        "no-such-alias-0",
        "1/../../user_info",
        "+1",
        "99999999999999999999",
        "1?x=1",
    ] {
        assert_eq!(numeric(&id(bad)), Err(AliasError::NotFound));
    }
}

fn alias_json(id: u64, email: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id, "email": email, "enabled": true, "name": null, "note": null,
        "creation_timestamp": 1_700_000_000i64,
        "mailboxes": [{"id": 1, "email": "me@example.com"}],
    })
}

#[test]
fn aliases_decode_and_hostile_ones_are_malformed() {
    let a = wire::alias(
        alias_json(7, "Shop.X@SimpleLogin.com")
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(a.id.as_str(), "7");
    assert_eq!(a.address.as_str(), "shop.x@simplelogin.com");
    assert_eq!(a.created_at, Some(1_700_000_000_000));
    assert_eq!(a.mailboxes, vec![addr("me@example.com")]);

    let mut bad_email = alias_json(1, "a@b");
    assert!(wire::alias(bad_email.to_string().as_bytes()).is_err());
    bad_email["email"] = "x\r\nbcc: y@example.com".into();
    assert_eq!(
        wire::alias(bad_email.to_string().as_bytes()),
        Err(AliasError::Malformed)
    );

    let mut negative = alias_json(1, "a@example.com");
    negative["creation_timestamp"] = (-5i64).into();
    assert_eq!(
        wire::alias(negative.to_string().as_bytes()),
        Err(AliasError::Malformed)
    );
    negative["creation_timestamp"] = i64::MAX.into();
    assert_eq!(
        wire::alias(negative.to_string().as_bytes()),
        Err(AliasError::Malformed)
    );

    let mut many = alias_json(1, "a@example.com");
    many["mailboxes"] = (0..17)
        .map(|i| serde_json::json!({"id": i, "email": format!("m{i}@example.com")}))
        .collect::<Vec<_>>()
        .into();
    assert_eq!(
        wire::alias(many.to_string().as_bytes()),
        Err(AliasError::Malformed)
    );

    let mut dup = alias_json(1, "a@example.com");
    dup["mailboxes"] =
        serde_json::json!([{"id":1,"email":"m@example.com"},{"id":2,"email":"M@example.com"}]);
    assert_eq!(
        wire::alias(dup.to_string().as_bytes()),
        Err(AliasError::Malformed)
    );

    let mut noted = alias_json(1, "a@example.com");
    noted["note"] = "line one\nline two\u{202e}".into();
    assert_eq!(
        wire::alias(noted.to_string().as_bytes())
            .unwrap()
            .note
            .as_deref(),
        Some("line one line two")
    );

    let mut string_id = alias_json(1, "a@example.com");
    string_id["id"] = "1".into();
    assert!(wire::alias(string_id.to_string().as_bytes()).is_err());
    assert!(wire::alias(b"not json").is_err());
    assert!(wire::alias(b"[]").is_err());
}

#[test]
fn pages_longer_than_the_contract_allows_are_malformed() {
    let list: Vec<_> = (0..=MAX_PAGE as u64)
        .map(|i| alias_json(i, &format!("a{i}@example.com")))
        .collect();
    let body = serde_json::json!({ "aliases": list }).to_string();
    assert_eq!(wire::page(body.as_bytes()), Err(AliasError::Malformed));
    let ok: Vec<_> = (0..MAX_PAGE as u64)
        .map(|i| alias_json(i, &format!("a{i}@example.com")))
        .collect();
    let body = serde_json::json!({ "aliases": ok }).to_string();
    assert_eq!(wire::page(body.as_bytes()).unwrap().len(), MAX_PAGE);
}

#[test]
fn contacts_name_their_reverse_alias() {
    let c = |v: serde_json::Value| wire::contact(v.to_string().as_bytes());
    assert_eq!(
        c(serde_json::json!({"reverse_alias_address": "ra+x@simplelogin.co"})),
        Ok(addr("ra+x@simplelogin.co"))
    );
    assert_eq!(
        c(serde_json::json!({"reverse_alias": "\"Friend\" <ra+y@simplelogin.co>"})),
        Ok(addr("ra+y@simplelogin.co"))
    );
    assert_eq!(
        c(serde_json::json!({"reverse_alias": "ra+z@simplelogin.co"})),
        Ok(addr("ra+z@simplelogin.co"))
    );
    assert_eq!(
        c(serde_json::json!({"reverse_alias": "<ra+y@simplelogin.co> trailing"})),
        Err(AliasError::Malformed)
    );
    assert_eq!(c(serde_json::json!({})), Err(AliasError::Malformed));
}

#[test]
fn options_with_hostile_suffixes_are_malformed() {
    let o = |v: serde_json::Value| wire::options(v.to_string().as_bytes()).map(|o| o.can_create);
    assert_eq!(
        o(
            serde_json::json!({"can_create": true, "suffixes": [{"suffix": "@a.example", "signed_suffix": "@a.example.sig"}]})
        ),
        Ok(true)
    );
    assert_eq!(
        o(
            serde_json::json!({"can_create": true, "suffixes": [{"suffix": "@a.example", "signed_suffix": "a b"}]})
        ),
        Err(AliasError::Malformed)
    );
    assert_eq!(
        o(
            serde_json::json!({"can_create": true, "suffixes": [{"suffix": "@a.example", "signed_suffix": "x".repeat(600)}]})
        ),
        Err(AliasError::Malformed)
    );
}

proptest! {
    #[test]
    fn decoders_never_panic(body in proptest::collection::vec(any::<u8>(), 0..512)) {
        fuzz_answers(&body);
    }

    #[test]
    fn decoders_never_panic_on_near_json(s in "\\{\"(id|email|aliases|enabled|note)\":[\\[\\]{}0-9a-z\",:@.]{0,80}\\}") {
        fuzz_answers(s.as_bytes());
    }
}
