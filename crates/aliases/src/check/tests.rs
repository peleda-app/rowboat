use proptest::prelude::*;

use super::*;
use crate::{Capabilities, PageToken};

fn kind(k: &str) -> ServiceKind {
    ServiceKind::new(k).unwrap()
}

fn addr(a: &str) -> AliasAddress {
    AliasAddress::new(a).unwrap()
}

fn service() -> ServiceInfo {
    ServiceInfo {
        kind: kind("relay"),
        name: "Relay".into(),
        capabilities: Capabilities {
            list: true,
            create_random: true,
            create_custom: true,
            enable: true,
            delete: true,
            notes: true,
            reply: ReplyMode::ReverseLookup,
        },
        forwarding_domains: vec!["relay.example.net".into()],
        reply_domains: vec!["reply.example.net".into()],
        recipient_header: Some("x-relay-original-to".into()),
        custom_domains: vec!["relay.example.net".into()],
    }
}

fn alias(id: &str, address: &str) -> Alias {
    Alias {
        id: AliasId::new(id).unwrap(),
        address: addr(address),
        enabled: true,
        note: None,
        mailboxes: vec![addr("ada@example.com")],
        created_at: Some(0),
    }
}

#[test]
fn addresses_are_lowercased_and_strict() {
    assert_eq!(
        addr("Shop.1@Relay.Example.NET").as_str(),
        "shop.1@relay.example.net"
    );
    for bad in [
        "",
        "nodomain",
        "a@b",
        "a@@b.example",
        ".a@b.example",
        "a.@b.example",
        "a..b@c.example",
        "a b@c.example",
        "a@c.example\r\nBcc: x@y.example",
        "\"q\"@c.example",
        "a@[127.0.0.1]",
        "a@c.123",
        "a@-c.example",
        "ä@c.example",
        "a<b>@c.example",
        "a,b@c.example",
    ] {
        assert!(AliasAddress::new(bad).is_err(), "accepted a bad address");
    }
    let long = format!("{}@{}.example", "a".repeat(64), "b".repeat(63));
    assert!(AliasAddress::new(&long).is_ok());
    assert!(AliasAddress::new(format!("{}@c.example", "a".repeat(65))).is_err());
    assert!(AliasAddress::from_parts("a@b", "c.example").is_err());
}

#[test]
fn reverse_addresses_may_carry_a_whole_recipient_and_aliases_may_not() {
    let local = format!("shop+{}=accounts.examplecorporation.com", "n".repeat(60));
    let reverse = AliasAddress::reverse_from_parts(&local, "anonaddy.me").unwrap();
    assert!(!reverse.is_ordinary());
    assert!(AliasAddress::from_parts(&local, "anonaddy.me").is_err());
    assert!(AliasAddress::new(reverse.as_str()).is_err());
    assert_eq!(
        AliasAddress::new_reverse(reverse.as_str().to_ascii_uppercase()).unwrap(),
        reverse
    );
    assert!(AliasAddress::new_reverse(format!("{}@c.example", "a".repeat(200))).is_ok());
    assert!(AliasAddress::new_reverse(format!("{}@c.example", "a".repeat(201))).is_err());
    let over = format!("{}@{}.example", "a".repeat(190), "b".repeat(60));
    assert!(over.len() > 254);
    assert!(AliasAddress::new_reverse(&over).is_err());
    assert!(AliasAddress::reverse_from_parts("a@b", "c.example").is_err());
    for bad in [
        "a..b@c.example",
        "a b@c.example",
        "a@c.example\r\nBcc: x@y.example",
    ] {
        assert!(AliasAddress::new_reverse(bad).is_err());
    }
    let back: AliasAddress =
        serde_json::from_str(&serde_json::to_string(&reverse).unwrap()).unwrap();
    assert_eq!(back, reverse);
    let mut long_alias = alias("1", "a@relay.example.net");
    long_alias.address = reverse.clone();
    assert_eq!(super::alias(&long_alias), Err(AliasError::Malformed));
    let mut long_box = alias("1", "a@relay.example.net");
    long_box.mailboxes = vec![reverse];
    assert_eq!(super::alias(&long_box), Err(AliasError::Malformed));
}

#[test]
fn debug_of_addresses_and_ids_hides_them() {
    let a = addr("secret-shop@relay.example.net");
    assert!(!format!("{a:?}").contains("secret"));
    let id = AliasId::new("secret-id").unwrap();
    assert!(!format!("{id:?}").contains("secret"));
    let t = PageToken::new("secret-token").unwrap();
    assert!(!format!("{t:?}").contains("secret"));
}

#[test]
fn ids_kinds_and_tokens_check_themselves_on_deserialize() {
    assert!(serde_json::from_str::<ServiceKind>("\"Relay\"").is_err());
    assert!(serde_json::from_str::<ServiceKind>("\"1relay\"").is_err());
    assert!(serde_json::from_str::<AliasId>("\"has space\"").is_err());
    assert!(serde_json::from_str::<AliasId>(&format!("\"{}\"", "x".repeat(129))).is_err());
    assert!(serde_json::from_str::<AliasAddress>("\"x@y\"").is_err());
    assert!(serde_json::from_str::<PageToken>("\"\"").is_err());
    let a: AliasAddress = serde_json::from_str("\"X@Relay.Example.Net\"").unwrap();
    assert_eq!(a.as_str(), "x@relay.example.net");
}

#[test]
fn info_must_be_consistent() {
    assert!(info(&service()).is_ok());
    let mut s = service();
    s.reply_domains.clear();
    assert_eq!(info(&s), Err(AliasError::Malformed));
    let mut s = service();
    s.capabilities.reply = ReplyMode::None;
    assert_eq!(info(&s), Err(AliasError::Malformed));
    let mut s = service();
    s.forwarding_domains = vec!["Relay.Example.Net".into()];
    assert_eq!(info(&s), Err(AliasError::Malformed));
    let mut s = service();
    s.forwarding_domains.clear();
    assert_eq!(info(&s), Err(AliasError::Malformed));
    let mut s = service();
    s.recipient_header = Some("X-Relay: injected".into());
    assert_eq!(info(&s), Err(AliasError::Malformed));
    let mut s = service();
    s.name = "Relay\nInjected".into();
    assert_eq!(info(&s), Err(AliasError::Malformed));
    let mut s = service();
    s.custom_domains = vec!["relay.example.net".into(), "relay.example.net".into()];
    assert_eq!(info(&s), Err(AliasError::Malformed));
}

#[test]
fn create_requests_are_checked_before_they_leave() {
    let s = service();
    let custom = |l: &str, d: &str| CreateAlias {
        mode: AliasMode::Custom {
            local_part: l.into(),
            domain: d.into(),
        },
        note: None,
    };
    assert!(create(&s, &custom("shop", "relay.example.net")).is_ok());
    assert_eq!(
        create(&s, &custom("Shop", "relay.example.net")),
        Err(AliasError::InvalidInput)
    );
    assert_eq!(
        create(&s, &custom("shop", "other.example.net")),
        Err(AliasError::InvalidInput)
    );
    assert_eq!(
        create(&s, &custom("a@b", "relay.example.net")),
        Err(AliasError::InvalidInput)
    );
    assert_eq!(
        create(&s, &custom("a\r\nBcc", "relay.example.net")),
        Err(AliasError::InvalidInput)
    );
    let mut r = custom("shop", "relay.example.net");
    r.note = Some("line\u{202e}".into());
    assert_eq!(create(&s, &r), Err(AliasError::InvalidInput));
    r.note = Some("x".repeat(257));
    assert_eq!(create(&s, &r), Err(AliasError::InvalidInput));
    r.note = Some("Garden shop".into());
    assert!(create(&s, &r).is_ok());
    let mut plain = service();
    plain.capabilities.create_custom = false;
    plain.capabilities.notes = false;
    assert_eq!(
        create(&plain, &custom("shop", "relay.example.net")),
        Err(AliasError::Unsupported)
    );
    assert_eq!(
        create(
            &plain,
            &CreateAlias {
                mode: AliasMode::Random,
                note: Some("n".into())
            }
        ),
        Err(AliasError::Unsupported)
    );
}

#[test]
fn hostile_pages_are_refused() {
    let ok = AliasPage {
        aliases: vec![
            alias("1", "a@relay.example.net"),
            alias("2", "b@relay.example.net"),
        ],
        next: None,
        total: Some(2),
    };
    assert!(page(&ok, None).is_ok());
    let mut dup_id = ok.clone();
    dup_id.aliases[1].id = AliasId::new("1").unwrap();
    assert_eq!(page(&dup_id, None), Err(AliasError::Malformed));
    let mut dup_addr = ok.clone();
    dup_addr.aliases[1].address = addr("a@relay.example.net");
    assert_eq!(page(&dup_addr, None), Err(AliasError::Malformed));
    let mut bad_note = ok.clone();
    bad_note.aliases[0].note = Some("a\nb".into());
    assert_eq!(page(&bad_note, None), Err(AliasError::Malformed));
    let mut many_boxes = ok.clone();
    many_boxes.aliases[0].mailboxes = (0..17)
        .map(|i| addr(&format!("m{i}@example.com")))
        .collect();
    assert_eq!(page(&many_boxes, None), Err(AliasError::Malformed));
    let big = AliasPage {
        aliases: (0..501)
            .map(|i| alias(&i.to_string(), &format!("a{i}@relay.example.net")))
            .collect(),
        next: None,
        total: None,
    };
    assert_eq!(page(&big, None), Err(AliasError::Malformed));
    let token = PageToken::new("p2").unwrap();
    let looping = AliasPage {
        aliases: vec![],
        next: Some(token.clone()),
        total: None,
    };
    assert_eq!(page(&looping, Some(&token)), Err(AliasError::Malformed));
}

#[test]
fn created_and_toggled_must_match_the_request() {
    let r = CreateAlias {
        mode: AliasMode::Custom {
            local_part: "shop".into(),
            domain: "relay.example.net".into(),
        },
        note: None,
    };
    assert!(created(&r, &alias("1", "shop@relay.example.net")).is_ok());
    assert_eq!(
        created(&r, &alias("1", "other@relay.example.net")),
        Err(AliasError::Malformed)
    );
    let mut off = alias("1", "shop@relay.example.net");
    off.enabled = false;
    assert_eq!(created(&r, &off), Err(AliasError::Malformed));
    let id = AliasId::new("1").unwrap();
    assert!(toggled(&id, false, &off).is_ok());
    assert_eq!(toggled(&id, true, &off), Err(AliasError::Malformed));
    assert_eq!(
        toggled(&AliasId::new("2").unwrap(), false, &off),
        Err(AliasError::Malformed)
    );
}

#[test]
fn a_reverse_address_must_stay_at_the_service() {
    let s = service();
    let who = addr("friend@example.org");
    assert!(reverse(&s, &who, &addr("friend_at_example.org@reply.example.net")).is_ok());
    assert!(reverse(&s, &who, &addr("x@sub.reply.example.net")).is_ok());
    assert_eq!(reverse(&s, &who, &who), Err(AliasError::Malformed));
    assert_eq!(
        reverse(&s, &who, &addr("x@evilreply.example.net")),
        Err(AliasError::Malformed)
    );
    assert_eq!(
        reverse(&s, &who, &addr("x@reply.example.net.attacker.example")),
        Err(AliasError::Malformed)
    );
    let mut none = service();
    none.capabilities.reply = ReplyMode::None;
    assert!(!is_reverse_address(&none, &addr("x@reply.example.net")));
}

#[test]
fn forwarding_needs_the_services_signature_at_the_receiver() {
    let s = service();
    assert!(forwarded_by(
        &s,
        &ReceiverAuth {
            dkim_pass: vec!["relay.example.net".into()]
        }
    ));
    assert!(forwarded_by(
        &s,
        &ReceiverAuth {
            dkim_pass: vec!["mx1.relay.example.net".into()]
        }
    ));
    assert!(!forwarded_by(
        &s,
        &ReceiverAuth {
            dkim_pass: vec!["notrelay.example.net".into()]
        }
    ));
    assert!(!forwarded_by(&s, &ReceiverAuth::default()));
}

#[test]
fn a_header_counts_only_under_the_services_own_signature() {
    let s = service();
    let auth = ReceiverAuth {
        dkim_pass: vec!["relay.example.net".into()],
    };
    let header = |name: &str, signer: &str| SignedHeader {
        name: name.into(),
        value: "<Shop@Relay.Example.Net>".into(),
        signed_by: signer.into(),
    };
    assert_eq!(
        header_recipient(
            &s,
            &auth,
            &[header("X-Relay-Original-To", "relay.example.net")]
        ),
        Some(addr("shop@relay.example.net"))
    );
    assert_eq!(
        header_recipient(
            &s,
            &auth,
            &[header("X-Relay-Original-To", "attacker.example")]
        ),
        None
    );
    assert_eq!(
        header_recipient(
            &s,
            &ReceiverAuth::default(),
            &[header("X-Relay-Original-To", "relay.example.net")]
        ),
        None
    );
    assert_eq!(
        header_recipient(
            &s,
            &ReceiverAuth {
                dkim_pass: vec!["attacker.example".into()]
            },
            &[header("X-Relay-Original-To", "relay.example.net")]
        ),
        None
    );
    assert_eq!(
        header_recipient(&s, &auth, &[header("X-Other", "relay.example.net")]),
        None
    );
    let mut garbage = header("X-Relay-Original-To", "relay.example.net");
    garbage.value = "a@b, c@d.example".into();
    assert_eq!(header_recipient(&s, &auth, &[garbage]), None);
}

#[test]
fn recognition_prefers_verified_matches_and_never_invents_an_alias() {
    let relay = kind("relay");
    let other = kind("other");
    let relay_aliases = vec![alias("r1", "shop@relay.example.net")];
    let other_aliases = vec![alias("o1", "news@other.example.net")];
    let known = [
        Known {
            service: &relay,
            aliases: &relay_aliases,
        },
        Known {
            service: &other,
            aliases: &other_aliases,
        },
    ];
    let recipients = vec![
        "News@Other.Example.Net".to_string(),
        "shop@relay.example.net".to_string(),
    ];
    let unverified = recognize(
        &Evidence {
            recipients: &recipients,
            ..Default::default()
        },
        &known,
    )
    .unwrap();
    assert_eq!(unverified.service, other);
    assert!(!unverified.verified);
    let forwarded = [relay.clone()];
    let verified = recognize(
        &Evidence {
            recipients: &recipients,
            forwarded: &forwarded,
            vouched: &[],
        },
        &known,
    )
    .unwrap();
    assert_eq!(verified.service, relay);
    assert!(!verified.verified);
    let stranger = vec!["stranger@relay.example.net".to_string()];
    assert!(
        recognize(
            &Evidence {
                recipients: &stranger,
                forwarded: &forwarded,
                vouched: &[(relay.clone(), addr("stranger@relay.example.net"))],
            },
            &known
        )
        .is_none()
    );
    let vouched_unforwarded = [(relay.clone(), addr("shop@relay.example.net"))];
    let r = recognize(
        &Evidence {
            recipients: &[],
            forwarded: &[],
            vouched: &vouched_unforwarded,
        },
        &known,
    );
    assert!(r.is_none());
    let crossed = [(other.clone(), addr("shop@relay.example.net"))];
    let forwarded_other = [other.clone()];
    assert!(
        recognize(
            &Evidence {
                recipients: &[],
                forwarded: &forwarded_other,
                vouched: &crossed,
            },
            &known
        )
        .is_none()
    );
}

#[test]
fn a_replayed_forward_never_verifies_the_alias_in_to() {
    let relay = kind("relay");
    let aliases = vec![alias("r1", "victim@relay.example.net")];
    let known = [Known {
        service: &relay,
        aliases: &aliases,
    }];
    let recipients = vec!["victim@relay.example.net".to_string()];
    let forwarded = [relay.clone()];
    let got = recognize(
        &Evidence {
            recipients: &recipients,
            forwarded: &forwarded,
            vouched: &[],
        },
        &known,
    )
    .expect("recognized by recipient");
    assert_eq!(got.address, addr("victim@relay.example.net"));
    assert!(
        !got.verified,
        "a signature of the service over another alias's forward verified this alias"
    );
    let vouched = [(relay.clone(), addr("victim@relay.example.net"))];
    let got = recognize(
        &Evidence {
            recipients: &recipients,
            forwarded: &forwarded,
            vouched: &vouched,
        },
        &known,
    )
    .unwrap();
    assert!(got.verified, "the service's own signed header verifies");
}

#[test]
fn credentials_are_bounded_printable_ascii() {
    assert!(credential(&Secret::from_text("key-123")).is_ok());
    assert!(credential(&Secret::from_text("")).is_err());
    assert!(credential(&Secret::from_text("a b")).is_err());
    assert!(credential(&Secret::from_text("a\r\nb")).is_err());
    assert!(credential(&Secret::new(vec![b'a'; 4097])).is_err());
}

#[test]
fn notes_from_a_website_become_one_line() {
    assert_eq!(clean_note("a\nb\r\n c").as_deref(), Some("a b c"));
    assert_eq!(clean_note("\u{202e}evil\u{200b}").as_deref(), Some("evil"));
    assert_eq!(clean_note(" \n\t\u{0}").as_deref(), None);
    assert_eq!(clean_note("").as_deref(), None);
    let long = clean_note(&"x ".repeat(1000)).unwrap();
    assert!(long.chars().count() <= MAX_NOTE_CHARS);
    assert!(note(&long).is_ok());
    assert_eq!(
        clean_note(&"y".repeat(1000)).map(|n| n.chars().count()),
        Some(MAX_NOTE_CHARS)
    );
}

proptest! {
    #[test]
    fn cleaned_notes_always_pass(raw in any::<String>()) {
        if let Some(n) = clean_note(&raw) {
            prop_assert!(note(&n).is_ok());
        }
    }

    #[test]
    fn valid_notes_survive_cleaning(raw in "[a-z]{1,10}( [a-z]{1,10}){0,5}") {
        prop_assert_eq!(clean_note(&raw), Some(raw.clone()));
    }

    #[test]
    fn address_checks_never_panic_and_are_idempotent(s in ".{0,300}") {
        if let Ok(a) = AliasAddress::new(&s) {
            prop_assert_eq!(AliasAddress::new(a.as_str()).unwrap(), a.clone());
            prop_assert!(a.as_str().len() <= crate::MAX_ADDRESS);
        }
    }

    #[test]
    fn recognition_only_returns_known_aliases(
        recipients in proptest::collection::vec("[a-c]{1,2}@relay\\.example\\.net", 0..8),
        forwarded in any::<bool>(),
    ) {
        let relay = kind("relay");
        let aliases = vec![alias("1", "a@relay.example.net"), alias("2", "bb@relay.example.net")];
        let known = [Known { service: &relay, aliases: &aliases }];
        let fw = if forwarded { vec![relay.clone()] } else { vec![] };
        let got = recognize(&Evidence { recipients: &recipients, forwarded: &fw, vouched: &[] }, &known);
        if let Some(r) = got {
            prop_assert!(aliases.iter().any(|a| a.id == r.alias && a.address == r.address));
            prop_assert!(recipients.iter().any(|x| x == r.address.as_str()));
            prop_assert!(!r.verified);
        } else {
            prop_assert!(!recipients.iter().any(|x| x == "a@relay.example.net" || x == "bb@relay.example.net"));
        }
    }
}
