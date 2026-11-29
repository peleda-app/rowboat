use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;

use crate::envelope::{envelope, signed_message};
use crate::*;

fn d() -> Domain {
    Domain::new("example-edge").unwrap()
}

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn pk(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}

fn ticket(seed: u8) -> Ticket {
    Ticket {
        version: TICKET_VERSION,
        id: [seed; 16],
        holder: [seed.wrapping_add(1); 16],
        subject: Subject::Member(pk(&SigningKey::from_bytes(&[seed.wrapping_add(2); 32]))),
        plan: "solo".into(),
        grants: vec![
            Grant {
                service: service::RELAY,
                limits: vec![
                    Limit {
                        code: limit::RATE_BYTES_PER_SEC,
                        value: 1_000_000,
                    },
                    Limit {
                        code: limit::MONTHLY_BYTES,
                        value: 50_000_000_000,
                    },
                ],
            },
            Grant {
                service: service::SYNC,
                limits: vec![Limit {
                    code: limit::STORAGE_BYTES,
                    value: 1 << 30,
                }],
            },
        ],
        issued_at: NOW,
        not_before: NOW,
        expires_at: NOW + 7 * DAY,
    }
}

fn sign_ticket_raw(k: &SigningKey, t: &Ticket) -> Vec<u8> {
    let body = encode_ticket_body(t).unwrap();
    let sig = k.sign(&signed_message(&d().ticket_context(), &body));
    envelope(body, sig.to_bytes())
}

fn sign_revocations_raw(k: &SigningKey, r: &Revocations) -> Vec<u8> {
    let body = encode_revocations_body(r).unwrap();
    let sig = k.sign(&signed_message(&d().revocations_context(), &body));
    envelope(body, sig.to_bytes())
}

fn snapshot(number: u64, tickets: Vec<[u8; 16]>, holders: Vec<([u8; 16], u64)>) -> Revocations {
    Revocations {
        version: REVOCATIONS_VERSION,
        number,
        issued_at: NOW,
        tickets,
        holders,
    }
}

#[test]
fn a_signed_ticket_verifies_and_decodes_to_itself() {
    let t = ticket(1);
    let bytes = sign_ticket_raw(&signer(), &t);
    assert!(bytes.len() <= MAX_TICKET);
    assert_eq!(verify_ticket(&d(), &bytes, &pk(&signer()), NOW).unwrap(), t);
    assert_eq!(
        verify_ticket_for(&d(), &bytes, &pk(&signer()), &t.subject, NOW).unwrap(),
        t
    );
    assert_eq!(
        t.grant(service::RELAY).unwrap().limit(limit::MONTHLY_BYTES),
        Some(50_000_000_000)
    );
    assert_eq!(t.grant(service::RELAY).unwrap().limit(limit::ITEMS), None);
    assert!(t.grant(service::PUSH).is_none());
}

#[test]
fn window_boundaries() {
    let t = ticket(1);
    let bytes = sign_ticket_raw(&signer(), &t);
    let key = pk(&signer());
    assert!(verify_ticket(&d(), &bytes, &key, t.expires_at - 1).is_ok());
    assert_eq!(
        verify_ticket(&d(), &bytes, &key, t.expires_at),
        Err(TicketError::Expired)
    );
    assert!(verify_ticket(&d(), &bytes, &key, t.not_before - DEFAULT_SKEW_MS).is_ok());
    assert_eq!(
        verify_ticket(&d(), &bytes, &key, t.not_before - DEFAULT_SKEW_MS - 1),
        Err(TicketError::NotYetValid)
    );
}

#[test]
fn body_rules() {
    let ok = ticket(1);
    assert!(ok.check().is_ok());
    let cases: Vec<(Ticket, TicketError)> = vec![
        (
            Ticket {
                version: 2,
                ..ok.clone()
            },
            TicketError::UnknownVersion(2),
        ),
        (
            Ticket {
                plan: String::new(),
                ..ok.clone()
            },
            TicketError::Invalid("plan"),
        ),
        (
            Ticket {
                plan: "Solo".into(),
                ..ok.clone()
            },
            TicketError::Invalid("plan"),
        ),
        (
            Ticket {
                plan: "a".repeat(MAX_PLAN + 1),
                ..ok.clone()
            },
            TicketError::Invalid("plan"),
        ),
        (
            Ticket {
                grants: vec![],
                ..ok.clone()
            },
            TicketError::Invalid("grant count"),
        ),
        (
            Ticket {
                grants: vec![ok.grants[1].clone(), ok.grants[0].clone()],
                ..ok.clone()
            },
            TicketError::Invalid("grant order"),
        ),
        (
            Ticket {
                grants: vec![ok.grants[0].clone(), ok.grants[0].clone()],
                ..ok.clone()
            },
            TicketError::Invalid("grant order"),
        ),
        (
            Ticket {
                grants: (0..=MAX_GRANTS as u16)
                    .map(|s| Grant {
                        service: s,
                        limits: vec![],
                    })
                    .collect(),
                ..ok.clone()
            },
            TicketError::Invalid("grant count"),
        ),
        (
            Ticket {
                grants: vec![Grant {
                    service: 1,
                    limits: vec![Limit { code: 2, value: 1 }, Limit { code: 1, value: 1 }],
                }],
                ..ok.clone()
            },
            TicketError::Invalid("limit order"),
        ),
        (
            Ticket {
                grants: vec![Grant {
                    service: 1,
                    limits: (0..=MAX_LIMITS as u16)
                        .map(|c| Limit { code: c, value: 1 })
                        .collect(),
                }],
                ..ok.clone()
            },
            TicketError::Invalid("limit count"),
        ),
        (
            Ticket {
                expires_at: ok.not_before,
                ..ok.clone()
            },
            TicketError::BadWindow,
        ),
        (
            Ticket {
                issued_at: ok.not_before + 1,
                ..ok.clone()
            },
            TicketError::BadWindow,
        ),
        (
            Ticket {
                expires_at: ok.not_before + MAX_TICKET_TTL_MS + 1,
                ..ok.clone()
            },
            TicketError::BadWindow,
        ),
    ];
    for (t, e) in cases {
        assert_eq!(t.check(), Err(e.clone()), "{t:?}");
        assert_eq!(encode_ticket_body(&t), Err(e));
    }
    let longest = Ticket {
        expires_at: ok.not_before + MAX_TICKET_TTL_MS,
        ..ok
    };
    assert!(longest.check().is_ok());
}

#[test]
fn the_largest_ticket_fits() {
    let mut t = ticket(1);
    t.plan = "p".repeat(MAX_PLAN);
    t.grants = (0..MAX_GRANTS as u16)
        .map(|s| Grant {
            service: s,
            limits: (0..MAX_LIMITS as u16)
                .map(|c| Limit {
                    code: c,
                    value: u64::MAX,
                })
                .collect(),
        })
        .collect();
    let bytes = sign_ticket_raw(&signer(), &t);
    assert!(bytes.len() <= MAX_TICKET, "{}", bytes.len());
    assert_eq!(verify_ticket(&d(), &bytes, &pk(&signer()), NOW).unwrap(), t);
}

#[test]
fn revocation_rules() {
    let t = ticket(1);
    let empty = Revocations::empty();
    assert!(!empty.revokes(&t));
    assert_eq!(empty.check(), Err(TicketError::Invalid("snapshot number")));
    assert!(snapshot(1, vec![t.id], vec![]).revokes(&t));
    assert!(!snapshot(1, vec![[0; 16]], vec![]).revokes(&t));
    assert!(snapshot(1, vec![], vec![(t.holder, t.issued_at + 1)]).revokes(&t));
    assert!(
        !snapshot(1, vec![], vec![(t.holder, t.issued_at)]).revokes(&t),
        "issued at `before` is not revoked"
    );
    assert!(!snapshot(1, vec![], vec![([0; 16], u64::MAX)]).revokes(&t));
    assert_eq!(
        snapshot(1, vec![[2; 16], [1; 16]], vec![]).check(),
        Err(TicketError::Invalid("ticket order"))
    );
    assert_eq!(
        snapshot(1, vec![[1; 16], [1; 16]], vec![]).check(),
        Err(TicketError::Invalid("ticket order"))
    );
    assert_eq!(
        snapshot(1, vec![], vec![([1; 16], 1), ([1; 16], 2)]).check(),
        Err(TicketError::Invalid("holder order"))
    );
    let mut big = snapshot(1, vec![], vec![]);
    big.tickets = (0..=MAX_REVOKED_TICKETS as u32)
        .map(|i| {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            id
        })
        .collect();
    assert_eq!(big.check(), Err(TicketError::Invalid("snapshot size")));
}

#[test]
fn a_full_snapshot_fits_and_verifies() {
    let mut s = snapshot(9, vec![], vec![]);
    s.tickets = (0..MAX_REVOKED_TICKETS as u32)
        .map(|i| {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            id
        })
        .collect();
    s.holders = (0..MAX_REVOKED_HOLDERS as u32)
        .map(|i| {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            (id, u64::MAX)
        })
        .collect();
    let bytes = sign_revocations_raw(&signer(), &s);
    assert!(bytes.len() <= MAX_REVOCATIONS, "{}", bytes.len());
    assert_eq!(verify_revocations(&d(), &bytes, &pk(&signer())).unwrap(), s);
}

#[test]
fn the_verifier_admits_and_installs() {
    let t = ticket(1);
    let bytes = sign_ticket_raw(&signer(), &t);
    let mut v = Verifier::new(&d(), &pk(&signer())).unwrap();
    assert_eq!(v.signer(), pk(&signer()));
    let a = v.check(&bytes, &t.subject, service::RELAY, NOW).unwrap();
    assert_eq!(a.ticket, t.id);
    assert_eq!(a.holder, t.holder);
    assert_eq!(a.plan, "solo");
    assert_eq!(a.expires_at, t.expires_at);
    assert_eq!(a.grant.service, service::RELAY);
    assert_eq!(
        v.check(&bytes, &t.subject, service::PUSH, NOW),
        Err(TicketError::NoGrant)
    );

    let s1 = sign_revocations_raw(&signer(), &snapshot(1, vec![[9; 16]], vec![]));
    assert_eq!(v.install_revocations(&s1), Ok(Installed::New(1)));
    assert_eq!(v.install_revocations(&s1), Ok(Installed::Unchanged(1)));
    assert!(v.check(&bytes, &t.subject, service::RELAY, NOW).is_ok());
    let s3 = sign_revocations_raw(&signer(), &snapshot(3, vec![t.id], vec![]));
    assert_eq!(v.install_revocations(&s3), Ok(Installed::New(3)));
    assert_eq!(v.revocations_number(), 3);
    assert_eq!(
        v.check(&bytes, &t.subject, service::RELAY, NOW),
        Err(TicketError::Revoked)
    );
}

#[test]
fn presentations_bind_ticket_challenge_and_audience() {
    let subject = SigningKey::from_bytes(&[3; 32]);
    let mut t = ticket(1);
    t.subject = Subject::Node(pk(&subject));
    let bytes = sign_ticket_raw(&signer(), &t);
    let challenge = [5u8; 32];
    let msg = presentation_message(&d(), &bytes, &challenge, "eu1.relay.example.net").unwrap();
    let sig = subject.sign(&msg).to_bytes();
    let v = Verifier::new(&d(), &pk(&signer())).unwrap();
    assert!(
        v.check_presented(
            &bytes,
            &challenge,
            "eu1.relay.example.net",
            &sig,
            service::RELAY,
            NOW
        )
        .is_ok()
    );
    assert_eq!(presentation_message(&d(), &bytes, &challenge, ""), None);
    assert_eq!(
        presentation_message(&d(), &bytes, &challenge, &"a".repeat(MAX_AUDIENCE + 1)),
        None
    );
    assert!(presentation_message(&d(), &bytes, &challenge, &"a".repeat(MAX_AUDIENCE)).is_some());
}

#[test]
fn errors_say_only_the_kind() {
    assert_eq!(TicketError::Revoked.to_string(), "revoked");
    assert_eq!(TicketError::Invalid("plan").to_string(), "invalid: plan");
    assert_eq!(
        TicketError::UnknownVersion(3).to_string(),
        "unknown version 3"
    );
}

fn arb_ticket() -> impl Strategy<Value = Ticket> {
    (
        any::<[u8; 16]>(),
        any::<[u8; 16]>(),
        any::<[u8; 32]>(),
        any::<bool>(),
        "[a-z0-9_-]{1,32}",
        prop::collection::btree_map(
            any::<u16>(),
            prop::collection::btree_map(any::<u16>(), any::<u64>(), 0..MAX_LIMITS),
            1..MAX_GRANTS,
        ),
        0u64..1u64 << 50,
        0u64..DAY,
        1u64..MAX_TICKET_TTL_MS,
    )
        .prop_map(
            |(id, holder, key, member, plan, grants, issued, delay, ttl)| Ticket {
                version: TICKET_VERSION,
                id,
                holder,
                subject: if member {
                    Subject::Member(key)
                } else {
                    Subject::Node(key)
                },
                plan,
                grants: grants
                    .into_iter()
                    .map(|(service, limits)| Grant {
                        service,
                        limits: limits
                            .into_iter()
                            .map(|(code, value)| Limit { code, value })
                            .collect(),
                    })
                    .collect(),
                issued_at: issued,
                not_before: issued + delay,
                expires_at: issued + delay + ttl,
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn any_valid_ticket_round_trips(t in arb_ticket()) {
        let bytes = sign_ticket_raw(&signer(), &t);
        prop_assert!(bytes.len() <= MAX_TICKET);
        prop_assert_eq!(verify_ticket(&d(), &bytes, &pk(&signer()), t.not_before).unwrap(), t);
    }

    #[test]
    fn every_bit_flip_is_refused(t in arb_ticket(), at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let mut bytes = sign_ticket_raw(&signer(), &t);
        let i = at.index(bytes.len());
        bytes[i] ^= 1 << bit;
        prop_assert!(verify_ticket(&d(), &bytes, &pk(&signer()), t.not_before).is_err());
    }

    #[test]
    fn every_truncation_is_refused(t in arb_ticket(), at in any::<prop::sample::Index>()) {
        let bytes = sign_ticket_raw(&signer(), &t);
        let cut = at.index(bytes.len());
        prop_assert!(verify_ticket(&d(), &bytes[..cut], &pk(&signer()), t.not_before).is_err());
    }

    #[test]
    fn revokes_matches_a_linear_scan(
        ids in prop::collection::btree_set(any::<[u8; 16]>(), 0..40),
        holders in prop::collection::btree_map(any::<[u8; 16]>(), any::<u64>(), 0..40),
        probe in any::<[u8; 16]>(),
        holder in any::<[u8; 16]>(),
        issued in any::<u64>(),
        pick in any::<bool>(),
    ) {
        let s = snapshot(1, ids.iter().copied().collect(), holders.iter().map(|(h, b)| (*h, *b)).collect());
        prop_assert!(s.check().is_ok());
        let mut t = ticket(1);
        t.id = if pick { ids.iter().next().copied().unwrap_or(probe) } else { probe };
        t.holder = if pick { holders.keys().next().copied().unwrap_or(holder) } else { holder };
        t.issued_at = issued;
        let linear = ids.contains(&t.id) || holders.get(&t.holder).is_some_and(|b| issued < *b);
        prop_assert_eq!(s.revokes(&t), linear);
    }

    #[test]
    fn the_installed_number_never_goes_down(numbers in prop::collection::vec(1u64..20, 1..30)) {
        let mut v = Verifier::new(&d(), &pk(&signer())).unwrap();
        let mut high = 0;
        for n in numbers {
            let bytes = sign_revocations_raw(&signer(), &snapshot(n, vec![], vec![]));
            let r = v.install_revocations(&bytes);
            if n > high {
                prop_assert_eq!(r, Ok(Installed::New(n)));
                high = n;
            } else if n == high {
                prop_assert_eq!(r, Ok(Installed::Unchanged(n)));
            } else {
                prop_assert_eq!(r, Err(TicketError::Rollback));
            }
            prop_assert_eq!(v.revocations_number(), high);
        }
    }
}

#[test]
fn domains_are_checked_and_build_prefix_free_contexts() {
    for bad in ["", "Edge", "a/b", "a b", "a\0", &"a".repeat(MAX_DOMAIN + 1)] {
        assert_eq!(
            Domain::new(bad),
            Err(TicketError::Invalid("domain")),
            "{bad:?}"
        );
    }
    assert!(Domain::new("a".repeat(MAX_DOMAIN)).is_ok());
    let a = Domain::new("example-edge").unwrap();
    assert_eq!(a.ticket_context(), b"example-edge/ticket/v1\0");
    assert_eq!(a.revocations_context(), b"example-edge/revocations/v1\0");
    assert_eq!(a.present_context(), b"example-edge/present/v1\0");
    assert_eq!(
        a.derive_context("ticket digest"),
        "example-edge ticket digest v1"
    );
    let contexts = [
        a.ticket_context(),
        a.revocations_context(),
        a.present_context(),
        Domain::new("example").unwrap().ticket_context(),
        Domain::new("example-edge-2").unwrap().ticket_context(),
    ];
    for (i, x) in contexts.iter().enumerate() {
        for (j, y) in contexts.iter().enumerate() {
            if i != j {
                assert!(!y.starts_with(x), "{i} is a prefix of {j}");
            }
        }
    }
}

#[test]
fn the_signing_helpers_match_the_envelope() {
    let t = ticket(1);
    assert_eq!(
        sign_ticket(&d(), &signer(), &t).unwrap(),
        sign_ticket_raw(&signer(), &t)
    );
    let s = snapshot(4, vec![[1; 16]], vec![]);
    assert_eq!(
        sign_revocations(&d(), &signer(), &s).unwrap(),
        sign_revocations_raw(&signer(), &s)
    );
    let mut bad = t.clone();
    bad.plan = String::new();
    assert_eq!(
        sign_ticket(&d(), &signer(), &bad),
        Err(TicketError::Invalid("plan"))
    );
}

#[test]
fn a_ticket_for_one_domain_is_refused_under_another() {
    let t = ticket(1);
    let bytes = sign_ticket_raw(&signer(), &t);
    let other = Domain::new("other-edge").unwrap();
    assert_eq!(
        baton_verify_other(&other, &bytes),
        Err(TicketError::BadSignature)
    );
}

fn baton_verify_other(other: &Domain, bytes: &[u8]) -> Result<Ticket, TicketError> {
    crate::verify_ticket(other, bytes, &pk(&signer()), NOW)
}
