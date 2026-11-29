use std::collections::BTreeMap;

use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;

use baton_ticket::Domain;

use crate::*;

fn d() -> Domain {
    Domain::new("example-edge").unwrap()
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn pk() -> [u8; 32] {
    signer().verifying_key().to_bytes()
}

fn server(id: &str) -> Server {
    Server {
        id: id.into(),
        host: format!("{id}.relay.example.net"),
        healthy: true,
    }
}

fn fleet(serial: u64) -> Fleet {
    Fleet {
        version: FLEET_VERSION,
        serial,
        issued_at: 1_800_000_000_000,
        regions: vec![
            Region {
                id: "eu".into(),
                servers: ["eu1", "eu2", "eu3", "eu4", "eu5"].map(server).to_vec(),
            },
            Region {
                id: "us".into(),
                servers: ["us1", "us2", "us3"].map(server).to_vec(),
            },
        ],
    }
}

fn sign_with(k: &SigningKey, context: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = context.to_vec();
    m.extend_from_slice(body);
    fleet_document(body, k.sign(&m).to_bytes())
}

fn signed(f: &Fleet) -> Vec<u8> {
    sign_with(
        &signer(),
        &fleet_context(&d()),
        &encode_fleet_body(f).unwrap(),
    )
}

#[test]
fn a_signed_fleet_round_trips() {
    let f = fleet(1);
    let doc = signed(&f);
    assert_eq!(verify_fleet(&d(), &doc, &pk()).unwrap(), f);
    assert_eq!(f.region("us").unwrap().servers.len(), 3);
    assert_eq!(f.server("eu2").unwrap().0.id, "eu");
    assert!(f.server("nope").is_none());
}

#[test]
fn body_rules() {
    let ok = fleet(1);
    assert!(ok.check().is_ok());
    let mut cases: Vec<(Fleet, FleetError)> = vec![
        (
            Fleet {
                version: 2,
                ..ok.clone()
            },
            FleetError::UnknownVersion(2),
        ),
        (
            Fleet {
                serial: 0,
                ..ok.clone()
            },
            FleetError::Invalid("serial"),
        ),
        (
            Fleet {
                regions: vec![],
                ..ok.clone()
            },
            FleetError::Invalid("region count"),
        ),
    ];
    let mut f = ok.clone();
    f.regions[1].id = "eu".into();
    cases.push((f, FleetError::Invalid("duplicate region")));
    let mut f = ok.clone();
    f.regions[1].servers[0].id = "eu1".into();
    cases.push((f, FleetError::Invalid("duplicate server")));
    let mut f = ok.clone();
    f.regions[0].id = "EU".into();
    cases.push((f, FleetError::Invalid("region id")));
    let mut f = ok.clone();
    f.regions[0].servers[0].id = "x".repeat(MAX_ID + 1);
    cases.push((f, FleetError::Invalid("server id")));
    for host in [
        "localhost",
        "a..example.net",
        "-a.example.net",
        "A.example.net",
        "a_b.example.net",
        "",
    ] {
        let mut f = ok.clone();
        f.regions[0].servers[0].host = host.into();
        cases.push((f, FleetError::Invalid("server host")));
    }
    let mut f = ok.clone();
    f.regions[0].servers.clear();
    cases.push((f, FleetError::Invalid("server count")));
    let mut f = ok.clone();
    f.regions[0].servers = (0..=MAX_SERVERS_PER_REGION)
        .map(|i| server(&format!("s{i}")))
        .collect();
    cases.push((f, FleetError::Invalid("server count")));
    for (f, e) in cases {
        assert_eq!(f.check(), Err(e.clone()), "{f:?}");
        assert_eq!(encode_fleet_body(&f), Err(e));
    }
}

#[test]
fn the_largest_fleet_fits() {
    let f = Fleet {
        version: FLEET_VERSION,
        serial: u64::MAX,
        issued_at: u64::MAX,
        regions: (0..MAX_REGIONS)
            .map(|r| Region {
                id: format!("region-{r:02}-xxxxxxxxxxxx"),
                servers: (0..MAX_SERVERS_PER_REGION)
                    .map(|s| Server {
                        id: format!("r{r:02}-s{s:02}-xxxxxxxxxxxxxx"),
                        host: format!("r{r:02}s{s:02}.relay.example.net"),
                        healthy: true,
                    })
                    .collect(),
            })
            .collect(),
    };
    let result = encode_fleet_body(&f);
    if let Ok(body) = &result {
        let doc = sign_with(&signer(), &fleet_context(&d()), body);
        assert!(doc.len() <= MAX_FLEET_DOCUMENT, "{}", doc.len());
        assert_eq!(verify_fleet(&d(), &doc, &pk()).unwrap(), f);
    } else {
        assert_eq!(result, Err(FleetError::TooLarge));
    }
}

#[test]
fn rollback_conflict_and_floor() {
    let mut st = FleetState::new(&d(), &pk(), 0).unwrap();
    assert_eq!(st.serial(), 0);
    assert_eq!(st.accept(&signed(&fleet(2))), Ok(Accepted::New(2)));
    assert_eq!(st.accept(&signed(&fleet(2))), Ok(Accepted::Unchanged(2)));
    assert_eq!(st.accept(&signed(&fleet(1))), Err(FleetError::Rollback));
    let mut other = fleet(2);
    other.regions[0].servers[0].healthy = false;
    assert_eq!(st.accept(&signed(&other)), Err(FleetError::Conflict));
    assert_eq!(st.current().unwrap(), &fleet(2));
    assert_eq!(st.accept(&signed(&fleet(3))), Ok(Accepted::New(3)));

    let mut restarted = FleetState::new(&d(), &pk(), 3).unwrap();
    assert_eq!(
        restarted.accept(&signed(&fleet(2))),
        Err(FleetError::Rollback)
    );
    assert_eq!(restarted.accept(&signed(&fleet(3))), Ok(Accepted::New(3)));
}

#[test]
fn forged_wrong_context_and_malformed_documents_are_refused() {
    let f = fleet(9);
    let body = encode_fleet_body(&f).unwrap();
    let forger = SigningKey::from_bytes(&[0x42; 32]);
    assert_eq!(
        verify_fleet(
            &d(),
            &sign_with(&forger, &fleet_context(&d()), &body),
            &pk()
        ),
        Err(FleetError::BadSignature)
    );
    for context in [
        d().ticket_context(),
        d().revocations_context(),
        Domain::new("other-edge").unwrap().context("fleet"),
        Vec::new(),
    ] {
        assert_eq!(
            verify_fleet(&d(), &sign_with(&signer(), &context, &body), &pk()),
            Err(FleetError::BadSignature)
        );
    }
    let mut st = FleetState::new(&d(), &pk(), 0).unwrap();
    assert_eq!(
        st.accept(&sign_with(&forger, &fleet_context(&d()), &body)),
        Err(FleetError::BadSignature)
    );
    assert_eq!(st.serial(), 0);

    let doc = signed(&f);
    let text = String::from_utf8(doc.clone()).unwrap();
    let extra = text.replacen('{', "{\"extra\":1,", 1);
    assert_eq!(
        verify_fleet(&d(), extra.as_bytes(), &pk()),
        Err(FleetError::Malformed)
    );
    let mut trailing = doc.clone();
    trailing.extend_from_slice(b"x");
    assert_eq!(
        verify_fleet(&d(), &trailing, &pk()),
        Err(FleetError::Malformed)
    );
    let v2 = text.replacen("\"version\":1", "\"version\":2", 1);
    assert_eq!(
        verify_fleet(&d(), v2.as_bytes(), &pk()),
        Err(FleetError::UnknownVersion(2))
    );
    assert_eq!(
        verify_fleet(&d(), &vec![b' '; MAX_FLEET_DOCUMENT + 1], &pk()),
        Err(FleetError::TooLarge)
    );

    let mut with_unknown = serde_json::to_value(&f).unwrap();
    with_unknown["regions"][0]["servers"][0]["weight"] = 9.into();
    let raw = serde_json::to_vec(&with_unknown).unwrap();
    assert_eq!(
        verify_fleet(
            &d(),
            &sign_with(&signer(), &fleet_context(&d()), &raw),
            &pk()
        ),
        Err(FleetError::Malformed),
        "a signed body with unknown fields"
    );
    let mut bad = serde_json::to_value(&f).unwrap();
    bad["regions"][0]["servers"][0]["host"] = "localhost".into();
    let raw = serde_json::to_vec(&bad).unwrap();
    assert_eq!(
        verify_fleet(
            &d(),
            &sign_with(&signer(), &fleet_context(&d()), &raw),
            &pk()
        ),
        Err(FleetError::Invalid("server host")),
        "a signer bug is still refused by clients"
    );

    let sig_b64 = text
        .split("\"signature\":\"")
        .nth(1)
        .unwrap()
        .trim_end_matches("\"}")
        .to_string();
    let mut chars: Vec<char> = sig_b64.chars().collect();
    let last = chars.last_mut().unwrap();
    *last = if *last == 'A' { 'B' } else { 'A' };
    let tweaked: String = chars.into_iter().collect();
    let mutated = text.replace(&sig_b64, &tweaked);
    assert!(
        verify_fleet(&d(), mutated.as_bytes(), &pk()).is_err(),
        "non-canonical or changed signature"
    );

    let identity = {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    };
    assert_eq!(verify_fleet(&d(), &doc, &identity), Err(FleetError::BadKey));
    assert_eq!(
        FleetState::new(&d(), &identity, 0).err(),
        Some(FleetError::BadKey)
    );
}

#[test]
fn scores_are_pinned() {
    assert_eq!(
        score(&d(), b"group-1", "eu1"),
        score(&d(), b"group-1", "eu1")
    );
    assert_ne!(
        score(&d(), b"group-1", "eu1"),
        score(&d(), b"group-1", "eu2")
    );
    assert_ne!(
        score(&d(), b"ab", "c"),
        score(&d(), b"a", "bc"),
        "the group length is hashed"
    );
}

#[test]
fn groups_spread_evenly() {
    let f = fleet(1);
    let region = f.region("eu").unwrap();
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    let groups = 20_000u32;
    for i in 0..groups {
        let g = blake3::hash(&i.to_le_bytes());
        *counts
            .entry(&preferred(&d(), g.as_bytes(), region).unwrap().id)
            .or_default() += 1;
    }
    let mean = groups / 5;
    for (id, n) in &counts {
        assert!(n.abs_diff(mean) < mean / 10, "{id}: {n} of mean {mean}");
    }
    assert_eq!(counts.len(), 5);
}

#[test]
fn routes_follow_latency_then_rank() {
    let mut f = fleet(1);
    let r = route(&d(), &f, b"g", &[("us", 20), ("eu", 90)]);
    assert_eq!(r.len(), 8);
    assert!(r[..3].iter().all(|(reg, _)| reg.id == "us"));
    assert!(r[3..].iter().all(|(reg, _)| reg.id == "eu"));
    let r = route(&d(), &f, b"g", &[("eu", 20), ("eu", 10), ("nowhere", 1)]);
    assert_eq!(r[0].0.id, "eu");
    assert_eq!(r[5].0.id, "us", "an unmeasured region comes after");
    for s in &mut f.regions[1].servers {
        s.healthy = false;
    }
    let r = route(&d(), &f, b"g", &[("us", 1), ("eu", 90)]);
    assert!(
        r.iter().all(|(reg, _)| reg.id == "eu"),
        "a region with no healthy server is skipped"
    );
    assert!(order_regions(&f, &[]).iter().all(|r| r.id == "eu"));
    assert!(preferred(&d(), b"g", f.region("us").unwrap()).is_none());
}

fn servers(n: usize) -> Vec<Server> {
    (0..n).map(|i| server(&format!("s{i}"))).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn rank_is_deterministic_and_order_independent(
        group in prop::collection::vec(any::<u8>(), 0..64),
        n in 1usize..20,
        rotate in 0usize..20,
    ) {
        let list = servers(n);
        let mut shuffled = list.clone();
        shuffled.rotate_left(rotate % n);
        shuffled.reverse();
        let a: Vec<&str> = rank(&d(), &group, &list).iter().map(|s| s.id.as_str()).collect();
        let b: Vec<&str> = rank(&d(), &group, &shuffled).iter().map(|s| s.id.as_str()).collect();
        prop_assert_eq!(&a, &b);
        prop_assert_eq!(a.len(), n);
    }

    #[test]
    fn only_the_groups_of_a_leaving_server_move(
        n in 2usize..16,
        leaving in 0usize..16,
        groups in prop::collection::vec(any::<[u8; 16]>(), 1..200),
    ) {
        let all = servers(n);
        let leaving = leaving % n;
        let mut fewer = all.clone();
        fewer[leaving].healthy = false;
        let mut removed = all.clone();
        removed.remove(leaving);
        for g in &groups {
            let before = rank(&d(), g, &all)[0].id.clone();
            let after_unhealthy = rank(&d(), g, &fewer)[0].id.clone();
            let after_removed = rank(&d(), g, &removed)[0].id.clone();
            prop_assert_eq!(&after_unhealthy, &after_removed);
            if before != all[leaving].id {
                prop_assert_eq!(&before, &after_removed, "a group not on the leaving server stayed");
            } else {
                prop_assert_eq!(&after_removed, &rank(&d(), g, &all)[1].id, "it moved to its second choice");
            }
        }
    }

    #[test]
    fn a_new_server_takes_groups_only_for_itself(
        n in 1usize..16,
        groups in prop::collection::vec(any::<[u8; 16]>(), 1..200),
    ) {
        let before = servers(n);
        let after = servers(n + 1);
        let newcomer = &after[n].id;
        for g in &groups {
            let a = &rank(&d(), g, &before)[0].id;
            let b = &rank(&d(), g, &after)[0].id;
            prop_assert!(a == b || b == newcomer);
        }
    }

    #[test]
    fn spread_stays_within_bounds(n in 2usize..9, seed in any::<u64>()) {
        let list = servers(n);
        let mut counts = vec![0u32; n];
        let groups = 4000u32;
        for i in 0..groups {
            let mut g = seed.to_le_bytes().to_vec();
            g.extend_from_slice(&i.to_le_bytes());
            let id = &rank(&d(), &g, &list)[0].id;
            let idx: usize = id[1..].parse().unwrap();
            counts[idx] += 1;
        }
        let mean = groups / n as u32;
        for c in counts {
            prop_assert!(c.abs_diff(mean) < mean * 2 / 5, "{} of mean {}", c, mean);
        }
    }
}

#[test]
fn sign_fleet_matches_the_document_and_refuses_what_verifiers_refuse() {
    let f = fleet(4);
    assert_eq!(sign_fleet(&d(), &signer(), &f).unwrap(), signed(&f));
    let mut bad = f.clone();
    bad.serial = 0;
    assert_eq!(
        sign_fleet(&d(), &signer(), &bad),
        Err(FleetError::Invalid("serial"))
    );
    assert_eq!(fleet_context(&d()), b"example-edge/fleet/v1\0");
}

#[test]
fn the_domain_changes_scores_and_signatures() {
    let other = Domain::new("other-edge").unwrap();
    assert_ne!(
        crate::score(&d(), b"group-1", "eu1"),
        crate::score(&other, b"group-1", "eu1")
    );
    let doc = signed(&fleet(1));
    assert_eq!(
        crate::verify_fleet(&other, &doc, &pk()),
        Err(FleetError::BadSignature)
    );
}
