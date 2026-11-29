//! The shared test vectors of Peleda's edge formats (`tests/vectors/edge.json`): every signed
//! byte, digest, presentation, rendezvous score and route an implementation must reproduce, and
//! refusals it must give. `cargo test -p rowboat-edge --test vectors -- --ignored` rewrites the
//! file from the code; the other tests check the file against the code.

use std::path::PathBuf;

use baton_fleet::{Fleet, FleetError, Region, Server};
use baton_ticket::envelope::{envelope, signed_message};
use baton_ticket::{
    Grant, Limit, REVOCATIONS_VERSION, Revocations, Subject, TICKET_VERSION, Ticket, TicketError,
    Verifier, limit, service,
};
use data_encoding::HEXLOWER;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Vectors {
    note: String,
    domain: String,
    signer_seed: String,
    signer_public: String,
    tickets: Vec<TicketVector>,
    revocations: Vec<RevocationsVector>,
    presentations: Vec<PresentationVector>,
    fleets: Vec<FleetVector>,
    scores: Vec<ScoreVector>,
    routes: Vec<RouteVector>,
    refusals: Vec<Refusal>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct TicketVector {
    name: String,
    id: String,
    holder: String,
    subject_kind: String,
    subject: String,
    plan: String,
    grants: Vec<(u16, Vec<(u16, String)>)>,
    issued_at: u64,
    not_before: u64,
    expires_at: u64,
    body: String,
    signed: String,
    digest: String,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct RevocationsVector {
    name: String,
    number: u64,
    issued_at: u64,
    tickets: Vec<String>,
    holders: Vec<(String, u64)>,
    signed: String,
    revokes: Vec<String>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct PresentationVector {
    ticket: String,
    subject_seed: String,
    challenge: String,
    audience: String,
    message: String,
    signature: String,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct FleetVector {
    name: String,
    serial: u64,
    document: String,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct ScoreVector {
    group: String,
    server: String,
    score: String,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct RouteVector {
    fleet: String,
    group: String,
    latencies: Vec<(String, u32)>,
    order: Vec<String>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Refusal {
    name: String,
    kind: String,
    bytes: String,
    now: u64,
    error: String,
}

fn hex(b: &[u8]) -> String {
    HEXLOWER.encode(b)
}

fn unhex(s: &str) -> Vec<u8> {
    HEXLOWER.decode(s.as_bytes()).expect("hex")
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn device(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn tickets() -> Vec<(&'static str, Ticket)> {
    let solo = Ticket {
        version: TICKET_VERSION,
        id: [1; 16],
        holder: [2; 16],
        subject: Subject::Member(device(3).verifying_key().to_bytes()),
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
    };
    let node = Ticket {
        id: [9; 16],
        holder: [2; 16],
        subject: Subject::Node(device(4).verifying_key().to_bytes()),
        plan: "team_5-x".into(),
        grants: vec![Grant {
            service: service::RELAY,
            limits: vec![],
        }],
        issued_at: NOW - DAY,
        not_before: NOW,
        expires_at: NOW + 31 * DAY,
        ..solo.clone()
    };
    let largest = Ticket {
        id: [0xff; 16],
        plan: "p".repeat(baton_ticket::MAX_PLAN),
        grants: (0..baton_ticket::MAX_GRANTS as u16)
            .map(|s| Grant {
                service: s,
                limits: (0..baton_ticket::MAX_LIMITS as u16)
                    .map(|c| Limit {
                        code: c,
                        value: u64::MAX,
                    })
                    .collect(),
            })
            .collect(),
        ..solo.clone()
    };
    vec![("solo", solo), ("node", node), ("largest", largest)]
}

fn snapshots() -> Vec<(&'static str, Revocations)> {
    vec![
        (
            "by-id",
            Revocations {
                version: REVOCATIONS_VERSION,
                number: 1,
                issued_at: NOW,
                tickets: vec![[1; 16], [5; 16]],
                holders: vec![],
            },
        ),
        (
            "by-holder",
            Revocations {
                version: REVOCATIONS_VERSION,
                number: 7,
                issued_at: NOW + 1,
                tickets: vec![],
                holders: vec![([2; 16], NOW), ([3; 16], u64::MAX)],
            },
        ),
    ]
}

fn server(id: &str, healthy: bool) -> Server {
    Server {
        id: id.into(),
        host: format!("{id}.relay.example.net"),
        healthy,
    }
}

fn fleets() -> Vec<(&'static str, Fleet)> {
    vec![
        (
            "launch",
            Fleet {
                version: baton_fleet::FLEET_VERSION,
                serial: 1,
                issued_at: NOW,
                regions: vec![
                    Region {
                        id: "eu".into(),
                        servers: ["eu1", "eu2", "eu3", "eu4", "eu5"]
                            .map(|s| server(s, true))
                            .to_vec(),
                    },
                    Region {
                        id: "us".into(),
                        servers: ["us1", "us2", "us3"].map(|s| server(s, true)).to_vec(),
                    },
                ],
            },
        ),
        (
            "degraded",
            Fleet {
                version: baton_fleet::FLEET_VERSION,
                serial: 2,
                issued_at: NOW + DAY,
                regions: vec![
                    Region {
                        id: "eu".into(),
                        servers: vec![
                            server("eu1", true),
                            server("eu2", false),
                            server("eu3", true),
                            server("eu4", false),
                            server("eu5", true),
                        ],
                    },
                    Region {
                        id: "us".into(),
                        servers: ["us1", "us2", "us3"].map(|s| server(s, false)).to_vec(),
                    },
                ],
            },
        ),
    ]
}

const GROUPS: [&[u8]; 4] = [b"", b"g", b"group-1", &[0xab; 32]];

fn routes_spec() -> Vec<(&'static str, Vec<(&'static str, u32)>)> {
    vec![
        ("launch", vec![]),
        ("launch", vec![("us", 20), ("eu", 90)]),
        ("launch", vec![("eu", 12), ("eu", 10), ("nowhere", 1)]),
        ("degraded", vec![("us", 1), ("eu", 50)]),
    ]
}

fn build() -> Vectors {
    let d = rowboat_edge::domain();
    let key = signer();
    let mut out = Vectors {
        note: "Shared test vectors of Peleda's edge formats (baton-ticket, baton-fleet under the domain peleda-edge). Keys are test seeds; hex is lowercase; scores are decimal u64.".into(),
        domain: rowboat_edge::DOMAIN.into(),
        signer_seed: hex(&[7; 32]),
        signer_public: hex(&key.verifying_key().to_bytes()),
        tickets: vec![],
        revocations: vec![],
        presentations: vec![],
        fleets: vec![],
        scores: vec![],
        routes: vec![],
        refusals: vec![],
    };
    for (name, t) in tickets() {
        let body = baton_ticket::encode_ticket_body(&t).unwrap();
        let signed = baton_ticket::sign_ticket(&d, &key, &t).unwrap();
        let (kind, subject) = match t.subject {
            Subject::Member(k) => ("member", k),
            Subject::Node(k) => ("node", k),
        };
        out.tickets.push(TicketVector {
            name: name.into(),
            id: hex(&t.id),
            holder: hex(&t.holder),
            subject_kind: kind.into(),
            subject: hex(&subject),
            plan: t.plan.clone(),
            grants: t
                .grants
                .iter()
                .map(|g| {
                    (
                        g.service,
                        g.limits
                            .iter()
                            .map(|l| (l.code, l.value.to_string()))
                            .collect(),
                    )
                })
                .collect(),
            issued_at: t.issued_at,
            not_before: t.not_before,
            expires_at: t.expires_at,
            body: hex(&body),
            digest: hex(&baton_ticket::ticket_digest(&d, &signed)),
            signed: hex(&signed),
        });
    }
    for (name, s) in snapshots() {
        let signed = baton_ticket::sign_revocations(&d, &key, &s).unwrap();
        out.revocations.push(RevocationsVector {
            name: name.into(),
            number: s.number,
            issued_at: s.issued_at,
            tickets: s.tickets.iter().map(|t| hex(t)).collect(),
            holders: s.holders.iter().map(|(h, b)| (hex(h), *b)).collect(),
            signed: hex(&signed),
            revokes: tickets()
                .into_iter()
                .filter(|(_, t)| s.revokes(t))
                .map(|(n, _)| n.to_string())
                .collect(),
        });
    }
    for (ticket, seed) in [("solo", 3u8), ("node", 4u8)] {
        let t = tickets().into_iter().find(|(n, _)| *n == ticket).unwrap().1;
        let signed = baton_ticket::sign_ticket(&d, &key, &t).unwrap();
        let challenge = [0x5a; 32];
        let audience = "eu1.relay.example.net";
        let message =
            baton_ticket::presentation_message(&d, &signed, &challenge, audience).unwrap();
        out.presentations.push(PresentationVector {
            ticket: ticket.into(),
            subject_seed: hex(&[seed; 32]),
            challenge: hex(&challenge),
            audience: audience.into(),
            signature: hex(&device(seed).sign(&message).to_bytes()),
            message: hex(&message),
        });
    }
    for (name, f) in fleets() {
        let doc = baton_fleet::sign_fleet(&d, &key, &f).unwrap();
        out.fleets.push(FleetVector {
            name: name.into(),
            serial: f.serial,
            document: String::from_utf8(doc).unwrap(),
        });
    }
    for g in GROUPS {
        for s in ["eu1", "eu2", "us3"] {
            out.scores.push(ScoreVector {
                group: hex(g),
                server: s.into(),
                score: baton_fleet::score(&d, g, s).to_string(),
            });
        }
    }
    for (fleet, latencies) in routes_spec() {
        let f = fleets().into_iter().find(|(n, _)| *n == fleet).unwrap().1;
        for g in GROUPS {
            out.routes.push(RouteVector {
                fleet: fleet.into(),
                group: hex(g),
                latencies: latencies.iter().map(|(r, m)| (r.to_string(), *m)).collect(),
                order: baton_fleet::route(&d, &f, g, &latencies)
                    .into_iter()
                    .map(|(_, s)| s.id.clone())
                    .collect(),
            });
        }
    }
    out.refusals = refusals();
    out
}

fn refusals() -> Vec<Refusal> {
    let d = rowboat_edge::domain();
    let key = signer();
    let solo = tickets().remove(0).1;
    let good = baton_ticket::sign_ticket(&d, &key, &solo).unwrap();
    let body = baton_ticket::encode_ticket_body(&solo).unwrap();
    let sign_as = |context: &[u8], body: Vec<u8>| {
        let sig = key.sign(&signed_message(context, &body));
        envelope(body, sig.to_bytes())
    };
    let mut flipped = good.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let mut trailing = good.clone();
    trailing.push(0);
    let forged = baton_ticket::sign_ticket(&d, &device(0x42), &solo).unwrap();
    let mut v2 = body.clone();
    v2[0] = 2;
    let snapshot = baton_ticket::sign_revocations(&d, &key, &snapshots()[0].1).unwrap();
    let fleet_doc = baton_fleet::sign_fleet(&d, &key, &fleets()[0].1).unwrap();
    let fleet_text = String::from_utf8(fleet_doc).unwrap();
    let r = |name: &str, kind: &str, bytes: Vec<u8>, now: u64, error: String| Refusal {
        name: name.into(),
        kind: kind.into(),
        bytes: hex(&bytes),
        now,
        error,
    };
    vec![
        r(
            "expired",
            "ticket",
            good.clone(),
            solo.expires_at,
            TicketError::Expired.to_string(),
        ),
        r(
            "not-yet-valid",
            "ticket",
            good.clone(),
            NOW - baton_ticket::DEFAULT_SKEW_MS - 1,
            TicketError::NotYetValid.to_string(),
        ),
        r(
            "bit-flip",
            "ticket",
            flipped,
            NOW,
            TicketError::BadSignature.to_string(),
        ),
        r(
            "trailing-byte",
            "ticket",
            trailing,
            NOW,
            TicketError::Malformed.to_string(),
        ),
        r(
            "forged",
            "ticket",
            forged,
            NOW,
            TicketError::BadSignature.to_string(),
        ),
        r(
            "revocations-context",
            "ticket",
            sign_as(&d.revocations_context(), body.clone()),
            NOW,
            TicketError::BadSignature.to_string(),
        ),
        r(
            "fleet-context",
            "ticket",
            sign_as(&baton_fleet::fleet_context(&d), body.clone()),
            NOW,
            TicketError::BadSignature.to_string(),
        ),
        r(
            "unknown-version",
            "ticket",
            sign_as(&d.ticket_context(), v2),
            NOW,
            TicketError::UnknownVersion(2).to_string(),
        ),
        r(
            "snapshot-as-ticket",
            "ticket",
            snapshot.clone(),
            NOW,
            TicketError::BadSignature.to_string(),
        ),
        r(
            "ticket-as-snapshot",
            "revocations",
            good,
            NOW,
            TicketError::BadSignature.to_string(),
        ),
        r(
            "fleet-unknown-field",
            "fleet",
            fleet_text.replacen('{', "{\"extra\":1,", 1).into_bytes(),
            NOW,
            FleetError::Malformed.to_string(),
        ),
        r(
            "fleet-version-2",
            "fleet",
            fleet_text
                .replacen("\"version\":1", "\"version\":2", 1)
                .into_bytes(),
            NOW,
            FleetError::UnknownVersion(2).to_string(),
        ),
    ]
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/edge.json")
}

fn stored() -> Vectors {
    serde_json::from_slice(&std::fs::read(path()).expect("the vectors file")).expect("vectors")
}

#[test]
#[ignore = "rewrites tests/vectors/edge.json"]
fn write_vectors() {
    let mut text = serde_json::to_string_pretty(&build()).unwrap();
    text.push('\n');
    std::fs::write(path(), text).unwrap();
}

#[test]
fn the_code_reproduces_every_vector() {
    assert_eq!(
        build(),
        stored(),
        "run the ignored write_vectors only for a deliberate change"
    );
}

#[test]
fn every_stored_vector_verifies_from_its_bytes_alone() {
    let v = stored();
    let d = baton_ticket::Domain::new(&v.domain).unwrap();
    let signer: [u8; 32] = unhex(&v.signer_public).try_into().unwrap();
    for t in &v.tickets {
        let signed = unhex(&t.signed);
        let ticket = baton_ticket::verify_ticket(&d, &signed, &signer, t.not_before).unwrap();
        assert_eq!(hex(&ticket.id), t.id);
        assert_eq!(hex(ticket.subject.key()), t.subject);
        assert_eq!(
            baton_ticket::encode_ticket_body(&ticket).unwrap(),
            unhex(&t.body)
        );
        assert_eq!(hex(&baton_ticket::ticket_digest(&d, &signed)), t.digest);
    }
    for r in &v.revocations {
        let mut verifier = Verifier::new(&d, &signer).unwrap();
        verifier.install_revocations(&unhex(&r.signed)).unwrap();
        assert_eq!(verifier.revocations_number(), r.number);
        for t in &v.tickets {
            let kind = match t.subject_kind.as_str() {
                "member" => Subject::Member(unhex(&t.subject).try_into().unwrap()),
                _ => Subject::Node(unhex(&t.subject).try_into().unwrap()),
            };
            let admitted = verifier.check(&unhex(&t.signed), &kind, service::RELAY, t.not_before);
            assert_eq!(
                admitted == Err(TicketError::Revoked),
                r.revokes.contains(&t.name),
                "{} against {}",
                t.name,
                r.name
            );
        }
    }
    for p in &v.presentations {
        let t = v.tickets.iter().find(|t| t.name == p.ticket).unwrap();
        let challenge: [u8; 32] = unhex(&p.challenge).try_into().unwrap();
        let signature: [u8; 64] = unhex(&p.signature).try_into().unwrap();
        let verifier = Verifier::new(&d, &signer).unwrap();
        verifier
            .check_presented(
                &unhex(&t.signed),
                &challenge,
                &p.audience,
                &signature,
                service::RELAY,
                t.not_before,
            )
            .unwrap();
        assert_eq!(
            baton_ticket::presentation_message(&d, &unhex(&t.signed), &challenge, &p.audience)
                .unwrap(),
            unhex(&p.message)
        );
    }
    for f in &v.fleets {
        let fleet = baton_fleet::verify_fleet(&d, f.document.as_bytes(), &signer).unwrap();
        assert_eq!(fleet.serial, f.serial);
    }
    for s in &v.scores {
        assert_eq!(
            baton_fleet::score(&d, &unhex(&s.group), &s.server).to_string(),
            s.score
        );
    }
    for r in &v.routes {
        let doc = &v
            .fleets
            .iter()
            .find(|f| f.name == r.fleet)
            .unwrap()
            .document;
        let fleet = baton_fleet::verify_fleet(&d, doc.as_bytes(), &signer).unwrap();
        let lat: Vec<(&str, u32)> = r.latencies.iter().map(|(a, b)| (a.as_str(), *b)).collect();
        let order: Vec<String> = baton_fleet::route(&d, &fleet, &unhex(&r.group), &lat)
            .into_iter()
            .map(|(_, s)| s.id.clone())
            .collect();
        assert_eq!(order, r.order);
    }
    for r in &v.refusals {
        let bytes = unhex(&r.bytes);
        let error = match r.kind.as_str() {
            "ticket" => baton_ticket::verify_ticket(&d, &bytes, &signer, r.now)
                .unwrap_err()
                .to_string(),
            "revocations" => baton_ticket::verify_revocations(&d, &bytes, &signer)
                .unwrap_err()
                .to_string(),
            _ => baton_fleet::verify_fleet(&d, &bytes, &signer)
                .unwrap_err()
                .to_string(),
        };
        assert_eq!(error, r.error, "{}", r.name);
    }
}

#[test]
fn the_vectors_cover_every_kind() {
    let v = stored();
    assert!(v.tickets.len() >= 3 && v.revocations.len() >= 2 && v.presentations.len() >= 2);
    assert!(v.fleets.len() >= 2 && v.scores.len() >= 12 && v.routes.len() >= 16);
    assert!(v.refusals.len() >= 12);
    assert!(
        v.routes.iter().any(|r| r.order.len() == 3),
        "a degraded fleet route"
    );
}
