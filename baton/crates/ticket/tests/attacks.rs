//! Attacks on edge tickets and revocation snapshots, written down: forged, expired, replayed,
//! wrong-context, rolled-back and conflicting snapshots, tickets for another key, malleated and
//! padded signatures, weak keys, oversized input.

use baton_ticket::envelope::{envelope, signed_message};
use baton_ticket::*;
use ed25519_dalek::{Signer, SigningKey};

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

fn device() -> SigningKey {
    SigningKey::from_bytes(&[3; 32])
}

fn ticket() -> Ticket {
    Ticket {
        version: TICKET_VERSION,
        id: [1; 16],
        holder: [2; 16],
        subject: Subject::Member(pk(&device())),
        plan: "solo".into(),
        grants: vec![Grant {
            service: service::RELAY,
            limits: vec![Limit {
                code: limit::RATE_BYTES_PER_SEC,
                value: 1_000_000,
            }],
        }],
        issued_at: NOW,
        not_before: NOW,
        expires_at: NOW + 7 * DAY,
    }
}

fn sign_as(k: &SigningKey, context: &[u8], body: Vec<u8>) -> Vec<u8> {
    let sig = k.sign(&signed_message(context, &body));
    envelope(body, sig.to_bytes())
}

fn signed_ticket(k: &SigningKey, t: &Ticket) -> Vec<u8> {
    sign_as(k, &d().ticket_context(), encode_ticket_body(t).unwrap())
}

fn signed_snapshot(k: &SigningKey, number: u64, tickets: Vec<[u8; 16]>) -> Vec<u8> {
    let s = Revocations {
        version: REVOCATIONS_VERSION,
        number,
        issued_at: NOW,
        tickets,
        holders: vec![],
    };
    sign_as(
        k,
        &d().revocations_context(),
        encode_revocations_body(&s).unwrap(),
    )
}

fn verifier() -> Verifier {
    Verifier::new(&d(), &pk(&signer())).unwrap()
}

#[test]
fn a_ticket_forged_with_another_key_is_refused() {
    let forger = SigningKey::from_bytes(&[0x42; 32]);
    let t = ticket();
    let forged = signed_ticket(&forger, &t);
    assert_eq!(
        verify_ticket(&d(), &forged, &pk(&signer()), NOW),
        Err(TicketError::BadSignature)
    );
    assert_eq!(
        verifier().check(&forged, &t.subject, service::RELAY, NOW),
        Err(TicketError::BadSignature)
    );
}

#[test]
fn an_edited_ticket_is_refused() {
    let t = ticket();
    let bytes = signed_ticket(&signer(), &t);
    let mut raised = t.clone();
    raised.grants[0].limits[0].value = u64::MAX;
    let body = encode_ticket_body(&raised).unwrap();
    let original_sig: [u8; 64] = bytes[bytes.len() - 64..].try_into().unwrap();
    let spliced = envelope(body, original_sig);
    assert_eq!(
        verify_ticket(&d(), &spliced, &pk(&signer()), NOW),
        Err(TicketError::BadSignature)
    );
}

#[test]
fn an_expired_ticket_is_refused_and_a_future_one_too() {
    let t = ticket();
    let bytes = signed_ticket(&signer(), &t);
    let v = verifier();
    assert_eq!(
        v.check(&bytes, &t.subject, service::RELAY, t.expires_at),
        Err(TicketError::Expired)
    );
    assert_eq!(
        v.check(&bytes, &t.subject, service::RELAY, t.expires_at + 365 * DAY),
        Err(TicketError::Expired)
    );
    assert_eq!(
        v.check(
            &bytes,
            &t.subject,
            service::RELAY,
            NOW - DEFAULT_SKEW_MS - 1
        ),
        Err(TicketError::NotYetValid)
    );
}

#[test]
fn a_ticket_for_another_key_is_refused() {
    let t = ticket();
    let bytes = signed_ticket(&signer(), &t);
    let thief = SigningKey::from_bytes(&[0x66; 32]);
    let v = verifier();
    assert_eq!(
        v.check(&bytes, &Subject::Member(pk(&thief)), service::RELAY, NOW),
        Err(TicketError::WrongSubject)
    );
    assert_eq!(
        v.check(&bytes, &Subject::Node(pk(&device())), service::RELAY, NOW),
        Err(TicketError::WrongSubject),
        "a member ticket never admits the same bytes as a node key"
    );
    assert_eq!(
        verify_ticket_for(
            &d(),
            &bytes,
            &pk(&signer()),
            &Subject::Member(pk(&thief)),
            NOW
        ),
        Err(TicketError::WrongSubject)
    );
    let challenge = [9; 32];
    let msg = presentation_message(&d(), &bytes, &challenge, "eu1.relay.example.net").unwrap();
    let thief_sig = thief.sign(&msg).to_bytes();
    assert_eq!(
        v.check_presented(
            &bytes,
            &challenge,
            "eu1.relay.example.net",
            &thief_sig,
            service::RELAY,
            NOW
        ),
        Err(TicketError::BadSignature),
        "a stolen ticket presented by another key"
    );
}

#[test]
fn a_replayed_presentation_is_refused() {
    let t = ticket();
    let bytes = signed_ticket(&signer(), &t);
    let v = verifier();
    let challenge = [9; 32];
    let msg = presentation_message(&d(), &bytes, &challenge, "eu1.relay.example.net").unwrap();
    let sig = device().sign(&msg).to_bytes();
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
    assert_eq!(
        v.check_presented(
            &bytes,
            &[10; 32],
            "eu1.relay.example.net",
            &sig,
            service::RELAY,
            NOW
        ),
        Err(TicketError::BadSignature),
        "the same signature against a fresh challenge"
    );
    assert_eq!(
        v.check_presented(
            &bytes,
            &challenge,
            "us1.relay.example.net",
            &sig,
            service::RELAY,
            NOW
        ),
        Err(TicketError::BadSignature),
        "the same signature at another edge"
    );
    let other = signed_ticket(&signer(), &Ticket { id: [8; 16], ..t });
    assert_eq!(
        v.check_presented(
            &other,
            &challenge,
            "eu1.relay.example.net",
            &sig,
            service::RELAY,
            NOW
        ),
        Err(TicketError::BadSignature),
        "the signature moved to another ticket of the same key"
    );
}

#[test]
fn bytes_signed_for_another_context_are_refused() {
    let t = ticket();
    let body = encode_ticket_body(&t).unwrap();
    for context in [
        d().revocations_context(),
        d().present_context(),
        d().context("fleet"),
        Domain::new("other-edge").unwrap().ticket_context(),
        b"example-attest/v1\0".to_vec(),
        Vec::new(),
    ] {
        let wrong = sign_as(&signer(), &context, body.clone());
        assert_eq!(
            verify_ticket(&d(), &wrong, &pk(&signer()), NOW),
            Err(TicketError::BadSignature),
            "{context:?}"
        );
    }
    let snapshot = signed_snapshot(&signer(), 5, vec![]);
    assert!(verify_ticket(&d(), &snapshot, &pk(&signer()), NOW).is_err());
    let ticket_bytes = signed_ticket(&signer(), &t);
    assert!(verify_revocations(&d(), &ticket_bytes, &pk(&signer())).is_err());
    let body = encode_revocations_body(&Revocations {
        version: REVOCATIONS_VERSION,
        number: 5,
        issued_at: NOW,
        tickets: vec![],
        holders: vec![],
    })
    .unwrap();
    let as_ticket = sign_as(&signer(), &d().ticket_context(), body);
    assert!(verify_revocations(&d(), &as_ticket, &pk(&signer())).is_err());
}

#[test]
fn a_rolled_back_snapshot_is_refused_and_changes_nothing() {
    let t = ticket();
    let bytes = signed_ticket(&signer(), &t);
    let mut v = verifier();
    let old = signed_snapshot(&signer(), 4, vec![]);
    let revoking = signed_snapshot(&signer(), 5, vec![t.id]);
    v.install_revocations(&old).unwrap();
    v.install_revocations(&revoking).unwrap();
    assert_eq!(
        v.check(&bytes, &t.subject, service::RELAY, NOW),
        Err(TicketError::Revoked)
    );
    assert_eq!(v.install_revocations(&old), Err(TicketError::Rollback));
    assert_eq!(v.revocations_number(), 5);
    assert_eq!(
        v.check(&bytes, &t.subject, service::RELAY, NOW),
        Err(TicketError::Revoked),
        "the replayed old snapshot did not revive the ticket"
    );
}

#[test]
fn a_restarted_edge_with_a_floor_refuses_an_older_snapshot() {
    let mut v = Verifier::with_floor(&d(), &pk(&signer()), 5).unwrap();
    assert_eq!(
        v.install_revocations(&signed_snapshot(&signer(), 4, vec![])),
        Err(TicketError::Rollback)
    );
    assert_eq!(v.revocations_number(), 0);
    assert_eq!(
        v.install_revocations(&signed_snapshot(&signer(), 5, vec![])),
        Ok(Installed::New(5)),
        "the persisted snapshot itself is installed again"
    );
}

#[test]
fn a_different_snapshot_under_the_same_number_is_refused() {
    let t = ticket();
    let mut v = verifier();
    v.install_revocations(&signed_snapshot(&signer(), 5, vec![t.id]))
        .unwrap();
    assert_eq!(
        v.install_revocations(&signed_snapshot(&signer(), 5, vec![])),
        Err(TicketError::Conflict)
    );
    let bytes = signed_ticket(&signer(), &t);
    assert_eq!(
        v.check(&bytes, &t.subject, service::RELAY, NOW),
        Err(TicketError::Revoked)
    );
}

#[test]
fn a_forged_snapshot_is_refused() {
    let forger = SigningKey::from_bytes(&[0x42; 32]);
    let mut v = verifier();
    assert_eq!(
        v.install_revocations(&signed_snapshot(&forger, u64::MAX, vec![])),
        Err(TicketError::BadSignature)
    );
    assert_eq!(v.revocations_number(), 0);
    assert!(
        v.install_revocations(&signed_snapshot(&signer(), 1, vec![]))
            .is_ok()
    );
}

#[test]
fn a_malleated_signature_is_refused() {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let body = encode_ticket_body(&ticket()).unwrap();
    let mut sig = signer()
        .sign(&signed_message(&d().ticket_context(), &body))
        .to_bytes();
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(sig[32 + i]) + u16::from(L[i]) + carry;
        sig[32 + i] = v as u8;
        carry = v >> 8;
    }
    let malleated = envelope(body, sig);
    assert!(verify_ticket(&d(), &malleated, &pk(&signer()), NOW).is_err());
}

#[test]
fn weak_and_invalid_keys_are_refused() {
    let identity = {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    };
    assert_eq!(
        Verifier::new(&d(), &identity).err(),
        Some(TicketError::BadKey)
    );
    assert_eq!(
        Verifier::new(&d(), &[0; 32]).err(),
        Some(TicketError::BadKey)
    );
    let bytes = signed_ticket(&signer(), &ticket());
    assert_eq!(
        verify_ticket(&d(), &bytes, &identity, NOW),
        Err(TicketError::BadKey)
    );
    assert_eq!(
        verify_presentation(&d(), &identity, &bytes, &[0; 32], "e.example.net", &[0; 64]),
        Err(TicketError::BadKey)
    );
}

#[test]
fn trailing_oversized_and_unknown_versions_are_refused() {
    let t = ticket();
    let mut bytes = signed_ticket(&signer(), &t);
    bytes.push(0);
    assert_eq!(
        verify_ticket(&d(), &bytes, &pk(&signer()), NOW),
        Err(TicketError::Malformed)
    );

    let mut body = encode_ticket_body(&t).unwrap();
    body.push(0);
    let padded = sign_as(&signer(), &d().ticket_context(), body);
    assert_eq!(
        verify_ticket(&d(), &padded, &pk(&signer()), NOW),
        Err(TicketError::Malformed)
    );

    let huge = vec![0u8; MAX_TICKET + 1];
    assert_eq!(
        verify_ticket(&d(), &huge, &pk(&signer()), NOW),
        Err(TicketError::TooLarge)
    );
    let huge = vec![0u8; MAX_REVOCATIONS + 1];
    assert_eq!(
        verify_revocations(&d(), &huge, &pk(&signer())),
        Err(TicketError::TooLarge)
    );

    let mut body = encode_ticket_body(&t).unwrap();
    body[0] = 2;
    let future = sign_as(&signer(), &d().ticket_context(), body);
    assert_eq!(
        verify_ticket(&d(), &future, &pk(&signer()), NOW),
        Err(TicketError::UnknownVersion(2))
    );

    let mut long = t.clone();
    long.expires_at = long.not_before + MAX_TICKET_TTL_MS + 1;
    let raw = postcard::to_stdvec(&long).unwrap();
    let signed = sign_as(&signer(), &d().ticket_context(), raw);
    assert_eq!(
        verify_ticket(&d(), &signed, &pk(&signer()), NOW),
        Err(TicketError::BadWindow),
        "a signer bug issuing a long ticket is still refused at the edge"
    );
}
