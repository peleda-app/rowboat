use baton_ticket::{Grant, Subject, TICKET_VERSION, sign_ticket};
use ed25519_dalek::SigningKey;
use proptest::prelude::*;

use super::*;

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;

fn domain() -> Domain {
    Domain::new("example-edge").unwrap()
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn ticket(subject: Subject, services: &[u16], window: u64) -> Ticket {
    Ticket {
        version: TICKET_VERSION,
        id: [1; 16],
        holder: [2; 16],
        subject,
        plan: "solo".into(),
        grants: services
            .iter()
            .map(|s| Grant {
                service: *s,
                limits: vec![],
            })
            .collect(),
        issued_at: NOW,
        not_before: NOW,
        expires_at: NOW + window,
    }
}

fn pk() -> [u8; 32] {
    signer().verifying_key().to_bytes()
}

#[test]
fn a_node_ticket_for_this_key_with_the_relay_is_accepted() {
    let t = ticket(Subject::Node([3; 32]), &[service::RELAY], 7 * DAY);
    let bytes = sign_ticket(&domain(), &signer(), &t).unwrap();
    assert_eq!(accept(&domain(), &pk(), &[3; 32], &bytes, NOW).unwrap(), t);
}

#[test]
fn a_member_ticket_for_the_same_key_bytes_is_refused_as_relays_refuse_it() {
    let t = ticket(Subject::Member([3; 32]), &[service::RELAY], 7 * DAY);
    let bytes = sign_ticket(&domain(), &signer(), &t).unwrap();
    assert_eq!(
        accept(&domain(), &pk(), &[3; 32], &bytes, NOW),
        Err(TicketSourceError::Refused(TicketError::WrongSubject))
    );
}

#[test]
fn sync_tickets_need_the_sync_grant_and_relay_tickets_the_relay_grant() {
    let relay = sign_ticket(
        &domain(),
        &signer(),
        &ticket(Subject::Node([3; 32]), &[service::RELAY], 7 * DAY),
    )
    .unwrap();
    let sync = sign_ticket(
        &domain(),
        &signer(),
        &ticket(Subject::Node([3; 32]), &[service::SYNC], 7 * DAY),
    )
    .unwrap();
    assert!(accept_sync(&domain(), &pk(), &[3; 32], &sync, NOW).is_ok());
    assert_eq!(
        accept_sync(&domain(), &pk(), &[3; 32], &relay, NOW),
        Err(TicketSourceError::Refused(TicketError::NoGrant))
    );
    assert_eq!(
        accept(&domain(), &pk(), &[3; 32], &sync, NOW),
        Err(TicketSourceError::Refused(TicketError::NoGrant))
    );
    assert_eq!(
        accept_sync(&domain(), &pk(), &[4; 32], &sync, NOW),
        Err(TicketSourceError::Refused(TicketError::WrongSubject))
    );
    let member = sign_ticket(
        &domain(),
        &signer(),
        &ticket(Subject::Member([3; 32]), &[service::SYNC], 7 * DAY),
    )
    .unwrap();
    assert_eq!(
        accept_sync(&domain(), &pk(), &[3; 32], &member, NOW),
        Err(TicketSourceError::Refused(TicketError::WrongSubject))
    );
}

struct RelayOnly;

#[async_trait]
impl TicketSource for RelayOnly {
    async fn ticket(&self, _: &[u8; 32]) -> Result<Vec<u8>, TicketSourceError> {
        Err(TicketSourceError::Unavailable)
    }
}

#[test]
fn a_source_without_sync_tickets_has_no_sync_entitlement() {
    let got = block_on(RelayOnly.sync_ticket(&[3; 32]));
    assert_eq!(got, Err(TicketSourceError::NoEntitlement));
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut f = std::pin::pin!(f);
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[test]
fn attacks_on_accept() {
    let t = ticket(Subject::Node([3; 32]), &[service::RELAY], 7 * DAY);
    let bytes = sign_ticket(&domain(), &signer(), &t).unwrap();
    assert_eq!(
        accept(&domain(), &pk(), &[4; 32], &bytes, NOW),
        Err(TicketSourceError::Refused(TicketError::WrongSubject)),
        "another device's ticket"
    );
    assert_eq!(
        accept(&domain(), &pk(), &[3; 32], &bytes, t.expires_at),
        Err(TicketSourceError::Refused(TicketError::Expired))
    );
    let forged = sign_ticket(&domain(), &SigningKey::from_bytes(&[9; 32]), &t).unwrap();
    assert_eq!(
        accept(&domain(), &pk(), &[3; 32], &forged, NOW),
        Err(TicketSourceError::Refused(TicketError::BadSignature))
    );
    let other = Domain::new("other-edge").unwrap();
    assert_eq!(
        accept(&other, &pk(), &[3; 32], &bytes, NOW),
        Err(TicketSourceError::Refused(TicketError::BadSignature)),
        "another application's ticket"
    );
    let push_only = ticket(Subject::Node([3; 32]), &[service::PUSH], 7 * DAY);
    let bytes = sign_ticket(&domain(), &signer(), &push_only).unwrap();
    assert_eq!(
        accept(&domain(), &pk(), &[3; 32], &bytes, NOW),
        Err(TicketSourceError::Refused(TicketError::NoGrant))
    );
    assert!(accept(&domain(), &pk(), &[3; 32], &[0; 2000], NOW).is_err());
    assert!(accept(&domain(), &pk(), &[3; 32], b"", NOW).is_err());
}

#[test]
fn renewal_comes_after_three_quarters_and_a_day_before_expiry_at_the_latest() {
    let week = ticket(Subject::Node([3; 32]), &[service::RELAY], 7 * DAY);
    assert_eq!(renew_at(&week), NOW + 5 * DAY + DAY / 4);
    let month = ticket(Subject::Node([3; 32]), &[service::RELAY], 31 * DAY);
    assert_eq!(renew_at(&month), NOW + 23 * DAY + DAY / 4);
    let hour = ticket(Subject::Node([3; 32]), &[service::RELAY], 60 * 60 * 1000);
    assert_eq!(renew_at(&hour), NOW, "a short ticket renews at once");
}

#[test]
fn retries_back_off_and_stay_ahead_of_expiry() {
    assert_eq!(retry_after(0, NOW, None), RETRY_MIN_MS);
    assert_eq!(retry_after(1, NOW, None), 2 * RETRY_MIN_MS);
    assert_eq!(retry_after(30, NOW, None), RETRY_MAX_MS);
    assert_eq!(
        retry_after(30, NOW, Some(NOW + 10 * 60 * 1000)),
        5 * 60 * 1000
    );
    assert_eq!(retry_after(30, NOW, Some(NOW + 1000)), RETRY_MIN_MS / 4);
    assert_eq!(retry_after(2, NOW, Some(NOW - 1)), 4 * RETRY_MIN_MS);
}

#[test]
fn errors_name_only_the_kind() {
    assert_eq!(
        TicketSourceError::NoEntitlement.to_string(),
        "no relay entitlement"
    );
    assert_eq!(
        TicketSourceError::Refused(TicketError::Expired).to_string(),
        "ticket refused: expired"
    );
}

proptest! {
    #[test]
    fn renewal_falls_inside_the_window(start in 0u64..1u64 << 50, window in 1u64..baton_ticket::MAX_TICKET_TTL_MS) {
        let mut t = ticket(Subject::Node([3; 32]), &[service::RELAY], window);
        t.issued_at = start;
        t.not_before = start;
        t.expires_at = start + window;
        let at = renew_at(&t);
        prop_assert!(at >= t.not_before && at < t.expires_at);
        prop_assert!(t.expires_at - at >= (window / 4).min(RENEW_LEAD_MS));
    }

    #[test]
    fn retry_waits_are_bounded(failures in 0u32..100, now in 0u64..1u64 << 50, left in proptest::option::of(0u64..1u64 << 40)) {
        let wait = retry_after(failures, now, left.map(|l| now + l));
        prop_assert!((RETRY_MIN_MS / 4..=RETRY_MAX_MS).contains(&wait));
    }
}
