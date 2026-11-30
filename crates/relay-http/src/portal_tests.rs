//! `HttpTickets` against the loopback portal of [`crate::testing`]: registration, renewal,
//! polling, and a portal that misbehaves (replays, lapses, other subjects, forged and malformed
//! answers).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use baton_ticket::{Domain, Subject, TicketError};
use rowboat_relay::{TicketSource, TicketSourceError, accept, accept_sync, renew_at};
use zeroize::Zeroizing;

use crate::testing::{ACCOUNT, MockPortal, Mode, session};
use crate::{HttpTickets, PortalConfig, PortalSession, wire};

const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;

struct World {
    mock: Arc<MockPortal>,
    clock: Arc<AtomicU64>,
    slept: Arc<Mutex<Vec<Duration>>>,
    endpoint: String,
    group: [u8; 32],
}

async fn world() -> World {
    let clock = Arc::new(AtomicU64::new(T0));
    let c = clock.clone();
    let mock = MockPortal::spawn(Arc::new(move || c.load(Ordering::SeqCst))).await;
    let endpoint = mock.endpoint();
    World {
        mock,
        clock,
        slept: Arc::default(),
        endpoint,
        group: [0x42; 32],
    }
}

impl World {
    fn source_with(&self, secret: u8, edit: impl FnOnce(&mut PortalConfig)) -> HttpTickets {
        let mut config = PortalConfig::new(self.endpoint.clone(), self.mock.signer());
        config.label = Some("Harbour laptop".into());
        edit(&mut config);
        let clock = self.clock.clone();
        let sleep_clock = self.clock.clone();
        let slept = self.slept.clone();
        HttpTickets::new(
            config,
            Zeroizing::new([secret; 32]),
            self.group,
            Arc::new(move || clock.load(Ordering::SeqCst)),
        )
        .unwrap()
        .with_sleep(Arc::new(move |d| {
            sleep_clock.fetch_add(d.as_millis() as u64, Ordering::SeqCst);
            slept.lock().unwrap().push(d);
            Box::pin(async {})
        }))
    }

    fn source(&self, secret: u8) -> HttpTickets {
        self.source_with(secret, |_| {})
    }

    fn registered(&self, secret: u8) -> HttpTickets {
        let s = self.source(secret);
        self.mock.register(s.key(), self.group);
        s
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn advance(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    fn posts(&self) -> u32 {
        self.mock.posts.load(Ordering::SeqCst)
    }

    fn domain(&self) -> Domain {
        rowboat_edge::domain()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conformance() {
    let w = world().await;
    let s = w.registered(1);
    let setup = rowboat_relay::testing::Setup {
        domain: w.domain(),
        signer: w.mock.signer(),
        entitled: s.key(),
        stranger: [0x99; 32],
        now: w.now() + 10_000,
    };
    let s: Arc<dyn TicketSource> = Arc::new(s);
    rowboat_relay::testing::ticket_source(&s, &setup).await;
    assert_eq!(w.posts(), 1, "concurrent callers share one renewal");
}

#[tokio::test]
async fn a_new_device_registers_with_the_session_and_renews_relay_and_sync_in_one_request() {
    let w = world().await;
    let s = w.source(2);
    s.set_session(Some(session()));
    let relay = s.ticket(&s.key()).await.unwrap();
    let t = accept(&w.domain(), &w.mock.signer(), &s.key(), &relay, w.now()).unwrap();
    assert_eq!(t.subject, Subject::Node(s.key()));
    let sync = s.sync_ticket(&s.key()).await.unwrap();
    accept_sync(&w.domain(), &w.mock.signer(), &s.key(), &sync, w.now()).unwrap();
    assert_eq!(w.posts(), 2, "an unknown key, then one renewal for both");
    let regs = w.mock.registrations.lock().unwrap().clone();
    assert_eq!(regs.len(), 1);
    assert_eq!(regs[0]["kind"], "node");
    assert_eq!(regs[0]["account"], ACCOUNT);
    assert_eq!(regs[0]["label"], "Harbour laptop");
    assert_eq!(regs[0]["group"], wire::group_text(&w.group));
}

#[tokio::test]
async fn an_unregistered_key_without_a_session_has_no_entitlement_until_the_app_registers_it() {
    let w = world().await;
    let s = w.source(3);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::NoEntitlement)
    );
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::NoEntitlement)
    );
    assert_eq!(w.posts(), 1, "not asked again within the hour");
    let wrong = PortalSession {
        cookie: "__Host-session=expired".into(),
        account: ACCOUNT.into(),
    };
    assert_eq!(
        s.register(&wrong).await,
        Err(TicketSourceError::NoEntitlement)
    );
    s.register(&session()).await.unwrap();
    assert!(s.ticket(&s.key()).await.is_ok());
}

#[tokio::test]
async fn a_key_registered_under_another_group_registers_again_with_the_session() {
    let w = world().await;
    let s = w.source(4);
    w.mock.register(s.key(), [0x13; 32]);
    s.set_session(Some(session()));
    assert!(s.ticket(&s.key()).await.is_ok());
    assert_eq!(w.mock.devices.lock().unwrap().get(&s.key()), Some(&w.group));
}

#[tokio::test]
async fn a_replayed_answer_is_retried_with_new_nonces_and_no_nonce_is_ever_sent_twice() {
    let w = world().await;
    let s = w.registered(5);
    w.mock.replay_next.store(2, Ordering::SeqCst);
    assert!(s.ticket(&s.key()).await.is_ok());
    assert_eq!(w.posts(), 3);
    w.advance(6 * DAY);
    assert!(s.ticket(&s.key()).await.is_ok());
    let sent = w.mock.sent_nonces.lock().unwrap().clone();
    let unique: BTreeSet<&String> = sent.iter().collect();
    assert_eq!(unique.len(), sent.len(), "every request has its own nonce");
}

#[tokio::test]
async fn a_pending_renewal_is_polled_as_retry_after_asks_and_resumed_after_the_budget() {
    let w = world().await;
    let s = w.registered(6);
    w.mock.pending_polls.store(3, Ordering::SeqCst);
    assert!(s.ticket(&s.key()).await.is_ok());
    assert_eq!(
        w.slept.lock().unwrap().clone(),
        vec![Duration::from_secs(5); 3]
    );
    let w = world().await;
    let s = w.source_with(7, |c| c.poll_budget = Duration::from_secs(12));
    w.mock.register(s.key(), w.group);
    w.mock.pending_polls.store(3, Ordering::SeqCst);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::Unavailable)
    );
    w.advance(10 * 60 * 1000 - 60_000);
    assert!(s.ticket(&s.key()).await.is_ok());
    assert_eq!(w.posts(), 1, "the same renewal was followed, not a new one");
}

#[tokio::test]
async fn a_renewal_control_never_decides_is_given_up_and_asked_again() {
    let w = world().await;
    let s = w.registered(8);
    w.mock.pending_polls.store(1000, Ordering::SeqCst);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::Unavailable)
    );
    w.advance(DAY);
    w.mock.pending_polls.store(0, Ordering::SeqCst);
    assert!(s.ticket(&s.key()).await.is_ok());
    assert_eq!(w.posts(), 2, "a new renewal after the old one was given up");
}

#[tokio::test]
async fn a_lapsed_entitlement_answers_no_entitlement_and_drops_the_held_ticket() {
    let w = world().await;
    let s = w.registered(9);
    *w.mock.entitled.lock().unwrap() = false;
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::NoEntitlement)
    );
    assert_eq!(
        s.sync_ticket(&s.key()).await,
        Err(TicketSourceError::NoEntitlement)
    );
    assert_eq!(w.posts(), 1);
    *w.mock.entitled.lock().unwrap() = true;
    w.advance(crate::DENY_MS);
    let held = s.ticket(&s.key()).await.unwrap();
    let t = accept(&w.domain(), &w.mock.signer(), &s.key(), &held, w.now()).unwrap();
    w.clock.store(renew_at(&t), Ordering::SeqCst);
    w.mock.set_mode(Mode::Lapsed);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::NoEntitlement)
    );
    assert_eq!(
        s.sync_ticket(&s.key()).await,
        Err(TicketSourceError::NoEntitlement),
        "the lapse covers every service"
    );
}

#[tokio::test]
async fn a_plan_without_sync_gives_relay_tickets_and_no_sync_entitlement() {
    let w = world().await;
    let s = w.registered(10);
    *w.mock.plan.lock().unwrap() = vec!["relay"];
    assert!(s.ticket(&s.key()).await.is_ok());
    assert_eq!(
        s.sync_ticket(&s.key()).await,
        Err(TicketSourceError::NoEntitlement)
    );
    assert_eq!(w.posts(), 1);
}

#[tokio::test]
async fn tickets_for_another_subject_are_refused_and_never_kept() {
    for (mode, err) in [
        (Mode::WrongSubject, TicketError::WrongSubject),
        (Mode::MemberSubject, TicketError::WrongSubject),
        (Mode::Forged, TicketError::BadSignature),
        (Mode::OtherDomain, TicketError::BadSignature),
        (Mode::Expired, TicketError::Expired),
        (Mode::SwappedServices, TicketError::NoGrant),
    ] {
        let w = world().await;
        let s = w.registered(11);
        w.mock.set_mode(mode);
        assert_eq!(
            s.ticket(&s.key()).await,
            Err(TicketSourceError::Refused(err.clone())),
            "{mode:?}"
        );
        assert_eq!(
            s.sync_ticket(&s.key()).await,
            Err(TicketSourceError::Refused(err)),
            "{mode:?}: held back, no new request"
        );
        assert_eq!(w.posts(), 1, "{mode:?}");
        w.mock.set_mode(Mode::Normal);
        w.advance(rowboat_relay::RETRY_MAX_MS);
        let good = s.ticket(&s.key()).await.unwrap();
        accept(&w.domain(), &w.mock.signer(), &s.key(), &good, w.now()).unwrap();
    }
}

#[tokio::test]
async fn malformed_answers_are_refused_without_a_ticket() {
    for mode in [
        Mode::Garbage,
        Mode::WrongId,
        Mode::UnknownService,
        Mode::DuplicateService,
        Mode::BadBase64,
        Mode::Oversized,
    ] {
        let w = world().await;
        let s = w.registered(12);
        w.mock.set_mode(mode);
        let got = s.ticket(&s.key()).await;
        assert!(
            matches!(got, Err(TicketSourceError::Refused(_))),
            "{mode:?}: {got:?}"
        );
        assert!(s.sync_ticket(&s.key()).await.is_err(), "{mode:?}");
    }
}

#[tokio::test]
async fn failures_retry_with_backoff_and_hold_back_after_giving_up() {
    let w = world().await;
    let s = w.registered(13);
    w.mock.fail_next.store(2, Ordering::SeqCst);
    assert!(s.ticket(&s.key()).await.is_ok());
    assert_eq!(
        w.slept.lock().unwrap()[..2],
        [Duration::from_secs(1), Duration::from_secs(2)]
    );
    let w = world().await;
    let s = w.registered(14);
    w.mock.fail_next.store(100, Ordering::SeqCst);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::Unavailable)
    );
    assert_eq!(w.posts(), crate::ATTEMPTS);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::Unavailable)
    );
    assert_eq!(w.posts(), crate::ATTEMPTS, "held back");
    w.mock.fail_next.store(0, Ordering::SeqCst);
    w.advance(rowboat_relay::RETRY_MIN_MS);
    assert!(s.ticket(&s.key()).await.is_ok());
}

#[tokio::test]
async fn a_throttled_renewal_waits_as_long_as_retry_after_asks() {
    let w = world().await;
    let s = w.registered(15);
    w.mock.throttle_next.store(1, Ordering::SeqCst);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::Unavailable)
    );
    w.advance(90_000);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::Unavailable)
    );
    assert_eq!(w.posts(), 1);
    w.advance(31_000);
    assert!(s.ticket(&s.key()).await.is_ok());
}

#[tokio::test]
async fn tickets_are_kept_until_renewal_is_due_and_renewed_before_they_expire() {
    let w = world().await;
    let s = w.registered(16);
    let first = s.ticket(&s.key()).await.unwrap();
    let t = accept(&w.domain(), &w.mock.signer(), &s.key(), &first, w.now()).unwrap();
    w.clock.store(renew_at(&t) - 1, Ordering::SeqCst);
    assert_eq!(s.ticket(&s.key()).await.unwrap(), first);
    assert_eq!(w.posts(), 1);
    w.clock.store(renew_at(&t), Ordering::SeqCst);
    let second = s.ticket(&s.key()).await.unwrap();
    assert_ne!(second, first);
    assert!(w.now() < t.expires_at);
    let u = accept(&w.domain(), &w.mock.signer(), &s.key(), &second, w.now()).unwrap();
    assert!(u.expires_at > t.expires_at);
}

#[tokio::test]
async fn a_stranger_key_gets_nothing_and_causes_no_request() {
    let w = world().await;
    let s = w.registered(17);
    assert_eq!(
        s.ticket(&[0x55; 32]).await,
        Err(TicketSourceError::NoEntitlement)
    );
    assert_eq!(
        s.sync_ticket(&[0x55; 32]).await,
        Err(TicketSourceError::NoEntitlement)
    );
    assert_eq!(w.posts(), 0);
    assert_eq!(w.mock.fetches.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_clock_off_by_more_than_the_window_is_unavailable_not_denied() {
    let w = world().await;
    let s = w.registered(18);
    let offset = 120_000;
    let skewed = {
        let clock = w.clock.clone();
        HttpTickets::new(
            PortalConfig::new(w.endpoint.clone(), w.mock.signer()),
            Zeroizing::new([18; 32]),
            w.group,
            Arc::new(move || clock.load(Ordering::SeqCst) + offset),
        )
        .unwrap()
        .with_sleep(Arc::new(|_| Box::pin(async {})))
    };
    assert_eq!(skewed.key(), s.key());
    assert_eq!(
        skewed.ticket(&skewed.key()).await,
        Err(TicketSourceError::Unavailable)
    );
}

#[tokio::test]
async fn sync_tickets_can_be_turned_off() {
    let w = world().await;
    let s = w.source_with(19, |c| c.sync = false);
    w.mock.register(s.key(), w.group);
    assert!(s.ticket(&s.key()).await.is_ok());
    assert_eq!(
        s.sync_ticket(&s.key()).await,
        Err(TicketSourceError::NoEntitlement)
    );
    assert_eq!(w.posts(), 1);
}

#[tokio::test]
async fn a_huge_pending_retry_after_never_holds_renewal_back_past_the_backoff_cap() {
    let w = world().await;
    let s = w.source_with(20, |c| c.poll_budget = Duration::from_secs(12));
    w.mock.register(s.key(), w.group);
    w.mock.pending_polls.store(1, Ordering::SeqCst);
    *w.mock.pending_retry.lock().unwrap() = Some(u64::MAX);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::Unavailable)
    );
    assert_eq!(w.posts(), 1);
    *w.mock.pending_retry.lock().unwrap() = None;
    w.mock.pending_polls.store(0, Ordering::SeqCst);
    w.advance(rowboat_relay::RETRY_MAX_MS + 1);
    assert!(s.ticket(&s.key()).await.is_ok());
    assert!(s.sync_ticket(&s.key()).await.is_ok());
}

#[tokio::test]
async fn a_day_long_retry_after_is_capped_at_the_backoff_cap() {
    let w = world().await;
    let s = w.registered(21);
    w.mock.throttle_secs.store(86_400, Ordering::SeqCst);
    w.mock.throttle_next.store(1, Ordering::SeqCst);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::Unavailable)
    );
    w.advance(rowboat_relay::RETRY_MAX_MS + 1);
    assert!(s.ticket(&s.key()).await.is_ok());
    assert_eq!(w.posts(), 2);
}

#[tokio::test]
async fn a_long_retry_after_keeps_the_last_attempts_before_a_held_ticket_expires() {
    let w = world().await;
    let s = w.registered(22);
    let held = s.ticket(&s.key()).await.unwrap();
    let t = accept(&w.domain(), &w.mock.signer(), &s.key(), &held, w.now()).unwrap();
    w.clock
        .store(t.expires_at - 20 * 60 * 1000, Ordering::SeqCst);
    w.mock.throttle_secs.store(86_400, Ordering::SeqCst);
    w.mock.throttle_next.store(1, Ordering::SeqCst);
    assert_eq!(
        s.ticket(&s.key()).await,
        Err(TicketSourceError::Unavailable)
    );
    assert_eq!(w.posts(), 2);
    w.advance(10 * 60 * 1000 + 1);
    assert!(w.now() < t.expires_at);
    let renewed = s.ticket(&s.key()).await.unwrap();
    assert_ne!(renewed, held);
    assert_eq!(w.posts(), 3);
}
