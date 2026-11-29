use rowboat_api::{MailboxMute, QuietHours};
use rowboat_push::PushSecret;

use super::*;

const NOW: i64 = 1_800_000_000_000;
const ACCOUNT: &str = "abbbbbbbbbbbbbbbbbbbbbbbbbb";
const SUBJECT_CANARY: &str = "Quarterly garden canary";

fn arrival(n: u8) -> Arrival {
    Arrival {
        message: format!("{n:02x}").repeat(32),
        thread: 1 + i64::from(n),
        mailbox: "INBOX".into(),
        role: Some("inbox".into()),
        unread: true,
        received_at: NOW - 1_000,
        server_time: true,
        available: true,
        tags: vec!["category.person.direct".into()],
        sender_domain: Some("example.org".into()),
        sender_address: Some(format!("sender{n}@example.org")),
        sender_name: Some(format!("Sender {n}")),
        recipients: vec!["ada@example.com".into()],
        alias: None,
        original_missing: false,
    }
}

#[test]
fn a_muted_alias_is_never_pushed() {
    let rules = NotifyRules {
        muted_aliases: vec!["shop@relay.example.net".into()],
        ..NotifyRules::default()
    };
    let mut through = arrival(1);
    through.alias = Some("shop@relay.example.net".into());
    let other = arrival(2);
    let got = run(&[through, other], &rules);
    assert_eq!(got.iter().filter(|(_, n)| n.is_some()).count(), 1);
}

fn run(arrivals: &[Arrival], rules: &NotifyRules) -> Vec<([u8; 32], Option<Notification>)> {
    let mut rate = RateState::default();
    decide(
        ACCOUNT,
        arrivals,
        rules,
        true,
        &[],
        &mut rate,
        NOW,
        &VecDeque::new(),
    )
}

fn alerts(got: &[([u8; 32], Option<Notification>)]) -> usize {
    got.iter().filter(|(_, n)| n.is_some()).count()
}

#[test]
fn a_fresh_personal_message_pushes_ids_category_and_sender_only() {
    let got = run(&[arrival(1)], &NotifyRules::default());
    assert_eq!(got.len(), 1);
    let n = got[0].1.as_ref().expect("an alert");
    assert_eq!(n.account(), ACCOUNT);
    assert_eq!(n.message(), "01".repeat(32));
    assert_eq!(n.category(), Some("person.direct"));
    assert_eq!(n.attention(), Attention::Alert);
    assert!(n.sender().unwrap().starts_with("Sender 1"));
    assert_eq!(got[0].0, notify_key(ACCOUNT, n.message()).0);
}

#[test]
fn the_persons_rules_mute_senders_domains_categories_accounts_and_mailboxes() {
    let cases = [
        NotifyRules {
            muted_senders: vec!["sender1@example.org".into()],
            ..NotifyRules::default()
        },
        NotifyRules {
            muted_senders: vec!["example.org".into()],
            ..NotifyRules::default()
        },
        NotifyRules {
            muted_categories: vec!["person".into()],
            ..NotifyRules::default()
        },
        NotifyRules {
            muted_accounts: vec![ACCOUNT.into()],
            ..NotifyRules::default()
        },
        NotifyRules {
            muted_mailboxes: vec![MailboxMute {
                account: ACCOUNT.into(),
                mailbox: "INBOX".into(),
            }],
            ..NotifyRules::default()
        },
    ];
    for rules in cases {
        let got = run(&[arrival(1)], &rules.clone().normalized());
        assert_eq!(
            got.len(),
            1,
            "decided, so a later page never decides it again"
        );
        assert!(got[0].1.is_none(), "{rules:?}");
    }
    let other = NotifyRules {
        muted_senders: vec!["sender9@example.org".into()],
        ..NotifyRules::default()
    };
    assert_eq!(
        alerts(&run(&[arrival(1)], &other)),
        1,
        "another sender still pushes"
    );
}

#[test]
fn quiet_hours_hold_pushes_back() {
    let (_, minute) = NotifyRules::default().local_time(NOW);
    let rules = NotifyRules {
        quiet_hours: vec![QuietHours {
            days: 0x7f,
            start_minute: minute.saturating_sub(5),
            end_minute: (minute + 5).min(1440),
        }],
        ..NotifyRules::default()
    };
    assert_eq!(alerts(&run(&[arrival(1)], &rules)), 0);
    let shifted = NotifyRules {
        utc_offset_minutes: 12 * 60,
        ..rules
    };
    assert_eq!(
        alerts(&run(&[arrival(1)], &shifted)),
        1,
        "read in the rules' time zone"
    );
}

#[test]
fn bento_still_decides_spam_freshness_and_the_account_switch() {
    let mut spam = arrival(1);
    spam.tags.push("spam.junk".into());
    let mut old = arrival(2);
    old.received_at = NOW - 2 * crate::notify::FRESH_MS;
    let mut sent = arrival(3);
    sent.role = Some("sent".into());
    assert_eq!(alerts(&run(&[spam, old, sent], &NotifyRules::default())), 0);
    let mut rate = RateState::default();
    let off = decide(
        ACCOUNT,
        &[arrival(4)],
        &NotifyRules::default(),
        false,
        &[],
        &mut rate,
        NOW,
        &VecDeque::new(),
    );
    assert_eq!(alerts(&off), 0);
}

#[test]
fn a_message_is_decided_once_per_ledger_and_once_per_page() {
    let a = arrival(1);
    let mut moved = a.clone();
    moved.mailbox = "Archive".into();
    let got = run(&[a.clone(), moved], &NotifyRules::default());
    assert_eq!(
        got.len(),
        1,
        "the same message in two mailboxes of one page"
    );
    let mut recent = VecDeque::new();
    recent.push_back(got[0].0);
    let mut rate = RateState::default();
    let again = decide(
        ACCOUNT,
        &[a],
        &NotifyRules::default(),
        true,
        &[],
        &mut rate,
        NOW,
        &recent,
    );
    assert!(
        again.is_empty(),
        "a key the ledger remembers is never decided again"
    );
}

#[test]
fn the_sealed_payload_never_carries_a_subject_or_body() {
    let got = run(&[arrival(1)], &NotifyRules::default());
    let n = got[0].1.clone().unwrap();
    let device = PushSecret::generate();
    let node = [9u8; 32];
    let sealed = rowboat_push::seal(&device.public(), &node, &n).unwrap();
    let plain = rowboat_push::fuzz::encode_plaintext(&n);
    for text in [SUBJECT_CANARY, "Body of message", "gardens"] {
        assert!(
            !contains(&plain, text.as_bytes()),
            "{text} in the plaintext"
        );
        assert!(!contains(&sealed, text.as_bytes()));
    }
    assert!(!contains(&sealed, b"Sender 1"), "the sender is sealed");
    let opened = rowboat_push::open(&device, &node, &sealed).unwrap();
    assert_eq!(opened, n);
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_flood_is_held_to_bentos_buckets() {
    let flood: Vec<Arrival> = (0..=200u8)
        .map(|n| {
            let mut a = arrival(n);
            a.sender_address = Some("one@example.org".into());
            a
        })
        .collect();
    let got = run(&flood, &NotifyRules::default());
    assert!(alerts(&got) <= 6, "{} alerts", alerts(&got));
}

#[test]
fn the_ledger_and_device_buckets_are_bounded() {
    let mut l = Ledger::default();
    for i in 0..(RECENT + 10) {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&(i as u64).to_be_bytes());
        l.remember(k);
        l.remember(k);
    }
    assert_eq!(l.recent.len(), RECENT);
    for i in 0..(OUTBOX + 5) {
        l.queue(Outgoing {
            key: [0; 32],
            device: [1; 32],
            payload: vec![1],
            alert: true,
            created_ms: i as i64,
            due_ms: 0,
            attempts: 0,
            link_tried: false,
        });
    }
    assert_eq!(l.outbox.len(), OUTBOX);
    assert_eq!(l.outbox[0].created_ms, 5, "the oldest went first");
    let bytes = rowboat_group::wire::encode(&l);
    assert_eq!(rowboat_group::wire::decode::<Ledger>(&bytes).unwrap(), l);

    let mut d = DeviceLimit::default();
    let taken = (0..50).filter(|_| d.take(NOW)).count();
    assert_eq!(taken, DEVICE_BURST as usize);
    assert!(!d.take(NOW + DEVICE_REFILL_MS - 1));
    assert!(d.take(NOW + DEVICE_REFILL_MS));
    assert!(!d.take(NOW - 1_000_000), "time going back never refills");
}

#[test]
fn mail_still_missing_its_original_is_never_pushed() {
    let rules = NotifyRules {
        muted_senders: vec!["sender1@example.org".into()],
        ..NotifyRules::default()
    };
    let mut missing = arrival(3);
    missing.available = false;
    missing.original_missing = true;
    missing.tags.clear();
    missing.sender_domain = None;
    missing.sender_address = None;
    missing.sender_name = None;
    missing.recipients.clear();
    let got = run(&[missing, arrival(2)], &rules);
    assert_eq!(
        got.len(),
        2,
        "both are decided, so neither is decided again"
    );
    assert!(got[0].1.is_none());
    assert_eq!(alerts(&got), 1);
}

#[test]
fn pages_put_back_wait_in_order_and_stay_bounded() {
    let page = |checkpoint| Page {
        checkpoint,
        added: Vec::new(),
        kept_ms: NOW,
    };
    let mut s = State::default();
    s.keep(ACCOUNT, page(9));
    s.requeue(ACCOUNT, vec![page(5), page(7)]);
    let order: Vec<u64> = s.pending[ACCOUNT].iter().map(|p| p.checkpoint).collect();
    assert_eq!(order, [5, 7, 9]);
    s.requeue(
        ACCOUNT,
        (100..100 + PENDING_PAGES as u64).map(page).collect(),
    );
    assert_eq!(s.pending[ACCOUNT].len(), PENDING_PAGES);
    assert_eq!(s.pending[ACCOUNT].front().unwrap().checkpoint, 100);
    s.requeue(ACCOUNT, Vec::new());
    assert_eq!(s.pending[ACCOUNT].len(), PENDING_PAGES);
}

#[test]
fn pages_kept_for_a_later_lead_are_bounded() {
    let mut s = State::default();
    for i in 0..(PENDING_PAGES as u64 + 7) {
        s.keep(
            ACCOUNT,
            Page {
                checkpoint: i,
                added: Vec::new(),
                kept_ms: NOW,
            },
        );
    }
    let q = &s.pending[ACCOUNT];
    assert_eq!(q.len(), PENDING_PAGES);
    assert_eq!(q.front().unwrap().checkpoint, 7);
    s.forget(ACCOUNT);
    assert!(s.pending.is_empty());
}
