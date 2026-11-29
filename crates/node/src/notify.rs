//! New-mail notifications: bento's notification policy over what the mail database holds.
//!
//! The follower's observer hands the node every message a committed page added once the
//! account's first sync finished before that page (backfill never notifies); the node reads each
//! one's envelope and tags from the database, builds bento's `MessageNotice` from stored values
//! only, asks `bento_notify` for a desktop decision and publishes the alerts and silent notices as
//! one [`NodeEvent::NewMail`]. No text of a message reaches the policy or the event.

use std::collections::BTreeMap;

use bento_category::{MessageKind, TopicSet};
use bento_insight_view::{AccountRef, FolderRole, ScoreBucket, SpamAction};
use bento_notify::{
    AccountMode, AccountSettings, LocalClock, MessageNotice, MessageRef, NotifyAction, NotifyInput,
    NotifySettings, PersonPrefs, PresenceSnapshot, RateState, Target, ThreadRef, Urgency,
};
use bento_trust::TrustLevel;
use rowboat_api::{
    AccountId, Attention, MAX_NEW_MAIL, MailboxId, MessageId, NewMail, NodeEvent, NotifyRules,
    ThreadId,
};
use skein_view::Added;

use crate::boot::Core;

/// Arrivals older than this when the node sees them (a move into the inbox, a late listing) do
/// not notify.
pub(crate) const FRESH_MS: i64 = 24 * 60 * 60 * 1000;

/// What one arrival looks like to the policy, read from the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Arrival {
    pub message: String,
    pub thread: i64,
    pub mailbox: String,
    pub role: Option<String>,
    pub unread: bool,
    pub received_at: i64,
    pub server_time: bool,
    pub available: bool,
    pub tags: Vec<String>,
    pub sender_domain: Option<String>,
    /// The single `From` address, lowercase, when there is exactly one.
    pub sender_address: Option<String>,
    /// That sender's display name, when it has one.
    pub sender_name: Option<String>,
    /// The `To` and `Cc` addresses, for recognizing the alias it came through.
    pub recipients: Vec<String>,
    /// The address of the alias it came through, when the node recognizes one.
    pub alias: Option<String>,
    /// Its original could not be read yet (a replica installed the head without it), so
    /// nothing above about its sender, recipients and tags is known.
    pub original_missing: bool,
}

/// How long an arrival whose original is missing waits for it before it is decided without it.
pub(crate) const HOLD_MS: i64 = 60_000;
/// Arrivals a node holds for their originals; the oldest go first.
pub(crate) const HELD: usize = 1024;

/// An arrival waiting for its original before the node's own notification is decided.
#[derive(Debug, Clone)]
pub(crate) struct Held {
    account: AccountId,
    added: Added,
    since_ms: i64,
}

fn folder(role: Option<&str>) -> FolderRole {
    match role {
        Some("inbox") => FolderRole::Inbox,
        Some("archive") => FolderRole::Archive,
        Some("sent") => FolderRole::Sent,
        Some("drafts") => FolderRole::Drafts,
        Some("junk") => FolderRole::Spam,
        Some("trash") => FolderRole::Trash,
        _ => FolderRole::Other,
    }
}

fn kind(tags: &[String]) -> MessageKind {
    let class = tags
        .iter()
        .find_map(|t| t.strip_prefix("category."))
        .and_then(bento::ClassId::new);
    let hint = class.and_then(|c| {
        bento::Taxonomy::embedded()
            .ok()
            .and_then(|t| t.get(&c).map(|d| d.kind))
    });
    hint.and_then(|h| MessageKind::from_name(h.name()).ok())
        .unwrap_or(MessageKind::Notification)
}

/// The policy's input for one arrival. Spam tags, the folder and freshness come from the
/// database; trust is `Unknown` until rinse's authentication facts are stored, so nothing is
/// ever escalated (no VIP, no time-sensitive alert). Freshness needs the server's receive time,
/// never later than now; a message the content pipeline refused counts as suspicious.
pub(crate) fn notice(account: &str, a: &Arrival, now_ms: i64) -> MessageNotice {
    let junk = a.tags.iter().any(|t| t == "spam.junk");
    let suspicious = !a.available || a.tags.iter().any(|t| t == "spam.suspicious");
    MessageNotice {
        message: MessageRef(a.message.clone()),
        account: AccountRef(account.to_owned()),
        thread: Some(ThreadRef(a.thread.to_string())),
        folder: folder(a.role.as_deref()),
        folder_id: Some(a.mailbox.clone()),
        fresh: a.unread
            && a.server_time
            && a.received_at <= now_ms
            && now_ms.saturating_sub(a.received_at) <= FRESH_MS,
        received_at_ms: a.received_at,
        own: a.role.as_deref() == Some("sent"),
        own_unverified: false,
        spam_action: if junk {
            SpamAction::Tag
        } else {
            SpamAction::Accept
        },
        score: if junk {
            ScoreBucket::Spam
        } else if suspicious {
            ScoreBucket::Suspicious
        } else {
            ScoreBucket::NotChecked
        },
        kind: kind(&a.tags),
        topics: TopicSet::default(),
        trust: TrustLevel::Unknown,
        items: Default::default(),
        code: None,
        sender_person: None,
        sender_domain: a.sender_domain.clone(),
        summary_eligible: false,
    }
}

/// The policy's settings for one account: the defaults of bento's NOTIFY.md, the account off
/// when the person turned it off, its skipped mailboxes excluded.
pub(crate) fn settings(account: &str, on: bool, skipped: &[String]) -> NotifySettings {
    NotifySettings {
        accounts: vec![AccountSettings {
            account: AccountRef(account.to_owned()),
            mode: if on {
                AccountMode::Important
            } else {
                AccountMode::Off
            },
            excluded_folders: skipped.to_vec(),
        }],
        ..NotifySettings::default()
    }
}

/// The person's quiet hours in bento's settings.
pub(crate) fn apply_rules(settings: &mut NotifySettings, rules: &NotifyRules) {
    settings.quiet_hours = rules
        .quiet_hours
        .iter()
        .map(|q| bento_notify::QuietWindow {
            days: q.days,
            start_minute: q.start_minute,
            end_minute: q.end_minute,
        })
        .collect();
}

/// Whether the person's rules mute `a`.
pub(crate) fn is_muted(account: &str, a: &Arrival, rules: &NotifyRules) -> bool {
    rowboat_rules::muted(
        rules,
        &rowboat_rules::Facts {
            account,
            mailbox: &a.mailbox,
            sender: a.sender_address.as_deref(),
            category: a.tags.iter().find_map(|t| t.strip_prefix("category.")),
            alias: a.alias.as_deref(),
        },
    )
    .is_some()
}

/// Decides every arrival of one batch, in order, against `rate`; returns what to publish. Mail
/// the person's rules mute never notifies; the rest is read in the rules' local time.
pub(crate) fn decide(
    account: &AccountId,
    arrivals: &[Arrival],
    settings: &NotifySettings,
    rules: &NotifyRules,
    rate: &mut RateState,
    now_ms: i64,
) -> Vec<NewMail> {
    let (weekday, minute) = rules.local_time(now_ms);
    let clock = LocalClock {
        now_ms,
        weekday,
        minute,
    };
    let person = PersonPrefs::default();
    let presence = PresenceSnapshot::default();
    let mut out = Vec::new();
    for a in arrivals {
        if a.original_missing || is_muted(account.as_str(), a, rules) {
            continue;
        }
        let message = notice(account.as_str(), a, now_ms);
        let decision = bento_notify::decide_in_place(
            &NotifyInput {
                message: &message,
                settings,
                person: &person,
                presence: &presence,
                clock,
                target: Target::Desktop,
            },
            rate,
        );
        let attention = match decision.action {
            NotifyAction::Alert if decision.urgency > Urgency::Passive => Attention::Alert,
            NotifyAction::Alert => Attention::Silent,
            NotifyAction::Silent => Attention::Silent,
            NotifyAction::None | NotifyAction::Digest => continue,
        };
        let (Ok(id), Ok(thread), Ok(mailbox)) = (
            MessageId::new(a.message.clone()),
            ThreadId::new(a.thread),
            MailboxId::new(a.mailbox.clone()),
        ) else {
            continue;
        };
        if out.len() == MAX_NEW_MAIL {
            break;
        }
        out.push(NewMail {
            message: id,
            thread,
            mailbox,
            attention,
            show_sender: decision.show.sender_name,
            show_subject: decision.show.subject_unlocked,
        });
    }
    out
}

/// Reads the added messages from the database as the policy sees them, in order; a message the
/// database does not hold (any more) is left out.
pub(crate) async fn resolve(core: &Core, account: &AccountId, added: &[Added]) -> Vec<Arrival> {
    if added.is_empty() {
        return Vec::new();
    }
    let store = core.store.clone();
    let id = account.to_string();
    let added = added.to_vec();
    let arrivals = tokio::task::spawn_blocking(move || {
        let roles: BTreeMap<String, Option<String>> = store
            .mailboxes(&id)
            .map(|rows| rows.into_iter().map(|m| (m.id, m.role)).collect())
            .unwrap_or_default();
        added
            .into_iter()
            .filter_map(|a| {
                let missing = store.original_missing(&id, &a.message).unwrap_or(false);
                let detail = store.message(&id, &a.message).ok().flatten()?;
                let e = detail.envelope;
                let original_missing =
                    missing && !e.available && e.size <= skein_view::DEFAULT_MAX_BLOB;
                let (sender_address, sender_name) = match e.from.as_slice() {
                    [one] => (
                        one.address.as_deref().map(str::to_ascii_lowercase),
                        one.name.clone().filter(|n| !n.trim().is_empty()),
                    ),
                    _ => (None, None),
                };
                let sender_domain = sender_address
                    .as_deref()
                    .and_then(|a| a.rsplit_once('@'))
                    .map(|(_, d)| d.to_owned());
                let recipients =
                    e.to.iter()
                        .chain(e.cc.iter())
                        .filter_map(|r| r.address.clone())
                        .collect();
                Some(Arrival {
                    recipients,
                    alias: None,
                    role: roles.get(&a.mailbox).cloned().flatten(),
                    message: e.id,
                    thread: e.thread,
                    mailbox: a.mailbox,
                    unread: e.unread,
                    received_at: e.received_at.unwrap_or(e.sort_date),
                    server_time: e.received_at.is_some(),
                    available: e.available,
                    tags: e.tags,
                    sender_domain,
                    sender_address,
                    sender_name,
                    original_missing,
                })
            })
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    if arrivals.is_empty() {
        return arrivals;
    }
    let connections = crate::aliases::connections(core, account)
        .await
        .unwrap_or_default();
    arrivals
        .into_iter()
        .map(|mut a| {
            a.alias = crate::aliases::recognize(&connections, &a.recipients, &a.tags)
                .map(|m| m.address.as_str().to_owned());
            a
        })
        .collect()
}

async fn notify_settings(core: &Core, account: &AccountId) -> Option<(bool, Vec<String>)> {
    let meta = crate::api::all_metas(core)
        .await
        .ok()?
        .into_iter()
        .find(|m| m.account == *account && !m.removing)?;
    let id = skein_core::AccountId::new(account.as_str()).ok()?;
    let skipped = core
        .accounts
        .get(&core.tenant, &id)
        .await
        .ok()
        .flatten()
        .map(|r| r.exclude)
        .unwrap_or_default();
    Some((meta.notify, skipped))
}

async fn publish(
    core: &Core,
    account: &AccountId,
    notify: bool,
    skipped: &[String],
    arrivals: &[Arrival],
) {
    if arrivals.is_empty() {
        return;
    }
    crate::push::ensure_loaded(core).await;
    let rules = core
        .group
        .membership()
        .map(|m| core.notifier.rules(&m))
        .unwrap_or_default();
    let mut settings = settings(account.as_str(), notify, skipped);
    apply_rules(&mut settings, &rules);
    let now = core.clock.now_ms();
    let items = {
        let mut rate = core.notify_rate.lock().unwrap_or_else(|e| e.into_inner());
        decide(account, arrivals, &settings, &rules, &mut rate, now)
    };
    if !items.is_empty() {
        core.hub.send(NodeEvent::NewMail {
            account: account.clone(),
            items,
        });
    }
}

fn hold(core: &Core, held: impl IntoIterator<Item = Held>) {
    let mut queue = core.notify_held.lock().unwrap_or_else(|e| e.into_inner());
    queue.extend(held);
    if queue.len() > HELD {
        let drop = queue.len() - HELD;
        queue.sort_by_key(|h| h.since_ms);
        queue.drain(..drop);
    }
}

/// Reads the added messages of one page (committed at journal `checkpoint`), decides and
/// publishes [`NodeEvent::NewMail`], and hands the page to the push pipeline. Unread arrivals
/// only; a message the database does not hold (yet) is left out. An arrival whose original is
/// still missing waits for it (at most [`HOLD_MS`]), since its sender, alias and tags, which the
/// person's mutes and the spam check need, are not known without it.
pub(crate) async fn arrived(core: &Core, account: AccountId, checkpoint: u64, added: Vec<Added>) {
    let Some((notify, skipped)) = notify_settings(core, &account).await else {
        return;
    };
    let added: Vec<Added> = added.into_iter().filter(|a| !a.seen).collect();
    let arrivals = resolve(core, &account, &added).await;
    if arrivals.is_empty() {
        return;
    }
    let now = core.clock.now_ms();
    let (missing, ready): (Vec<Arrival>, Vec<Arrival>) =
        arrivals.into_iter().partition(|a| a.original_missing);
    hold(
        core,
        missing.iter().filter_map(|a| {
            added.iter().find(|x| x.message == a.message).map(|x| Held {
                account: account.clone(),
                added: x.clone(),
                since_ms: now,
            })
        }),
    );
    publish(core, &account, notify, &skipped, &ready).await;
    crate::push::pipeline::arrived(core, &account, checkpoint, added).await;
}

/// Decides the arrivals held for their originals whose originals came, or that waited
/// [`HOLD_MS`]; those still missing then never notify. Then lets the push pipeline decide
/// what it held.
pub(crate) async fn release(core: &Core) {
    let taken = std::mem::take(&mut *core.notify_held.lock().unwrap_or_else(|e| e.into_inner()));
    let now = core.clock.now_ms();
    let mut by_account: BTreeMap<AccountId, Vec<Held>> = BTreeMap::new();
    for h in taken {
        by_account.entry(h.account.clone()).or_default().push(h);
    }
    for (account, held) in by_account {
        let added: Vec<Added> = held.iter().map(|h| h.added.clone()).collect();
        let arrivals = resolve(core, &account, &added).await;
        let mut again = Vec::new();
        let mut ready = Vec::new();
        for a in arrivals {
            let Some(h) = held.iter().find(|h| h.added.message == a.message) else {
                continue;
            };
            if a.original_missing && now.saturating_sub(h.since_ms) < HOLD_MS {
                again.push(h.clone());
            } else {
                ready.push(a);
            }
        }
        hold(core, again);
        if let Some((notify, skipped)) = notify_settings(core, &account).await {
            publish(core, &account, notify, &skipped, &ready).await;
        }
    }
    crate::push::pipeline::decide_held(core).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn account() -> AccountId {
        AccountId::new(format!("a{}", "b".repeat(26))).unwrap()
    }

    fn arrival(n: u8) -> Arrival {
        Arrival {
            message: format!("{n:02x}").repeat(32),
            thread: 1 + n as i64,
            mailbox: "INBOX".into(),
            role: Some("inbox".into()),
            unread: true,
            received_at: NOW - 1_000,
            server_time: true,
            available: true,
            tags: vec!["category.person.direct".into()],
            sender_domain: Some("example.com".into()),
            sender_address: Some(format!("sender{n}@example.com")),
            sender_name: Some(format!("Sender {n}")),
            recipients: vec!["ada@example.com".into()],
            alias: None,
            original_missing: false,
        }
    }

    fn run(arrivals: &[Arrival], on: bool) -> Vec<NewMail> {
        let mut rate = RateState::default();
        let settings = settings(account().as_str(), on, &[]);
        decide(
            &account(),
            arrivals,
            &settings,
            &NotifyRules::default(),
            &mut rate,
            NOW,
        )
    }

    #[test]
    fn mail_through_a_muted_alias_never_notifies() {
        let rules = NotifyRules {
            muted_aliases: vec!["shop@relay.example.net".into()],
            ..NotifyRules::default()
        };
        let mut through = arrival(1);
        through.alias = Some("shop@relay.example.net".into());
        let mut rate = RateState::default();
        let settings = settings(account().as_str(), true, &[]);
        let got = decide(
            &account(),
            &[through, arrival(2)],
            &settings,
            &rules,
            &mut rate,
            NOW,
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].thread, ThreadId::new(3).unwrap());
    }

    #[test]
    fn a_fresh_personal_message_in_the_inbox_alerts_with_sender_and_subject() {
        let got = run(&[arrival(1)], true);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].attention, Attention::Alert);
        assert!(got[0].show_sender && got[0].show_subject);
        assert_eq!(got[0].thread, ThreadId::new(2).unwrap());
    }

    #[test]
    fn spam_never_notifies() {
        let mut junk = arrival(1);
        junk.tags.push("spam.junk".into());
        let mut in_junk = arrival(2);
        in_junk.role = Some("junk".into());
        assert!(run(&[junk, in_junk], true).is_empty());
    }

    #[test]
    fn mail_the_content_pipeline_refused_is_at_most_silent() {
        let mut refused = arrival(1);
        refused.available = false;
        refused.tags.clear();
        refused.sender_domain = None;
        let got = run(&[refused], true);
        assert!(got.iter().all(|n| n.attention == Attention::Silent));
    }

    #[test]
    fn a_sender_written_date_never_makes_mail_fresh() {
        let mut future = arrival(1);
        future.received_at = NOW + 365 * FRESH_MS;
        let mut no_server_time = arrival(2);
        no_server_time.server_time = false;
        let mut future_from_server = arrival(3);
        future_from_server.received_at = NOW + FRESH_MS;
        assert!(run(&[future, no_server_time, future_from_server], true).is_empty());
    }

    #[test]
    fn mail_still_missing_its_original_never_notifies_locally() {
        let mut missing = arrival(1);
        missing.available = false;
        missing.original_missing = true;
        missing.tags.clear();
        missing.sender_domain = None;
        missing.sender_address = None;
        missing.sender_name = None;
        missing.recipients.clear();
        assert!(
            run(&[missing], true).is_empty(),
            "its sender, alias and tags are unknown, so the mutes cannot be checked"
        );
    }

    #[test]
    fn suspicious_mail_is_at_most_silent() {
        let mut odd = arrival(1);
        odd.tags.push("spam.suspicious".into());
        let got = run(&[odd], true);
        assert!(got.iter().all(|n| n.attention == Attention::Silent));
    }

    #[test]
    fn an_account_turned_off_never_notifies() {
        assert!(run(&[arrival(1)], false).is_empty());
    }

    #[test]
    fn read_old_and_other_folders_do_not_notify() {
        let mut read = arrival(1);
        read.unread = false;
        let mut old = arrival(2);
        old.received_at = NOW - FRESH_MS - 1;
        let mut sent = arrival(3);
        sent.role = Some("sent".into());
        let mut archived = arrival(4);
        archived.role = Some("archive".into());
        assert!(run(&[read, old, sent, archived], true).is_empty());
    }

    #[test]
    fn skipped_mailboxes_never_notify() {
        let mut rate = RateState::default();
        let settings = settings(account().as_str(), true, &["INBOX".into()]);
        assert!(
            decide(
                &account(),
                &[arrival(1)],
                &settings,
                &NotifyRules::default(),
                &mut rate,
                NOW
            )
            .is_empty()
        );
    }

    #[test]
    fn a_flood_is_rate_limited_and_bounded() {
        let flood: Vec<Arrival> = (0..=255u8).map(arrival).collect();
        let got = run(&flood, true);
        assert!(got.len() <= MAX_NEW_MAIL);
        let alerts = got
            .iter()
            .filter(|n| n.attention == Attention::Alert)
            .count();
        assert!(alerts <= 6, "{alerts} alerts");
    }

    #[test]
    fn the_persons_rules_mute_local_notifications_too() {
        let rules = NotifyRules {
            muted_senders: vec!["sender1@example.com".into()],
            muted_categories: vec!["person".into()],
            ..NotifyRules::default()
        }
        .normalized();
        let mut rate = RateState::default();
        let settings = settings(account().as_str(), true, &[]);
        let mut other = arrival(2);
        other.tags = vec!["category.work.update".into()];
        let got = decide(
            &account(),
            &[arrival(1), other],
            &settings,
            &rules,
            &mut rate,
            NOW,
        );
        assert_eq!(got.len(), 1, "the muted sender and category are left out");
        assert_eq!(got[0].thread, ThreadId::new(3).unwrap());
    }

    #[test]
    fn quiet_hours_make_alerts_silent() {
        let (_, minute) = NotifyRules::default().local_time(NOW);
        let rules = NotifyRules {
            quiet_hours: vec![rowboat_api::QuietHours {
                days: 0x7f,
                start_minute: minute.saturating_sub(10),
                end_minute: (minute + 10).min(1440),
            }],
            ..NotifyRules::default()
        };
        let mut rate = RateState::default();
        let mut s = settings(account().as_str(), true, &[]);
        apply_rules(&mut s, &rules);
        let got = decide(&account(), &[arrival(1)], &s, &rules, &mut rate, NOW);
        assert!(
            got.iter().all(|n| n.attention == Attention::Silent),
            "{got:?}"
        );
    }

    #[test]
    fn forged_ids_are_dropped_not_published() {
        let mut bad = arrival(1);
        bad.message = "../../etc".into();
        assert!(run(&[bad], true).is_empty());
    }
}
