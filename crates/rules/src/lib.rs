//! The person's notification rules: which mail never notifies (senders, domains, categories,
//! accounts, mailboxes; aliases once they exist), the quiet hours and the time zone they are read
//! in. Every node of the group applies the same rules: they travel as one signed group record.
//!
//! A pure library. The node checks [`muted`] first and hands the rest (quiet hours, account
//! modes) to bento's notification policy, so a rule can only lower attention, never raise it:
//! a muted sender stays muted whatever else matches, and nothing here can make mail alert.

use serde::{Deserialize, Serialize};

/// The version of [`NotifyRules`].
pub const RULES_VERSION: u8 = 1;
/// Most entries of each list.
pub const MAX_ENTRIES: usize = 256;
/// Most bytes of one entry.
pub const MAX_ENTRY: usize = 254;
/// Most quiet windows.
pub const MAX_QUIET: usize = 14;
/// Most bytes of encoded rules.
pub const MAX_RULES: usize = 64 * 1024;
/// The furthest a time zone is from UTC, in minutes.
pub const MAX_OFFSET_MINUTES: i16 = 14 * 60;

/// Errors of the rules. Never carries content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RulesError {
    /// A rule breaks its form or a limit.
    #[error("invalid rules")]
    Invalid,
    /// A version this library does not know.
    #[error("unsupported version {0}")]
    UnsupportedVersion(u8),
}

/// One mailbox that never notifies.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MailboxMute {
    /// The account id.
    pub account: String,
    /// The mailbox id.
    pub mailbox: String,
}

/// A quiet window on some weekdays in the rules' local time. `end_minute < start_minute` wraps
/// past midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QuietHours {
    /// Weekdays, bit 0 Monday to bit 6 Sunday.
    pub days: u8,
    /// Start, minutes after local midnight, 0 to 1439.
    pub start_minute: u16,
    /// End (exclusive), minutes after local midnight, 0 to 1440.
    pub end_minute: u16,
}

/// The person's notification rules. The default notifies by bento's defaults alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyRules {
    /// [`RULES_VERSION`].
    pub v: u8,
    /// Senders that never notify: an address (`ada@example.com`) matches that address, a domain
    /// (`example.com`) the domain and its subdomains. Lowercase.
    pub muted_senders: Vec<String>,
    /// Categories that never notify: a class id or a prefix of one (`promo` mutes
    /// `promo.offer`).
    pub muted_categories: Vec<String>,
    /// Accounts that never notify.
    pub muted_accounts: Vec<String>,
    /// Mailboxes that never notify.
    pub muted_mailboxes: Vec<MailboxMute>,
    /// Alias addresses that never notify (reserved until aliases exist; matched when the node
    /// knows the alias a message came through).
    pub muted_aliases: Vec<String>,
    /// Quiet hours: alerts become silent inside them.
    pub quiet_hours: Vec<QuietHours>,
    /// The rules' local time as minutes east of UTC; a fixed offset, so daylight saving changes
    /// need the app to write it again.
    pub utc_offset_minutes: i16,
}

impl Default for NotifyRules {
    fn default() -> Self {
        Self {
            v: RULES_VERSION,
            muted_senders: Vec::new(),
            muted_categories: Vec::new(),
            muted_accounts: Vec::new(),
            muted_mailboxes: Vec::new(),
            muted_aliases: Vec::new(),
            quiet_hours: Vec::new(),
            utc_offset_minutes: 0,
        }
    }
}

/// Why a message does not notify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Muted {
    /// Its sender's address.
    Sender,
    /// Its sender's domain.
    Domain,
    /// Its category.
    Category,
    /// Its account.
    Account,
    /// Its mailbox.
    Mailbox,
    /// The alias it came through.
    Alias,
}

impl Muted {
    /// The reason as logs and the API name it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sender => "sender",
            Self::Domain => "domain",
            Self::Category => "category",
            Self::Account => "account",
            Self::Mailbox => "mailbox",
            Self::Alias => "alias",
        }
    }
}

/// What the rules look at for one message. Stored values only; the sender address is what the
/// message claims (muting only lowers attention, so a forged sender gains nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts<'a> {
    /// The account id.
    pub account: &'a str,
    /// The mailbox id it arrived in.
    pub mailbox: &'a str,
    /// The single `From` address, when there is exactly one.
    pub sender: Option<&'a str>,
    /// The category's class id.
    pub category: Option<&'a str>,
    /// The alias it came through.
    pub alias: Option<&'a str>,
}

fn entry(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ENTRY && !s.bytes().any(|b| b.is_ascii_control())
}

/// Whether `s` is a sender entry: a lowercase address (`ada@example.com`) or domain
/// (`example.com`) of at most [`MAX_ENTRY`] bytes, without whitespace or control characters.
pub fn address_or_domain(s: &str) -> bool {
    entry(s)
        && s == s.to_ascii_lowercase()
        && !s.contains(char::is_whitespace)
        && match s.split_once('@') {
            Some((local, domain)) => !local.is_empty() && domain_ok(domain),
            None => domain_ok(s),
        }
}

fn domain_ok(d: &str) -> bool {
    !d.is_empty()
        && !d.starts_with('.')
        && !d.ends_with('.')
        && !d.contains("..")
        && !d.contains('@')
}

fn category_ok(s: &str) -> bool {
    entry(s)
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        && !s.starts_with('.')
        && !s.ends_with('.')
}

fn sorted_unique<T: Ord>(list: &[T]) -> bool {
    list.windows(2).all(|w| w[0] < w[1])
}

impl NotifyRules {
    /// Checks every rule: version, list sizes and entry forms, each list sorted with no
    /// duplicates (one encoding per rule set), quiet windows on real days and minutes, the offset
    /// within [`MAX_OFFSET_MINUTES`].
    pub fn check(&self) -> Result<(), RulesError> {
        if self.v != RULES_VERSION {
            return Err(RulesError::UnsupportedVersion(self.v));
        }
        let lists_ok = [
            self.muted_senders.len(),
            self.muted_categories.len(),
            self.muted_accounts.len(),
            self.muted_mailboxes.len(),
            self.muted_aliases.len(),
        ]
        .iter()
        .all(|n| *n <= MAX_ENTRIES);
        let ok = lists_ok
            && self.quiet_hours.len() <= MAX_QUIET
            && self.muted_senders.iter().all(|s| address_or_domain(s))
            && self
                .muted_aliases
                .iter()
                .all(|s| address_or_domain(s) && s.contains('@'))
            && self.muted_categories.iter().all(|s| category_ok(s))
            && self.muted_accounts.iter().all(|s| entry(s))
            && self
                .muted_mailboxes
                .iter()
                .all(|m| entry(&m.account) && entry(&m.mailbox))
            && sorted_unique(&self.muted_senders)
            && sorted_unique(&self.muted_categories)
            && sorted_unique(&self.muted_accounts)
            && sorted_unique(&self.muted_mailboxes)
            && sorted_unique(&self.muted_aliases)
            && self.quiet_hours.iter().all(|q| {
                q.days != 0 && q.days < 0x80 && q.start_minute < 1440 && q.end_minute <= 1440
            })
            && self.utc_offset_minutes.abs() <= MAX_OFFSET_MINUTES
            && self.encode().len() <= MAX_RULES;
        if ok { Ok(()) } else { Err(RulesError::Invalid) }
    }

    /// The same rules with every list lowercased where the form asks for it, sorted and without
    /// duplicates, so what the app typed passes [`NotifyRules::check`] when its entries are
    /// well formed.
    pub fn normalized(mut self) -> Self {
        for s in self
            .muted_senders
            .iter_mut()
            .chain(self.muted_aliases.iter_mut())
        {
            *s = s.trim().to_ascii_lowercase();
        }
        for s in self.muted_categories.iter_mut() {
            *s = s.trim().to_ascii_lowercase();
        }
        self.muted_senders.sort();
        self.muted_senders.dedup();
        self.muted_categories.sort();
        self.muted_categories.dedup();
        self.muted_accounts.sort();
        self.muted_accounts.dedup();
        self.muted_mailboxes.sort();
        self.muted_mailboxes.dedup();
        self.muted_aliases.sort();
        self.muted_aliases.dedup();
        self
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("rules serialize")
    }

    /// Parses the canonical encoding and checks it; one encoding per rule set, never panics.
    pub fn decode(bytes: &[u8]) -> Result<Self, RulesError> {
        if bytes.len() > MAX_RULES {
            return Err(RulesError::Invalid);
        }
        let r: Self = postcard::from_bytes(bytes).map_err(|_| RulesError::Invalid)?;
        if r.encode() != bytes {
            return Err(RulesError::Invalid);
        }
        r.check()?;
        Ok(r)
    }

    /// The local weekday (0 Monday to 6 Sunday) and minute after midnight of `now_ms` in the
    /// rules' time zone.
    pub fn local_time(&self, now_ms: i64) -> (u8, u16) {
        let local = now_ms.saturating_add(i64::from(self.utc_offset_minutes) * 60_000);
        let day = local.div_euclid(86_400_000);
        let weekday = (day + 3).rem_euclid(7) as u8;
        let minute = (local.rem_euclid(86_400_000) / 60_000) as u16;
        (weekday, minute)
    }
}

/// Whether `sender` is listed in `entries` (each passing [`address_or_domain`]): an address entry
/// matches that address, a domain entry the domain and its subdomains, ignoring ASCII case.
pub fn sender_listed(entries: &[String], sender: &str) -> bool {
    let sender = sender.trim().to_ascii_lowercase();
    entries.iter().any(|s| s.contains('@') && *s == sender)
        || sender.rsplit_once('@').is_some_and(|(_, domain)| {
            entries
                .iter()
                .any(|s| !s.contains('@') && domain_matches(domain, s))
        })
}

fn domain_matches(domain: &str, rule: &str) -> bool {
    domain == rule
        || domain
            .strip_suffix(rule)
            .is_some_and(|head| head.ends_with('.'))
}

/// Whether `rules` mute the message `facts` describe, and why; the first reason in the order
/// account, mailbox, alias, sender, domain, category. Comparisons of addresses and domains
/// ignore ASCII case.
pub fn muted(rules: &NotifyRules, facts: &Facts<'_>) -> Option<Muted> {
    if rules.muted_accounts.iter().any(|a| a == facts.account) {
        return Some(Muted::Account);
    }
    if rules
        .muted_mailboxes
        .iter()
        .any(|m| m.account == facts.account && m.mailbox == facts.mailbox)
    {
        return Some(Muted::Mailbox);
    }
    if let Some(alias) = facts.alias {
        let alias = alias.to_ascii_lowercase();
        if rules.muted_aliases.contains(&alias) {
            return Some(Muted::Alias);
        }
    }
    if let Some(sender) = facts.sender {
        let sender = sender.trim().to_ascii_lowercase();
        if rules
            .muted_senders
            .iter()
            .any(|s| s.contains('@') && *s == sender)
        {
            return Some(Muted::Sender);
        }
        if let Some((_, domain)) = sender.rsplit_once('@')
            && rules
                .muted_senders
                .iter()
                .any(|s| !s.contains('@') && domain_matches(domain, s))
        {
            return Some(Muted::Domain);
        }
    }
    if let Some(category) = facts.category
        && rules.muted_categories.iter().any(|c| {
            category == c
                || category
                    .strip_prefix(c.as_str())
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    {
        return Some(Muted::Category);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn listed_senders_match_addresses_domains_and_subdomains_only() {
        let list = vec!["ada@example.com".to_owned(), "example.org".to_owned()];
        assert!(sender_listed(&list, "Ada@Example.com"));
        assert!(sender_listed(&list, "news@example.org"));
        assert!(sender_listed(&list, "news@mail.example.org"));
        assert!(!sender_listed(&list, "bob@example.com"));
        assert!(!sender_listed(&list, "news@badexample.org"));
        assert!(!sender_listed(&list, "example.org"));
        assert!(!sender_listed(&[], "ada@example.com"));
        assert!(address_or_domain("ada@example.com") && address_or_domain("example.org"));
        assert!(!address_or_domain("Ada@example.com") && !address_or_domain(".example.org"));
    }

    fn facts<'a>(sender: Option<&'a str>, category: Option<&'a str>) -> Facts<'a> {
        Facts {
            account: "a1",
            mailbox: "INBOX",
            sender,
            category,
            alias: None,
        }
    }

    fn rules() -> NotifyRules {
        NotifyRules {
            muted_senders: vec!["ada@example.com".into(), "example.org".into()],
            muted_categories: vec!["promo".into()],
            muted_accounts: vec!["a9".into()],
            muted_mailboxes: vec![MailboxMute {
                account: "a1".into(),
                mailbox: "Lists".into(),
            }],
            muted_aliases: vec!["shop@relay.example.net".into()],
            ..NotifyRules::default()
        }
        .normalized()
    }

    #[test]
    fn the_default_mutes_nothing() {
        let r = NotifyRules::default();
        r.check().unwrap();
        assert_eq!(
            muted(&r, &facts(Some("x@example.com"), Some("promo.offer"))),
            None
        );
    }

    #[test]
    fn senders_domains_and_subdomains_are_muted() {
        let r = rules();
        r.check().unwrap();
        assert_eq!(
            muted(&r, &facts(Some("Ada@Example.com"), None)),
            Some(Muted::Sender)
        );
        assert_eq!(muted(&r, &facts(Some("bea@example.com"), None)), None);
        assert_eq!(
            muted(&r, &facts(Some("x@example.org"), None)),
            Some(Muted::Domain)
        );
        assert_eq!(
            muted(&r, &facts(Some("x@news.example.org"), None)),
            Some(Muted::Domain)
        );
        assert_eq!(
            muted(&r, &facts(Some("x@badexample.org"), None)),
            None,
            "not a subdomain"
        );
        assert_eq!(muted(&r, &facts(None, None)), None);
    }

    #[test]
    fn categories_match_by_prefix_on_a_dot() {
        let r = rules();
        assert_eq!(
            muted(&r, &facts(None, Some("promo"))),
            Some(Muted::Category)
        );
        assert_eq!(
            muted(&r, &facts(None, Some("promo.offer"))),
            Some(Muted::Category)
        );
        assert_eq!(muted(&r, &facts(None, Some("promotional"))), None);
    }

    #[test]
    fn accounts_mailboxes_and_aliases_are_muted() {
        let r = rules();
        let mut f = facts(None, None);
        f.account = "a9";
        assert_eq!(muted(&r, &f), Some(Muted::Account));
        let mut f = facts(None, None);
        f.mailbox = "Lists";
        assert_eq!(muted(&r, &f), Some(Muted::Mailbox));
        let mut f = facts(None, None);
        f.alias = Some("Shop@relay.example.net");
        assert_eq!(muted(&r, &f), Some(Muted::Alias));
    }

    #[test]
    fn broken_rules_are_refused() {
        let bad = |f: fn(&mut NotifyRules)| {
            let mut r = rules();
            f(&mut r);
            r.check().is_err()
        };
        assert!(bad(|r| r.v = 2));
        assert!(bad(|r| r.muted_senders.push("UPPER@example.com".into())));
        assert!(
            bad(|r| r.muted_senders.insert(0, "zzz.example".into())),
            "unsorted"
        );
        assert!(bad(|r| r.muted_senders.push("x\n@example.com".into())));
        assert!(bad(|r| r.muted_categories.push("Promo".into())));
        assert!(bad(|r| r.muted_aliases.push("nodomain".into())));
        assert!(bad(|r| r.utc_offset_minutes = 15 * 60));
        assert!(bad(|r| r.quiet_hours.push(QuietHours {
            days: 0,
            start_minute: 0,
            end_minute: 1
        })));
        assert!(bad(|r| r.quiet_hours.push(QuietHours {
            days: 1,
            start_minute: 1440,
            end_minute: 1
        })));
        assert!(bad(
            |r| r.muted_accounts = (0..=MAX_ENTRIES).map(|i| format!("a{i:04}")).collect()
        ));
    }

    #[test]
    fn the_encoding_is_canonical() {
        let r = rules();
        let bytes = r.encode();
        assert_eq!(NotifyRules::decode(&bytes).unwrap(), r);
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(NotifyRules::decode(&longer).is_err());
        let unsorted = NotifyRules {
            muted_accounts: vec!["b".into(), "a".into()],
            ..NotifyRules::default()
        };
        assert!(NotifyRules::decode(&unsorted.encode()).is_err());
    }

    #[test]
    fn local_time_follows_the_offset() {
        let monday_noon_utc = 20_836 * 86_400_000 + 12 * 3_600_000;
        let r = NotifyRules::default();
        let (day, minute) = r.local_time(monday_noon_utc);
        assert_eq!((day, minute), (0, 720));
        let east = NotifyRules {
            utc_offset_minutes: 13 * 60,
            ..NotifyRules::default()
        };
        let (day2, minute2) = east.local_time(monday_noon_utc);
        assert_eq!(minute2, (minute + 13 * 60) % 1440);
        assert_eq!(day2, (day + 1) % 7);
        assert_eq!(
            NotifyRules::default().local_time(0),
            (3, 0),
            "1970-01-01 was a Thursday"
        );
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = NotifyRules::decode(&bytes);
        }

        #[test]
        fn normalized_rules_of_plain_entries_check(senders in proptest::collection::vec("[a-z]{1,8}@[a-z]{1,8}\\.example", 0..20)) {
            let r = NotifyRules { muted_senders: senders, ..NotifyRules::default() }.normalized();
            prop_assert!(r.check().is_ok());
            prop_assert_eq!(NotifyRules::decode(&r.encode()).unwrap(), r);
        }
    }
}
