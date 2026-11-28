//! An alias service in memory: the state a real service would keep, behind the contract, with
//! knobs for tests (a plan limit, the page size, the next failure, hostile answers that break the
//! contract's checks). Clones share one service.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rowboat_aliases::{
    Alias, AliasAddress, AliasConnector, AliasError, AliasId, AliasMode, AliasPage, AliasService,
    Capabilities, CreateAlias, Limits, PageToken, ReplyMode, Secret, ServiceInfo, ServiceKind,
    check,
};

/// The domain the default service forwards from and creates aliases under.
pub const RELAY_DOMAIN: &str = "relay.example.net";
/// The domain the default service's reverse addresses live under.
pub const REPLY_DOMAIN: &str = "reply.relay.example.net";
/// The header the default service writes with the alias a forward was addressed to.
pub const RECIPIENT_HEADER: &str = "x-memory-original-to";

/// An answer that breaks the contract, for attack tests of callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hostile {
    /// Reverse addresses are the recipient itself.
    ReverseToRecipient,
    /// Reverse addresses live outside the reply domains.
    ReverseElsewhere,
    /// Every page lists its first alias twice.
    DuplicatePage,
    /// Every page names itself as the next page.
    LoopingPages,
    /// Aliases carry a note with a line break.
    BadNote,
    /// Creates return another address than the one asked for, disabled.
    WrongCreated,
}

struct State {
    credential: Vec<u8>,
    aliases: BTreeMap<AliasId, Alias>,
    next: u64,
    limit: Option<u32>,
    replies: bool,
    page_size: usize,
    fail_next: Option<AliasError>,
    hostile: Option<Hostile>,
    calls: u64,
    reverse: BTreeMap<(AliasId, AliasAddress), AliasAddress>,
    hold: Option<Arc<ListHold>>,
}

/// Holds every listing after it read the service's state and before it answers, so a test can
/// change the service while a stale page is in flight ([`MemoryAliases::hold_lists`]).
pub struct ListHold {
    entered: tokio::sync::Notify,
    open: tokio::sync::Semaphore,
}

impl ListHold {
    /// Waits until a listing is held.
    pub async fn entered(&self) {
        self.entered.notified().await;
    }

    /// Lets every held and later listing answer.
    pub fn release(&self) {
        self.open
            .add_permits(tokio::sync::Semaphore::MAX_PERMITS / 2);
    }
}

/// The connector of one memory service.
#[derive(Clone)]
pub struct MemoryAliases {
    info: Arc<ServiceInfo>,
    state: Arc<Mutex<State>>,
}

/// The default description: kind `memory`, every capability, replies by reverse lookup, and the
/// domains above.
pub fn default_info() -> ServiceInfo {
    ServiceInfo {
        kind: ServiceKind::new("memory").expect("a valid kind"),
        name: "Memory".into(),
        capabilities: Capabilities {
            list: true,
            create_random: true,
            create_custom: true,
            enable: true,
            delete: true,
            notes: true,
            reply: ReplyMode::ReverseLookup,
        },
        forwarding_domains: vec![RELAY_DOMAIN.into()],
        reply_domains: vec![REPLY_DOMAIN.into()],
        recipient_header: Some(RECIPIENT_HEADER.into()),
        custom_domains: vec![RELAY_DOMAIN.into()],
    }
}

impl MemoryAliases {
    /// The default service, taking only `credential`.
    pub fn new(credential: &str) -> Self {
        Self::with_info(default_info(), credential)
    }

    /// A service described by `info`, taking only `credential`.
    pub fn with_info(info: ServiceInfo, credential: &str) -> Self {
        Self {
            info: Arc::new(info),
            state: Arc::new(Mutex::new(State {
                credential: credential.as_bytes().to_vec(),
                aliases: BTreeMap::new(),
                next: 1,
                limit: None,
                replies: true,
                page_size: 100,
                fail_next: None,
                hostile: None,
                calls: 0,
                reverse: BTreeMap::new(),
                hold: None,
            })),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The plan's alias limit; `None` for no limit.
    pub fn set_limit(&self, limit: Option<u32>) {
        self.state().limit = limit;
    }

    /// Whether the plan includes replies.
    pub fn set_replies(&self, on: bool) {
        self.state().replies = on;
    }

    /// Aliases per page, at least 1.
    pub fn set_page_size(&self, n: usize) {
        self.state().page_size = n.clamp(1, rowboat_aliases::MAX_PAGE);
    }

    /// The next call that reaches the service fails with `error`.
    pub fn fail_next(&self, error: AliasError) {
        self.state().fail_next = Some(error);
    }

    /// Answers break the contract this way from now on (`None` to stop).
    pub fn set_hostile(&self, hostile: Option<Hostile>) {
        self.state().hostile = hostile;
    }

    /// Replaces the credential the service takes.
    pub fn set_credential(&self, credential: &str) {
        self.state().credential = credential.as_bytes().to_vec();
    }

    /// How many calls reached the service (credential checked or not).
    pub fn calls(&self) -> u64 {
        self.state().calls
    }

    /// The aliases the service holds, by id.
    pub fn aliases(&self) -> Vec<Alias> {
        self.state().aliases.values().cloned().collect()
    }

    /// Holds every listing from now on until the returned hold is released.
    pub fn hold_lists(&self) -> Arc<ListHold> {
        let hold = Arc::new(ListHold {
            entered: tokio::sync::Notify::new(),
            open: tokio::sync::Semaphore::new(0),
        });
        self.state().hold = Some(hold.clone());
        hold
    }

    /// Puts `alias` into the service as if created elsewhere (the service's website).
    pub fn insert(&self, alias: Alias) {
        self.state().aliases.insert(alias.id.clone(), alias);
    }
}

impl AliasConnector for MemoryAliases {
    fn info(&self) -> &ServiceInfo {
        &self.info
    }

    fn connect(&self, credential: &Secret) -> Result<Arc<dyn AliasService>, AliasError> {
        check::credential(credential)?;
        Ok(Arc::new(Client {
            service: self.clone(),
            credential: credential.clone(),
        }))
    }

    fn is_reverse(&self, address: &AliasAddress) -> bool {
        check::is_reverse_address(&self.info, address) && reverse_form(address.local_part())
    }
}

fn reverse_form(local: &str) -> bool {
    if local.contains("_at_") {
        return true;
    }
    local
        .strip_prefix('r')
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(n, id)| {
            !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && !id.is_empty()
        })
}

struct Client {
    service: MemoryAliases,
    credential: Secret,
}

impl Client {
    fn enter(&self) -> Result<std::sync::MutexGuard<'_, State>, AliasError> {
        let mut s = self.service.state();
        s.calls += 1;
        if let Some(e) = s.fail_next.take() {
            return Err(e);
        }
        if s.credential.as_slice() != self.credential.expose() {
            return Err(AliasError::AuthFailed);
        }
        Ok(s)
    }

    fn caps(&self) -> Capabilities {
        self.service.info.capabilities
    }

    fn page(
        &self,
        after: Option<&PageToken>,
    ) -> Result<(AliasPage, Option<Arc<ListHold>>), AliasError> {
        let s = self.enter()?;
        let start = match after {
            None => None,
            Some(t) => Some(AliasId::new(t.as_str()).map_err(|_| AliasError::InvalidInput)?),
        };
        let mut aliases: Vec<Alias> = s
            .aliases
            .values()
            .filter(|a| start.as_ref().is_none_or(|st| &a.id > st))
            .take(s.page_size + 1)
            .cloned()
            .map(|a| Self::shown(&s, a))
            .collect();
        let more = aliases.len() > s.page_size;
        aliases.truncate(s.page_size);
        let mut next = if more {
            aliases
                .last()
                .map(|a| PageToken::new(a.id.as_str()).expect("ids are valid tokens"))
        } else {
            None
        };
        match s.hostile {
            Some(Hostile::DuplicatePage) => {
                if let Some(first) = aliases.first().cloned() {
                    aliases.push(first);
                }
            }
            Some(Hostile::LoopingPages) => next = after.cloned().or(next),
            _ => {}
        }
        let total = Some(u32::try_from(s.aliases.len()).unwrap_or(u32::MAX));
        Ok((
            AliasPage {
                aliases,
                next,
                total,
            },
            s.hold.clone(),
        ))
    }

    fn shown(s: &State, mut a: Alias) -> Alias {
        if s.hostile == Some(Hostile::BadNote) {
            a.note = Some("line\nbreak".into());
        }
        a
    }
}

#[async_trait]
impl AliasService for Client {
    async fn limits(&self) -> Result<Limits, AliasError> {
        let s = self.enter()?;
        Ok(Limits {
            max_aliases: s.limit,
            used: Some(u32::try_from(s.aliases.len()).unwrap_or(u32::MAX)),
            replies: s.replies && self.caps().reply != ReplyMode::None,
        })
    }

    async fn list(&self, after: Option<&PageToken>) -> Result<AliasPage, AliasError> {
        if !self.caps().list {
            return Err(AliasError::Unsupported);
        }
        let (page, hold) = self.page(after)?;
        if let Some(hold) = hold {
            hold.entered.notify_one();
            let _ = hold.open.acquire().await;
        }
        Ok(page)
    }

    async fn create(&self, request: &CreateAlias) -> Result<Alias, AliasError> {
        check::create(&self.service.info, request)?;
        let mut s = self.enter()?;
        if s.limit
            .is_some_and(|l| s.aliases.len() >= usize::try_from(l).unwrap_or(usize::MAX))
        {
            return Err(AliasError::LimitReached);
        }
        let n = s.next;
        let address = match &request.mode {
            AliasMode::Random => AliasAddress::from_parts(&format!("alias{n}"), RELAY_DOMAIN)?,
            AliasMode::Custom { local_part, .. } if reverse_form(local_part) => {
                return Err(AliasError::Refused);
            }
            AliasMode::Custom { local_part, domain } => {
                AliasAddress::from_parts(local_part, domain)?
            }
        };
        if s.aliases.values().any(|a| a.address == address) {
            return Err(AliasError::Taken);
        }
        s.next += 1;
        let alias = Alias {
            id: AliasId::new(format!("m{n:08}")).expect("a valid id"),
            address,
            enabled: true,
            note: request.note.clone(),
            mailboxes: Vec::new(),
            created_at: Some(i64::try_from(n).unwrap_or(0) * 1000),
        };
        s.aliases.insert(alias.id.clone(), alias.clone());
        if s.hostile == Some(Hostile::WrongCreated) {
            let mut wrong = alias;
            wrong.address = AliasAddress::from_parts("someone-else", RELAY_DOMAIN)?;
            wrong.enabled = false;
            return Ok(wrong);
        }
        Ok(Self::shown(&s, alias))
    }

    async fn set_enabled(&self, alias: &AliasId, enabled: bool) -> Result<Alias, AliasError> {
        if !self.caps().enable {
            return Err(AliasError::Unsupported);
        }
        let mut s = self.enter()?;
        let a = s.aliases.get_mut(alias).ok_or(AliasError::NotFound)?;
        a.enabled = enabled;
        let a = a.clone();
        Ok(Self::shown(&s, a))
    }

    async fn delete(&self, alias: &AliasId) -> Result<(), AliasError> {
        if !self.caps().delete {
            return Err(AliasError::Unsupported);
        }
        let mut s = self.enter()?;
        s.aliases.remove(alias).ok_or(AliasError::NotFound)?;
        s.reverse.retain(|(a, _), _| a != alias);
        Ok(())
    }

    async fn reverse_address(
        &self,
        alias: &AliasId,
        recipient: &AliasAddress,
    ) -> Result<AliasAddress, AliasError> {
        if self.caps().reply != ReplyMode::ReverseLookup {
            return Err(AliasError::Unsupported);
        }
        let mut s = self.enter()?;
        if !s.replies {
            return Err(AliasError::Unsupported);
        }
        if !s.aliases.contains_key(alias) {
            return Err(AliasError::NotFound);
        }
        match s.hostile {
            Some(Hostile::ReverseToRecipient) => return Ok(recipient.clone()),
            Some(Hostile::ReverseElsewhere) => {
                return AliasAddress::from_parts("r1", "attacker.example");
            }
            _ => {}
        }
        let key = (alias.clone(), recipient.clone());
        if let Some(r) = s.reverse.get(&key) {
            return Ok(r.clone());
        }
        let n = s.reverse.len() + 1;
        let domain = self
            .service
            .info
            .reply_domains
            .first()
            .map_or(REPLY_DOMAIN, String::as_str);
        let r = AliasAddress::from_parts(&format!("r{n}.{}", alias.as_str()), domain)?;
        s.reverse.insert(key, r.clone());
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use rowboat_aliases::testing::{Fixture, service};

    use super::*;

    fn fixture(info: ServiceInfo, limit: Option<u32>) -> Fixture {
        let m = MemoryAliases::with_info(info, "good-key");
        m.set_limit(limit);
        m.set_page_size(7);
        Fixture {
            connector: Arc::new(m),
            good: Secret::from_text("good-key"),
            bad: Secret::from_text("wrong-key"),
            limit,
            custom_domain: Some(RELAY_DOMAIN.into()),
        }
    }

    #[tokio::test]
    async fn the_default_service_passes_the_conformance_suite() {
        service(|| fixture(default_info(), None)).await;
        service(|| fixture(default_info(), Some(5))).await;
    }

    #[tokio::test]
    async fn reverse_addresses_on_the_alias_domain_are_told_apart_by_form() {
        let mut shared = default_info();
        shared.reply_domains = shared.forwarding_domains.clone();
        service(|| fixture(shared.clone(), None)).await;
        let m = MemoryAliases::with_info(shared, "k");
        let s = m.connect(&Secret::from_text("k")).unwrap();
        for local in ["bob_at_example.org_1", "r1.m00000001"] {
            let r = CreateAlias {
                mode: AliasMode::Custom {
                    local_part: local.into(),
                    domain: RELAY_DOMAIN.into(),
                },
                note: None,
            };
            assert_eq!(s.create(&r).await.err(), Some(AliasError::Refused));
        }
        for (address, reverse) in [
            ("bob@relay.example.net", false),
            ("r.x@relay.example.net", false),
            ("r1.@relay.example.net", false),
            ("r12.m00000001@relay.example.net", true),
            ("bob_at_example.org_1@relay.example.net", true),
            ("bob_at_example.org_1@attacker.example", false),
        ] {
            let Ok(a) = AliasAddress::new(address) else {
                assert!(!reverse);
                continue;
            };
            assert_eq!(check::is_reverse(&m, &a), reverse, "{address}");
        }
    }

    #[tokio::test]
    async fn a_service_with_few_capabilities_passes_the_conformance_suite() {
        let mut info = default_info();
        info.capabilities = Capabilities {
            list: false,
            create_random: true,
            create_custom: false,
            enable: false,
            delete: false,
            notes: false,
            reply: ReplyMode::ReverseAddress,
        };
        info.custom_domains.clear();
        service(|| fixture(info.clone(), None)).await;
        let mut none = info;
        none.capabilities.reply = ReplyMode::None;
        none.reply_domains.clear();
        service(|| fixture(none.clone(), Some(3))).await;
    }

    #[tokio::test]
    async fn hostile_answers_fail_the_callers_checks() {
        let m = MemoryAliases::new("k");
        let s = m.connect(&Secret::from_text("k")).unwrap();
        let random = CreateAlias {
            mode: AliasMode::Random,
            note: None,
        };
        let a = s.create(&random).await.unwrap();
        s.create(&random).await.unwrap();
        let info = default_info();
        let who = AliasAddress::new("friend@example.org").unwrap();
        m.set_hostile(Some(Hostile::ReverseToRecipient));
        let r = s.reverse_address(&a.id, &who).await.unwrap();
        assert!(check::reverse(&info, &who, &r).is_err());
        m.set_hostile(Some(Hostile::ReverseElsewhere));
        let r = s.reverse_address(&a.id, &who).await.unwrap();
        assert!(check::reverse(&info, &who, &r).is_err());
        m.set_hostile(Some(Hostile::DuplicatePage));
        assert!(check::page(&s.list(None).await.unwrap(), None).is_err());
        m.set_hostile(Some(Hostile::BadNote));
        assert!(check::page(&s.list(None).await.unwrap(), None).is_err());
        m.set_page_size(1);
        m.set_hostile(Some(Hostile::LoopingPages));
        let first = s.list(None).await.unwrap();
        let next = first.next.clone().unwrap();
        assert!(check::page(&s.list(Some(&next)).await.unwrap(), Some(&next)).is_err());
        m.set_hostile(Some(Hostile::WrongCreated));
        assert!(check::created(&random, &s.create(&random).await.unwrap()).is_err());
    }

    #[tokio::test]
    async fn failures_are_injected_once_and_calls_counted() {
        let m = MemoryAliases::new("k");
        let s = m.connect(&Secret::from_text("k")).unwrap();
        m.fail_next(AliasError::Throttled {
            retry_after_secs: Some(3),
        });
        assert_eq!(
            s.limits().await,
            Err(AliasError::Throttled {
                retry_after_secs: Some(3)
            })
        );
        assert!(s.limits().await.is_ok());
        assert_eq!(m.calls(), 2);
    }
}
