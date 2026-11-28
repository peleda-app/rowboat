//! Alias services for the node's accounts (docs/ALIASES.md).
//!
//! A service is connected to the account its aliases forward to. The account's leader keeps the
//! person's credential sealed under the account's keyring scope at
//! `credentials/{account}/alias-{kind}`, exactly like the mail password, and the alias list at
//! `rowboat/aliases/{account}/{kind}`; both move with the account's state when its lease changes
//! hands ([`rowboat_sync::handover`]). Only the leader calls a service.
//!
//! Recognition is split in two. The parser adapter, which sees rinse's checked facts, tags a
//! message `alias.via.<kind>` when the account's own receiver reported a DKIM pass for one of
//! the service's forwarding domains. The node then attaches the alias on read: a `To` or `Cc`
//! address that is one of the account's known aliases, verified only when the tag of its service
//! is there.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use rinse_mail::facts::{AuthMethod, AuthOutcome};
use rowboat_aliases::check::{self, Evidence, Known, ReceiverAuth};
use rowboat_aliases::{
    Alias, AliasAddress, AliasConnector, AliasError, AliasId, AliasService, PageToken, Secret,
    ServiceInfo, ServiceKind,
};
use rowboat_api::aliases::{self as api_aliases, MAX_KEPT_ALIASES};
use rowboat_api::{
    AccountId, AliasConnection, AliasHealth, AliasInfo, AliasMatch, CommandClass, CreateAlias,
    Draft, EmailAddress, NodeError, ReplyMode, SendQueued,
};
use serde::{Deserialize, Serialize};
use skein_keyring::{KeyScope, open_account};
use skein_storage::Expect;
use tracing::{info, warn};

use crate::api::Api;
use crate::boot::Core;
use crate::errors;

/// Where alias records live, per account and service; moves with the account's state.
pub(crate) const RECORDS: &str = rowboat_sync::handover::ALIAS_RECORDS;
/// The tag prefix of a message a service is shown to have forwarded.
pub(crate) const VIA: &str = "alias.via.";
/// Most services one message is tagged as forwarded by.
const MAX_VIA_TAGS: usize = 2;
/// Most pages read from a service in one refresh.
const MAX_PAGES: usize = 200;
const FORMAT: u8 = 1;
/// Most bytes of one alias record: a longer list is cut when stored and marked truncated, so a
/// stored record always reads back and fits an account's handover state.
pub(crate) const MAX_RECORD: usize = 4 * 1024 * 1024;
/// Most reverse addresses one connection remembers; the oldest go first.
pub(crate) const MAX_REVERSES: usize = 1024;
/// Forwarded messages read per page, and most pages, when looking for the forward that named a
/// reverse address.
const SCAN_PAGE: usize = 500;
const MAX_SCAN_PAGES: usize = 10;

type OpKey = (AccountId, ServiceKind);

/// The alias services the node was built with, the lock alias records are written under, and one
/// lock per account and service held across each whole call that reads the service and stores
/// what it said, so a stale listing never overwrites a newer change.
pub(crate) struct Aliases {
    connectors: BTreeMap<ServiceKind, Arc<dyn AliasConnector>>,
    lock: tokio::sync::Mutex<()>,
    ops: std::sync::Mutex<BTreeMap<OpKey, Arc<tokio::sync::Mutex<()>>>>,
}

impl Aliases {
    /// Keeps the first connector of each kind whose description passes [`check::info`].
    pub(crate) fn new(list: Vec<Arc<dyn AliasConnector>>) -> Self {
        let mut connectors = BTreeMap::new();
        for c in list {
            if check::info(c.info()).is_err() {
                warn!("an alias service with a malformed description was left out");
                continue;
            }
            connectors.entry(c.info().kind.clone()).or_insert(c);
        }
        Self {
            connectors,
            lock: tokio::sync::Mutex::new(()),
            ops: std::sync::Mutex::new(BTreeMap::new()),
        }
    }

    async fn op(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut ops = self.ops.lock().unwrap_or_else(|e| e.into_inner());
            ops.retain(|_, l| Arc::strong_count(l) > 1);
            ops.entry((account.clone(), kind.clone()))
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        lock.lock_owned().await
    }

    /// Every service's description, by kind.
    pub(crate) fn infos(&self) -> Vec<ServiceInfo> {
        self.connectors.values().map(|c| c.info().clone()).collect()
    }

    fn connector(&self, kind: &ServiceKind) -> Result<&Arc<dyn AliasConnector>, NodeError> {
        self.connectors.get(kind).ok_or(NodeError::NotFound)
    }
}

/// What the node keeps of one connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Connection {
    v: u8,
    service: ServiceKind,
    connected_at: i64,
    refreshed_at: Option<i64>,
    limits: Option<rowboat_aliases::Limits>,
    aliases: Vec<Alias>,
    truncated: bool,
    health: AliasHealth,
    #[serde(default)]
    reverses: Vec<Reverse>,
}

/// A reverse address the node can account for: one the service handed out for the alias, or one
/// a forward through the alias named, tagged as forwarded by the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Reverse {
    alias: AliasId,
    address: AliasAddress,
}

impl Connection {
    fn decode(bytes: &[u8], kind: &ServiceKind) -> Option<Self> {
        if bytes.len() > MAX_RECORD {
            return None;
        }
        let c: Self = serde_json::from_slice(bytes).ok()?;
        let ok = c.v == FORMAT
            && &c.service == kind
            && c.aliases.len() <= MAX_KEPT_ALIASES
            && c.reverses.len() <= MAX_REVERSES
            && c.aliases.iter().all(|a| check::alias(a).is_ok());
        ok.then_some(c)
    }

    fn summary(&self, account: &AccountId) -> AliasConnection {
        AliasConnection {
            account: account.clone(),
            service: self.service.clone(),
            connected_at: self.connected_at,
            refreshed_at: self.refreshed_at,
            limits: self.limits,
            aliases: u32::try_from(self.aliases.len()).unwrap_or(u32::MAX),
            truncated: self.truncated,
            health: self.health,
        }
    }

    fn reply(&self, info: Option<&ServiceInfo>) -> ReplyMode {
        match info {
            Some(_) if self.limits.is_some_and(|l| !l.replies) => ReplyMode::None,
            Some(i) => i.capabilities.reply,
            None => ReplyMode::None,
        }
    }

    fn shown(&self, account: &AccountId, a: &Alias, info: Option<&ServiceInfo>) -> AliasInfo {
        AliasInfo {
            account: account.clone(),
            service: self.service.clone(),
            id: a.id.clone(),
            address: a.address.clone(),
            enabled: a.enabled,
            note: a.note.clone(),
            mailboxes: a.mailboxes.clone(),
            created_at: a.created_at,
            reply: self.reply(info),
        }
    }

    fn keep(&mut self, alias: Alias) {
        if let Some(slot) = self.aliases.iter_mut().find(|a| a.id == alias.id) {
            *slot = alias;
        } else if self.aliases.len() < MAX_KEPT_ALIASES {
            self.aliases.push(alias);
        } else {
            self.truncated = true;
        }
        self.aliases.sort_by(|a, b| a.address.cmp(&b.address));
    }

    fn remembers(&self, alias: &AliasId, address: &AliasAddress) -> bool {
        self.reverses
            .iter()
            .any(|r| &r.alias == alias && &r.address == address)
    }

    fn remember(&mut self, alias: &AliasId, address: &AliasAddress) {
        if self.remembers(alias, address) {
            return;
        }
        if self.reverses.len() >= MAX_REVERSES {
            self.reverses.remove(0);
        }
        self.reverses.push(Reverse {
            alias: alias.clone(),
            address: address.clone(),
        });
    }

    fn forget_reverses_of_gone_aliases(&mut self) {
        let ids: std::collections::BTreeSet<&AliasId> =
            self.aliases.iter().map(|a| &a.id).collect();
        self.reverses.retain(|r| ids.contains(&r.alias));
    }
}

fn is_known_alias(connections: &[Connection], address: &AliasAddress) -> bool {
    connections
        .iter()
        .any(|c| c.aliases.iter().any(|a| &a.address == address))
}

/// Whether a message of `account` tagged as forwarded by `kind`, addressed to `alias` in `To` or
/// `Cc`, came `From` `address`. Reads at most [`MAX_SCAN_PAGES`] pages of such messages, newest
/// first.
async fn forward_named(
    core: &Core,
    account: &AccountId,
    kind: &ServiceKind,
    alias: &AliasAddress,
    address: &AliasAddress,
) -> Result<bool, NodeError> {
    let filter = skein_view::Filter {
        tag: Some(format!("{VIA}{kind}")),
        ..Default::default()
    };
    let same = |a: &Option<String>, want: &AliasAddress| {
        a.as_deref()
            .is_some_and(|a| a.trim().eq_ignore_ascii_case(want.as_str()))
    };
    let mut before: Option<(i64, String)> = None;
    for _ in 0..MAX_SCAN_PAGES {
        let name = account.to_string();
        let f = filter.clone();
        let b = before.clone();
        let page = crate::api::db(&core.store, move |s| {
            s.messages_where(&name, &f, b, SCAN_PAGE)
        })
        .await?;
        let found = page.iter().any(|e| {
            e.from.iter().any(|x| same(&x.address, address))
                && e.to
                    .iter()
                    .chain(e.cc.iter())
                    .any(|x| same(&x.address, alias))
        });
        if found {
            return Ok(true);
        }
        match page.last() {
            Some(last) if page.len() >= SCAN_PAGE => {
                before = Some((last.sort_date, last.id.clone()));
            }
            _ => return Ok(false),
        }
    }
    Ok(false)
}

fn record_path(account: &AccountId, kind: &ServiceKind) -> String {
    format!("{RECORDS}/{account}/{kind}")
}

fn credential_path(account: &AccountId, kind: &ServiceKind) -> String {
    format!("credentials/{account}/alias-{kind}")
}

fn skein_id(account: &AccountId) -> Result<skein_core::AccountId, NodeError> {
    skein_core::AccountId::new(account.as_str()).map_err(|_| NodeError::Internal)
}

async fn load(
    core: &Core,
    account: &AccountId,
    kind: &ServiceKind,
) -> Result<Option<Connection>, NodeError> {
    let got = core
        .local
        .control
        .get(&core.tenant, &record_path(account, kind))
        .await
        .map_err(errors::storage)?;
    Ok(got.and_then(|(b, _)| Connection::decode(&b, kind)))
}

/// Every connection of `account` this node keeps, by kind.
pub(crate) async fn connections(
    core: &Core,
    account: &AccountId,
) -> Result<Vec<Connection>, NodeError> {
    let prefix = format!("{RECORDS}/{account}/");
    let paths = core
        .local
        .control
        .list(&core.tenant, &format!("{RECORDS}/{account}"), None, 1000)
        .await
        .map_err(errors::storage)?;
    let mut out = Vec::new();
    for path in paths {
        let Some(kind) = path
            .strip_prefix(&prefix)
            .and_then(|k| ServiceKind::new(k).ok())
        else {
            continue;
        };
        if let Some(c) = load(core, account, &kind).await? {
            out.push(c);
        }
    }
    out.sort_by(|a, b| a.service.cmp(&b.service));
    Ok(out)
}

/// The record's bytes, its alias list cut until they fit [`MAX_RECORD`].
fn encode_bounded(c: &Connection) -> Result<Vec<u8>, NodeError> {
    let mut bytes = serde_json::to_vec(c).map_err(|_| NodeError::Internal)?;
    if bytes.len() <= MAX_RECORD {
        return Ok(bytes);
    }
    let mut cut = c.clone();
    cut.truncated = true;
    while bytes.len() > MAX_RECORD && !cut.aliases.is_empty() {
        let keep = cut.aliases.len().saturating_mul(MAX_RECORD) / bytes.len();
        cut.aliases.truncate(keep.min(cut.aliases.len() - 1));
        bytes = serde_json::to_vec(&cut).map_err(|_| NodeError::Internal)?;
    }
    cut.forget_reverses_of_gone_aliases();
    bytes = serde_json::to_vec(&cut).map_err(|_| NodeError::Internal)?;
    Ok(bytes)
}

async fn store(core: &Core, account: &AccountId, c: &Connection) -> Result<(), NodeError> {
    let bytes = encode_bounded(c)?;
    core.local
        .control
        .put(
            &core.tenant,
            &record_path(account, &c.service),
            Bytes::from(bytes),
            Expect::Any,
        )
        .await
        .map_err(errors::storage)
        .map(|_| ())
}

async fn put_credential(
    core: &Core,
    account: &AccountId,
    kind: &ServiceKind,
    secret: &Secret,
) -> Result<(), NodeError> {
    let path = credential_path(account, kind);
    let sealed = core
        .keyring
        .seal(
            &KeyScope::account_of(&core.tenant, &skein_id(account)?),
            &path,
            secret.expose(),
        )
        .await
        .map_err(|_| NodeError::Storage)?;
    core.local
        .control
        .put(&core.tenant, &path, Bytes::from(sealed), Expect::Any)
        .await
        .map_err(errors::storage)
        .map(|_| ())
}

async fn credential(
    core: &Core,
    account: &AccountId,
    kind: &ServiceKind,
) -> Result<Secret, NodeError> {
    let path = credential_path(account, kind);
    let (sealed, _) = core
        .local
        .control
        .get(&core.tenant, &path)
        .await
        .map_err(errors::storage)?
        .ok_or(NodeError::NotFound)?;
    let opened = open_account(
        &*core.keyring,
        &core.tenant,
        &skein_id(account)?,
        &path,
        &sealed,
    )
    .await
    .map_err(|_| NodeError::KeysLost)?;
    Ok(Secret::new(opened.into_plaintext()))
}

async fn delete_path(core: &Core, path: &str) -> Result<(), NodeError> {
    core.local
        .control
        .delete(&core.tenant, path, Expect::Any)
        .await
        .map_err(errors::storage)
}

/// Deletes every alias record of a removed account (its sealed credentials go with the
/// account's credentials and keyring scope).
pub(crate) async fn forget_account(core: &Core, account: &AccountId) -> Result<(), NodeError> {
    let paths = core
        .local
        .control
        .list(&core.tenant, &format!("{RECORDS}/{account}"), None, 1000)
        .await
        .map_err(errors::storage)?;
    let prefix = format!("{RECORDS}/{account}/");
    for path in paths.iter().filter(|p| p.starts_with(&prefix)) {
        delete_path(core, path).await?;
    }
    Ok(())
}

fn health_of(e: AliasError) -> Option<AliasHealth> {
    match e {
        AliasError::AuthFailed => Some(AliasHealth::AuthFailed),
        AliasError::Throttled { .. } => Some(AliasHealth::Throttled),
        AliasError::Unreachable | AliasError::Refused | AliasError::Malformed => {
            Some(AliasHealth::Unreachable)
        }
        _ => None,
    }
}

/// One pass over the service's pages: the aliases (at most [`MAX_KEPT_ALIASES`]), how many
/// distinct ones were seen, whether the pages ran out or the kept list overflowed, and the counts
/// the first and the last page reported.
struct Pass {
    aliases: Vec<Alias>,
    seen: usize,
    cut: bool,
    first_total: Option<u32>,
    last_total: Option<u32>,
}

impl Pass {
    fn consistent(&self) -> bool {
        let seen = u32::try_from(self.seen).ok();
        match (self.first_total, self.last_total) {
            (None, None) => true,
            (a, b) => a.is_none_or(|t| Some(t) == seen) && b.is_none_or(|t| Some(t) == seen),
        }
    }
}

async fn read_pass(service: &dyn AliasService) -> Result<Pass, AliasError> {
    let mut out: Vec<Alias> = Vec::new();
    let mut seen_ids = std::collections::BTreeSet::new();
    let mut seen_addresses = std::collections::BTreeMap::new();
    let mut seen_tokens = std::collections::BTreeSet::new();
    let mut after: Option<PageToken> = None;
    let mut cut = false;
    let mut first_total = None;
    for n in 0..MAX_PAGES {
        let page = service.list(after.as_ref()).await?;
        check::page(&page, after.as_ref())?;
        if n == 0 {
            first_total = page.total;
        }
        for a in page.aliases {
            if !seen_ids.insert(a.id.clone()) {
                continue;
            }
            if seen_addresses
                .insert(a.address.clone(), a.id.clone())
                .is_some()
            {
                return Err(AliasError::Malformed);
            }
            if out.len() < MAX_KEPT_ALIASES {
                out.push(a);
            } else {
                cut = true;
            }
        }
        match page.next {
            None => {
                return Ok(Pass {
                    aliases: out,
                    seen: seen_ids.len(),
                    cut,
                    first_total,
                    last_total: page.total,
                });
            }
            Some(next) => {
                if !seen_tokens.insert(next.as_str().to_owned()) {
                    return Err(AliasError::Malformed);
                }
                after = Some(next);
            }
        }
    }
    Ok(Pass {
        aliases: out,
        seen: seen_ids.len(),
        cut: true,
        first_total,
        last_total: None,
    })
}

/// Reads every alias from the service, each page checked; at most [`MAX_KEPT_ALIASES`] are kept
/// and the rest marks the list truncated. An alias a later page repeats is kept once. When the
/// counts the service reports disagree with what was listed, the list changed while it was read
/// and is read once more; a second disagreement marks it truncated.
async fn read_all(service: &dyn AliasService) -> Result<(Vec<Alias>, bool), AliasError> {
    let mut pass = read_pass(service).await?;
    if !pass.cut && !pass.consistent() {
        pass = read_pass(service).await?;
    }
    let truncated = pass.cut || !pass.consistent();
    let mut out = pass.aliases;
    out.sort_by(|a, b| a.address.cmp(&b.address));
    Ok((out, truncated))
}

/// The services the parser adapter tags forwards of: kind and forwarding domains.
pub(crate) fn forwarders(core: &Core) -> Vec<ServiceInfo> {
    core.aliases.infos()
}

/// The receiver's DKIM passes from rinse's facts: only from the topmost `Authentication-Results`
/// field, and only when its authserv-id is one of the account's receivers.
pub(crate) fn receiver_auth(r: &rinse_mail::Rendered, receivers: &[String]) -> ReceiverAuth {
    let Some(top) = r.facts.auth.results.iter().find(|a| a.position == 0) else {
        return ReceiverAuth::default();
    };
    if !rowboat_spam_signals::is_receiver(&top.authserv_id, receivers) {
        return ReceiverAuth::default();
    }
    ReceiverAuth {
        dkim_pass: top
            .methods
            .iter()
            .filter(|m| m.method == AuthMethod::Dkim && m.result == AuthOutcome::Pass)
            .filter_map(|m| m.domain.clone())
            .collect(),
    }
}

/// The `alias.via.<kind>` tags of a rendered message: the services the receiver shows forwarded
/// it, at most [`MAX_VIA_TAGS`], by kind.
pub(crate) fn via_tags(services: &[ServiceInfo], auth: &ReceiverAuth) -> Vec<String> {
    services
        .iter()
        .filter(|s| check::forwarded_by(s, auth))
        .take(MAX_VIA_TAGS)
        .map(|s| format!("{VIA}{}", s.kind))
        .collect()
}

/// The alias a message of `account` came through, from its recipients and tags and the aliases
/// this node keeps for the account.
pub(crate) fn recognize(
    connections: &[Connection],
    recipients: &[String],
    tags: &[String],
) -> Option<AliasMatch> {
    if connections.is_empty() {
        return None;
    }
    let forwarded: Vec<ServiceKind> = tags
        .iter()
        .filter_map(|t| t.strip_prefix(VIA))
        .filter_map(|k| ServiceKind::new(k).ok())
        .collect();
    let known: Vec<Known<'_>> = connections
        .iter()
        .map(|c| Known {
            service: &c.service,
            aliases: &c.aliases,
        })
        .collect();
    check::recognize(
        &Evidence {
            recipients,
            forwarded: &forwarded,
            vouched: &[],
        },
        &known,
    )
    .map(|r| AliasMatch {
        service: r.service,
        alias: r.alias,
        address: r.address,
        verified: r.verified,
    })
}

impl Api {
    /// The account's record, refusing a node that does not lead it.
    async fn led(&self, account: &AccountId, class: CommandClass) -> Result<(), NodeError> {
        self.unlocked()?;
        let group = &self.0.group;
        if group.check(account, Some(class)).is_err() && group.check(account, None).is_ok() {
            let _ = group.add_account(account).await;
        }
        let meta = self.meta_for(account, Some(class)).await?;
        if meta.owner.is_some() || !self.0.leads(account.as_str()) {
            return Err(NodeError::Unavailable);
        }
        Ok(())
    }

    async fn client(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
    ) -> Result<(Arc<dyn AliasService>, ServiceInfo, Connection), NodeError> {
        let core = &*self.0;
        let connector = core.aliases.connector(kind)?;
        let connection = load(core, account, kind)
            .await?
            .ok_or(NodeError::NotFound)?;
        let secret = credential(core, account, kind).await?;
        let service = connector.connect(&secret).map_err(api_aliases::error)?;
        Ok((service, connector.info().clone(), connection))
    }

    async fn failed(&self, account: &AccountId, kind: &ServiceKind, e: AliasError) -> NodeError {
        if let Some(h) = health_of(e) {
            let core = &*self.0;
            let _guard = core.aliases.lock.lock().await;
            if let Ok(Some(mut c)) = load(core, account, kind).await
                && c.health != h
            {
                c.health = h;
                let _ = store(core, account, &c).await;
            }
        }
        warn!(%account, service = %kind, error = %e, "an alias service call failed");
        api_aliases::error(e)
    }

    pub(crate) async fn alias_services_impl(&self) -> Result<Vec<ServiceInfo>, NodeError> {
        Ok(self.0.aliases.infos())
    }

    pub(crate) async fn connect_alias_service_impl(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
        secret: Secret,
    ) -> Result<AliasConnection, NodeError> {
        self.led(account, CommandClass::AliasConnect).await?;
        check::credential(&secret).map_err(|_| NodeError::InvalidInput)?;
        let core = &*self.0;
        let connector = core.aliases.connector(kind)?;
        let _op = core.aliases.op(account, kind).await;
        let service = connector.connect(&secret).map_err(api_aliases::error)?;
        let limits = service.limits().await.map_err(api_aliases::error)?;
        let (aliases, truncated) = if connector.info().capabilities.list {
            read_all(&*service).await.map_err(api_aliases::error)?
        } else {
            (Vec::new(), false)
        };
        let now = core.clock.now_ms();
        let _guard = core.aliases.lock.lock().await;
        let kept = if connector.info().capabilities.list {
            aliases
        } else {
            load(core, account, kind)
                .await?
                .map(|c| c.aliases)
                .unwrap_or_default()
        };
        let connection = Connection {
            v: FORMAT,
            service: kind.clone(),
            connected_at: now,
            refreshed_at: Some(now),
            limits: Some(limits),
            aliases: kept,
            truncated,
            health: AliasHealth::Ok,
            reverses: Vec::new(),
        };
        put_credential(core, account, kind, &secret).await?;
        store(core, account, &connection).await?;
        core.hub.send(rowboat_api::NodeEvent::AccountsChanged);
        info!(%account, service = %kind, aliases = connection.aliases.len(), "alias service connected");
        Ok(connection.summary(account))
    }

    pub(crate) async fn disconnect_alias_service_impl(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
    ) -> Result<bool, NodeError> {
        self.led(account, CommandClass::AliasConnect).await?;
        let core = &*self.0;
        let _op = core.aliases.op(account, kind).await;
        let _guard = core.aliases.lock.lock().await;
        let had = core
            .local
            .control
            .get(&core.tenant, &record_path(account, kind))
            .await
            .map_err(errors::storage)?
            .is_some();
        delete_path(core, &credential_path(account, kind)).await?;
        delete_path(core, &record_path(account, kind)).await?;
        if had {
            core.hub.send(rowboat_api::NodeEvent::AccountsChanged);
        }
        Ok(had)
    }

    pub(crate) async fn alias_connections_impl(
        &self,
        account: Option<&AccountId>,
    ) -> Result<Vec<AliasConnection>, NodeError> {
        self.unlocked()?;
        let accounts = match account {
            Some(a) => {
                self.meta_for(a, None).await?;
                vec![a.clone()]
            }
            None => {
                let mut all: Vec<AccountId> = crate::api::all_metas(&self.0)
                    .await?
                    .into_iter()
                    .filter(|m| !m.removing)
                    .map(|m| m.account)
                    .collect();
                all.sort();
                all
            }
        };
        let mut out = Vec::new();
        for a in accounts {
            for c in connections(&self.0, &a).await? {
                out.push(c.summary(&a));
            }
        }
        Ok(out)
    }

    pub(crate) async fn refresh_aliases_impl(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
    ) -> Result<AliasConnection, NodeError> {
        self.led(account, CommandClass::AliasRefresh).await?;
        let _op = self.0.aliases.op(account, kind).await;
        let (service, info, _) = self.client(account, kind).await?;
        let limits = match service.limits().await {
            Ok(l) => l,
            Err(e) => return Err(self.failed(account, kind, e).await),
        };
        let listed = if info.capabilities.list {
            match read_all(&*service).await {
                Ok(l) => Some(l),
                Err(e) => return Err(self.failed(account, kind, e).await),
            }
        } else {
            None
        };
        let core = &*self.0;
        let _guard = core.aliases.lock.lock().await;
        let mut c = load(core, account, kind)
            .await?
            .ok_or(NodeError::NotFound)?;
        if let Some((aliases, truncated)) = listed {
            c.aliases = aliases;
            c.truncated = truncated;
            c.forget_reverses_of_gone_aliases();
        }
        c.limits = Some(limits);
        c.refreshed_at = Some(core.clock.now_ms());
        c.health = AliasHealth::Ok;
        store(core, account, &c).await?;
        Ok(c.summary(account))
    }

    pub(crate) async fn list_aliases_impl(
        &self,
        account: &AccountId,
        kind: Option<&ServiceKind>,
    ) -> Result<Vec<AliasInfo>, NodeError> {
        self.unlocked()?;
        self.meta_for(account, None).await?;
        let core = &*self.0;
        let mut out = Vec::new();
        for c in connections(core, account).await? {
            if kind.is_some_and(|k| *k != c.service) {
                continue;
            }
            let info = core.aliases.connector(&c.service).ok().map(|x| x.info());
            out.extend(c.aliases.iter().map(|a| c.shown(account, a, info)));
        }
        out.sort_by(|a, b| (&a.address, &a.service).cmp(&(&b.address, &b.service)));
        Ok(out)
    }

    pub(crate) async fn create_alias_impl(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
        request: CreateAlias,
    ) -> Result<AliasInfo, NodeError> {
        rowboat_api::check::alias_request(&request)?;
        self.led(account, CommandClass::AliasCreate).await?;
        let _op = self.0.aliases.op(account, kind).await;
        let (service, info, _) = self.client(account, kind).await?;
        api_aliases::create(&info, &request)?;
        let alias = match service.create(&request).await {
            Ok(a) => a,
            Err(e) => return Err(self.failed(account, kind, e).await),
        };
        if let Err(e) = check::created(&request, &alias) {
            return Err(self.failed(account, kind, e).await);
        }
        self.kept(account, kind, &info, alias).await
    }

    async fn kept(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
        info: &ServiceInfo,
        alias: Alias,
    ) -> Result<AliasInfo, NodeError> {
        let core = &*self.0;
        let _guard = core.aliases.lock.lock().await;
        let mut c = load(core, account, kind)
            .await?
            .ok_or(NodeError::NotFound)?;
        c.keep(alias.clone());
        c.health = AliasHealth::Ok;
        store(core, account, &c).await?;
        Ok(c.shown(account, &alias, Some(info)))
    }

    pub(crate) async fn set_alias_enabled_impl(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
        id: &AliasId,
        enabled: bool,
    ) -> Result<AliasInfo, NodeError> {
        self.led(account, CommandClass::AliasUpdate).await?;
        let _op = self.0.aliases.op(account, kind).await;
        let (service, info, _) = self.client(account, kind).await?;
        if !info.capabilities.enable {
            return Err(NodeError::Unsupported);
        }
        let alias = match service.set_enabled(id, enabled).await {
            Ok(a) => a,
            Err(e) => return Err(self.failed(account, kind, e).await),
        };
        if let Err(e) = check::toggled(id, enabled, &alias) {
            return Err(self.failed(account, kind, e).await);
        }
        self.kept(account, kind, &info, alias).await
    }

    pub(crate) async fn delete_alias_impl(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
        id: &AliasId,
    ) -> Result<bool, NodeError> {
        self.led(account, CommandClass::AliasDelete).await?;
        let _op = self.0.aliases.op(account, kind).await;
        let (service, info, _) = self.client(account, kind).await?;
        if !info.capabilities.delete {
            return Err(NodeError::Unsupported);
        }
        let at_service = match service.delete(id).await {
            Ok(()) => true,
            Err(AliasError::NotFound) => false,
            Err(e) => return Err(self.failed(account, kind, e).await),
        };
        let core = &*self.0;
        let _guard = core.aliases.lock.lock().await;
        let mut c = load(core, account, kind)
            .await?
            .ok_or(NodeError::NotFound)?;
        let before = c.aliases.len();
        c.aliases.retain(|a| &a.id != id);
        c.reverses.retain(|r| &r.alias != id);
        let here = c.aliases.len() != before;
        store(core, account, &c).await?;
        Ok(at_service || here)
    }

    /// Whether the node can account for `address` as a reverse address of `alias`: remembered
    /// from the service or from an earlier forward, or named in `From` by a forward through the
    /// alias that the service is shown to have forwarded (then remembered).
    async fn accounted(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
        connection: &Connection,
        alias: &Alias,
        address: &AliasAddress,
    ) -> Result<bool, NodeError> {
        if connection.remembers(&alias.id, address) {
            return Ok(true);
        }
        if !forward_named(&self.0, account, kind, &alias.address, address).await? {
            return Ok(false);
        }
        self.remember(account, kind, &alias.id, address).await?;
        Ok(true)
    }

    async fn remember(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
        alias: &AliasId,
        address: &AliasAddress,
    ) -> Result<(), NodeError> {
        let core = &*self.0;
        let _guard = core.aliases.lock.lock().await;
        let Some(mut c) = load(core, account, kind).await? else {
            return Ok(());
        };
        if !c.aliases.iter().any(|a| &a.id == alias) || c.remembers(alias, address) {
            return Ok(());
        }
        c.remember(alias, address);
        store(core, account, &c).await
    }

    pub(crate) async fn alias_reply_address_impl(
        &self,
        account: &AccountId,
        kind: &ServiceKind,
        id: &AliasId,
        recipient: &EmailAddress,
    ) -> Result<EmailAddress, NodeError> {
        self.led(account, CommandClass::Send).await?;
        let recipient =
            AliasAddress::new_reverse(recipient.as_str()).map_err(|_| NodeError::InvalidInput)?;
        let (service, info, connection) = self.client(account, kind).await?;
        let alias = connection
            .aliases
            .iter()
            .find(|a| &a.id == id)
            .ok_or(NodeError::NotFound)?;
        if !alias.enabled {
            return Err(NodeError::InvalidInput);
        }
        let mode = connection.reply(Some(&info));
        if mode == ReplyMode::None {
            return Err(NodeError::Unsupported);
        }
        let core = &*self.0;
        let connector = core.aliases.connector(kind)?.clone();
        let all = connections(core, account).await?;
        if is_known_alias(&all, &recipient) {
            return Err(NodeError::InvalidInput);
        }
        if check::is_reverse(&*connector, &recipient) {
            return if self
                .accounted(account, kind, &connection, alias, &recipient)
                .await?
            {
                EmailAddress::new(recipient.as_str())
            } else {
                Err(NodeError::InvalidInput)
            };
        }
        if !recipient.is_ordinary() {
            return Err(NodeError::InvalidInput);
        }
        if mode != ReplyMode::ReverseLookup {
            return Err(NodeError::Unsupported);
        }
        let got = match service.reverse_address(id, &recipient).await {
            Ok(a) => a,
            Err(e) => return Err(self.failed(account, kind, e).await),
        };
        let checked = check::reverse(&info, &recipient, &got).and_then(|()| {
            if check::is_reverse(&*connector, &got) && !is_known_alias(&all, &got) {
                Ok(())
            } else {
                Err(AliasError::Malformed)
            }
        });
        if let Err(e) = checked {
            return Err(self.failed(account, kind, e).await);
        }
        self.remember(account, kind, id, &got).await?;
        EmailAddress::new(got.as_str())
    }

    pub(crate) async fn send_from_alias_impl(
        &self,
        draft: Draft,
        kind: &ServiceKind,
        id: &AliasId,
    ) -> Result<SendQueued, NodeError> {
        rowboat_api::check::sendable(&draft)?;
        let account = draft.account.clone();
        self.led(&account, CommandClass::Send).await?;
        let core = &*self.0;
        let connector = core.aliases.connector(kind)?.clone();
        let info = connector.info().clone();
        let connection = load(core, &account, kind)
            .await?
            .ok_or(NodeError::NotFound)?;
        let alias = connection
            .aliases
            .iter()
            .find(|a| &a.id == id)
            .ok_or(NodeError::NotFound)?;
        if !alias.enabled {
            return Err(NodeError::InvalidInput);
        }
        if connection.reply(Some(&info)) == ReplyMode::None {
            return Err(NodeError::Unsupported);
        }
        let meta = self.meta_for(&account, Some(CommandClass::Send)).await?;
        let own = AliasAddress::new(meta.address.as_str()).map_err(|_| NodeError::InvalidInput)?;
        if !alias.mailboxes.is_empty() && !alias.mailboxes.contains(&own) {
            return Err(NodeError::InvalidInput);
        }
        let all = connections(core, &account).await?;
        for r in draft
            .to
            .iter()
            .chain(draft.cc.iter())
            .chain(draft.bcc.iter())
        {
            let a = AliasAddress::new_reverse(r.address.as_str())
                .map_err(|_| NodeError::InvalidInput)?;
            let through_service = !is_known_alias(&all, &a)
                && check::is_reverse(&*connector, &a)
                && self
                    .accounted(&account, kind, &connection, alias, &a)
                    .await?;
            if !through_service {
                return Err(NodeError::InvalidInput);
            }
        }
        rowboat_api::NodeApi::send(self, draft).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alias(n: usize, boxes: usize) -> Alias {
        Alias {
            id: AliasId::new(format!("id{n:06}")).unwrap(),
            address: AliasAddress::new(format!("a{n:06}@relay.example.net")).unwrap(),
            enabled: true,
            note: Some("n".repeat(200)),
            mailboxes: (0..boxes)
                .map(|i| {
                    AliasAddress::new(format!("{}{i:02}@example.com", "m".repeat(60))).unwrap()
                })
                .collect(),
            created_at: Some(0),
        }
    }

    fn connection(aliases: Vec<Alias>) -> Connection {
        Connection {
            v: FORMAT,
            service: ServiceKind::new("memory").unwrap(),
            connected_at: 0,
            refreshed_at: None,
            limits: None,
            aliases,
            truncated: false,
            health: AliasHealth::Ok,
            reverses: Vec::new(),
        }
    }

    #[test]
    fn the_largest_list_is_cut_to_a_record_that_reads_back() {
        let big = connection((0..MAX_KEPT_ALIASES).map(|n| alias(n, 16)).collect());
        assert!(serde_json::to_vec(&big).unwrap().len() > MAX_RECORD);
        let bytes = encode_bounded(&big).unwrap();
        assert!(bytes.len() <= MAX_RECORD);
        let back = Connection::decode(&bytes, &big.service).expect("reads back");
        assert!(back.truncated);
        assert!(!back.aliases.is_empty() && back.aliases.len() < big.aliases.len());
        let small = connection(vec![alias(1, 1)]);
        let back = Connection::decode(&encode_bounded(&small).unwrap(), &small.service).unwrap();
        assert!(!back.truncated);
        assert_eq!(back.aliases, small.aliases);
    }

    #[test]
    fn a_record_of_another_service_or_a_hostile_one_reads_as_absent() {
        let c = connection(vec![alias(1, 1)]);
        let bytes = serde_json::to_vec(&c).unwrap();
        assert!(Connection::decode(&bytes, &ServiceKind::new("other").unwrap()).is_none());
        let mut bad = c.clone();
        bad.aliases[0].note = Some("a\nb".into());
        assert!(Connection::decode(&serde_json::to_vec(&bad).unwrap(), &c.service).is_none());
        let mut dup = c;
        dup.v = 9;
        assert!(Connection::decode(&serde_json::to_vec(&dup).unwrap(), &dup.service).is_none());
        assert!(Connection::decode(b"\xff{", &dup.service).is_none());
    }

    #[test]
    fn remembered_reverse_addresses_are_bounded_and_follow_their_alias() {
        let mut c = connection(vec![alias(1, 0)]);
        let id = c.aliases[0].id.clone();
        for n in 0..MAX_REVERSES + 5 {
            c.remember(
                &id,
                &AliasAddress::new(format!("r{n}.x@reply.relay.example.net")).unwrap(),
            );
        }
        assert_eq!(c.reverses.len(), MAX_REVERSES);
        let first = AliasAddress::new("r0.x@reply.relay.example.net").unwrap();
        let last =
            AliasAddress::new(format!("r{}.x@reply.relay.example.net", MAX_REVERSES + 4)).unwrap();
        assert!(!c.remembers(&id, &first), "the oldest went first");
        assert!(c.remembers(&id, &last));
        assert!(!c.remembers(&AliasId::new("other").unwrap(), &last));
        let back = Connection::decode(&encode_bounded(&c).unwrap(), &c.service).unwrap();
        assert_eq!(back.reverses, c.reverses);
        let mut over = c.clone();
        over.reverses.push(over.reverses[0].clone());
        assert!(
            Connection::decode(&serde_json::to_vec(&over).unwrap(), &c.service).is_none(),
            "a record with too many reverse addresses reads as absent"
        );
        c.aliases.clear();
        c.forget_reverses_of_gone_aliases();
        assert!(c.reverses.is_empty());
    }

    #[test]
    fn via_tags_need_the_receivers_own_field() {
        let info = rowboat_aliases_memory_info();
        let pass = ReceiverAuth {
            dkim_pass: vec!["relay.example.net".into()],
        };
        assert_eq!(
            via_tags(std::slice::from_ref(&info), &pass),
            vec!["alias.via.memory"]
        );
        assert!(via_tags(&[info], &ReceiverAuth::default()).is_empty());
    }

    fn rowboat_aliases_memory_info() -> ServiceInfo {
        ServiceInfo {
            kind: ServiceKind::new("memory").unwrap(),
            name: "Memory".into(),
            capabilities: rowboat_aliases::Capabilities {
                list: true,
                create_random: true,
                create_custom: false,
                enable: true,
                delete: true,
                notes: false,
                reply: ReplyMode::None,
            },
            forwarding_domains: vec!["relay.example.net".into()],
            reply_domains: vec![],
            recipient_header: None,
            custom_domains: vec![],
        }
    }

    enum Change {
        Insert,
        Delete,
    }

    struct Shifting {
        aliases: std::sync::Mutex<Vec<Alias>>,
        size: usize,
        change: std::sync::Mutex<Option<(usize, Change)>>,
        extra: std::sync::atomic::AtomicUsize,
        lists: std::sync::atomic::AtomicUsize,
    }

    impl Shifting {
        fn new(n: usize, size: usize, change: Option<(usize, Change)>) -> Self {
            Self {
                aliases: std::sync::Mutex::new((0..n).rev().map(|i| alias(i, 0)).collect()),
                size,
                change: std::sync::Mutex::new(change),
                extra: std::sync::atomic::AtomicUsize::new(900_000),
                lists: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl AliasService for Shifting {
        async fn limits(&self) -> Result<rowboat_aliases::Limits, AliasError> {
            Ok(rowboat_aliases::Limits::default())
        }

        async fn list(
            &self,
            after: Option<&PageToken>,
        ) -> Result<rowboat_aliases::AliasPage, AliasError> {
            self.lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let page: usize = after.map_or(0, |t| t.as_str().parse().unwrap());
            {
                let mut change = self.change.lock().unwrap();
                if change.as_ref().is_some_and(|(at, _)| *at == page) {
                    let mut all = self.aliases.lock().unwrap();
                    match change.take().unwrap().1 {
                        Change::Insert => {
                            let n = self.extra.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            all.insert(0, alias(n, 0));
                        }
                        Change::Delete => {
                            all.remove(0);
                        }
                    }
                }
            }
            let all = self.aliases.lock().unwrap();
            let aliases: Vec<Alias> = all
                .iter()
                .skip(page * self.size)
                .take(self.size)
                .cloned()
                .collect();
            let next =
                (!aliases.is_empty()).then(|| PageToken::new((page + 1).to_string()).unwrap());
            Ok(rowboat_aliases::AliasPage {
                aliases,
                next,
                total: Some(u32::try_from(all.len()).unwrap()),
            })
        }

        async fn create(&self, _: &CreateAlias) -> Result<Alias, AliasError> {
            Err(AliasError::Unsupported)
        }

        async fn set_enabled(&self, _: &AliasId, _: bool) -> Result<Alias, AliasError> {
            Err(AliasError::Unsupported)
        }

        async fn delete(&self, _: &AliasId) -> Result<(), AliasError> {
            Err(AliasError::Unsupported)
        }

        async fn reverse_address(
            &self,
            _: &AliasId,
            _: &AliasAddress,
        ) -> Result<AliasAddress, AliasError> {
            Err(AliasError::Unsupported)
        }
    }

    #[tokio::test]
    async fn an_alias_created_while_listing_neither_fails_nor_hides_one() {
        let s = Shifting::new(45, 20, Some((1, Change::Insert)));
        let (got, truncated) = read_all(&s).await.unwrap();
        assert_eq!(got.len(), 46);
        assert!(!truncated);
        let ids: std::collections::BTreeSet<_> = got.iter().map(|a| a.id.clone()).collect();
        assert_eq!(ids.len(), 46);
    }

    #[tokio::test]
    async fn an_alias_deleted_while_listing_is_noticed() {
        let s = Shifting::new(45, 20, Some((1, Change::Delete)));
        let (got, truncated) = read_all(&s).await.unwrap();
        assert_eq!(got.len(), 44);
        assert!(!truncated);
        assert!(!got.iter().any(|a| a.id.as_str() == "id000044"));
    }

    #[tokio::test]
    async fn a_list_that_keeps_changing_is_marked_truncated() {
        struct Restless(Shifting);
        #[async_trait::async_trait]
        impl AliasService for Restless {
            async fn limits(&self) -> Result<rowboat_aliases::Limits, AliasError> {
                self.0.limits().await
            }
            async fn list(
                &self,
                after: Option<&PageToken>,
            ) -> Result<rowboat_aliases::AliasPage, AliasError> {
                if after.is_some_and(|t| t.as_str() == "1") {
                    *self.0.change.lock().unwrap() = Some((1, Change::Delete));
                }
                self.0.list(after).await
            }
            async fn create(&self, r: &CreateAlias) -> Result<Alias, AliasError> {
                self.0.create(r).await
            }
            async fn set_enabled(&self, a: &AliasId, e: bool) -> Result<Alias, AliasError> {
                self.0.set_enabled(a, e).await
            }
            async fn delete(&self, a: &AliasId) -> Result<(), AliasError> {
                self.0.delete(a).await
            }
            async fn reverse_address(
                &self,
                a: &AliasId,
                r: &AliasAddress,
            ) -> Result<AliasAddress, AliasError> {
                self.0.reverse_address(a, r).await
            }
        }
        let s = Restless(Shifting::new(45, 20, None));
        let (got, truncated) = read_all(&s).await.unwrap();
        assert!(truncated);
        assert!(!got.is_empty());
        assert!(s.0.lists.load(std::sync::atomic::Ordering::SeqCst) <= 8);
    }

    #[tokio::test]
    async fn a_steady_list_is_read_once() {
        let s = Shifting::new(45, 20, None);
        let (got, truncated) = read_all(&s).await.unwrap();
        assert_eq!((got.len(), truncated), (45, false));
        assert_eq!(s.lists.load(std::sync::atomic::Ordering::SeqCst), 4);
    }
}
