//! addy.io (formerly AnonAddy) as an alias service, over its public HTTP API (app.addy.io/docs):
//! a bearer API key, aliases listed up to 100 to a page, random and custom aliases, activation
//! and deactivation, deletion, and replies through addy.io's reverse form
//! `alias+recipient=domain@alias-domain`, which the connector builds itself for any recipient
//! (`ReplyMode::ReverseLookup`; replies need a paid plan, see [`Limits::replies`]).
//!
//! Every answer is read through [`fuzz_answers`]' decoders and checked against the contract
//! before it is returned. Ids are addy.io's UUIDs; anything but letters, digits and `-` is
//! `NotFound` without a request.

mod wire;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rowboat_aliases::{
    Alias, AliasAddress, AliasConnector, AliasError, AliasId, AliasMode, AliasPage, AliasService,
    Capabilities, CreateAlias, Limits, PageToken, ReplyMode, Secret, ServiceInfo, ServiceKind,
    check, domain_ok, under,
};
use rowboat_aliases_http::{Answer, Failure, Header, Http, Method};

/// addy.io's hosted service.
pub const DEFAULT_ENDPOINT: &str = "https://app.addy.io";
/// The kind this connector reports.
pub const KIND: &str = "addy";
/// The shared domain random aliases use when the account names no default.
pub const DEFAULT_RANDOM_DOMAIN: &str = "anonaddy.me";
/// addy.io's own domains: forwarded mail is signed under them and aliases (with their reverse
/// addresses) live under them and their username subdomains.
pub const DEFAULT_DOMAINS: [&str; 3] = ["addy.io", "anonaddy.com", "anonaddy.me"];
/// Aliases asked for per page (addy.io's maximum).
pub const PAGE_SIZE: usize = 100;
/// The highest page number a token may name.
pub const MAX_PAGE_NUMBER: u32 = 100_000;
/// Most bytes of an alias id.
pub const MAX_ID: usize = 64;

/// Where the connector reaches addy.io and what it trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddyConfig {
    /// The API's base URL; [`DEFAULT_ENDPOINT`], or a self-hosted instance.
    pub endpoint: String,
    /// Each request's limit.
    pub timeout: Duration,
    /// The DKIM domains of forwarded mail.
    pub forwarding_domains: Vec<String>,
    /// The domains aliases that can send replies live under; reverse addresses are built only
    /// for aliases under one of them.
    pub reply_domains: Vec<String>,
    /// Count replies as part of every plan (a self-hosted instance has no subscriptions).
    pub replies_without_subscription: bool,
}

impl Default for AddyConfig {
    fn default() -> Self {
        let domains: Vec<String> = DEFAULT_DOMAINS.iter().map(|d| (*d).to_owned()).collect();
        Self {
            endpoint: DEFAULT_ENDPOINT.to_owned(),
            timeout: Duration::from_secs(15),
            forwarding_domains: domains.clone(),
            reply_domains: domains,
            replies_without_subscription: false,
        }
    }
}

/// Why the connector could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SetupError {
    /// The endpoint is not HTTPS (or HTTP on loopback), or a domain list fails the contract's
    /// checks.
    #[error("invalid addy.io configuration")]
    Config,
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Client,
}

/// The connector. Cheap to clone; clones share one HTTP client.
#[derive(Clone)]
pub struct Addy {
    info: Arc<ServiceInfo>,
    http: Http,
    replies_without_subscription: bool,
}

/// The description for the domains of `config`: every capability, notes (addy.io's
/// descriptions), replies by reverse lookup, custom aliases on any domain the account has.
pub fn info(config: &AddyConfig) -> ServiceInfo {
    ServiceInfo {
        kind: ServiceKind::new(KIND).expect("a valid kind"),
        name: "addy.io".into(),
        capabilities: Capabilities {
            list: true,
            create_random: true,
            create_custom: true,
            enable: true,
            delete: true,
            notes: true,
            reply: ReplyMode::ReverseLookup,
        },
        forwarding_domains: config.forwarding_domains.clone(),
        reply_domains: config.reply_domains.clone(),
        recipient_header: None,
        custom_domains: Vec::new(),
    }
}

impl Addy {
    /// A connector for `config`.
    pub fn new(config: AddyConfig) -> Result<Self, SetupError> {
        let info = info(&config);
        check::info(&info).map_err(|_| SetupError::Config)?;
        let http = Http::new(&config.endpoint, config.timeout).map_err(|e| match e {
            rowboat_aliases_http::Setup::Endpoint => SetupError::Config,
            rowboat_aliases_http::Setup::Client => SetupError::Client,
        })?;
        Ok(Self {
            info: Arc::new(info),
            http,
            replies_without_subscription: config.replies_without_subscription,
        })
    }
}

/// Whether `local` is in addy.io's reverse form `alias+recipient=domain`: a `+` with a `=`
/// somewhere after it, and something before the `+`.
pub fn reverse_form(local: &str) -> bool {
    local
        .split_once('+')
        .is_some_and(|(alias, rest)| !alias.is_empty() && rest.contains('='))
}

/// The reverse address that sends to `recipient` from `alias`, or `None` when addy.io's form
/// cannot carry it (an alias with `+` or `=`, a recipient with `=`, or a result over
/// [`rowboat_aliases::MAX_REVERSE_LOCAL`] or [`rowboat_aliases::MAX_ADDRESS`] bytes).
pub fn reverse_for(alias: &AliasAddress, recipient: &AliasAddress) -> Option<AliasAddress> {
    let local = alias.local_part();
    if local.contains(['+', '=']) || recipient.local_part().contains('=') {
        return None;
    }
    let reverse = format!("{local}+{}={}", recipient.local_part(), recipient.domain());
    AliasAddress::reverse_from_parts(&reverse, alias.domain()).ok()
}

fn local_ok(local: &str) -> bool {
    !local.contains(['+', '='])
}

impl AliasConnector for Addy {
    fn info(&self) -> &ServiceInfo {
        &self.info
    }

    fn connect(&self, credential: &Secret) -> Result<Arc<dyn AliasService>, AliasError> {
        check::credential(credential)?;
        let mut bearer = b"Bearer ".to_vec();
        bearer.extend_from_slice(credential.expose());
        let key = Header::sensitive(&bearer).ok_or(AliasError::InvalidInput)?;
        Ok(Arc::new(Client {
            info: self.info.clone(),
            http: self.http.clone(),
            key,
            requested_with: Header::plain("XMLHttpRequest").expect("a plain value"),
            replies_without_subscription: self.replies_without_subscription,
        }))
    }

    fn is_reverse(&self, address: &AliasAddress) -> bool {
        self.info
            .reply_domains
            .iter()
            .any(|d| under(address.domain(), d))
            && reverse_form(address.local_part())
    }
}

struct Client {
    info: Arc<ServiceInfo>,
    http: Http,
    key: Header,
    requested_with: Header,
    replies_without_subscription: bool,
}

fn failure(f: Failure) -> AliasError {
    match f {
        Failure::Unreachable | Failure::ServerError => AliasError::Unreachable,
        Failure::Unauthorized => AliasError::AuthFailed,
        Failure::Throttled(s) => AliasError::Throttled {
            retry_after_secs: s,
        },
        Failure::TooLarge => AliasError::Malformed,
        Failure::BadPath => AliasError::InvalidInput,
    }
}

fn path_id(id: &AliasId) -> Result<&str, AliasError> {
    let s = id.as_str();
    if s.is_empty()
        || s.len() > MAX_ID
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(AliasError::NotFound);
    }
    Ok(s)
}

fn other(status: u16) -> AliasError {
    match status {
        404 => AliasError::NotFound,
        _ => AliasError::Refused,
    }
}

impl Client {
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<Answer, AliasError> {
        self.http
            .call(
                method,
                path,
                &[
                    ("authorization", &self.key),
                    ("x-requested-with", &self.requested_with),
                ],
                body.map(|b| b.to_string()),
            )
            .await
            .map_err(failure)
    }

    async fn account(&self) -> Result<wire::Account, AliasError> {
        let a = self
            .call(Method::Get, "/api/v1/account-details", None)
            .await?;
        match a.status {
            200 => wire::account(&a.body),
            _ => Err(AliasError::Refused),
        }
    }

    async fn get_alias(&self, id: &str) -> Result<Alias, AliasError> {
        let a = self
            .call(Method::Get, &format!("/api/v1/aliases/{id}"), None)
            .await?;
        match a.status {
            200 => self.one(id, &a.body),
            s => Err(other(s)),
        }
    }

    fn one(&self, id: &str, body: &[u8]) -> Result<Alias, AliasError> {
        let alias = wire::one(body)?;
        if alias.id.as_str() != id {
            return Err(AliasError::Malformed);
        }
        Ok(alias)
    }

    fn is_reverse(&self, address: &AliasAddress) -> bool {
        check::is_reverse_address(&self.info, address) && reverse_form(address.local_part())
    }
}

#[async_trait]
impl AliasService for Client {
    async fn limits(&self) -> Result<Limits, AliasError> {
        let account = self.account().await?;
        let max = account.shared_limit.filter(|l| *l > 0);
        let paid = account
            .subscription
            .as_deref()
            .is_some_and(|s| !s.is_empty() && s != "free");
        Ok(Limits {
            max_aliases: max,
            used: max.and(account.shared_count),
            replies: paid || self.replies_without_subscription,
        })
    }

    async fn list(&self, after: Option<&PageToken>) -> Result<AliasPage, AliasError> {
        let page: u32 = match after {
            None => 1,
            Some(t) => {
                let s = t.as_str();
                if s.is_empty() || s.len() > 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(AliasError::InvalidInput);
                }
                let n: u32 = s.parse().map_err(|_| AliasError::InvalidInput)?;
                if !(2..=MAX_PAGE_NUMBER).contains(&n) {
                    return Err(AliasError::InvalidInput);
                }
                n
            }
        };
        let a = self
            .call(
                Method::Get,
                &format!("/api/v1/aliases?page%5Bnumber%5D={page}&page%5Bsize%5D={PAGE_SIZE}"),
                None,
            )
            .await?;
        if a.status != 200 {
            return Err(AliasError::Refused);
        }
        let got = wire::page(&a.body)?;
        if got.current_page != page {
            return Err(AliasError::Malformed);
        }
        let next = if got.current_page < got.last_page && page < MAX_PAGE_NUMBER {
            Some(PageToken::new((page + 1).to_string())?)
        } else {
            None
        };
        let out = AliasPage {
            aliases: got.aliases,
            next,
            total: got.total,
        };
        check::page(&out, after)?;
        Ok(out)
    }

    async fn create(&self, request: &CreateAlias) -> Result<Alias, AliasError> {
        check::create(&self.info, request)?;
        let mut body = serde_json::Map::new();
        if let Some(n) = &request.note {
            body.insert("description".into(), n.clone().into());
        }
        match &request.mode {
            AliasMode::Random => {
                let account = self.account().await?;
                let domain = account
                    .default_alias_domain
                    .filter(|d| domain_ok(d))
                    .unwrap_or_else(|| DEFAULT_RANDOM_DOMAIN.to_owned());
                body.insert("domain".into(), domain.into());
                body.insert("format".into(), "random_characters".into());
            }
            AliasMode::Custom { local_part, domain } => {
                if !local_ok(local_part) {
                    return Err(AliasError::InvalidInput);
                }
                body.insert("domain".into(), domain.clone().into());
                body.insert("format".into(), "custom".into());
                body.insert("local_part".into(), local_part.clone().into());
            }
        }
        let a = match self
            .call(
                Method::Post,
                "/api/v1/aliases",
                Some(serde_json::Value::Object(body)),
            )
            .await
        {
            Err(AliasError::Throttled {
                retry_after_secs: None,
            }) => return Err(AliasError::LimitReached),
            other => other?,
        };
        match a.status {
            200 | 201 => {}
            422 if wire::local_part_refused(&a.body) => return Err(AliasError::Taken),
            _ => return Err(AliasError::Refused),
        }
        let parsed = wire::one(&a.body);
        let refusal = match &parsed {
            Ok(alias)
                if check::created(request, alias).is_ok() && !self.is_reverse(&alias.address) =>
            {
                return parsed;
            }
            Ok(alias)
                if matches!(request.mode, AliasMode::Custom { .. })
                    && alias.enabled
                    && !self.is_reverse(&alias.address) =>
            {
                AliasError::Refused
            }
            _ => AliasError::Malformed,
        };
        let Some(id) = wire::created_id(&a.body) else {
            return Err(refusal);
        };
        let gone = self
            .call(Method::Delete, &format!("/api/v1/aliases/{id}"), None)
            .await;
        match gone.map(|g| g.status) {
            Ok(200 | 204 | 404) => Err(refusal),
            Err(t @ AliasError::Throttled { .. }) => Err(t),
            _ => Err(AliasError::Unreachable),
        }
    }

    async fn set_enabled(&self, alias: &AliasId, enabled: bool) -> Result<Alias, AliasError> {
        let id = path_id(alias)?;
        if enabled {
            let a = self
                .call(
                    Method::Post,
                    "/api/v1/active-aliases",
                    Some(serde_json::json!({ "id": id })),
                )
                .await?;
            match a.status {
                200 | 201 => {
                    let got = self.one(id, &a.body)?;
                    check::toggled(alias, true, &got)?;
                    Ok(got)
                }
                404 | 422 => Err(AliasError::NotFound),
                _ => Err(AliasError::Refused),
            }
        } else {
            let a = self
                .call(
                    Method::Delete,
                    &format!("/api/v1/active-aliases/{id}"),
                    None,
                )
                .await?;
            match a.status {
                200 | 204 => {
                    let got = self.get_alias(id).await?;
                    check::toggled(alias, false, &got)?;
                    Ok(got)
                }
                s => Err(other(s)),
            }
        }
    }

    async fn delete(&self, alias: &AliasId) -> Result<(), AliasError> {
        let id = path_id(alias)?;
        let a = self
            .call(Method::Delete, &format!("/api/v1/aliases/{id}"), None)
            .await?;
        match a.status {
            200 | 204 => Ok(()),
            s => Err(other(s)),
        }
    }

    async fn reverse_address(
        &self,
        alias: &AliasId,
        recipient: &AliasAddress,
    ) -> Result<AliasAddress, AliasError> {
        let id = path_id(alias)?;
        let found = self.get_alias(id).await?;
        if !check::is_reverse_address(&self.info, &found.address) {
            return Err(AliasError::Unsupported);
        }
        if found.address.local_part().contains(['+', '=']) {
            return Err(AliasError::Unsupported);
        }
        let reverse = reverse_for(&found.address, recipient).ok_or(AliasError::Unsupported)?;
        check::reverse(&self.info, recipient, &reverse)?;
        if !self.is_reverse(&reverse) {
            return Err(AliasError::Malformed);
        }
        Ok(reverse)
    }
}

/// Reads `body` with every decoder of the connector, for the fuzz target. Never panics.
#[doc(hidden)]
pub fn fuzz_answers(body: &[u8]) {
    let _ = wire::one(body);
    let _ = wire::page(body);
    let _ = wire::account(body);
    let _ = wire::local_part_refused(body);
    let _ = wire::created_id(body);
}

#[cfg(test)]
mod tests;
