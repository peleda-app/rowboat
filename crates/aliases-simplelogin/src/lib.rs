//! SimpleLogin as an alias service, over its public HTTP API (`docs/api.md` of
//! simple-login/app): the API key in the `Authentication` header, aliases listed 20 to a page,
//! random and custom aliases, a toggle for enabling, deletion, and reverse aliases through the
//! alias's contacts, so replies and new mail go out from the alias (`ReplyMode::ReverseLookup`).
//! A listing ends on the first empty page, whatever page size the service uses, and its first
//! and last pages carry the count of `/api/stats`.
//!
//! Every answer is read through [`fuzz_answers`]' decoders and checked against the contract
//! before it is returned. Ids are SimpleLogin's numeric alias ids; anything else is `NotFound`
//! without a request.

mod wire;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rowboat_aliases::{
    Alias, AliasAddress, AliasConnector, AliasError, AliasId, AliasMode, AliasPage, AliasService,
    Capabilities, CreateAlias, Limits, PageToken, ReplyMode, Secret, ServiceInfo, ServiceKind,
    check, under,
};
use rowboat_aliases_http::{Answer, Failure, Header, Http, Method};

/// SimpleLogin's hosted service.
pub const DEFAULT_ENDPOINT: &str = "https://app.simplelogin.io";
/// The kind this connector reports.
pub const KIND: &str = "simplelogin";
/// The domain SimpleLogin signs forwarded mail with and keeps reverse aliases under.
pub const DEFAULT_DOMAIN: &str = "simplelogin.co";
/// The highest page number a token may name.
pub const MAX_PAGE_ID: u32 = 100_000;
/// Most characters of a custom alias's prefix (SimpleLogin's own rule).
pub const MAX_PREFIX: usize = 40;

/// Where the connector reaches SimpleLogin and what it trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleLoginConfig {
    /// The API's base URL; [`DEFAULT_ENDPOINT`], or a self-hosted instance.
    pub endpoint: String,
    /// Each request's limit.
    pub timeout: Duration,
    /// The DKIM domains of forwarded mail.
    pub forwarding_domains: Vec<String>,
    /// The domains reverse aliases live under.
    pub reply_domains: Vec<String>,
}

impl Default for SimpleLoginConfig {
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_ENDPOINT.to_owned(),
            timeout: Duration::from_secs(15),
            forwarding_domains: vec![DEFAULT_DOMAIN.to_owned()],
            reply_domains: vec![DEFAULT_DOMAIN.to_owned()],
        }
    }
}

/// Why the connector could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SetupError {
    /// The endpoint is not HTTPS (or HTTP on loopback), or a domain list fails the contract's
    /// checks.
    #[error("invalid SimpleLogin configuration")]
    Config,
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Client,
}

/// The connector. Cheap to clone; clones share one HTTP client.
#[derive(Clone)]
pub struct SimpleLogin {
    info: Arc<ServiceInfo>,
    http: Http,
}

/// The description for the domains of `config`: every capability, notes, replies by reverse
/// lookup, custom aliases on any domain the account has a suffix for.
pub fn info(config: &SimpleLoginConfig) -> ServiceInfo {
    ServiceInfo {
        kind: ServiceKind::new(KIND).expect("a valid kind"),
        name: "SimpleLogin".into(),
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

impl SimpleLogin {
    /// A connector for `config`.
    pub fn new(config: SimpleLoginConfig) -> Result<Self, SetupError> {
        let info = info(&config);
        check::info(&info).map_err(|_| SetupError::Config)?;
        let http = Http::new(&config.endpoint, config.timeout).map_err(|e| match e {
            rowboat_aliases_http::Setup::Endpoint => SetupError::Config,
            rowboat_aliases_http::Setup::Client => SetupError::Client,
        })?;
        Ok(Self {
            info: Arc::new(info),
            http,
        })
    }
}

/// Whether `local` is in one of SimpleLogin's reverse-alias forms: `ra+…`, `reply+…`, or one
/// naming the contact (`…_at_…`).
pub fn reverse_form(local: &str) -> bool {
    local.strip_prefix("ra+").is_some_and(|r| !r.is_empty())
        || local.strip_prefix("reply+").is_some_and(|r| !r.is_empty())
        || local.contains("_at_")
}

fn prefix_ok(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= MAX_PREFIX
        && prefix.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        && !reverse_form(prefix)
}

impl AliasConnector for SimpleLogin {
    fn info(&self) -> &ServiceInfo {
        &self.info
    }

    fn connect(&self, credential: &Secret) -> Result<Arc<dyn AliasService>, AliasError> {
        check::credential(credential)?;
        let key = Header::sensitive(credential.expose()).ok_or(AliasError::InvalidInput)?;
        Ok(Arc::new(Client {
            info: self.info.clone(),
            http: self.http.clone(),
            key,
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

fn numeric(id: &AliasId) -> Result<u64, AliasError> {
    let s = id.as_str();
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AliasError::NotFound);
    }
    s.parse().map_err(|_| AliasError::NotFound)
}

fn other(status: u16) -> AliasError {
    match status {
        403 | 404 => AliasError::NotFound,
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
                &[("authentication", &self.key)],
                body.map(|b| b.to_string()),
            )
            .await
            .map_err(failure)
    }

    async fn get_alias(&self, id: u64) -> Result<Alias, AliasError> {
        let a = self
            .call(Method::Get, &format!("/api/aliases/{id}"), None)
            .await?;
        match a.status {
            200 => {
                let alias = wire::alias(&a.body)?;
                if alias.id.as_str() != id.to_string() {
                    return Err(AliasError::Malformed);
                }
                check::alias(&alias)?;
                Ok(alias)
            }
            s => Err(other(s)),
        }
    }

    async fn options(&self) -> Result<wire::Options, AliasError> {
        let a = self
            .call(Method::Get, "/api/v5/alias/options", None)
            .await?;
        match a.status {
            200 => wire::options(&a.body),
            _ => Err(AliasError::Refused),
        }
    }

    async fn refused_create(&self, status: u16) -> AliasError {
        match status {
            409 => AliasError::Taken,
            400 | 403 => match self.options().await {
                Ok(o) if !o.can_create => AliasError::LimitReached,
                Ok(_) => AliasError::Refused,
                Err(e) => e,
            },
            _ => AliasError::Refused,
        }
    }

    async fn default_mailbox(&self) -> Result<u64, AliasError> {
        let a = self.call(Method::Get, "/api/v2/mailboxes", None).await?;
        if a.status != 200 {
            return Err(AliasError::Refused);
        }
        let boxes = wire::mailboxes(&a.body)?;
        boxes
            .iter()
            .find(|m| m.default)
            .or(boxes.first())
            .map(|m| m.id)
            .ok_or(AliasError::Refused)
    }

    async fn created(&self, request: &CreateAlias, a: Answer) -> Result<Alias, AliasError> {
        let checked = wire::alias(&a.body).and_then(|alias| {
            check::created(request, &alias)?;
            if self.is_reverse(&alias.address) {
                return Err(AliasError::Malformed);
            }
            Ok(alias)
        });
        let e = match checked {
            Ok(alias) => return Ok(alias),
            Err(e) => e,
        };
        let Some(id) = wire::created_id(&a.body) else {
            return Err(e);
        };
        let gone = self
            .call(Method::Delete, &format!("/api/aliases/{id}"), None)
            .await;
        match gone.map(|g| g.status) {
            Ok(200 | 403 | 404) => Err(e),
            Err(t @ AliasError::Throttled { .. }) => Err(t),
            _ => Err(AliasError::Unreachable),
        }
    }

    async fn total(&self) -> Result<u32, AliasError> {
        let s = self.call(Method::Get, "/api/stats", None).await?;
        if s.status != 200 {
            return Err(AliasError::Refused);
        }
        Ok(wire::stats(&s.body)?.nb_alias)
    }

    fn is_reverse(&self, address: &AliasAddress) -> bool {
        check::is_reverse_address(&self.info, address) && reverse_form(address.local_part())
    }
}

#[async_trait]
impl AliasService for Client {
    async fn limits(&self) -> Result<Limits, AliasError> {
        let a = self.call(Method::Get, "/api/user_info", None).await?;
        if a.status != 200 {
            return Err(AliasError::Refused);
        }
        let user = wire::user(&a.body)?;
        let s = self.call(Method::Get, "/api/stats", None).await?;
        if s.status != 200 {
            return Err(AliasError::Refused);
        }
        let stats = wire::stats(&s.body)?;
        Ok(Limits {
            max_aliases: (!user.is_premium && !user.in_trial).then_some(user.max_alias_free_plan),
            used: Some(stats.nb_alias),
            replies: true,
        })
    }

    async fn list(&self, after: Option<&PageToken>) -> Result<AliasPage, AliasError> {
        let page: u32 = match after {
            None => 0,
            Some(t) => {
                let s = t.as_str();
                if s.is_empty() || s.len() > 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(AliasError::InvalidInput);
                }
                let n: u32 = s.parse().map_err(|_| AliasError::InvalidInput)?;
                if n == 0 || n > MAX_PAGE_ID {
                    return Err(AliasError::InvalidInput);
                }
                n
            }
        };
        let a = self
            .call(
                Method::Get,
                &format!("/api/v2/aliases?page_id={page}"),
                None,
            )
            .await?;
        if a.status != 200 {
            return Err(AliasError::Refused);
        }
        let aliases = wire::page(&a.body)?;
        let next = if aliases.is_empty() || page >= MAX_PAGE_ID {
            None
        } else {
            Some(PageToken::new((page + 1).to_string())?)
        };
        let total = if page == 0 || next.is_none() {
            Some(self.total().await?)
        } else {
            None
        };
        let out = AliasPage {
            aliases,
            next,
            total,
        };
        check::page(&out, after)?;
        Ok(out)
    }

    async fn create(&self, request: &CreateAlias) -> Result<Alias, AliasError> {
        check::create(&self.info, request)?;
        let mut body = serde_json::Map::new();
        if let Some(n) = &request.note {
            body.insert("note".into(), n.clone().into());
        }
        match &request.mode {
            AliasMode::Random => {
                let a = self
                    .call(
                        Method::Post,
                        "/api/alias/random/new",
                        Some(serde_json::Value::Object(body)),
                    )
                    .await?;
                match a.status {
                    200 | 201 => self.created(request, a).await,
                    s => Err(self.refused_create(s).await),
                }
            }
            AliasMode::Custom { local_part, domain } => {
                if !prefix_ok(local_part) {
                    return Err(AliasError::InvalidInput);
                }
                let options = self.options().await?;
                let wanted = format!("@{domain}");
                let suffix = options
                    .suffixes
                    .iter()
                    .find(|s| s.suffix == wanted)
                    .ok_or(AliasError::InvalidInput)?;
                if !options.can_create {
                    return Err(AliasError::LimitReached);
                }
                let mailbox = self.default_mailbox().await?;
                body.insert("alias_prefix".into(), local_part.clone().into());
                body.insert("signed_suffix".into(), suffix.signed_suffix.clone().into());
                body.insert("mailbox_ids".into(), vec![mailbox].into());
                let a = self
                    .call(
                        Method::Post,
                        "/api/v3/alias/custom/new",
                        Some(serde_json::Value::Object(body)),
                    )
                    .await?;
                match a.status {
                    200 | 201 => self.created(request, a).await,
                    s => Err(self.refused_create(s).await),
                }
            }
        }
    }

    async fn set_enabled(&self, alias: &AliasId, enabled: bool) -> Result<Alias, AliasError> {
        let id = numeric(alias)?;
        let mut current = self.get_alias(id).await?;
        for _ in 0..2 {
            if current.enabled == enabled {
                return Ok(current);
            }
            let a = self
                .call(Method::Post, &format!("/api/aliases/{id}/toggle"), None)
                .await?;
            if a.status != 200 {
                return Err(other(a.status));
            }
            current.enabled = wire::toggled(&a.body)?;
        }
        if current.enabled == enabled {
            Ok(current)
        } else {
            Err(AliasError::Malformed)
        }
    }

    async fn delete(&self, alias: &AliasId) -> Result<(), AliasError> {
        let id = numeric(alias)?;
        let a = self
            .call(Method::Delete, &format!("/api/aliases/{id}"), None)
            .await?;
        match a.status {
            200 if wire::deleted(&a.body)? => Ok(()),
            200 => Err(AliasError::Refused),
            s => Err(other(s)),
        }
    }

    async fn reverse_address(
        &self,
        alias: &AliasId,
        recipient: &AliasAddress,
    ) -> Result<AliasAddress, AliasError> {
        let id = numeric(alias)?;
        self.get_alias(id).await?;
        let a = self
            .call(
                Method::Post,
                &format!("/api/aliases/{id}/contacts"),
                Some(serde_json::json!({ "contact": recipient.as_str() })),
            )
            .await?;
        match a.status {
            200 | 201 => {
                let got = wire::contact(&a.body)?;
                check::reverse(&self.info, recipient, &got)?;
                if !self.is_reverse(&got) {
                    return Err(AliasError::Malformed);
                }
                Ok(got)
            }
            403 => Err(AliasError::Unsupported),
            404 => Err(AliasError::NotFound),
            _ => Err(AliasError::Refused),
        }
    }
}

/// Reads `body` with every decoder of the connector, for the fuzz target. Never panics.
#[doc(hidden)]
pub fn fuzz_answers(body: &[u8]) {
    let _ = wire::alias(body);
    let _ = wire::page(body);
    let _ = wire::user(body);
    let _ = wire::stats(body);
    let _ = wire::options(body);
    let _ = wire::mailboxes(body);
    let _ = wire::toggled(body);
    let _ = wire::deleted(body);
    let _ = wire::contact(body);
    let _ = wire::created_id(body);
}

#[cfg(test)]
mod tests;
