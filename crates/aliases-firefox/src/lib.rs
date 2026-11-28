//! Firefox Relay as an alias service, over its public HTTP API (relay.firefox.com/api/v1/docs):
//! an API key sent as `Authorization: Token …`, random masks (`relayaddresses`) and custom masks
//! on the person's `<subdomain>.mozmail.com` (`domainaddresses`, premium), enabling, disabling
//! and deleting them. Replies go to the address Relay names in a forward's `Reply-To`
//! (`replies@relay.firefox.com`, premium only), and Relay finds the mask and the correspondent
//! from the reply's threading headers: `ReplyMode::ReverseAddress`, without a lookup for new
//! correspondents.
//!
//! Relay answers whole lists without paging; the connector cuts them into pages by mask number
//! (tokens `r<n>`, `d<n>`: the masks numbered `n` and up), so masks deleted or added between
//! pages are neither skipped nor repeated. Ids are
//! `r<n>` for random masks and `d<n>` for custom ones, since Relay numbers the two separately;
//! anything else is `NotFound` without a request. Every answer is checked against the contract
//! before it is returned.

mod wire;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rowboat_aliases::{
    Alias, AliasAddress, AliasConnector, AliasError, AliasId, AliasMode, AliasPage, AliasService,
    Capabilities, CreateAlias, Limits, MAX_DOMAINS, MAX_PAGE, PageToken, ReplyMode, Secret,
    ServiceInfo, ServiceKind, check, domain_ok, under,
};
use rowboat_aliases_http::{Answer, Failure, Header, Http, Method};

/// Relay's hosted service.
pub const DEFAULT_ENDPOINT: &str = "https://relay.firefox.com";
/// The kind this connector reports.
pub const KIND: &str = "firefox";
/// The domains Relay's masks live under and forwarded mail is signed by.
pub const DEFAULT_DOMAINS: [&str; 2] = ["mozmail.com", "relay.firefox.com"];
/// The domain of Relay's reply address.
pub const DEFAULT_REPLY_DOMAIN: &str = "relay.firefox.com";
/// The local part of Relay's reply address.
pub const REPLY_LOCAL: &str = "replies";
/// The parent of the person's custom-mask subdomain.
pub const DEFAULT_SUBDOMAIN_PARENT: &str = "mozmail.com";
/// The free plan's mask limit (Relay's documented five).
pub const FREE_MASKS: u32 = 5;
/// Most characters of a mask's description at Relay.
pub const MAX_DESCRIPTION: usize = 64;
/// Most masks one of Relay's lists may hold.
pub const MAX_MASKS: usize = 1_000_000;

/// Where the connector reaches Relay and what it trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirefoxConfig {
    /// The API's base URL; [`DEFAULT_ENDPOINT`].
    pub endpoint: String,
    /// Each request's limit.
    pub timeout: Duration,
    /// The domains masks live under (a name under one counts); a mask elsewhere is `Malformed`.
    pub alias_domains: Vec<String>,
    /// The DKIM domains of forwarded mail.
    pub forwarding_domains: Vec<String>,
    /// The domain of the reply address `replies@…`.
    pub reply_domain: String,
    /// Custom masks are created on `<subdomain>.<subdomain_parent>`.
    pub subdomain_parent: String,
    /// The free plan's limit; `None` when the instance has none.
    pub free_masks: Option<u32>,
    /// Aliases per page, 1 to [`MAX_PAGE`].
    pub page_size: usize,
}

impl Default for FirefoxConfig {
    fn default() -> Self {
        let domains: Vec<String> = DEFAULT_DOMAINS.iter().map(|d| (*d).to_owned()).collect();
        Self {
            endpoint: DEFAULT_ENDPOINT.to_owned(),
            timeout: Duration::from_secs(15),
            alias_domains: domains.clone(),
            forwarding_domains: domains,
            reply_domain: DEFAULT_REPLY_DOMAIN.to_owned(),
            subdomain_parent: DEFAULT_SUBDOMAIN_PARENT.to_owned(),
            free_masks: Some(FREE_MASKS),
            page_size: MAX_PAGE,
        }
    }
}

/// Why the connector could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SetupError {
    /// The endpoint is not HTTPS (or HTTP on loopback), a domain fails the contract's checks, or
    /// the page size is out of range.
    #[error("invalid Firefox Relay configuration")]
    Config,
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Client,
}

/// Which of Relay's two mask lists an alias belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskKind {
    /// `relayaddresses`, ids `r<n>`.
    Random,
    /// `domainaddresses`, ids `d<n>`.
    Custom,
}

impl MaskKind {
    fn prefix(self) -> char {
        match self {
            MaskKind::Random => 'r',
            MaskKind::Custom => 'd',
        }
    }

    fn collection(self) -> &'static str {
        match self {
            MaskKind::Random => "relayaddresses",
            MaskKind::Custom => "domainaddresses",
        }
    }

    fn id(self, n: u64) -> String {
        format!("{}{n}", self.prefix())
    }
}

/// The connector's id for Relay's mask `n` of `kind`, and back: `None` unless it is `r` or `d`
/// followed by a decimal `u64` without a leading zero.
pub fn parse_id(id: &str) -> Option<(MaskKind, u64)> {
    let kind = match id.as_bytes().first()? {
        b'r' => MaskKind::Random,
        b'd' => MaskKind::Custom,
        _ => return None,
    };
    let digits = &id[1..];
    if digits.is_empty()
        || digits.len() > 20
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    digits.parse().ok().map(|n| (kind, n))
}

/// The connector. Cheap to clone; clones share one HTTP client.
#[derive(Clone)]
pub struct Firefox {
    info: Arc<ServiceInfo>,
    http: Http,
    config: Arc<FirefoxConfig>,
}

/// The description for `config`: every operation but reverse lookups, notes (Relay's
/// descriptions), replies through the reply address.
pub fn info(config: &FirefoxConfig) -> ServiceInfo {
    ServiceInfo {
        kind: ServiceKind::new(KIND).expect("a valid kind"),
        name: "Firefox Relay".into(),
        capabilities: Capabilities {
            list: true,
            create_random: true,
            create_custom: true,
            enable: true,
            delete: true,
            notes: true,
            reply: ReplyMode::ReverseAddress,
        },
        forwarding_domains: config.forwarding_domains.clone(),
        reply_domains: vec![config.reply_domain.clone()],
        recipient_header: None,
        custom_domains: Vec::new(),
    }
}

impl Firefox {
    /// A connector for `config`.
    pub fn new(config: FirefoxConfig) -> Result<Self, SetupError> {
        let info = info(&config);
        check::info(&info).map_err(|_| SetupError::Config)?;
        let domains_ok = config.alias_domains.len() <= MAX_DOMAINS
            && config.alias_domains.iter().all(|d| domain_ok(d))
            && domain_ok(&config.subdomain_parent);
        if !domains_ok
            || config.alias_domains.is_empty()
            || !(1..=MAX_PAGE).contains(&config.page_size)
        {
            return Err(SetupError::Config);
        }
        let http = Http::new(&config.endpoint, config.timeout).map_err(|e| match e {
            rowboat_aliases_http::Setup::Endpoint => SetupError::Config,
            rowboat_aliases_http::Setup::Client => SetupError::Client,
        })?;
        Ok(Self {
            info: Arc::new(info),
            http,
            config: Arc::new(config),
        })
    }
}

fn is_reply_address(reply_domain: &str, address: &AliasAddress) -> bool {
    address.local_part() == REPLY_LOCAL && address.domain() == reply_domain
}

impl AliasConnector for Firefox {
    fn info(&self) -> &ServiceInfo {
        &self.info
    }

    fn connect(&self, credential: &Secret) -> Result<Arc<dyn AliasService>, AliasError> {
        check::credential(credential)?;
        let mut token = b"Token ".to_vec();
        token.extend_from_slice(credential.expose());
        let key = Header::sensitive(&token).ok_or(AliasError::InvalidInput)?;
        Ok(Arc::new(Client {
            info: self.info.clone(),
            http: self.http.clone(),
            config: self.config.clone(),
            key,
        }))
    }

    fn is_reverse(&self, address: &AliasAddress) -> bool {
        is_reply_address(&self.config.reply_domain, address)
    }
}

struct Client {
    info: Arc<ServiceInfo>,
    http: Http,
    config: Arc<FirefoxConfig>,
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

fn path_id(id: &AliasId) -> Result<(MaskKind, u64), AliasError> {
    parse_id(id.as_str()).ok_or(AliasError::NotFound)
}

fn mask_path(kind: MaskKind, n: u64) -> String {
    format!("/api/v1/{}/{n}/", kind.collection())
}

fn token(kind: MaskKind, from: u64) -> Result<PageToken, AliasError> {
    PageToken::new(kind.id(from))
}

fn parse_token(t: &PageToken) -> Result<(MaskKind, u64), AliasError> {
    parse_id(t.as_str()).ok_or(AliasError::InvalidInput)
}

fn custom_local_ok(local: &str) -> bool {
    local
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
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
                &[("authorization", &self.key)],
                body.map(|b| b.to_string()),
            )
            .await
            .map_err(failure)
    }

    fn accept(&self, alias: Alias) -> Result<Alias, AliasError> {
        let domain = alias.address.domain();
        let at_home = self.config.alias_domains.iter().any(|d| under(domain, d));
        if !at_home || is_reply_address(&self.config.reply_domain, &alias.address) {
            return Err(AliasError::Malformed);
        }
        Ok(alias)
    }

    fn one(&self, kind: MaskKind, n: u64, body: &[u8]) -> Result<Alias, AliasError> {
        let alias = self.accept(wire::one(kind, body)?)?;
        if alias.id.as_str() != kind.id(n) {
            return Err(AliasError::Malformed);
        }
        Ok(alias)
    }

    fn custom_domain_ok(&self, domain: &str) -> bool {
        domain
            .strip_suffix(self.config.subdomain_parent.as_str())
            .and_then(|rest| rest.strip_suffix('.'))
            .is_some_and(|sub| !sub.is_empty() && !sub.contains('.'))
    }

    async fn whole_list(&self, kind: MaskKind) -> Result<Vec<(u64, Alias)>, AliasError> {
        let a = self
            .call(
                Method::Get,
                &format!("/api/v1/{}/", kind.collection()),
                None,
            )
            .await?;
        match a.status {
            200 => {}
            403 if kind == MaskKind::Custom => return Ok(Vec::new()),
            _ => return Err(AliasError::Refused),
        }
        let mut list = wire::list(kind, &a.body, MAX_MASKS)?
            .into_iter()
            .map(|alias| {
                let (_, n) = parse_id(alias.id.as_str()).ok_or(AliasError::Malformed)?;
                Ok((n, self.accept(alias)?))
            })
            .collect::<Result<Vec<_>, AliasError>>()?;
        list.sort_by_key(|(n, _)| *n);
        if list.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(AliasError::Malformed);
        }
        Ok(list)
    }

    async fn profile(&self) -> Result<wire::Profile, AliasError> {
        let a = self.call(Method::Get, "/api/v1/profiles/", None).await?;
        if a.status != 200 {
            return Err(AliasError::Refused);
        }
        wire::profile(&a.body)
    }

    async fn own_subdomain(&self, domain: &str) -> Result<(), AliasError> {
        let p = self.profile().await?;
        let Some(sub) = p.subdomain else {
            return Err(if p.premium {
                AliasError::Unsupported
            } else {
                AliasError::LimitReached
            });
        };
        let own = format!("{sub}.{}", self.config.subdomain_parent);
        if !domain_ok(&own) || !self.custom_domain_ok(&own) {
            return Err(AliasError::Malformed);
        }
        if own != domain {
            return Err(AliasError::InvalidInput);
        }
        Ok(())
    }

    async fn clean_up(&self, kind: MaskKind, body: &[u8], refusal: AliasError) -> AliasError {
        let Some(n) = wire::created_id(body) else {
            return refusal;
        };
        match self
            .call(Method::Delete, &mask_path(kind, n), None)
            .await
            .map(|g| g.status)
        {
            Ok(200 | 204 | 404) => refusal,
            Err(t @ AliasError::Throttled { .. }) => t,
            _ => AliasError::Unreachable,
        }
    }
}

fn create_refusal(status: u16, body: &[u8]) -> AliasError {
    let code = wire::error_code(body);
    match (status, code.as_deref()) {
        (403, Some("free_tier_limit" | "free_tier_no_subdomain_masks")) => AliasError::LimitReached,
        (_, Some("need_subdomain")) => AliasError::Unsupported,
        (409, _) | (400, Some("duplicate_address" | "address_unavailable")) => AliasError::Taken,
        _ => AliasError::Refused,
    }
}

#[async_trait]
impl AliasService for Client {
    async fn limits(&self) -> Result<Limits, AliasError> {
        let p = self.profile().await?;
        let max = if p.premium {
            None
        } else {
            self.config.free_masks
        };
        Ok(Limits {
            max_aliases: max,
            used: max.and(p.total_masks),
            replies: p.premium,
        })
    }

    async fn list(&self, after: Option<&PageToken>) -> Result<AliasPage, AliasError> {
        let (kind, from) = match after {
            None => (MaskKind::Random, 0),
            Some(t) => parse_token(t)?,
        };
        let list = self.whole_list(kind).await?;
        let mut rest = list.into_iter().filter(|(n, _)| *n >= from);
        let page: Vec<(u64, Alias)> = rest.by_ref().take(self.config.page_size).collect();
        let more = rest.next().is_some();
        let resume = page.last().and_then(|(n, _)| n.checked_add(1));
        let aliases: Vec<Alias> = page.into_iter().map(|(_, a)| a).collect();
        let next = if let Some(resume) = resume.filter(|_| more) {
            Some(token(kind, resume)?)
        } else if kind == MaskKind::Random {
            Some(token(MaskKind::Custom, 0)?)
        } else {
            None
        };
        let out = AliasPage {
            aliases,
            next,
            total: None,
        };
        check::page(&out, after)?;
        Ok(out)
    }

    async fn create(&self, request: &CreateAlias) -> Result<Alias, AliasError> {
        check::create(&self.info, request)?;
        if request
            .note
            .as_deref()
            .is_some_and(|n| n.chars().count() > MAX_DESCRIPTION)
        {
            return Err(AliasError::InvalidInput);
        }
        let mut body = serde_json::Map::new();
        body.insert("enabled".into(), true.into());
        body.insert(
            "description".into(),
            request.note.clone().unwrap_or_default().into(),
        );
        let kind = match &request.mode {
            AliasMode::Random => MaskKind::Random,
            AliasMode::Custom { local_part, domain } => {
                if !custom_local_ok(local_part) || !self.custom_domain_ok(domain) {
                    return Err(AliasError::InvalidInput);
                }
                self.own_subdomain(domain).await?;
                body.insert("address".into(), local_part.clone().into());
                MaskKind::Custom
            }
        };
        let a = self
            .call(
                Method::Post,
                &format!("/api/v1/{}/", kind.collection()),
                Some(serde_json::Value::Object(body)),
            )
            .await?;
        if !matches!(a.status, 200 | 201) {
            return Err(create_refusal(a.status, &a.body));
        }
        let parsed = wire::one(kind, &a.body).and_then(|alias| self.accept(alias));
        let refusal = match parsed {
            Ok(alias) if check::created(request, &alias).is_ok() => return Ok(alias),
            Ok(alias) if kind == MaskKind::Custom && alias.enabled => AliasError::Refused,
            _ => AliasError::Malformed,
        };
        Err(self.clean_up(kind, &a.body, refusal).await)
    }

    async fn set_enabled(&self, alias: &AliasId, enabled: bool) -> Result<Alias, AliasError> {
        let (kind, n) = path_id(alias)?;
        let a = self
            .call(
                Method::Patch,
                &mask_path(kind, n),
                Some(serde_json::json!({ "enabled": enabled })),
            )
            .await?;
        match a.status {
            200 => {
                let got = self.one(kind, n, &a.body)?;
                check::toggled(alias, enabled, &got)?;
                Ok(got)
            }
            404 => Err(AliasError::NotFound),
            _ => Err(AliasError::Refused),
        }
    }

    async fn delete(&self, alias: &AliasId) -> Result<(), AliasError> {
        let (kind, n) = path_id(alias)?;
        let a = self.call(Method::Delete, &mask_path(kind, n), None).await?;
        match a.status {
            200 | 204 => Ok(()),
            404 => Err(AliasError::NotFound),
            _ => Err(AliasError::Refused),
        }
    }

    async fn reverse_address(
        &self,
        _alias: &AliasId,
        _recipient: &AliasAddress,
    ) -> Result<AliasAddress, AliasError> {
        Err(AliasError::Unsupported)
    }
}

/// Reads `body` with every decoder of the connector, for the fuzz target. Never panics.
#[doc(hidden)]
pub fn fuzz_answers(body: &[u8]) {
    let _ = wire::one(MaskKind::Random, body);
    let _ = wire::list(MaskKind::Custom, body, MAX_MASKS);
    let _ = wire::profile(body);
    let _ = wire::created_id(body);
    let _ = wire::error_code(body);
    let _ = std::str::from_utf8(body).map(parse_id);
}

#[cfg(test)]
mod tests;
