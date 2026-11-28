//! DuckDuckGo Email Protection as an alias service. DuckDuckGo publishes no API reference; the
//! connector uses the two calls its own extensions and the password managers that integrate
//! with it make with the person's token (`Authorization: Bearer …`): `POST /api/email/addresses`,
//! which creates a private Duck Address and answers its local part, and `GET
//! /api/email/dashboard`, which proves the token and counts the addresses made.
//!
//! Nothing else exists for a token: no list, no enabling or disabling (the person deactivates
//! an address from a forwarded message's link), no deletion, no notes, no custom addresses.
//! Replies work through the documented reverse form
//! `recipient_at_domain_alias@duck.com`, which forwarded mail carries in `From`, so the
//! connector reports `ReplyMode::ReverseAddress`; it has no way to tell an alias of the person
//! from any other address, so it does not offer lookups.

mod wire;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rowboat_aliases::{
    Alias, AliasAddress, AliasConnector, AliasError, AliasId, AliasPage, AliasService,
    Capabilities, CreateAlias, Limits, PageToken, ReplyMode, Secret, ServiceInfo, ServiceKind,
    check, domain_ok,
};
use rowboat_aliases_http::{Answer, Failure, Header, Http, Method};

/// DuckDuckGo's service.
pub const DEFAULT_ENDPOINT: &str = "https://quack.duckduckgo.com";
/// The kind this connector reports.
pub const KIND: &str = "duck";
/// The domain of Duck Addresses, of their reverse addresses and of forwarded mail's signature.
pub const DEFAULT_DOMAIN: &str = "duck.com";
/// Most bytes of a private address's local part the connector accepts.
pub const MAX_LOCAL: usize = 64;

/// Where the connector reaches DuckDuckGo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuckConfig {
    /// The API's base URL; [`DEFAULT_ENDPOINT`].
    pub endpoint: String,
    /// Each request's limit.
    pub timeout: Duration,
    /// The domain of Duck Addresses; [`DEFAULT_DOMAIN`].
    pub domain: String,
}

impl Default for DuckConfig {
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_ENDPOINT.to_owned(),
            timeout: Duration::from_secs(15),
            domain: DEFAULT_DOMAIN.to_owned(),
        }
    }
}

/// Why the connector could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SetupError {
    /// The endpoint is not HTTPS (or HTTP on loopback), or the domain is not a domain.
    #[error("invalid DuckDuckGo configuration")]
    Config,
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be built")]
    Client,
}

/// The connector. Cheap to clone; clones share one HTTP client.
#[derive(Clone)]
pub struct Duck {
    info: Arc<ServiceInfo>,
    http: Http,
    domain: Arc<str>,
}

/// The description for `config`: random creation only, replies through reverse addresses.
pub fn info(config: &DuckConfig) -> ServiceInfo {
    ServiceInfo {
        kind: ServiceKind::new(KIND).expect("a valid kind"),
        name: "DuckDuckGo Email Protection".into(),
        capabilities: Capabilities {
            list: false,
            create_random: true,
            create_custom: false,
            enable: false,
            delete: false,
            notes: false,
            reply: ReplyMode::ReverseAddress,
        },
        forwarding_domains: vec![config.domain.clone()],
        reply_domains: vec![config.domain.clone()],
        recipient_header: None,
        custom_domains: Vec::new(),
    }
}

impl Duck {
    /// A connector for `config`.
    pub fn new(config: DuckConfig) -> Result<Self, SetupError> {
        if !domain_ok(&config.domain) {
            return Err(SetupError::Config);
        }
        let info = info(&config);
        check::info(&info).map_err(|_| SetupError::Config)?;
        let http = Http::new(&config.endpoint, config.timeout).map_err(|e| match e {
            rowboat_aliases_http::Setup::Endpoint => SetupError::Config,
            rowboat_aliases_http::Setup::Client => SetupError::Client,
        })?;
        Ok(Self {
            info: Arc::new(info),
            http,
            domain: config.domain.into(),
        })
    }
}

/// Whether `local` is a private Duck Address's local part as the connector accepts one: 1 to
/// [`MAX_LOCAL`] bytes of `[a-z0-9-]`, not starting or ending with `-`. Never the reverse form,
/// which needs `_`.
pub fn alias_local_ok(local: &str) -> bool {
    !local.is_empty()
        && local.len() <= MAX_LOCAL
        && !local.starts_with('-')
        && !local.ends_with('-')
        && local
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether `local` is in DuckDuckGo's reverse form `recipient_at_domain_alias`: an alias part
/// passing [`alias_local_ok`] after the last `_`, and before it a recipient's local part, `_at_`
/// and its domain.
pub fn reverse_form(local: &str) -> bool {
    let Some((head, alias)) = local.rsplit_once('_') else {
        return false;
    };
    let Some((rcpt, domain)) = head.rsplit_once("_at_") else {
        return false;
    };
    alias_local_ok(alias) && !rcpt.is_empty() && domain_ok(domain)
}

/// The reverse address that sends to `recipient` from `alias` in DuckDuckGo's documented form,
/// or `None` when `alias` is no private Duck Address or the result breaks the address limits.
pub fn reverse_for(alias: &AliasAddress, recipient: &AliasAddress) -> Option<AliasAddress> {
    if !alias_local_ok(alias.local_part()) {
        return None;
    }
    let local = format!(
        "{}_at_{}_{}",
        recipient.local_part(),
        recipient.domain(),
        alias.local_part()
    );
    AliasAddress::reverse_from_parts(&local, alias.domain()).ok()
}

impl AliasConnector for Duck {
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
            domain: self.domain.clone(),
            key,
        }))
    }

    fn is_reverse(&self, address: &AliasAddress) -> bool {
        address.domain() == &*self.domain && reverse_form(address.local_part())
    }
}

struct Client {
    info: Arc<ServiceInfo>,
    http: Http,
    domain: Arc<str>,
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

impl Client {
    async fn call(&self, method: Method, path: &str) -> Result<Answer, AliasError> {
        self.http
            .call(method, path, &[("authorization", &self.key)], None)
            .await
            .map_err(failure)
    }
}

#[async_trait]
impl AliasService for Client {
    async fn limits(&self) -> Result<Limits, AliasError> {
        let a = self.call(Method::Get, "/api/email/dashboard").await?;
        if a.status != 200 {
            return Err(AliasError::Refused);
        }
        let d = wire::dashboard(&a.body)?;
        Ok(Limits {
            max_aliases: None,
            used: d.generated,
            replies: true,
        })
    }

    async fn list(&self, _after: Option<&PageToken>) -> Result<AliasPage, AliasError> {
        Err(AliasError::Unsupported)
    }

    async fn create(&self, request: &CreateAlias) -> Result<Alias, AliasError> {
        check::create(&self.info, request)?;
        let a = self.call(Method::Post, "/api/email/addresses").await?;
        if !matches!(a.status, 200 | 201) {
            return Err(AliasError::Refused);
        }
        let local = wire::created(&a.body)?.to_ascii_lowercase();
        if !alias_local_ok(&local) {
            return Err(AliasError::Malformed);
        }
        let address =
            AliasAddress::from_parts(&local, &self.domain).map_err(|_| AliasError::Malformed)?;
        let alias = Alias {
            id: AliasId::new(local).map_err(|_| AliasError::Malformed)?,
            address,
            enabled: true,
            note: None,
            mailboxes: Vec::new(),
            created_at: None,
        };
        check::created(request, &alias)?;
        Ok(alias)
    }

    async fn set_enabled(&self, _alias: &AliasId, _enabled: bool) -> Result<Alias, AliasError> {
        Err(AliasError::Unsupported)
    }

    async fn delete(&self, _alias: &AliasId) -> Result<(), AliasError> {
        Err(AliasError::Unsupported)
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
    let _ = wire::created(body);
    let _ = wire::dashboard(body);
    if let Ok(s) = std::str::from_utf8(body) {
        let _ = reverse_form(s);
        let _ = alias_local_ok(s);
    }
}

#[cfg(test)]
mod tests;
