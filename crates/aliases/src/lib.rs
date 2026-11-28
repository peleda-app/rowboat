//! Email alias services (SimpleLogin, addy.io, Firefox Relay, DuckDuckGo Email Protection): the
//! contract a node uses to create, list, enable, disable and delete a person's aliases, to send
//! replies from an alias where the service allows it, and the pure rules that recognize the
//! alias a message came through.
//!
//! A service is reached through an [`AliasConnector`], which describes it ([`ServiceInfo`]: its
//! [`Capabilities`], the domains it forwards and replies from) and turns a credential into an
//! [`AliasService`]. Everything a service returns is untrusted: callers run the checks of
//! [`check`] on it before keeping or showing anything. Implementations run
//! [`testing::service`].

pub mod check;
mod ids;
#[cfg(feature = "testing")]
pub mod testing;

use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub use ids::{
    AliasAddress, AliasId, MAX_ADDRESS, MAX_ALIAS_ID, MAX_KIND, MAX_LOCAL, MAX_REVERSE_LOCAL,
    ServiceKind, domain_ok, under,
};
pub use rowboat_keystore::Secret;

/// Most aliases in one [`AliasPage`].
pub const MAX_PAGE: usize = 500;
/// Most characters of an alias's note.
pub const MAX_NOTE_CHARS: usize = 256;
/// Most mailboxes one alias forwards to.
pub const MAX_MAILBOXES: usize = 16;
/// Most bytes of a [`PageToken`].
pub const MAX_PAGE_TOKEN: usize = 512;
/// Most domains in each list of a [`ServiceInfo`].
pub const MAX_DOMAINS: usize = 32;
/// Most bytes of a credential a connector must accept.
pub const MAX_CREDENTIAL: usize = 4096;
/// Most characters of a service's display name.
pub const MAX_NAME_CHARS: usize = 64;

/// Why an alias call failed. Kinds only: never a credential, an address or the service's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AliasError {
    /// The request breaks a rule of this contract; nothing reached the service.
    #[error("invalid input")]
    InvalidInput,
    /// The service refused the credential.
    #[error("authentication failed")]
    AuthFailed,
    /// The service knows no such alias.
    #[error("not found")]
    NotFound,
    /// The service cannot do this (see [`Capabilities`]).
    #[error("unsupported")]
    Unsupported,
    /// The person's plan allows no more aliases.
    #[error("limit reached")]
    LimitReached,
    /// The address asked for is taken.
    #[error("address taken")]
    Taken,
    /// The service is limiting requests.
    #[error("throttled")]
    Throttled {
        /// How long the service asked to wait, when it said.
        retry_after_secs: Option<u64>,
    },
    /// The service could not be reached or the connection broke.
    #[error("unreachable")]
    Unreachable,
    /// The service refused for another reason.
    #[error("refused")]
    Refused,
    /// The service answered something this contract does not allow.
    #[error("malformed answer")]
    Malformed,
}

/// How replies from an alias work at a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyMode {
    /// Replies cannot go out from the alias.
    None,
    /// Mail the service forwards names a reverse address (in `From` or `Reply-To`) under one of
    /// [`ServiceInfo::reply_domains`]; mail to it from a mailbox of the alias goes out from the
    /// alias. Only replies to forwarded mail.
    ReverseAddress,
    /// As [`ReplyMode::ReverseAddress`], and the service also hands out a reverse address for
    /// any recipient ([`AliasService::reverse_address`]), so new mail can go out from the alias.
    ReverseLookup,
}

/// What a service can do. A call it cannot do answers [`AliasError::Unsupported`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Capabilities {
    /// [`AliasService::list`] lists the person's aliases.
    pub list: bool,
    /// [`AliasMode::Random`] creation.
    pub create_random: bool,
    /// [`AliasMode::Custom`] creation.
    pub create_custom: bool,
    /// [`AliasService::set_enabled`].
    pub enable: bool,
    /// [`AliasService::delete`].
    pub delete: bool,
    /// Notes on aliases.
    pub notes: bool,
    /// Replies from aliases.
    pub reply: ReplyMode,
}

/// A service as its connector describes it. Fixed for the connector's life; passes
/// [`check::info`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    /// Which service.
    pub kind: ServiceKind,
    /// Its display name, one line of 1 to [`MAX_NAME_CHARS`] characters.
    pub name: String,
    /// What it can do.
    pub capabilities: Capabilities,
    /// The DKIM signing domains (`d=`) of mail it forwards: a pass for one of them, reported by
    /// the account's own receiving server, marks a message as forwarded by this service.
    pub forwarding_domains: Vec<String>,
    /// The domains its reverse addresses live under; empty when it has no replies.
    pub reply_domains: Vec<String>,
    /// The lowercase name of a header field the service writes with the alias a forward was
    /// addressed to; trusted only under the service's own signature (see
    /// [`check::header_recipient`]).
    pub recipient_header: Option<String>,
    /// The domains [`AliasMode::Custom`] may use; empty when any domain the account owns at
    /// the service may be named and the service decides.
    pub custom_domains: Vec<String>,
}

/// The person's plan at the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Limits {
    /// How many aliases the plan allows, when the service says.
    pub max_aliases: Option<u32>,
    /// How many it holds now, when the service says.
    pub used: Option<u32>,
    /// Whether the plan allows replies from aliases (some services sell them).
    pub replies: bool,
}

/// One alias as the service keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    /// The service's id.
    pub id: AliasId,
    /// The address mail is sent to.
    pub address: AliasAddress,
    /// Whether it forwards; a disabled alias drops or bounces mail at the service.
    pub enabled: bool,
    /// The person's note, one line of at most [`MAX_NOTE_CHARS`] characters.
    pub note: Option<String>,
    /// Where it forwards, when the service says; at most [`MAX_MAILBOXES`].
    pub mailboxes: Vec<AliasAddress>,
    /// When it was created, Unix milliseconds, when the service says.
    pub created_at: Option<i64>,
}

/// An opaque continuation of [`AliasService::list`]: 1 to [`MAX_PAGE_TOKEN`] bytes of printable
/// ASCII.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PageToken(String);

impl PageToken {
    /// Checks and wraps `token`.
    pub fn new(token: impl Into<String>) -> Result<Self, AliasError> {
        let token = token.into();
        if !token.is_empty()
            && token.len() <= MAX_PAGE_TOKEN
            && token.bytes().all(|b| b.is_ascii_graphic())
        {
            Ok(Self(token))
        } else {
            Err(AliasError::InvalidInput)
        }
    }

    /// The token as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PageToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PageToken({} bytes)", self.0.len())
    }
}

impl TryFrom<String> for PageToken {
    type Error = AliasError;
    fn try_from(s: String) -> Result<Self, AliasError> {
        Self::new(s)
    }
}

impl From<PageToken> for String {
    fn from(t: PageToken) -> String {
        t.0
    }
}

/// One page of aliases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasPage {
    /// At most [`MAX_PAGE`] aliases, each id and address once.
    pub aliases: Vec<Alias>,
    /// Where the next page starts; `None` on the last page.
    pub next: Option<PageToken>,
    /// How many aliases the service held when it answered, when it says. Callers compare the
    /// first and the last page's count with what they listed to notice a list that changed
    /// while it was read.
    #[serde(default)]
    pub total: Option<u32>,
}

/// Which address a new alias gets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum AliasMode {
    /// The service picks one.
    Random,
    /// `local_part@domain`, when free.
    Custom {
        /// The part before the `@`.
        local_part: String,
        /// One of the service's domains for the account.
        domain: String,
    },
}

/// A request for a new alias; passes [`check::create`] before it reaches the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAlias {
    /// Which address.
    pub mode: AliasMode,
    /// A note, one line of at most [`MAX_NOTE_CHARS`] characters.
    #[serde(default)]
    pub note: Option<String>,
}

/// One service for one person, signed in with their credential.
///
/// Guarantees of every implementation (checked by [`testing::service`]):
///
/// - A refused credential answers [`AliasError::AuthFailed`] on every call that reaches the
///   service, and nothing changes there.
/// - A call the service cannot do ([`ServiceInfo::capabilities`]) answers
///   [`AliasError::Unsupported`] without reaching it.
/// - Input breaking [`check::create`] answers [`AliasError::InvalidInput`] without reaching it.
/// - Output passes [`check::page`], [`check::created`], [`check::alias`] and
///   [`check::reverse`] for the connector's [`ServiceInfo`]; reverse addresses pass
///   [`check::is_reverse`] and aliases never do.
/// - An unknown alias id is [`AliasError::NotFound`]; deleting twice is `NotFound` the second
///   time; creating past the plan is [`AliasError::LimitReached`]; a custom address in use is
///   [`AliasError::Taken`].
/// - Following [`AliasPage::next`] gives every alias once while nothing changes. A list that
///   changes while it is read may repeat or skip aliases; [`AliasPage::total`], where the
///   service can say it, lets the caller notice and list again.
/// - Calls may run concurrently. Every call is bounded by a timeout of the implementation.
#[async_trait]
pub trait AliasService: Send + Sync {
    /// The person's plan; also proves the credential.
    async fn limits(&self) -> Result<Limits, AliasError>;

    /// One page of the person's aliases, from the start or from `after`.
    async fn list(&self, after: Option<&PageToken>) -> Result<AliasPage, AliasError>;

    /// Creates an alias, enabled.
    async fn create(&self, request: &CreateAlias) -> Result<Alias, AliasError>;

    /// Turns forwarding on or off; idempotent. Returns the alias as the service now keeps it.
    async fn set_enabled(&self, alias: &AliasId, enabled: bool) -> Result<Alias, AliasError>;

    /// Deletes the alias for good.
    async fn delete(&self, alias: &AliasId) -> Result<(), AliasError>;

    /// The reverse address that makes mail to `recipient` go out from `alias`
    /// ([`ReplyMode::ReverseLookup`] only); the same answer for the same pair while the alias
    /// lives.
    async fn reverse_address(
        &self,
        alias: &AliasId,
        recipient: &AliasAddress,
    ) -> Result<AliasAddress, AliasError>;
}

/// Reaches one alias service. Composition roots pick connectors; the node holds them as
/// `Arc<dyn AliasConnector>`.
pub trait AliasConnector: Send + Sync {
    /// The service; the same value for the connector's life.
    fn info(&self) -> &ServiceInfo;

    /// A client of the service signed in with `credential` (an API key or token). No I/O: a
    /// wrong credential shows on the first call. [`AliasError::InvalidInput`] for an empty
    /// credential, one over [`MAX_CREDENTIAL`] bytes, or one the service's form refuses.
    fn connect(&self, credential: &Secret) -> Result<Arc<dyn AliasService>, AliasError>;

    /// Whether `address` is in the service's reverse-address format (for example
    /// `x_at_y_..@` or `alias+rcpt=dom@`), as opposed to an ordinary alias, which may live on the
    /// same domain. Pure and deterministic. Must hold for every address
    /// [`AliasService::reverse_address`] returns, and never for an address the service gives an
    /// alias ([`AliasService::create`] refuses such custom local parts). Always false for a
    /// service without replies.
    fn is_reverse(&self, address: &AliasAddress) -> bool;
}
