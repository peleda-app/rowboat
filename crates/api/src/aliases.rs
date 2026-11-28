//! Email aliases from external services (docs/ALIASES.md): the services the node can reach, the
//! connections of an account, its aliases, and the alias a message came through.

use serde::{Deserialize, Serialize};

pub use rowboat_aliases::{
    AliasAddress, AliasId, AliasMode, Capabilities as AliasCapabilities, CreateAlias, Limits,
    ReplyMode, ServiceInfo, ServiceKind,
};

use crate::NodeError;
use crate::ids::AccountId;

/// Most aliases the node keeps per connection; a longer list is cut and marked
/// [`AliasConnection::truncated`].
pub const MAX_KEPT_ALIASES: usize = 10_000;

/// How the node's last call to a service went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasHealth {
    /// The last call worked.
    Ok,
    /// The service refused the credential: connect again with a new one.
    AuthFailed,
    /// The service is limiting requests.
    Throttled,
    /// The service could not be reached or refused for another reason.
    Unreachable,
}

/// An alias service connected to an account: the account the service forwards to, whose leader
/// keeps the sealed credential and the alias list and hands both over with the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasConnection {
    /// The account.
    pub account: AccountId,
    /// The service.
    pub service: ServiceKind,
    /// When it was connected, Unix milliseconds of the node's clock.
    pub connected_at: i64,
    /// When the alias list was last read from the service, when ever.
    pub refreshed_at: Option<i64>,
    /// The plan as the service last said.
    pub limits: Option<Limits>,
    /// How many aliases the node keeps for it.
    pub aliases: u32,
    /// The service listed more than [`MAX_KEPT_ALIASES`]; the rest are not recognized.
    pub truncated: bool,
    /// How the last call went.
    pub health: AliasHealth,
}

/// One alias as the app shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasInfo {
    /// The account it forwards to.
    pub account: AccountId,
    /// The service.
    pub service: ServiceKind,
    /// The service's id.
    pub id: AliasId,
    /// The address.
    pub address: AliasAddress,
    /// Whether it forwards.
    pub enabled: bool,
    /// The person's note.
    pub note: Option<String>,
    /// Where it forwards, when the service says.
    pub mailboxes: Vec<AliasAddress>,
    /// When it was created, when the service says.
    pub created_at: Option<i64>,
    /// How replies from it work, given the service and the plan.
    pub reply: ReplyMode,
}

/// The alias a message came through, attached by the node from what it knows of the account's
/// aliases. Only an alias the node already keeps is ever attached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasMatch {
    /// The service.
    pub service: ServiceKind,
    /// The alias.
    pub alias: AliasId,
    /// Its address.
    pub address: AliasAddress,
    /// The service named this alias in its own recipient header under its DKIM signature,
    /// passed by the account's own receiving server. A signed forward alone does not verify,
    /// since it can be replayed with another alias in `To`. Without it the match rests on a
    /// recipient address the sender wrote: the app shows it as unconfirmed and the node never
    /// replies from the alias on its strength alone.
    pub verified: bool,
}

/// A request for a new alias: [`rowboat_aliases::check::create`] against the service.
pub fn create(info: &ServiceInfo, request: &CreateAlias) -> Result<(), NodeError> {
    rowboat_aliases::check::create(info, request).map_err(error)
}

/// The node's error for an alias service's.
pub fn error(e: rowboat_aliases::AliasError) -> NodeError {
    use rowboat_aliases::AliasError as A;
    match e {
        A::InvalidInput => NodeError::InvalidInput,
        A::AuthFailed => NodeError::AuthFailed,
        A::NotFound => NodeError::NotFound,
        A::Unsupported => NodeError::Unsupported,
        A::LimitReached => NodeError::QuotaFull,
        A::Taken => NodeError::AddressTaken,
        A::Throttled { retry_after_secs } => NodeError::Throttled { retry_after_secs },
        A::Unreachable => NodeError::ServerUnreachable,
        A::Refused | A::Malformed => NodeError::ServerRefused,
    }
}
