use std::collections::BTreeMap;

use rowboat_aliases::{Alias, AliasAddress, AliasError, AliasId, MAX_MAILBOXES, check};
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};

use crate::{MAX_ID, PAGE_SIZE};

fn json<T: DeserializeOwned>(body: &[u8]) -> Result<T, AliasError> {
    serde_json::from_slice(body).map_err(|_| AliasError::Malformed)
}

#[derive(Deserialize)]
struct WireRecipient {
    email: String,
}

#[derive(Deserialize)]
struct WireAlias {
    id: String,
    email: String,
    active: bool,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    recipients: Option<Vec<WireRecipient>>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    deleted_at: Option<String>,
}

pub use rowboat_aliases_http::timestamp;

fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn convert(w: WireAlias) -> Result<Alias, AliasError> {
    if !id_ok(&w.id) {
        return Err(AliasError::Malformed);
    }
    let recipients = w.recipients.unwrap_or_default();
    if recipients.len() > MAX_MAILBOXES {
        return Err(AliasError::Malformed);
    }
    let mailboxes = recipients
        .iter()
        .map(|r| AliasAddress::new(&r.email).map_err(|_| AliasError::Malformed))
        .collect::<Result<Vec<_>, _>>()?;
    let alias = Alias {
        id: AliasId::new(w.id).map_err(|_| AliasError::Malformed)?,
        address: AliasAddress::new(&w.email).map_err(|_| AliasError::Malformed)?,
        enabled: w.active,
        note: w.description.as_deref().and_then(check::clean_note),
        mailboxes,
        created_at: w.created_at.as_deref().and_then(timestamp),
    };
    check::alias(&alias)?;
    Ok(alias)
}

#[derive(Deserialize)]
struct One {
    data: WireAlias,
}

#[derive(Deserialize)]
struct WireId {
    id: String,
}

#[derive(Deserialize)]
struct OneId {
    data: WireId,
}

pub fn created_id(body: &[u8]) -> Option<String> {
    let id = json::<OneId>(body).ok()?.data.id;
    id_ok(&id).then_some(id)
}

pub fn one(body: &[u8]) -> Result<Alias, AliasError> {
    let w = json::<One>(body)?.data;
    if w.deleted_at.is_some() {
        return Err(AliasError::NotFound);
    }
    convert(w)
}

#[derive(Deserialize)]
struct Meta {
    current_page: u32,
    last_page: u32,
    #[serde(default)]
    total: Option<u32>,
}

#[derive(Deserialize)]
struct ShallowPage {
    data: Vec<IgnoredAny>,
}

#[derive(Deserialize)]
struct WirePage {
    data: Vec<WireAlias>,
    meta: Meta,
}

pub struct Page {
    pub aliases: Vec<Alias>,
    pub current_page: u32,
    pub last_page: u32,
    pub total: Option<u32>,
}

pub fn page(body: &[u8]) -> Result<Page, AliasError> {
    if json::<ShallowPage>(body)?.data.len() > PAGE_SIZE {
        return Err(AliasError::Malformed);
    }
    let w: WirePage = json(body)?;
    let aliases = w
        .data
        .into_iter()
        .filter(|a| a.deleted_at.is_none())
        .map(convert)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Page {
        aliases,
        current_page: w.meta.current_page,
        last_page: w.meta.last_page,
        total: w.meta.total,
    })
}

#[derive(Deserialize)]
struct AccountData {
    #[serde(default)]
    subscription: Option<String>,
    #[serde(default)]
    default_alias_domain: Option<String>,
    #[serde(default)]
    active_shared_domain_alias_count: Option<u32>,
    #[serde(default)]
    active_shared_domain_alias_limit: Option<u32>,
}

#[derive(Deserialize)]
struct AccountBody {
    data: AccountData,
}

pub struct Account {
    pub subscription: Option<String>,
    pub default_alias_domain: Option<String>,
    pub shared_count: Option<u32>,
    pub shared_limit: Option<u32>,
}

pub fn account(body: &[u8]) -> Result<Account, AliasError> {
    let d = json::<AccountBody>(body)?.data;
    Ok(Account {
        subscription: d.subscription.filter(|s| s.len() <= 64),
        default_alias_domain: d.default_alias_domain.filter(|s| s.len() <= 253),
        shared_count: d.active_shared_domain_alias_count,
        shared_limit: d.active_shared_domain_alias_limit,
    })
}

#[derive(Deserialize)]
struct Validation {
    #[serde(default)]
    errors: BTreeMap<String, IgnoredAny>,
}

pub fn local_part_refused(body: &[u8]) -> bool {
    json::<Validation>(body).is_ok_and(|v| v.errors.contains_key("local_part"))
}
