use rowboat_aliases::{
    Alias, AliasAddress, AliasError, AliasId, MAX_MAILBOXES, MAX_PAGE, MAX_PAGE_TOKEN, check,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;

const MAX_SUFFIXES: usize = 256;
const MAX_MAILBOX_LIST: usize = 256;

fn json<T: DeserializeOwned>(body: &[u8]) -> Result<T, AliasError> {
    serde_json::from_slice(body).map_err(|_| AliasError::Malformed)
}

#[derive(Deserialize)]
struct WireMailbox {
    email: String,
}

#[derive(Deserialize)]
struct WireAlias {
    id: u64,
    email: String,
    enabled: bool,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    mailboxes: Vec<WireMailbox>,
    #[serde(default)]
    creation_timestamp: Option<i64>,
}

fn convert(w: WireAlias) -> Result<Alias, AliasError> {
    if w.mailboxes.len() > MAX_MAILBOXES {
        return Err(AliasError::Malformed);
    }
    let mailboxes = w
        .mailboxes
        .iter()
        .map(|m| AliasAddress::new(&m.email).map_err(|_| AliasError::Malformed))
        .collect::<Result<Vec<_>, _>>()?;
    let created_at = match w.creation_timestamp {
        None => None,
        Some(t) => Some(t.checked_mul(1000).ok_or(AliasError::Malformed)?),
    };
    let alias = Alias {
        id: AliasId::new(w.id.to_string()).map_err(|_| AliasError::Malformed)?,
        address: AliasAddress::new(&w.email).map_err(|_| AliasError::Malformed)?,
        enabled: w.enabled,
        note: w.note.as_deref().and_then(check::clean_note),
        mailboxes,
        created_at,
    };
    check::alias(&alias)?;
    Ok(alias)
}

pub fn alias(body: &[u8]) -> Result<Alias, AliasError> {
    convert(json(body)?)
}

#[derive(Deserialize)]
struct WireId {
    id: u64,
}

pub fn created_id(body: &[u8]) -> Option<u64> {
    json::<WireId>(body).ok().map(|w| w.id)
}

#[derive(Deserialize)]
struct WirePage {
    aliases: Vec<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct WirePageFull {
    aliases: Vec<WireAlias>,
}

pub fn page(body: &[u8]) -> Result<Vec<Alias>, AliasError> {
    let shallow: WirePage = json(body)?;
    if shallow.aliases.len() > MAX_PAGE {
        return Err(AliasError::Malformed);
    }
    let full: WirePageFull = json(body)?;
    full.aliases.into_iter().map(convert).collect()
}

#[derive(Deserialize)]
pub struct User {
    pub is_premium: bool,
    #[serde(default)]
    pub in_trial: bool,
    pub max_alias_free_plan: u32,
}

pub fn user(body: &[u8]) -> Result<User, AliasError> {
    json(body)
}

#[derive(Deserialize)]
pub struct Stats {
    pub nb_alias: u32,
}

pub fn stats(body: &[u8]) -> Result<Stats, AliasError> {
    json(body)
}

#[derive(Deserialize)]
pub struct Suffix {
    pub suffix: String,
    #[serde(alias = "signed-suffix")]
    pub signed_suffix: String,
}

#[derive(Deserialize)]
pub struct Options {
    pub can_create: bool,
    #[serde(default)]
    pub suffixes: Vec<Suffix>,
}

pub fn options(body: &[u8]) -> Result<Options, AliasError> {
    let o: Options = json(body)?;
    let ok = o.suffixes.len() <= MAX_SUFFIXES
        && o.suffixes.iter().all(|s| {
            !s.signed_suffix.is_empty()
                && s.signed_suffix.len() <= MAX_PAGE_TOKEN
                && s.signed_suffix.bytes().all(|b| b.is_ascii_graphic())
                && s.suffix.len() <= 255
        });
    if ok {
        Ok(o)
    } else {
        Err(AliasError::Malformed)
    }
}

#[derive(Deserialize)]
pub struct Mailbox {
    pub id: u64,
    #[serde(default)]
    pub default: bool,
}

#[derive(Deserialize)]
struct Mailboxes {
    mailboxes: Vec<Mailbox>,
}

pub fn mailboxes(body: &[u8]) -> Result<Vec<Mailbox>, AliasError> {
    let m: Mailboxes = json(body)?;
    if m.mailboxes.len() > MAX_MAILBOX_LIST {
        return Err(AliasError::Malformed);
    }
    Ok(m.mailboxes)
}

#[derive(Deserialize)]
struct Toggle {
    enabled: bool,
}

pub fn toggled(body: &[u8]) -> Result<bool, AliasError> {
    Ok(json::<Toggle>(body)?.enabled)
}

#[derive(Deserialize)]
struct Deleted {
    deleted: bool,
}

pub fn deleted(body: &[u8]) -> Result<bool, AliasError> {
    Ok(json::<Deleted>(body)?.deleted)
}

#[derive(Deserialize)]
struct Contact {
    #[serde(default)]
    reverse_alias_address: Option<String>,
    #[serde(default)]
    reverse_alias: Option<String>,
}

pub fn contact(body: &[u8]) -> Result<AliasAddress, AliasError> {
    let c: Contact = json(body)?;
    let raw = match (c.reverse_alias_address, c.reverse_alias) {
        (Some(a), _) => a,
        (None, Some(r)) if !r.contains('<') => r,
        (None, Some(r)) => {
            let start = r.rfind('<').ok_or(AliasError::Malformed)?;
            let rest = &r[start + 1..];
            let end = rest.find('>').ok_or(AliasError::Malformed)?;
            if !rest[end + 1..].trim().is_empty() {
                return Err(AliasError::Malformed);
            }
            rest[..end].to_owned()
        }
        (None, None) => return Err(AliasError::Malformed),
    };
    AliasAddress::new_reverse(raw.trim()).map_err(|_| AliasError::Malformed)
}
