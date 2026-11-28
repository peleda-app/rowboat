use rowboat_aliases::{Alias, AliasAddress, AliasError, AliasId, check};
use rowboat_aliases_http::timestamp;
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};

use crate::MaskKind;

fn json<T: DeserializeOwned>(body: &[u8]) -> Result<T, AliasError> {
    serde_json::from_slice(body).map_err(|_| AliasError::Malformed)
}

#[derive(Deserialize)]
struct WireMask {
    id: u64,
    full_address: String,
    enabled: bool,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
}

fn convert(kind: MaskKind, w: WireMask) -> Result<Alias, AliasError> {
    let alias = Alias {
        id: AliasId::new(kind.id(w.id)).map_err(|_| AliasError::Malformed)?,
        address: AliasAddress::new(&w.full_address).map_err(|_| AliasError::Malformed)?,
        enabled: w.enabled,
        note: w.description.as_deref().and_then(check::clean_note),
        mailboxes: Vec::new(),
        created_at: w.created_at.as_deref().and_then(timestamp),
    };
    check::alias(&alias)?;
    Ok(alias)
}

pub fn one(kind: MaskKind, body: &[u8]) -> Result<Alias, AliasError> {
    convert(kind, json(body)?)
}

#[derive(Deserialize)]
struct WireId {
    id: u64,
}

pub fn created_id(body: &[u8]) -> Option<u64> {
    json::<WireId>(body).ok().map(|w| w.id)
}

pub fn list(kind: MaskKind, body: &[u8], max: usize) -> Result<Vec<Alias>, AliasError> {
    if json::<Vec<IgnoredAny>>(body)?.len() > max {
        return Err(AliasError::Malformed);
    }
    json::<Vec<WireMask>>(body)?
        .into_iter()
        .map(|w| convert(kind, w))
        .collect()
}

#[derive(Deserialize)]
struct WireProfile {
    has_premium: bool,
    #[serde(default)]
    total_masks: Option<u32>,
    #[serde(default)]
    subdomain: Option<String>,
}

pub struct Profile {
    pub premium: bool,
    pub total_masks: Option<u32>,
    pub subdomain: Option<String>,
}

pub fn profile(body: &[u8]) -> Result<Profile, AliasError> {
    let mut list: Vec<WireProfile> = json(body)?;
    if list.len() != 1 {
        return Err(AliasError::Malformed);
    }
    let p = list.remove(0);
    Ok(Profile {
        premium: p.has_premium,
        total_masks: p.total_masks,
        subdomain: p.subdomain,
    })
}

#[derive(Deserialize)]
struct WireRefusal {
    #[serde(default)]
    error_code: Option<String>,
}

pub fn error_code(body: &[u8]) -> Option<String> {
    json::<WireRefusal>(body)
        .ok()?
        .error_code
        .filter(|c| c.len() <= 64)
}
