use rowboat_aliases::AliasError;
use serde::Deserialize;
use serde::de::DeserializeOwned;

fn json<T: DeserializeOwned>(body: &[u8]) -> Result<T, AliasError> {
    serde_json::from_slice(body).map_err(|_| AliasError::Malformed)
}

#[derive(Deserialize)]
struct Created {
    address: String,
}

pub fn created(body: &[u8]) -> Result<String, AliasError> {
    let object: serde_json::Map<String, serde_json::Value> = json(body)?;
    let address = serde_json::from_value::<Created>(serde_json::Value::Object(object))
        .map_err(|_| AliasError::Malformed)?
        .address;
    if address.len() > crate::MAX_LOCAL {
        return Err(AliasError::Malformed);
    }
    Ok(address)
}

#[derive(Deserialize, Default)]
struct Stats {
    #[serde(default)]
    addresses_generated: Option<u32>,
}

#[derive(Deserialize)]
struct WireDashboard {
    #[serde(default)]
    stats: Option<Stats>,
}

pub struct Dashboard {
    pub generated: Option<u32>,
}

pub fn dashboard(body: &[u8]) -> Result<Dashboard, AliasError> {
    let object: serde_json::Map<String, serde_json::Value> = json(body)?;
    let d: WireDashboard = serde_json::from_value(serde_json::Value::Object(object))
        .map_err(|_| AliasError::Malformed)?;
    Ok(Dashboard {
        generated: d.stats.unwrap_or_default().addresses_generated,
    })
}
