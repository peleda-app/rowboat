//! The server's configuration: one TOML file.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use baton_drop_service::config::{HttpSection, LimitsSection, TlsSection};
use serde::Deserialize;

use crate::ServiceError;

/// The whole configuration. Every field but `realm` has a default.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where to listen (default `127.0.0.1:8480`, for a reverse proxy in front).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// The data directory: `blind.redb`, `drop.redb` and the instance's key (default
    /// `./blind-data`).
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// The realm requests are signed for: the public host name clients configure. The drop
    /// service beside it uses the same realm.
    pub realm: String,
    /// Tickets; without this section the instance needs none (a self-hosted instance).
    #[serde(default)]
    pub tickets: Option<TicketsSection>,
    /// Tenant limits.
    #[serde(default)]
    pub tenants: TenantsSection,
    /// The drop service's limits (`baton-drop-service`'s `[limits]`).
    #[serde(default)]
    pub drop: LimitsSection,
    /// HTTP limits (`baton-drop-service`'s `[http]`).
    #[serde(default)]
    pub http: HttpSection,
    /// TLS; without it, serve plain HTTP behind a TLS-terminating reverse proxy.
    #[serde(default)]
    pub tls: Option<TlsSection>,
    /// How often upkeep runs, in seconds (default 60).
    #[serde(default = "default_sweep")]
    pub sweep_secs: u64,
}

/// Tickets for the sync service (Peleda's instance).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketsSection {
    /// The issuer's Ed25519 public key, 64 hex characters.
    pub signer: String,
    /// A signed revocation snapshot to install at start and at every sweep when it changed.
    #[serde(default)]
    pub revocations_file: Option<PathBuf>,
}

/// Tenant limits; defaults are `rowboat_blind::BlindConfig::new`'s.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantsSection {
    /// Bytes a tenant without a ticket (or whose ticket names none) may store.
    pub default_bytes: Option<u64>,
    /// Records such a tenant may hold.
    pub default_items: Option<u64>,
    /// Requests per hour for such a tenant.
    pub default_requests_per_hour: Option<u64>,
    /// The most bytes a ticket may grant.
    pub max_bytes: Option<u64>,
    /// The largest record.
    pub max_record: Option<usize>,
    /// The most tenants.
    pub max_tenants: Option<u64>,
    /// The most tenants per ticket holder.
    pub max_tenants_per_holder: Option<usize>,
    /// The most drop boxes per tenant.
    pub max_boxes: Option<u32>,
    /// Days a lapsed tenant is kept.
    pub grace_days: Option<u64>,
    /// Days a tenant nobody uses is kept.
    pub idle_days: Option<u64>,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8480))
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("blind-data")
}

fn default_sweep() -> u64 {
    60
}

impl Config {
    /// Parses a TOML configuration.
    pub fn parse(text: &str) -> Result<Self, ServiceError> {
        toml::from_str(text).map_err(|e| ServiceError::Config(e.message().to_owned()))
    }

    /// Reads and parses a TOML file.
    pub fn load(path: &Path) -> Result<Self, ServiceError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ServiceError::Config(format!("cannot read config: {e}")))?;
        Self::parse(&text)
    }

    /// The upkeep interval.
    pub fn sweep_every(&self) -> Duration {
        Duration::from_secs(self.sweep_secs.max(1))
    }

    /// The service settings this configuration describes.
    pub fn blind_config(&self) -> rowboat_blind::BlindConfig {
        let t = &self.tenants;
        let mut c = rowboat_blind::BlindConfig::new(self.realm.clone());
        let day = 86_400_000u64;
        if let Some(v) = t.default_bytes {
            c.default_quota.max_bytes = v;
        }
        if let Some(v) = t.default_items {
            c.default_quota.max_items = v;
        }
        if let Some(v) = t.default_requests_per_hour {
            c.default_quota.requests_per_hour = v;
        }
        if let Some(v) = t.max_bytes {
            c.max_quota.max_bytes = v;
        }
        if let Some(v) = t.max_record {
            c.max_record = v;
            c.max_request = c.max_request.max(v + rowboat_blind::wire::OVERHEAD);
        }
        if let Some(v) = t.max_tenants {
            c.max_tenants = v;
        }
        if let Some(v) = t.max_tenants_per_holder {
            c.max_tenants_per_holder = v;
        }
        if let Some(v) = t.max_boxes {
            c.max_boxes = v;
        }
        if let Some(v) = t.grace_days {
            c.grace_ms = v.saturating_mul(day);
        }
        if let Some(v) = t.idle_days {
            c.idle_ms = v.saturating_mul(day);
        }
        c
    }

    /// The drop service's configuration, for `baton-drop-service`'s helpers.
    pub fn drop_service_config(&self) -> baton_drop_service::Config {
        baton_drop_service::Config {
            listen: self.listen,
            data_dir: self.data_dir.clone(),
            realm: self.realm.clone(),
            admission: Default::default(),
            limits: self.drop.clone(),
            http: self.http.clone(),
            tls: self.tls.clone(),
            sweep_secs: self.sweep_secs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minimal_config_takes_the_defaults() {
        let c = Config::parse("realm = \"sync.example.com\"").unwrap();
        assert_eq!(c.listen, default_listen());
        assert!(c.tickets.is_none());
        c.blind_config().check().unwrap();
    }

    #[test]
    fn unknown_fields_and_missing_realms_are_refused() {
        assert!(Config::parse("").is_err());
        assert!(Config::parse("realm = \"a\"\nadmin_api = true").is_err());
        assert!(Config::parse("realm = \"a\"\n[tickets]\n").is_err());
    }

    #[test]
    fn tenant_limits_reach_the_service() {
        let c = Config::parse(
            "realm = \"a\"\n[tenants]\ndefault_bytes = 1000\nmax_record = 500\ngrace_days = 2\n",
        )
        .unwrap();
        let b = c.blind_config();
        assert_eq!(b.default_quota.max_bytes, 1000);
        assert_eq!(b.max_record, 500);
        assert_eq!(b.grace_ms, 2 * 86_400_000);
    }
}
