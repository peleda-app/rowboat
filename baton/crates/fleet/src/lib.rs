//! The fleet: which edge servers exist, where, and which are healthy, and how a client picks one.
//!
//! A fleet document is a JSON document `{"version":1,"body":"<base64url>","signature":"<base64url>"}`
//! (unpadded RFC 4648 base64url, unknown fields refused). `body` is the JSON encoding of a
//! [`Fleet`] and is signed verbatim, so no canonical JSON is needed: the signature is a 64-byte
//! Ed25519 signature over the domain's fleet context (`<domain>/fleet/v1\0`) followed by the body
//! bytes, checked strictly under a non-weak key, the same scheme as `baton-ticket` with its own
//! context.
//!
//! Clients keep the highest `serial` they accepted and refuse an older document ([`FleetState`]).
//! They order regions by measured latency ([`order_regions`]) and, inside a region, the healthy
//! servers by rendezvous hashing of the group id ([`rank`]): every device of a group computes the
//! same order without coordinating, and when a server leaves only the groups it served move.
//!
//! Nothing here does I/O; latencies are measured by the caller.

mod hrw;
#[cfg(test)]
mod tests;

use baton_ticket::Domain;
use baton_ticket::envelope::{self, EnvelopeError, signed_message};
use data_encoding::BASE64URL_NOPAD;
use ed25519_dalek::{Signature, VerifyingKey};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

pub use hrw::{order_regions, preferred, rank, route, score};

/// The document and body version this crate writes and accepts.
pub const FLEET_VERSION: u8 = 1;

/// The largest fleet document accepted, in bytes.
pub const MAX_FLEET_DOCUMENT: usize = 128 * 1024;

/// The most regions in one fleet.
pub const MAX_REGIONS: usize = 32;

/// The most servers in one region.
pub const MAX_SERVERS_PER_REGION: usize = 64;

/// The longest region or server id, in bytes.
pub const MAX_ID: usize = 24;

/// The longest server host name, in bytes.
pub const MAX_HOST: usize = 253;

/// Why a fleet document was refused or could not be built.
///
/// `Display` names the kind of failure only, never content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FleetError {
    /// Larger than [`MAX_FLEET_DOCUMENT`].
    #[error("too large")]
    TooLarge,
    /// Not the JSON document or body this crate writes, including bad base64, trailing data,
    /// unknown fields and a signature that is not 64 bytes.
    #[error("malformed")]
    Malformed,
    /// The signer key is not a valid, non-weak Ed25519 key.
    #[error("bad public key")]
    BadKey,
    /// The signature does not verify under the signer key and the domain's fleet context.
    #[error("bad signature")]
    BadSignature,
    /// A version this build does not know.
    #[error("unknown version {0}")]
    UnknownVersion(u8),
    /// The body breaks a rule of [`Fleet::check`]; the text names it.
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// A document with a lower serial than the one held.
    #[error("fleet rollback")]
    Rollback,
    /// A document with the held serial but different content.
    #[error("fleet conflict")]
    Conflict,
}

impl From<EnvelopeError> for FleetError {
    fn from(e: EnvelopeError) -> Self {
        match e {
            EnvelopeError::TooLarge => FleetError::TooLarge,
            EnvelopeError::Malformed => FleetError::Malformed,
            EnvelopeError::BadKey => FleetError::BadKey,
            EnvelopeError::BadSignature => FleetError::BadSignature,
        }
    }
}

/// One edge server.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// The server's id, unique in the fleet: 1 to [`MAX_ID`] bytes of `[a-z0-9-]`. It is the
    /// input of rendezvous hashing, so renaming a server moves its groups.
    pub id: String,
    /// Its DNS name: lowercase labels of `[a-z0-9-]`, at least two, at most [`MAX_HOST`] bytes.
    pub host: String,
    /// Whether control saw it healthy when it signed the document.
    pub healthy: bool,
}

/// One region: servers close to each other.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Region {
    /// The region's id, unique in the fleet, same syntax as a server id.
    pub id: String,
    /// 1 to [`MAX_SERVERS_PER_REGION`] servers.
    pub servers: Vec<Server>,
}

impl Region {
    /// The healthy servers, in document order.
    pub fn healthy(&self) -> impl Iterator<Item = &Server> {
        self.servers.iter().filter(|s| s.healthy)
    }
}

/// What a fleet document says.
///
/// Rules ([`Fleet::check`]): version [`FLEET_VERSION`]; `serial` at least 1; 1 to
/// [`MAX_REGIONS`] regions with unique ids; every server id unique across the fleet; ids and host
/// names as their fields say.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fleet {
    /// The body version; [`FLEET_VERSION`].
    pub version: u8,
    /// Rises with every change of content; clients refuse a lower one.
    pub serial: u64,
    /// When control signed it, milliseconds since the Unix epoch.
    pub issued_at: u64,
    /// The regions.
    pub regions: Vec<Region>,
}

fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn host_ok(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_HOST {
        return false;
    }
    let mut labels = 0;
    for label in host.split('.') {
        labels += 1;
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return false;
        }
    }
    labels >= 2
}

impl Fleet {
    /// Checks every rule of the body, without the signature.
    pub fn check(&self) -> Result<(), FleetError> {
        if self.version != FLEET_VERSION {
            return Err(FleetError::UnknownVersion(self.version));
        }
        if self.serial == 0 {
            return Err(FleetError::Invalid("serial"));
        }
        if self.regions.is_empty() || self.regions.len() > MAX_REGIONS {
            return Err(FleetError::Invalid("region count"));
        }
        let mut regions = std::collections::BTreeSet::new();
        let mut servers = std::collections::BTreeSet::new();
        for r in &self.regions {
            if !id_ok(&r.id) {
                return Err(FleetError::Invalid("region id"));
            }
            if !regions.insert(r.id.as_str()) {
                return Err(FleetError::Invalid("duplicate region"));
            }
            if r.servers.is_empty() || r.servers.len() > MAX_SERVERS_PER_REGION {
                return Err(FleetError::Invalid("server count"));
            }
            for s in &r.servers {
                if !id_ok(&s.id) {
                    return Err(FleetError::Invalid("server id"));
                }
                if !host_ok(&s.host) {
                    return Err(FleetError::Invalid("server host"));
                }
                if !servers.insert(s.id.as_str()) {
                    return Err(FleetError::Invalid("duplicate server"));
                }
            }
        }
        Ok(())
    }

    /// The region with this id.
    pub fn region(&self, id: &str) -> Option<&Region> {
        self.regions.iter().find(|r| r.id == id)
    }

    /// The server with this id and its region.
    pub fn server(&self, id: &str) -> Option<(&Region, &Server)> {
        self.regions
            .iter()
            .find_map(|r| r.servers.iter().find(|s| s.id == id).map(|s| (r, s)))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u8,
    body: String,
    signature: String,
}

/// The body bytes to sign for `fleet`, after [`Fleet::check`]: its JSON encoding, the same bytes
/// for the same fleet. [`FleetError::TooLarge`] when the document would exceed
/// [`MAX_FLEET_DOCUMENT`].
pub fn encode_fleet_body(fleet: &Fleet) -> Result<Vec<u8>, FleetError> {
    fleet.check()?;
    let body = serde_json::to_vec(fleet).map_err(|_| FleetError::Malformed)?;
    if body.len().div_ceil(3) * 4 + 160 > MAX_FLEET_DOCUMENT {
        return Err(FleetError::TooLarge);
    }
    Ok(body)
}

/// The fleet document bytes for a body and its signature.
pub fn fleet_document(body: &[u8], signature: [u8; 64]) -> Vec<u8> {
    serde_json::to_vec(&Document {
        version: FLEET_VERSION,
        body: BASE64URL_NOPAD.encode(body),
        signature: BASE64URL_NOPAD.encode(&signature),
    })
    .expect("JSON encoding of strings cannot fail")
}

/// The context a fleet signature covers before the body: `<domain>/fleet/v1\0`.
pub fn fleet_context(domain: &Domain) -> Vec<u8> {
    domain.context("fleet")
}

/// The message a signer signs for a fleet body.
pub fn fleet_message(domain: &Domain, body: &[u8]) -> Vec<u8> {
    signed_message(&fleet_context(domain), body)
}

/// Signs `fleet` with `key` under `domain` and returns the document bytes, after the checks of
/// [`encode_fleet_body`]: what [`verify_fleet`] accepts.
pub fn sign_fleet(domain: &Domain, key: &SigningKey, fleet: &Fleet) -> Result<Vec<u8>, FleetError> {
    let body = encode_fleet_body(fleet)?;
    let sig = key.sign(&fleet_message(domain, &body));
    Ok(fleet_document(&body, sig.to_bytes()))
}

/// Accepts a fleet document only if every check passes, in this order: the signer key is valid and
/// not weak, at most [`MAX_FLEET_DOCUMENT`] bytes, a document of version [`FLEET_VERSION`]
/// without unknown fields or trailing data, canonical base64url, a 64-byte signature verifying
/// strictly over the domain's fleet context and the body, then a body that decodes without unknown fields
/// and passes [`Fleet::check`].
pub fn verify_fleet(
    domain: &Domain,
    document: &[u8],
    signer: &[u8; 32],
) -> Result<Fleet, FleetError> {
    let key = envelope::verifying_key(signer)?;
    verify_with(domain, document, &key)
}

fn verify_with(domain: &Domain, document: &[u8], key: &VerifyingKey) -> Result<Fleet, FleetError> {
    if document.len() > MAX_FLEET_DOCUMENT {
        return Err(FleetError::TooLarge);
    }
    let doc: Document = serde_json::from_slice(document).map_err(|_| FleetError::Malformed)?;
    if doc.version != FLEET_VERSION {
        return Err(FleetError::UnknownVersion(doc.version));
    }
    let body = BASE64URL_NOPAD
        .decode(doc.body.as_bytes())
        .map_err(|_| FleetError::Malformed)?;
    let sig: [u8; 64] = BASE64URL_NOPAD
        .decode(doc.signature.as_bytes())
        .map_err(|_| FleetError::Malformed)?
        .try_into()
        .map_err(|_| FleetError::Malformed)?;
    key.verify_strict(&fleet_message(domain, &body), &Signature::from_bytes(&sig))
        .map_err(|_| FleetError::BadSignature)?;
    let fleet: Fleet = serde_json::from_slice(&body).map_err(|_| FleetError::Malformed)?;
    fleet.check()?;
    Ok(fleet)
}

/// The result of offering a document to a [`FleetState`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Accepted {
    /// A document with a higher serial replaced the one held.
    New(u64),
    /// The same document again; nothing changed.
    Unchanged(u64),
}

/// The fleet a client or an edge holds: the pinned signer key and the highest-serial document
/// accepted.
///
/// Guarantees: the held serial never goes down; a document with a lower serial than the held one
/// or than the floor is refused ([`FleetError::Rollback`]), one with the held serial and other
/// content is refused ([`FleetError::Conflict`]), and a refused document changes nothing.
#[derive(Clone, Debug)]
pub struct FleetState {
    domain: Domain,
    key: VerifyingKey,
    floor: u64,
    current: Option<Fleet>,
}

impl FleetState {
    /// A state for `domain` pinned to `signer`, refusing serials below `floor` (the serial last
    /// persisted; 0 for none). [`FleetError::BadKey`] for an invalid or weak key.
    pub fn new(domain: &Domain, signer: &[u8; 32], floor: u64) -> Result<Self, FleetError> {
        Ok(Self {
            domain: domain.clone(),
            key: envelope::verifying_key(signer)?,
            floor,
            current: None,
        })
    }

    /// The held fleet, if any.
    pub fn current(&self) -> Option<&Fleet> {
        self.current.as_ref()
    }

    /// The held serial, 0 before the first document.
    pub fn serial(&self) -> u64 {
        self.current.as_ref().map_or(0, |f| f.serial)
    }

    /// Verifies `document` and holds it when its serial is higher than the held one.
    pub fn accept(&mut self, document: &[u8]) -> Result<Accepted, FleetError> {
        let fleet = verify_with(&self.domain, document, &self.key)?;
        if fleet.serial < self.serial().max(self.floor) {
            return Err(FleetError::Rollback);
        }
        if let Some(current) = &self.current
            && current.serial == fleet.serial
        {
            return if current == &fleet {
                Ok(Accepted::Unchanged(fleet.serial))
            } else {
                Err(FleetError::Conflict)
            };
        }
        let serial = fleet.serial;
        self.current = Some(fleet);
        Ok(Accepted::New(serial))
    }
}
