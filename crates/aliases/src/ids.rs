use std::fmt;

use serde::{Deserialize, Serialize};

use crate::AliasError;

/// Most bytes of an [`AliasAddress`].
pub const MAX_ADDRESS: usize = 254;
/// Most bytes of the local part of an alias, mailbox or recipient address.
pub const MAX_LOCAL: usize = 64;
/// Most bytes of the local part of a reverse address, which carries a whole recipient.
pub const MAX_REVERSE_LOCAL: usize = 200;
/// Most bytes of an [`AliasId`].
pub const MAX_ALIAS_ID: usize = 128;
/// Most bytes of a [`ServiceKind`].
pub const MAX_KIND: usize = 32;

/// Which alias service: 1 to [`MAX_KIND`] characters of `[a-z0-9-]`, starting with a letter
/// (`simplelogin`, `addy`, `firefox`, `duck`, `memory`). Checked when built and when
/// deserialized.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ServiceKind(String);

impl ServiceKind {
    /// Checks and wraps `kind`; [`AliasError::InvalidInput`] when it breaks the rules.
    pub fn new(kind: impl Into<String>) -> Result<Self, AliasError> {
        let kind = kind.into();
        let ok = !kind.is_empty()
            && kind.len() <= MAX_KIND
            && kind.as_bytes()[0].is_ascii_lowercase()
            && kind
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if ok {
            Ok(Self(kind))
        } else {
            Err(AliasError::InvalidInput)
        }
    }

    /// The kind as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServiceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ServiceKind {
    type Error = AliasError;
    fn try_from(s: String) -> Result<Self, AliasError> {
        Self::new(s)
    }
}

impl From<ServiceKind> for String {
    fn from(k: ServiceKind) -> String {
        k.0
    }
}

/// The service's own id of an alias: 1 to [`MAX_ALIAS_ID`] bytes of printable ASCII without
/// spaces. Opaque; compared byte for byte.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AliasId(String);

impl AliasId {
    /// Checks and wraps `id`; [`AliasError::InvalidInput`] when it breaks the rules.
    pub fn new(id: impl Into<String>) -> Result<Self, AliasError> {
        let id = id.into();
        if !id.is_empty() && id.len() <= MAX_ALIAS_ID && id.bytes().all(|b| b.is_ascii_graphic()) {
            Ok(Self(id))
        } else {
            Err(AliasError::InvalidInput)
        }
    }

    /// The id as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AliasId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AliasId({} bytes)", self.0.len())
    }
}

impl TryFrom<String> for AliasId {
    type Error = AliasError;
    fn try_from(s: String) -> Result<Self, AliasError> {
        Self::new(s)
    }
}

impl From<AliasId> for String {
    fn from(k: AliasId) -> String {
        k.0
    }
}

fn local_ok(local: &str, max: usize) -> bool {
    !local.is_empty()
        && local.len() <= max
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+/=?^_`{|}~.-".contains(&b))
}

/// Whether `domain` is a lowercase DNS name of at least two labels, each 1 to 63 characters of
/// `[a-z0-9-]` not starting or ending with `-`, at most 253 bytes, with a top label that is not
/// all digits.
pub fn domain_ok(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    domain.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && !labels
            .last()
            .is_some_and(|t| t.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `domain` is `base` or a name under it.
pub fn under(domain: &str, base: &str) -> bool {
    domain == base
        || domain
            .strip_suffix(base)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// An alias, mailbox or reverse address, lowercased: a dot-atom local part of 1 to [`MAX_LOCAL`]
/// bytes ([`MAX_REVERSE_LOCAL`] for a reverse address) and a domain passing [`domain_ok`], at
/// most [`MAX_ADDRESS`] bytes in all. No quoted local parts, no address literals, no Unicode.
/// Deserializing accepts what either constructor builds. `Debug` shows only the length
/// (addresses never reach logs).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AliasAddress(String);

impl AliasAddress {
    /// Checks, lowercases and wraps `address`; [`AliasError::InvalidInput`] when it breaks the
    /// rules.
    pub fn new(address: impl AsRef<str>) -> Result<Self, AliasError> {
        Self::checked(address.as_ref(), MAX_LOCAL)
    }

    /// As [`AliasAddress::new`] for a reverse address, whose local part may hold up to
    /// [`MAX_REVERSE_LOCAL`] bytes.
    pub fn new_reverse(address: impl AsRef<str>) -> Result<Self, AliasError> {
        Self::checked(address.as_ref(), MAX_REVERSE_LOCAL)
    }

    fn checked(address: &str, max_local: usize) -> Result<Self, AliasError> {
        let address = address.to_ascii_lowercase();
        let Some((local, domain)) = address.rsplit_once('@') else {
            return Err(AliasError::InvalidInput);
        };
        if address.len() <= MAX_ADDRESS && local_ok(local, max_local) && domain_ok(domain) {
            Ok(Self(address))
        } else {
            Err(AliasError::InvalidInput)
        }
    }

    /// Builds `local@domain` and checks it.
    pub fn from_parts(local: &str, domain: &str) -> Result<Self, AliasError> {
        if local.contains('@') || domain.contains('@') {
            return Err(AliasError::InvalidInput);
        }
        Self::new(format!("{local}@{domain}"))
    }

    /// Builds the reverse address `local@domain` and checks it as [`AliasAddress::new_reverse`].
    pub fn reverse_from_parts(local: &str, domain: &str) -> Result<Self, AliasError> {
        if local.contains('@') || domain.contains('@') {
            return Err(AliasError::InvalidInput);
        }
        Self::new_reverse(format!("{local}@{domain}"))
    }

    /// Whether the local part fits [`MAX_LOCAL`], as every alias, mailbox and recipient does.
    pub fn is_ordinary(&self) -> bool {
        self.local_part().len() <= MAX_LOCAL
    }

    /// The address as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The local part before the last `@`.
    pub fn local_part(&self) -> &str {
        self.0.rsplit_once('@').map(|(l, _)| l).unwrap_or_default()
    }

    /// The domain after the `@`.
    pub fn domain(&self) -> &str {
        self.0.rsplit_once('@').map(|(_, d)| d).unwrap_or_default()
    }
}

impl fmt::Debug for AliasAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AliasAddress({} bytes)", self.0.len())
    }
}

impl TryFrom<String> for AliasAddress {
    type Error = AliasError;
    fn try_from(s: String) -> Result<Self, AliasError> {
        Self::new_reverse(s)
    }
}

impl From<AliasAddress> for String {
    fn from(k: AliasAddress) -> String {
        k.0
    }
}
