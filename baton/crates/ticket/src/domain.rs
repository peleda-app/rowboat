use crate::TicketError;

/// The longest domain, in bytes.
pub const MAX_DOMAIN: usize = 32;

/// The application's name for its edge objects, which every signing context and derived hash
/// key starts with: `<domain>/<kind>/v1\0` and `<domain> <purpose> v1`.
///
/// Guarantees: 1 to [`MAX_DOMAIN`] bytes of `[a-z0-9-]`, so it holds neither `/`, a space nor
/// NUL and no context of one domain is a prefix of a context of another domain or kind.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Domain(String);

impl Domain {
    /// Checks and wraps `name`; [`TicketError::Invalid`] (`"domain"`) otherwise.
    pub fn new(name: impl Into<String>) -> Result<Self, TicketError> {
        let name = name.into();
        let ok = !name.is_empty()
            && name.len() <= MAX_DOMAIN
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if ok {
            Ok(Self(name))
        } else {
            Err(TicketError::Invalid("domain"))
        }
    }

    /// The domain as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The signing context of `kind`: `<domain>/<kind>/v1\0`.
    pub fn context(&self, kind: &str) -> Vec<u8> {
        format!("{}/{kind}/v1\0", self.0).into_bytes()
    }

    /// The BLAKE3 key-derivation context of `purpose`: `<domain> <purpose> v1`.
    pub fn derive_context(&self, purpose: &str) -> String {
        format!("{} {purpose} v1", self.0)
    }

    /// The context a ticket signature covers before the body.
    pub fn ticket_context(&self) -> Vec<u8> {
        self.context("ticket")
    }

    /// The context a revocation snapshot signature covers before the body.
    pub fn revocations_context(&self) -> Vec<u8> {
        self.context("revocations")
    }

    /// The context a presentation signature covers first.
    pub fn present_context(&self) -> Vec<u8> {
        self.context("present")
    }
}
