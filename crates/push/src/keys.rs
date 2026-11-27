use baton_keys::{KEM_SECRET_LEN, KemPublic, KemSecret};

use crate::PushError;

/// The length of a stored push secret key, in bytes.
pub const PUSH_SECRET_LEN: usize = KEM_SECRET_LEN;

/// A device's push secret key (an X-Wing seed). Wiped on drop; `Debug` hides it. Kept by the
/// device only: in its keystore, or in the notification extension's own store.
pub struct PushSecret(KemSecret);

impl std::fmt::Debug for PushSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PushSecret(<redacted>)")
    }
}

impl PushSecret {
    /// A fresh key from the operating system's random source.
    pub fn generate() -> Self {
        Self(KemSecret::generate())
    }

    /// The key stored as `bytes` by [`PushSecret::expose`]; [`PushError::InvalidKey`] for
    /// anything else.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PushError> {
        let seed: &[u8; PUSH_SECRET_LEN] = bytes.try_into().map_err(|_| PushError::InvalidKey)?;
        KemSecret::from_bytes(seed)
            .map(Self)
            .map_err(|_| PushError::InvalidKey)
    }

    /// The seed, only for storing the key in a secret store.
    pub fn expose(&self) -> &[u8; PUSH_SECRET_LEN] {
        self.0.expose()
    }

    /// The public key a registration carries.
    pub fn public(&self) -> PushPublic {
        PushPublic(self.0.public())
    }

    pub(crate) fn kem(&self) -> &KemSecret {
        &self.0
    }
}

/// A device's push public key. Construction checks that it parses as an X-Wing public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PushPublic(KemPublic);

impl PushPublic {
    /// Checks and wraps `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PushError> {
        KemPublic::from_bytes(bytes)
            .map(Self)
            .map_err(|_| PushError::InvalidKey)
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn kem(&self) -> &KemPublic {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_round_trips_and_hides_itself() {
        let s = PushSecret::generate();
        let back = PushSecret::from_bytes(s.expose()).unwrap();
        assert_eq!(s.public(), back.public());
        assert_eq!(format!("{s:?}"), "PushSecret(<redacted>)");
        assert!(PushSecret::from_bytes(&[0u8; 31]).is_err());
    }

    #[test]
    fn public_keys_are_checked() {
        let p = PushSecret::generate().public();
        assert_eq!(PushPublic::from_bytes(p.as_bytes()).unwrap(), p);
        assert!(PushPublic::from_bytes(&p.as_bytes()[1..]).is_err());
        assert!(PushPublic::from_bytes(&[]).is_err());
    }
}
