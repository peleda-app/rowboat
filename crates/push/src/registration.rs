use serde::{Deserialize, Serialize};

use crate::{PushError, PushPublic};

/// The version of [`Registration`].
pub const REGISTRATION_VERSION: u8 = 1;
/// Most bytes of an encoded registration.
pub const MAX_REGISTRATION: usize = 8 * 1024;
/// Most bytes of an FCM registration token.
pub const MAX_FCM_TOKEN: usize = 4096;
/// Most bytes of a UnifiedPush endpoint.
pub const MAX_UNIFIEDPUSH_URL: usize = 2048;
/// Most bytes of an APNs topic (the app's bundle id).
pub const MAX_TOPIC: usize = 255;

/// Where a device receives pushes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Platform {
    /// Apple Push Notification service, production.
    Apns,
    /// Apple Push Notification service, the development environment.
    ApnsSandbox,
    /// Firebase Cloud Messaging HTTP v1.
    Fcm,
    /// A UnifiedPush or ntfy endpoint the device's distributor gave it.
    UnifiedPush,
    /// Directly over the group's link while the device is online; no token.
    Link,
}

impl Platform {
    /// The name used in logs and the API.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apns => "apns",
            Self::ApnsSandbox => "apns-sandbox",
            Self::Fcm => "fcm",
            Self::UnifiedPush => "unifiedpush",
            Self::Link => "link",
        }
    }
}

/// A device's push registration: the body of the record the device signs into its group.
/// `Debug` hides the token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    /// [`REGISTRATION_VERSION`].
    pub v: u8,
    /// Where pushes go.
    pub platform: Platform,
    /// The platform's address of the device: the APNs device token (lowercase hex), the FCM
    /// registration token, the UnifiedPush endpoint URL; empty for [`Platform::Link`].
    pub token: String,
    /// The APNs topic (the app's bundle id); only for APNs.
    pub topic: Option<String>,
    /// The device's push public key ([`PushPublic`]).
    pub key: Vec<u8>,
    /// When the device registered, Unix milliseconds.
    pub created_ms: i64,
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration")
            .field("platform", &self.platform)
            .field("token", &"<hidden>")
            .field("created_ms", &self.created_ms)
            .finish()
    }
}

fn printable(s: &str) -> bool {
    s.bytes().all(|b| (0x21..0x7f).contains(&b))
}

/// Whether `token` and `topic` have the form [`Registration::new`] accepts for `platform`, so a
/// device can check what its platform gave it before it asks the node to register it.
pub fn token_ok(platform: Platform, token: &str, topic: Option<&str>) -> bool {
    check_token(platform, token, topic).is_ok()
}

fn check_token(platform: Platform, token: &str, topic: Option<&str>) -> Result<(), PushError> {
    let topic_ok = |t: Option<&str>| {
        t.is_some_and(|t| {
            !t.is_empty()
                && t.len() <= MAX_TOPIC
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
    };
    let ok = match platform {
        Platform::Apns | Platform::ApnsSandbox => {
            (64..=200).contains(&token.len())
                && token.len().is_multiple_of(2)
                && token
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                && topic_ok(topic)
        }
        Platform::Fcm => {
            !token.is_empty()
                && token.len() <= MAX_FCM_TOKEN
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
                && topic.is_none()
        }
        Platform::UnifiedPush => {
            token.len() <= MAX_UNIFIEDPUSH_URL
                && printable(token)
                && (token.starts_with("https://") || token.starts_with("http://"))
                && token.len() > "https://".len()
                && topic.is_none()
        }
        Platform::Link => token.is_empty() && topic.is_none(),
    };
    if ok { Ok(()) } else { Err(PushError::Invalid) }
}

impl Registration {
    /// A registration, checked: APNs tokens are 64 to 200 lowercase hex characters with a topic;
    /// FCM tokens 1 to [`MAX_FCM_TOKEN`] bytes of `[A-Za-z0-9_:.-]`; UnifiedPush endpoints
    /// `http://` or `https://` URLs of printable ASCII up to [`MAX_UNIFIEDPUSH_URL`] bytes (the
    /// sender decides which it accepts); a link registration has no token.
    pub fn new(
        platform: Platform,
        token: &str,
        topic: Option<&str>,
        key: &PushPublic,
        created_ms: i64,
    ) -> Result<Self, PushError> {
        let r = Self {
            v: REGISTRATION_VERSION,
            platform,
            token: token.to_owned(),
            topic: topic.map(str::to_owned),
            key: key.as_bytes().to_vec(),
            created_ms,
        };
        r.check()?;
        Ok(r)
    }

    /// Checks every rule of [`Registration::new`] and the version.
    pub fn check(&self) -> Result<(), PushError> {
        if self.v != REGISTRATION_VERSION {
            return Err(PushError::UnsupportedVersion(self.v));
        }
        if self.created_ms < 0 {
            return Err(PushError::Invalid);
        }
        check_token(self.platform, &self.token, self.topic.as_deref())?;
        PushPublic::from_bytes(&self.key)?;
        Ok(())
    }

    /// The push public key.
    pub fn public(&self) -> Result<PushPublic, PushError> {
        PushPublic::from_bytes(&self.key)
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("a registration serializes")
    }

    /// Parses the canonical encoding and checks it; one encoding per value, never panics.
    pub fn decode(bytes: &[u8]) -> Result<Self, PushError> {
        if bytes.len() > MAX_REGISTRATION {
            return Err(PushError::TooLarge);
        }
        let r: Self = postcard::from_bytes(bytes).map_err(|_| PushError::Invalid)?;
        if r.encode() != bytes {
            return Err(PushError::Invalid);
        }
        r.check()?;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PushSecret;

    fn key() -> PushPublic {
        PushSecret::generate().public()
    }

    #[test]
    fn token_ok_says_what_a_registration_accepts() {
        assert!(token_ok(
            Platform::UnifiedPush,
            "https://ntfy.example.org/up",
            None
        ));
        assert!(!token_ok(
            Platform::UnifiedPush,
            "HTTPS://ntfy.example.org/up",
            None
        ));
        assert!(token_ok(
            Platform::Apns,
            &"ab".repeat(32),
            Some("app.peleda.mobile")
        ));
        assert!(!token_ok(
            Platform::Apns,
            &"ab".repeat(32),
            Some("app/peleda")
        ));
        assert!(!token_ok(Platform::Fcm, "a/b", None));
    }

    #[test]
    fn each_platform_checks_its_token() {
        let k = key();
        let apns = "0a".repeat(32);
        assert!(
            Registration::new(Platform::Apns, &apns, Some("app.example.peleda"), &k, 1).is_ok()
        );
        assert!(
            Registration::new(Platform::Apns, &apns, None, &k, 1).is_err(),
            "no topic"
        );
        assert!(Registration::new(Platform::Apns, &apns.to_uppercase(), Some("t"), &k, 1).is_err());
        assert!(Registration::new(Platform::Fcm, "abc:DEF-1_2", None, &k, 1).is_ok());
        assert!(Registration::new(Platform::Fcm, "a b", None, &k, 1).is_err());
        assert!(
            Registration::new(Platform::Fcm, &"a".repeat(MAX_FCM_TOKEN + 1), None, &k, 1).is_err()
        );
        assert!(
            Registration::new(
                Platform::UnifiedPush,
                "https://push.example.com/up/x",
                None,
                &k,
                1
            )
            .is_ok()
        );
        assert!(
            Registration::new(Platform::UnifiedPush, "ftp://example.com", None, &k, 1).is_err()
        );
        assert!(
            Registration::new(
                Platform::UnifiedPush,
                "https://example.com/\r\nx",
                None,
                &k,
                1
            )
            .is_err()
        );
        assert!(Registration::new(Platform::Link, "", None, &k, 1).is_ok());
        assert!(Registration::new(Platform::Link, "x", None, &k, 1).is_err());
        assert!(Registration::new(Platform::Link, "", None, &k, -1).is_err());
    }

    #[test]
    fn the_encoding_is_canonical_and_checked() {
        let r = Registration::new(Platform::Fcm, "canary7", None, &key(), 5).unwrap();
        let bytes = r.encode();
        assert_eq!(Registration::decode(&bytes).unwrap(), r);
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Registration::decode(&longer).is_err());
        let mut bad_key = r.clone();
        bad_key.key.truncate(10);
        assert!(Registration::decode(&bad_key.encode()).is_err());
        assert!(Registration::decode(&vec![0u8; MAX_REGISTRATION + 1]).is_err());
        assert!(
            !format!("{r:?}").contains("canary7"),
            "Debug hides the token"
        );
    }
}
