use serde::{Deserialize, Serialize};

use crate::{PushError, PushPublic};

/// The version of [`Registration`]: 2 since the push gateway grant (version 1 had no
/// `gateway` field and is refused).
pub const REGISTRATION_VERSION: u8 = 2;
/// Most bytes of an encoded registration: a gateway grant with [`MAX_GATEWAY_SENDERS`] sealed
/// sender keys fits.
pub const MAX_REGISTRATION: usize = 60 * 1024;
/// Most bytes of a gateway's name in a [`GatewayGrant`].
pub const MAX_GATEWAY_AUDIENCE: usize = 253;
/// Most bytes of a gateway's URL in a [`GatewayGrant`].
pub const MAX_GATEWAY_URL: usize = 2048;
/// Most bytes of the signed capability in a [`GatewayGrant`].
pub const MAX_GATEWAY_CAPABILITY: usize = 4 * 1024;
/// Most nodes a [`GatewayGrant`] seals its sender key to.
pub const MAX_GATEWAY_SENDERS: usize = 32;
/// Most bytes of a [`SealedSender`]'s encapsulated key.
pub const MAX_SEALED_SENDER_ENC: usize = 1200;
/// Most bytes of a [`SealedSender`]'s ciphertext.
pub const MAX_SEALED_SENDER_CT: usize = 128;

/// The sender key of a [`GatewayGrant`], sealed to one node of the group (HPKE to the KEM key
/// of its certificate). `Debug` shows the node only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSender {
    /// The node it is sealed to.
    pub node: [u8; 32],
    /// The encapsulated key.
    pub enc: Vec<u8>,
    /// The ciphertext and tag.
    pub ct: Vec<u8>,
}

impl std::fmt::Debug for SealedSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedSender").finish_non_exhaustive()
    }
}

/// A device's permission for its group's nodes to push to it through a push gateway: the
/// signed capability (`rowboat-push-gateway`) and its sender key, sealed to each node that
/// counted when the device signed it, never in the clear. `Debug` hides everything but sizes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayGrant {
    /// The gateway's name, the capability's audience.
    pub audience: String,
    /// The gateway's base URL (`https://`).
    pub url: String,
    /// The signed capability bytes.
    pub capability: Vec<u8>,
    /// The sender key sealed to each node, in increasing node order, each node once.
    pub senders: Vec<SealedSender>,
    /// When the device last withdrew its older capabilities at the gateway (after a node of the
    /// group was removed): it posts the revoke again with every re-signing until those expire.
    pub revoke_before_ms: Option<i64>,
}

impl std::fmt::Debug for GatewayGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayGrant")
            .field("senders", &self.senders.len())
            .finish_non_exhaustive()
    }
}

impl GatewayGrant {
    /// Checks the grant's shape: a gateway name of 1 to [`MAX_GATEWAY_AUDIENCE`] bytes of
    /// `[a-z0-9.-]`, an `https://` or `http://` URL of printable ASCII up to
    /// [`MAX_GATEWAY_URL`] bytes, a capability of 1 to [`MAX_GATEWAY_CAPABILITY`] bytes, at most
    /// [`MAX_GATEWAY_SENDERS`] sealed keys (none while the device has no other node) in strictly increasing node order within their size
    /// limits, a revoke time that is not negative. The capability's signature is checked by its
    /// users.
    pub fn check(&self) -> Result<(), PushError> {
        let audience_ok = !self.audience.is_empty()
            && self.audience.len() <= MAX_GATEWAY_AUDIENCE
            && self
                .audience
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        let url_ok = self.url.len() <= MAX_GATEWAY_URL
            && printable(&self.url)
            && ((self.url.starts_with("https://") && self.url.len() > 8)
                || (self.url.starts_with("http://") && self.url.len() > 7));
        let senders_ok = self.senders.len() <= MAX_GATEWAY_SENDERS
            && self.senders.windows(2).all(|w| w[0].node < w[1].node)
            && self.senders.iter().all(|s| {
                !s.enc.is_empty()
                    && s.enc.len() <= MAX_SEALED_SENDER_ENC
                    && !s.ct.is_empty()
                    && s.ct.len() <= MAX_SEALED_SENDER_CT
            });
        let ok = audience_ok
            && url_ok
            && !self.capability.is_empty()
            && self.capability.len() <= MAX_GATEWAY_CAPABILITY
            && senders_ok
            && self.revoke_before_ms.is_none_or(|t| t >= 0);
        if ok { Ok(()) } else { Err(PushError::Invalid) }
    }

    /// The sealed sender key for `node`, when the grant has one.
    pub fn sender_for(&self, node: &[u8; 32]) -> Option<&SealedSender> {
        self.senders
            .binary_search_by(|s| s.node.cmp(node))
            .ok()
            .map(|i| &self.senders[i])
    }
}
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
    /// The device's push gateway grant, once it has one; never for [`Platform::Link`].
    pub gateway: Option<GatewayGrant>,
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration")
            .field("platform", &self.platform)
            .field("token", &"<hidden>")
            .field("created_ms", &self.created_ms)
            .field("gateway", &self.gateway)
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
            gateway: None,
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
        if let Some(g) = &self.gateway {
            if self.platform == Platform::Link {
                return Err(PushError::Invalid);
            }
            g.check()?;
        }
        Ok(())
    }

    /// The same registration with `gateway` as its grant, checked.
    pub fn with_gateway(mut self, gateway: Option<GatewayGrant>) -> Result<Self, PushError> {
        self.gateway = gateway;
        self.check()?;
        if self.encode().len() > MAX_REGISTRATION {
            return Err(PushError::TooLarge);
        }
        Ok(self)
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

    fn grant() -> GatewayGrant {
        GatewayGrant {
            audience: "alerts.example".into(),
            url: "https://alerts.example".into(),
            capability: vec![7; 300],
            senders: vec![
                SealedSender {
                    node: [1; 32],
                    enc: vec![2; 1120],
                    ct: vec![3; 48],
                },
                SealedSender {
                    node: [4; 32],
                    enc: vec![2; 1120],
                    ct: vec![3; 48],
                },
            ],
            revoke_before_ms: None,
        }
    }

    #[test]
    fn a_gateway_grant_round_trips_and_is_checked() {
        let r = Registration::new(Platform::Fcm, "canary7", None, &key(), 5)
            .unwrap()
            .with_gateway(Some(grant()))
            .unwrap();
        assert_eq!(Registration::decode(&r.encode()).unwrap(), r);
        assert_eq!(
            r.gateway
                .as_ref()
                .unwrap()
                .sender_for(&[4; 32])
                .unwrap()
                .node,
            [4; 32]
        );
        assert!(r.gateway.as_ref().unwrap().sender_for(&[9; 32]).is_none());
        let shown = format!("{r:?}");
        assert!(!shown.contains("canary7") && !shown.contains("alerts.example"));

        let base = Registration::new(Platform::Fcm, "t", None, &key(), 5).unwrap();
        let bad = |f: fn(&mut GatewayGrant)| {
            let mut g = grant();
            f(&mut g);
            base.clone().with_gateway(Some(g)).is_err()
        };
        assert!(bad(|g| g.audience = "Alerts.example".into()));
        assert!(bad(|g| g.audience.clear()));
        assert!(bad(|g| g.url = "ftp://alerts.example".into()));
        assert!(bad(|g| g.url = "https://a\r\nb".into()));
        assert!(bad(|g| g.capability.clear()));
        assert!(bad(|g| g.capability = vec![0; MAX_GATEWAY_CAPABILITY + 1]));
        assert!(bad(|g| g.senders.reverse()));
        assert!(bad(|g| {
            let s = g.senders[0].clone();
            g.senders.push(s);
        }));
        assert!(bad(
            |g| g.senders[0].enc = vec![0; MAX_SEALED_SENDER_ENC + 1]
        ));
        assert!(bad(|g| g.senders[0].ct.clear()));
        assert!(bad(|g| g.revoke_before_ms = Some(-1)));
        assert!(bad(|g| {
            g.senders = (0..=MAX_GATEWAY_SENDERS as u8)
                .map(|n| SealedSender {
                    node: [n; 32],
                    enc: vec![1],
                    ct: vec![1],
                })
                .collect();
        }));
        let link = Registration::new(Platform::Link, "", None, &key(), 5).unwrap();
        assert!(
            link.with_gateway(Some(grant())).is_err(),
            "no grant for the link"
        );
    }

    #[test]
    fn the_largest_grant_fits_a_registration() {
        let senders = (0..MAX_GATEWAY_SENDERS as u8)
            .map(|n| SealedSender {
                node: [n; 32],
                enc: vec![1; MAX_SEALED_SENDER_ENC],
                ct: vec![1; MAX_SEALED_SENDER_CT],
            })
            .collect();
        let g = GatewayGrant {
            audience: "a".repeat(MAX_GATEWAY_AUDIENCE),
            url: format!("https://{}", "a".repeat(MAX_GATEWAY_URL - 8)),
            capability: vec![1; MAX_GATEWAY_CAPABILITY],
            senders,
            revoke_before_ms: Some(i64::MAX),
        };
        let r = Registration::new(Platform::Fcm, &"a".repeat(MAX_FCM_TOKEN), None, &key(), 5)
            .unwrap()
            .with_gateway(Some(g))
            .unwrap();
        assert!(r.encode().len() <= MAX_REGISTRATION);
    }

    #[test]
    fn a_version_one_registration_is_refused() {
        let mut r = Registration::new(Platform::Fcm, "t", None, &key(), 5).unwrap();
        r.v = 1;
        assert_eq!(
            Registration::decode(&r.encode()),
            Err(PushError::UnsupportedVersion(1))
        );
    }
}
