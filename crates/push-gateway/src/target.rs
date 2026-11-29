use serde::{Deserialize, Serialize};

use crate::Platform;

/// Most bytes of the gateway's name.
pub const MAX_AUDIENCE: usize = 253;
/// Most bytes of a WNS channel URI.
pub const MAX_WNS_CHANNEL: usize = 2048;

/// Where a device receives pushes. `Debug` hides the token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// The platform.
    pub platform: Platform,
    /// The APNs device token, FCM registration token, WNS channel URI or UnifiedPush endpoint.
    pub token: String,
    /// The APNs topic; `None` elsewhere.
    pub topic: Option<String>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("platform", &self.platform)
            .field("token", &"<hidden>")
            .finish()
    }
}

/// Whether `audience` is a usable gateway name: 1 to [`MAX_AUDIENCE`] bytes of
/// `[a-z0-9.-]`.
pub fn audience_ok(audience: &str) -> bool {
    !audience.is_empty()
        && audience.len() <= MAX_AUDIENCE
        && audience
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

impl Target {
    /// Whether the token and topic have their platform's form: rowboat's rules
    /// (`rowboat_push::token_ok`) for APNs, FCM and UnifiedPush; for WNS an `https://` (or `http://`, which the deliverer allows only for loopback in tests) URI of
    /// printable ASCII up to [`MAX_WNS_CHANNEL`] bytes and no topic. The deliverers check the
    /// host again before every request.
    pub fn ok(&self) -> bool {
        use rowboat_push::Platform as R;
        let rowboat = |p: R| rowboat_push::token_ok(p, &self.token, self.topic.as_deref());
        match self.platform {
            Platform::Apns => rowboat(R::Apns),
            Platform::ApnsSandbox => rowboat(R::ApnsSandbox),
            Platform::Fcm => rowboat(R::Fcm),
            Platform::UnifiedPush => rowboat(R::UnifiedPush) && self.endpoint().is_some(),
            Platform::Wns => {
                self.topic.is_none()
                    && self.token.len() <= MAX_WNS_CHANNEL
                    && ((self.token.starts_with("https://") && self.token.len() > 8)
                        || (self.token.starts_with("http://") && self.token.len() > 7))
                    && self.token.bytes().all(|b| (0x21..0x7f).contains(&b))
                    && self.endpoint().is_some()
            }
        }
    }

    fn endpoint(&self) -> Option<url::Url> {
        if !matches!(self.platform, Platform::UnifiedPush | Platform::Wns) {
            return None;
        }
        let rest = self
            .token
            .strip_prefix("https://")
            .or_else(|| self.token.strip_prefix("http://"))?;
        if rest.starts_with(['/', '\\']) {
            return None;
        }
        let u = url::Url::parse(&self.token).ok()?;
        let ok = matches!(u.scheme(), "https" | "http")
            && u.fragment().is_none()
            && u.username().is_empty()
            && u.password().is_none()
            && u.host_str().is_some_and(|h| !h.is_empty());
        ok.then_some(u)
    }

    fn canonical_endpoint(&self) -> Option<String> {
        let u = self.endpoint()?;
        let mut out = format!("{}://{}", u.scheme(), u.host_str()?);
        if let Some(port) = u.port() {
            out.push_str(&format!(":{port}"));
        }
        out.push_str(&unreserved_decoded(u.path()));
        if let Some(q) = u.query() {
            let mut pairs: Vec<String> = q
                .split('&')
                .filter(|p| !p.is_empty())
                .map(unreserved_decoded)
                .collect();
            pairs.sort();
            out.push('?');
            out.push_str(&pairs.join("&"));
        }
        Some(out)
    }

    /// A stable digest of the target, for the gateway's pseudonymous state (never the token).
    /// UnifiedPush endpoints and WNS channels are digested in a canonical form (scheme and host
    /// lowercased, default port dropped, dot segments resolved, unreserved percent-escapes
    /// decoded, query pairs sorted), so spellings of one endpoint share their limits and marks.
    pub fn digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("alerts target digest v2");
        match self.canonical_endpoint() {
            Some(c) => h.update(&[1]).update(&crate::encode(&(self.platform, c))),
            None => h.update(&[0]).update(&crate::encode(self)),
        };
        *h.finalize().as_bytes()
    }

    /// For a UnifiedPush endpoint, a digest of its host and port: the key of the gateway's
    /// per-host registration limit. `None` for every other platform.
    pub fn host_digest(&self) -> Option<[u8; 32]> {
        if self.platform != Platform::UnifiedPush {
            return None;
        }
        let u = self.endpoint()?;
        let host = format!("{}:{}", u.host_str()?, u.port_or_known_default()?);
        Some(
            *blake3::Hasher::new_derive_key("alerts endpoint host v1")
                .update(host.as_bytes())
                .finalize()
                .as_bytes(),
        )
    }
}

fn unreserved_decoded(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                let c = (h * 16 + l) as u8;
                if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
                    out.push(c as char);
                } else {
                    out.push('%');
                    out.push(b[i + 1].to_ascii_uppercase() as char);
                    out.push(b[i + 2].to_ascii_uppercase() as char);
                }
                i += 3;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}
