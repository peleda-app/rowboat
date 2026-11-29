use crate::Signer;
use serde::{Deserialize, Serialize};

use crate::{
    BindingKeys, CODE_LEN, Challenge, SKEW_MS, Target, WireError, audience_ok, decode_exact,
    encode, open_self_signed, sign,
};

/// The context of a [`Register`] signature.
pub const REGISTER_CONTEXT: &[u8] = b"alerts-register/v1\0";
/// The context of a [`Confirm`] signature.
pub const CONFIRM_CONTEXT: &[u8] = b"alerts-confirm/v1\0";
/// The version of [`Register`], [`Confirm`] and [`Receipt`].
pub const REGISTER_VERSION: u8 = 1;
/// Most bytes of a signed register or confirm.
pub const MAX_REGISTER: usize = 4 * 1024;
/// How long a challenge code stays good: ten minutes.
pub const CHALLENGE_LIFETIME_MS: i64 = 10 * 60 * 1000;

pub(crate) const CHALLENGE_LABEL: &str = "challenge";
pub(crate) const RECEIPT_LABEL: &str = "receipt";

/// A device asks the gateway to prove it receives pushes at `target`. Signed by `device`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Register {
    /// [`REGISTER_VERSION`].
    pub v: u8,
    /// The gateway's name.
    pub audience: String,
    /// The device's node key.
    pub device: [u8; 32],
    /// Where it receives pushes.
    pub target: Target,
    /// When it signed, Unix milliseconds.
    pub at_ms: i64,
}

/// A device returns the code the challenge push brought. Signed by `device`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirm {
    /// [`REGISTER_VERSION`].
    pub v: u8,
    /// The gateway's name.
    pub audience: String,
    /// The device's node key.
    pub device: [u8; 32],
    /// The target the challenge went to.
    pub target: Target,
    /// The challenge's issue time.
    pub issued_ms: i64,
    /// The challenge's code.
    pub code: [u8; CODE_LEN],
}

/// The gateway's word that `device` proved it receives pushes at `target`: a MAC under the
/// gateway's binding key. The device puts it into every [`crate::Capability`] it signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// [`REGISTER_VERSION`].
    pub v: u8,
    /// When the gateway issued it, Unix milliseconds.
    pub issued_ms: i64,
    /// The MAC.
    pub mac: [u8; CODE_LEN],
}

impl Register {
    /// The signed bytes.
    pub fn sign(&self, key: &impl Signer) -> Vec<u8> {
        sign(key, REGISTER_CONTEXT, encode(self))
    }
}

impl Confirm {
    /// The signed bytes.
    pub fn sign(&self, key: &impl Signer) -> Vec<u8> {
        sign(key, CONFIRM_CONTEXT, encode(self))
    }
}

impl Receipt {
    /// The canonical encoding the gateway returns.
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }
}

/// Reads a receipt the gateway returned; canonical, version checked. Never panics.
pub fn decode_receipt(bytes: &[u8]) -> Result<Receipt, WireError> {
    if bytes.len() > 64 {
        return Err(WireError::TooLarge);
    }
    let r: Receipt = decode_exact(bytes)?;
    if r.v != REGISTER_VERSION {
        return Err(WireError::UnknownVersion);
    }
    Ok(r)
}

fn device_of<T: serde::de::DeserializeOwned>(
    body: &[u8],
    device: impl Fn(&T) -> [u8; 32],
) -> Result<[u8; 32], WireError> {
    decode_exact::<T>(body).map(|v| device(&v))
}

/// Accepts a signed [`Register`] for the gateway named `audience` at `now_ms`: signed by the
/// key it names, the known version, this audience, a target of its platform's form, signed
/// within [`SKEW_MS`] of now. Never panics.
pub fn verify_register(bytes: &[u8], audience: &str, now_ms: i64) -> Result<Register, WireError> {
    let body = open_self_signed(bytes, MAX_REGISTER, REGISTER_CONTEXT, |b| {
        device_of::<Register>(b, |r| r.device)
    })?;
    let r: Register = decode_exact(&body)?;
    if r.v != REGISTER_VERSION {
        return Err(WireError::UnknownVersion);
    }
    if !audience_ok(&r.audience) || r.audience != audience {
        return Err(WireError::WrongAudience);
    }
    if !r.target.ok() {
        return Err(WireError::BadTarget);
    }
    if r.at_ms.abs_diff(now_ms) > SKEW_MS.unsigned_abs() {
        return Err(WireError::Stale);
    }
    Ok(r)
}

/// The challenge for an accepted registration, issued at `now_ms` under the current binding
/// key. Deterministic: the gateway keeps no state between register and confirm.
pub fn issue_challenge(keys: &BindingKeys, r: &Register, now_ms: i64) -> Challenge {
    Challenge {
        issued_ms: now_ms,
        code: keys.issue(CHALLENGE_LABEL, &r.device, &r.target, now_ms),
    }
}

/// Accepts a signed [`Confirm`] and returns the [`Receipt`] for its device and target, issued at
/// `now_ms`: signed by the key it names, this audience, a well-formed target, a challenge issued
/// for exactly this device and target under one of `keys` no more than
/// [`CHALLENGE_LIFETIME_MS`] ago (and not in the future beyond [`SKEW_MS`]). Never panics.
pub fn verify_confirm(
    bytes: &[u8],
    audience: &str,
    keys: &BindingKeys,
    now_ms: i64,
) -> Result<(Confirm, Receipt), WireError> {
    let body = open_self_signed(bytes, MAX_REGISTER, CONFIRM_CONTEXT, |b| {
        device_of::<Confirm>(b, |c| c.device)
    })?;
    let c: Confirm = decode_exact(&body)?;
    if c.v != REGISTER_VERSION {
        return Err(WireError::UnknownVersion);
    }
    if !audience_ok(&c.audience) || c.audience != audience {
        return Err(WireError::WrongAudience);
    }
    if !c.target.ok() {
        return Err(WireError::BadTarget);
    }
    let age = now_ms.saturating_sub(c.issued_ms);
    if !(-SKEW_MS..=CHALLENGE_LIFETIME_MS).contains(&age) {
        return Err(WireError::BadChallenge);
    }
    if !keys.accepts(CHALLENGE_LABEL, &c.device, &c.target, c.issued_ms, &c.code) {
        return Err(WireError::BadChallenge);
    }
    let receipt = Receipt {
        v: REGISTER_VERSION,
        issued_ms: now_ms,
        mac: keys.issue(RECEIPT_LABEL, &c.device, &c.target, now_ms),
    };
    Ok((c, receipt))
}
