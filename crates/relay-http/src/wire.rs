//! The portal's device wire format: signed request headers (`hallway-reqsig/v1`), the spellings
//! of keys, nonces, groups and request ids, the request bodies and the answers.

use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD, HEXLOWER};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The context line every device signature starts with.
pub const CONTEXT: &str = "hallway-reqsig/v1";
/// The header carrying the device key.
pub const HEADER_KEY: &str = "x-hallway-key";
/// The header carrying the signing time.
pub const HEADER_TIME: &str = "x-hallway-time";
/// The header carrying the nonce.
pub const HEADER_NONCE: &str = "x-hallway-nonce";
/// The header carrying the signature.
pub const HEADER_SIGNATURE: &str = "x-hallway-signature";
/// The registration route.
pub const DEVICES: &str = "/api/v1/devices";
/// The renewal route; a result is fetched under it by request id.
pub const TICKETS: &str = "/api/v1/tickets";

/// A 32-byte key in the portal's text form: lowercase base32 without padding, 52 characters.
pub fn key_text(key: &[u8; 32]) -> String {
    BASE32_NOPAD.encode(key).to_ascii_lowercase()
}

/// A 16-byte nonce in the portal's text form: lowercase base32 without padding, 26 characters.
pub fn nonce_text(nonce: &[u8; 16]) -> String {
    BASE32_NOPAD.encode(nonce).to_ascii_lowercase()
}

/// A group id in the portal's text form: base64url without padding, 43 characters.
pub fn group_text(group: &[u8; 32]) -> String {
    BASE64URL_NOPAD.encode(group)
}

/// The exact text a device signs for one request.
pub fn canonical(method: &str, path: &str, time: u64, nonce: &str, body: &[u8]) -> String {
    format!(
        "{CONTEXT}\n{method}\n{path}\n{time}\n{nonce}\n{}",
        HEXLOWER.encode(&Sha256::digest(body))
    )
}

/// The four signed headers of one request, as `(name, value)`.
pub fn sign(
    key: &SigningKey,
    method: &str,
    path: &str,
    body: &[u8],
    time: u64,
    nonce: &[u8; 16],
) -> [(&'static str, String); 4] {
    let nonce = nonce_text(nonce);
    let signature = key.sign(canonical(method, path, time, &nonce, body).as_bytes());
    [
        (HEADER_KEY, key_text(&key.verifying_key().to_bytes())),
        (HEADER_TIME, time.to_string()),
        (HEADER_NONCE, nonce),
        (
            HEADER_SIGNATURE,
            BASE64URL_NOPAD.encode(&signature.to_bytes()),
        ),
    ]
}

/// The portal's id of the renewal a device asked for with `key` and `nonce`: the first 16 bytes
/// of SHA-256 over `hallway-portal/ticket-request\0` and both parts, each prefixed with its
/// length as a big-endian u64.
pub fn request_id(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"hallway-portal/ticket-request\0");
    for part in [&key[..], &nonce[..]] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    let d = h.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&d[..16]);
    id
}

/// The body of a registration.
#[derive(Debug, Serialize)]
pub struct Register<'a> {
    /// Always `node`: the key is the node's link key.
    pub kind: &'static str,
    /// The group id's text form.
    pub group: String,
    /// The label shown in the portal's device list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<&'a str>,
    /// The signed-in account.
    pub account: &'a str,
}

/// The body of a renewal.
#[derive(Debug, Serialize)]
pub struct Renew<'a> {
    /// The group id's text form.
    pub group: String,
    /// The services asked for, by their catalog names.
    pub services: &'a [&'static str],
}

/// An answer that names a request, pending or issued.
#[derive(Debug, Deserialize)]
pub struct Answer {
    /// The request id, 32 lowercase hex characters.
    pub request: String,
    /// `pending` or `issued`.
    pub state: String,
    /// The seconds to wait before fetching, on a pending answer.
    #[serde(default)]
    pub retry_after: Option<u64>,
    /// The tickets, on an issued answer.
    #[serde(default)]
    pub tickets: Vec<IssuedTicket>,
    /// The services the plan does not include, on an issued answer.
    #[serde(default)]
    pub not_granted: Vec<String>,
}

/// One ticket of an issued answer.
#[derive(Debug, Deserialize)]
pub struct IssuedTicket {
    /// The service's catalog name.
    pub service: String,
    /// The ticket, base64url without padding.
    pub ticket: String,
}

/// An error answer: `{"error": "<code>"}`.
#[derive(Debug, Deserialize)]
pub struct Refusal {
    /// The code.
    pub error: String,
}

/// The request id of an answer, if it is the one spelling of 16 bytes.
pub fn parse_request(text: &str) -> Option<[u8; 16]> {
    let bytes = HEXLOWER.decode(text.as_bytes()).ok()?;
    bytes.try_into().ok()
}

/// A ticket's bytes from its text form, if it is the one spelling.
pub fn parse_ticket(text: &str) -> Option<Vec<u8>> {
    let bytes = BASE64URL_NOPAD.decode(text.as_bytes()).ok()?;
    (BASE64URL_NOPAD.encode(&bytes) == text).then_some(bytes)
}

/// The error code of a refusal body, or an empty string.
pub fn refusal(body: &[u8]) -> String {
    serde_json::from_slice::<Refusal>(body)
        .map(|r| r.error)
        .unwrap_or_default()
}
