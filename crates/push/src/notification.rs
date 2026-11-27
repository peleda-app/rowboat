use baton_keys::{SealedBox, open_box, seal_box};
use zeroize::Zeroizing;

use crate::{PushError, PushPublic, PushSecret};

/// The version of the sealed envelope and of the plaintext inside it.
pub const PUSH_VERSION: u8 = 1;
/// The padded plaintext sizes, smallest first; a notification takes the smallest that fits.
pub const BUCKETS: [usize; 2] = [256, 512];
/// Most bytes of an account id.
pub const MAX_ACCOUNT: usize = 64;
/// Most bytes of a category id.
pub const MAX_CATEGORY: usize = 64;
/// Most grapheme clusters of the sender's display text, the ellipsis of a cut included.
pub const MAX_SENDER_GRAPHEMES: usize = 64;
/// Most bytes of the sender's display text.
pub const MAX_SENDER_BYTES: usize = 256;
/// Most bytes of a sealed payload.
pub const MAX_SEALED: usize = 1 + 2 + ENC_MAX + 512 + TAG;

const PURPOSE: &[u8] = b"rowboat-push/v1";
const MESSAGE_LEN: usize = 64;
const ENC_MAX: usize = 2048;
const TAG: usize = 16;

/// How strongly the device should alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Attention {
    /// Sound and banner.
    Alert,
    /// A badge or an in-place update only.
    Silent,
}

/// One new-mail notification for one device. Ids, the category, the sender's display text when
/// the person's policy shows it, the attention and the server's receive time; never a subject,
/// a body or an address the policy did not allow. `Debug` hides the sender.
#[derive(Clone, PartialEq, Eq)]
pub struct Notification {
    account: String,
    message: String,
    category: Option<String>,
    sender: Option<String>,
    attention: Attention,
    at_ms: i64,
}

impl std::fmt::Debug for Notification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notification")
            .field("account", &self.account)
            .field("message", &self.message)
            .field("category", &self.category)
            .field("sender", &self.sender.as_ref().map(|_| "<hidden>"))
            .field("attention", &self.attention)
            .field("at_ms", &self.at_ms)
            .finish()
    }
}

/// The key a notification is deduplicated by: the same for every node and every mailbox the
/// message sits in, so a handover or a move never shows one message twice on a device that
/// remembers the keys it showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NotifyKey(pub [u8; 32]);

/// The [`NotifyKey`] of a message of an account.
pub fn notify_key(account: &str, message: &str) -> NotifyKey {
    let mut h = blake3::Hasher::new_derive_key("rowboat-push notify key v1");
    h.update(&(account.len() as u32).to_be_bytes());
    h.update(account.as_bytes());
    h.update(message.as_bytes());
    NotifyKey(*h.finalize().as_bytes())
}

fn id_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn check_account(s: &str) -> Result<(), PushError> {
    if s.is_empty() || s.len() > MAX_ACCOUNT || !s.bytes().all(id_char) {
        return Err(PushError::Invalid);
    }
    Ok(())
}

fn check_message(s: &str) -> Result<(), PushError> {
    if s.len() != MESSAGE_LEN || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(PushError::Invalid);
    }
    Ok(())
}

fn check_category(s: &str) -> Result<(), PushError> {
    let ok = !s.is_empty()
        && s.len() <= MAX_CATEGORY
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok { Ok(()) } else { Err(PushError::Invalid) }
}

fn normalized(s: &str) -> String {
    let caps = rinse_text::Caps {
        graphemes: MAX_SENDER_GRAPHEMES,
        bytes: MAX_SENDER_BYTES,
    };
    let mut text = rinse_text::normalize(s, caps).text;
    for _ in 0..4 {
        let next = rinse_text::normalize(&text, caps).text;
        if next == text {
            break;
        }
        text = next;
    }
    text
}

impl Notification {
    /// A notification. `account` is an opaque id (1 to [`MAX_ACCOUNT`] bytes of
    /// `[A-Za-z0-9._-]`), `message` the 64 lowercase hex characters of the message id,
    /// `category` a class id (`[a-z0-9._-]`, at most [`MAX_CATEGORY`] bytes). `sender` is display
    /// text and is normalized (bidi controls, invisible and control characters removed, NFC) and
    /// cut to [`MAX_SENDER_GRAPHEMES`] and [`MAX_SENDER_BYTES`]; text that normalizes to nothing
    /// is dropped. [`PushError::Invalid`] when an id breaks its rule or `at_ms` is negative.
    pub fn new(
        account: &str,
        message: &str,
        category: Option<&str>,
        sender: Option<&str>,
        attention: Attention,
        at_ms: i64,
    ) -> Result<Self, PushError> {
        check_account(account)?;
        check_message(message)?;
        if let Some(c) = category {
            check_category(c)?;
        }
        if at_ms < 0 {
            return Err(PushError::Invalid);
        }
        let sender = sender.map(normalized).filter(|s| !s.is_empty());
        Ok(Self {
            account: account.to_owned(),
            message: message.to_owned(),
            category: category.map(str::to_owned),
            sender,
            attention,
            at_ms,
        })
    }

    /// The account id.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// The message id.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The category, when the node knew one.
    pub fn category(&self) -> Option<&str> {
        self.category.as_deref()
    }

    /// The sender's display text, when the policy shows it.
    pub fn sender(&self) -> Option<&str> {
        self.sender.as_deref()
    }

    /// The attention.
    pub fn attention(&self) -> Attention {
        self.attention
    }

    /// The server's receive time, Unix milliseconds.
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }

    /// The key it is deduplicated by.
    pub fn key(&self) -> NotifyKey {
        notify_key(&self.account, &self.message)
    }
}

fn put(out: &mut Vec<u8>, field: &str) {
    out.extend_from_slice(&(field.len() as u16).to_be_bytes());
    out.extend_from_slice(field.as_bytes());
}

fn put_opt(out: &mut Vec<u8>, field: Option<&str>) {
    match field {
        None => out.push(0),
        Some(f) => {
            out.push(1);
            put(out, f);
        }
    }
}

/// The padded plaintext of `n`: `u16be(len) || body || zero padding` up to the smallest bucket.
pub fn encode_plaintext(n: &Notification) -> Zeroizing<Vec<u8>> {
    let mut body = Zeroizing::new(Vec::with_capacity(512));
    body.push(PUSH_VERSION);
    body.push(match n.attention {
        Attention::Alert => 1,
        Attention::Silent => 2,
    });
    body.extend_from_slice(&n.at_ms.to_be_bytes());
    put(&mut body, &n.account);
    put(&mut body, &n.message);
    put_opt(&mut body, n.category.as_deref());
    put_opt(&mut body, n.sender.as_deref());
    let need = body.len() + 2;
    let bucket = BUCKETS
        .iter()
        .copied()
        .find(|b| *b >= need)
        .expect("the largest notification fits the largest bucket");
    let mut out = Zeroizing::new(Vec::with_capacity(bucket));
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    out.resize(bucket, 0);
    out
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PushError> {
        if self.0.len() < n {
            return Err(PushError::Truncated);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn byte(&mut self) -> Result<u8, PushError> {
        Ok(self.take(1)?[0])
    }

    fn field(&mut self) -> Result<&'a str, PushError> {
        let len = u16::from_be_bytes(self.take(2)?.try_into().expect("two bytes")) as usize;
        std::str::from_utf8(self.take(len)?).map_err(|_| PushError::Invalid)
    }

    fn opt(&mut self) -> Result<Option<&'a str>, PushError> {
        match self.byte()? {
            0 => Ok(None),
            1 => self.field().map(Some),
            _ => Err(PushError::Invalid),
        }
    }
}

/// Reads a padded plaintext made by [`encode_plaintext`]: the length must be a bucket, the
/// padding zero, every field as [`Notification::new`] would leave it (the sender already
/// normalized). Never panics.
pub fn decode_plaintext(bytes: &[u8]) -> Result<Notification, PushError> {
    if !BUCKETS.contains(&bytes.len()) {
        return Err(PushError::Invalid);
    }
    let mut r = Reader(bytes);
    let len = u16::from_be_bytes(r.take(2)?.try_into().expect("two bytes")) as usize;
    let body = r.take(len)?;
    if r.0.iter().any(|b| *b != 0) {
        return Err(PushError::Invalid);
    }
    let mut r = Reader(body);
    let v = r.byte()?;
    if v != PUSH_VERSION {
        return Err(PushError::UnsupportedVersion(v));
    }
    let attention = match r.byte()? {
        1 => Attention::Alert,
        2 => Attention::Silent,
        _ => return Err(PushError::Invalid),
    };
    let at_ms = i64::from_be_bytes(r.take(8)?.try_into().expect("eight bytes"));
    let account = r.field()?;
    let message = r.field()?;
    let category = r.opt()?;
    let sender = r.opt()?;
    if !r.0.is_empty() {
        return Err(PushError::Invalid);
    }
    if let Some(s) = sender
        && (s.is_empty() || normalized(s) != s)
    {
        return Err(PushError::Invalid);
    }
    let n = Notification::new(account, message, category, sender, attention, at_ms)?;
    if encode_plaintext(&n).as_slice() != bytes {
        return Err(PushError::Invalid);
    }
    Ok(n)
}

fn aad(device: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PURPOSE.len() + 33);
    out.extend_from_slice(PURPOSE);
    out.push(PUSH_VERSION);
    out.extend_from_slice(device);
    out
}

/// Seals `n` to the device whose node key is `device` and whose push key is `to`:
/// `version (1) || u16be(len(enc)) || enc || ciphertext || tag`, a fresh encapsulation per call.
/// The length depends only on the bucket, never on the text.
pub fn seal(to: &PushPublic, device: &[u8; 32], n: &Notification) -> Result<Vec<u8>, PushError> {
    let plaintext = encode_plaintext(n);
    let sealed = seal_box(to.kem(), &aad(device), &plaintext).map_err(|_| PushError::InvalidKey)?;
    let mut out = Vec::with_capacity(3 + sealed.enc.len() + sealed.ct.len());
    out.push(PUSH_VERSION);
    out.extend_from_slice(&(sealed.enc.len() as u16).to_be_bytes());
    out.extend_from_slice(&sealed.enc);
    out.extend_from_slice(&sealed.ct);
    Ok(out)
}

/// Opens a payload made by [`seal`] for this device (`device` is its own node key): a
/// notification only when every byte is as sealed for this key and device and the plaintext
/// passes [`decode_plaintext`]. Never panics on any input.
pub fn open(
    secret: &PushSecret,
    device: &[u8; 32],
    sealed: &[u8],
) -> Result<Notification, PushError> {
    if sealed.len() > MAX_SEALED {
        return Err(PushError::TooLarge);
    }
    let mut r = Reader(sealed);
    let v = r.byte()?;
    if v != PUSH_VERSION {
        return Err(PushError::UnsupportedVersion(v));
    }
    let enc_len = u16::from_be_bytes(r.take(2)?.try_into().expect("two bytes")) as usize;
    if enc_len > ENC_MAX {
        return Err(PushError::Invalid);
    }
    let enc = r.take(enc_len)?.to_vec();
    let ct = r.0.to_vec();
    if !BUCKETS.iter().any(|b| b + TAG == ct.len()) {
        return Err(PushError::Invalid);
    }
    let plaintext = open_box(secret.kem(), &aad(device), &SealedBox { enc, ct })
        .map_err(|_| PushError::Unopenable)?;
    decode_plaintext(&plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const DEVICE: [u8; 32] = [7; 32];

    fn msg() -> String {
        "ab".repeat(32)
    }

    fn sample() -> Notification {
        Notification::new(
            "abbbbbbbbbbbbbbbbbbbbbbbbbb",
            &msg(),
            Some("person.direct"),
            Some("Ada Example"),
            Attention::Alert,
            1_800_000_000_000,
        )
        .unwrap()
    }

    #[test]
    fn a_sealed_notification_opens_for_its_device_only() {
        let key = PushSecret::generate();
        let sealed = seal(&key.public(), &DEVICE, &sample()).unwrap();
        assert_eq!(open(&key, &DEVICE, &sealed).unwrap(), sample());
        assert_eq!(
            open(&key, &[8; 32], &sealed),
            Err(PushError::Unopenable),
            "another device"
        );
        let other = PushSecret::generate();
        assert_eq!(open(&other, &DEVICE, &sealed), Err(PushError::Unopenable));
    }

    #[test]
    fn every_bit_flip_and_truncation_is_refused() {
        let key = PushSecret::generate();
        let sealed = seal(&key.public(), &DEVICE, &sample()).unwrap();
        for i in (0..sealed.len()).step_by(7) {
            let mut bad = sealed.clone();
            bad[i] ^= 0x20;
            assert!(open(&key, &DEVICE, &bad).is_err(), "flip at {i}");
        }
        for n in [0, 1, 3, 100, sealed.len() - 1] {
            assert!(open(&key, &DEVICE, &sealed[..n]).is_err(), "cut at {n}");
        }
        let mut longer = sealed.clone();
        longer.push(0);
        assert!(open(&key, &DEVICE, &longer).is_err());
    }

    #[test]
    fn the_length_depends_only_on_the_bucket() {
        let key = PushSecret::generate();
        let short = Notification::new("a", &msg(), None, None, Attention::Silent, 0).unwrap();
        let long = Notification::new(
            "a",
            &msg(),
            Some("x"),
            Some("Bea Example of the Example Department"),
            Attention::Alert,
            9,
        )
        .unwrap();
        let a = seal(&key.public(), &DEVICE, &short).unwrap();
        let b = seal(&key.public(), &DEVICE, &long).unwrap();
        assert_eq!(a.len(), b.len());
        assert_ne!(
            a,
            seal(&key.public(), &DEVICE, &short).unwrap(),
            "fresh per call"
        );
        let huge = Notification::new(
            &"a".repeat(MAX_ACCOUNT),
            &msg(),
            Some(&"c".repeat(MAX_CATEGORY)),
            Some(&"\u{1F600}".repeat(200)),
            Attention::Alert,
            i64::MAX,
        )
        .unwrap();
        let sealed = seal(&key.public(), &DEVICE, &huge).unwrap();
        assert!(sealed.len() <= MAX_SEALED);
        assert_eq!(open(&key, &DEVICE, &sealed).unwrap(), huge);
    }

    #[test]
    fn the_sender_is_normalized_and_capped() {
        let n = Notification::new(
            "a",
            &msg(),
            None,
            Some("Ada\u{202E}\u{200B} Example\n\n"),
            Attention::Alert,
            0,
        )
        .unwrap();
        assert_eq!(n.sender(), Some("Ada Example"));
        let long = Notification::new(
            "a",
            &msg(),
            None,
            Some(&"z".repeat(1000)),
            Attention::Alert,
            0,
        )
        .unwrap();
        assert!(long.sender().unwrap().len() <= MAX_SENDER_BYTES);
        let empty =
            Notification::new("a", &msg(), None, Some("\u{200B}"), Attention::Alert, 0).unwrap();
        assert_eq!(empty.sender(), None);
        assert!(!format!("{n:?}").contains("Ada"), "Debug hides the sender");
    }

    #[test]
    fn ids_break_their_rules() {
        let a = Attention::Alert;
        assert!(Notification::new("", &msg(), None, None, a, 0).is_err());
        assert!(Notification::new("a/b", &msg(), None, None, a, 0).is_err());
        assert!(Notification::new("a", "AB", None, None, a, 0).is_err());
        assert!(Notification::new("a", &"AB".repeat(32), None, None, a, 0).is_err());
        assert!(Notification::new("a", &msg(), Some("Person"), None, a, 0).is_err());
        assert!(Notification::new("a", &msg(), None, None, a, -1).is_err());
    }

    #[test]
    fn a_plaintext_with_an_unnormalized_sender_or_dirty_padding_is_refused() {
        let mut p = encode_plaintext(&sample()).to_vec();
        let last = p.len() - 1;
        p[last] = 1;
        assert!(decode_plaintext(&p).is_err(), "padding");
        let raw = Notification {
            sender: Some("Ada\u{202E}".into()),
            ..sample()
        };
        assert!(
            decode_plaintext(&encode_plaintext(&raw)).is_err(),
            "bidi control"
        );
        let mut wrong_version = encode_plaintext(&sample()).to_vec();
        wrong_version[2] = 9;
        assert_eq!(
            decode_plaintext(&wrong_version),
            Err(PushError::UnsupportedVersion(9))
        );
    }

    #[test]
    fn the_key_is_the_same_for_every_mailbox_and_differs_by_account() {
        assert_eq!(
            sample().key(),
            notify_key("abbbbbbbbbbbbbbbbbbbbbbbbbb", &msg())
        );
        assert_ne!(notify_key("a", &msg()), notify_key("b", &msg()));
        assert_ne!(notify_key("ab", "c"), notify_key("a", "bc"));
    }

    proptest! {
        #[test]
        fn arbitrary_plaintexts_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = decode_plaintext(&bytes);
        }

        #[test]
        fn valid_notifications_round_trip(
            account in "[a-z0-9]{1,64}",
            sender in proptest::option::of(".{0,300}"),
            silent in any::<bool>(),
            at in 0i64..i64::MAX,
        ) {
            let attention = if silent { Attention::Silent } else { Attention::Alert };
            let n = Notification::new(&account, &msg(), Some("work.update"), sender.as_deref(), attention, at).unwrap();
            prop_assert_eq!(decode_plaintext(&encode_plaintext(&n)).unwrap(), n);
        }
    }
}
