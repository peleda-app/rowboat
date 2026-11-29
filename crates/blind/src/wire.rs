//! The blind sync wire format.
//!
//! A request is one version byte followed by a postcard envelope: a [`Head`] (operation, scope,
//! signing key, timestamp, random nonce, BLAKE3 hash of the body), the body bytes and an Ed25519
//! signature by the stated key over `postcard(version, realm, head)` under [`CONTEXT`]. The realm
//! is the operator's name for the instance and comes from the client's configuration, so a
//! request made for one instance never verifies at another. A reply is one version byte followed
//! by a postcard `Result<Reply, BlindError>`. Every decoder checks the size first, refuses
//! trailing bytes and never panics.

use baton_core::Timestamp;
use baton_identity::{Identity, PublicKey, Signature};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::BlindError;

/// The protocol version.
pub const VERSION: u8 = 1;

/// The signature context of requests.
pub const CONTEXT: &str = "rowboat/blind/request/1";

/// The signature context of a box reader's consent to a reservation.
pub const RESERVE_CONTEXT: &str = "rowboat/blind/reserve/1";

/// What a box's reader key signs under [`RESERVE_CONTEXT`] so that the tenant `tenant` of the
/// instance named `realm` may reserve the box `box_id`.
pub fn reserve_message(realm: &str, tenant: &[u8; 32], box_id: &[u8; 32]) -> Vec<u8> {
    postcard::to_stdvec(&(VERSION, realm, tenant, box_id)).expect("reservations encode")
}

/// What a request may carry besides its payload: head, signature, framing.
pub const OVERHEAD: usize = 4 * 1024;

/// The longest realm name.
pub const MAX_REALM: usize = 128;

/// The most log entries one request carries.
pub const MAX_ENTRIES_PER_REQUEST: usize = 1024;

/// The most records one list returns.
pub const MAX_LIST: u32 = 256;

/// A rendezvous slot's public handle, chosen by the service: 40 random bits.
pub type Locator = [u8; 5];

/// The kinds of sealed records. The service treats every record as opaque bytes; the kind decides
/// the time-to-live cap and whether the record may be evicted for space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Kind {
    /// A draft's latest revision. Never evicted.
    Draft,
    /// A journal snapshot (or one chunk of it) for a fast catch-up. Never evicted.
    Snapshot,
    /// A light cache entry. Evicted oldest first when the tenant's cache share is full.
    Cache,
}

impl Kind {
    /// The byte this kind has in storage keys.
    pub fn code(self) -> u8 {
        match self {
            Self::Draft => 0,
            Self::Snapshot => 1,
            Self::Cache => 2,
        }
    }

    /// The kind of a storage key byte.
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Draft),
            1 => Some(Self::Snapshot),
            2 => Some(Self::Cache),
            _ => None,
        }
    }
}

/// What a request addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    /// A tenant: the BLAKE3 hash of its group's genesis entry.
    Tenant([u8; 32]),
    /// A rendezvous slot, by a joiner who is not a member yet.
    Rendezvous(Locator),
}

/// What a request does; must match the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    /// [`Body::Enroll`].
    Enroll,
    /// [`Body::Renew`].
    Renew,
    /// [`Body::AppendLog`].
    AppendLog,
    /// [`Body::Usage`].
    Usage,
    /// [`Body::Put`].
    Put,
    /// [`Body::Get`].
    Get,
    /// [`Body::List`].
    List,
    /// [`Body::Delete`].
    Delete,
    /// [`Body::ReserveBox`].
    ReserveBox,
    /// [`Body::ReleaseBox`].
    ReleaseBox,
    /// [`Body::Open`].
    Open,
    /// [`Body::Close`].
    Close,
    /// [`Body::Post`].
    Post,
    /// [`Body::Read`].
    Read,
}

/// The signed part of a request besides the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    /// The operation, equal to the body's.
    pub op: Op,
    /// The tenant or rendezvous slot addressed.
    pub scope: Scope,
    /// The signing key: a node key of the group, or a joiner's ephemeral key.
    pub key: PublicKey,
    /// The client's clock.
    pub at: Timestamp,
    /// Random, never reused by the client.
    pub nonce: [u8; 16],
    /// BLAKE3 of the body bytes.
    pub body_hash: [u8; 32],
}

/// A request's payload.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Body {
    /// Creates the tenant of the group whose log this is, from genesis. The log must certify this
    /// instance as a blind node and the signing key as a counting, non-blind node.
    Enroll {
        /// Encoded `baton_group::Entry`s from genesis, in order.
        log: Vec<Vec<u8>>,
        /// A `baton-ticket` ticket granting sync, when the instance requires one.
        ticket: Option<Vec<u8>>,
    },
    /// Replaces the tenant's ticket.
    Renew {
        /// The new ticket.
        ticket: Vec<u8>,
    },
    /// Entries that extend the stored log (entries the service has are skipped).
    AppendLog {
        /// Encoded `baton_group::Entry`s, consecutive.
        entries: Vec<Vec<u8>>,
    },
    /// The tenant's usage, limits and log head.
    Usage,
    /// Stores a sealed record if `rev` is above the stored (or deleted) revision.
    Put {
        /// The record's kind.
        kind: Kind,
        /// The record's key, chosen by the client (a keyed hash, so it says nothing).
        key: [u8; 32],
        /// The revision, above the stored one.
        rev: u64,
        /// How long to keep it; 0 or anything above the kind's cap means the cap.
        ttl_ms: u64,
        /// The sealed bytes.
        bytes: Vec<u8>,
    },
    /// Reads a record.
    Get {
        /// The kind.
        kind: Kind,
        /// The key.
        key: [u8; 32],
    },
    /// Lists records of a kind in key order, deleted revisions included, expired ones not.
    List {
        /// The kind.
        kind: Kind,
        /// Start after this key.
        after: Option<[u8; 32]>,
        /// At most this many (cut to [`MAX_LIST`]).
        limit: u32,
    },
    /// Deletes a record, leaving its revision so an older put cannot bring it back.
    Delete {
        /// The kind.
        kind: Kind,
        /// The key.
        key: [u8; 32],
        /// A revision above the stored one.
        rev: u64,
    },
    /// Lets the drop service beside this one create the box with this id for the tenant. The id
    /// must be `baton_mailbox::BoxId::of_reader(reader)`, and `proof` the reader key's signature
    /// of [`reserve_message`] under [`RESERVE_CONTEXT`], so only the holder of a box's reader
    /// key can have it reserved, and only for the tenant it names.
    ReserveBox {
        /// The `baton_mailbox::BoxId` bytes.
        box_id: [u8; 32],
        /// The box's reader key.
        reader: PublicKey,
        /// The reader key's consent.
        proof: Signature,
    },
    /// Gives a reserved box up; the box and its messages are deleted.
    ReleaseBox {
        /// The box id bytes.
        box_id: [u8; 32],
    },
    /// Opens a pairing rendezvous slot; the reply carries its locator.
    Open {
        /// How long the slot lives; 0 or anything above the cap means the cap.
        ttl_ms: u64,
    },
    /// Closes a slot the signing node opened.
    Close {
        /// The slot.
        locator: Locator,
    },
    /// Posts a message to a slot, from the opener (tenant scope) or the joiner (rendezvous
    /// scope; the first joiner's key binds the slot).
    Post {
        /// The slot.
        locator: Locator,
        /// The message, sealed by the parties.
        bytes: Vec<u8>,
    },
    /// Reads the other side's messages from index `after` on.
    Read {
        /// The slot.
        locator: Locator,
        /// Messages with an index at or above this.
        after: u32,
    },
}

impl Body {
    /// The operation of this body.
    pub fn op(&self) -> Op {
        match self {
            Self::Enroll { .. } => Op::Enroll,
            Self::Renew { .. } => Op::Renew,
            Self::AppendLog { .. } => Op::AppendLog,
            Self::Usage => Op::Usage,
            Self::Put { .. } => Op::Put,
            Self::Get { .. } => Op::Get,
            Self::List { .. } => Op::List,
            Self::Delete { .. } => Op::Delete,
            Self::ReserveBox { .. } => Op::ReserveBox,
            Self::ReleaseBox { .. } => Op::ReleaseBox,
            Self::Open { .. } => Op::Open,
            Self::Close { .. } => Op::Close,
            Self::Post { .. } => Op::Post,
            Self::Read { .. } => Op::Read,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    head: Head,
    body: Vec<u8>,
    sig: Signature,
}

/// A request whose encoding, freshness and signature were checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The head.
    pub head: Head,
    /// The body.
    pub body: Body,
}

fn signed_bytes(realm: &str, head: &Head) -> Vec<u8> {
    postcard::to_stdvec(&(VERSION, realm, head)).expect("heads encode")
}

/// Builds a signed request for `body` in `scope`, stamped `at` with `nonce` (fresh random bytes
/// for every request).
pub fn seal(
    realm: &str,
    key: &Identity,
    scope: Scope,
    body: &Body,
    at: Timestamp,
    nonce: [u8; 16],
) -> Vec<u8> {
    let body_bytes = postcard::to_stdvec(body).expect("bodies encode");
    let head = Head {
        op: body.op(),
        scope,
        key: key.public(),
        at,
        nonce,
        body_hash: *blake3::hash(&body_bytes).as_bytes(),
    };
    let sig = key.sign(CONTEXT, &signed_bytes(realm, &head));
    envelope(head, body_bytes, sig)
}

/// Encodes a request from its parts, signed by `signer` under `context` (or with an all-zero
/// signature): for tests that forge requests.
pub fn seal_parts(
    realm: &str,
    context: &str,
    signer: Option<&Identity>,
    head: &Head,
    body: Vec<u8>,
) -> Vec<u8> {
    let sig = signer.map_or(Signature::from_bytes(&[0; 64]), |k| {
        k.sign(context, &signed_bytes(realm, head))
    });
    envelope(head.clone(), body, sig)
}

fn envelope(head: Head, body: Vec<u8>, sig: Signature) -> Vec<u8> {
    let mut out = vec![VERSION];
    out.extend(postcard::to_stdvec(&Envelope { head, body, sig }).expect("envelopes encode"));
    out
}

pub(crate) fn decode_exact<T: DeserializeOwned>(raw: &[u8]) -> Result<T, BlindError> {
    match postcard::take_from_bytes::<T>(raw) {
        Ok((v, [])) => Ok(v),
        _ => Err(BlindError::Malformed),
    }
}

/// Checks a raw request: size (at most `max_len`), version, encoding without trailing bytes,
/// body hash, operation, freshness (`at` within `freshness_ms` of `now`, either way, inclusive)
/// and the signature under `realm`, in that order. Never panics on any input.
pub fn open(
    raw: &[u8],
    realm: &str,
    now: Timestamp,
    freshness_ms: i64,
    max_len: usize,
) -> Result<Opened, BlindError> {
    if raw.len() > max_len {
        return Err(BlindError::TooLarge);
    }
    let (&v, rest) = raw.split_first().ok_or(BlindError::Malformed)?;
    if v != VERSION {
        return Err(BlindError::Version);
    }
    let env: Envelope = decode_exact(rest)?;
    if *blake3::hash(&env.body).as_bytes() != env.head.body_hash {
        return Err(BlindError::Malformed);
    }
    let body: Body = decode_exact(&env.body)?;
    if body.op() != env.head.op {
        return Err(BlindError::Malformed);
    }
    if now.0.abs_diff(env.head.at.0) > freshness_ms.unsigned_abs() {
        return Err(BlindError::Stale);
    }
    env.head
        .key
        .verify(CONTEXT, &signed_bytes(realm, &env.head), &env.sig)
        .map_err(|_| BlindError::BadSignature)?;
    Ok(Opened {
        head: env.head,
        body,
    })
}

/// A record as a read returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordOut {
    /// Its revision.
    pub rev: u64,
    /// When the service stored it.
    pub stored_at: Timestamp,
    /// When it expires.
    pub expires_at: Timestamp,
    /// The sealed bytes, unchanged.
    pub bytes: Vec<u8>,
}

/// One entry of a list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listed {
    /// The key.
    pub key: [u8; 32],
    /// The revision.
    pub rev: u64,
    /// The sealed size (0 for a deleted record).
    pub len: u32,
    /// Whether this is the revision of a deleted record.
    pub deleted: bool,
    /// When it expires.
    pub expires_at: Timestamp,
}

/// What a tenant uses and may use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Bytes charged (record bytes plus a fixed overhead per record).
    pub bytes: u64,
    /// Records held, deleted revisions included until they expire.
    pub items: u64,
    /// Bytes of cache records (part of `bytes`).
    pub cache_bytes: u64,
    /// Boxes reserved.
    pub boxes: u32,
    /// Rendezvous slots open.
    pub slots: u32,
    /// The byte quota.
    pub max_bytes: u64,
    /// The record quota.
    pub max_items: u64,
    /// Requests allowed per hour.
    pub requests_per_hour: u64,
    /// When the ticket ends, if the tenant has one.
    pub ticket_expires_at: Option<Timestamp>,
    /// Since when the tenant is lapsed (ticket expired or revoked), if it is.
    pub lapsed_at: Option<Timestamp>,
    /// The sequence number of the stored log's last entry.
    pub head_seq: u64,
    /// The hash of the stored log's last entry.
    pub head_hash: [u8; 32],
}

/// A rendezvous message as a read returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotMessage {
    /// Its index among its side's messages, from 0.
    pub index: u32,
    /// The bytes, unchanged.
    pub bytes: Vec<u8>,
}

/// A successful reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    /// Done, nothing to return.
    Done,
    /// The tenant's usage (enroll, renew, log update, usage).
    Usage(Usage),
    /// A record, or none.
    Record(Option<RecordOut>),
    /// A page of a list.
    Listed(Vec<Listed>),
    /// A slot was opened.
    Opened {
        /// Its locator.
        locator: Locator,
        /// When it closes.
        expires_at: Timestamp,
    },
    /// The other side's messages.
    Messages(Vec<SlotMessage>),
}

/// Encodes a reply.
pub fn encode_reply(r: &Result<Reply, BlindError>) -> Vec<u8> {
    let mut out = vec![VERSION];
    out.extend(postcard::to_stdvec(r).expect("replies encode"));
    out
}

/// Decodes a reply of at most `max_len` bytes. Never panics.
pub fn decode_reply(raw: &[u8], max_len: usize) -> Result<Result<Reply, BlindError>, BlindError> {
    if raw.len() > max_len {
        return Err(BlindError::TooLarge);
    }
    let (&v, rest) = raw.split_first().ok_or(BlindError::Malformed)?;
    if v != VERSION {
        return Err(BlindError::Version);
    }
    decode_exact(rest)
}

/// What clients learn about an instance before they enroll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    /// The operator's name for the instance, which requests are signed under.
    pub realm: String,
    /// The instance's node key, to certify as a blind node.
    pub node: PublicKey,
    /// The KEM key to put in that certificate (its secret was discarded).
    pub kem: Vec<u8>,
    /// Whether enrolling needs a ticket.
    pub tickets: bool,
    /// The largest request.
    pub max_request: u32,
    /// The largest record.
    pub max_record: u32,
    /// The freshness window, milliseconds either way.
    pub freshness_ms: u32,
    /// The longest a slot lives.
    pub max_slot_ttl_ms: u64,
}

/// Encodes [`Info`].
pub fn encode_info(info: &Info) -> Vec<u8> {
    let mut out = vec![VERSION];
    out.extend(postcard::to_stdvec(info).expect("info encodes"));
    out
}

/// Decodes [`Info`] (at most 8 KiB, a realm of at most [`MAX_REALM`] bytes). Never panics.
pub fn decode_info(raw: &[u8]) -> Result<Info, BlindError> {
    if raw.len() > 8 * 1024 {
        return Err(BlindError::TooLarge);
    }
    let (&v, rest) = raw.split_first().ok_or(BlindError::Malformed)?;
    if v != VERSION {
        return Err(BlindError::Version);
    }
    let info: Info = decode_exact(rest)?;
    if info.realm.is_empty() || info.realm.len() > MAX_REALM {
        return Err(BlindError::Malformed);
    }
    Ok(info)
}

/// A request for the instance's half of its blind node certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofRequest {
    /// The member who will certify the instance.
    pub member: PublicKey,
    /// The certificate's expiry.
    pub expires: Timestamp,
}

/// Encodes a [`ProofRequest`].
pub fn encode_proof_request(r: &ProofRequest) -> Vec<u8> {
    let mut out = vec![VERSION];
    out.extend(postcard::to_stdvec(r).expect("proof requests encode"));
    out
}

/// Decodes a [`ProofRequest`] (at most 256 bytes). Never panics.
pub fn decode_proof_request(raw: &[u8]) -> Result<ProofRequest, BlindError> {
    if raw.len() > 256 {
        return Err(BlindError::TooLarge);
    }
    let (&v, rest) = raw.split_first().ok_or(BlindError::Malformed)?;
    if v != VERSION {
        return Err(BlindError::Version);
    }
    decode_exact(rest)
}
