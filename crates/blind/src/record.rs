//! What the service stores, and under which keys.
//!
//! Every value is `[version] ‖ postcard(value)`; decoders refuse other versions, trailing bytes
//! and values out of range, and never panic. Keys start with one byte naming the table:
//!
//! | Prefix | Key | Value |
//! | --- | --- | --- |
//! | `T` | tenant | [`TenantRecord`] |
//! | `G` | tenant | [`GoneRecord`]: a group that revoked this instance |
//! | `D` | tenant | empty: a tenant being deleted |
//! | `L` | tenant, seq (BE) | an encoded group log entry |
//! | `R` | tenant, kind, key | [`RecordValue`] |
//! | `E` | tenant, stored at (BE), key | empty: cache records, oldest first |
//! | `X` | expires at (BE), 0, tenant, kind, key | empty: when a record expires |
//! | `X` | expires at (BE), 1, locator | empty: when a slot expires |
//! | `S` | locator | [`Slot`] |
//! | `s` | tenant, locator | empty: a tenant's slots |
//! | `B` | box | the tenant that reserved it and the box's reader key, 32 bytes each |
//! | `b` | tenant, box | empty: a tenant's boxes |
//! | `Q` | box | empty: boxes to delete from the drop store |
//! | `H` | holder, tenant | empty: tenants per ticket holder |
//! | `N` | | [`Counters`] |

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::store::StoreError;
use crate::wire::{Kind, Locator};

/// The version of every stored value.
pub const RECORD_VERSION: u8 = 1;

/// The largest stored value the decoders read.
pub const MAX_VALUE: usize = 16 * 1024 * 1024;

/// The most messages one side of a slot holds.
pub const MAX_SLOT_MESSAGES: usize = 8;

/// The largest slot message.
pub const MAX_SLOT_MESSAGE: usize = 4 * 1024;

/// A tenant's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Bytes charged at most.
    pub max_bytes: u64,
    /// Records at most.
    pub max_items: u64,
    /// Requests per hour.
    pub requests_per_hour: u64,
}

/// A tenant: one group on this instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRecord {
    /// The member key of this instance's certificate in the group's log.
    pub instance_member: [u8; 32],
    /// The sequence number of the stored log's last entry.
    pub head_seq: u64,
    /// The hash of the stored log's last entry.
    pub head_hash: [u8; 32],
    /// Bytes of the stored log.
    pub log_bytes: u64,
    /// When it was enrolled.
    pub enrolled_at: i64,
    /// When a member last used it.
    pub used_at: i64,
    /// The ticket bytes, when the tenant has one.
    pub ticket: Option<Vec<u8>>,
    /// The ticket's holder handle.
    pub holder: Option<[u8; 16]>,
    /// The ticket's subject: `(true, node key)` or `(false, member key)`.
    pub ticket_subject: Option<(bool, [u8; 32])>,
    /// When the ticket ends.
    pub ticket_expires_at: Option<i64>,
    /// Since when the tenant is lapsed.
    pub lapsed_at: Option<i64>,
    /// The limits.
    pub limits: Limits,
    /// Bytes charged.
    pub bytes: u64,
    /// Records held (deleted revisions included).
    pub items: u64,
    /// Bytes of cache records.
    pub cache_bytes: u64,
    /// Boxes reserved.
    pub boxes: u32,
    /// Slots open.
    pub slots: u32,
    /// The start of the current rate window.
    pub hour: i64,
    /// Requests in the current rate window.
    pub requests: u64,
    /// Whether the tenant is being deleted.
    pub deleting: bool,
}

/// Instance-wide counters, under the key `N`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    /// Tenants not being deleted.
    pub tenants: u64,
    /// Slots open.
    pub slots: u64,
}

/// The key of [`Counters`].
pub const COUNTERS_KEY: &[u8] = b"N";

/// Encodes the counters.
pub fn encode_counters(c: &Counters) -> Vec<u8> {
    encode(c)
}

/// Decodes the counters.
pub fn decode_counters(raw: &[u8]) -> Result<Counters, StoreError> {
    decode(raw)
}

/// What stays of a group that revoked this instance, so it can never enroll again with an older
/// copy of its log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoneRecord {
    /// The head of the log that revoked the instance.
    pub head_seq: u64,
    /// Its hash.
    pub head_hash: [u8; 32],
    /// When.
    pub at: i64,
}

/// One sealed record, or the revision of a deleted one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordValue {
    /// The revision.
    pub rev: u64,
    /// When it was stored.
    pub stored_at: i64,
    /// When it expires.
    pub expires_at: i64,
    /// The sealed bytes; `None` for a deleted record.
    pub bytes: Option<Vec<u8>>,
}

/// A pairing rendezvous slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot {
    /// The tenant whose node opened it.
    pub tenant: [u8; 32],
    /// The opening node's key.
    pub opener: [u8; 32],
    /// The first joiner's key.
    pub joiner: Option<[u8; 32]>,
    /// When it closes.
    pub expires_at: i64,
    /// The opener's messages.
    pub from_opener: Vec<Vec<u8>>,
    /// The joiner's messages.
    pub from_joiner: Vec<Vec<u8>>,
}

fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = vec![RECORD_VERSION];
    out.extend(postcard::to_stdvec(v).expect("records encode"));
    out
}

fn decode<T: DeserializeOwned>(raw: &[u8]) -> Result<T, StoreError> {
    if raw.len() > MAX_VALUE {
        return Err(StoreError::Corrupt);
    }
    match raw.split_first() {
        Some((&RECORD_VERSION, rest)) => match postcard::take_from_bytes::<T>(rest) {
            Ok((v, [])) => Ok(v),
            _ => Err(StoreError::Corrupt),
        },
        _ => Err(StoreError::Corrupt),
    }
}

/// Encodes a tenant.
pub fn encode_tenant(t: &TenantRecord) -> Vec<u8> {
    encode(t)
}

/// Decodes a tenant; refuses a lapse without an end or counters out of range.
pub fn decode_tenant(raw: &[u8]) -> Result<TenantRecord, StoreError> {
    let t: TenantRecord = decode(raw)?;
    if t.cache_bytes > t.bytes
        || t.ticket
            .as_ref()
            .is_some_and(|b| b.len() > baton_ticket::MAX_TICKET)
        || t.ticket.is_some() != t.ticket_expires_at.is_some()
        || t.ticket.is_some() != t.holder.is_some()
        || t.ticket.is_some() != t.ticket_subject.is_some()
    {
        return Err(StoreError::Corrupt);
    }
    Ok(t)
}

/// Encodes a gone marker.
pub fn encode_gone(g: &GoneRecord) -> Vec<u8> {
    encode(g)
}

/// Decodes a gone marker.
pub fn decode_gone(raw: &[u8]) -> Result<GoneRecord, StoreError> {
    decode(raw)
}

/// Encodes a record.
pub fn encode_record(r: &RecordValue) -> Vec<u8> {
    encode(r)
}

/// Decodes a record; refuses one that expires before it was stored.
pub fn decode_record(raw: &[u8]) -> Result<RecordValue, StoreError> {
    let r: RecordValue = decode(raw)?;
    if r.expires_at < r.stored_at {
        return Err(StoreError::Corrupt);
    }
    Ok(r)
}

/// Encodes a slot.
pub fn encode_slot(s: &Slot) -> Vec<u8> {
    encode(s)
}

/// Decodes a slot; refuses one with more or larger messages than a slot holds.
pub fn decode_slot(raw: &[u8]) -> Result<Slot, StoreError> {
    let s: Slot = decode(raw)?;
    let ok = |m: &Vec<Vec<u8>>| {
        m.len() <= MAX_SLOT_MESSAGES && m.iter().all(|b| b.len() <= MAX_SLOT_MESSAGE)
    };
    if !ok(&s.from_opener) || !ok(&s.from_joiner) {
        return Err(StoreError::Corrupt);
    }
    Ok(s)
}

/// The end (exclusive) of every key starting with `prefix`, for a prefix that is not all `0xff`
/// (every table prefix starts with an ASCII letter).
pub fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last < 0xff {
            end.push(last + 1);
            return end;
        }
    }
    vec![0xff; prefix.len() + 1]
}

fn key(parts: &[&[u8]]) -> Vec<u8> {
    let mut k = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

/// A time as a key part: milliseconds clamped at zero, big endian, so keys sort by time.
pub fn time_key(t: i64) -> [u8; 8] {
    (t.max(0) as u64).to_be_bytes()
}

/// `T` key.
pub fn tenant_key(t: &[u8; 32]) -> Vec<u8> {
    key(&[b"T", t])
}

/// `G` key.
pub fn gone_key(t: &[u8; 32]) -> Vec<u8> {
    key(&[b"G", t])
}

/// `D` key.
pub fn deleting_key(t: &[u8; 32]) -> Vec<u8> {
    key(&[b"D", t])
}

/// `L` key.
pub fn log_key(t: &[u8; 32], seq: u64) -> Vec<u8> {
    key(&[b"L", t, &seq.to_be_bytes()])
}

/// `L` prefix of a tenant.
pub fn log_prefix(t: &[u8; 32]) -> Vec<u8> {
    key(&[b"L", t])
}

/// `R` key.
pub fn record_key(t: &[u8; 32], kind: Kind, k: &[u8; 32]) -> Vec<u8> {
    key(&[b"R", t, &[kind.code()], k])
}

/// `R` prefix of a tenant's records of one kind.
pub fn record_prefix(t: &[u8; 32], kind: Kind) -> Vec<u8> {
    key(&[b"R", t, &[kind.code()]])
}

/// `R` prefix of every record of a tenant.
pub fn records_prefix(t: &[u8; 32]) -> Vec<u8> {
    key(&[b"R", t])
}

/// `E` key.
pub fn evict_key(t: &[u8; 32], stored_at: i64, k: &[u8; 32]) -> Vec<u8> {
    key(&[b"E", t, &time_key(stored_at), k])
}

/// `E` prefix of a tenant.
pub fn evict_prefix(t: &[u8; 32]) -> Vec<u8> {
    key(&[b"E", t])
}

/// `X` key of a record.
pub fn record_expiry_key(expires_at: i64, t: &[u8; 32], kind: Kind, k: &[u8; 32]) -> Vec<u8> {
    key(&[b"X", &time_key(expires_at), &[0], t, &[kind.code()], k])
}

/// `X` key of a slot.
pub fn slot_expiry_key(expires_at: i64, l: &Locator) -> Vec<u8> {
    key(&[b"X", &time_key(expires_at), &[1], l])
}

/// `S` key.
pub fn slot_key(l: &Locator) -> Vec<u8> {
    key(&[b"S", l])
}

/// `s` key.
pub fn tenant_slot_key(t: &[u8; 32], l: &Locator) -> Vec<u8> {
    key(&[b"s", t, l])
}

/// `s` prefix of a tenant.
pub fn tenant_slots_prefix(t: &[u8; 32]) -> Vec<u8> {
    key(&[b"s", t])
}

/// `B` key.
pub fn box_key(b: &[u8; 32]) -> Vec<u8> {
    key(&[b"B", b])
}

/// A `B` value: the tenant, then the reader key.
pub fn encode_box(t: &[u8; 32], reader: &[u8; 32]) -> Vec<u8> {
    [t.as_slice(), reader.as_slice()].concat()
}

/// Reads a `B` value; anything but 64 bytes is corrupt.
pub fn decode_box(raw: &[u8]) -> Result<([u8; 32], [u8; 32]), StoreError> {
    if raw.len() != 64 {
        return Err(StoreError::Corrupt);
    }
    Ok((array32(&raw[..32])?, array32(&raw[32..])?))
}

/// `b` key.
pub fn tenant_box_key(t: &[u8; 32], b: &[u8; 32]) -> Vec<u8> {
    key(&[b"b", t, b])
}

/// `b` prefix of a tenant.
pub fn tenant_boxes_prefix(t: &[u8; 32]) -> Vec<u8> {
    key(&[b"b", t])
}

/// `Q` key.
pub fn release_key(b: &[u8; 32]) -> Vec<u8> {
    key(&[b"Q", b])
}

/// `H` key.
pub fn holder_key(h: &[u8; 16], t: &[u8; 32]) -> Vec<u8> {
    key(&[b"H", h, t])
}

/// `H` prefix of a holder.
pub fn holder_prefix(h: &[u8; 16]) -> Vec<u8> {
    key(&[b"H", h])
}

/// A 32-byte array from a key slice, or `Corrupt`.
pub fn array32(b: &[u8]) -> Result<[u8; 32], StoreError> {
    b.try_into().map_err(|_| StoreError::Corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn prefix_ends_bound_their_prefix() {
        assert_eq!(prefix_end(b"R\x01"), b"R\x02".to_vec());
        assert_eq!(prefix_end(b"R\xff"), b"S".to_vec());
        for p in [b"T".as_slice(), b"R\x01\xff\xff", b"X"] {
            let end = prefix_end(p);
            assert!(end.as_slice() > p);
            let mut longest = p.to_vec();
            longest.extend([0xff; 80]);
            assert!(end > longest);
        }
    }

    #[test]
    fn values_of_another_version_or_with_trailing_bytes_are_refused() {
        let r = RecordValue {
            rev: 1,
            stored_at: 5,
            expires_at: 9,
            bytes: Some(vec![1, 2]),
        };
        let mut raw = encode_record(&r);
        assert_eq!(decode_record(&raw).unwrap(), r);
        raw.push(0);
        assert!(decode_record(&raw).is_err());
        let mut raw = encode_record(&r);
        raw[0] = 2;
        assert!(decode_record(&raw).is_err());
        let bad = RecordValue { expires_at: 1, ..r };
        assert!(decode_record(&encode_record(&bad)).is_err());
    }

    #[test]
    fn oversized_slots_are_refused() {
        let s = Slot {
            tenant: [1; 32],
            opener: [2; 32],
            joiner: None,
            expires_at: 0,
            from_opener: vec![vec![0; MAX_SLOT_MESSAGE + 1]],
            from_joiner: vec![],
        };
        assert!(decode_slot(&encode_slot(&s)).is_err());
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = decode_tenant(&raw);
            let _ = decode_gone(&raw);
            let _ = decode_record(&raw);
            let _ = decode_slot(&raw);
            let _ = decode_counters(&raw);
        }

        #[test]
        fn time_keys_sort_like_times(a in any::<i64>(), b in any::<i64>()) {
            prop_assert_eq!(time_key(a).cmp(&time_key(b)), a.max(0).cmp(&b.max(0)));
        }
    }
}
