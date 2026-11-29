//! The blind service's storage seam: an ordered key-value store with atomic transactions.
//!
//! Every rule (quotas, revisions, expiry, eviction, deletion) lives once in the service over this
//! seam, so a store only has to keep bytes under byte keys and apply a transaction's writes all
//! together or not at all. Synchronous on purpose: the service runs each request on a blocking
//! thread, and the stores (memory, redb) are local.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Mutex;

/// Errors of a [`BlindStore`].
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The transaction's closure gave up; nothing of it was applied.
    #[error("transaction aborted")]
    Aborted,
    /// The stored bytes do not decode; the store was changed outside the service.
    #[error("corrupt record")]
    Corrupt,
    /// The backend failed; nothing of the transaction was applied.
    #[error("store backend failed: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl StoreError {
    /// Wraps any backend error.
    pub fn backend(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Backend(e.into())
    }
}

/// Key and value pairs in key order.
pub type Rows = Vec<(Vec<u8>, Vec<u8>)>;

/// Reads inside a transaction. Reads see the transaction's own earlier writes.
pub trait ReadTxn {
    /// The value under `key`.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError>;

    /// Up to `limit` entries with `from <= key < to`, in key order.
    fn range(&self, from: &[u8], to: &[u8], limit: usize) -> Result<Rows, StoreError>;
}

/// Writes inside a transaction.
pub trait WriteTxn: ReadTxn {
    /// Sets `key` to `value`.
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StoreError>;

    /// Removes `key` (nothing happens when it is absent).
    fn delete(&mut self, key: &[u8]) -> Result<(), StoreError>;
}

/// Where the blind service keeps everything.
///
/// Guarantees (checked by `testing::store`): `write` applies every write of the closure
/// atomically and durably when the closure returns `Ok`, and none when it returns an error or the
/// backend fails; write transactions are serializable (one at a time or equivalent); `read` sees
/// a consistent snapshot; `range` is ordered by bytes, bounded by `limit` and half-open.
pub trait BlindStore: Send + Sync {
    /// Runs `f` over a consistent snapshot.
    fn read(
        &self,
        f: &mut dyn FnMut(&dyn ReadTxn) -> Result<(), StoreError>,
    ) -> Result<(), StoreError>;

    /// Runs `f` in a write transaction and commits its writes if it returns `Ok`.
    fn write(
        &self,
        f: &mut dyn FnMut(&mut dyn WriteTxn) -> Result<(), StoreError>,
    ) -> Result<(), StoreError>;
}

/// A [`BlindStore`] in memory, for tests and examples: one mutex, writes buffered until the
/// closure returns. Keeps nothing across a restart.
#[derive(Default)]
pub struct MemoryStore {
    map: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every key and value, in key order: what an attacker who copied the store would see.
    pub fn dump(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.map
            .lock()
            .expect("store lock")
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

struct MemRead<'a>(&'a BTreeMap<Vec<u8>, Vec<u8>>);

fn range_of(
    map: &BTreeMap<Vec<u8>, Vec<u8>>,
    from: &[u8],
    to: &[u8],
) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> {
    let ok = from < to;
    map.range::<[u8], _>((
        Bound::Included(from),
        Bound::Excluded(if ok { to } else { from }),
    ))
    .filter(move |_| ok)
    .map(|(k, v)| (k.clone(), v.clone()))
}

impl ReadTxn for MemRead<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.0.get(key).cloned())
    }

    fn range(&self, from: &[u8], to: &[u8], limit: usize) -> Result<Rows, StoreError> {
        Ok(range_of(self.0, from, to).take(limit).collect())
    }
}

struct MemWrite<'a> {
    base: &'a BTreeMap<Vec<u8>, Vec<u8>>,
    overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl ReadTxn for MemWrite<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(match self.overlay.get(key) {
            Some(v) => v.clone(),
            None => self.base.get(key).cloned(),
        })
    }

    fn range(&self, from: &[u8], to: &[u8], limit: usize) -> Result<Rows, StoreError> {
        let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let ok = from < to;
        let mut base_count = 0;
        for (k, v) in range_of(self.base, from, to) {
            merged.insert(k, Some(v));
            base_count += 1;
            if base_count >= limit + self.overlay.len() {
                break;
            }
        }
        if ok {
            for (k, v) in self
                .overlay
                .range::<[u8], _>((Bound::Included(from), Bound::Excluded(to)))
            {
                merged.insert(k.clone(), v.clone());
            }
        }
        Ok(merged
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k, v)))
            .take(limit)
            .collect())
    }
}

impl WriteTxn for MemWrite<'_> {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StoreError> {
        self.overlay.insert(key.to_vec(), Some(value.to_vec()));
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StoreError> {
        self.overlay.insert(key.to_vec(), None);
        Ok(())
    }
}

impl BlindStore for MemoryStore {
    fn read(
        &self,
        f: &mut dyn FnMut(&dyn ReadTxn) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let map = self.map.lock().expect("store lock");
        f(&MemRead(&map))
    }

    fn write(
        &self,
        f: &mut dyn FnMut(&mut dyn WriteTxn) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut map = self.map.lock().expect("store lock");
        let mut txn = MemWrite {
            base: &map,
            overlay: BTreeMap::new(),
        };
        f(&mut txn)?;
        let overlay = txn.overlay;
        for (k, v) in overlay {
            match v {
                Some(v) => {
                    map.insert(k, v);
                }
                None => {
                    map.remove(&k);
                }
            }
        }
        Ok(())
    }
}
