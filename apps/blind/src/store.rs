//! [`RedbBlindStore`]: the blind service's store in one redb file.

use std::ops::Bound;
use std::path::Path;

use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use rowboat_blind::{BlindStore, ReadTxn, Rows, StoreError, WriteTxn};

const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("kv");
const SETTINGS: TableDefinition<&str, &[u8]> = TableDefinition::new("settings");

/// A [`BlindStore`] in one redb file: one table of byte keys and values, every write
/// transaction one redb write transaction committed durably, reads on a redb snapshot.
pub struct RedbBlindStore {
    db: Database,
}

fn backend(e: impl std::error::Error + Send + Sync + 'static) -> StoreError {
    StoreError::backend(e)
}

type Span<'a> = (Bound<&'a [u8]>, Bound<&'a [u8]>);

fn bounds<'a>(from: &'a [u8], to: &'a [u8]) -> Option<Span<'a>> {
    (from < to).then_some((Bound::Included(from), Bound::Excluded(to)))
}

fn collect<T: ReadableTable<&'static [u8], &'static [u8]>>(
    t: &T,
    from: &[u8],
    to: &[u8],
    limit: usize,
) -> Result<Rows, StoreError> {
    let Some(b) = bounds(from, to) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for row in t.range(b).map_err(backend)?.take(limit) {
        let (k, v) = row.map_err(backend)?;
        out.push((k.value().to_vec(), v.value().to_vec()));
    }
    Ok(out)
}

struct Read(redb::ReadOnlyTable<&'static [u8], &'static [u8]>);

impl ReadTxn for Read {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .0
            .get(key)
            .map_err(backend)?
            .map(|v| v.value().to_vec()))
    }

    fn range(&self, from: &[u8], to: &[u8], limit: usize) -> Result<Rows, StoreError> {
        collect(&self.0, from, to, limit)
    }
}

struct Write<'t>(redb::Table<'t, &'static [u8], &'static [u8]>);

impl ReadTxn for Write<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .0
            .get(key)
            .map_err(backend)?
            .map(|v| v.value().to_vec()))
    }

    fn range(&self, from: &[u8], to: &[u8], limit: usize) -> Result<Rows, StoreError> {
        collect(&self.0, from, to, limit)
    }
}

impl WriteTxn for Write<'_> {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StoreError> {
        self.0.insert(key, value).map_err(backend)?;
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StoreError> {
        self.0.remove(key).map_err(backend)?;
        Ok(())
    }
}

impl RedbBlindStore {
    /// Opens (or creates) the store at `path`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let db = Database::create(path).map_err(backend)?;
        let tx = db.begin_write().map_err(backend)?;
        tx.open_table(KV).map_err(backend)?;
        tx.open_table(SETTINGS).map_err(backend)?;
        tx.commit().map_err(backend)?;
        Ok(Self { db })
    }

    /// A setting of the server (outside the service's keys).
    pub fn setting(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let tx = self.db.begin_read().map_err(backend)?;
        let t = tx.open_table(SETTINGS).map_err(backend)?;
        Ok(t.get(name).map_err(backend)?.map(|v| v.value().to_vec()))
    }

    /// Stores a setting durably.
    pub fn set_setting(&self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        let tx = self.db.begin_write().map_err(backend)?;
        tx.open_table(SETTINGS)
            .map_err(backend)?
            .insert(name, value)
            .map_err(backend)?;
        tx.commit().map_err(backend)
    }
}

impl BlindStore for RedbBlindStore {
    fn read(
        &self,
        f: &mut dyn FnMut(&dyn ReadTxn) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let tx = self.db.begin_read().map_err(backend)?;
        let t = Read(tx.open_table(KV).map_err(backend)?);
        f(&t)
    }

    fn write(
        &self,
        f: &mut dyn FnMut(&mut dyn WriteTxn) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let tx = self.db.begin_write().map_err(backend)?;
        let res = {
            let mut t = Write(tx.open_table(KV).map_err(backend)?);
            f(&mut t)
        };
        match res {
            Ok(()) => tx.commit().map_err(backend),
            Err(e) => {
                tx.abort().map_err(backend)?;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redb_store_conformance() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbBlindStore::open(&dir.path().join("blind.redb")).unwrap();
        rowboat_blind::testing::store(&store);
    }

    #[test]
    fn writes_survive_a_reopen_and_failed_ones_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blind.redb");
        {
            let store = RedbBlindStore::open(&path).unwrap();
            store.write(&mut |t| t.put(b"k", b"v")).unwrap();
            let _ = store.write(&mut |t| {
                t.put(b"lost", b"v")?;
                Err(StoreError::Aborted)
            });
        }
        let store = RedbBlindStore::open(&path).unwrap();
        let mut seen = (None, None);
        store
            .read(&mut |t| {
                seen = (t.get(b"k")?, t.get(b"lost")?);
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, (Some(b"v".to_vec()), None));
    }
}
