//! The blob cache and the blob backup tier.
//!
//! Every blob read or written through the node's storage is recorded with its size and the time
//! it was last used. A maintenance pass copies blobs to the backup tier when there is one and
//! evicts the least recently used blobs past the size cap and every blob unused past the maximum
//! age, but only a blob that comes back: one the backup tier holds, or one the provider can
//! download again (a message this node leads, in an account whose provider refetches) and that
//! no pending command still needs.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use skein_core::{BlobHash, CommandBody, TenantId};
use skein_storage::{BlobStore, Expect, ObjectKey, Objects, Storage, StorageError};

use crate::boot::Core;
use crate::clock::Clock;

const INDEX: &str = "rowboat/blob-cache";
const REFETCH_AGAIN_MS: i64 = 5 * 60 * 1000;
const MAX_REFETCHING: usize = 10_000;

/// Limits of the node's blob cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobCache {
    /// The most bytes of blobs kept; the least recently used go first past it.
    pub max_bytes: u64,
    /// Blobs unused for longer are evicted whatever the size.
    pub max_age: Duration,
    /// How often the maintenance pass runs.
    pub every: Duration,
}

impl Default for BlobCache {
    /// 8 GiB, 90 days, every 10 minutes (question 5).
    fn default() -> Self {
        Self {
            max_bytes: 8 << 30,
            max_age: Duration::from_secs(90 * 86_400),
            every: Duration::from_secs(600),
        }
    }
}

/// What one maintenance pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlobCacheReport {
    /// Blobs held locally after the pass.
    pub blobs: u64,
    /// Their bytes.
    pub bytes: u64,
    /// Blobs evicted.
    pub evicted: u64,
    /// Bytes evicted.
    pub evicted_bytes: u64,
    /// Blobs copied to the backup tier.
    pub backed_up: u64,
    /// Blobs past a limit that stay because nothing could bring them back.
    pub kept: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Entry {
    size: u64,
    used_ms: i64,
    #[serde(default)]
    backed: bool,
}

#[derive(Default)]
struct Index {
    loaded: bool,
    entries: HashMap<String, Entry>,
    dirty: BTreeSet<String>,
}

/// Records sizes and uses of blobs.
pub(crate) struct Tracker {
    clock: Arc<dyn Clock>,
    index: Mutex<Index>,
}

impl Tracker {
    fn touch(&self, hash: &BlobHash, size: u64) {
        let now = self.clock.now_ms();
        let hex = hash.to_hex();
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        let entry = index.entries.entry(hex.clone()).or_insert(Entry {
            size,
            used_ms: now,
            backed: false,
        });
        entry.size = size;
        entry.used_ms = entry.used_ms.max(now);
        index.dirty.insert(hex);
    }

    fn forget_all(&self) {
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        index.entries.clear();
        index.dirty.clear();
    }
}

/// A [`BlobStore`] that tells the [`Tracker`] about every blob stored or read.
pub(crate) struct TrackedBlobs {
    inner: Arc<dyn BlobStore>,
    tracker: Arc<Tracker>,
}

#[async_trait]
impl BlobStore for TrackedBlobs {
    async fn put(&self, tenant: &TenantId, bytes: Bytes) -> Result<BlobHash, StorageError> {
        let size = bytes.len() as u64;
        let hash = self.inner.put(tenant, bytes).await?;
        self.tracker.touch(&hash, size);
        Ok(hash)
    }

    async fn get(&self, tenant: &TenantId, hash: &BlobHash) -> Result<Option<Bytes>, StorageError> {
        let got = self.inner.get(tenant, hash).await?;
        if let Some(bytes) = &got {
            self.tracker.touch(hash, bytes.len() as u64);
        }
        Ok(got)
    }

    async fn contains(&self, tenant: &TenantId, hash: &BlobHash) -> Result<bool, StorageError> {
        self.inner.contains(tenant, hash).await
    }

    async fn purge(&self, tenant: &TenantId) -> Result<u64, StorageError> {
        let n = self.inner.purge(tenant).await?;
        self.tracker.forget_all();
        Ok(n)
    }
}

/// The node's blob cache: its limits, its backup tier and what it knows of each blob.
pub(crate) struct Blobs {
    pub limits: Option<BlobCache>,
    /// The backup tier, sealed with the node's objects key.
    pub backup: Option<Storage>,
    tracker: Arc<Tracker>,
    pass: tokio::sync::Mutex<()>,
    refetching: Mutex<HashMap<String, i64>>,
}

impl Blobs {
    pub fn new(
        limits: Option<BlobCache>,
        backup: Option<Arc<dyn Objects>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            limits,
            backup: backup.map(Storage::over),
            tracker: Arc::new(Tracker {
                clock,
                index: Mutex::default(),
            }),
            pass: tokio::sync::Mutex::new(()),
            refetching: Mutex::default(),
        }
    }

    /// `inner` with every store and read recorded.
    pub fn track(&self, inner: Arc<dyn BlobStore>) -> Arc<dyn BlobStore> {
        Arc::new(TrackedBlobs {
            inner,
            tracker: self.tracker.clone(),
        })
    }

    /// The pass interval: the cache's, or ten minutes for a backup without one.
    pub fn every(&self) -> Duration {
        self.limits
            .map_or(BlobCache::default().every, |l| l.every)
            .max(Duration::from_secs(1))
    }

    /// Whether a refetch of `hash` should be issued now: once per five minutes at most, and at
    /// most 10,000 blobs in those five minutes.
    pub fn should_refetch(&self, hash: &BlobHash, now: i64) -> bool {
        let mut map = self.refetching.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, at| now - *at < REFETCH_AGAIN_MS);
        if map.contains_key(&hash.to_hex()) || map.len() >= MAX_REFETCHING {
            return false;
        }
        map.insert(hash.to_hex(), now);
        true
    }
}

fn blob_key(tenant: &TenantId, hex: &str) -> Option<ObjectKey> {
    ObjectKey::tenant(tenant)
        .join("blobs")
        .and_then(|k| k.join(hex))
        .ok()
}

async fn load(core: &Core, blobs: &Blobs) -> Result<(), StorageError> {
    if blobs
        .tracker
        .index
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .loaded
    {
        return Ok(());
    }
    let mut stored = HashMap::new();
    let mut after: Option<String> = None;
    loop {
        let page = core
            .storage
            .control
            .list(&core.tenant, INDEX, after.as_deref(), 1000)
            .await?;
        for path in &page {
            let Some(hex) = path.rsplit('/').next() else {
                continue;
            };
            if let Some((bytes, _)) = core.storage.control.get(&core.tenant, path).await?
                && let Ok(entry) = serde_json::from_slice::<Entry>(&bytes)
            {
                stored.insert(hex.to_owned(), entry);
            }
        }
        if page.len() < 1000 {
            break;
        }
        after = page.last().cloned();
    }
    let mut index = blobs
        .tracker
        .index
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (hex, entry) in stored {
        match index.entries.get_mut(&hex) {
            Some(seen) => {
                seen.used_ms = seen.used_ms.max(entry.used_ms);
                seen.backed |= entry.backed;
            }
            None => {
                index.entries.insert(hex, entry);
            }
        }
    }
    index.loaded = true;
    Ok(())
}

async fn flush(core: &Core, blobs: &Blobs, gone: &[String]) -> Result<(), StorageError> {
    let writes: Vec<(String, Entry)> = {
        let mut index = blobs
            .tracker
            .index
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dirty = std::mem::take(&mut index.dirty);
        dirty
            .into_iter()
            .filter_map(|h| index.entries.get(&h).map(|e| (h, *e)))
            .collect()
    };
    for (hex, entry) in writes {
        let bytes = serde_json::to_vec(&entry).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        core.storage
            .control
            .put(
                &core.tenant,
                &format!("{INDEX}/{hex}"),
                Bytes::from(bytes),
                Expect::Any,
            )
            .await?;
    }
    for hex in gone {
        core.storage
            .control
            .delete(&core.tenant, &format!("{INDEX}/{hex}"), Expect::Any)
            .await?;
    }
    Ok(())
}

/// Blobs that pending commands of any account still name, which never leave.
async fn pinned(
    core: &Core,
) -> Result<(BTreeSet<String>, Vec<skein_core::AccountId>), StorageError> {
    let mut out = BTreeSet::new();
    let mut accounts = Vec::new();
    for meta in crate::api::all_metas(core)
        .await
        .map_err(|_| StorageError::Backend("account records".into()))?
    {
        let Ok(id) = skein_core::AccountId::new(meta.account.as_str()) else {
            continue;
        };
        let mut after: Option<skein_core::CommandId> = None;
        loop {
            let page = core
                .storage
                .commands
                .pending_after(&core.tenant, &id, after.as_ref(), 1000)
                .await?;
            for c in &page {
                match &c.body {
                    CommandBody::Send { blob, .. }
                    | CommandBody::Append { blob, .. }
                    | CommandBody::RespondInvitation {
                        invitation: blob, ..
                    } => {
                        out.insert(blob.to_hex());
                    }
                    _ => {}
                }
            }
            if page.len() < 1000 {
                break;
            }
            after = page.last().map(|c| c.id.clone());
        }
        accounts.push(id);
    }
    Ok((out, accounts))
}

struct Refetchable<'a> {
    core: &'a Core,
    capable: BTreeMap<String, bool>,
}

impl Refetchable<'_> {
    async fn check(&mut self, hex: &str) -> bool {
        let store = self.core.store.clone();
        let blob = hex.to_owned();
        let Ok(Ok(sources)) =
            tokio::task::spawn_blocking(move || store.refetch_sources(&blob)).await
        else {
            return false;
        };
        for source in sources {
            if !self.core.leads(&source.account) {
                continue;
            }
            if let Some(&ok) = self.capable.get(&source.account) {
                if ok {
                    return true;
                }
                continue;
            }
            let ok = match skein_core::AccountId::new(source.account.as_str()) {
                Ok(id) => skein_engine::mail_capabilities(
                    &*self.core.storage.control,
                    &self.core.tenant,
                    &id,
                )
                .await
                .ok()
                .flatten()
                .is_some_and(|c| c.refetch),
                Err(_) => false,
            };
            self.capable.insert(source.account, ok);
            if ok {
                return true;
            }
        }
        false
    }
}

/// One maintenance pass: index what is stored, back it up, evict what is past the limits and
/// comes back.
pub(crate) async fn maintain(core: &Core, blobs: &Blobs) -> Result<BlobCacheReport, StorageError> {
    let _one = blobs.pass.lock().await;
    load(core, blobs).await?;
    let now = core.clock.now_ms();
    let prefix = ObjectKey::tenant(&core.tenant).join("blobs")?;
    let mut present: BTreeSet<String> = BTreeSet::new();
    let mut after: Option<ObjectKey> = None;
    loop {
        let page = core.objects.list(&prefix, after.as_ref(), 1000).await?;
        for key in &page {
            let Some(hex) = key.as_str().rsplit('/').next() else {
                continue;
            };
            if BlobHash::parse(hex).is_err() {
                continue;
            }
            let known = blobs
                .tracker
                .index
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entries
                .contains_key(hex);
            if !known {
                let Some((bytes, _)) = core.objects.get(key).await? else {
                    continue;
                };
                let mut index = blobs
                    .tracker
                    .index
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                index.entries.entry(hex.to_owned()).or_insert(Entry {
                    size: bytes.len() as u64,
                    used_ms: now,
                    backed: false,
                });
                index.dirty.insert(hex.to_owned());
            }
            present.insert(hex.to_owned());
        }
        if page.len() < 1000 {
            break;
        }
        after = page.last().cloned();
    }
    let mut gone: Vec<String> = {
        let mut index = blobs
            .tracker
            .index
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let gone: Vec<String> = index
            .entries
            .keys()
            .filter(|h| !present.contains(*h))
            .cloned()
            .collect();
        for h in &gone {
            index.entries.remove(h);
            index.dirty.remove(h);
        }
        gone
    };
    let mut report = BlobCacheReport::default();

    if let Some(backup) = &blobs.backup {
        let unbacked: Vec<String> = {
            let index = blobs
                .tracker
                .index
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            index
                .entries
                .iter()
                .filter(|(_, e)| !e.backed)
                .map(|(h, _)| h.clone())
                .collect()
        };
        for hex in unbacked {
            let Some(key) = blob_key(&core.tenant, &hex) else {
                continue;
            };
            let Some((bytes, _)) = core.objects.get(&key).await? else {
                continue;
            };
            let Ok(hash) = BlobHash::parse(&hex) else {
                continue;
            };
            if !hash.matches(&bytes) {
                continue;
            }
            backup.blobs.put(&core.tenant, bytes).await?;
            let mut index = blobs
                .tracker
                .index
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(e) = index.entries.get_mut(&hex) {
                e.backed = true;
                index.dirty.insert(hex);
            }
            report.backed_up += 1;
        }
    }

    if let Some(limits) = blobs.limits {
        let max_age = i64::try_from(limits.max_age.as_millis()).unwrap_or(i64::MAX);
        let mut by_use: Vec<(String, Entry)> = {
            let index = blobs
                .tracker
                .index
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            index.entries.iter().map(|(h, e)| (h.clone(), *e)).collect()
        };
        by_use.sort_by(|a, b| a.1.used_ms.cmp(&b.1.used_ms).then(a.0.cmp(&b.0)));
        let mut total: u64 = by_use.iter().map(|(_, e)| e.size).sum();
        let (pinned, accounts) = pinned(core).await?;
        let mut refetchable = Refetchable {
            core,
            capable: BTreeMap::new(),
        };
        for (hex, entry) in by_use {
            let old = now.saturating_sub(entry.used_ms) > max_age;
            if !old && total <= limits.max_bytes {
                break;
            }
            let Ok(hash) = BlobHash::parse(&hex) else {
                continue;
            };
            let in_outbox = core
                .replication
                .get()
                .is_some_and(|r| accounts.iter().any(|a| r.outbox_holds(a, &hash)));
            let returns = entry.backed || refetchable.check(&hex).await;
            if pinned.contains(&hex) || in_outbox || !returns {
                report.kept += 1;
                continue;
            }
            let Some(key) = blob_key(&core.tenant, &hex) else {
                continue;
            };
            core.objects.delete(&key, Expect::Any).await?;
            {
                let mut index = blobs
                    .tracker
                    .index
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                index.entries.remove(&hex);
                index.dirty.remove(&hex);
            }
            total = total.saturating_sub(entry.size);
            report.evicted += 1;
            report.evicted_bytes += entry.size;
            gone.push(hex);
        }
    }

    {
        let index = blobs
            .tracker
            .index
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        report.blobs = index.entries.len() as u64;
        report.bytes = index.entries.values().map(|e| e.size).sum();
    }
    flush(core, blobs, &gone).await?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    #[test]
    fn refetches_are_spaced_and_bounded() {
        let clock = ManualClock::at(1_000);
        let blobs = Blobs::new(Some(BlobCache::default()), None, Arc::new(clock));
        let a = BlobHash::of(b"a");
        assert!(blobs.should_refetch(&a, 0));
        assert!(!blobs.should_refetch(&a, REFETCH_AGAIN_MS - 1));
        assert!(blobs.should_refetch(&a, REFETCH_AGAIN_MS));
        for n in 0..MAX_REFETCHING as u64 {
            blobs.should_refetch(&BlobHash::of(&n.to_le_bytes()), REFETCH_AGAIN_MS);
        }
        assert!(
            !blobs.should_refetch(&BlobHash::of(b"one too many"), REFETCH_AGAIN_MS),
            "the pending set never grows past its cap"
        );
        assert!(blobs.should_refetch(&BlobHash::of(b"later"), 3 * REFETCH_AGAIN_MS));
    }

    #[test]
    fn the_index_takes_the_newest_use_and_never_goes_back() {
        let clock = ManualClock::at(5_000);
        let blobs = Blobs::new(None, None, Arc::new(clock.clone()));
        let h = BlobHash::of(b"x");
        blobs.tracker.touch(&h, 1);
        clock.advance(-4_000);
        blobs.tracker.touch(&h, 1);
        let index = blobs.tracker.index.lock().unwrap();
        assert_eq!(index.entries[&h.to_hex()].used_ms, 5_000);
        assert!(index.dirty.contains(&h.to_hex()));
    }
}
