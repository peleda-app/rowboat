//! The blobs parked commands carry (BLIND.md, "The node's side"; question 142).
//!
//! A send or an object write names a blob (the message, the event) that the owner fetches by hash
//! from the issuer. When the issuer parks the command because no owner answers, it may be gone by
//! the time the owner drains the outbox, so it stores the blob on the instance first: sealed in
//! chunks under the account's key, then a manifest naming the length, the chunk count and the
//! BLAKE3 hash. Keys derive from the scope and the hash, so parking the same blob twice writes the
//! same records (the second write is a conflict and changes nothing). Records are of kind `Draft`
//! (never evicted) and live as long as the command may still run.

use std::sync::Arc;

use rowboat_blind::BlindError;
use rowboat_blind::wire::Kind;
use serde::{Deserialize, Serialize};

use crate::drafts::decode_exact;
use crate::{BlindClient, ClientError, Sealer};

const MANIFEST: &str = "parked-blob";
const CHUNK: &str = "parked-blob-chunk";
const MANIFEST_PURPOSE: &str = "rowboat/blind/parked-blob/1";
const CHUNK_PURPOSE: &str = "rowboat/blind/parked-blob-chunk/1";
const FORMAT: u8 = 1;
const FRAMING: usize = 128;
const REVISION: u64 = 1;

/// The largest blob a parked command carries.
pub const MAX_BLOB: usize = 32 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Manifest {
    v: u8,
    scope: Vec<u8>,
    hash: [u8; 32],
    len: u64,
    chunks: u32,
}

#[derive(Serialize, Deserialize)]
struct Chunk {
    v: u8,
    hash: [u8; 32],
    index: u32,
    bytes: Vec<u8>,
}

/// The parked blobs of one scope (an account) on one instance.
///
/// Guarantees: chunks and manifest are sealed under the account's key and bound to their record
/// keys, the scope and the blob's hash; [`ParkedBlobs::get`] returns bytes only when the manifest
/// and every chunk open in order and the whole matches the hash and length, `None` when the
/// instance holds no manifest under any epoch the sealer holds, [`ClientError::Sealed`] or
/// [`ClientError::Stale`] (a chunk missing) otherwise. A put is idempotent per hash;
/// [`ParkedBlobs::remove`] frees the blob's records once no command needs it.
pub struct ParkedBlobs {
    client: Arc<BlindClient>,
    sealer: Sealer,
    scope: Vec<u8>,
}

impl ParkedBlobs {
    /// The parked blobs of `scope`, sealed with `sealer`.
    pub fn new(client: Arc<BlindClient>, sealer: Sealer, scope: &[u8]) -> Self {
        Self {
            client,
            sealer,
            scope: scope.to_vec(),
        }
    }

    fn name(&self, hash: &[u8; 32], index: Option<u32>) -> Vec<u8> {
        let mut name = self.scope.clone();
        name.push(0);
        name.extend_from_slice(hash);
        if let Some(i) = index {
            name.extend_from_slice(&i.to_be_bytes());
        }
        name
    }

    #[cfg(test)]
    pub(crate) fn chunk_key(&self, hash: &[u8; 32], index: u32) -> [u8; 32] {
        self.sealer.key(CHUNK, &self.name(hash, Some(index)))
    }

    fn chunk_size(&self) -> usize {
        self.client
            .max_record()
            .saturating_sub(Sealer::OVERHEAD + FRAMING)
            .max(1)
    }

    async fn put_once(
        &self,
        key: [u8; 32],
        ttl_ms: u64,
        sealed: Vec<u8>,
    ) -> Result<(), ClientError> {
        match self
            .client
            .put(Kind::Draft, key, REVISION, ttl_ms, sealed)
            .await
        {
            Ok(()) | Err(ClientError::Refused(BlindError::Conflict)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Stores `bytes` under its BLAKE3 hash for `ttl_ms` (at least one millisecond). Returns the
    /// hash. [`ClientError::TooLarge`] above [`MAX_BLOB`].
    pub async fn put(&self, bytes: &[u8], ttl_ms: u64) -> Result<[u8; 32], ClientError> {
        if bytes.len() > MAX_BLOB {
            return Err(ClientError::TooLarge);
        }
        let ttl_ms = ttl_ms.max(1);
        let hash = *blake3::hash(bytes).as_bytes();
        let parts: Vec<&[u8]> = if bytes.is_empty() {
            vec![&[][..]]
        } else {
            bytes.chunks(self.chunk_size()).collect()
        };
        for (i, part) in parts.iter().enumerate() {
            let index = i as u32;
            let key = self.sealer.key(CHUNK, &self.name(&hash, Some(index)));
            let plain = postcard::to_stdvec(&Chunk {
                v: FORMAT,
                hash,
                index,
                bytes: part.to_vec(),
            })
            .expect("chunks encode");
            let sealed = self.sealer.seal(CHUNK_PURPOSE, &key, &plain);
            self.put_once(key, ttl_ms, sealed).await?;
        }
        let key = self.sealer.key(MANIFEST, &self.name(&hash, None));
        let plain = postcard::to_stdvec(&Manifest {
            v: FORMAT,
            scope: self.scope.clone(),
            hash,
            len: bytes.len() as u64,
            chunks: parts.len() as u32,
        })
        .expect("manifests encode");
        let sealed = self.sealer.seal(MANIFEST_PURPOSE, &key, &plain);
        self.put_once(key, ttl_ms, sealed).await?;
        Ok(hash)
    }

    /// Removes the blob `hash` under every epoch the sealer holds: the manifest first, so a
    /// reader never sees a blob with chunks missing, then its chunks. Nothing to remove is not an
    /// error; a manifest that does not open is removed without its chunks, which expire with
    /// their command.
    pub async fn remove(&self, hash: &[u8; 32]) -> Result<(), ClientError> {
        let max_chunks = MAX_BLOB.div_ceil(self.chunk_size()).max(1) as u64;
        for epoch in self.sealer.epochs() {
            let Some(key) = self.sealer.key_at(epoch, MANIFEST, &self.name(hash, None)) else {
                continue;
            };
            let Some(r) = self.client.get(Kind::Draft, key).await? else {
                continue;
            };
            let chunks = self
                .sealer
                .open(MANIFEST_PURPOSE, &key, &r.bytes)
                .ok()
                .and_then(|plain| decode_exact::<Manifest>(&plain))
                .filter(|m| {
                    m.v == FORMAT
                        && m.scope == self.scope
                        && m.hash == *hash
                        && u64::from(m.chunks) <= max_chunks
                })
                .map_or(0, |m| m.chunks);
            self.delete_once(key, r.rev).await?;
            for index in 0..chunks {
                let Some(key) = self
                    .sealer
                    .key_at(epoch, CHUNK, &self.name(hash, Some(index)))
                else {
                    continue;
                };
                self.delete_once(key, REVISION).await?;
            }
        }
        Ok(())
    }

    async fn delete_once(&self, key: [u8; 32], rev: u64) -> Result<(), ClientError> {
        match self.client.delete(Kind::Draft, key, rev + 1).await {
            Ok(()) | Err(ClientError::Refused(BlindError::Conflict)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The blob whose BLAKE3 hash is `hash`, if the instance holds it under any epoch the sealer
    /// holds.
    pub async fn get(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>, ClientError> {
        for epoch in self.sealer.epochs() {
            let Some(key) = self.sealer.key_at(epoch, MANIFEST, &self.name(hash, None)) else {
                continue;
            };
            let Some(r) = self.client.get(Kind::Draft, key).await? else {
                continue;
            };
            let plain = self.sealer.open(MANIFEST_PURPOSE, &key, &r.bytes)?;
            let m: Manifest = decode_exact(&plain).ok_or(ClientError::Sealed)?;
            let max_chunks = MAX_BLOB.div_ceil(self.chunk_size()).max(1) as u64;
            if m.v != FORMAT
                || m.scope != self.scope
                || m.hash != *hash
                || m.len > MAX_BLOB as u64
                || u64::from(m.chunks) > max_chunks
            {
                return Err(ClientError::Sealed);
            }
            let mut out = Vec::with_capacity(m.len as usize);
            for index in 0..m.chunks {
                let Some(key) = self
                    .sealer
                    .key_at(epoch, CHUNK, &self.name(hash, Some(index)))
                else {
                    return Err(ClientError::Sealed);
                };
                let Some(r) = self.client.get(Kind::Draft, key).await? else {
                    return Err(ClientError::Stale);
                };
                let plain = self.sealer.open(CHUNK_PURPOSE, &key, &r.bytes)?;
                let c: Chunk = decode_exact(&plain).ok_or(ClientError::Sealed)?;
                if c.v != FORMAT
                    || c.hash != *hash
                    || c.index != index
                    || out.len() + c.bytes.len() > m.len as usize
                {
                    return Err(ClientError::Sealed);
                }
                out.extend_from_slice(&c.bytes);
            }
            if out.len() as u64 != m.len || blake3::hash(&out).as_bytes() != hash {
                return Err(ClientError::Sealed);
            }
            return Ok(Some(out));
        }
        Ok(None)
    }
}

pub(crate) fn fuzz(bytes: &[u8]) {
    let _ = decode_exact::<Manifest>(bytes);
    let _ = decode_exact::<Chunk>(bytes);
}
