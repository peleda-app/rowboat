//! Journal snapshots for a fast catch-up (BLIND.md, "What it stores").
//!
//! A node that leads an account seals a snapshot of its journal (opaque bytes here) in chunks
//! that fit a record, then a manifest naming the sequence number, the length, the chunk count and
//! the BLAKE3 hash of the whole; a new or long-offline device reads the manifest and the chunks,
//! checks every binding and the hash, and installs the snapshot instead of replaying the journal
//! from the start. Every write picks a random write id that names its chunks, so a retry, a
//! write whose reply was lost and two leaders writing the same sequence number never share or
//! delete each other's chunks. The manifest's revision is the sequence number, so the instance refuses an
//! older snapshot over a newer one; a reader names the lowest sequence number it accepts, so an
//! instance that rolled back is caught.

use std::sync::Arc;

use rowboat_blind::BlindError;
use rowboat_blind::wire::Kind;
use serde::{Deserialize, Serialize};

use crate::drafts::decode_exact;
use crate::{BlindClient, ClientError, Sealer};

const MANIFEST: &str = "snapshot";
const CHUNK: &str = "snapshot-chunk";
const MANIFEST_PURPOSE: &str = "rowboat/blind/snapshot/1";
const CHUNK_PURPOSE: &str = "rowboat/blind/snapshot-chunk/1";
const FORMAT: u8 = 1;
const FRAMING: usize = 128;

/// The most chunks one snapshot has.
pub const MAX_CHUNKS: u32 = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Manifest {
    v: u8,
    scope: Vec<u8>,
    seq: u64,
    len: u64,
    chunks: u32,
    hash: [u8; 32],
    write: [u8; 16],
}

#[derive(Serialize, Deserialize)]
struct Chunk {
    v: u8,
    seq: u64,
    index: u32,
    bytes: Vec<u8>,
}

/// What a write did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// The instance holds this snapshot now.
    Stored,
    /// The instance holds a snapshot at this sequence number or a newer one; this one's chunks
    /// were removed again.
    Superseded,
}

/// The snapshots of one scope (an account) on one instance.
///
/// Guarantees: chunks and manifest are sealed under the group's key and bound to their record
/// keys, the scope and the sequence number; [`Snapshots::read`] returns bytes only when the
/// manifest opens, is at or above the caller's floor, every chunk opens in order and the whole
/// matches the manifest's length and hash; otherwise [`ClientError::Stale`] (older than the floor,
/// a chunk missing) or [`ClientError::Sealed`]. A write leaves the previous snapshot readable
/// until its manifest is replaced, then deletes the previous chunks; it deletes only chunks of
/// its own write id, and those only when the instance refused the write or holds a manifest at
/// this sequence number or a newer one, never after a request whose outcome it does not know
/// (chunks left behind expire). Reads look at every epoch the sealer holds and take the newest
/// snapshot.
pub struct Snapshots {
    client: Arc<BlindClient>,
    sealer: Sealer,
    scope: Vec<u8>,
}

impl Snapshots {
    /// The snapshots of `scope`, sealed with `sealer`.
    pub fn new(client: Arc<BlindClient>, sealer: Sealer, scope: &[u8]) -> Self {
        Self {
            client,
            sealer,
            scope: scope.to_vec(),
        }
    }

    fn manifest_key(&self, epoch: u64) -> Option<[u8; 32]> {
        self.sealer.key_at(epoch, MANIFEST, &self.scope)
    }

    fn chunk_key(&self, epoch: u64, seq: u64, write: &[u8; 16], index: u32) -> Option<[u8; 32]> {
        let mut name = self.scope.clone();
        name.push(0);
        name.extend_from_slice(&seq.to_be_bytes());
        name.extend_from_slice(write);
        name.extend_from_slice(&index.to_be_bytes());
        self.sealer.key_at(epoch, CHUNK, &name)
    }

    /// The bytes one chunk carries.
    pub fn chunk_size(&self) -> usize {
        self.client
            .max_record()
            .saturating_sub(Sealer::OVERHEAD + FRAMING)
            .max(1)
    }

    async fn manifest(&self) -> Result<Option<(u64, Manifest)>, ClientError> {
        let mut best: Option<(u64, Manifest)> = None;
        let mut sealed = false;
        for epoch in self.sealer.epochs() {
            match self.manifest_at(epoch).await {
                Ok(Some(m)) if best.as_ref().is_none_or(|(_, b)| b.seq < m.seq) => {
                    best = Some((epoch, m));
                }
                Ok(_) => {}
                Err(ClientError::Sealed) => sealed = true,
                Err(e) => return Err(e),
            }
        }
        if best.is_none() && sealed {
            return Err(ClientError::Sealed);
        }
        Ok(best)
    }

    async fn manifest_at(&self, epoch: u64) -> Result<Option<Manifest>, ClientError> {
        let Some(key) = self.manifest_key(epoch) else {
            return Ok(None);
        };
        let Some(r) = self.client.get(Kind::Snapshot, key).await? else {
            return Ok(None);
        };
        let plain = self.sealer.open(MANIFEST_PURPOSE, &key, &r.bytes)?;
        let m: Manifest = decode_exact(&plain).ok_or(ClientError::Sealed)?;
        if m.v != FORMAT
            || m.scope != self.scope
            || m.seq != r.rev
            || m.chunks > MAX_CHUNKS
            || m.len > u64::from(m.chunks) * self.chunk_size() as u64
        {
            return Err(ClientError::Sealed);
        }
        Ok(Some(m))
    }

    /// The sequence number of the snapshot the instance holds, if one opens.
    pub async fn latest(&self) -> Result<Option<u64>, ClientError> {
        Ok(self.manifest().await?.map(|(_, m)| m.seq))
    }

    #[cfg(test)]
    pub(crate) async fn chunk_keys(&self) -> Result<Vec<[u8; 32]>, ClientError> {
        let Some((epoch, m)) = self.manifest().await? else {
            return Ok(Vec::new());
        };
        Ok((0..m.chunks)
            .filter_map(|i| self.chunk_key(epoch, m.seq, &m.write, i))
            .collect())
    }

    async fn drop_chunks(&self, epoch: u64, seq: u64, write: &[u8; 16], chunks: u32) {
        for i in 0..chunks {
            if let Some(key) = self.chunk_key(epoch, seq, write, i) {
                let _ = self
                    .client
                    .delete(Kind::Snapshot, key, seq.saturating_add(1))
                    .await;
            }
        }
    }

    /// Writes the snapshot `bytes` of the journal at sequence number `seq` (at least 1).
    pub async fn write(&self, seq: u64, bytes: &[u8]) -> Result<Written, ClientError> {
        if seq == 0 || seq == u64::MAX {
            return Err(ClientError::Sealed);
        }
        let size = self.chunk_size();
        let chunks = bytes.len().div_ceil(size).max(1);
        if chunks > MAX_CHUNKS as usize {
            return Err(ClientError::TooLarge);
        }
        let previous = match self.manifest().await {
            Ok(m) => m,
            Err(ClientError::Sealed) => None,
            Err(e) => return Err(e),
        };
        if previous.as_ref().is_some_and(|(_, p)| p.seq >= seq) {
            return Ok(Written::Superseded);
        }
        let parts: Vec<&[u8]> = if bytes.is_empty() {
            vec![&[][..]]
        } else {
            bytes.chunks(size).collect()
        };
        let epoch = self.sealer.epoch();
        let mut write = [0u8; 16];
        (self.client.random())(&mut write);
        for (i, part) in parts.iter().enumerate() {
            let index = i as u32;
            let key = self
                .chunk_key(epoch, seq, &write, index)
                .expect("the current epoch has its key");
            let plain = postcard::to_stdvec(&Chunk {
                v: FORMAT,
                seq,
                index,
                bytes: part.to_vec(),
            })
            .expect("chunks encode");
            let sealed = self.sealer.seal(CHUNK_PURPOSE, &key, &plain);
            if let Err(e) = self.client.put(Kind::Snapshot, key, seq, 0, sealed).await {
                self.drop_chunks(epoch, seq, &write, index).await;
                return Err(e);
            }
        }
        let key = self
            .manifest_key(epoch)
            .expect("the current epoch has its key");
        let plain = postcard::to_stdvec(&Manifest {
            v: FORMAT,
            scope: self.scope.clone(),
            seq,
            len: bytes.len() as u64,
            chunks: chunks as u32,
            hash: *blake3::hash(bytes).as_bytes(),
            write,
        })
        .expect("manifests encode");
        let sealed = self.sealer.seal(MANIFEST_PURPOSE, &key, &plain);
        match self.client.put(Kind::Snapshot, key, seq, 0, sealed).await {
            Ok(()) => {
                if let Some((e, p)) = previous {
                    self.drop_chunks(e, p.seq, &p.write, p.chunks).await;
                }
                Ok(Written::Stored)
            }
            Err(ClientError::Refused(BlindError::Conflict)) => {
                self.drop_chunks(epoch, seq, &write, chunks as u32).await;
                Ok(Written::Superseded)
            }
            Err(e @ ClientError::Refused(_)) => {
                self.drop_chunks(epoch, seq, &write, chunks as u32).await;
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    /// The latest snapshot, if the instance holds one at or above `floor`: its sequence number
    /// and bytes. `None` when there is none at all.
    pub async fn read(&self, floor: u64) -> Result<Option<(u64, Vec<u8>)>, ClientError> {
        let Some((epoch, m)) = self.manifest().await? else {
            return if floor > 0 {
                Err(ClientError::Stale)
            } else {
                Ok(None)
            };
        };
        if m.seq < floor {
            return Err(ClientError::Stale);
        }
        let mut out = Vec::with_capacity(usize::try_from(m.len).unwrap_or(0));
        for index in 0..m.chunks {
            let Some(key) = self.chunk_key(epoch, m.seq, &m.write, index) else {
                return Err(ClientError::Sealed);
            };
            let Some(r) = self.client.get(Kind::Snapshot, key).await? else {
                return Err(ClientError::Stale);
            };
            let plain = self.sealer.open(CHUNK_PURPOSE, &key, &r.bytes)?;
            let c: Chunk = decode_exact(&plain).ok_or(ClientError::Sealed)?;
            if c.v != FORMAT || c.seq != m.seq || c.index != index {
                return Err(ClientError::Sealed);
            }
            if out.len() + c.bytes.len() > m.len as usize {
                return Err(ClientError::Sealed);
            }
            out.extend_from_slice(&c.bytes);
        }
        if out.len() as u64 != m.len || *blake3::hash(&out).as_bytes() != m.hash {
            return Err(ClientError::Sealed);
        }
        Ok(Some((m.seq, out)))
    }
}

pub(crate) fn fuzz(bytes: &[u8]) {
    let _ = decode_exact::<Manifest>(bytes);
    let _ = decode_exact::<Chunk>(bytes);
}
