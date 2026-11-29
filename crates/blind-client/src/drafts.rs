//! Drafts mirrored as sealed revisions (BLIND.md, "What it stores").
//!
//! A node saves each revision of a draft as a record of kind `Draft` under a key derived from
//! the draft's id with the group's key, sealed and bound to that key; deleting or sending a draft
//! saves a tombstone revision. The instance keeps the highest revision per key and refuses a
//! lower one, so a draft typed on a phone while the account's owner is away waits on the
//! instance until the owner (or any node of the group) restores it, and an honest instance never
//! brings a deleted draft back from an older copy.
//!
//! What a dishonest instance can do: the revision it reports is its word, so it can serve an
//! older sealed revision it kept (a draft before its tombstone) to a device with no local state,
//! and the draft comes back there. Sealing stops it from forging or moving a draft, not from
//! replaying one; a node that holds the owner's draft index merges the restore against it, where
//! the tombstone wins (BLIND.md, "The node's side").

use std::collections::BTreeMap;
use std::sync::Arc;

use rowboat_blind::BlindError;
use rowboat_blind::wire::Kind;
use serde::{Deserialize, Serialize};

use crate::{BlindClient, ClientError, Sealer};

const LABEL: &str = "draft";
const SCOPE_LABEL: &str = "draft-scope";
const PREFIX: usize = 8;
const PURPOSE: &str = "rowboat/blind/draft/1";
const FORMAT: u8 = 1;
/// Framing of a stored draft besides its payload and id.
const FRAMING: usize = 64;

/// The most drafts one restore reads.
pub const MAX_RESTORE: usize = 4096;

/// The largest payload a tombstone carries (the caller's proof of who deleted the draft).
pub const MAX_TOMBSTONE_PAYLOAD: usize = 256;

#[derive(Serialize, Deserialize)]
struct Stored {
    v: u8,
    scope: Vec<u8>,
    id: String,
    revision: u64,
    deleted: bool,
    payload: Vec<u8>,
}

/// A draft revision as the instance holds it, opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mirrored {
    /// The draft's id.
    pub id: String,
    /// Its revision.
    pub revision: u64,
    /// Whether this revision is a tombstone (deleted or sent).
    pub deleted: bool,
    /// The caller's payload: the draft entry and its sealed body, or for a tombstone at most
    /// [`MAX_TOMBSTONE_PAYLOAD`] bytes (empty from [`DraftMirror::remove`]).
    pub payload: Vec<u8>,
}

/// What a restore found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Restored {
    /// Per draft, the highest revision that opens, tombstones included, in id order.
    pub drafts: Vec<Mirrored>,
    /// More records of this scope were on the instance than the restore read: some drafts may
    /// be missing, and the caller should not take an absent draft as deleted.
    pub truncated: bool,
}

/// What a save did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Saved {
    /// The instance holds this revision now.
    Stored,
    /// The instance holds this revision or a newer one already; nothing changed.
    Superseded,
}

/// The drafts of one scope (an account) on one instance.
///
/// Record keys start with 8 bytes derived from the scope and the epoch's key, so a restore lists
/// only its own scope's records (the instance learns which records share a scope, not which
/// scope); the rest is derived from the draft id.
///
/// Guarantees: a payload is sealed under the group's key and bound to its record key, scope, id
/// and revision, so the instance can neither read it nor move it to another draft, scope or
/// revision; a save at or below the stored revision changes nothing ([`Saved::Superseded`]);
/// [`DraftMirror::restore`] returns, per draft, the highest revision that opens, skipping
/// records that do not (forged, from another scope, from an epoch this node has no key of).
pub struct DraftMirror {
    client: Arc<BlindClient>,
    sealer: Sealer,
    scope: Vec<u8>,
}

impl DraftMirror {
    /// The drafts of `scope` (for example an account id) sealed with `sealer`.
    pub fn new(client: Arc<BlindClient>, sealer: Sealer, scope: &[u8]) -> Self {
        Self {
            client,
            sealer,
            scope: scope.to_vec(),
        }
    }

    fn prefix(&self, epoch: u64) -> Option<[u8; PREFIX]> {
        let k = self.sealer.key_at(epoch, SCOPE_LABEL, &self.scope)?;
        Some(k[..PREFIX].try_into().expect("prefix length"))
    }

    fn key_at(&self, epoch: u64, id: &str) -> Option<[u8; 32]> {
        let mut name = self.scope.clone();
        name.push(0);
        name.extend_from_slice(id.as_bytes());
        let mut key = self.sealer.key_at(epoch, LABEL, &name)?;
        key[..PREFIX].copy_from_slice(&self.prefix(epoch)?);
        Some(key)
    }

    /// The record key of the draft `id` at the current epoch.
    pub fn key(&self, id: &str) -> [u8; 32] {
        self.key_at(self.sealer.epoch(), id)
            .expect("the current epoch has its key")
    }

    /// The largest payload a revision may carry.
    pub fn max_payload(&self) -> usize {
        self.client
            .max_record()
            .saturating_sub(Sealer::OVERHEAD + FRAMING + self.scope.len())
    }

    async fn put(&self, stored: Stored) -> Result<Saved, ClientError> {
        if stored.revision == 0 || stored.id.is_empty() || stored.id.len() > 64 {
            return Err(ClientError::Sealed);
        }
        if stored.payload.len() > self.max_payload() {
            return Err(ClientError::TooLarge);
        }
        let key = self.key(&stored.id);
        let plain = postcard::to_stdvec(&stored).expect("drafts encode");
        let sealed = self.sealer.seal(PURPOSE, &key, &plain);
        match self
            .client
            .put(Kind::Draft, key, stored.revision, 0, sealed)
            .await
        {
            Ok(()) => Ok(Saved::Stored),
            Err(ClientError::Refused(BlindError::Conflict)) => Ok(Saved::Superseded),
            Err(e) => Err(e),
        }
    }

    /// Saves `revision` of the draft `id` with `payload`.
    pub async fn save(
        &self,
        id: &str,
        revision: u64,
        payload: &[u8],
    ) -> Result<Saved, ClientError> {
        self.put(Stored {
            v: FORMAT,
            scope: self.scope.clone(),
            id: id.to_owned(),
            revision,
            deleted: false,
            payload: payload.to_vec(),
        })
        .await
    }

    /// Saves a tombstone at `revision`: the draft was deleted or sent.
    pub async fn remove(&self, id: &str, revision: u64) -> Result<Saved, ClientError> {
        self.remove_with(id, revision, &[]).await
    }

    /// [`DraftMirror::remove`] carrying `proof`, at most [`MAX_TOMBSTONE_PAYLOAD`] bytes
    /// ([`ClientError::TooLarge`] above).
    pub async fn remove_with(
        &self,
        id: &str,
        revision: u64,
        proof: &[u8],
    ) -> Result<Saved, ClientError> {
        if proof.len() > MAX_TOMBSTONE_PAYLOAD {
            return Err(ClientError::TooLarge);
        }
        self.put(Stored {
            v: FORMAT,
            scope: self.scope.clone(),
            id: id.to_owned(),
            revision,
            deleted: true,
            payload: proof.to_vec(),
        })
        .await
    }

    fn open(&self, key: &[u8; 32], rev: u64, sealed: &[u8]) -> Option<Mirrored> {
        let plain = self.sealer.open(PURPOSE, key, sealed).ok()?;
        let s: Stored = decode_exact(&plain)?;
        if s.v != FORMAT || s.scope != self.scope || s.revision != rev {
            return None;
        }
        if s.deleted && s.payload.len() > MAX_TOMBSTONE_PAYLOAD {
            return None;
        }
        Some(Mirrored {
            id: s.id,
            revision: s.revision,
            deleted: s.deleted,
            payload: s.payload,
        })
    }

    /// The draft `id` as the instance holds it, if it opens: the highest revision under any
    /// epoch this node holds a key of.
    pub async fn get(&self, id: &str) -> Result<Option<Mirrored>, ClientError> {
        let mut best: Option<Mirrored> = None;
        for epoch in self.sealer.epochs() {
            let Some(key) = self.key_at(epoch, id) else {
                continue;
            };
            let Some(r) = self.client.get(Kind::Draft, key).await? else {
                continue;
            };
            if let Some(m) = self.open(&key, r.rev, &r.bytes).filter(|m| m.id == id)
                && best.as_ref().is_none_or(|b| b.revision < m.revision)
            {
                best = Some(m);
            }
        }
        Ok(best)
    }

    /// Every draft of this scope on the instance, the highest revision of each, tombstones
    /// included, in id order; at most [`MAX_RESTORE`] records are read, and
    /// [`Restored::truncated`] says when there were more.
    pub async fn restore(&self) -> Result<Restored, ClientError> {
        self.restore_at_most(MAX_RESTORE).await
    }

    /// [`DraftMirror::restore`] reading at most `cap` records (at most [`MAX_RESTORE`]).
    pub async fn restore_at_most(&self, cap: usize) -> Result<Restored, ClientError> {
        let cap = cap.min(MAX_RESTORE);
        let mut listed = Vec::new();
        let mut truncated = false;
        for epoch in self.sealer.epochs() {
            let Some(prefix) = self.prefix(epoch) else {
                continue;
            };
            let mut after = [0u8; 32];
            after[..PREFIX].copy_from_slice(&prefix);
            let mut after = Some(after);
            'pages: loop {
                let page = self
                    .client
                    .list(Kind::Draft, after, rowboat_blind::wire::MAX_LIST)
                    .await?;
                let full = page.len() as u32 >= rowboat_blind::wire::MAX_LIST;
                for l in page {
                    if l.key[..PREFIX] != prefix {
                        break 'pages;
                    }
                    if listed.len() >= cap {
                        truncated = true;
                        break 'pages;
                    }
                    after = Some(l.key);
                    listed.push(l);
                }
                if !full {
                    break;
                }
            }
        }
        let mut out: BTreeMap<String, Mirrored> = BTreeMap::new();
        for l in listed.into_iter().filter(|l| !l.deleted) {
            let Some(r) = self.client.get(Kind::Draft, l.key).await? else {
                continue;
            };
            let Some(m) = self.open(&l.key, r.rev, &r.bytes) else {
                continue;
            };
            match out.get(&m.id) {
                Some(have) if have.revision >= m.revision => {}
                _ => {
                    out.insert(m.id.clone(), m);
                }
            }
        }
        Ok(Restored {
            drafts: out.into_values().collect(),
            truncated,
        })
    }
}

pub(crate) fn decode_exact<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Option<T> {
    match postcard::take_from_bytes::<T>(raw) {
        Ok((v, [])) => Some(v),
        _ => None,
    }
}

pub(crate) fn fuzz(bytes: &[u8]) {
    let _ = decode_exact::<Stored>(bytes);
}
