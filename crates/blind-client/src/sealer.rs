use std::collections::BTreeMap;

use baton_seal::{Context, Key};
use zeroize::Zeroizing;

use crate::ClientError;

const FORMAT: u8 = 1;
const HEADER: usize = 9;
const NAMES: &str = "rowboat/blind/names/1";

/// The record key of `name` under `label`, keyed with `key`: a keyed BLAKE3 hash, so the
/// instance learns nothing from the key and two labels never share one.
pub fn record_key(key: &Key, label: &str, name: &[u8]) -> [u8; 32] {
    let k = key.derive(NAMES);
    let mut h = blake3::Hasher::new_keyed(k.expose());
    h.update(&(label.len() as u32).to_be_bytes());
    h.update(label.as_bytes());
    h.update(name);
    *h.finalize().as_bytes()
}

/// Seals what a node puts on a blind instance under a key of the group (an account resource's
/// data key) at its epoch, and opens it under any epoch it was given.
///
/// Format: `[1] ‖ epoch (u64 big-endian) ‖ baton-seal envelope`, bound to a purpose and an object
/// (the record key or box id), so a sealed value moved to another key, box or purpose does not
/// open. Record keys come from the current epoch's key ([`record_key`]).
#[derive(Clone)]
pub struct Sealer {
    epoch: u64,
    keys: BTreeMap<u64, Key>,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealer")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl Sealer {
    /// Seals under `key` at `epoch`.
    pub fn new(epoch: u64, key: Key) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(epoch, key);
        Self { epoch, keys }
    }

    /// Also opens what was sealed at an older `epoch` under `key`.
    pub fn with_older(mut self, epoch: u64, key: Key) -> Self {
        if epoch != self.epoch {
            self.keys.insert(epoch, key);
        }
        self
    }

    /// The epoch new values are sealed at.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn current(&self) -> &Key {
        self.keys
            .get(&self.epoch)
            .expect("the current epoch has its key")
    }

    /// The record key of `name` under `label` at the current epoch.
    pub fn key(&self, label: &str, name: &[u8]) -> [u8; 32] {
        record_key(self.current(), label, name)
    }

    /// The epochs this sealer opens, newest first.
    pub fn epochs(&self) -> Vec<u64> {
        self.keys.keys().rev().copied().collect()
    }

    /// The record key of `name` under `label` at `epoch`, if this sealer holds its key.
    pub fn key_at(&self, epoch: u64, label: &str, name: &[u8]) -> Option<[u8; 32]> {
        self.keys.get(&epoch).map(|k| record_key(k, label, name))
    }

    /// The same keys, sealing at `epoch` (one it holds), for the boxes and records of an older
    /// epoch; `None` when it holds no key of `epoch`.
    pub fn at(&self, epoch: u64) -> Option<Self> {
        self.keys.contains_key(&epoch).then(|| Self {
            epoch,
            keys: self.keys.clone(),
        })
    }

    /// A 32-byte secret derived from the current epoch's key for `purpose` (box key seeds).
    pub fn derive(&self, purpose: &str) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.current().derive(purpose).expose())
    }

    /// Seals `plaintext` for `purpose` bound to `object`.
    pub fn seal(&self, purpose: &str, object: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + plaintext.len() + baton_seal::OVERHEAD);
        out.push(FORMAT);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend(
            baton_seal::seal(self.current(), Context::new(purpose, object), plaintext)
                .expect("sealing with a valid key does not fail"),
        );
        out
    }

    /// Opens a sealed value for `purpose` and `object` under the key of its epoch. Anything else
    /// (another format, an epoch it has no key of, a changed byte, another purpose or object) is
    /// [`ClientError::Sealed`]. Never panics.
    pub fn open(
        &self,
        purpose: &str,
        object: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ClientError> {
        if sealed.len() < HEADER || sealed[0] != FORMAT {
            return Err(ClientError::Sealed);
        }
        let epoch = u64::from_be_bytes(sealed[1..HEADER].try_into().expect("eight bytes"));
        let key = self.keys.get(&epoch).ok_or(ClientError::Sealed)?;
        baton_seal::open(key, Context::new(purpose, object), &sealed[HEADER..])
            .map_err(|_| ClientError::Sealed)
    }

    /// The bytes [`Sealer::seal`] adds.
    pub const OVERHEAD: usize = HEADER + baton_seal::OVERHEAD;
}
