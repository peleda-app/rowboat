use super::*;

use crate::snapshot::{MAX_SNAPSHOT, SNAPSHOT_VERSION, Snapshot, decode, encode};
use skein_storage::verify_segment;

impl Replication {
    /// A snapshot of the journal of `account`, which this node leads: its sequence number and
    /// the encoded signed head and segments ([`crate::snapshot`]). `None` while the journal is
    /// empty or its head is not attested; [`SyncError::NotHere`] on a node that does not lead the
    /// account; [`SyncError::Busy`] above [`MAX_SNAPSHOT`]; [`SyncError::Storage`] when a segment
    /// is missing or does not verify.
    pub async fn journal_snapshot(
        &self,
        account: &AccountId,
    ) -> Result<Option<(u64, Vec<u8>)>, SyncError> {
        if !self.host.leads(account) {
            return Err(SyncError::NotHere);
        }
        let signed = self
            .local
            .log
            .signed_head(&self.tenant, account)
            .await
            .map_err(storage)?;
        if signed.head.seq.0 == 0 || signed.attestation.is_none() {
            return Ok(None);
        }
        let mut segments = Vec::new();
        let mut total = 0usize;
        let mut want = signed.head.tip.clone();
        while let Some(r) = want {
            let bytes = self
                .local
                .log
                .segment(&self.tenant, account, &r)
                .await
                .map_err(storage)?
                .ok_or(SyncError::Storage)?;
            let segment = verify_segment(&self.tenant, account, &r, &bytes)
                .map_err(|_| SyncError::Storage)?;
            total = total.saturating_add(bytes.len() + 8);
            if total > MAX_SNAPSHOT - 4096 {
                return Err(SyncError::Busy);
            }
            segments.push(bytes.to_vec());
            want = segment.prev;
        }
        let snapshot = Snapshot {
            v: SNAPSHOT_VERSION,
            head: WireHead::new(&signed, None),
            segments,
        };
        Ok(Some((signed.head.seq.0, encode(&snapshot))))
    }

    /// Installs a snapshot of an account this node reads and does not lead: the head must verify
    /// ([`verify_remote`]) and be admitted like an announced one, every segment is checked
    /// against the hash its successor names before it is staged, and the head is installed only
    /// when it continues this node's replica, with its blobs left to come when they are read.
    /// A snapshot at or behind the replica is [`Caught::Stale`] or [`Caught::Current`]; one of an
    /// account this node may not read, or one that does not decode or verify, changes nothing
    /// and is an error.
    pub async fn install_snapshot(&self, bytes: &[u8]) -> Result<Caught, SyncError> {
        let snapshot = decode(bytes)?;
        let (signed, _) = snapshot.head.signed(&self.tenant)?;
        let account = signed.head.account.clone();
        if !self.peers.readable().contains(&account) {
            return Err(SyncError::NotAuthorized);
        }
        if self.host.leads(&account) {
            return Err(SyncError::NotHere);
        }
        if self.is_forked(&account) {
            return Err(SyncError::Fork);
        }
        verify_remote(&self.membership, &signed, (self.now)())?;
        let local = self
            .local
            .log
            .signed_head(&self.tenant, &account)
            .await
            .ok();
        if !self.admitted(&signed, local.as_ref()).await {
            return Err(SyncError::NotAuthorized);
        }
        let held: BTreeMap<[u8; 32], Bytes> = snapshot
            .segments
            .into_iter()
            .map(|b| (skein_storage::SegmentHash::of(&b).0, Bytes::from(b)))
            .collect();
        let _guard = self.catching.lock().await;
        let replica = Replica {
            tenant: &self.tenant,
            local: &self.local,
            through: &self.local,
            host: &*self.host,
            signal: &*self.signal,
            segments: Some(&held),
            prefetch: false,
        };
        let r = replica.catch_up(&signed, 0).await;
        if matches!(r, Ok(Caught::Forked)) {
            self.forked
                .lock()
                .expect("forked lock")
                .insert(account.clone());
        }
        if matches!(r, Ok(Caught::Installed { .. })) {
            info!(%account, "a replica caught up from a snapshot");
        }
        r
    }
}
