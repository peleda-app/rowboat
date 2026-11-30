use super::*;

use crate::drafts::{
    DRAFT_BYTES, DRAFT_LOCAL, DRAFT_TTL_MS, DRAFTS, DRAFTS_PROTOCOL, DraftEntry, DraftsMsg, FORMAT,
    LocalDraft, MAX_ENTRIES, MAX_INDEX_FRAME, MIRRORED_TOMBSTONE_MS, Summary, TOMBSTONE_TTL_MS,
    decode_msg,
};

pub(super) enum Apply {
    Applied,
    Refused(&'static str),
    Later,
}

fn index_path(account: &AccountId, id: &str) -> String {
    format!("{DRAFTS}/{account}/{id}")
}

fn bytes_path(account: &AccountId, hash: &BlobHash) -> String {
    format!("{DRAFT_BYTES}/{account}/{}", hash.to_hex())
}

fn mirrored_path(account: &AccountId, id: &str) -> Option<String> {
    (!id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| format!("{DRAFTS_MIRRORED}/{account}/{id}"))
}

fn local_path(id: &str) -> String {
    format!("{DRAFT_LOCAL}/{id}")
}

const DRAFTS_MIRRORED: &str = "rowboat/drafts-mirrored";

impl Replication {
    /// Says whether this node's drafts are mirrored to a blind sync instance the group's log
    /// certifies (reachable or not). While they are, the owner keeps a tombstone past
    /// [`TOMBSTONE_TTL_MS`] until [`Replication::mark_mirrored`] says the instance holds it, at
    /// most [`MIRRORED_TOMBSTONE_MS`], so an older revision the instance still
    /// holds never brings the deleted draft back.
    pub fn set_mirroring(&self, on: bool) {
        self.mirroring
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Records that the blind sync instance holds the tombstone of the draft `id` of `account`
    /// at `revision` or above. Kept only on the owner and only for a tombstone its index holds at
    /// or below `revision`; only the highest revision is kept, and the record goes with the
    /// tombstone. [`SyncError::Malformed`] for an id that is not a draft id.
    pub async fn mark_mirrored(
        &self,
        account: &AccountId,
        id: &str,
        revision: u64,
    ) -> Result<(), SyncError> {
        let path = mirrored_path(account, id).ok_or(SyncError::Malformed)?;
        if !self.host.leads(account)
            || !self
                .read_json::<DraftEntry>(&index_path(account, id))
                .await
                .is_some_and(|e| e.deleted && e.revision <= revision)
        {
            return Ok(());
        }
        if self
            .read_json::<u64>(&path)
            .await
            .is_some_and(|held| held >= revision)
        {
            return Ok(());
        }
        self.write_json(&path, &revision).await
    }

    async fn read_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Option<T> {
        let (bytes, _) = self.local.control.get(&self.tenant, path).await.ok()??;
        serde_json::from_slice(&bytes).ok()
    }

    async fn write_json<T: serde::Serialize>(
        &self,
        path: &str,
        value: &T,
    ) -> Result<(), SyncError> {
        self.local
            .control
            .put(
                &self.tenant,
                path,
                Bytes::from(serde_json::to_vec(value).map_err(|_| SyncError::Malformed)?),
                Expect::Any,
            )
            .await
            .map(|_| ())
            .map_err(storage)
    }

    async fn listed(&self, prefix: &str, max: usize) -> Result<Vec<String>, SyncError> {
        let dir = format!("{prefix}/");
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let page = self
                .local
                .control
                .list(&self.tenant, prefix, after.as_deref(), 1000)
                .await
                .map_err(storage)?;
            let full = page.len() == 1000;
            after = page.last().cloned();
            out.extend(page.into_iter().filter(|p| p.starts_with(&dir)));
            if !full || out.len() >= max {
                out.truncate(max);
                return Ok(out);
            }
        }
    }

    /// The index of `account` this node holds: the owner's own on the owner, a copy elsewhere.
    /// At most [`MAX_ENTRIES`], tombstones included; entries that do not keep their form are
    /// skipped.
    pub async fn draft_entries(&self, account: &AccountId) -> Result<Vec<DraftEntry>, SyncError> {
        let mut out = Vec::new();
        for path in self
            .listed(&format!("{DRAFTS}/{account}"), MAX_ENTRIES)
            .await?
        {
            if let Some(e) = self.read_json::<DraftEntry>(&path).await
                && e.well_formed()
                && path.ends_with(&format!("/{}", e.id))
            {
                out.push(e);
            }
        }
        Ok(out)
    }

    /// This node's saves not yet in the owner's index, at most [`rowboat_api::MAX_DRAFTS`] times
    /// four.
    pub async fn local_drafts(&self) -> Result<Vec<LocalDraft>, SyncError> {
        let mut out = Vec::new();
        for path in self.listed(DRAFT_LOCAL, MAX_ENTRIES).await? {
            if let Some(l) = self.read_json::<LocalDraft>(&path).await
                && l.v == FORMAT
                && l.entry.well_formed()
                && AccountId::new(l.account.clone()).is_ok()
            {
                out.push(l);
            }
        }
        Ok(out)
    }

    /// Keeps a sealed body of `account` here, by its hash.
    pub async fn store_body(
        &self,
        account: &AccountId,
        body: Bytes,
    ) -> Result<BlobHash, SyncError> {
        if body.len() > crate::drafts::MAX_BODY {
            return Err(SyncError::Busy);
        }
        let hash = BlobHash::of(&body);
        self.local
            .control
            .put(&self.tenant, &bytes_path(account, &hash), body, Expect::Any)
            .await
            .map_err(storage)?;
        Ok(hash)
    }

    async fn local_body(&self, account: &AccountId, hash: &BlobHash) -> Option<Bytes> {
        let (bytes, _) = self
            .local
            .control
            .get(&self.tenant, &bytes_path(account, hash))
            .await
            .ok()??;
        hash.matches(&bytes).then_some(bytes)
    }

    async fn fetch_body(
        &self,
        account: &AccountId,
        entry: &DraftEntry,
        first: Option<PublicKey>,
    ) -> Result<Bytes, SyncError> {
        let hash = entry.body_hash().ok_or(SyncError::Malformed)?;
        if let Some(b) = self.local_body(account, &hash).await {
            return Ok(b);
        }
        let fetcher = self.peers.fetcher().ok_or(SyncError::Unreachable)?;
        let resource = account_resource(account.as_str()).ok_or(SyncError::NotAuthorized)?;
        let mut peers: Vec<PublicKey> = first.into_iter().collect();
        for p in self.peers.readers(account) {
            if !peers.contains(&p) {
                peers.push(p);
            }
        }
        let (bytes, _) = fetcher
            .fetch(&resource, &ContentId(*hash.as_bytes()), &peers)
            .await
            .map_err(|_| SyncError::Unreachable)?;
        if bytes.len() as u64 != entry.size || !hash.matches(&bytes) {
            return Err(SyncError::Unverified);
        }
        self.store_body(account, bytes.clone()).await?;
        Ok(bytes)
    }

    /// The sealed body of `entry` of `account`: from this node, else fetched by hash from the
    /// account's readers and kept.
    pub async fn draft_body(
        &self,
        account: &AccountId,
        entry: &DraftEntry,
    ) -> Result<Bytes, SyncError> {
        self.fetch_body(account, entry, self.peers.owner(account))
            .await
    }

    async fn referenced(&self, account: &AccountId, hash: &[u8; 32]) -> bool {
        let indexed = self
            .draft_entries(account)
            .await
            .map(|l| l.iter().any(|e| e.body.as_ref() == Some(hash)))
            .unwrap_or(true);
        let local = self
            .local_drafts()
            .await
            .map(|l| {
                l.iter()
                    .any(|d| d.account == account.as_str() && d.entry.body.as_ref() == Some(hash))
            })
            .unwrap_or(true);
        indexed || local
    }

    async fn forget_body(&self, account: &AccountId, hash: Option<[u8; 32]>) {
        let Some(hash) = hash else { return };
        if !self.referenced(account, &hash).await {
            let _ = self
                .local
                .control
                .delete(
                    &self.tenant,
                    &bytes_path(account, &BlobHash::from_bytes(hash)),
                    Expect::Any,
                )
                .await;
        }
    }

    /// Keeps `entry` of `account` here as the newest index entry when it is newer than the one
    /// held, and drops this node's own saves it covers.
    async fn put_entry(&self, account: &AccountId, entry: &DraftEntry) -> Result<bool, SyncError> {
        let path = index_path(account, &entry.id);
        let old = self.read_json::<DraftEntry>(&path).await;
        if old.as_ref().is_some_and(|o| o.revision >= entry.revision) {
            return Ok(false);
        }
        self.write_json(&path, entry).await?;
        if let Some(local) = self.read_json::<LocalDraft>(&local_path(&entry.id)).await
            && local.entry.revision <= entry.revision
            && local.account == account.as_str()
        {
            let _ = self
                .local
                .control
                .delete(&self.tenant, &local_path(&entry.id), Expect::Any)
                .await;
            if local.entry.body != entry.body {
                self.forget_body(account, local.entry.body).await;
            }
        }
        if let Some(o) = old
            && o.body != entry.body
        {
            self.forget_body(account, o.body).await;
        }
        Ok(true)
    }

    /// What the owner of `account` does with a save: `issuer` is the node that sent it, `None`
    /// for this node's own.
    pub(super) async fn apply_draft(
        &self,
        account: &AccountId,
        entry: DraftEntry,
        issuer: Option<PublicKey>,
    ) -> Apply {
        if !entry.well_formed() {
            return Apply::Refused("invalid");
        }
        let mut entry = entry;
        entry.updated_at = (self.now)().0;
        let mut draft = None;
        if !entry.deleted {
            let bytes = match self.fetch_body(account, &entry, issuer).await {
                Ok(b) => b,
                Err(SyncError::Unverified) => return Apply::Refused("invalid"),
                Err(_) => return Apply::Later,
            };
            let opened = match crate::drafts::open(&self.membership, account, &entry, &bytes) {
                Ok(d) => d,
                Err(SyncError::NotAuthorized) => return Apply::Refused("sealed"),
                Err(_) => {
                    self.forget_body(account, entry.body).await;
                    return Apply::Refused("invalid");
                }
            };
            let summary = crate::drafts::open_summary(&self.membership, account, &entry);
            if summary.ok() != Some(Summary::of(&opened)) {
                self.forget_body(account, entry.body).await;
                return Apply::Refused("invalid");
            }
            draft = Some(opened);
        }
        let _guard = self.drafting.lock().await;
        let Ok(entries) = self.draft_entries(account).await else {
            return Apply::Later;
        };
        let existing = entries.iter().find(|e| e.id == entry.id);
        if existing.is_some_and(|e| e.revision >= entry.revision) {
            return Apply::Refused("stale");
        }
        if !entry.deleted
            && let Some(e) = existing
        {
            if e.deleted {
                return Apply::Refused("deleted");
            }
            let restore = entry.sending.is_none() && entry.body == e.body;
            if e.sending.is_some() && e.sending != entry.sending && !restore {
                return Apply::Refused("sending");
            }
        }
        if draft.is_some()
            && entry.sending.is_none()
            && existing.is_none()
            && entries
                .iter()
                .filter(|e| !e.deleted && e.sending.is_none())
                .count()
                >= rowboat_api::MAX_DRAFTS
        {
            self.forget_body(account, entry.body).await;
            return Apply::Refused("quota");
        }
        if self.put_entry(account, &entry).await.is_err() {
            return Apply::Later;
        }
        let mut tombstones: Vec<&DraftEntry> = entries
            .iter()
            .filter(|e| e.deleted && e.id != entry.id)
            .collect();
        if entries.len() + 1 > MAX_ENTRIES {
            tombstones.sort_by_key(|e| e.revision);
            for t in tombstones.iter().take(entries.len() + 1 - MAX_ENTRIES) {
                let _ = self
                    .local
                    .control
                    .delete(&self.tenant, &index_path(account, &t.id), Expect::Any)
                    .await;
                if let Some(p) = mirrored_path(account, &t.id) {
                    let _ = self
                        .local
                        .control
                        .delete(&self.tenant, &p, Expect::Any)
                        .await;
                }
            }
        }
        info!(%account, "a draft was saved");
        Apply::Applied
    }

    /// Saves `entry` of `account` (its sealed `body` kept here first): on the owner at once,
    /// elsewhere kept here and carried to the owner as a `mail-draft` command, again after the
    /// command expired, until the owner's index carries the revision. Fails with
    /// [`SyncError::Busy`] when the owner's account holds [`rowboat_api::MAX_DRAFTS`] drafts,
    /// [`SyncError::Malformed`] for an entry the owner refuses, [`SyncError::NotAuthorized`] when
    /// this node may not issue drafts of the account.
    pub async fn save_draft(
        self: &Arc<Self>,
        account: &AccountId,
        entry: DraftEntry,
        body: Option<Bytes>,
    ) -> Result<(), SyncError> {
        if !entry.well_formed() {
            return Err(SyncError::Malformed);
        }
        if let Some(b) = body {
            self.store_body(account, b).await?;
        }
        if self.host.leads(account) {
            return match self.apply_draft(account, entry, None).await {
                Apply::Applied | Apply::Refused("stale") => Ok(()),
                Apply::Refused("quota") => Err(SyncError::Busy),
                Apply::Refused("sending" | "deleted") => Err(SyncError::Conflict),
                Apply::Refused("sealed") => Err(SyncError::NotAuthorized),
                Apply::Refused(_) => Err(SyncError::Malformed),
                Apply::Later => Err(SyncError::Storage),
            };
        }
        let path = local_path(&entry.id);
        let old = self.read_json::<LocalDraft>(&path).await;
        let local = LocalDraft {
            v: FORMAT,
            account: account.to_string(),
            entry,
            queue: None,
            delivered: false,
        };
        self.write_json(&path, &local).await?;
        if let Some(o) = old
            && o.entry.body != local.entry.body
        {
            self.forget_body(account, o.entry.body).await;
        }
        match self.issue_draft(local).await {
            Err(SyncError::NotAuthorized) => {
                let _ = self
                    .local
                    .control
                    .delete(&self.tenant, &path, Expect::Any)
                    .await;
                Err(SyncError::NotAuthorized)
            }
            _ => Ok(()),
        }
    }

    /// Merges a draft revision restored from the blind sync instance into the index of
    /// `account`, which this node leads: `entry` with its sealed `body` (none for a tombstone),
    /// saved by the node `by`, whose signature the caller checked. `by` must count in the group
    /// log and hold the `mail-draft` command capability on the account, as for a save sent as a
    /// command ([`SyncError::NotAuthorized`] otherwise). Then the owner's rules decide as for a
    /// save from another node: a revision at or below the index's is stale, a draft the index
    /// deleted stays deleted (the tombstone wins), a body that does not open under the account's
    /// key or does not match its entry is refused, and a tombstone of a draft the index does not
    /// hold is skipped. Returns whether the index changed. [`SyncError::NotHere`] on a node that
    /// does not lead the account.
    pub async fn merge_mirrored(
        &self,
        account: &AccountId,
        entry: DraftEntry,
        body: Option<Bytes>,
        by: &PublicKey,
    ) -> Result<bool, SyncError> {
        if !self.host.leads(account) {
            return Err(SyncError::NotHere);
        }
        if !entry.well_formed() {
            return Err(SyncError::Malformed);
        }
        let resource = account_resource(account.as_str()).ok_or(SyncError::Malformed)?;
        let class = Capability::Command(rowboat_api::CommandClass::Draft.as_str().to_owned());
        let now = (self.now)();
        let allowed = self.membership.with_log(|l| {
            let state = l.state();
            state.may(by, &resource, &class, state.last_at().max(now))
        });
        if !allowed {
            return Err(SyncError::NotAuthorized);
        }
        let held = self
            .draft_entries(account)
            .await?
            .into_iter()
            .find(|e| e.id == entry.id);
        if held.as_ref().is_some_and(|h| h.revision >= entry.revision) {
            return Ok(false);
        }
        if entry.deleted && held.as_ref().is_none_or(|h| h.deleted) {
            return Ok(false);
        }
        if !entry.deleted {
            let (Some(body), Some(hash)) = (body, entry.body_hash()) else {
                return Err(SyncError::Malformed);
            };
            if body.len() as u64 != entry.size || !hash.matches(&body) {
                return Err(SyncError::Unverified);
            }
            self.store_body(account, body).await?;
        }
        let body = entry.body;
        match self.apply_draft(account, entry, None).await {
            Apply::Applied => Ok(true),
            Apply::Refused(_) => {
                self.forget_body(account, body).await;
                Ok(false)
            }
            Apply::Later => Err(SyncError::Storage),
        }
    }

    async fn issue_draft(self: &Arc<Self>, mut local: LocalDraft) -> Result<(), SyncError> {
        let account = AccountId::new(local.account.clone()).map_err(|_| SyncError::Malformed)?;
        let key = crate::commands::draft_key(&local.entry.id, local.entry.revision)
            .ok_or(SyncError::Malformed)?;
        let resource = account_resource(account.as_str()).ok_or(SyncError::NotAuthorized)?;
        let me = self.membership.node().to_bytes();
        let queue = derive_queue_id(&me, resource.as_str(), &key).ok_or(SyncError::Malformed)?;
        let request = RemoteRequest::DraftSave {
            entry: Box::new(local.entry.clone()),
        };
        let command = self.issue(&account, &request, &key, DRAFT_TTL_MS)?;
        local.queue = Some(queue.to_string());
        self.write_json(&local_path(&local.entry.id), &local)
            .await?;
        self.enqueue(OutboxEntry {
            v: crate::commands::OUTBOX_V,
            account: account.to_string(),
            queue: queue.to_string(),
            command,
            blob: None,
            expires_at: (self.now)().0 + DRAFT_TTL_MS,
            send: false,
        })
        .await
    }

    /// Carries again every save of this node whose command left the outbox without the owner
    /// taking it (it expired, or issuing failed). Returns how many were issued.
    pub async fn resend_drafts(self: &Arc<Self>) -> usize {
        let Ok(locals) = self.local_drafts().await else {
            return 0;
        };
        let waiting: BTreeSet<String> = self
            .outbox
            .lock()
            .expect("outbox lock")
            .keys()
            .cloned()
            .collect();
        let mut sent = 0;
        for local in locals {
            let Ok(account) = AccountId::new(local.account.clone()) else {
                continue;
            };
            if local.delivered || local.queue.as_ref().is_some_and(|q| waiting.contains(q)) {
                continue;
            }
            if self.host.leads(&account) {
                let entry = local.entry.clone();
                if !matches!(self.apply_draft(&account, entry, None).await, Apply::Later) {
                    let _ = self
                        .local
                        .control
                        .delete(&self.tenant, &local_path(&local.entry.id), Expect::Any)
                        .await;
                }
                continue;
            }
            if self.issue_draft(local).await.is_ok() {
                sent += 1;
            }
        }
        sent
    }

    /// What became of a command that left the outbox, when it carried a draft save: `true` when
    /// it did. Delivered saves wait for the index; expired ones are carried again; refused ones
    /// are dropped.
    pub(super) async fn draft_settled(&self, queue: &str, outcome: Option<&Settled>) -> bool {
        let Ok(locals) = self.local_drafts().await else {
            return false;
        };
        let Some(mut local) = locals
            .into_iter()
            .find(|l| l.queue.as_deref() == Some(queue))
        else {
            return false;
        };
        let path = local_path(&local.entry.id);
        match outcome {
            None => {
                local.delivered = true;
                let _ = self.write_json(&path, &local).await;
            }
            Some(Settled::Failed { reason }) if reason == "expired" => {
                local.queue = None;
                let _ = self.write_json(&path, &local).await;
            }
            Some(_) => {
                warn!(account = %local.account, "the owner refused a draft save");
                let _ = self
                    .local
                    .control
                    .delete(&self.tenant, &path, Expect::Any)
                    .await;
                if let Ok(account) = AccountId::new(local.account.clone()) {
                    self.forget_body(&account, local.entry.body).await;
                }
            }
        }
        true
    }

    pub(super) async fn serve_drafts(
        self: Arc<Self>,
        peer: PublicKey,
        mut stream: Box<dyn Duplex>,
    ) {
        let limit = self.config.limit;
        let Ok(bytes) = rowboat_group::wire::read_frame(&mut *stream, MAX_INDEX_FRAME, limit).await
        else {
            return;
        };
        let Ok(DraftsMsg::Ask { accounts, .. }) = decode_msg(&bytes) else {
            return;
        };
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for a in accounts {
            let Ok(account) = AccountId::new(a) else {
                continue;
            };
            if !seen.insert(account.clone())
                || !self.host.leads(&account)
                || !self.may_read(&peer, &account)
            {
                continue;
            }
            if let Ok(entries) = self.draft_entries(&account).await {
                out.push((account.to_string(), entries));
            }
        }
        let reply = rowboat_group::wire::encode(&DraftsMsg::Index { accounts: out });
        if reply.len() <= MAX_INDEX_FRAME {
            let _ = rowboat_group::wire::write_frame(&mut *stream, &reply, limit).await;
        }
    }

    async fn ask_drafts(
        &self,
        link: &Arc<dyn Link>,
        owner: &PublicKey,
        accounts: &[AccountId],
    ) -> Result<Vec<(String, Vec<DraftEntry>)>, SyncError> {
        let limit = self.config.limit;
        let protocol = Protocol::new(DRAFTS_PROTOCOL).expect("constant");
        let mut s = tokio::time::timeout(limit, link.open(owner, &protocol))
            .await
            .map_err(|_| SyncError::TimedOut)?
            .map_err(|_| SyncError::Unreachable)?;
        let ask = DraftsMsg::Ask {
            v: FORMAT,
            accounts: accounts.iter().map(|a| a.to_string()).collect(),
        };
        rowboat_group::wire::write_frame(&mut *s, &rowboat_group::wire::encode(&ask), limit)
            .await
            .map_err(|_| SyncError::Unreachable)?;
        let bytes = rowboat_group::wire::read_frame(&mut *s, MAX_INDEX_FRAME, limit)
            .await
            .map_err(|_| SyncError::Unreachable)?;
        match decode_msg(&bytes)? {
            DraftsMsg::Index { accounts } => Ok(accounts),
            DraftsMsg::Ask { .. } => Err(SyncError::Malformed),
        }
    }

    /// Asks the owner of every followed account for its drafts index and makes this node's copy
    /// agree: newer entries are taken (their bodies fetched), entries the owner no longer holds
    /// are dropped, and this node's saves the index covers go. Returns how many entries changed.
    pub async fn pull_drafts(&self) -> usize {
        let Some(link) = self.link() else {
            return 0;
        };
        let mut by_owner: BTreeMap<[u8; 32], (PublicKey, Vec<AccountId>)> = BTreeMap::new();
        for account in self.followed() {
            if let Some(owner) = self.peers.owner(&account) {
                by_owner
                    .entry(owner.to_bytes())
                    .or_insert_with(|| (owner, Vec::new()))
                    .1
                    .push(account);
            }
        }
        let mut changed = 0;
        for (_, (owner, accounts)) in by_owner {
            for chunk in accounts.chunks(crate::heads::MAX_ACCOUNTS) {
                let Ok(answer) = self.ask_drafts(&link, &owner, chunk).await else {
                    continue;
                };
                for (name, entries) in answer {
                    let Ok(account) = AccountId::new(name) else {
                        continue;
                    };
                    if !chunk.contains(&account) || self.host.leads(&account) {
                        continue;
                    }
                    changed += self.take_index(&account, &owner, entries).await;
                }
            }
        }
        changed
    }

    /// [`Replication::pull_drafts`] on its own task, so an owner out of reach never holds up the
    /// caller; does nothing while an earlier pull still runs.
    pub fn pull_drafts_in_background(self: &Arc<Self>) {
        use std::sync::atomic::Ordering;
        if self.pulling.swap(true, Ordering::SeqCst) {
            return;
        }
        let me = Arc::downgrade(self);
        let flag = self.pulling.clone();
        tokio::spawn(async move {
            if let Some(me) = me.upgrade() {
                me.pull_drafts().await;
            }
            flag.store(false, Ordering::SeqCst);
        });
    }

    async fn take_index(
        &self,
        account: &AccountId,
        owner: &PublicKey,
        entries: Vec<DraftEntry>,
    ) -> usize {
        let _guard = self.drafting.lock().await;
        let Ok(held) = self.draft_entries(account).await else {
            return 0;
        };
        let mut changed = 0;
        let mut kept = BTreeSet::new();
        for entry in entries {
            if !entry.well_formed() || !kept.insert(entry.id.clone()) {
                continue;
            }
            if held
                .iter()
                .any(|h| h.id == entry.id && h.revision >= entry.revision)
            {
                if let Some(local) = self.read_json::<LocalDraft>(&local_path(&entry.id)).await
                    && local.entry.revision <= entry.revision
                {
                    let _ = self.put_entry(account, &entry).await;
                    let _ = self
                        .local
                        .control
                        .delete(&self.tenant, &local_path(&entry.id), Expect::Any)
                        .await;
                }
                continue;
            }
            if !entry.deleted
                && self
                    .fetch_body(account, &entry, Some(*owner))
                    .await
                    .is_err()
            {
                kept.remove(&entry.id);
                continue;
            }
            if self.put_entry(account, &entry).await.unwrap_or(false) {
                changed += 1;
            }
        }
        for h in held {
            if !kept.contains(&h.id) {
                let _ = self
                    .local
                    .control
                    .delete(&self.tenant, &index_path(account, &h.id), Expect::Any)
                    .await;
                self.forget_body(account, h.body).await;
                changed += 1;
            }
        }
        changed
    }

    /// Deletes the tombstones of the accounts this node leads that are older than
    /// [`TOMBSTONE_TTL_MS`]; while drafts are mirrored, only once the instance holds the
    /// tombstone's revision or a newer one, or after [`MIRRORED_TOMBSTONE_MS`]. Returns how many
    /// went.
    pub(super) async fn prune_drafts(&self) -> usize {
        let now = (self.now)().0;
        let mirroring = self.mirroring.load(std::sync::atomic::Ordering::SeqCst);
        let mut removed = 0;
        for account in self.peers.readable() {
            if !self.host.leads(&account) {
                continue;
            }
            let Ok(entries) = self.draft_entries(&account).await else {
                continue;
            };
            for e in entries {
                let age = now.saturating_sub(e.updated_at);
                if !e.deleted || age <= TOMBSTONE_TTL_MS {
                    continue;
                }
                let record = mirrored_path(&account, &e.id);
                if mirroring && age <= MIRRORED_TOMBSTONE_MS {
                    let held = match &record {
                        Some(p) => self.read_json::<u64>(p).await,
                        None => None,
                    };
                    if held.is_none_or(|h| h < e.revision) {
                        continue;
                    }
                }
                if self
                    .local
                    .control
                    .delete(&self.tenant, &index_path(&account, &e.id), Expect::Any)
                    .await
                    .is_ok()
                {
                    removed += 1;
                    if let Some(p) = record {
                        let _ = self
                            .local
                            .control
                            .delete(&self.tenant, &p, Expect::Any)
                            .await;
                    }
                }
            }
        }
        removed
    }
}
