use super::*;

use crate::{Parking, Pending};

const PARKED: &str = "rowboat/parked";

/// Where a command of the outbox stands with the blind sync instance, at `{PARKED}/{queue}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct ParkState {
    /// When it was parked, or when an answer through the instance did not settle it.
    pub at: i64,
    /// Whether it waits in the instance's outbox now.
    pub parked: bool,
}

impl Replication {
    /// Lets this node park commands no owner answered for `after` (counted from when they were
    /// issued, or from an answer through the instance that did not settle them) with `parking`;
    /// `None` stops parking. Commands already parked stay where they are.
    pub fn set_parking(&self, parking: Option<(Arc<dyn Parking>, Duration)>) {
        *self.parking.write().expect("parking lock") = parking;
    }

    pub(super) fn parking_hook(&self) -> Option<(Arc<dyn Parking>, Duration)> {
        self.parking.read().expect("parking lock").clone()
    }

    pub(super) async fn load_parked(&self) -> Result<(), SyncError> {
        let paths = self
            .local
            .control
            .list(&self.tenant, PARKED, None, MAX_OUTBOX)
            .await
            .map_err(storage)?;
        for path in paths {
            let Some(queue) = path.rsplit('/').next() else {
                continue;
            };
            let waiting = self.outbox.lock().expect("outbox lock").contains_key(queue);
            let state = match self.local.control.get(&self.tenant, &path).await {
                Ok(Some((bytes, _))) => serde_json::from_slice::<ParkState>(&bytes).ok(),
                _ => None,
            };
            match (waiting, state) {
                (true, Some(state)) => {
                    self.parked
                        .lock()
                        .expect("parked lock")
                        .insert(queue.to_owned(), state);
                }
                _ => {
                    let _ = self
                        .local
                        .control
                        .delete(&self.tenant, &path, Expect::Any)
                        .await;
                }
            }
        }
        Ok(())
    }

    async fn put_parked(&self, queue: &str, state: ParkState) -> Result<(), SyncError> {
        self.local
            .control
            .put(
                &self.tenant,
                &format!("{PARKED}/{queue}"),
                Bytes::from(serde_json::to_vec(&state).map_err(|_| SyncError::Malformed)?),
                Expect::Any,
            )
            .await
            .map_err(storage)?;
        self.parked
            .lock()
            .expect("parked lock")
            .insert(queue.to_owned(), state);
        Ok(())
    }

    pub(super) async fn forget_parked(&self, queue: &str) {
        let had = self
            .parked
            .lock()
            .expect("parked lock")
            .remove(queue)
            .is_some();
        if had {
            let _ = self
                .local
                .control
                .delete(&self.tenant, &format!("{PARKED}/{queue}"), Expect::Any)
                .await;
        }
    }

    /// The commands waiting in this node's outbox, oldest first: the account, the queue id, when
    /// it was issued and expires, and since when it is parked. At most [`MAX_OUTBOX`].
    pub fn pending(&self) -> Vec<Pending> {
        let entries: Vec<OutboxEntry> = self
            .outbox
            .lock()
            .expect("outbox lock")
            .values()
            .cloned()
            .collect();
        let parked = self.parked.lock().expect("parked lock").clone();
        let mut out: Vec<Pending> = entries
            .into_iter()
            .filter_map(|e| {
                let account = AccountId::new(e.account.clone()).ok()?;
                let issued_at = baton_command::Command::decode(&e.command)
                    .ok()?
                    .issued_at()
                    .0;
                Some(Pending {
                    account,
                    parked_at: parked.get(&e.queue).filter(|p| p.parked).map(|p| p.at),
                    queue: e.queue,
                    issued_at,
                    expires_at: e.expires_at,
                })
            })
            .collect();
        out.sort_by(|a, b| (a.issued_at, &a.queue).cmp(&(b.issued_at, &b.queue)));
        out
    }

    /// Parks every command of the outbox that no owner answered for the configured wait and that
    /// is not parked yet: not draft saves (drafts reach the instance on their own), not commands
    /// for an account this node leads, not expired ones. A command whose blob is gone from this
    /// node is not parked. Returns how many were parked now.
    pub async fn park_due(&self) -> usize {
        let Some((parking, after)) = self.parking_hook() else {
            return 0;
        };
        let _guard = self.parking_now.lock().await;
        let wait = i64::try_from(after.as_millis()).unwrap_or(i64::MAX);
        let drafts: BTreeSet<String> = self
            .local_drafts()
            .await
            .map(|l| l.into_iter().filter_map(|d| d.queue).collect())
            .unwrap_or_default();
        let entries: Vec<OutboxEntry> = self
            .outbox
            .lock()
            .expect("outbox lock")
            .values()
            .cloned()
            .collect();
        let mut parked = 0;
        for entry in entries {
            let now = (self.now)().0;
            if now > entry.expires_at || drafts.contains(&entry.queue) {
                continue;
            }
            let state = self
                .parked
                .lock()
                .expect("parked lock")
                .get(&entry.queue)
                .copied();
            if state.is_some_and(|s| s.parked) {
                continue;
            }
            let Ok(command) = baton_command::Command::decode(&entry.command) else {
                continue;
            };
            let since = state.map_or(command.issued_at().0, |s| s.at);
            if now.saturating_sub(since) < wait {
                continue;
            }
            let Ok(account) = AccountId::new(entry.account.clone()) else {
                continue;
            };
            if self.host.leads(&account) {
                continue;
            }
            let blob = match entry.blob {
                Some(hash) => match self
                    .local
                    .blobs
                    .get(&self.tenant, &BlobHash::from_bytes(hash))
                    .await
                {
                    Ok(Some(b)) => Some(b),
                    _ => continue,
                },
                None => None,
            };
            if let Err(e) = parking
                .park(&account, &entry.queue, &entry.command, blob)
                .await
            {
                info!(%account, error = %e, "a command could not be parked yet");
                continue;
            }
            let waiting = self
                .outbox
                .lock()
                .expect("outbox lock")
                .contains_key(&entry.queue);
            if !waiting {
                continue;
            }
            let at = (self.now)().0;
            if self
                .put_parked(&entry.queue, ParkState { at, parked: true })
                .await
                .is_ok()
            {
                info!(%account, "a command no owner answered was parked");
                parked += 1;
            }
        }
        parked
    }

    /// The owner's answer to a parked command (`command`, the issuer's signed and sealed
    /// `baton-command`), run through this node's command path exactly like one delivered over
    /// the link: a signed result or a refusal, encoded for the issuer's
    /// [`Replication::settle_parked`]; `None` when this node does not lead the account, its log
    /// must catch up or its storage failed, and the command stays parked.
    pub async fn answer_parked(&self, command: &[u8]) -> Option<Vec<u8>> {
        if command.len() > MAX_FRAME {
            return None;
        }
        match self.handle(command).await {
            m @ (CmdMsg::Result { .. } | CmdMsg::Refused { .. }) => {
                Some(rowboat_group::wire::encode(&m))
            }
            _ => None,
        }
    }

    /// Settles the command this node issued with `queue` for `account` with `reply`, an answer
    /// that came back through the blind sync instance. Returns whether the answer was taken:
    /// always, since answers arrive more than once and one that does not decode, names another
    /// account or settles nothing stays useless. A result that does not verify leaves the
    /// command in the outbox and parks it again after the wait.
    pub async fn settle_parked(&self, account: &AccountId, queue: &str, reply: &[u8]) -> bool {
        let _guard = self.flushing.lock().await;
        let entry = self.outbox.lock().expect("outbox lock").get(queue).cloned();
        let Some(entry) = entry else {
            return true;
        };
        if entry.account != account.as_str() {
            return true;
        }
        let (Ok(msg), Ok(command)) = (
            decode_msg(reply),
            baton_command::Command::decode(&entry.command),
        ) else {
            return true;
        };
        if !matches!(msg, CmdMsg::Result { .. } | CmdMsg::Refused { .. }) {
            return true;
        }
        match self.settle(&command, Some(msg)) {
            Delivery::Keep => {
                let at = (self.now)().0;
                let _ = self
                    .put_parked(queue, ParkState { at, parked: false })
                    .await;
            }
            Delivery::Done => self.finish(&entry, None).await,
            Delivery::Settled(s) => self.finish(&entry, Some(s)).await,
        }
        true
    }
}
