//! What the node does when an account's lease changes hands (GROUP.md, "Leases, handover and
//! credentials"), once leases are shared across nodes:
//!
//! - **Taking a lease.** Before the engine claims the log with the new token, the node asks its
//!   peers for newer heads, then opens the newest offer it holds for the account (the previous
//!   holder's record, credentials, cursors and queue) when it is newer than its own state of the
//!   account, and imports it. Without an offer and without state of its own it cannot continue,
//!   and the lease is given back. The claim then re-attests the head with this node's key and
//!   higher token, so the journal continues from the previous holder's last head. Without an
//!   offer newer than its own state it continues with its own record and credentials, and with
//!   neither it gives the lease back.
//! - **Giving a lease up.** At a clean point (the account's worker stopped), the node exports
//!   its state of the account and offers it to every node that may lead it, then releases.
//!
//! - **Taking over from a silent server.** Under a fallback arbiter entered because the server
//!   went silent (not on its leaving notice), the first time this node takes an account whose
//!   journal a server wrote last, every queued command that cannot be repeated is presumed
//!   started (Skein's `presume_started`): the server may still have been running the same queue
//!   when it was cut off, so those commands are reported uncertain instead of run twice. The
//!   takeover point (the fallback grant's fence and the time) is kept in the account's control
//!   state and moves with its offers: until the account goes back through the server, a remote
//!   unrepeatable command issued before that point and without a `cmdkey` record here is
//!   answered uncertain (question 81, [`rowboat_sync::Host::silent_takeover`]).
//!
//! - **Taking over by hand.** In a group of devices only, a device that vanished without going to
//!   sleep properly keeps its accounts until another device takes them over by hand
//!   ([`crate::leases::take_over_from`], question 47). The first take of each such account then
//!   presumes its imported queue started and keeps the takeover point, exactly as a takeover from
//!   a silent server does.
//!
//! With the local arbiter (a group of one device) neither runs: the node leads what it added.

use std::sync::Weak;

use async_trait::async_trait;
use baton_lease::Lease;
use rowboat_api::NodeEvent;
use skein_core::{AccountId, TenantId};
use skein_engine::{EngineError, LeaseHooks};
use tracing::{info, warn};

use crate::boot::Core;

pub(crate) struct NodeHooks {
    pub core: Weak<Core>,
}

async fn state_fence(core: &Core, account: &AccountId) -> Option<u64> {
    let (bytes, _) = core
        .local
        .control
        .get(&core.tenant, &format!("state/{account}"))
        .await
        .ok()??;
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()?
        .get("fence")?
        .as_u64()
}

/// Whether the account's journal was last written by a server node (the head this node is about
/// to continue).
async fn server_wrote_last(core: &Core, account: &AccountId) -> bool {
    let (Ok(m), Ok(head)) = (
        core.group.membership(),
        core.local.log.signed_head(&core.tenant, account).await,
    ) else {
        return false;
    };
    head.attestation
        .as_deref()
        .and_then(|a| rowboat_sync::attestation_signer(&head.head, a).ok())
        .is_some_and(|s| m.class_of(&s) == Some(baton_lease::NodeClass::Server))
}

/// Where this node keeps the point it took `account` over from a silent server.
fn takeover_path(account: &str) -> String {
    format!("{}/{account}", rowboat_sync::handover::TAKEOVER_RECORDS)
}

/// The point this node (or a holder before it) took an account over from a silent server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Takeover {
    pub v: u8,
    /// The fence of the fallback grant.
    pub fence: u64,
    /// When, in Unix milliseconds of the taker's clock.
    pub at_ms: i64,
}

/// The takeover point kept for `account`, if any.
pub(crate) async fn takeover(core: &Core, account: &str) -> Option<Takeover> {
    let (bytes, _) = core
        .local
        .control
        .get(&core.tenant, &takeover_path(account))
        .await
        .ok()??;
    serde_json::from_slice::<Takeover>(&bytes)
        .ok()
        .filter(|t| t.v == 1)
}

async fn mark_takeover(
    core: &Core,
    account: &AccountId,
    fence: u64,
) -> Result<(), skein_storage::StorageError> {
    let now = core.clock.now_ms();
    let at_ms = takeover(core, account.as_str())
        .await
        .map_or(now, |t| t.at_ms.max(now));
    let record = Takeover { v: 1, fence, at_ms };
    core.local
        .control
        .put(
            &core.tenant,
            &takeover_path(account.as_str()),
            bytes::Bytes::from(serde_json::to_vec(&record).expect("plain struct")),
            skein_storage::Expect::Any,
        )
        .await
        .map(|_| ())
}

async fn clear_takeover(core: &Core, account: &AccountId) {
    let _ = core
        .local
        .control
        .delete(
            &core.tenant,
            &takeover_path(account.as_str()),
            skein_storage::Expect::Any,
        )
        .await;
}

pub(crate) async fn can_lead_alone(core: &Core, account: &AccountId) -> bool {
    let record = core
        .local
        .control
        .get(&core.tenant, &format!("accounts/{account}"))
        .await
        .ok()
        .flatten()
        .is_some();
    let credentials = core
        .local
        .control
        .list(&core.tenant, &format!("credentials/{account}"), None, 1)
        .await
        .is_ok_and(|l| !l.is_empty());
    record && credentials
}

#[async_trait]
impl LeaseHooks for NodeHooks {
    async fn acquired(
        &self,
        tenant: &TenantId,
        account: &AccountId,
        lease: &Lease,
    ) -> Result<(), EngineError> {
        let Some(core) = self.core.upgrade() else {
            return Err(EngineError::NotOwner);
        };
        if tenant != &core.tenant || !core.arbiter.shared() {
            return Ok(());
        }
        let replication = core.replication().map_err(|_| EngineError::NotOwner)?;
        replication.round().await;
        let own = state_fence(&core, account).await;
        let offer = replication.staged(account).await;
        let newer = offer.as_ref().is_some_and(|o| {
            o.signed(&core.tenant)
                .is_ok_and(|h| own.is_none_or(|f| h.head.fence.0 > f))
        });
        if newer {
            let offer = offer.expect("checked above");
            let membership = core.group.membership().map_err(|_| EngineError::NotOwner)?;
            if let Err(e) = rowboat_sync::handover::import(
                &core.tenant,
                &core.local,
                &*core.keyring,
                &membership,
                &offer,
            )
            .await
            {
                warn!(%account, error = %e, "the account's state could not be taken over");
                return Err(EngineError::NotOwner);
            }
            info!(%account, fence = lease.fence.0, "took the account over with its state");
            core.hub.send(NodeEvent::AccountsChanged);
        } else if crate::withdraw::needs_offer(&core, account).await {
            info!(%account, "waiting for the server's state of the account");
            return Err(EngineError::NotOwner);
        } else if !can_lead_alone(&core, account).await {
            return Err(EngineError::NotOwner);
        }
        let by_hand = core.arbiter.presume_by_hand(account.as_str());
        let silent = core.arbiter.fallback_reason() == Some(crate::fallback::Reason::Silence)
            && server_wrote_last(&core, account).await;
        if !core.arbiter.arbiter().fallback() {
            clear_takeover(&core, account).await;
        } else if (by_hand || silent)
            && let Err(e) = mark_takeover(&core, account, lease.fence.0).await
        {
            warn!(%account, error = %e, "the takeover point could not be kept");
            if by_hand {
                core.arbiter.presume_again(account.as_str());
            }
            return Err(EngineError::NotOwner);
        }
        if by_hand
            || (server_wrote_last(&core, account).await
                && core.arbiter.presume_once(account.as_str()))
        {
            match skein_engine::presume_started(&core.storage, &core.tenant, account).await {
                Ok(n) if n > 0 => {
                    warn!(%account, commands = n, by_hand, "taken over from a node that vanished: its queued commands are reported uncertain")
                }
                Ok(_) => {}
                Err(e) => {
                    warn!(%account, error = %e, "the queue could not be marked");
                    if by_hand {
                        core.arbiter.presume_again(account.as_str());
                    }
                    return Err(EngineError::NotOwner);
                }
            }
        }
        crate::push::pipeline::resume(&core, account.as_str());
        if let Ok(id) = rowboat_api::AccountId::new(account.as_str())
            && let Some(mut meta) = crate::api::meta_of(&core, &id).await
            && meta.owner.is_some()
        {
            meta.owner = None;
            if crate::api::put_meta(&core, &meta).await.is_ok() {
                core.hub.send(NodeEvent::AccountsChanged);
            }
        }
        Ok(())
    }

    async fn releasing(&self, tenant: &TenantId, account: &AccountId, lease: &Lease) {
        let Some(core) = self.core.upgrade() else {
            return;
        };
        if tenant != &core.tenant || !core.arbiter.shared() {
            return;
        }
        crate::push::pipeline::stop(&core, account.as_str()).await;
        offer(&core, account).await;
        info!(%account, fence = lease.fence.0, "handed the account over");
    }
}

/// Exports this node's state of `account` and offers it to the nodes that may lead it. Returns
/// how many took it.
pub(crate) async fn offer(core: &Core, account: &AccountId) -> usize {
    let (Ok(replication), Ok(membership)) = (core.replication(), core.group.membership()) else {
        return 0;
    };
    match rowboat_sync::handover::export(
        &core.tenant,
        &core.local,
        &*core.keyring,
        &membership,
        account,
        core.next_offer_seq(),
    )
    .await
    {
        Ok(offer) => {
            let took = replication.hand_over(&offer).await;
            if took > 0 {
                let mut e = core.eligibility.lock().unwrap_or_else(|e| e.into_inner());
                e.handed.insert(account.to_string());
                e.sole.remove(account.as_str());
            }
            took
        }
        Err(e) => {
            warn!(%account, error = %e, "the account's state could not be offered");
            0
        }
    }
}
