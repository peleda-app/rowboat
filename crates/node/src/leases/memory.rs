//! What a device of a group without a server keeps across restarts (question 47): the devices
//! that released their accounts with a verified going-to-sleep notice, the device each released
//! account goes back to, and the accounts this device let go before it slept, so it never
//! continues them from its own stale head before it learned what happened meanwhile.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use baton_core::NodeId;
use baton_identity::PublicKey;
use skein_storage::{Expect, Storage};
use tracing::info;

use super::NodeLeases;

const RELEASED_RECORD: &str = "rowboat/devices/released";
const HOMES_RECORD: &str = "rowboat/devices/homes";
const SLEPT_RECORD: &str = "rowboat/devices/slept";
const MAX_RECORD: usize = 256 * 1024;

fn key(node: &str) -> Option<PublicKey> {
    PublicKey::from_node_id(&NodeId::new(node).ok()?).ok()
}

async fn read<T: serde::de::DeserializeOwned>(
    storage: &Storage,
    tenant: &skein_core::TenantId,
    path: &str,
) -> Option<T> {
    let (bytes, _) = storage.control.get(tenant, path).await.ok()??;
    if bytes.len() > MAX_RECORD {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

async fn write<T: serde::Serialize>(
    storage: &Storage,
    tenant: &skein_core::TenantId,
    path: &str,
    value: &T,
) {
    if let Ok(bytes) = serde_json::to_vec(value) {
        let _ = storage
            .control
            .put(tenant, path, bytes::Bytes::from(bytes), Expect::Any)
            .await;
    }
}

/// Keeps the set of released devices.
pub(super) async fn save_released(
    storage: &Storage,
    tenant: &skein_core::TenantId,
    released: &Mutex<BTreeSet<PublicKey>>,
) {
    let list: Vec<String> = released
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|k| k.node_id().to_string())
        .collect();
    write(storage, tenant, RELEASED_RECORD, &list).await;
}

/// An account this device let go before sleeping: the fence of its own last head, and the
/// devices that answered with nothing newer since this device woke (answers before that say
/// nothing: the other device may take the account after answering).
#[derive(Debug, Clone, Default)]
pub(super) struct Slept {
    fence: u64,
    answered: BTreeSet<PublicKey>,
    awake: bool,
}

impl NodeLeases {
    fn lock_slept(&self) -> std::sync::MutexGuard<'_, HashMap<String, Slept>> {
        self.slept.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Loads what an earlier run kept, once per run.
    pub(crate) async fn restore(&self) {
        if self.restored.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(list) = read::<Vec<String>>(&self.storage, &self.tenant, RELEASED_RECORD).await
        {
            Self::lock(&self.released).extend(list.iter().filter_map(|n| key(n)));
        }
        if let Some(homes) =
            read::<BTreeMap<String, (String, u64)>>(&self.storage, &self.tenant, HOMES_RECORD).await
        {
            let mut held = Self::lock(&self.homes);
            for (account, (node, fence)) in homes {
                if let Some(k) = key(&node) {
                    held.entry(account).or_insert((k, fence));
                }
            }
        }
        if let Some(slept) =
            read::<BTreeMap<String, u64>>(&self.storage, &self.tenant, SLEPT_RECORD).await
        {
            let mut held = self.lock_slept();
            for (account, fence) in slept {
                held.entry(account).or_insert(Slept {
                    fence,
                    answered: BTreeSet::new(),
                    awake: true,
                });
            }
        }
    }

    /// Keeps the homes when they changed since the last call.
    pub(crate) async fn save_homes(&self) {
        if !self.homes_dirty.swap(false, Ordering::SeqCst) {
            return;
        }
        let homes: BTreeMap<String, (String, u64)> = Self::lock(&self.homes)
            .iter()
            .map(|(a, (k, f))| (a.clone(), (k.node_id().to_string(), *f)))
            .collect();
        write(&self.storage, &self.tenant, HOMES_RECORD, &homes).await;
    }

    async fn save_slept(&self) {
        let slept: BTreeMap<String, u64> = self
            .lock_slept()
            .iter()
            .map(|(a, s)| (a.clone(), s.fence))
            .collect();
        write(&self.storage, &self.tenant, SLEPT_RECORD, &slept).await;
    }

    /// This device let `account` go at `fence` before sleeping, and another device may have led
    /// it since.
    pub(crate) async fn mark_slept(&self, account: &str, fence: u64) {
        self.lock_slept().insert(
            account.to_owned(),
            Slept {
                fence,
                answered: BTreeSet::new(),
                awake: false,
            },
        );
        self.save_slept().await;
    }

    /// This device woke: answers from now on count.
    pub(crate) fn woke(&self) {
        for s in self.lock_slept().values_mut() {
            s.answered.clear();
            s.awake = true;
        }
    }

    /// The fence this device let `account` go at, while it does not know what happened since.
    pub(crate) fn slept(&self, account: &str) -> Option<u64> {
        self.lock_slept().get(account).map(|s| s.fence)
    }

    /// Forgets that this device let `account` go.
    pub(crate) async fn clear_slept(&self, account: &str) {
        if self.lock_slept().remove(account).is_some() {
            info!(%account, "knows again who led an account while this device slept");
            self.save_slept().await;
        }
    }

    /// `peer` answered with no head of `account` above the fence this device let it go at; once
    /// every device of `others` did, nobody led it meanwhile.
    pub(crate) async fn nothing_newer(&self, account: &str, peer: PublicKey, others: &[PublicKey]) {
        let all = {
            let mut slept = self.lock_slept();
            let Some(s) = slept.get_mut(account) else {
                return;
            };
            if !s.awake {
                return;
            }
            s.answered.insert(peer);
            others.iter().all(|o| s.answered.contains(o))
        };
        if all {
            self.clear_slept(account).await;
        }
    }
}
