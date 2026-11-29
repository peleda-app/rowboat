//! The blind service's rules.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};

use baton_core::Timestamp;
use baton_group::{Entry, GroupLog, NodeCert};
use baton_identity::{Identity, PublicKey};
use baton_keys::KemPublic;
use baton_lease::NodeClass;
use baton_mailbox::BoxId;
use baton_ticket::{Installed, Subject, TicketError, Verifier, limit, service};

use crate::record::{self, Counters, GoneRecord, Limits, RecordValue, Slot, TenantRecord};
use crate::replay::ReplayCache;
use crate::store::{BlindStore, ReadTxn, StoreError, WriteTxn};
use crate::wire::{
    self, Body, Head, Info, Kind, Listed, Locator, Opened, ProofRequest, RecordOut, Reply, Scope,
    SlotMessage, Usage,
};
use crate::{BlindError, Clock, ConfigError, Random};

/// A tenant's limits: bytes, records, requests per hour.
pub type Quota = Limits;

type NewEntries = Vec<(u64, Vec<u8>)>;

/// Bytes charged per stored record besides its own.
pub const RECORD_OVERHEAD: u64 = 128;

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: u64 = 86_400_000;
const MAX_EVICT_PER_PUT: usize = 1024;

impl From<StoreError> for BlindError {
    fn from(_: StoreError) -> Self {
        BlindError::Unavailable
    }
}

/// The instance's own identity: its node key and the KEM key its certificates carry. The KEM
/// secret is never kept (blind nodes are never sealed to), and the node key signs only the
/// instance's halves of its certificates.
pub struct Instance {
    identity: Identity,
    kem: KemPublic,
}

impl Instance {
    /// The instance with node key `identity` and KEM key `kem`.
    pub fn new(identity: Identity, kem: KemPublic) -> Self {
        Self { identity, kem }
    }

    /// The node key.
    pub fn public(&self) -> PublicKey {
        self.identity.public()
    }

    /// The KEM key.
    pub fn kem(&self) -> &KemPublic {
        &self.kem
    }
}

/// Whether enrolling needs a ticket.
pub enum TicketPolicy {
    /// No tickets: every tenant gets the default quota (a self-hosted instance).
    Open,
    /// A ticket granting `service::SYNC`, checked by this verifier, on every enrollment and every
    /// request after (a revoked or expired ticket lapses the tenant).
    Required(Box<Verifier>),
}

/// The service's settings.
#[derive(Debug, Clone)]
pub struct BlindConfig {
    /// The operator's name for the instance; requests are signed under it.
    pub realm: String,
    /// The freshness window, milliseconds either way (default 5 minutes).
    pub freshness_ms: u32,
    /// The largest request (default 4 MiB plus overhead: a log at its caps fits in one
    /// enrollment).
    pub max_request: usize,
    /// The largest record (default 1 MiB).
    pub max_record: usize,
    /// The quota of a tenant without a ticket, and for limits a ticket does not name.
    pub default_quota: Quota,
    /// The most a ticket's limits may grant.
    pub max_quota: Quota,
    /// The share of a tenant's bytes the cache may use, percent (default 25).
    pub cache_percent: u8,
    /// The longest a draft lives (default 90 days).
    pub draft_ttl_ms: u64,
    /// The longest a snapshot lives (default 30 days).
    pub snapshot_ttl_ms: u64,
    /// The longest a cache record lives (default 7 days).
    pub cache_ttl_ms: u64,
    /// The most tenants (default 100,000).
    pub max_tenants: u64,
    /// The most tenants one ticket holder may have (default 4).
    pub max_tenants_per_holder: usize,
    /// The most log entries a tenant keeps (default 4,096).
    pub max_log_entries: u64,
    /// The most log bytes a tenant keeps (default 4 MiB).
    pub max_log_bytes: u64,
    /// How far ahead of the service's clock a log entry may be (default 5 minutes).
    pub log_skew_ms: i64,
    /// The most boxes a tenant reserves (default 16).
    pub max_boxes: u32,
    /// The most slots a tenant has open (default 4).
    pub max_slots_per_tenant: u32,
    /// The most slots open on the instance (default 65,536).
    pub max_slots: u64,
    /// The longest a slot lives (default 15 minutes).
    pub max_slot_ttl_ms: u64,
    /// How long a lapsed tenant is kept before it is deleted (default 30 days).
    pub grace_ms: u64,
    /// How long a tenant nobody uses is kept (default 180 days).
    pub idle_ms: u64,
    /// The most nonces remembered (default 262,144).
    pub replay_capacity: usize,
    /// The most nonces of one tenant or slot (default 60,000): enough for the highest request
    /// rate over the longest a nonce is kept (twice the freshness window).
    pub replay_per_scope: usize,
    /// The most verified logs kept in memory (default 1,024).
    pub log_cache: usize,
    /// The most keys one sweep step touches (default 1,024).
    pub sweep_batch: usize,
    /// The groups (genesis hashes) that may enroll; `None` admits any group (default).
    pub enroll_allow: Option<BTreeSet<[u8; 32]>>,
}

/// Bytes an enrollment may need beyond the log's own: a length prefix per entry, the ticket and
/// the envelope.
pub fn enroll_request_bound(max_log_entries: u64, max_log_bytes: u64) -> u64 {
    max_log_bytes
        .saturating_add(max_log_entries.saturating_mul(4))
        .saturating_add(2 * wire::OVERHEAD as u64)
}

impl BlindConfig {
    /// The defaults for `realm`.
    pub fn new(realm: impl Into<String>) -> Self {
        Self {
            realm: realm.into(),
            freshness_ms: 300_000,
            max_request: enroll_request_bound(4096, 4 * 1024 * 1024) as usize,
            max_record: 1024 * 1024,
            default_quota: Quota {
                max_bytes: 256 * 1024 * 1024,
                max_items: 100_000,
                requests_per_hour: 36_000,
            },
            max_quota: Quota {
                max_bytes: 16 * 1024 * 1024 * 1024,
                max_items: 1_000_000,
                requests_per_hour: 360_000,
            },
            cache_percent: 25,
            draft_ttl_ms: 90 * DAY_MS,
            snapshot_ttl_ms: 30 * DAY_MS,
            cache_ttl_ms: 7 * DAY_MS,
            max_tenants: 100_000,
            max_tenants_per_holder: 4,
            max_log_entries: 4096,
            max_log_bytes: 4 * 1024 * 1024,
            log_skew_ms: 300_000,
            max_boxes: 16,
            max_slots_per_tenant: 4,
            max_slots: 65_536,
            max_slot_ttl_ms: 15 * 60 * 1000,
            grace_ms: 30 * DAY_MS,
            idle_ms: 180 * DAY_MS,
            replay_capacity: 262_144,
            replay_per_scope: 60_000,
            log_cache: 1024,
            sweep_batch: 1024,
            enroll_allow: None,
        }
    }

    /// Refuses settings out of range.
    pub fn check(&self) -> Result<(), ConfigError> {
        if self.realm.is_empty() || self.realm.len() > wire::MAX_REALM {
            return Err(ConfigError("realm must be 1 to 128 bytes"));
        }
        if self.freshness_ms < 1000 || self.freshness_ms > 3_600_000 {
            return Err(ConfigError("freshness must be 1 s to 1 h"));
        }
        if self.max_record == 0 || self.max_record + wire::OVERHEAD > self.max_request {
            return Err(ConfigError("records must fit in a request"));
        }
        if self.max_request > 64 * 1024 * 1024 {
            return Err(ConfigError("requests are at most 64 MiB"));
        }
        let q = &self.default_quota;
        if q.max_bytes == 0 || q.max_items == 0 || q.requests_per_hour == 0 {
            return Err(ConfigError("quotas must not be zero"));
        }
        let m = &self.max_quota;
        if m.max_bytes < q.max_bytes
            || m.max_items < q.max_items
            || m.requests_per_hour < q.requests_per_hour
        {
            return Err(ConfigError("the maximum quota is below the default"));
        }
        if self.cache_percent > 100 {
            return Err(ConfigError("cache share is a percentage"));
        }
        if [self.draft_ttl_ms, self.snapshot_ttl_ms, self.cache_ttl_ms]
            .iter()
            .any(|t| *t < 60_000 || *t > 400 * DAY_MS)
        {
            return Err(ConfigError(
                "record time-to-lives must be 1 min to 400 days",
            ));
        }
        if self.max_slot_ttl_ms < 10_000 || self.max_slot_ttl_ms > 3_600_000 {
            return Err(ConfigError("slot time-to-live must be 10 s to 1 h"));
        }
        if self.max_log_entries == 0 || self.max_log_bytes == 0 {
            return Err(ConfigError("log caps must not be zero"));
        }
        if enroll_request_bound(self.max_log_entries, self.max_log_bytes) > self.max_request as u64
        {
            return Err(ConfigError("a log at its caps must fit in one request"));
        }
        if self.replay_capacity == 0
            || self.replay_per_scope == 0
            || self.log_cache == 0
            || self.sweep_batch == 0
            || self.max_tenants_per_holder == 0
        {
            return Err(ConfigError("capacities must not be zero"));
        }
        let needed = u128::from(m.requests_per_hour) * 2 * u128::from(self.freshness_ms);
        if (self.replay_per_scope as u128) * (HOUR_MS as u128) < needed {
            return Err(ConfigError(
                "the replay share per tenant must cover the highest request rate",
            ));
        }
        Ok(())
    }

    fn ttl_cap(&self, kind: Kind) -> u64 {
        match kind {
            Kind::Draft => self.draft_ttl_ms,
            Kind::Snapshot => self.snapshot_ttl_ms,
            Kind::Cache => self.cache_ttl_ms,
        }
    }
}

/// What one sweep did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Expired records and deleted revisions removed.
    pub records: u64,
    /// Expired slots removed.
    pub slots: u64,
    /// Keys of deleted tenants removed.
    pub purged: u64,
    /// Tenants deleted for a lapse past the grace period or for idleness.
    pub tenants: u64,
    /// Whether more work is left for another step.
    pub more: bool,
}

enum Step<R> {
    Commit(R),
    CommitErr(BlindError),
}

enum InstanceStatus {
    Counts,
    Expired,
    Gone,
}

/// The blind sync service.
///
/// For every request, in this order: size, version, encoding, body hash, freshness and signature
/// ([`wire::open`]); then, in one store transaction, the tenant, the signer's membership in the
/// tenant's log, this instance's own standing in that log, the ticket, the hourly rate, the
/// operation's own checks and quotas, and last the nonce (check, then commit). A refused request
/// changes nothing, except that a log revoking this instance deletes the tenant and a ticket
/// found lapsed records the lapse. Logs nothing.
pub struct BlindService {
    store: Arc<dyn BlindStore>,
    config: BlindConfig,
    instance: Instance,
    tickets: RwLock<TicketPolicy>,
    clock: Clock,
    random: Random,
    replay: Mutex<ReplayCache>,
    logs: Mutex<BTreeMap<[u8; 32], Arc<GroupLog>>>,
    cursor: Mutex<Vec<u8>>,
    release_hook: Mutex<Option<ReleaseHook>>,
}

type ReleaseHook = Arc<dyn Fn() + Send + Sync>;

fn now_ms(t: Timestamp) -> u64 {
    t.0.max(0) as u64
}

fn add_ms(t: Timestamp, ms: u64) -> i64 {
    t.0.saturating_add(i64::try_from(ms).unwrap_or(i64::MAX))
}

fn charge(r: &RecordValue) -> u64 {
    r.bytes
        .as_ref()
        .map_or(0, |b| b.len() as u64 + RECORD_OVERHEAD)
}

fn scope_id(scope: &Scope) -> [u8; 32] {
    match scope {
        Scope::Tenant(t) => *t,
        Scope::Rendezvous(l) => {
            let mut id = [0xffu8; 32];
            id[..5].copy_from_slice(l);
            id
        }
    }
}

fn counters(txn: &dyn ReadTxn) -> Result<Counters, BlindError> {
    Ok(match txn.get(record::COUNTERS_KEY)? {
        Some(v) => record::decode_counters(&v)?,
        None => Counters::default(),
    })
}

fn put_counters(txn: &mut dyn WriteTxn, c: &Counters) -> Result<(), BlindError> {
    txn.put(record::COUNTERS_KEY, &record::encode_counters(c))?;
    Ok(())
}

fn load_tenant(txn: &dyn ReadTxn, t: &[u8; 32]) -> Result<Option<TenantRecord>, BlindError> {
    match txn.get(&record::tenant_key(t))? {
        Some(v) => Ok(Some(record::decode_tenant(&v)?)),
        None => Ok(None),
    }
}

fn save_tenant(
    txn: &mut dyn WriteTxn,
    t: &[u8; 32],
    tenant: &TenantRecord,
) -> Result<(), BlindError> {
    txn.put(&record::tenant_key(t), &record::encode_tenant(tenant))?;
    Ok(())
}

fn remove_record(
    txn: &mut dyn WriteTxn,
    t: &[u8; 32],
    tenant: Option<&mut TenantRecord>,
    kind: Kind,
    key: &[u8; 32],
    old: &RecordValue,
) -> Result<(), BlindError> {
    txn.delete(&record::record_key(t, kind, key))?;
    txn.delete(&record::record_expiry_key(old.expires_at, t, kind, key))?;
    if kind == Kind::Cache {
        txn.delete(&record::evict_key(t, old.stored_at, key))?;
    }
    if let Some(tenant) = tenant {
        let c = charge(old);
        tenant.bytes = tenant.bytes.saturating_sub(c);
        tenant.items = tenant.items.saturating_sub(1);
        if kind == Kind::Cache {
            tenant.cache_bytes = tenant.cache_bytes.saturating_sub(c);
        }
    }
    Ok(())
}

fn insert_record(
    txn: &mut dyn WriteTxn,
    t: &[u8; 32],
    tenant: &mut TenantRecord,
    kind: Kind,
    key: &[u8; 32],
    new: &RecordValue,
) -> Result<(), BlindError> {
    txn.put(
        &record::record_key(t, kind, key),
        &record::encode_record(new),
    )?;
    txn.put(
        &record::record_expiry_key(new.expires_at, t, kind, key),
        &[],
    )?;
    let c = charge(new);
    if kind == Kind::Cache && new.bytes.is_some() {
        txn.put(&record::evict_key(t, new.stored_at, key), &[])?;
        tenant.cache_bytes += c;
    }
    tenant.bytes += c;
    tenant.items += 1;
    Ok(())
}

fn load_record(
    txn: &dyn ReadTxn,
    t: &[u8; 32],
    kind: Kind,
    key: &[u8; 32],
) -> Result<Option<RecordValue>, BlindError> {
    match txn.get(&record::record_key(t, kind, key))? {
        Some(v) => Ok(Some(record::decode_record(&v)?)),
        None => Ok(None),
    }
}

fn load_slot(txn: &dyn ReadTxn, l: &Locator) -> Result<Option<Slot>, BlindError> {
    match txn.get(&record::slot_key(l))? {
        Some(v) => Ok(Some(record::decode_slot(&v)?)),
        None => Ok(None),
    }
}

fn remove_slot(txn: &mut dyn WriteTxn, l: &Locator, slot: &Slot) -> Result<(), BlindError> {
    txn.delete(&record::slot_key(l))?;
    txn.delete(&record::tenant_slot_key(&slot.tenant, l))?;
    txn.delete(&record::slot_expiry_key(slot.expires_at, l))?;
    let mut c = counters(txn)?;
    c.slots = c.slots.saturating_sub(1);
    put_counters(txn, &c)
}

impl BlindService {
    /// A service over `store` with this instance's identity, ticket policy, clock and randomness.
    pub fn new(
        store: Arc<dyn BlindStore>,
        config: BlindConfig,
        instance: Instance,
        tickets: TicketPolicy,
        clock: Clock,
        random: Random,
    ) -> Result<Self, ConfigError> {
        config.check()?;
        Ok(Self {
            store,
            replay: Mutex::new(ReplayCache::new(
                config.replay_capacity,
                config.replay_per_scope,
            )),
            config,
            instance,
            tickets: RwLock::new(tickets),
            clock,
            random,
            logs: Mutex::new(BTreeMap::new()),
            cursor: Mutex::new(Vec::new()),
            release_hook: Mutex::new(None),
        })
    }

    /// The settings.
    pub fn config(&self) -> &BlindConfig {
        &self.config
    }

    /// What clients need before enrolling.
    pub fn info(&self) -> Info {
        Info {
            realm: self.config.realm.clone(),
            node: self.instance.public(),
            kem: self.instance.kem.as_bytes().to_vec(),
            tickets: matches!(
                *self.tickets.read().expect("tickets lock"),
                TicketPolicy::Required(_)
            ),
            max_request: self.config.max_request as u32,
            max_record: self.config.max_record as u32,
            freshness_ms: self.config.freshness_ms,
            max_slot_ttl_ms: self.config.max_slot_ttl_ms,
        }
    }

    /// The instance's half of a blind node certificate for `member` until `expires`: always
    /// class `Blind`, never another class. Refuses an expiry in the past.
    pub fn proof(&self, req: &ProofRequest) -> Result<[u8; 64], BlindError> {
        if req.expires <= (self.clock)() {
            return Err(BlindError::Malformed);
        }
        Ok(NodeCert::node_proof(
            &self.instance.identity,
            &self.instance.kem,
            NodeClass::Blind,
            &req.member,
            req.expires,
        )
        .to_bytes())
    }

    /// Installs a ticket revocation snapshot (see `baton_ticket::Verifier::install_revocations`).
    /// Without a ticket policy there is nothing to revoke: `Ok(Unchanged(0))`.
    pub fn install_revocations(&self, bytes: &[u8]) -> Result<Installed, TicketError> {
        match &mut *self.tickets.write().expect("tickets lock") {
            TicketPolicy::Open => Ok(Installed::Unchanged(0)),
            TicketPolicy::Required(v) => v.install_revocations(bytes),
        }
    }

    /// The installed revocation snapshot's number, to persist as the next start's floor.
    pub fn revocations_number(&self) -> u64 {
        match &*self.tickets.read().expect("tickets lock") {
            TicketPolicy::Open => 0,
            TicketPolicy::Required(v) => v.revocations_number(),
        }
    }

    /// The largest reply this service produces.
    pub fn max_reply(&self) -> usize {
        self.config.max_record + wire::OVERHEAD + 64 * 1024
    }

    /// Handles one raw request and returns the encoded reply.
    pub fn handle(&self, raw: &[u8]) -> Vec<u8> {
        wire::encode_reply(&self.execute(raw))
    }

    /// Handles one raw request.
    pub fn execute(&self, raw: &[u8]) -> Result<Reply, BlindError> {
        let now = (self.clock)();
        let opened = wire::open(
            raw,
            &self.config.realm,
            now,
            i64::from(self.config.freshness_ms),
            self.config.max_request,
        )?;
        match opened.head.scope {
            Scope::Rendezvous(l) => self.joiner(&opened, l, now),
            Scope::Tenant(t) => match &opened.body {
                Body::Enroll { log, ticket } => {
                    self.enroll(&opened.head, t, log, ticket.as_deref(), now)
                }
                _ => self.tenant_op(&opened, t, now),
            },
        }
    }

    /// Whether the drop service may create the box `box_id` read by `reader` now: it is reserved
    /// for that reader by a tenant that is neither lapsed (recorded, or its ticket no longer
    /// verifies) nor being deleted. A store failure admits nothing.
    pub fn box_admits(&self, box_id: &[u8; 32], reader: &PublicKey) -> bool {
        let now = (self.clock)();
        let mut ok = false;
        let _ = self.store.read(&mut |txn| {
            if let Some(v) = txn.get(&record::box_key(box_id))? {
                let (owner, r) = record::decode_box(&v)?;
                if r == reader.to_bytes()
                    && let Some(t) = txn.get(&record::tenant_key(&owner))?
                {
                    let t = record::decode_tenant(&t)?;
                    ok = !t.deleting && t.lapsed_at.is_none() && !self.ticket_lapsed(&t, now);
                }
            }
            Ok(())
        });
        ok
    }

    /// Up to `limit` released boxes (given up or of deleted tenants) the drop store should delete.
    pub fn released_boxes(&self, limit: usize) -> Result<Vec<[u8; 32]>, BlindError> {
        let mut out = Vec::new();
        self.store.read(&mut |txn| {
            out.clear();
            for (k, _) in txn.range(b"Q", b"R", limit)? {
                out.push(record::array32(&k[1..])?);
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Forgets released boxes the drop store deleted. A released box cannot be reserved again
    /// (`Busy`) until it is forgotten.
    pub fn forget_released(&self, boxes: &[[u8; 32]]) -> Result<(), BlindError> {
        self.store.write(&mut |txn| {
            for b in boxes {
                txn.delete(&record::release_key(b))?;
            }
            Ok(())
        })?;
        Ok(())
    }

    fn run<R>(
        &self,
        f: impl FnOnce(&mut dyn WriteTxn) -> Result<Step<R>, BlindError>,
    ) -> Result<R, BlindError> {
        let mut f = Some(f);
        let mut out: Option<Result<R, BlindError>> = None;
        let res = self.store.write(&mut |txn| {
            let f = f.take().ok_or(StoreError::Aborted)?;
            match f(txn) {
                Ok(Step::Commit(r)) => {
                    out = Some(Ok(r));
                    Ok(())
                }
                Ok(Step::CommitErr(e)) => {
                    out = Some(Err(e));
                    Ok(())
                }
                Err(e) => {
                    out = Some(Err(e));
                    Err(StoreError::Aborted)
                }
            }
        });
        match (res, out) {
            (Ok(()), Some(o)) => o,
            (Err(StoreError::Aborted), Some(Err(e))) => Err(e),
            _ => Err(BlindError::Unavailable),
        }
    }

    fn remember(&self, head: &Head, now: Timestamp) -> Result<(), BlindError> {
        let mut h = blake3::Hasher::new();
        h.update(&head.key.to_bytes());
        h.update(&head.nonce);
        let key = *h.finalize().as_bytes();
        let scope = scope_id(&head.scope);
        let mut replay = self.replay.lock().expect("replay lock");
        replay.check(&key, &scope, now.0)?;
        replay.insert(
            key,
            scope,
            head.at
                .0
                .saturating_add(i64::from(self.config.freshness_ms)),
        );
        Ok(())
    }

    fn decode_entries(raw: &[Vec<u8>], cap: usize) -> Result<Vec<Entry>, BlindError> {
        if raw.len() > cap {
            return Err(BlindError::Log);
        }
        raw.iter()
            .map(|b| Entry::decode(b).map_err(|_| BlindError::Log))
            .collect()
    }

    fn instance_status(&self, log: &GroupLog, member: &[u8; 32], now: Timestamp) -> InstanceStatus {
        let state = log.state();
        let me = self.instance.public();
        let member_gone = PublicKey::from_bytes(member)
            .map(|m| state.role(&m).is_none())
            .unwrap_or(true);
        if state.is_revoked(&me) || member_gone {
            InstanceStatus::Gone
        } else if state.node(&me, now).is_none() {
            InstanceStatus::Expired
        } else {
            InstanceStatus::Counts
        }
    }

    fn counts(log: &GroupLog, key: &PublicKey, now: Timestamp) -> Option<NodeCert> {
        log.state()
            .node(key, now)
            .filter(|c| c.class != NodeClass::Blind)
            .cloned()
    }

    fn check_ticket(
        &self,
        ticket: &[u8],
        node: &PublicKey,
        member: &PublicKey,
        now: Timestamp,
    ) -> Result<(baton_ticket::Admission, (bool, [u8; 32])), BlindError> {
        let tickets = self.tickets.read().expect("tickets lock");
        let TicketPolicy::Required(v) = &*tickets else {
            return Err(BlindError::Ticket);
        };
        let at = now_ms(now);
        let node_subject = (true, node.to_bytes());
        let member_subject = (false, member.to_bytes());
        for (is_node, key) in [node_subject, member_subject] {
            let subject = if is_node {
                Subject::Node(key)
            } else {
                Subject::Member(key)
            };
            match v.check(ticket, &subject, service::SYNC, at) {
                Ok(a) => return Ok((a, (is_node, key))),
                Err(TicketError::WrongSubject) => continue,
                Err(_) => return Err(BlindError::Ticket),
            }
        }
        Err(BlindError::Ticket)
    }

    fn limits_of(&self, grant: &baton_ticket::Grant) -> Limits {
        let d = &self.config.default_quota;
        let m = &self.config.max_quota;
        Limits {
            max_bytes: grant
                .limit(limit::STORAGE_BYTES)
                .unwrap_or(d.max_bytes)
                .min(m.max_bytes),
            max_items: grant
                .limit(limit::ITEMS)
                .unwrap_or(d.max_items)
                .min(m.max_items),
            requests_per_hour: grant
                .limit(limit::REQUESTS_PER_HOUR)
                .unwrap_or(d.requests_per_hour)
                .min(m.requests_per_hour),
        }
    }

    fn ticket_lapsed(&self, tenant: &TenantRecord, now: Timestamp) -> bool {
        let tickets = self.tickets.read().expect("tickets lock");
        let TicketPolicy::Required(v) = &*tickets else {
            return false;
        };
        let (Some(ticket), Some((is_node, key))) = (&tenant.ticket, tenant.ticket_subject) else {
            return true;
        };
        let subject = if is_node {
            Subject::Node(key)
        } else {
            Subject::Member(key)
        };
        v.check(ticket, &subject, service::SYNC, now_ms(now))
            .is_err()
    }

    fn cache_log(&self, t: [u8; 32], log: Arc<GroupLog>) {
        let mut logs = self.logs.lock().expect("logs lock");
        if !logs.contains_key(&t) && logs.len() >= self.config.log_cache {
            logs.pop_first();
        }
        logs.insert(t, log);
    }

    fn log_for(
        &self,
        txn: &dyn ReadTxn,
        t: &[u8; 32],
        tenant: &TenantRecord,
    ) -> Result<Arc<GroupLog>, BlindError> {
        if let Some(log) = self.logs.lock().expect("logs lock").get(t)
            && log.head_seq() == tenant.head_seq
            && log.head_hash() == tenant.head_hash
        {
            return Ok(log.clone());
        }
        let prefix = record::log_prefix(t);
        let rows = txn.range(
            &prefix,
            &record::prefix_end(&prefix),
            self.config.max_log_entries as usize + 1,
        )?;
        let entries = rows
            .iter()
            .map(|(_, v)| Entry::decode(v).map_err(|_| BlindError::Unavailable))
            .collect::<Result<Vec<_>, _>>()?;
        let log = GroupLog::verify(entries).map_err(|_| BlindError::Unavailable)?;
        if log.head_seq() != tenant.head_seq || log.head_hash() != tenant.head_hash {
            return Err(BlindError::Unavailable);
        }
        let log = Arc::new(log);
        self.cache_log(*t, log.clone());
        Ok(log)
    }

    fn mark_deleted(
        &self,
        txn: &mut dyn WriteTxn,
        t: &[u8; 32],
        tenant: &mut TenantRecord,
        now: Timestamp,
    ) -> Result<bool, BlindError> {
        if tenant.deleting {
            return Ok(false);
        }
        tenant.deleting = true;
        let released = self.release_boxes(txn, t, tenant)?;
        save_tenant(txn, t, tenant)?;
        txn.put(&record::deleting_key(t), &[])?;
        txn.put(
            &record::gone_key(t),
            &record::encode_gone(&GoneRecord {
                head_seq: tenant.head_seq,
                head_hash: tenant.head_hash,
                at: now.0,
            }),
        )?;
        if let Some(h) = &tenant.holder {
            txn.delete(&record::holder_key(h, t))?;
        }
        let mut c = counters(txn)?;
        c.tenants = c.tenants.saturating_sub(1);
        put_counters(txn, &c)?;
        self.logs.lock().expect("logs lock").remove(t);
        Ok(released)
    }

    fn release_boxes(
        &self,
        txn: &mut dyn WriteTxn,
        t: &[u8; 32],
        tenant: &mut TenantRecord,
    ) -> Result<bool, BlindError> {
        let p = record::tenant_boxes_prefix(t);
        let rows = txn.range(
            &p,
            &record::prefix_end(&p),
            (self.config.max_boxes as usize).max(1),
        )?;
        for (k, _) in &rows {
            let b = record::array32(&k[33..])?;
            txn.delete(k)?;
            txn.delete(&record::box_key(&b))?;
            txn.put(&record::release_key(&b), &[])?;
        }
        tenant.boxes = tenant.boxes.saturating_sub(rows.len() as u32);
        Ok(!rows.is_empty())
    }

    fn enroll(
        &self,
        head: &Head,
        t: [u8; 32],
        raw_log: &[Vec<u8>],
        ticket: Option<&[u8]>,
        now: Timestamp,
    ) -> Result<Reply, BlindError> {
        if self
            .config
            .enroll_allow
            .as_ref()
            .is_some_and(|a| !a.contains(&t))
        {
            return Err(BlindError::Denied);
        }
        if raw_log.len() as u64 > self.config.max_log_entries {
            return Err(BlindError::Log);
        }
        let log_bytes: u64 = raw_log.iter().map(|e| e.len() as u64).sum();
        if log_bytes > self.config.max_log_bytes {
            return Err(BlindError::Log);
        }
        let entries = Self::decode_entries(raw_log, self.config.max_log_entries as usize)?;
        let log = GroupLog::verify(entries).map_err(|_| BlindError::Log)?;
        if log.genesis_hash() != t
            || log
                .entries()
                .iter()
                .any(|e| e.at() > now.plus_ms(self.config.log_skew_ms))
        {
            return Err(BlindError::Log);
        }
        let me = log
            .state()
            .node(&self.instance.public(), now)
            .filter(|c| c.class == NodeClass::Blind)
            .cloned()
            .ok_or(BlindError::Log)?;
        let signer = Self::counts(&log, &head.key, now).ok_or(BlindError::NotMember)?;
        let required = matches!(
            *self.tickets.read().expect("tickets lock"),
            TicketPolicy::Required(_)
        );
        let (limits, held) = if required {
            let ticket = ticket.ok_or(BlindError::Ticket)?;
            let (admission, subject) = self.check_ticket(ticket, &head.key, &signer.member, now)?;
            (
                self.limits_of(&admission.grant),
                Some((ticket.to_vec(), admission, subject)),
            )
        } else {
            (self.config.default_quota, None)
        };
        let log = Arc::new(log);
        let tenant = TenantRecord {
            instance_member: me.member.to_bytes(),
            head_seq: log.head_seq(),
            head_hash: log.head_hash(),
            log_bytes,
            enrolled_at: now.0,
            used_at: now.0,
            ticket: held.as_ref().map(|h| h.0.clone()),
            holder: held.as_ref().map(|h| h.1.holder),
            ticket_subject: held.as_ref().map(|h| h.2),
            ticket_expires_at: held
                .as_ref()
                .map(|h| i64::try_from(h.1.expires_at).unwrap_or(i64::MAX)),
            lapsed_at: None,
            limits,
            bytes: 0,
            items: 0,
            cache_bytes: 0,
            boxes: 0,
            slots: 0,
            hour: now.0,
            requests: 1,
            deleting: false,
        };
        let reply = self.run(|txn| {
            if txn.get(&record::gone_key(&t))?.is_some() {
                return Err(BlindError::Gone);
            }
            if txn.get(&record::tenant_key(&t))?.is_some() {
                return Err(BlindError::Exists);
            }
            let mut c = counters(txn)?;
            if c.tenants >= self.config.max_tenants {
                return Err(BlindError::Busy);
            }
            if let Some(h) = &tenant.holder {
                let p = record::holder_prefix(h);
                let held = txn.range(
                    &p,
                    &record::prefix_end(&p),
                    self.config.max_tenants_per_holder,
                )?;
                if held.len() >= self.config.max_tenants_per_holder {
                    return Err(BlindError::Quota);
                }
                txn.put(&record::holder_key(h, &t), &[])?;
            }
            for (seq, raw) in raw_log.iter().enumerate() {
                txn.put(&record::log_key(&t, seq as u64), raw)?;
            }
            save_tenant(txn, &t, &tenant)?;
            c.tenants += 1;
            put_counters(txn, &c)?;
            self.remember(head, now)?;
            Ok(Step::Commit(Reply::Usage(self.usage(&tenant))))
        })?;
        self.cache_log(t, log);
        Ok(reply)
    }

    fn usage(&self, t: &TenantRecord) -> Usage {
        Usage {
            bytes: t.bytes,
            items: t.items,
            cache_bytes: t.cache_bytes,
            boxes: t.boxes,
            slots: t.slots,
            max_bytes: t.limits.max_bytes,
            max_items: t.limits.max_items,
            requests_per_hour: t.limits.requests_per_hour,
            ticket_expires_at: t.ticket_expires_at.map(Timestamp),
            lapsed_at: t.lapsed_at.map(Timestamp),
            head_seq: t.head_seq,
            head_hash: t.head_hash,
        }
    }

    fn tenant_op(&self, opened: &Opened, t: [u8; 32], now: Timestamp) -> Result<Reply, BlindError> {
        let head = &opened.head;
        let mut appended: Option<Arc<GroupLog>> = None;
        let mut released = false;
        let reply = self.run(|txn| {
            let Some(mut tenant) = load_tenant(txn, &t)? else {
                return Err(if txn.get(&record::gone_key(&t))?.is_some() {
                    BlindError::Gone
                } else {
                    BlindError::UnknownTenant
                });
            };
            if tenant.deleting {
                return Err(BlindError::Gone);
            }
            let mut log = self.log_for(txn, &t, &tenant)?;
            if let Body::AppendLog { entries } = &opened.body {
                let (next, new_entries) = self.extend(&log, &tenant, entries, now)?;
                if Self::counts(&next, &head.key, now).is_none() {
                    return Err(BlindError::NotMember);
                }
                for (seq, raw) in &new_entries {
                    txn.put(&record::log_key(&t, *seq), raw)?;
                    tenant.log_bytes += raw.len() as u64;
                }
                tenant.head_seq = next.head_seq();
                tenant.head_hash = next.head_hash();
                log = Arc::new(next);
                appended = Some(log.clone());
            } else if Self::counts(&log, &head.key, now).is_none() {
                return Err(BlindError::NotMember);
            }
            match self.instance_status(&log, &tenant.instance_member, now) {
                InstanceStatus::Gone => {
                    appended = None;
                    released = self.mark_deleted(txn, &t, &mut tenant, now)?;
                    return Ok(Step::CommitErr(BlindError::Gone));
                }
                InstanceStatus::Expired
                    if !matches!(opened.body, Body::AppendLog { .. } | Body::Usage) =>
                {
                    return Err(BlindError::Suspended);
                }
                _ => {}
            }
            let writes = matches!(
                opened.body,
                Body::Put { .. } | Body::ReserveBox { .. } | Body::Open { .. } | Body::Post { .. }
            );
            if tenant.lapsed_at.is_none() && self.ticket_lapsed(&tenant, now) {
                tenant.lapsed_at = Some(now.0.min(tenant.ticket_expires_at.unwrap_or(now.0)));
                if writes {
                    save_tenant(txn, &t, &tenant)?;
                    return Ok(Step::CommitErr(BlindError::Lapsed));
                }
            }
            if writes && tenant.lapsed_at.is_some() {
                return Err(BlindError::Lapsed);
            }
            if now.0.saturating_sub(tenant.hour) >= HOUR_MS || now.0 < tenant.hour {
                tenant.hour = now.0;
                tenant.requests = 0;
            }
            if tenant.requests >= tenant.limits.requests_per_hour {
                return Err(BlindError::RateLimited);
            }
            tenant.requests += 1;
            let reply = self.apply(txn, head, &opened.body, &t, &mut tenant, &log, now)?;
            tenant.used_at = now.0;
            save_tenant(txn, &t, &tenant)?;
            self.remember(head, now)?;
            if matches!(opened.body, Body::ReleaseBox { .. }) {
                released = true;
            }
            Ok(Step::Commit(reply))
        });
        if released && matches!(reply, Ok(_) | Err(BlindError::Gone)) {
            self.signal_release();
        }
        match reply {
            Ok(r) => {
                if let Some(log) = appended {
                    self.cache_log(t, log);
                }
                Ok(r)
            }
            Err(
                e @ (BlindError::Unavailable
                | BlindError::UnknownTenant
                | BlindError::Gone
                | BlindError::NotMember
                | BlindError::Replayed),
            ) => Err(e),
            Err(e) => Err(self.count_refusal(head, t, now, e)),
        }
    }

    fn count_refusal(&self, head: &Head, t: [u8; 32], now: Timestamp, e: BlindError) -> BlindError {
        let counted = self.run::<()>(|txn| {
            let Some(mut tenant) = load_tenant(txn, &t)? else {
                return Ok(Step::CommitErr(e));
            };
            if tenant.deleting {
                return Ok(Step::CommitErr(e));
            }
            let log = self.log_for(txn, &t, &tenant)?;
            if Self::counts(&log, &head.key, now).is_none() {
                return Ok(Step::CommitErr(e));
            }
            if now.0.saturating_sub(tenant.hour) >= HOUR_MS || now.0 < tenant.hour {
                tenant.hour = now.0;
                tenant.requests = 0;
            }
            if tenant.requests < tenant.limits.requests_per_hour {
                tenant.requests += 1;
                save_tenant(txn, &t, &tenant)?;
            }
            self.remember(head, now)?;
            Ok(Step::CommitErr(e))
        });
        match counted {
            Err(BlindError::Replayed) => BlindError::Replayed,
            _ => e,
        }
    }

    /// Sets what to call when boxes were queued for deletion by a request (a release, or a log
    /// that revokes this instance), so the drop store can delete them without waiting for the
    /// next upkeep. It is called after the commit, on the request's thread, and must not block.
    pub fn set_release_hook(&self, hook: ReleaseHook) {
        *self.release_hook.lock().expect("hook lock") = Some(hook);
    }

    fn signal_release(&self) {
        let hook = self.release_hook.lock().expect("hook lock").clone();
        if let Some(h) = hook {
            h();
        }
    }

    fn extend(
        &self,
        log: &GroupLog,
        tenant: &TenantRecord,
        raw: &[Vec<u8>],
        now: Timestamp,
    ) -> Result<(GroupLog, NewEntries), BlindError> {
        let entries = Self::decode_entries(raw, wire::MAX_ENTRIES_PER_REQUEST)?;
        let mut next = log.clone();
        let mut new_entries = Vec::new();
        let mut bytes = tenant.log_bytes;
        let mut expected: Option<u64> = None;
        for (e, raw) in entries.into_iter().zip(raw) {
            let seq = e.seq();
            if expected.is_some_and(|x| x != seq) {
                return Err(BlindError::Log);
            }
            expected = Some(seq + 1);
            if let Some(have) = next.entries().get(seq as usize) {
                if have.hash() != e.hash() {
                    return Err(BlindError::Log);
                }
                continue;
            }
            bytes += raw.len() as u64;
            if seq + 1 > self.config.max_log_entries || bytes > self.config.max_log_bytes {
                return Err(BlindError::Log);
            }
            next.apply_fresh(e, now, self.config.log_skew_ms)
                .map_err(|_| BlindError::Log)?;
            new_entries.push((seq, raw.clone()));
        }
        Ok((next, new_entries))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply(
        &self,
        txn: &mut dyn WriteTxn,
        head: &Head,
        body: &Body,
        t: &[u8; 32],
        tenant: &mut TenantRecord,
        log: &GroupLog,
        now: Timestamp,
    ) -> Result<Reply, BlindError> {
        match body {
            Body::Enroll { .. } => Err(BlindError::Exists),
            Body::Usage | Body::AppendLog { .. } => Ok(Reply::Usage(self.usage(tenant))),
            Body::Renew { ticket } => {
                let signer = Self::counts(log, &head.key, now).ok_or(BlindError::NotMember)?;
                let (admission, subject) =
                    self.check_ticket(ticket, &head.key, &signer.member, now)?;
                if tenant.holder != Some(admission.holder) {
                    let p = record::holder_prefix(&admission.holder);
                    let held = txn.range(
                        &p,
                        &record::prefix_end(&p),
                        self.config.max_tenants_per_holder,
                    )?;
                    if held.len() >= self.config.max_tenants_per_holder {
                        return Err(BlindError::Quota);
                    }
                    if let Some(old) = &tenant.holder {
                        txn.delete(&record::holder_key(old, t))?;
                    }
                    txn.put(&record::holder_key(&admission.holder, t), &[])?;
                }
                tenant.limits = self.limits_of(&admission.grant);
                tenant.ticket = Some(ticket.clone());
                tenant.holder = Some(admission.holder);
                tenant.ticket_subject = Some(subject);
                tenant.ticket_expires_at =
                    Some(i64::try_from(admission.expires_at).unwrap_or(i64::MAX));
                tenant.lapsed_at = None;
                Ok(Reply::Usage(self.usage(tenant)))
            }
            Body::Put {
                kind,
                key,
                rev,
                ttl_ms,
                bytes,
            } => self.put(txn, t, tenant, *kind, key, *rev, *ttl_ms, bytes, now),
            Body::Get { kind, key } => {
                let r = load_record(txn, t, *kind, key)?
                    .filter(|r| r.expires_at > now.0)
                    .and_then(|r| {
                        r.bytes.map(|bytes| RecordOut {
                            rev: r.rev,
                            stored_at: Timestamp(r.stored_at),
                            expires_at: Timestamp(r.expires_at),
                            bytes,
                        })
                    });
                Ok(Reply::Record(r))
            }
            Body::List { kind, after, limit } => {
                let prefix = record::record_prefix(t, *kind);
                let from = match after {
                    Some(k) => {
                        let mut f = record::record_key(t, *kind, k);
                        f.push(0);
                        f
                    }
                    None => prefix.clone(),
                };
                let limit = (*limit).clamp(1, wire::MAX_LIST) as usize;
                let mut out = Vec::new();
                for (k, v) in txn.range(&from, &record::prefix_end(&prefix), limit)? {
                    let r = record::decode_record(&v)?;
                    if r.expires_at <= now.0 {
                        continue;
                    }
                    out.push(Listed {
                        key: record::array32(&k[prefix.len()..])?,
                        rev: r.rev,
                        len: r.bytes.as_ref().map_or(0, |b| b.len() as u32),
                        deleted: r.bytes.is_none(),
                        expires_at: Timestamp(r.expires_at),
                    });
                }
                Ok(Reply::Listed(out))
            }
            Body::Delete { kind, key, rev } => {
                let old = load_record(txn, t, *kind, key)?;
                if old.as_ref().is_some_and(|o| o.rev >= *rev) {
                    return Err(BlindError::Conflict);
                }
                if let Some(old) = &old {
                    remove_record(txn, t, Some(tenant), *kind, key, old)?;
                } else if tenant.items >= tenant.limits.max_items {
                    return Err(BlindError::Quota);
                }
                let tomb = RecordValue {
                    rev: *rev,
                    stored_at: now.0,
                    expires_at: add_ms(now, 2 * u64::from(self.config.freshness_ms)),
                    bytes: None,
                };
                insert_record(txn, t, tenant, *kind, key, &tomb)?;
                Ok(Reply::Done)
            }
            Body::ReserveBox {
                box_id,
                reader,
                proof,
            } => {
                if BoxId::of_reader(reader).0 != *box_id
                    || reader
                        .verify(
                            wire::RESERVE_CONTEXT,
                            &wire::reserve_message(&self.config.realm, t, box_id),
                            proof,
                        )
                        .is_err()
                {
                    return Err(BlindError::Denied);
                }
                if let Some(v) = txn.get(&record::box_key(box_id))? {
                    return if record::decode_box(&v)?.0 == *t {
                        Ok(Reply::Done)
                    } else {
                        Err(BlindError::Denied)
                    };
                }
                if txn.get(&record::release_key(box_id))?.is_some() {
                    return Err(BlindError::Busy);
                }
                if tenant.boxes >= self.config.max_boxes {
                    return Err(BlindError::Quota);
                }
                txn.put(
                    &record::box_key(box_id),
                    &record::encode_box(t, &reader.to_bytes()),
                )?;
                txn.put(&record::tenant_box_key(t, box_id), &[])?;
                tenant.boxes += 1;
                Ok(Reply::Done)
            }
            Body::ReleaseBox { box_id } => {
                match txn.get(&record::box_key(box_id))? {
                    Some(v) if record::decode_box(&v)?.0 == *t => {}
                    _ => return Err(BlindError::NotFound),
                }
                txn.delete(&record::box_key(box_id))?;
                txn.delete(&record::tenant_box_key(t, box_id))?;
                txn.put(&record::release_key(box_id), &[])?;
                tenant.boxes = tenant.boxes.saturating_sub(1);
                Ok(Reply::Done)
            }
            Body::Open { ttl_ms } => {
                if tenant.slots >= self.config.max_slots_per_tenant {
                    return Err(BlindError::Quota);
                }
                let mut c = counters(txn)?;
                if c.slots >= self.config.max_slots {
                    return Err(BlindError::Busy);
                }
                let mut locator = None;
                for _ in 0..8 {
                    let mut l = [0u8; 5];
                    (self.random)(&mut l);
                    if txn.get(&record::slot_key(&l))?.is_none() {
                        locator = Some(l);
                        break;
                    }
                }
                let l = locator.ok_or(BlindError::Busy)?;
                let ttl = if *ttl_ms == 0 {
                    self.config.max_slot_ttl_ms
                } else {
                    (*ttl_ms).min(self.config.max_slot_ttl_ms)
                };
                let slot = Slot {
                    tenant: *t,
                    opener: head.key.to_bytes(),
                    joiner: None,
                    expires_at: add_ms(now, ttl),
                    from_opener: Vec::new(),
                    from_joiner: Vec::new(),
                };
                txn.put(&record::slot_key(&l), &record::encode_slot(&slot))?;
                txn.put(&record::tenant_slot_key(t, &l), &[])?;
                txn.put(&record::slot_expiry_key(slot.expires_at, &l), &[])?;
                c.slots += 1;
                put_counters(txn, &c)?;
                tenant.slots += 1;
                Ok(Reply::Opened {
                    locator: l,
                    expires_at: Timestamp(slot.expires_at),
                })
            }
            Body::Close { locator } => {
                let slot = self.own_slot(txn, t, head, locator, now)?;
                remove_slot(txn, locator, &slot)?;
                tenant.slots = tenant.slots.saturating_sub(1);
                Ok(Reply::Done)
            }
            Body::Post { locator, bytes } => {
                let mut slot = self.own_slot(txn, t, head, locator, now)?;
                Self::push(&mut slot.from_opener, bytes)?;
                txn.put(&record::slot_key(locator), &record::encode_slot(&slot))?;
                Ok(Reply::Done)
            }
            Body::Read { locator, after } => {
                let slot = self.own_slot(txn, t, head, locator, now)?;
                Ok(Reply::Messages(Self::messages(&slot.from_joiner, *after)))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn put(
        &self,
        txn: &mut dyn WriteTxn,
        t: &[u8; 32],
        tenant: &mut TenantRecord,
        kind: Kind,
        key: &[u8; 32],
        rev: u64,
        ttl_ms: u64,
        bytes: &[u8],
        now: Timestamp,
    ) -> Result<Reply, BlindError> {
        if bytes.len() > self.config.max_record {
            return Err(BlindError::TooLarge);
        }
        let old = load_record(txn, t, kind, key)?;
        if old.as_ref().is_some_and(|o| o.rev >= rev) {
            return Err(BlindError::Conflict);
        }
        if let Some(old) = &old {
            remove_record(txn, t, Some(tenant), kind, key, old)?;
        }
        let cap = self.config.ttl_cap(kind);
        let ttl = if ttl_ms == 0 { cap } else { ttl_ms.min(cap) };
        let new = RecordValue {
            rev,
            stored_at: now.0,
            expires_at: add_ms(now, ttl),
            bytes: Some(bytes.to_vec()),
        };
        let c = charge(&new);
        let max = tenant.limits.max_bytes;
        if kind == Kind::Cache {
            let cache_cap = max / 100 * u64::from(self.config.cache_percent);
            if c > cache_cap {
                return Err(BlindError::Quota);
            }
            let prefix = record::evict_prefix(t);
            let mut evicted = 0;
            while (tenant.cache_bytes + c > cache_cap
                || tenant.bytes + c > max
                || tenant.items >= tenant.limits.max_items)
                && evicted < MAX_EVICT_PER_PUT
            {
                let Some((k, _)) = txn
                    .range(&prefix, &record::prefix_end(&prefix), 1)?
                    .into_iter()
                    .next()
                else {
                    break;
                };
                let victim = record::array32(&k[k.len() - 32..])?;
                let Some(v) = load_record(txn, t, Kind::Cache, &victim)? else {
                    txn.delete(&k)?;
                    evicted += 1;
                    continue;
                };
                remove_record(txn, t, Some(tenant), Kind::Cache, &victim, &v)?;
                evicted += 1;
            }
        }
        if tenant.bytes + c > max || tenant.items >= tenant.limits.max_items {
            return Err(BlindError::Quota);
        }
        insert_record(txn, t, tenant, kind, key, &new)?;
        Ok(Reply::Done)
    }

    fn own_slot(
        &self,
        txn: &dyn ReadTxn,
        t: &[u8; 32],
        head: &Head,
        locator: &Locator,
        now: Timestamp,
    ) -> Result<Slot, BlindError> {
        let slot = load_slot(txn, locator)?
            .filter(|s| s.expires_at > now.0 && &s.tenant == t)
            .ok_or(BlindError::NotFound)?;
        if slot.opener != head.key.to_bytes() {
            return Err(BlindError::Denied);
        }
        Ok(slot)
    }

    fn push(side: &mut Vec<Vec<u8>>, bytes: &[u8]) -> Result<(), BlindError> {
        if bytes.len() > record::MAX_SLOT_MESSAGE {
            return Err(BlindError::TooLarge);
        }
        if side.len() >= record::MAX_SLOT_MESSAGES {
            return Err(BlindError::Quota);
        }
        side.push(bytes.to_vec());
        Ok(())
    }

    fn messages(side: &[Vec<u8>], after: u32) -> Vec<SlotMessage> {
        side.iter()
            .enumerate()
            .skip(after as usize)
            .map(|(i, b)| SlotMessage {
                index: i as u32,
                bytes: b.clone(),
            })
            .collect()
    }

    fn joiner(&self, opened: &Opened, l: Locator, now: Timestamp) -> Result<Reply, BlindError> {
        let head = &opened.head;
        self.run(|txn| {
            let mut slot = load_slot(txn, &l)?
                .filter(|s| s.expires_at > now.0)
                .ok_or(BlindError::NotFound)?;
            match load_tenant(txn, &slot.tenant)? {
                Some(t) if !t.deleting => {}
                _ => return Err(BlindError::NotFound),
            }
            let me = head.key.to_bytes();
            let reply = match &opened.body {
                Body::Post { locator, bytes } if *locator == l => {
                    match slot.joiner {
                        None if me != slot.opener => slot.joiner = Some(me),
                        Some(j) if j == me => {}
                        _ => return Err(BlindError::Denied),
                    }
                    Self::push(&mut slot.from_joiner, bytes)?;
                    txn.put(&record::slot_key(&l), &record::encode_slot(&slot))?;
                    Reply::Done
                }
                Body::Read { locator, after } if *locator == l => {
                    if slot.joiner != Some(me) {
                        return Err(BlindError::Denied);
                    }
                    Reply::Messages(Self::messages(&slot.from_opener, *after))
                }
                _ => return Err(BlindError::Malformed),
            };
            self.remember(head, now)?;
            Ok(Step::Commit(reply))
        })
    }

    /// One bounded step of upkeep: removes expired records, deleted revisions and slots, purges
    /// tenants being deleted, and deletes tenants lapsed past the grace period or idle past
    /// `idle_ms`. Call it periodically; `more` says another step has work.
    pub fn sweep(&self) -> Result<SweepReport, BlindError> {
        let now = (self.clock)();
        let mut report = SweepReport::default();
        let budget = self.config.sweep_batch;
        let (records, slots, more) = self.run(|txn| {
            let mut to = b"X".to_vec();
            to.extend_from_slice(&record::time_key(now.0.saturating_add(1)));
            let rows = txn.range(b"X", &to, budget)?;
            let more = rows.len() >= budget;
            let (mut records, mut slots) = (0, 0);
            for (k, _) in rows {
                txn.delete(&k)?;
                if k.len() == 1 + 8 + 1 + 32 + 1 + 32 && k[9] == 0 {
                    let t = record::array32(&k[10..42])?;
                    let kind = Kind::from_code(k[42]).ok_or(StoreError::Corrupt)?;
                    let key = record::array32(&k[43..])?;
                    if let Some(r) = load_record(txn, &t, kind, &key)?
                        && r.expires_at <= now.0
                    {
                        let mut tenant = load_tenant(txn, &t)?;
                        remove_record(txn, &t, tenant.as_mut(), kind, &key, &r)?;
                        if let Some(tenant) = &tenant {
                            save_tenant(txn, &t, tenant)?;
                        }
                        records += 1;
                    }
                } else if k.len() == 1 + 8 + 1 + 5 && k[9] == 1 {
                    let mut l = [0u8; 5];
                    l.copy_from_slice(&k[10..]);
                    if let Some(s) = load_slot(txn, &l)?
                        && s.expires_at <= now.0
                    {
                        remove_slot(txn, &l, &s)?;
                        if let Some(mut tenant) = load_tenant(txn, &s.tenant)? {
                            tenant.slots = tenant.slots.saturating_sub(1);
                            save_tenant(txn, &s.tenant, &tenant)?;
                        }
                        slots += 1;
                    }
                }
            }
            Ok(Step::Commit((records, slots, more)))
        })?;
        report.records = records;
        report.slots = slots;
        report.more |= more;
        let (purged, more) = self.run(|txn| {
            let mut left = budget;
            let mut purged = 0;
            for (k, _) in txn.range(b"D", b"E", 16)? {
                let t = record::array32(&k[1..])?;
                let n = self.purge(txn, &t, left)?;
                purged += n.0;
                left = left.saturating_sub(n.0 as usize);
                if n.1 {
                    txn.delete(&k)?;
                    txn.delete(&record::tenant_key(&t))?;
                }
                if left == 0 {
                    return Ok(Step::Commit((purged, true)));
                }
            }
            Ok(Step::Commit((purged, false)))
        })?;
        report.purged = purged;
        report.more |= more;
        let tenants = self.run(|txn| {
            let mut cursor = self.cursor.lock().expect("cursor lock");
            let from = if cursor.is_empty() {
                b"T".to_vec()
            } else {
                cursor.clone()
            };
            let rows = txn.range(&from, b"U", 64)?;
            if rows.len() < 64 {
                cursor.clear();
            } else if let Some((k, _)) = rows.last() {
                let mut next = k.clone();
                next.push(0);
                *cursor = next;
            }
            let mut deleted = 0;
            for (k, v) in rows {
                let t = record::array32(&k[1..])?;
                let mut tenant = record::decode_tenant(&v)?;
                if tenant.deleting {
                    continue;
                }
                if tenant.lapsed_at.is_none() && self.ticket_lapsed(&tenant, now) {
                    tenant.lapsed_at = Some(now.0.min(tenant.ticket_expires_at.unwrap_or(now.0)));
                    save_tenant(txn, &t, &tenant)?;
                }
                let lapsed_out = tenant
                    .lapsed_at
                    .is_some_and(|l| add_ms(Timestamp(l), self.config.grace_ms) <= now.0);
                let idle = add_ms(Timestamp(tenant.used_at), self.config.idle_ms) <= now.0;
                if lapsed_out || idle {
                    self.expire_tenant(txn, &t, &mut tenant)?;
                    deleted += 1;
                }
            }
            Ok(Step::Commit(deleted))
        })?;
        report.tenants = tenants;
        report.more |= tenants > 0;
        Ok(report)
    }

    fn expire_tenant(
        &self,
        txn: &mut dyn WriteTxn,
        t: &[u8; 32],
        tenant: &mut TenantRecord,
    ) -> Result<(), BlindError> {
        tenant.deleting = true;
        self.release_boxes(txn, t, tenant)?;
        save_tenant(txn, t, tenant)?;
        txn.put(&record::deleting_key(t), &[])?;
        if let Some(h) = &tenant.holder {
            txn.delete(&record::holder_key(h, t))?;
        }
        let mut c = counters(txn)?;
        c.tenants = c.tenants.saturating_sub(1);
        put_counters(txn, &c)?;
        self.logs.lock().expect("logs lock").remove(t);
        Ok(())
    }

    fn purge(
        &self,
        txn: &mut dyn WriteTxn,
        t: &[u8; 32],
        budget: usize,
    ) -> Result<(u64, bool), BlindError> {
        let mut n = 0u64;
        let left = |n: u64| budget.saturating_sub(n as usize);
        let p = record::records_prefix(t);
        for (k, v) in txn.range(&p, &record::prefix_end(&p), left(n))? {
            let r = record::decode_record(&v)?;
            let kind = Kind::from_code(k[33]).ok_or(StoreError::Corrupt)?;
            let key = record::array32(&k[34..])?;
            remove_record(txn, t, None, kind, &key, &r)?;
            n += 1;
        }
        let p = record::log_prefix(t);
        for (k, _) in txn.range(&p, &record::prefix_end(&p), left(n))? {
            txn.delete(&k)?;
            n += 1;
        }
        let p = record::tenant_slots_prefix(t);
        for (k, _) in txn.range(&p, &record::prefix_end(&p), left(n))? {
            let mut l = [0u8; 5];
            l.copy_from_slice(&k[33..]);
            match load_slot(txn, &l)? {
                Some(s) => remove_slot(txn, &l, &s)?,
                None => txn.delete(&k)?,
            }
            n += 1;
        }
        let p = record::tenant_boxes_prefix(t);
        for (k, _) in txn.range(&p, &record::prefix_end(&p), left(n))? {
            let b = record::array32(&k[33..])?;
            txn.delete(&k)?;
            txn.delete(&record::box_key(&b))?;
            txn.put(&record::release_key(&b), &[])?;
            n += 1;
        }
        Ok((n, left(n) > 0))
    }

    /// The instance's key, for tests and the server's `identity` command.
    pub fn instance_key(&self) -> PublicKey {
        self.instance.public()
    }

    /// Tenants not being deleted.
    pub fn tenant_count(&self) -> Result<u64, BlindError> {
        let mut c = Counters::default();
        self.store.read(&mut |txn| {
            c = match txn.get(record::COUNTERS_KEY)? {
                Some(v) => record::decode_counters(&v)?,
                None => Counters::default(),
            };
            Ok(())
        })?;
        Ok(c.tenants)
    }
}
