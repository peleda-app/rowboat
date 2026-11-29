use std::sync::Arc;

use baton_identity::{Identity, PublicKey};
use rowboat_blind::wire::{
    self, Body, Info, Kind, Listed, Locator, RecordOut, Reply, Scope, SlotMessage, Usage,
};
use rowboat_blind::{Clock, Random};

use crate::{ClientError, Transport};

fn max_reply(info: &Info) -> usize {
    info.max_record as usize + wire::OVERHEAD + 64 * 1024
}

/// One node's client of one blind sync instance for one group.
///
/// Guarantees: every request is signed by the node's key under the instance's realm (as learned
/// from [`BlindClient::connect`] and checked against the realm the caller expects), stamped with
/// the client's clock and a fresh 16-byte nonce from its random source, so the instance refuses a
/// replay and a request made for another instance; replies are size-checked and decoded strictly,
/// and a reply of the wrong shape is [`ClientError::Unexpected`]. Nothing is retried on its own.
/// Safe to share between tasks.
pub struct BlindClient {
    transport: Arc<dyn Transport>,
    info: Info,
    node: Identity,
    tenant: [u8; 32],
    clock: Clock,
    random: Random,
}

impl std::fmt::Debug for BlindClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindClient").finish_non_exhaustive()
    }
}

impl BlindClient {
    /// Reads the instance's info and refuses an instance whose realm is not `realm`, or whose
    /// node key is not `expected` when the caller pinned one (the key certified in the group's
    /// log, so another server behind the same address is refused).
    pub async fn connect(
        transport: Arc<dyn Transport>,
        realm: &str,
        expected: Option<&PublicKey>,
        node: Identity,
        tenant: [u8; 32],
        clock: Clock,
        random: Random,
    ) -> Result<Self, ClientError> {
        let raw = transport
            .info()
            .await
            .map_err(|_| ClientError::Unreachable)?;
        let info = wire::decode_info(&raw).map_err(|_| ClientError::Unreachable)?;
        if info.realm != realm || expected.is_some_and(|k| *k != info.node) {
            return Err(ClientError::WrongInstance);
        }
        Ok(Self {
            transport,
            info,
            node,
            tenant,
            clock,
            random,
        })
    }

    /// What the instance said about itself.
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// The tenant: the hash of the group's genesis entry.
    pub fn tenant(&self) -> [u8; 32] {
        self.tenant
    }

    /// This node's public key.
    pub fn node(&self) -> PublicKey {
        self.node.public()
    }

    /// The transport.
    pub fn transport(&self) -> &Arc<dyn Transport> {
        &self.transport
    }

    /// The client's clock.
    pub fn clock(&self) -> &Clock {
        &self.clock
    }

    /// The client's random source.
    pub fn random(&self) -> &Random {
        &self.random
    }

    /// The largest sealed record the instance takes.
    pub fn max_record(&self) -> usize {
        self.info.max_record as usize
    }

    /// Signs `body` for `scope` with `key` and returns the instance's reply.
    pub async fn call_as(
        &self,
        key: &Identity,
        scope: Scope,
        body: &Body,
    ) -> Result<Reply, ClientError> {
        let mut nonce = [0u8; 16];
        (self.random)(&mut nonce);
        let raw = wire::seal(&self.info.realm, key, scope, body, (self.clock)(), nonce);
        if raw.len() > self.info.max_request as usize {
            return Err(ClientError::TooLarge);
        }
        let reply = self
            .transport
            .request(raw)
            .await
            .map_err(|_| ClientError::Unreachable)?;
        wire::decode_reply(&reply, max_reply(&self.info))
            .map_err(|_| ClientError::Unreachable)?
            .map_err(ClientError::from)
    }

    /// Signs `body` for this node's tenant and returns the reply.
    pub async fn call(&self, body: &Body) -> Result<Reply, ClientError> {
        self.call_as(&self.node, Scope::Tenant(self.tenant), body)
            .await
    }

    fn usage_of(r: Reply) -> Result<Usage, ClientError> {
        match r {
            Reply::Usage(u) => Ok(u),
            _ => Err(ClientError::Unexpected),
        }
    }

    fn done(r: Reply) -> Result<(), ClientError> {
        match r {
            Reply::Done => Ok(()),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Creates the tenant from the whole log (encoded entries from genesis).
    pub async fn enroll(
        &self,
        log: Vec<Vec<u8>>,
        ticket: Option<Vec<u8>>,
    ) -> Result<Usage, ClientError> {
        Self::usage_of(self.call(&Body::Enroll { log, ticket }).await?)
    }

    /// Replaces the tenant's ticket.
    pub async fn renew(&self, ticket: Vec<u8>) -> Result<Usage, ClientError> {
        Self::usage_of(self.call(&Body::Renew { ticket }).await?)
    }

    /// Extends the instance's copy of the log with consecutive encoded entries.
    pub async fn append_log(&self, entries: Vec<Vec<u8>>) -> Result<Usage, ClientError> {
        Self::usage_of(self.call(&Body::AppendLog { entries }).await?)
    }

    /// The tenant's usage, limits and log head.
    pub async fn usage(&self) -> Result<Usage, ClientError> {
        Self::usage_of(self.call(&Body::Usage).await?)
    }

    /// Stores a sealed record above its stored revision; [`BlindError::Conflict`] when the
    /// instance holds this revision or a higher one.
    pub async fn put(
        &self,
        kind: Kind,
        key: [u8; 32],
        rev: u64,
        ttl_ms: u64,
        bytes: Vec<u8>,
    ) -> Result<(), ClientError> {
        if bytes.len() > self.max_record() {
            return Err(ClientError::TooLarge);
        }
        Self::done(
            self.call(&Body::Put {
                kind,
                key,
                rev,
                ttl_ms,
                bytes,
            })
            .await?,
        )
    }

    /// Reads a record, `None` when there is none (or it was deleted).
    pub async fn get(&self, kind: Kind, key: [u8; 32]) -> Result<Option<RecordOut>, ClientError> {
        match self.call(&Body::Get { kind, key }).await? {
            Reply::Record(r) => Ok(r),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// One page of a kind's records in key order.
    pub async fn list(
        &self,
        kind: Kind,
        after: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<Vec<Listed>, ClientError> {
        match self.call(&Body::List { kind, after, limit }).await? {
            Reply::Listed(l) => Ok(l),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Every record of a kind, page by page, at most `cap` of them.
    pub async fn list_all(&self, kind: Kind, cap: usize) -> Result<Vec<Listed>, ClientError> {
        let mut out = Vec::new();
        let mut after = None;
        loop {
            let page = self.list(kind, after, wire::MAX_LIST).await?;
            let last = page.last().map(|l| l.key);
            let full = page.len() as u32 >= wire::MAX_LIST;
            for l in page {
                if out.len() >= cap {
                    return Ok(out);
                }
                out.push(l);
            }
            match last {
                Some(k) if full && after != Some(k) => after = Some(k),
                _ => return Ok(out),
            }
        }
    }

    /// Deletes a record at a revision above the stored one.
    pub async fn delete(&self, kind: Kind, key: [u8; 32], rev: u64) -> Result<(), ClientError> {
        Self::done(self.call(&Body::Delete { kind, key, rev }).await?)
    }

    /// Reserves a drop box for the tenant with its reader's consent (`proof`).
    pub async fn reserve_box(
        &self,
        box_id: [u8; 32],
        reader: PublicKey,
        proof: baton_identity::Signature,
    ) -> Result<(), ClientError> {
        Self::done(
            self.call(&Body::ReserveBox {
                box_id,
                reader,
                proof,
            })
            .await?,
        )
    }

    /// Gives a reserved box up.
    pub async fn release_box(&self, box_id: [u8; 32]) -> Result<(), ClientError> {
        Self::done(self.call(&Body::ReleaseBox { box_id }).await?)
    }

    /// Opens a rendezvous slot: its locator and when it closes.
    pub async fn open_slot(
        &self,
        ttl_ms: u64,
    ) -> Result<(Locator, baton_core::Timestamp), ClientError> {
        match self.call(&Body::Open { ttl_ms }).await? {
            Reply::Opened {
                locator,
                expires_at,
            } => Ok((locator, expires_at)),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Closes a slot this node opened.
    pub async fn close_slot(&self, locator: Locator) -> Result<(), ClientError> {
        Self::done(self.call(&Body::Close { locator }).await?)
    }

    /// Posts to a slot as its opener.
    pub async fn post(&self, locator: Locator, bytes: Vec<u8>) -> Result<(), ClientError> {
        Self::done(self.call(&Body::Post { locator, bytes }).await?)
    }

    /// Reads the joiner's messages from `after` on, as the opener.
    pub async fn read(
        &self,
        locator: Locator,
        after: u32,
    ) -> Result<Vec<SlotMessage>, ClientError> {
        match self.call(&Body::Read { locator, after }).await? {
            Reply::Messages(m) => Ok(m),
            _ => Err(ClientError::Unexpected),
        }
    }
}

/// A joiner's view of one rendezvous slot: requests signed by an ephemeral key in the slot's
/// scope, before the joiner belongs to any group.
pub struct Joiner {
    transport: Arc<dyn Transport>,
    info: Info,
    key: Identity,
    locator: Locator,
    clock: Clock,
    random: Random,
}

impl Joiner {
    /// A joiner of the slot `locator` on the instance behind `transport`, with a fresh ephemeral
    /// key. Refuses an instance whose realm is not `realm`.
    pub async fn connect(
        transport: Arc<dyn Transport>,
        realm: &str,
        locator: Locator,
        clock: Clock,
        random: Random,
    ) -> Result<Self, ClientError> {
        let raw = transport
            .info()
            .await
            .map_err(|_| ClientError::Unreachable)?;
        let info = wire::decode_info(&raw).map_err(|_| ClientError::Unreachable)?;
        if info.realm != realm {
            return Err(ClientError::WrongInstance);
        }
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        random(&mut seed[..]);
        Ok(Self {
            transport,
            info,
            key: Identity::from_secret_bytes(&seed),
            locator,
            clock,
            random,
        })
    }

    /// The slot.
    pub fn locator(&self) -> Locator {
        self.locator
    }

    async fn call(&self, body: &Body) -> Result<Reply, ClientError> {
        let mut nonce = [0u8; 16];
        (self.random)(&mut nonce);
        let raw = wire::seal(
            &self.info.realm,
            &self.key,
            Scope::Rendezvous(self.locator),
            body,
            (self.clock)(),
            nonce,
        );
        let reply = self
            .transport
            .request(raw)
            .await
            .map_err(|_| ClientError::Unreachable)?;
        wire::decode_reply(&reply, max_reply(&self.info))
            .map_err(|_| ClientError::Unreachable)?
            .map_err(ClientError::from)
    }

    /// Posts to the slot; the first joiner's key binds it, a second gets `Denied`.
    pub async fn post(&self, bytes: Vec<u8>) -> Result<(), ClientError> {
        match self
            .call(&Body::Post {
                locator: self.locator,
                bytes,
            })
            .await?
        {
            Reply::Done => Ok(()),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Reads the opener's messages from `after` on.
    pub async fn read(&self, after: u32) -> Result<Vec<SlotMessage>, ClientError> {
        match self
            .call(&Body::Read {
                locator: self.locator,
                after,
            })
            .await?
        {
            Reply::Messages(m) => Ok(m),
            _ => Err(ClientError::Unexpected),
        }
    }
}
