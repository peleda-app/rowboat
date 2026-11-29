//! The outbox through the drop mailbox (BLIND.md, "What it stores"; LINK.md, "Blind node").
//!
//! When no node that leads an account is reachable, a node parks the command it issued (already
//! signed and sealed to the account's resource by `baton-command`) in the account's outbox box on
//! the drop service beside the instance, sealed once more under the account's key together with
//! the id of the issuer's own reply box and that box's writer seed. The node that leads the
//! account drains the box, runs each command through its [`Handler`] (the node's command path,
//! which claims a `cmdkey` record once per command and answers a repeat from that record, so a
//! command runs at most once also when it is delivered twice or drained by two nodes across a
//! takeover) and puts the answer, sealed under the account's key, in the issuer's reply box; the
//! issuer collects it with [`Replies`] and settles the command ([`Settle`]).
//!
//! Boxes: one outbox per account and key epoch, its reader and writer keys derived from the
//! account's key (any node that may lead or read the account derives them; nobody else), and one
//! reply box per node and tenant for every account and epoch, its reader key and writer seed
//! derived from the node's own secret seed. A tenant holds accounts × live epochs + nodes boxes.
//! The instance reserves each box for the tenant with its reader key's consent, and its gate
//! refuses any other creation.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use baton_identity::PublicKey;
use baton_mailbox::{
    Admission, BoxId, BoxKey, BoxPolicy, BoxRole, Mailbox, MailboxError, MessageId,
};
use bytes::Bytes;
use rowboat_blind::BlindError;
use rowboat_blind::wire::{RESERVE_CONTEXT, reserve_message};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::drafts::decode_exact;
use crate::{BlindClient, ClientError, Sealer};

const PARKED_PURPOSE: &str = "rowboat/blind/outbox/1";
const SETTLE_PURPOSE: &str = "rowboat/blind/settle/1";
const READER_SEED: &str = "rowboat/blind/outbox/reader";
const WRITER_SEED: &str = "rowboat/blind/outbox/writer";
const REPLY_SLOT: &str = "rowboat/blind/reply/slot/1";
const REPLY_WRITER: &str = "rowboat/blind/reply/writer/1";
const FORMAT: u8 = 1;
const FRAMING: usize = 288;

/// The most messages one drain or collect handles.
pub const MAX_BATCH: u32 = 64;

/// The longest queue id a parked command carries.
pub const MAX_QUEUE: usize = 64;

#[derive(Serialize, Deserialize)]
struct Parked {
    v: u8,
    scope: Vec<u8>,
    queue: String,
    reply: [u8; 32],
    writer: [u8; 32],
    command: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Settlement {
    v: u8,
    scope: Vec<u8>,
    queue: String,
    reply: Vec<u8>,
}

/// What the owner's command path made of a parked command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ran {
    /// The answer to carry back to the issuer (a signed result or a refusal), also for a command
    /// that ran before (answered from its record).
    Answered(Vec<u8>),
    /// Not now: this node does not lead the account (any more), its log must catch up, or its
    /// storage failed. The command stays in the box.
    Later,
}

/// The owner's command path.
///
/// Guarantees an implementation must give: a command reaches the provider at most once per
/// `queue` id, whoever drains it and however often it is delivered (a `cmdkey` record claimed
/// before running, answered from on a repeat, moved with the account across a handover or
/// takeover); a node that does not lead the account answers [`Ran::Later`]. The outbox itself
/// does not keep two drainers apart: deduplication is the handler's.
#[async_trait]
pub trait Handler: Send + Sync {
    /// Runs or answers the parked command `command` issued with the queue id `queue`.
    async fn run(&self, queue: &str, command: &[u8]) -> Ran;
}

/// The issuer's side of settling.
///
/// Guarantees an implementation must give: an answer for a queue id that is already settled, or
/// that this node does not know (any more), is taken (`true`), since answers arrive more than
/// once (a command parked twice, two drainers, a crash before an acknowledgement) and an answer
/// not taken stops the collect.
#[async_trait]
pub trait Settle: Send + Sync {
    /// The owner's answer `reply` to the command this node issued with `queue` for the account
    /// `scope`. Returns whether the answer was taken (checked and recorded, or already settled);
    /// an answer not taken stays in the reply box for the next collect.
    async fn settle(&self, scope: &[u8], queue: &str, reply: &[u8]) -> bool;
}

/// What a drain did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Drained {
    /// Commands answered (run now or answered from their record).
    pub answered: u32,
    /// Messages that did not open or broke the form, removed.
    pub dropped: u32,
    /// Commands left for later.
    pub left: u32,
    /// Answered commands whose issuer's reply box is gone, full or refused this writer (counted
    /// in `answered`; the issuer learns the outcome from the account's journal).
    pub undelivered: u32,
}

/// What a collect did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Collected {
    /// Answers settled.
    pub settled: u32,
    /// Messages that did not open under any account given or broke the form, removed.
    pub dropped: u32,
    /// Answers left for later.
    pub left: u32,
}

enum Answer {
    Delivered,
    Undelivered,
    Retry,
}

fn keyed(seed: &[u8; 32], context: &str, tenant: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(seed);
    h.update(&(context.len() as u32).to_be_bytes());
    h.update(context.as_bytes());
    h.update(tenant);
    *h.finalize().as_bytes()
}

async fn reserve_and_create(
    client: &BlindClient,
    mailbox: &dyn Mailbox,
    reader: &BoxKey,
    id: &BoxId,
    writers: Vec<PublicKey>,
    reading: bool,
) -> Result<bool, ClientError> {
    let realm = client.info().realm.clone();
    let consent = reader.sign(
        RESERVE_CONTEXT,
        &reserve_message(&realm, &client.tenant(), id.as_bytes()),
    );
    match client
        .reserve_box(*id.as_bytes(), reader.public(), consent)
        .await
    {
        Ok(()) => {}
        Err(ClientError::Refused(BlindError::Lapsed | BlindError::Suspended)) if reading => {
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    let policy = BoxPolicy::new(reader.public(), writers);
    match mailbox.create(id, &policy, reader, &Admission::None).await {
        Ok(()) | Err(MailboxError::Exists) => Ok(true),
        Err(_) => Err(ClientError::Mailbox),
    }
}

/// This node's reply box on one instance: the answers to every command it parked, for every
/// account and key epoch.
///
/// Guarantees: one box per node and tenant, its reader key and writer seed derived from the
/// node's own secret seed, so nobody else takes from it and only nodes that opened one of its
/// parked commands put into it; [`Replies::collect`] opens each answer under the account it
/// names among those given, removes answers that open under none of them and stops at the first
/// answer [`Settle`] does not take. Reads go on while the tenant is lapsed or suspended.
pub struct Replies {
    client: Arc<BlindClient>,
    mailbox: Arc<dyn Mailbox>,
    reader: BoxKey,
    id: BoxId,
    writer_seed: Zeroizing<[u8; 32]>,
    ready: Mutex<bool>,
}

impl std::fmt::Debug for Replies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replies").finish_non_exhaustive()
    }
}

impl Replies {
    /// This node's reply box for the client's tenant; `own_seed` is the node's secret seed for its
    /// reply boxes ([`reply_seed`], from its secret store, never shared).
    pub fn new(client: Arc<BlindClient>, mailbox: Arc<dyn Mailbox>, own_seed: &[u8; 32]) -> Self {
        let tenant = client.tenant();
        let slot = BoxId(keyed(own_seed, REPLY_SLOT, &tenant));
        let reader = BoxKey::derive(own_seed, &slot, BoxRole::Reader);
        let id = BoxId::of_reader(&reader.public());
        let writer_seed = Zeroizing::new(keyed(own_seed, REPLY_WRITER, &tenant));
        Self {
            client,
            mailbox,
            reader,
            id,
            writer_seed,
            ready: Mutex::new(false),
        }
    }

    /// The reply box's id.
    pub fn box_id(&self) -> BoxId {
        self.id
    }

    fn writer(&self) -> BoxKey {
        BoxKey::derive(&self.writer_seed, &self.id, BoxRole::Writer)
    }

    async fn ensure(&self, reading: bool) -> Result<(), ClientError> {
        let mut ready = self.ready.lock().await;
        if !*ready {
            *ready = reserve_and_create(
                &self.client,
                &*self.mailbox,
                &self.reader,
                &self.id,
                vec![self.writer().public()],
                reading,
            )
            .await?;
        }
        Ok(())
    }

    /// Forgets that the box exists (after the drop service lost it): the next step reserves and
    /// creates it again.
    pub async fn reset(&self) {
        *self.ready.lock().await = false;
    }

    /// Collects the owners' answers to commands this node parked and settles each through
    /// `settle`, oldest first. `accounts` are the scopes and sealers of every account this node
    /// parks commands for: an answer that opens under none of them is removed.
    pub async fn collect(
        &self,
        accounts: &[(&[u8], &Sealer)],
        settle: &dyn Settle,
    ) -> Result<Collected, ClientError> {
        self.ensure(true).await?;
        let messages = match self
            .mailbox
            .take(&self.id, &self.reader, None, MAX_BATCH, Duration::ZERO)
            .await
        {
            Ok(m) => m,
            Err(MailboxError::UnknownBox) => {
                self.reset().await;
                return Ok(Collected::default());
            }
            Err(e) => return Err(e.into()),
        };
        let mut out = Collected::default();
        let mut done: Option<MessageId> = None;
        let total = messages.len() as u32;
        for m in messages {
            let opened = accounts.iter().find_map(|(scope, sealer)| {
                sealer
                    .open(SETTLE_PURPOSE, self.id.as_bytes(), &m.bytes)
                    .ok()
                    .and_then(|plain| decode_exact::<Settlement>(&plain))
                    .filter(|s| s.v == FORMAT && s.scope == *scope)
            });
            let Some(s) = opened else {
                out.dropped += 1;
                done = Some(m.id);
                continue;
            };
            if !settle.settle(&s.scope, &s.queue, &s.reply).await {
                break;
            }
            out.settled += 1;
            done = Some(m.id);
        }
        out.left = total - out.settled - out.dropped;
        if let Some(up_to) = done {
            self.mailbox.ack(&self.id, &self.reader, up_to).await?;
        }
        Ok(out)
    }

    /// Gives the reply box up (the node leaves the group or turns blind sync off).
    pub async fn release(&self) -> Result<(), ClientError> {
        release(&self.client, &*self.mailbox, &self.id, &self.reader).await?;
        self.reset().await;
        Ok(())
    }
}

async fn release(
    client: &BlindClient,
    mailbox: &dyn Mailbox,
    id: &BoxId,
    reader: &BoxKey,
) -> Result<(), ClientError> {
    match mailbox.delete_box(id, reader).await {
        Ok(()) | Err(MailboxError::UnknownBox) => {}
        Err(e) => return Err(e.into()),
    }
    match client.release_box(*id.as_bytes()).await {
        Ok(()) | Err(ClientError::Refused(BlindError::NotFound)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// One account's outbox on one instance at one key epoch, as one node sees it.
///
/// Box ids and keys derive from the sealer's current epoch, so a parked command and its answer
/// use one epoch's keys throughout; after a rotation the owner drains the older epoch's outbox
/// too, with an outbox over `Sealer::at(older)`, and releases it ([`Outbox::release`]) once a
/// drain leaves nothing in it.
///
/// Guarantees: parked commands and answers are sealed under the account's key and bound to their
/// box, scope and queue id, so the instance and the drop service read nothing and cannot move an
/// answer to another command or account; a message that does not open is removed without
/// reaching the handler; a drain stops at the first command the handler leaves for later or
/// whose answer could not be put for a reason that may pass (the drop service busy or
/// unreachable), and acknowledges only what came before it, so nothing is lost when the owner
/// goes away mid-drain; an issuer's reply box that is gone, full or refuses the writer does not
/// stop it; a crash between running and acknowledging redelivers, and the handler answers from
/// its record. Draining goes on while the tenant is lapsed or suspended.
pub struct Outbox {
    client: Arc<BlindClient>,
    mailbox: Arc<dyn Mailbox>,
    sealer: Sealer,
    scope: Vec<u8>,
    reader: BoxKey,
    writer: BoxKey,
    id: BoxId,
    replies: Arc<Replies>,
    ready: Mutex<bool>,
}

impl std::fmt::Debug for Outbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outbox").finish_non_exhaustive()
    }
}

impl Outbox {
    /// The outbox of `scope` (an account id) sealed with `sealer` (the account's key); answers to
    /// commands this node parks go to `replies`, this node's reply box.
    pub fn new(
        client: Arc<BlindClient>,
        mailbox: Arc<dyn Mailbox>,
        sealer: Sealer,
        scope: &[u8],
        replies: Arc<Replies>,
    ) -> Self {
        let reader = BoxKey::derive(
            &sealer.derive(READER_SEED),
            &BoxId(sealer.key("outbox-slot", scope)),
            BoxRole::Reader,
        );
        let id = BoxId::of_reader(&reader.public());
        let writer = BoxKey::derive(&sealer.derive(WRITER_SEED), &id, BoxRole::Writer);
        Self {
            client,
            mailbox,
            sealer,
            scope: scope.to_vec(),
            reader,
            writer,
            id,
            replies,
            ready: Mutex::new(false),
        }
    }

    /// The outbox box's id.
    pub fn box_id(&self) -> BoxId {
        self.id
    }

    /// This node's reply box.
    pub fn replies(&self) -> &Arc<Replies> {
        &self.replies
    }

    /// The largest command one parked message carries.
    pub fn max_command(&self) -> usize {
        self.mailbox
            .limits()
            .max_message
            .saturating_sub(Sealer::OVERHEAD + FRAMING + self.scope.len())
    }

    async fn ensure(&self, reading: bool) -> Result<(), ClientError> {
        let mut ready = self.ready.lock().await;
        if !*ready {
            *ready = reserve_and_create(
                &self.client,
                &*self.mailbox,
                &self.reader,
                &self.id,
                vec![self.writer.public()],
                reading,
            )
            .await?;
        }
        Ok(())
    }

    /// Forgets that the boxes exist (after the drop service lost them): the next step reserves
    /// and creates them again.
    pub async fn reset(&self) {
        *self.ready.lock().await = false;
        self.replies.reset().await;
    }

    /// Parks `command` issued with the queue id `queue` for the account's owner. Idempotent per
    /// queue id at the owner's side: parking the same command twice runs it once.
    pub async fn park(&self, queue: &str, command: &[u8]) -> Result<(), ClientError> {
        if queue.is_empty() || queue.len() > MAX_QUEUE {
            return Err(ClientError::Sealed);
        }
        if command.len() > self.max_command() {
            return Err(ClientError::TooLarge);
        }
        self.replies.ensure(false).await?;
        self.ensure(false).await?;
        let plain = Zeroizing::new(
            postcard::to_stdvec(&Parked {
                v: FORMAT,
                scope: self.scope.clone(),
                queue: queue.to_owned(),
                reply: *self.replies.id.as_bytes(),
                writer: *self.replies.writer_seed,
                command: command.to_vec(),
            })
            .expect("parked commands encode"),
        );
        let sealed = self.sealer.seal(PARKED_PURPOSE, self.id.as_bytes(), &plain);
        match self
            .mailbox
            .put(&self.id, &self.writer, Bytes::from(sealed))
            .await
        {
            Ok(_) => Ok(()),
            Err(MailboxError::UnknownBox) => {
                self.reset().await;
                Err(ClientError::Mailbox)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn open_parked(&self, bytes: &[u8]) -> Option<Parked> {
        let plain = self
            .sealer
            .open(PARKED_PURPOSE, self.id.as_bytes(), bytes)
            .ok()?;
        let p: Parked = decode_exact(&plain)?;
        (p.v == FORMAT
            && p.scope == self.scope
            && !p.queue.is_empty()
            && p.queue.len() <= MAX_QUEUE)
            .then_some(p)
    }

    /// Runs the parked commands through `handler`, oldest first, and carries each answer to its
    /// issuer's reply box. Call only on the node that leads the account; on another node the
    /// handler answers [`Ran::Later`] and nothing is removed.
    pub async fn drain(&self, handler: &dyn Handler) -> Result<Drained, ClientError> {
        self.ensure(true).await?;
        let messages = match self
            .mailbox
            .take(&self.id, &self.reader, None, MAX_BATCH, Duration::ZERO)
            .await
        {
            Ok(m) => m,
            Err(MailboxError::UnknownBox) => {
                *self.ready.lock().await = false;
                return Ok(Drained::default());
            }
            Err(e) => return Err(e.into()),
        };
        let mut out = Drained::default();
        let mut done: Option<MessageId> = None;
        let total = messages.len() as u32;
        for m in messages {
            let Some(p) = self.open_parked(&m.bytes) else {
                out.dropped += 1;
                done = Some(m.id);
                continue;
            };
            match handler.run(&p.queue, &p.command).await {
                Ran::Later => break,
                Ran::Answered(reply) => {
                    match self.answer(&p, reply).await {
                        Answer::Retry => break,
                        Answer::Undelivered => out.undelivered += 1,
                        Answer::Delivered => {}
                    }
                    out.answered += 1;
                    done = Some(m.id);
                }
            }
        }
        out.left = total - out.answered - out.dropped;
        if let Some(up_to) = done {
            self.mailbox.ack(&self.id, &self.reader, up_to).await?;
        }
        Ok(out)
    }

    async fn answer(&self, p: &Parked, reply: Vec<u8>) -> Answer {
        let reply_id = BoxId(p.reply);
        let plain = postcard::to_stdvec(&Settlement {
            v: FORMAT,
            scope: self.scope.clone(),
            queue: p.queue.clone(),
            reply,
        })
        .expect("settlements encode");
        let sealed = self
            .sealer
            .seal(SETTLE_PURPOSE, reply_id.as_bytes(), &plain);
        let writer = BoxKey::derive(&p.writer, &reply_id, BoxRole::Writer);
        match self
            .mailbox
            .put(&reply_id, &writer, Bytes::from(sealed))
            .await
        {
            Ok(_) => Answer::Delivered,
            Err(
                MailboxError::UnknownBox
                | MailboxError::Denied
                | MailboxError::TooLarge
                | MailboxError::Quota,
            ) => Answer::Undelivered,
            Err(_) => Answer::Retry,
        }
    }

    /// Gives the outbox box up: for an older epoch's outbox once a drain left nothing in it
    /// (a command parked there later reserves it again).
    pub async fn release(&self) -> Result<(), ClientError> {
        release(&self.client, &*self.mailbox, &self.id, &self.reader).await?;
        *self.ready.lock().await = false;
        Ok(())
    }
}

/// The seed of this node's reply boxes from a secret only it holds.
pub fn reply_seed(secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key("rowboat/blind/reply-seed/1", secret))
}

pub(crate) fn fuzz(bytes: &[u8]) {
    let _ = decode_exact::<Parked>(bytes);
    let _ = decode_exact::<Settlement>(bytes);
}
