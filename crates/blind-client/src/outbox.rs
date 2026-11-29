//! The outbox through the drop mailbox (BLIND.md, "What it stores"; LINK.md, "Blind node").
//!
//! When no node that leads an account is reachable, a node parks the command it issued (already
//! signed and sealed to the account's resource by `baton-command`) in the account's outbox box on
//! the drop service beside the instance, sealed once more under the account's key together with
//! the id of the issuer's own reply box. The node that leads the account drains the box, runs each
//! command through its [`Handler`] (the node's command path, which claims a `cmdkey` record once
//! per command and answers a repeat from that record, so a command runs at most once also when it
//! is delivered twice or drained by two nodes across a takeover) and puts the sealed answer in the
//! issuer's reply box; the issuer collects it and settles the command ([`Settle`]).
//!
//! Keys: the outbox box's reader and writer keys derive from the account's key (any node that may
//! lead or read the account derives them; nobody else), the reply box's reader key from the
//! issuer's own secret seed, its writer from the account's key. The instance reserves each box for
//! the tenant with its reader key's consent, and its gate refuses any other creation.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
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
const REPLY_WRITER_SEED: &str = "rowboat/blind/reply/writer";
const FORMAT: u8 = 1;
const FRAMING: usize = 256;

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
/// takeover); a node that does not lead the account answers [`Ran::Later`].
#[async_trait]
pub trait Handler: Send + Sync {
    /// Runs or answers the parked command `command` issued with the queue id `queue`.
    async fn run(&self, queue: &str, command: &[u8]) -> Ran;
}

/// The issuer's side of settling.
#[async_trait]
pub trait Settle: Send + Sync {
    /// The owner's answer `reply` to the command this node issued with `queue`. Returns whether
    /// the answer was taken (checked and recorded); an answer not taken stays in the reply box
    /// for the next collect.
    async fn settle(&self, queue: &str, reply: &[u8]) -> bool;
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
    /// Answered commands whose issuer's reply box is gone or refused this account's writer
    /// (counted in `answered`; the issuer learns the outcome from the account's journal).
    pub undelivered: u32,
}

/// What a collect did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Collected {
    /// Answers settled.
    pub settled: u32,
    /// Messages that did not open or broke the form, removed.
    pub dropped: u32,
    /// Answers left for later.
    pub left: u32,
}

enum Answer {
    Delivered,
    Undelivered,
    Retry,
}

/// One account's outbox on one instance at one key epoch, as one node sees it.
///
/// Box ids and keys derive from the sealer's current epoch, so a parked command and its answer
/// use one epoch's boxes throughout; after a rotation the owner drains the older epoch's outbox
/// too, with an outbox over `Sealer::at(older)`.
///
/// Guarantees: parked commands and answers are sealed under the account's key and bound to their
/// box, scope and queue id, so the instance and the drop service read nothing and cannot move an
/// answer to another command or account; a message that does not open is removed without
/// reaching the handler; a drain stops at the first command the handler leaves for later and
/// acknowledges only what came before it, so nothing is lost when the owner goes away mid-drain;
/// a crash between running and acknowledging redelivers, and the handler answers from its record.
pub struct Outbox {
    client: Arc<BlindClient>,
    mailbox: Arc<dyn Mailbox>,
    sealer: Sealer,
    scope: Vec<u8>,
    reader: BoxKey,
    writer: BoxKey,
    id: BoxId,
    reply_reader: BoxKey,
    reply_id: BoxId,
    ready: Mutex<(bool, bool)>,
}

impl std::fmt::Debug for Outbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outbox").finish_non_exhaustive()
    }
}

fn slot(sealer: &Sealer, label: &str, scope: &[u8]) -> BoxId {
    BoxId(sealer.key(label, scope))
}

fn reply_writer(sealer: &Sealer, reply: &BoxId) -> BoxKey {
    BoxKey::derive(&sealer.derive(REPLY_WRITER_SEED), reply, BoxRole::Writer)
}

impl Outbox {
    /// The outbox of `scope` (an account id) sealed with `sealer` (the account's key); `own_seed`
    /// is this node's secret seed for its reply box (from its secret store, never shared).
    pub fn new(
        client: Arc<BlindClient>,
        mailbox: Arc<dyn Mailbox>,
        sealer: Sealer,
        scope: &[u8],
        own_seed: &[u8; 32],
    ) -> Self {
        let reader = BoxKey::derive(
            &sealer.derive(READER_SEED),
            &slot(&sealer, "outbox-slot", scope),
            BoxRole::Reader,
        );
        let id = BoxId::of_reader(&reader.public());
        let writer = BoxKey::derive(&sealer.derive(WRITER_SEED), &id, BoxRole::Writer);
        let reply_reader = BoxKey::derive(
            own_seed,
            &slot(&sealer, "reply-slot", scope),
            BoxRole::Reader,
        );
        let reply_id = BoxId::of_reader(&reply_reader.public());
        Self {
            client,
            mailbox,
            sealer,
            scope: scope.to_vec(),
            reader,
            writer,
            id,
            reply_reader,
            reply_id,
            ready: Mutex::new((false, false)),
        }
    }

    /// The outbox box's id.
    pub fn box_id(&self) -> BoxId {
        self.id
    }

    /// This node's reply box id.
    pub fn reply_box_id(&self) -> BoxId {
        self.reply_id
    }

    /// The largest command one parked message carries.
    pub fn max_command(&self) -> usize {
        self.mailbox
            .limits()
            .max_message
            .saturating_sub(Sealer::OVERHEAD + FRAMING + self.scope.len())
    }

    async fn ensure(
        &self,
        reader: &BoxKey,
        id: &BoxId,
        writers: Vec<baton_identity::PublicKey>,
    ) -> Result<(), ClientError> {
        let realm = self.client.info().realm.clone();
        let consent = reader.sign(
            RESERVE_CONTEXT,
            &reserve_message(&realm, &self.client.tenant(), id.as_bytes()),
        );
        self.client
            .reserve_box(*id.as_bytes(), reader.public(), consent)
            .await?;
        let policy = BoxPolicy::new(reader.public(), writers);
        match self
            .mailbox
            .create(id, &policy, reader, &Admission::None)
            .await
        {
            Ok(()) | Err(MailboxError::Exists) => Ok(()),
            Err(_) => Err(ClientError::Mailbox),
        }
    }

    async fn ensure_outbox(&self) -> Result<(), ClientError> {
        let mut ready = self.ready.lock().await;
        if !ready.0 {
            self.ensure(&self.reader, &self.id, vec![self.writer.public()])
                .await?;
            ready.0 = true;
        }
        Ok(())
    }

    async fn ensure_reply(&self) -> Result<(), ClientError> {
        let mut ready = self.ready.lock().await;
        if !ready.1 {
            let w = reply_writer(&self.sealer, &self.reply_id);
            self.ensure(&self.reply_reader, &self.reply_id, vec![w.public()])
                .await?;
            ready.1 = true;
        }
        Ok(())
    }

    /// Forgets that the boxes exist (after the drop service lost them): the next step reserves
    /// and creates them again.
    pub async fn reset(&self) {
        *self.ready.lock().await = (false, false);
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
        self.ensure_reply().await?;
        self.ensure_outbox().await?;
        let plain = postcard::to_stdvec(&Parked {
            v: FORMAT,
            scope: self.scope.clone(),
            queue: queue.to_owned(),
            reply: *self.reply_id.as_bytes(),
            command: command.to_vec(),
        })
        .expect("parked commands encode");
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
        self.ensure_outbox().await?;
        let messages = match self
            .mailbox
            .take(&self.id, &self.reader, None, MAX_BATCH, Duration::ZERO)
            .await
        {
            Ok(m) => m,
            Err(MailboxError::UnknownBox) => {
                self.reset().await;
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
        let writer = reply_writer(&self.sealer, &reply_id);
        match self
            .mailbox
            .put(&reply_id, &writer, Bytes::from(sealed))
            .await
        {
            Ok(_) => Answer::Delivered,
            Err(MailboxError::UnknownBox | MailboxError::Denied | MailboxError::TooLarge) => {
                Answer::Undelivered
            }
            Err(_) => Answer::Retry,
        }
    }

    /// Collects the owners' answers to commands this node parked and settles each through
    /// `settle`, oldest first; stops at the first answer `settle` does not take.
    pub async fn collect(&self, settle: &dyn Settle) -> Result<Collected, ClientError> {
        self.ensure_reply().await?;
        let messages = match self
            .mailbox
            .take(
                &self.reply_id,
                &self.reply_reader,
                None,
                MAX_BATCH,
                Duration::ZERO,
            )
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
            let opened = self
                .sealer
                .open(SETTLE_PURPOSE, self.reply_id.as_bytes(), &m.bytes)
                .ok()
                .and_then(|plain| decode_exact::<Settlement>(&plain))
                .filter(|s| s.v == FORMAT && s.scope == self.scope);
            let Some(s) = opened else {
                out.dropped += 1;
                done = Some(m.id);
                continue;
            };
            if !settle.settle(&s.queue, &s.reply).await {
                break;
            }
            out.settled += 1;
            done = Some(m.id);
        }
        out.left = total - out.settled - out.dropped;
        if let Some(up_to) = done {
            self.mailbox
                .ack(&self.reply_id, &self.reply_reader, up_to)
                .await?;
        }
        Ok(out)
    }

    /// Gives this node's reply box up (the node leaves the group or turns blind sync off).
    pub async fn release_reply(&self) -> Result<(), ClientError> {
        match self
            .mailbox
            .delete_box(&self.reply_id, &self.reply_reader)
            .await
        {
            Ok(()) | Err(MailboxError::UnknownBox) => {}
            Err(e) => return Err(e.into()),
        }
        match self.client.release_box(*self.reply_id.as_bytes()).await {
            Ok(()) | Err(ClientError::Refused(BlindError::NotFound)) => {}
            Err(e) => return Err(e),
        }
        self.reset().await;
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
