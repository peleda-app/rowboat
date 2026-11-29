//! Short pairing codes through the instance's rendezvous (BLIND.md, "Pairing codes").
//!
//! The inviting node opens a slot and shows a code: the slot's locator and a secret it picked
//! (`rowboat_blind::code`). The joiner sends only the locator to the instance. In the slot the
//! two run CPace over the secret: the joiner's hello carries its PAKE message and a proof of work
//! over the locator and that message; the inviter answers with its PAKE message, its key
//! confirmation and the invite sealed under the PAKE session; the joiner checks the confirmation,
//! opens the invite and confirms its side. The invite (the inviter's full pairing invite) then
//! runs the normal pairing, where CPace and the fingerprint check still decide.
//!
//! One attempt per code: the instance binds the slot to the first joiner, and the inviter answers
//! one hello only and closes the slot after a failed confirmation, a hello without its proof of
//! work, or the slot's time-to-live. The instance sees the locator and PAKE messages and can make
//! one online guess per code, never an offline one.

use std::sync::Arc;

use baton_core::Timestamp;
use baton_identity::{Pake, PakeRole, PakeSession};
use baton_seal::{Context, Key};
use rowboat_blind::BlindError;
use rowboat_blind::code::{MAX_SECRET_CHARS, MIN_SECRET_CHARS, format_code, parse_code};
use rowboat_blind::wire::Locator;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::client::Joiner;
use crate::drafts::decode_exact;
use crate::{BlindClient, ClientError, Clock, Random, Transport};

const FORMAT: u8 = 1;
const WORK: &str = "rowboat/blind/pair-work/1";
const INVITE_KEY: &str = "rowboat/blind/pair/invite";
const INVITE_PURPOSE: &str = "rowboat/blind/pair/invite/1";
const INVITER_AD: &[u8] = b"rowboat/blind/pair/inviter";
const JOINER_AD: &[u8] = b"rowboat/blind/pair/joiner";

/// The largest invite a slot carries.
pub const MAX_INVITE: usize = 3 * 1024;

/// How long the inviter waits for the joiner's confirmation after its answer.
pub const CONFIRM_MS: i64 = 60_000;

/// The most work bits a code may ask for.
pub const MAX_WORK_BITS: u8 = 24;

/// How a code is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeParams {
    /// Characters of the secret (5 bits each), within the code module's bounds. Default 8.
    pub secret_chars: usize,
    /// Leading zero bits the joiner's proof of work needs, at most [`MAX_WORK_BITS`]. Default 16.
    pub work_bits: u8,
    /// How long the slot lives; 0 or above the instance's cap means the cap. Default 10 minutes.
    pub ttl_ms: u64,
}

impl Default for CodeParams {
    fn default() -> Self {
        Self {
            secret_chars: 8,
            work_bits: 16,
            ttl_ms: 10 * 60 * 1000,
        }
    }
}

#[derive(Serialize, Deserialize)]
enum Msg {
    Hello {
        v: u8,
        work: u64,
        pake: [u8; 32],
    },
    Answer {
        v: u8,
        pake: [u8; 32],
        confirm: [u8; 32],
        invite: Vec<u8>,
    },
    Done {
        v: u8,
        confirm: [u8; 32],
    },
}

fn encode(m: &Msg) -> Vec<u8> {
    postcard::to_stdvec(m).expect("pairing messages encode")
}

fn leading_zeros(h: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

fn work_hash(locator: &Locator, pake: &[u8; 32], nonce: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(WORK);
    h.update(locator);
    h.update(pake);
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Whether `nonce` is a proof of `bits` of work over `locator` and `pake`.
pub fn work_ok(locator: &Locator, pake: &[u8; 32], nonce: u64, bits: u8) -> bool {
    leading_zeros(&work_hash(locator, pake, nonce)) >= u32::from(bits)
}

/// The first nonce proving `bits` of work over `locator` and `pake`.
pub fn solve(locator: &Locator, pake: &[u8; 32], bits: u8) -> u64 {
    let bits = bits.min(MAX_WORK_BITS);
    (0u64..)
        .find(|n| work_ok(locator, pake, *n, bits))
        .expect("a proof exists within u64")
}

fn invite_key(session: &PakeSession) -> Key {
    Key::from_bytes(*session.derive(INVITE_KEY))
}

fn start(role: PakeRole, secret: &[u8], realm: &str, locator: &Locator) -> Pake {
    let ad = match role {
        PakeRole::Initiator => JOINER_AD,
        PakeRole::Responder => INVITER_AD,
    };
    Pake::start(role, secret, realm.as_bytes(), locator, ad)
}

/// Where an inviter's code stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteStep {
    /// No joiner yet, or the joiner has not confirmed.
    Waiting,
    /// The joiner opened the invite and confirmed the key: go on with the pairing.
    Delivered,
    /// The attempt failed (wrong code, no proof of work, a malformed message) or the code
    /// expired; the slot is closed and the code is used up.
    Failed,
}

/// The inviting node's side of one short code.
///
/// Guarantees: answers at most one hello; sends the invite only sealed under a PAKE session over
/// the code's secret; ends in [`InviteStep::Delivered`] only after the joiner's key confirmation
/// checked, and in [`InviteStep::Failed`] (slot closed) on anything else, so each code allows one
/// attempt; never shows the secret in `Debug`.
pub struct CodeInvite {
    client: Arc<BlindClient>,
    locator: Locator,
    secret: Zeroizing<Vec<u8>>,
    expires_at: Timestamp,
    work_bits: u8,
    invite: Zeroizing<Vec<u8>>,
    session: Option<PakeSession>,
    answered_at: Timestamp,
    state: InviteStep,
}

impl std::fmt::Debug for CodeInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeInvite")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl CodeInvite {
    /// Opens a slot for `invite` (the full pairing invite, at most [`MAX_INVITE`] bytes) and picks
    /// the code's secret from the client's random source.
    pub async fn open(
        client: Arc<BlindClient>,
        invite: &[u8],
        params: CodeParams,
    ) -> Result<Self, ClientError> {
        if invite.len() > MAX_INVITE {
            return Err(ClientError::TooLarge);
        }
        if !(MIN_SECRET_CHARS..=MAX_SECRET_CHARS).contains(&params.secret_chars)
            || params.work_bits > MAX_WORK_BITS
        {
            return Err(ClientError::CodeRejected);
        }
        let mut secret = Zeroizing::new(vec![0u8; params.secret_chars]);
        (client.random())(&mut secret[..]);
        for b in secret.iter_mut() {
            *b &= 31;
        }
        let (locator, expires_at) = client.open_slot(params.ttl_ms).await?;
        Ok(Self {
            client,
            locator,
            secret,
            expires_at,
            work_bits: params.work_bits,
            invite: Zeroizing::new(invite.to_vec()),
            session: None,
            answered_at: Timestamp(0),
            state: InviteStep::Waiting,
        })
    }

    /// The code to show: locator and secret.
    pub fn code(&self) -> Zeroizing<String> {
        Zeroizing::new(format_code(&self.locator, &self.secret))
    }

    /// When the code ends.
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// Where it stands.
    pub fn state(&self) -> InviteStep {
        self.state
    }

    async fn fail(&mut self) -> InviteStep {
        self.state = InviteStep::Failed;
        self.session = None;
        let _ = self.client.close_slot(self.locator).await;
        InviteStep::Failed
    }

    /// Withdraws the code.
    pub async fn cancel(&mut self) {
        if self.state == InviteStep::Waiting {
            self.fail().await;
        }
    }

    /// One look at the slot: answers the joiner's hello, or checks its confirmation.
    pub async fn step(&mut self) -> Result<InviteStep, ClientError> {
        if self.state != InviteStep::Waiting {
            return Ok(self.state);
        }
        let now = (self.client.clock())();
        if now >= self.expires_at
            || (self.session.is_some() && now.0 > self.answered_at.0.saturating_add(CONFIRM_MS))
        {
            return Ok(self.fail().await);
        }
        let after = u32::from(self.session.is_some());
        let messages = match self.client.read(self.locator, after).await {
            Ok(m) => m,
            Err(ClientError::Refused(BlindError::NotFound)) => return Ok(self.fail().await),
            Err(e) => return Err(e),
        };
        let Some(first) = messages.into_iter().next() else {
            return Ok(InviteStep::Waiting);
        };
        match (self.session.is_some(), decode_exact::<Msg>(&first.bytes)) {
            (false, Some(Msg::Hello { v, work, pake })) if v == FORMAT && first.index == 0 => {
                if !work_ok(&self.locator, &pake, work, self.work_bits) {
                    return Ok(self.fail().await);
                }
                let realm = self.client.info().realm.clone();
                let own = start(PakeRole::Responder, &self.secret, &realm, &self.locator);
                let message = own.message();
                let Ok(session) = own.finish(&pake, JOINER_AD) else {
                    return Ok(self.fail().await);
                };
                let invite = baton_seal::seal(
                    &invite_key(&session),
                    Context::new(INVITE_PURPOSE, &self.locator),
                    &self.invite,
                )
                .expect("sealing with a valid key does not fail");
                let answer = encode(&Msg::Answer {
                    v: FORMAT,
                    pake: message,
                    confirm: session.confirmation(),
                    invite,
                });
                self.session = Some(session);
                self.answered_at = now;
                if let Err(e) = self.client.post(self.locator, answer).await {
                    self.fail().await;
                    return Err(e);
                }
                Ok(InviteStep::Waiting)
            }
            (true, Some(Msg::Done { v, confirm })) if v == FORMAT && first.index == 1 => {
                let ok = self
                    .session
                    .as_ref()
                    .is_some_and(|s| s.check_confirmation(&confirm).is_ok());
                if !ok {
                    return Ok(self.fail().await);
                }
                self.state = InviteStep::Delivered;
                self.session = None;
                let _ = self.client.close_slot(self.locator).await;
                Ok(InviteStep::Delivered)
            }
            _ => Ok(self.fail().await),
        }
    }
}

/// The joining node's side of a short code.
///
/// Guarantees: sends the instance only the locator, the PAKE message and the proof of work;
/// returns the invite only after the inviter's key confirmation checked and the invite opened
/// under the session, and confirms its own side only then; a wrong code is
/// [`ClientError::CodeRejected`], indistinguishable from a used, withdrawn or unknown one.
pub struct CodeJoin {
    joiner: Joiner,
    realm: String,
    pake: Option<Pake>,
    work_bits: u8,
    secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for CodeJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeJoin").finish_non_exhaustive()
    }
}

impl CodeJoin {
    /// Reads `code` as typed and prepares the attempt on the instance named `realm`;
    /// `work_bits` must match the inviter's (the app's constant).
    pub async fn new(
        transport: Arc<dyn Transport>,
        realm: &str,
        code: &str,
        work_bits: u8,
        clock: Clock,
        random: Random,
    ) -> Result<Self, ClientError> {
        let (locator, secret) = parse_code(code).ok_or(ClientError::CodeRejected)?;
        if work_bits > MAX_WORK_BITS {
            return Err(ClientError::CodeRejected);
        }
        let joiner = Joiner::connect(transport, realm, locator, clock, random).await?;
        Ok(Self {
            joiner,
            realm: realm.to_owned(),
            pake: None,
            work_bits,
            secret: Zeroizing::new(secret),
        })
    }

    /// Posts the hello with its proof of work. A slot that is gone or bound to another joiner is
    /// [`ClientError::CodeRejected`].
    pub async fn hello(&mut self) -> Result<(), ClientError> {
        let locator = self.joiner.locator();
        let pake = start(PakeRole::Initiator, &self.secret, &self.realm, &locator);
        let message = pake.message();
        let bits = self.work_bits;
        let work = tokio::task::spawn_blocking(move || solve(&locator, &message, bits))
            .await
            .map_err(|_| ClientError::TimedOut)?;
        match self
            .joiner
            .post(encode(&Msg::Hello {
                v: FORMAT,
                work,
                pake: message,
            }))
            .await
        {
            Ok(()) => {
                self.pake = Some(pake);
                Ok(())
            }
            Err(ClientError::Refused(BlindError::NotFound | BlindError::Denied)) => {
                Err(ClientError::CodeRejected)
            }
            Err(e) => Err(e),
        }
    }

    async fn abort(&self) {
        let _ = self
            .joiner
            .post(encode(&Msg::Done {
                v: FORMAT,
                confirm: [0; 32],
            }))
            .await;
    }

    /// One look for the inviter's answer: `None` while there is none, the invite once it opened.
    pub async fn poll(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, ClientError> {
        if self.pake.is_none() {
            return Err(ClientError::CodeRejected);
        }
        let messages = match self.joiner.read(0).await {
            Ok(m) => m,
            Err(ClientError::Refused(BlindError::NotFound | BlindError::Denied)) => {
                self.pake = None;
                return Err(ClientError::CodeRejected);
            }
            Err(e) => return Err(e),
        };
        let Some(first) = messages.into_iter().next() else {
            return Ok(None);
        };
        let pake = self.pake.take().expect("checked above");
        let Some(Msg::Answer {
            v,
            pake: theirs,
            confirm,
            invite,
        }) = decode_exact::<Msg>(&first.bytes)
        else {
            self.abort().await;
            return Err(ClientError::CodeRejected);
        };
        if v != FORMAT || first.index != 0 {
            self.abort().await;
            return Err(ClientError::CodeRejected);
        }
        let Ok(session) = pake.finish(&theirs, INVITER_AD) else {
            self.abort().await;
            return Err(ClientError::CodeRejected);
        };
        let locator = self.joiner.locator();
        let opened = session
            .check_confirmation(&confirm)
            .ok()
            .and_then(|()| {
                baton_seal::open(
                    &invite_key(&session),
                    Context::new(INVITE_PURPOSE, &locator),
                    &invite,
                )
                .ok()
            })
            .filter(|o| o.len() <= MAX_INVITE);
        let Some(opened) = opened else {
            self.abort().await;
            return Err(ClientError::CodeRejected);
        };
        self.joiner
            .post(encode(&Msg::Done {
                v: FORMAT,
                confirm: session.confirmation(),
            }))
            .await?;
        Ok(Some(Zeroizing::new(opened.to_vec())))
    }
}

/// Decodes a pairing message, for the fuzz target: never panics.
pub fn fuzz_message(bytes: &[u8]) {
    let _ = decode_exact::<Msg>(bytes);
}
