//! Short pairing codes through the instance's rendezvous (BLIND.md, "Pairing codes").
//!
//! The inviting node opens a slot and shows a code: the slot's locator and a secret it picked
//! (`rowboat_blind::code`). The joiner sends only the locator to the instance. In the slot the
//! two run CPace over the secret: the joiner's hello carries its PAKE message; the inviter answers
//! with its PAKE message, its key confirmation and the invite sealed under the PAKE session; the
//! joiner checks the confirmation, opens the invite and confirms its side. The invite (the
//! inviter's full pairing invite) then runs the normal pairing, where CPace and the fingerprint
//! check still decide.
//!
//! One attempt per code: the instance binds the slot to the first joiner, and the inviter answers
//! one hello only and closes the slot after a failed confirmation or the slot's time-to-live. The
//! instance sees the locator and PAKE messages and can make one online guess per code, never an
//! offline one. Nothing here stops a stranger who hits a live locator from binding the slot with
//! garbage and burning the code: the locator's 40 bits and the instance's rate limits are the
//! defense (a proof of work checked only by the inviter, after the slot is bound, cost honest
//! joiners alone and was dropped). A joiner that lost the reply to its hello sends the same bytes
//! again; the inviter skips the copies.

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
const INVITE_KEY: &str = "rowboat/blind/pair/invite";
const INVITE_PURPOSE: &str = "rowboat/blind/pair/invite/1";
const INVITER_AD: &[u8] = b"rowboat/blind/pair/inviter";
const JOINER_AD: &[u8] = b"rowboat/blind/pair/joiner";

/// The largest invite a slot carries.
pub const MAX_INVITE: usize = 3 * 1024;

/// How long the inviter waits for the joiner's confirmation after its answer.
pub const CONFIRM_MS: i64 = 60_000;

/// How a code is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeParams {
    /// Characters of the secret (5 bits each), within the code module's bounds. Default 8.
    pub secret_chars: usize,
    /// How long the slot lives; 0 or above the instance's cap means the cap. Default 10 minutes.
    pub ttl_ms: u64,
}

impl Default for CodeParams {
    fn default() -> Self {
        Self {
            secret_chars: 8,
            ttl_ms: 10 * 60 * 1000,
        }
    }
}

#[derive(Serialize, Deserialize)]
enum Msg {
    Hello {
        v: u8,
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
    /// The attempt failed (wrong code, a malformed message, no confirmation in time) or the code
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
    invite: Zeroizing<Vec<u8>>,
    hello: Vec<u8>,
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
        if !(MIN_SECRET_CHARS..=MAX_SECRET_CHARS).contains(&params.secret_chars) {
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
            invite: Zeroizing::new(invite.to_vec()),
            hello: Vec::new(),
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
        let Some(first) = messages
            .into_iter()
            .find(|m| self.session.is_none() || m.bytes != self.hello)
        else {
            return Ok(InviteStep::Waiting);
        };
        match (self.session.is_some(), decode_exact::<Msg>(&first.bytes)) {
            (false, Some(Msg::Hello { v, pake })) if v == FORMAT && first.index == 0 => {
                self.hello = first.bytes.clone();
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
            (true, Some(Msg::Done { v, confirm })) if v == FORMAT && first.index >= 1 => {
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
/// Guarantees: sends the instance only the locator and the PAKE message; returns the invite only
/// after the inviter's key confirmation checked and the invite opened under the session, and
/// confirms its own side only then; a hello sent again after a lost reply carries the same bytes;
/// a wrong code is [`ClientError::CodeRejected`], indistinguishable from a used, withdrawn or
/// unknown one.
pub struct CodeJoin {
    joiner: Joiner,
    realm: String,
    pake: Option<Pake>,
    hello: Option<Vec<u8>>,
    posted: bool,
    secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for CodeJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeJoin").finish_non_exhaustive()
    }
}

impl CodeJoin {
    /// Reads `code` as typed and prepares the attempt on the instance named `realm`.
    pub async fn new(
        transport: Arc<dyn Transport>,
        realm: &str,
        code: &str,
        clock: Clock,
        random: Random,
    ) -> Result<Self, ClientError> {
        let (locator, secret) = parse_code(code).ok_or(ClientError::CodeRejected)?;
        let joiner = Joiner::connect(transport, realm, locator, clock, random).await?;
        Ok(Self {
            joiner,
            realm: realm.to_owned(),
            pake: None,
            hello: None,
            posted: false,
            secret: Zeroizing::new(secret),
        })
    }

    /// Posts the hello; after an error that may have left it stored (the reply lost), call again:
    /// the same bytes go out. A slot that is gone or bound to another joiner is
    /// [`ClientError::CodeRejected`].
    pub async fn hello(&mut self) -> Result<(), ClientError> {
        if self.posted {
            return Ok(());
        }
        let hello = match &self.hello {
            Some(h) => h.clone(),
            None => {
                let locator = self.joiner.locator();
                let pake = start(PakeRole::Initiator, &self.secret, &self.realm, &locator);
                let h = encode(&Msg::Hello {
                    v: FORMAT,
                    pake: pake.message(),
                });
                self.pake = Some(pake);
                self.hello = Some(h.clone());
                h
            }
        };
        match self.joiner.post(hello).await {
            Ok(()) => {
                self.posted = true;
                Ok(())
            }
            Err(ClientError::Refused(BlindError::NotFound | BlindError::Denied)) => {
                self.pake = None;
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
        if self.pake.is_none() || !self.posted {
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
