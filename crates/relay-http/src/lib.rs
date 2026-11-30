//! [`TicketSource`] over the portal API's device routes (Hallway's portal, "Devices and edge
//! tickets"): the node's link key registers itself to the signed-in account once, then renews its
//! relay and blind sync tickets with requests signed by that key alone, fetches the result when
//! control decided it, and keeps a ticket only after [`rowboat_relay::accept_for`] verified it
//! under the pinned edge key, bound to exactly this key, granting its service.
//!
//! One renewal serves both services; concurrent callers share it. Failures back off with
//! [`rowboat_relay::retry_after`] (or longer, as a `Retry-After` asks), a missing entitlement is
//! not asked about again for [`DENY_MS`], and no nonce is ever sent twice.

pub mod wire;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

mod http;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use baton_ticket::{Ticket, TicketError, service};
use ed25519_dalek::SigningKey;
use futures::future::BoxFuture;
use rowboat_relay::{TicketSource, TicketSourceError, accept_for, renew_at, retry_after};
use zeroize::{Zeroize, Zeroizing};

pub use http::{MAX_ANSWER, endpoint_ok};

/// The clock the source signs and checks with, milliseconds since the Unix epoch.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// How the source waits between attempts and polls (`tokio::time::sleep` by default).
pub type Sleep = Arc<dyn Fn(Duration) -> BoxFuture<'static, ()> + Send + Sync>;

/// How long a missing entitlement, an unregistered key or a plan without the service is believed
/// before the portal is asked again: one hour ([`rowboat_relay::RETRY_MAX_MS`]).
pub const DENY_MS: u64 = rowboat_relay::RETRY_MAX_MS;

/// Most attempts of one request when the portal is unreachable, failing, or answers `replayed`
/// (each attempt with a new nonce).
pub const ATTEMPTS: u32 = 4;

/// Longest wait between two attempts of one request, whatever `Retry-After` says; a longer
/// `Retry-After` ends the call and holds the next one back instead, for at most
/// [`rowboat_relay::RETRY_MAX_MS`] and never past half the time a held ticket has left.
pub const MAX_ATTEMPT_WAIT: Duration = Duration::from_secs(30);

/// Most characters of a device label.
pub const MAX_LABEL: usize = 64;

/// Where the portal is and what its tickets must verify under.
#[derive(Debug, Clone)]
pub struct PortalConfig {
    /// The portal's origin: `https://host[:port]`, or `http` on loopback (tests); no path.
    pub endpoint: String,
    /// The edge key tickets must be signed with (Peleda's, pinned by the app).
    pub signer: [u8; 32],
    /// Whether blind sync tickets are asked for with relay tickets.
    pub sync: bool,
    /// The label the device registers with (cut to [`MAX_LABEL`] characters, controls dropped).
    pub label: Option<String>,
    /// How long one HTTP request may take.
    pub timeout: Duration,
    /// How long one call keeps polling a pending renewal before it answers `Unavailable`; the
    /// next call resumes the same renewal.
    pub poll_budget: Duration,
    /// How long a renewal is followed at all before a new one is asked for (control decides in
    /// about two passes; ten minutes covers a slow pass).
    pub pending_wait: Duration,
}

impl PortalConfig {
    /// The portal at `endpoint` with tickets signed by `signer` under Peleda's edge domain,
    /// asking for relay and sync tickets, 30 s per request, polling for at most two minutes per
    /// call and ten minutes per renewal.
    pub fn new(endpoint: impl Into<String>, signer: [u8; 32]) -> Self {
        Self {
            endpoint: endpoint.into(),
            signer,
            sync: true,
            label: None,
            timeout: Duration::from_secs(30),
            poll_budget: Duration::from_secs(120),
            pending_wait: Duration::from_secs(600),
        }
    }
}

/// The signed-in portal session the app lends the node for registering its key: the session
/// cookie as `name=value` and the account's id (`account` of `GET /api/v1/me`). Never logged;
/// wiped on drop.
#[derive(Clone)]
pub struct PortalSession {
    /// The cookie pair, `__Host-session=…`.
    pub cookie: String,
    /// The account the key is registered to.
    pub account: String,
}

impl Drop for PortalSession {
    fn drop(&mut self) {
        self.cookie.zeroize();
    }
}

impl std::fmt::Debug for PortalSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalSession").finish_non_exhaustive()
    }
}

/// Why the source could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Setup {
    /// The endpoint is not an `https` origin (or `http` on loopback).
    #[error("bad portal endpoint")]
    Endpoint,
    /// The HTTP stack refused to build a client.
    #[error("http client")]
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Svc {
    Relay,
    Sync,
}

impl Svc {
    fn name(self) -> &'static str {
        match self {
            Svc::Relay => "relay",
            Svc::Sync => "sync",
        }
    }

    fn code(self) -> u16 {
        match self {
            Svc::Relay => service::RELAY,
            Svc::Sync => service::SYNC,
        }
    }

    fn of(name: &str) -> Option<Self> {
        match name {
            "relay" => Some(Svc::Relay),
            "sync" => Some(Svc::Sync),
            _ => None,
        }
    }
}

type Held = (Vec<u8>, Ticket);

#[derive(Default)]
struct Slot {
    held: Option<Held>,
    fresh: bool,
    denied_until: u64,
    error: Option<TicketSourceError>,
}

#[derive(Default)]
struct State {
    relay: Slot,
    sync: Slot,
    pending: Option<([u8; 16], u64)>,
    not_before: u64,
    failures: u32,
    last: Option<TicketSourceError>,
}

impl State {
    fn slot(&mut self, s: Svc) -> &mut Slot {
        match s {
            Svc::Relay => &mut self.relay,
            Svc::Sync => &mut self.sync,
        }
    }

    fn deny(&mut self, until: u64) {
        for s in [&mut self.relay, &mut self.sync] {
            s.held = None;
            s.denied_until = until;
        }
    }
}

enum Fail {
    Unavailable(Option<u64>),
    Deny,
    Refused(TicketError),
}

enum Fetched {
    Pending(u64),
    Issued(wire::Answer),
    Gone,
}

/// Relay and blind sync tickets from the portal for one node key.
///
/// Guarantees: requests are signed by the node's link key only (the secret never leaves the
/// process and is wiped on drop); every request carries a fresh random nonce; a ticket is
/// returned and kept only after it verified under [`PortalConfig::signer`] and
/// Peleda's edge domain (the one relays and the blind instance check), bound to `Subject::Node` of this key and granting its service; a
/// held ticket is returned until [`rowboat_relay::renew_at`], then renewed; a key other than this
/// source's gets [`TicketSourceError::NoEntitlement`] without a request; calls are serialized, so
/// concurrent callers share one renewal.
pub struct HttpTickets {
    http: http::Http,
    key: SigningKey,
    public: [u8; 32],
    group: [u8; 32],
    config: PortalConfig,
    label: Option<String>,
    clock: Clock,
    sleep: Sleep,
    session: Mutex<Option<PortalSession>>,
    state: tokio::sync::Mutex<State>,
}

impl std::fmt::Debug for HttpTickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTickets")
            .field("key", &wire::key_text(&self.public))
            .finish_non_exhaustive()
    }
}

fn label_of(label: Option<&str>) -> Option<String> {
    let l: String = label?
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL)
        .collect();
    let l = l.trim().to_owned();
    (!l.is_empty()).then_some(l)
}

fn random_nonce() -> Option<[u8; 16]> {
    let mut n = [0u8; 16];
    getrandom::fill(&mut n).ok()?;
    Some(n)
}

impl HttpTickets {
    /// A source for the node whose link key's secret is `secret`, in the group `group` (the
    /// group log's genesis hash), stamping with `clock`.
    pub fn new(
        config: PortalConfig,
        secret: Zeroizing<[u8; 32]>,
        group: [u8; 32],
        clock: Clock,
    ) -> Result<Self, Setup> {
        if !endpoint_ok(&config.endpoint) {
            return Err(Setup::Endpoint);
        }
        let http = http::Http::new(&config.endpoint, config.timeout).ok_or(Setup::Client)?;
        let key = SigningKey::from_bytes(&secret);
        Ok(Self {
            http,
            public: key.verifying_key().to_bytes(),
            key,
            group,
            label: label_of(config.label.as_deref()),
            config,
            clock,
            sleep: Arc::new(|d| Box::pin(tokio::time::sleep(d))),
            session: Mutex::new(None),
            state: tokio::sync::Mutex::new(State::default()),
        })
    }

    /// The same source waiting with `sleep` (tests advance a manual clock in it).
    pub fn with_sleep(mut self, sleep: Sleep) -> Self {
        self.sleep = sleep;
        self
    }

    /// The node key requests are signed with and tickets are bound to.
    pub fn key(&self) -> [u8; 32] {
        self.public
    }

    /// Lends the source a portal session (or takes it back with `None`): with one, a key the
    /// portal does not know or knows under another group registers itself and renews again.
    pub fn set_session(&self, session: Option<PortalSession>) {
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = session;
    }

    /// Registers this key to the session's account (`POST /api/v1/devices`, signed by the key and
    /// sent with the session), and forgets a believed missing entitlement so the next call asks
    /// again. `NoEntitlement` when the session is not valid or another account holds the key;
    /// `Unavailable` when the portal failed.
    pub async fn register(&self, session: &PortalSession) -> Result<(), TicketSourceError> {
        let mut st = self.state.lock().await;
        let r = self.register_inner(session).await;
        if r.is_ok() {
            st.deny(0);
            st.not_before = 0;
            st.failures = 0;
        }
        r.map_err(|f| match f {
            Fail::Deny => TicketSourceError::NoEntitlement,
            Fail::Refused(e) => TicketSourceError::Refused(e),
            Fail::Unavailable(_) => TicketSourceError::Unavailable,
        })
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    fn backoff(attempt: u32, hint: Option<u64>) -> Duration {
        let base = Duration::from_secs(1u64 << attempt.min(4));
        base.max(Duration::from_secs(hint.unwrap_or(0)))
            .min(MAX_ATTEMPT_WAIT)
    }

    async fn signed_call(
        &self,
        post: bool,
        path: &str,
        body: Vec<u8>,
        cookie: Option<&str>,
    ) -> Result<http::Reply, http::CallError> {
        let Some(nonce) = random_nonce() else {
            return Err(http::CallError::Unreachable);
        };
        self.signed_call_with(post, path, body, cookie, nonce)
            .await
            .map(|(r, _)| r)
    }

    async fn signed_call_with(
        &self,
        post: bool,
        path: &str,
        body: Vec<u8>,
        cookie: Option<&str>,
        nonce: [u8; 16],
    ) -> Result<(http::Reply, [u8; 16]), http::CallError> {
        let method = if post { "POST" } else { "GET" };
        let mut headers: Vec<(&'static str, String)> =
            wire::sign(&self.key, method, path, &body, self.now(), &nonce).into();
        if let Some(c) = cookie {
            headers.push(("cookie", c.to_owned()));
        }
        let body = post.then_some(body);
        self.http
            .call(post, path, &headers, body)
            .await
            .map(|r| (r, nonce))
    }

    async fn register_inner(&self, session: &PortalSession) -> Result<(), Fail> {
        let body = serde_json::to_vec(&wire::Register {
            kind: "node",
            group: wire::group_text(&self.group),
            label: self.label.as_deref(),
            account: &session.account,
        })
        .map_err(|_| Fail::Unavailable(None))?;
        let mut hint = None;
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                (self.sleep)(Self::backoff(attempt - 1, hint)).await;
            }
            let reply = match self
                .signed_call(true, wire::DEVICES, body.clone(), Some(&session.cookie))
                .await
            {
                Ok(r) => r,
                Err(_) => continue,
            };
            let code = wire::refusal(&reply.body);
            match (reply.status, code.as_str()) {
                (201, _) => return Ok(()),
                (409, "replayed") => {}
                (500..=599, _) => hint = reply.retry_after,
                (401, "unauthenticated") | (409, "conflict") => return Err(Fail::Deny),
                (429, _) => return Err(Fail::Unavailable(reply.retry_after)),
                _ => return Err(Fail::Unavailable(None)),
            }
        }
        Err(Fail::Unavailable(hint))
    }

    async fn post_renewal(&self, services: &[&'static str]) -> Result<[u8; 16], Fail> {
        let body = serde_json::to_vec(&wire::Renew {
            group: wire::group_text(&self.group),
            services,
        })
        .map_err(|_| Fail::Unavailable(None))?;
        let mut registered = false;
        let mut hint = None;
        let mut attempt = 0;
        while attempt < ATTEMPTS {
            if attempt > 0 {
                (self.sleep)(Self::backoff(attempt - 1, hint)).await;
            }
            attempt += 1;
            let Some(nonce) = random_nonce() else {
                return Err(Fail::Unavailable(None));
            };
            let reply = match self
                .signed_call_with(true, wire::TICKETS, body.clone(), None, nonce)
                .await
            {
                Ok((r, _)) => r,
                Err(http::CallError::TooLarge) => return Err(Fail::Refused(TicketError::TooLarge)),
                Err(http::CallError::Unreachable) => continue,
            };
            let code = wire::refusal(&reply.body);
            match (reply.status, code.as_str()) {
                (202, _) => {
                    let answer: wire::Answer = serde_json::from_slice(&reply.body)
                        .map_err(|_| Fail::Refused(TicketError::Malformed))?;
                    let id = wire::request_id(&self.public, &nonce);
                    if answer.state != "pending" || wire::parse_request(&answer.request) != Some(id)
                    {
                        return Err(Fail::Refused(TicketError::Malformed));
                    }
                    return Ok(id);
                }
                (409, "replayed") => {}
                (500..=599, _) => hint = reply.retry_after,
                (401, "unknown_device") | (403, "wrong_group") => {
                    let session = self
                        .session
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    match session {
                        Some(s) if !registered => {
                            self.register_inner(&s).await?;
                            registered = true;
                            attempt = 0;
                        }
                        _ => return Err(Fail::Deny),
                    }
                }
                (403, "no_entitlement" | "no_service_grant") => return Err(Fail::Deny),
                (429, _) => return Err(Fail::Unavailable(reply.retry_after)),
                _ => return Err(Fail::Unavailable(None)),
            }
        }
        Err(Fail::Unavailable(hint))
    }

    async fn fetch(&self, id: &[u8; 16]) -> Result<Fetched, Fail> {
        let path = format!("{}/{}", wire::TICKETS, data_encoding::HEXLOWER.encode(id));
        let mut hint = None;
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                (self.sleep)(Self::backoff(attempt - 1, hint)).await;
            }
            let reply = match self.signed_call(false, &path, Vec::new(), None).await {
                Ok(r) => r,
                Err(http::CallError::TooLarge) => return Err(Fail::Refused(TicketError::TooLarge)),
                Err(http::CallError::Unreachable) => continue,
            };
            let code = wire::refusal(&reply.body);
            match (reply.status, code.as_str()) {
                (200 | 202, _) => {
                    let answer: wire::Answer = serde_json::from_slice(&reply.body)
                        .map_err(|_| Fail::Refused(TicketError::Malformed))?;
                    if wire::parse_request(&answer.request) != Some(*id) {
                        return Err(Fail::Refused(TicketError::Malformed));
                    }
                    return match (reply.status, answer.state.as_str()) {
                        (202, "pending") => Ok(Fetched::Pending(
                            reply
                                .retry_after
                                .or(answer.retry_after)
                                .unwrap_or(5)
                                .min(rowboat_relay::RETRY_MAX_MS / 1000),
                        )),
                        (200, "issued") => Ok(Fetched::Issued(answer)),
                        _ => Err(Fail::Refused(TicketError::Malformed)),
                    };
                }
                (404, _) => return Ok(Fetched::Gone),
                (500..=599, _) => hint = reply.retry_after,
                (401, "unknown_device") => return Err(Fail::Deny),
                (403, "no_entitlement" | "no_service_grant") => return Err(Fail::Deny),
                (429, _) => return Err(Fail::Unavailable(reply.retry_after)),
                _ => return Err(Fail::Unavailable(None)),
            }
        }
        Err(Fail::Unavailable(hint))
    }

    fn take(&self, st: &mut State, asked: &[Svc], answer: wire::Answer) -> Result<(), Fail> {
        let mut seen: Vec<Svc> = Vec::new();
        let mut accepted: Vec<(Svc, Result<Held, TicketSourceError>)> = Vec::new();
        for t in &answer.tickets {
            let s = Svc::of(&t.service).ok_or(Fail::Refused(TicketError::Malformed))?;
            if !asked.contains(&s) || seen.contains(&s) {
                return Err(Fail::Refused(TicketError::Malformed));
            }
            seen.push(s);
            let result = match wire::parse_ticket(&t.ticket) {
                None => Err(TicketSourceError::Refused(TicketError::Malformed)),
                Some(bytes) => accept_for(
                    &rowboat_edge::domain(),
                    &self.config.signer,
                    &self.public,
                    s.code(),
                    &bytes,
                    self.now(),
                )
                .map(|ticket| (bytes, ticket)),
            };
            accepted.push((s, result));
        }
        let mut denied: Vec<Svc> = Vec::new();
        for name in &answer.not_granted {
            let s = Svc::of(name).ok_or(Fail::Refused(TicketError::Malformed))?;
            if !asked.contains(&s) || seen.contains(&s) || denied.contains(&s) {
                return Err(Fail::Refused(TicketError::Malformed));
            }
            denied.push(s);
        }
        let now = self.now();
        for (s, result) in accepted {
            let slot = st.slot(s);
            match result {
                Ok(held) => {
                    slot.held = Some(held);
                    slot.fresh = true;
                    slot.denied_until = 0;
                    slot.error = None;
                }
                Err(e) => slot.error = Some(e),
            }
        }
        for s in denied {
            let slot = st.slot(s);
            slot.held = None;
            slot.denied_until = now.saturating_add(DENY_MS);
        }
        for s in asked {
            if !seen.contains(s) && st.slot(*s).denied_until <= now {
                st.slot(*s).error = Some(TicketSourceError::Refused(TicketError::Malformed));
            }
        }
        Ok(())
    }

    async fn round(&self, st: &mut State) -> Result<(), Fail> {
        let asked: Vec<Svc> = if self.config.sync {
            vec![Svc::Relay, Svc::Sync]
        } else {
            vec![Svc::Relay]
        };
        let names: Vec<&'static str> = asked.iter().map(|s| s.name()).collect();
        let wait = u64::try_from(self.config.pending_wait.as_millis()).unwrap_or(u64::MAX);
        let budget = u64::try_from(self.config.poll_budget.as_millis()).unwrap_or(u64::MAX);
        let (id, started) = match st.pending {
            Some((id, started)) if self.now().saturating_sub(started) < wait => (id, started),
            _ => {
                st.pending = None;
                let id = self.post_renewal(&names).await?;
                (id, self.now())
            }
        };
        st.pending = Some((id, started));
        let call_started = self.now();
        loop {
            match self.fetch(&id).await {
                Ok(Fetched::Issued(answer)) => {
                    st.pending = None;
                    return self.take(st, &asked, answer);
                }
                Ok(Fetched::Gone) => {
                    st.pending = None;
                    return Err(Fail::Unavailable(None));
                }
                Ok(Fetched::Pending(secs)) => {
                    let pause = Duration::from_secs(secs.clamp(1, 60));
                    let after = self
                        .now()
                        .saturating_add(u64::try_from(pause.as_millis()).unwrap_or(u64::MAX));
                    if after.saturating_sub(started) >= wait {
                        st.pending = None;
                        return Err(Fail::Unavailable(None));
                    }
                    if after.saturating_sub(call_started) > budget {
                        return Err(Fail::Unavailable(Some(secs)));
                    }
                    (self.sleep)(pause).await;
                }
                Err(Fail::Deny) => {
                    st.pending = None;
                    return Err(Fail::Deny);
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn get(&self, s: Svc, subject: &[u8; 32]) -> Result<Vec<u8>, TicketSourceError> {
        if subject != &self.public || (s == Svc::Sync && !self.config.sync) {
            return Err(TicketSourceError::NoEntitlement);
        }
        let mut st = self.state.lock().await;
        let now = self.now();
        {
            let slot = st.slot(s);
            if let Some((bytes, t)) = &slot.held {
                if now < t.expires_at && now < renew_at(t) {
                    return Ok(bytes.clone());
                }
                if now >= t.expires_at {
                    slot.held = None;
                }
            }
            if now < slot.denied_until {
                return Err(TicketSourceError::NoEntitlement);
            }
        }
        if now < st.not_before {
            return Err(st.last.clone().unwrap_or(TicketSourceError::Unavailable));
        }
        st.relay.fresh = false;
        st.sync.fresh = false;
        let result = self.round(&mut st).await;
        let now = self.now();
        let expires = st.slot(s).held.as_ref().map(|(_, t)| t.expires_at);
        let failed = |st: &mut State, e: TicketSourceError, hint: Option<u64>| {
            let hint_ms = hint
                .unwrap_or(0)
                .min(rowboat_relay::RETRY_MAX_MS / 1000)
                .saturating_mul(1000);
            let mut wait = retry_after(st.failures, now, expires).max(hint_ms);
            if let Some(e) = expires.filter(|e| *e > now) {
                wait = wait.min(((e - now) / 2).max(rowboat_relay::RETRY_MIN_MS / 4));
            }
            st.failures = st.failures.saturating_add(1);
            st.not_before = now.saturating_add(wait);
            st.last = Some(e.clone());
            Err(e)
        };
        match result {
            Ok(()) => {}
            Err(Fail::Deny) => {
                st.deny(now.saturating_add(DENY_MS));
                st.failures = 0;
                st.not_before = 0;
                return Err(TicketSourceError::NoEntitlement);
            }
            Err(Fail::Refused(e)) => return failed(&mut st, TicketSourceError::Refused(e), None),
            Err(Fail::Unavailable(hint)) => {
                return failed(&mut st, TicketSourceError::Unavailable, hint);
            }
        }
        let slot = st.slot(s);
        if slot.fresh
            && let Some((bytes, _)) = &slot.held
        {
            let bytes = bytes.clone();
            st.failures = 0;
            st.not_before = 0;
            st.last = None;
            return Ok(bytes);
        }
        if now < slot.denied_until {
            return Err(TicketSourceError::NoEntitlement);
        }
        let e = slot.error.clone().unwrap_or(TicketSourceError::Unavailable);
        failed(&mut st, e, None)
    }
}

/// Runs the decoders of the portal's answers over `bytes` (answers, refusals, request ids, ticket
/// spellings and the ticket checks), for the fuzz target. Never panics.
pub fn fuzz_answers(bytes: &[u8]) {
    let _ = wire::refusal(bytes);
    if let Ok(answer) = serde_json::from_slice::<wire::Answer>(bytes) {
        let _ = wire::parse_request(&answer.request);
        for t in &answer.tickets {
            if let (Some(s), Some(ticket)) = (Svc::of(&t.service), wire::parse_ticket(&t.ticket)) {
                let _ = accept_for(
                    &rowboat_edge::domain(),
                    &[1; 32],
                    &[2; 32],
                    s.code(),
                    &ticket,
                    1_800_000_000_000,
                );
            }
        }
        for n in &answer.not_granted {
            let _ = Svc::of(n);
        }
    }
}

#[async_trait]
impl TicketSource for HttpTickets {
    async fn ticket(&self, subject: &[u8; 32]) -> Result<Vec<u8>, TicketSourceError> {
        self.get(Svc::Relay, subject).await
    }

    async fn sync_ticket(&self, subject: &[u8; 32]) -> Result<Vec<u8>, TicketSourceError> {
        self.get(Svc::Sync, subject).await
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod portal_tests;
