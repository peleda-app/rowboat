//! [`TicketSource`] in memory: signs relay tickets with an edge key it holds, for the keys it was
//! told are entitled. What tests and development builds use until the portal API's renewal route
//! exists (Hallway's question 67).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use baton_ticket::{Domain, Grant, Limit, Subject, TICKET_VERSION, Ticket, limit, service};
use ed25519_dalek::SigningKey;
use rowboat_relay::{TicketSource, TicketSourceError};

/// The clock the source stamps tickets with, in milliseconds since the Unix epoch.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// A ticket source holding the signing key.
///
/// Guarantees: every ticket is signed under the given domain, bound to the asking key as a
/// [`Subject::Member`], grants the relay at [`MemoryTickets::RATE`] bytes per second, and runs
/// from the clock's now for the configured lifetime (capped at the format's 31 days); ids rise by
/// one per ticket; [`MemoryTickets::unavailable`] makes every call fail as a down source would.
pub struct MemoryTickets {
    domain: Domain,
    key: SigningKey,
    clock: Clock,
    lifetime_ms: u64,
    entitled: Mutex<BTreeSet<[u8; 32]>>,
    down: std::sync::atomic::AtomicBool,
    next: AtomicU64,
    issued: AtomicU64,
}

impl std::fmt::Debug for MemoryTickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryTickets")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

impl MemoryTickets {
    /// The relay rate the tickets grant, bytes per second.
    pub const RATE: u64 = 10_000_000;

    /// A source signing with `key` under `domain`, stamping with `clock`, issuing tickets valid
    /// for `lifetime_ms` (at least one millisecond, at most 31 days).
    pub fn new(domain: Domain, key: SigningKey, clock: Clock, lifetime_ms: u64) -> Self {
        Self {
            domain,
            key,
            clock,
            lifetime_ms: lifetime_ms.clamp(1, baton_ticket::MAX_TICKET_TTL_MS),
            entitled: Mutex::new(BTreeSet::new()),
            down: std::sync::atomic::AtomicBool::new(false),
            next: AtomicU64::new(1),
            issued: AtomicU64::new(0),
        }
    }

    /// The public half of the signing key, which nodes pin.
    pub fn signer(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Gives `subject` an entitlement (a subscription).
    pub fn entitle(&self, subject: [u8; 32]) {
        self.entitled.lock().expect("entitled lock").insert(subject);
    }

    /// Takes `subject`'s entitlement away.
    pub fn revoke(&self, subject: &[u8; 32]) {
        self.entitled.lock().expect("entitled lock").remove(subject);
    }

    /// Makes the source answer `Unavailable` (`true`) or work again (`false`).
    pub fn unavailable(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    /// How many tickets were issued so far.
    pub fn issued(&self) -> u64 {
        self.issued.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl TicketSource for MemoryTickets {
    async fn ticket(&self, subject: &[u8; 32]) -> Result<Vec<u8>, TicketSourceError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(TicketSourceError::Unavailable);
        }
        if !self
            .entitled
            .lock()
            .expect("entitled lock")
            .contains(subject)
        {
            return Err(TicketSourceError::NoEntitlement);
        }
        let now = (self.clock)();
        let n = self.next.fetch_add(1, Ordering::SeqCst);
        let mut id = [0u8; 16];
        id[8..].copy_from_slice(&n.to_be_bytes());
        let ticket = Ticket {
            version: TICKET_VERSION,
            id,
            holder: [0x48; 16],
            subject: Subject::Member(*subject),
            plan: "memory".into(),
            grants: vec![Grant {
                service: service::RELAY,
                limits: vec![Limit {
                    code: limit::RATE_BYTES_PER_SEC,
                    value: Self::RATE,
                }],
            }],
            issued_at: now,
            not_before: now,
            expires_at: now.saturating_add(self.lifetime_ms),
        };
        let bytes = baton_ticket::sign_ticket(&self.domain, &self.key, &ticket)
            .map_err(|_| TicketSourceError::Unavailable)?;
        self.issued.fetch_add(1, Ordering::SeqCst);
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rowboat_relay::testing::{Setup, ticket_source};

    const NOW: u64 = 1_800_000_000_000;

    fn source() -> MemoryTickets {
        MemoryTickets::new(
            Domain::new("example-edge").unwrap(),
            SigningKey::from_bytes(&[7; 32]),
            Arc::new(|| NOW),
            7 * 24 * 60 * 60 * 1000,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn conformance() {
        let s = source();
        s.entitle([3; 32]);
        let setup = Setup {
            domain: Domain::new("example-edge").unwrap(),
            signer: s.signer(),
            entitled: [3; 32],
            stranger: [4; 32],
            now: NOW,
        };
        let s: Arc<dyn TicketSource> = Arc::new(s);
        ticket_source(&s, &setup).await;
    }

    #[tokio::test]
    async fn revoking_and_outages_stop_tickets() {
        let s = source();
        s.entitle([3; 32]);
        assert!(s.ticket(&[3; 32]).await.is_ok());
        s.unavailable(true);
        assert_eq!(
            s.ticket(&[3; 32]).await,
            Err(TicketSourceError::Unavailable)
        );
        s.unavailable(false);
        s.revoke(&[3; 32]);
        assert_eq!(
            s.ticket(&[3; 32]).await,
            Err(TicketSourceError::NoEntitlement)
        );
        assert_eq!(s.issued(), 1);
    }

    #[tokio::test]
    async fn tickets_carry_the_lifetime_and_rising_ids() {
        let s = source();
        s.entitle([3; 32]);
        let d = Domain::new("example-edge").unwrap();
        let a = rowboat_relay::accept(
            &d,
            &s.signer(),
            &[3; 32],
            &s.ticket(&[3; 32]).await.unwrap(),
            NOW,
        )
        .unwrap();
        let b = rowboat_relay::accept(
            &d,
            &s.signer(),
            &[3; 32],
            &s.ticket(&[3; 32]).await.unwrap(),
            NOW,
        )
        .unwrap();
        assert_eq!(a.expires_at - a.not_before, 7 * 24 * 60 * 60 * 1000);
        assert!(b.id > a.id);
        assert_eq!(
            a.grant(service::RELAY)
                .unwrap()
                .limit(limit::RATE_BYTES_PER_SEC),
            Some(MemoryTickets::RATE)
        );
    }
}
