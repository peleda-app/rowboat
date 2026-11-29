use ed25519_dalek::VerifyingKey;

use crate::envelope;
use crate::{
    Domain, Grant, Revocations, Subject, TicketError, revocation, ticket, verify_presentation,
};

/// What an edge learns from an admitted ticket: enough to serve and count, nothing about the
/// person.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Admission {
    /// The ticket's id.
    pub ticket: [u8; 16],
    /// The holder's pseudonymous handle, for per-holder counting.
    pub holder: [u8; 16],
    /// The plan id.
    pub plan: String,
    /// The grant for the service asked about.
    pub grant: Grant,
    /// When the ticket ends; the edge serves no longer than this.
    pub expires_at: u64,
}

/// The result of installing a snapshot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Installed {
    /// A snapshot with a higher number replaced the one held.
    New(u64),
    /// The same snapshot again; nothing changed.
    Unchanged(u64),
}

/// The offline ticket verifier an edge runs: the signer's public key and the latest revocation
/// snapshot.
///
/// Guarantees: a ticket is admitted only when its signature verifies under the pinned key and
/// the domain's ticket context, its window holds at `now`, it is for exactly the presented subject,
/// the installed snapshot does not revoke it and it grants the service asked about. The installed
/// snapshot number never goes down: a snapshot with a lower number than the one held or than the
/// floor given at construction is refused ([`TicketError::Rollback`]), one with the same number
/// and different content is refused ([`TicketError::Conflict`]), and a refused snapshot changes
/// nothing. No call does I/O; the edge persists the installed snapshot bytes and number itself.
#[derive(Clone, Debug)]
pub struct Verifier {
    domain: Domain,
    key: VerifyingKey,
    revocations: Revocations,
    floor: u64,
}

impl Verifier {
    /// A verifier for `domain` pinned to `signer` with no snapshot installed.
    /// [`TicketError::BadKey`] for a key that is not a valid, non-weak Ed25519 key.
    pub fn new(domain: &Domain, signer: &[u8; 32]) -> Result<Self, TicketError> {
        Self::with_floor(domain, signer, 0)
    }

    /// A verifier that also refuses any snapshot numbered below `floor`: an edge restarting
    /// passes the number it last persisted, so a disk restored from an old backup cannot install
    /// an older snapshot. Until a snapshot at or above the floor is installed, nothing is
    /// revoked, as before the first snapshot.
    pub fn with_floor(domain: &Domain, signer: &[u8; 32], floor: u64) -> Result<Self, TicketError> {
        Ok(Self {
            domain: domain.clone(),
            key: envelope::verifying_key(signer)?,
            revocations: Revocations::empty(),
            floor,
        })
    }

    /// The pinned signer key.
    pub fn signer(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    /// The number of the installed snapshot, 0 before the first.
    pub fn revocations_number(&self) -> u64 {
        self.revocations.number
    }

    /// Verifies a signed snapshot and installs it when its number is higher than the one held.
    /// Every check runs before anything changes (see the type's guarantees).
    pub fn install_revocations(&mut self, bytes: &[u8]) -> Result<Installed, TicketError> {
        let snapshot = revocation::verify_with(&self.domain, bytes, &self.key)?;
        let held = self.revocations.number.max(self.floor);
        if snapshot.number < held {
            return Err(TicketError::Rollback);
        }
        if snapshot.number == self.revocations.number {
            return if snapshot == self.revocations {
                Ok(Installed::Unchanged(snapshot.number))
            } else {
                Err(TicketError::Conflict)
            };
        }
        let number = snapshot.number;
        self.revocations = snapshot;
        Ok(Installed::New(number))
    }

    /// Admits a ticket for `subject` and `service` at `now`, when the transport already proved
    /// the subject key (an iroh connection proves its node key). Checks in order: signature and
    /// window ([`ticket::verify_ticket`]), the subject ([`TicketError::WrongSubject`]), the
    /// installed snapshot ([`TicketError::Revoked`]), the grant ([`TicketError::NoGrant`]).
    pub fn check(
        &self,
        bytes: &[u8],
        subject: &Subject,
        service: u16,
        now: u64,
    ) -> Result<Admission, TicketError> {
        let t = ticket::verify_with(&self.domain, bytes, &self.key, now)?;
        if &t.subject != subject {
            return Err(TicketError::WrongSubject);
        }
        if self.revocations.revokes(&t) {
            return Err(TicketError::Revoked);
        }
        let grant = t.grant(service).ok_or(TicketError::NoGrant)?.clone();
        Ok(Admission {
            ticket: t.id,
            holder: t.holder,
            plan: t.plan,
            grant,
            expires_at: t.expires_at,
        })
    }

    /// Admits a ticket presented over a transport that proves nothing: the ticket's own subject
    /// key must have signed [`crate::presentation_message`] for these bytes, the `challenge` this
    /// edge chose and its `audience` name. The edge picks a fresh random challenge for each
    /// attempt and uses it once. Then the same checks as [`Verifier::check`].
    pub fn check_presented(
        &self,
        bytes: &[u8],
        challenge: &[u8; 32],
        audience: &str,
        signature: &[u8; 64],
        service: u16,
        now: u64,
    ) -> Result<Admission, TicketError> {
        let t = ticket::verify_with(&self.domain, bytes, &self.key, now)?;
        verify_presentation(
            &self.domain,
            t.subject.key(),
            bytes,
            challenge,
            audience,
            signature,
        )?;
        self.check(bytes, &t.subject, service, now)
    }
}
