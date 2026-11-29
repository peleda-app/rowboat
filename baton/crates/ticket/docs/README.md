# baton-ticket

Edge tickets, revocation snapshots, challenge presentations and the offline verifier an edge server runs. Pure library (no I/O): keys are `[u8; 32]`, times are milliseconds since the Unix epoch, services and limits are numeric codes. It names no application: every context and derived hash key starts with a `Domain` the application picks (Peleda's is `peleda-edge`, pinned in `rowboat-edge`), so the same bytes as Hallway's former `hallway-ticket` come out under Peleda's domain (shared vectors in `crates/edge/tests/vectors/edge.json`).

An edge never asks who a person is. It checks a short-lived ticket bound to a member or node key, naming the plan and the limits per service, valid from `not_before` to `expires_at` (at most 31 days). Revocations arrive as a signed snapshot with a number that only rises.

## Wire format

```
signed = postcard(Wire { body: Vec<u8>, signature: Vec<u8> })
body   = postcard(object)                 // first byte is the version
sig    = Ed25519(context || body), 64 bytes, verify_strict, non-weak key
```

| Object | Context | Max |
| --- | --- | --- |
| `Ticket` v1 | `<domain>/ticket/v1\0` | `MAX_TICKET` 1 KiB |
| `Revocations` v1 | `<domain>/revocations/v1\0` | `MAX_REVOCATIONS` 1 MiB (32 768 tickets, 16 384 holders) |
| fleet document v1 (`baton-fleet`) | `<domain>/fleet/v1\0` | 128 KiB |
| presentation (not an envelope) | `<domain>/present/v1\0` | — |

The ticket digest a presentation signs is BLAKE3 with the derived key `<domain> ticket digest v1`. A `Domain` is 1 to 32 bytes of `[a-z0-9-]`, so no context is a prefix of another (tested).

```rust
pub struct Ticket {
    pub version: u8,            // 1
    pub id: [u8; 16],           // random, the revocation handle
    pub holder: [u8; 16],       // pseudonymous holder handle
    pub subject: Subject,       // Member([u8; 32]) | Node([u8; 32])
    pub plan: String,           // [a-z0-9_-]{1,32}
    pub grants: Vec<Grant>,     // 1..=8, sorted by service, unique
    pub issued_at: u64,         // <= not_before
    pub not_before: u64,
    pub expires_at: u64,        // > not_before, at most 31 days later
}
pub struct Grant { pub service: u16, pub limits: Vec<Limit> }   // limits sorted by code, <= 8
pub struct Limit { pub code: u16, pub value: u64 }
pub struct Revocations {
    pub version: u8, pub number: u64 /* >= 1 */, pub issued_at: u64,
    pub tickets: Vec<[u8; 16]>,          // sorted, unique
    pub holders: Vec<([u8; 16], u64)>,   // (holder, before): tickets issued before `before`
}
```

Service codes (`service::RELAY` 1, `PUSH` 2, `SYNC` 3, `TIMESLOT` 4, `SHARE` 5, `AI` 6) and limit codes (`limit::RATE_BYTES_PER_SEC`, `MONTHLY_BYTES`, `STORAGE_BYTES`, `REQUESTS_PER_HOUR`, `ITEMS`) are numbers so an unknown one never invalidates a ticket on an older edge.

## API

| Item | Guarantees |
| --- | --- |
| `Domain::new(name)` | 1–32 bytes of `[a-z0-9-]`; `ticket_context`, `revocations_context`, `present_context`, `context(kind)`, `derive_context(purpose)` |
| `verify_ticket(domain, bytes, signer, now)` | in order: valid non-weak signer key, size, envelope without trailing bytes, strict signature over the ticket context, version, body without trailing bytes, `Ticket::check`, `not_before <= now + 5 min`, `now < expires_at` |
| `verify_ticket_for(domain, bytes, signer, subject, now)` | the same, then `WrongSubject` for any other subject (a member ticket never admits the same key as a node) |
| `verify_revocations(domain, bytes, signer)` | envelope, version, `Revocations::check`; no ordering against what an edge holds |
| `Verifier::new(domain, signer)` / `with_floor(domain, signer, floor)` | pinned key; `floor` is the number the edge last persisted |
| `Verifier::install_revocations(bytes)` | installs only a verified snapshot with a number above the held one (`New`); the same snapshot again is `Unchanged`; a lower number (or below the floor) is `Rollback`; the same number with other content is `Conflict`; a refusal changes nothing |
| `Verifier::check(bytes, subject, service, now)` | signature and window, then `WrongSubject`, `Revoked`, `NoGrant`; returns an `Admission` (ticket id, holder, plan, the grant, expiry) |
| `presentation_message(domain, ticket, challenge, audience)` / `verify_presentation` | for transports that prove nothing: the subject key signs the context, the ticket digest, the edge's random 32-byte challenge and the edge's name; a signature for another challenge, edge or ticket fails |
| `Verifier::check_presented(...)` | the presentation, then `check` |
| `encode_ticket_body`, `encode_revocations_body` | what every signer signs; refuse what verifiers refuse for shape |
| `sign_ticket(domain, key, ticket)`, `sign_revocations(domain, key, snapshot)` | the signed bytes an issuer hands out, after the encode checks (the signing half of Hallway's `EdgeSigner`, for tests and issuers that hold the key in memory) |
| `envelope::{open, envelope, signed_message, verifying_key}` | the shared envelope, also used by `baton-fleet` |

`TicketError`'s `Display` names the failure only.

## Tests

Unit and property tests in `src/tests.rs` (round trips, every bit flip and truncation refused, `revokes` against a linear scan, the installed number never going down, domains and prefix-free contexts, a ticket of one domain refused under another) and attacks in `tests/attacks.rs` (forged, edited, expired, future, another subject, a member/node kind swap, replayed presentations, wrong contexts in both directions, a rolled-back snapshot, a floor after restart, a conflicting snapshot, malleated signatures, weak keys, trailing bytes, oversized input, unknown versions, an over-long window signed by a buggy signer). Fuzz targets: `ticket_verify`, `revocations_verify` (`baton/fuzz`).
