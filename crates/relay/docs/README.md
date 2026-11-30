# rowboat-relay

The contract of the relay **ticket source** and the checks and schedule every node applies to what it returns.

A node presents a relay ticket (a `baton-ticket` ticket under Peleda's domain, `rowboat-edge`) to Peleda's fleet relays, which lifts the free tier's rate cap. The source is the portal API's device renewal route in `rowboat-relay-http`; `rowboat-relay-memory` signs tickets in memory for tests and development.

## API

- `TicketSource::ticket(subject) -> Result<Vec<u8>, TicketSourceError>`: a fresh ticket for the node whose link key is `subject`.
- `TicketSourceError`: `NoEntitlement` (no subscription; retry only after the person subscribes), `Unavailable` (retry later), `Refused(TicketError)` (the node refused what came back).
- `TicketSource::sync_ticket(subject)`: a fresh blind sync ticket for the same node, passing `accept_sync`; the default answers `NoEntitlement`, for sources that issue none.
- `accept(domain, signer, subject, bytes, now) -> Result<Ticket, TicketSourceError>`: the check a node runs before keeping or presenting a ticket: `baton_ticket::verify_ticket` under the pinned signer and domain (signature, shape, window), bound to exactly `Subject::Node(subject)` (the only subject relays pay for; a member ticket for the same key bytes is refused), granting `service::RELAY`.
- `accept_sync(..)`: the same checks for a blind sync ticket (`service::SYNC`); `accept_for(.., service, ..)` for any service code.
- `renew_at(ticket)`: after three quarters of the window and no later than a day before expiry (never before the window starts): a 7-day ticket renews after 5¼ days.
- `retry_after(failures, now, expires_at)`: one minute doubling to one hour, and never past half the time a held ticket has left (at least 15 s), so the last attempts come before it runs out.

## What an implementation must do

Return tickets that pass `accept` for the asking key only, answer `NoEntitlement` for a key without an entitlement, and serve many callers at once. Run `rowboat_relay::testing::ticket_source(&source, &Setup { domain, signer, entitled, stranger, now })` with the `testing` feature.

## Tests

`accept` against another device's ticket, an expired one, a forged one, another application's domain, a ticket without the relay grant and garbage; sync tickets needing the sync grant and the node subject; the default `sync_ticket`; renewal times for a week, a month and an hour; retry backoff; property tests that renewal falls inside the window and retry waits stay bounded.
