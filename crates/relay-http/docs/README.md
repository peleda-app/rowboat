# rowboat-relay-http

Implementation of `rowboat-relay` over the portal API's device routes (Hallway's portal README, "Devices and edge tickets"; QUESTIONS.md 67 there). The node's link key registers itself to the person's account once, then renews relay and blind sync tickets with requests signed by that key alone, so a headless node renews without a password. Every ticket is verified before it is kept or returned. Nothing here depends on Hallway: the wire format is written down below and in `src/wire.rs`, and `testing::MockPortal` follows the documented API for tests.

## API

- `PortalConfig::new(endpoint, signer)`: the portal's origin (`https://host[:port]`, or `http` on loopback; no path) and the pinned edge key. Tickets always verify under Peleda's edge domain (`rowboat-edge`), the one relays and the blind instance check. Defaults: relay and sync tickets (`sync`), no label, 30 s per request, `poll_budget` two minutes per call, `pending_wait` ten minutes per renewal.
- `HttpTickets::new(config, secret, group, clock) -> Result<HttpTickets, Setup>`: the source for the node whose link key's secret is `secret` (wiped on drop), in `group` (the group log's genesis hash, as 43 characters of base64url). `Setup::Endpoint` for an endpoint that is not an HTTPS origin.
- `HttpTickets::set_session(Option<PortalSession>)`: lends the source the app's portal session (`cookie` as `__Host-session=…`, `account` as `GET /api/v1/me` names it; never logged, wiped on drop). With one, `401 unknown_device` and `403 wrong_group` register the key again and renew once more.
- `HttpTickets::register(&session)`: `POST /api/v1/devices` now (kind `node`, the group, the label, the account), and forgets a believed missing entitlement. `NoEntitlement` for an invalid session or a key another account holds.
- `TicketSource::ticket(subject)` and `sync_ticket(subject)`: the relay or sync ticket for this source's key. A held ticket is returned until `rowboat_relay::renew_at` (three quarters of its window, at the latest a day before expiry); then one renewal asks for every configured service. Any other `subject` gets `NoEntitlement` without a request. Calls are serialized, so concurrent callers share one renewal.
- `with_sleep(sleep)`: how the source waits (tests advance a manual clock).
- `fuzz_answers(bytes)`: the answer decoders, for the fuzz target `portal_answers`.
- `testing` feature: `MockPortal::spawn(clock)`, the loopback portal with knobs (`Mode` for decided answers, `pending_polls`, `replay_next`, `fail_next`, `throttle_next`, the plan and the entitlement) and counters, used by this crate's and the node's tests.

## The flow

1. `POST /api/v1/tickets` with `{"group", "services": ["relay", "sync"]}`, signed (`x-hallway-key`, `-time`, `-nonce`, `-signature` over `hallway-reqsig/v1`, the method, the path, the time, the nonce and the body's SHA-256), with `Origin` and `Content-Type: application/json`. `202 {"request", "state": "pending"}` only counts when `request` is `request_id(key, nonce)` (SHA-256 over `hallway-portal/ticket-request\0` and the length-prefixed key and nonce, first 16 bytes); anything else is malformed.
2. `GET /api/v1/tickets/{request}`, signed, after `Retry-After` (1 to 60 s; 5 s when absent) until `200 {"state": "issued", "tickets", "not_granted"}`. A call polls for at most `poll_budget`; the next call resumes the same request until `pending_wait` has passed since it was asked, then asks again.
3. Each ticket is the one spelling of base64url, names a service asked for once, and passes `rowboat_relay::accept_for` for its service (signature under the pinned key and domain, window, `Subject::Node` of this key, the grant). One that fails is refused and never kept; the others are kept. A service in `not_granted` has no entitlement. An answer naming an unknown or repeated service, another request id, or a body that is not the documented JSON is refused as a whole.

| Answer | What the source does |
| --- | --- |
| `202` / `200` | as above |
| `409 replayed` | retries with a new nonce |
| `5xx`, transport errors | retries with a new nonce after 1, 2, 4 s (or `Retry-After`, at most 30 s), `ATTEMPTS` (4) in all, then `Unavailable` |
| `429` | `Unavailable`; no request before `Retry-After` |
| `401 unknown_device`, `403 wrong_group` | registers with the lent session and retries; without one, `NoEntitlement` |
| `403 no_entitlement`, `no_service_grant` | `NoEntitlement` for every service, held tickets dropped, not asked again for `DENY_MS` (an hour) unless `register` succeeds |
| `401 bad_signature`, `stale_signature`, other statuses | `Unavailable` |
| `404` on a fetch | the request is forgotten; `Unavailable` |

After a failed call no request is made before `rowboat_relay::retry_after` (one minute doubling to an hour, before a held ticket runs out) or the `Retry-After` (capped at an hour, and again never past half the time a held ticket has left), whichever is later; calls in between answer the last error. No nonce is ever sent twice. Answers are read up to 64 KiB.

## Limits and quirks

The portal allows 12 renewals per key and 30 per account an hour, 240 fetches per key; one renewal per due ticket stays far below. Tickets live at most 7 days at Peleda, so they renew after about 5¼ days (Hallway's text says half the remaining lifetime; the node's schedule is `renew_at` for every source). The group the portal stores carries no security weight: tickets carry no group, and a key re-registers under the current group with a session.

## Tests

`src/tests.rs`: the spellings (key, nonce, group), the six signed lines verified strictly and refused for another method, request ids against the documented digest, one ticket spelling, endpoint and label rules, sessions absent from `Debug`; property test that answer decoding never panics. `src/portal_tests.rs` against `MockPortal`: the conformance suite (32 concurrent callers, one renewal); registration with the session and one renewal for relay and sync; an unregistered key without a session and then `register`; a key under another group; replays retried with new nonces and no nonce sent twice; pending answers polled as `Retry-After` asks, a renewal resumed after the poll budget and given up after `pending_wait`; a lapsed entitlement at renewal and at fetch dropping every ticket; a plan without sync; tickets for another node, for the member, forged, signed under another domain, expired and with swapped grants refused and never kept; garbage, another request id, unknown and repeated services, a bad spelling and an oversized body refused; 503s retried with backoff and held back after giving up; a 429 honoured; a pending `retry_after` of `u64::MAX` and a one-day `Retry-After` held back no longer than an hour, and no longer than half a held ticket's remaining time; tickets kept until renewal is due and renewed before expiry; a stranger key causing no request; a clock off by two minutes; sync turned off. The node's `tests/portal_tickets.rs` runs the source inside a node.
