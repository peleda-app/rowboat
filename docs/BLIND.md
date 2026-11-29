# Blind sync

The blind sync service from `../hallway/docs/SERVICES.md` section 4 and `../app/docs/LINK.md` "Blind node": a multi-tenant service that stores only what the nodes of a group seal with keys it never has. It owns no account, fetches no mail, opens nothing it stores and holds no key of any group. Peleda runs it as a paid service with tickets; anyone can run the same binary for themselves without tickets.

Built 2026-11-29: the rules in `rowboat-blind` (`crates/blind`), the server `rowboat-blind` in `apps/blind` (package `rowboat-blind-server`). Not built: the node's and the app's client side (enrolling, keeping the log current, writing drafts, snapshots and cache entries, the outbox and wake boxes, the short-code pairing flow), a container image.

## What it stores

| What | How | Kept |
| --- | --- | --- |
| Draft revisions | records of kind `Draft`, the latest revision per key | up to 90 days, never evicted |
| Journal snapshots | records of kind `Snapshot` (chunked by the client above 1 MiB) | up to 30 days, never evicted |
| A light cache | records of kind `Cache` | up to 7 days, oldest first evicted within 25 % of the tenant's bytes |
| The outbox | a drop box on the drop service beside it, reserved by the tenant (`baton-mailbox`, `mailbox-drop`) | the box's policy |
| Wake requests | another reserved drop box (`baton-wake-mailbox`); devices long-poll it | the box's policy |
| Pairing rendezvous | slots with a server-chosen 40-bit locator, at most 8 messages of 4 KiB per side | at most 15 minutes |
| The group's log | the signed `baton-group` entries the members present | while the tenant lives |

Every record is opaque bytes under a 32-byte key and a revision the client chooses. Clients seal records with their resource keys (`baton-seal`) and derive record keys as keyed hashes, so the key says nothing.

## Who may use it

- **A tenant is a group,** named by the BLAKE3 hash of its genesis entry. Enrolling presents the whole log from genesis; the service verifies it (`GroupLog::verify`), refuses entries more than five minutes ahead of its clock, and requires that the log certifies **this instance's node key as a `Blind` node** and that the signer is a counting, non-blind node. The whole log fits in one enrollment: the largest request is sized for a log at its caps (`max_request` at least `max_log_bytes` plus 4 bytes per entry plus twice the overhead, checked at start). An instance may list the groups it serves (`enroll_allow`); others are `Denied` before any log is read.
- **Every request is signed** by the node's key under the context `rowboat/blind/request/1` and the operator's realm, carries a timestamp within five minutes of the service's clock and a random nonce remembered for that window (bounded in all and per tenant; full means `Busy`, never forgetting; the per-tenant share, 60,000 by default, must cover the highest request rate over twice the window, checked at start, so a tenant at its rate sees `RateLimited`, not `Busy`). A request from a counting signer that the operation refuses (`Conflict`, `Quota`, `Denied`, `Lapsed` and the like) still counts against the hourly rate and its nonce is still remembered, so failing requests are not free and a refused request cannot be replayed to succeed later. The signer must count, at the service's clock, in the tenant's stored log. Records carry revisions that must rise, and deletions leave their revision for twice the freshness window, so a request replayed after a restart cannot roll a record back.
- **The log moves forward only.** `AppendLog` skips entries the service has, refuses a fork at a known position, a gap, an entry from the future or anything that does not verify, and requires the signer to count in the extended log (so a revoked node cannot deliver its own revocation, and a new node can deliver its certificate).
- **Revoking the instance deletes the tenant.** When a log revokes this instance's certificate, or removes the member that certified it, the tenant is deleted at once (`Gone`), its drop boxes are queued for deletion in the same transaction (the gate refuses them at once, and the server's upkeep runs right away, at most once a second, to delete them from the drop store), its data is purged by the sweep, and a marker with the log head stays, so an older copy of the log can never enroll the group again. An expired certificate only suspends the tenant (log updates and usage only) until it is renewed.
- **Tickets on Peleda's instance.** With `[tickets]`, enrolling needs a `baton-ticket` ticket under Peleda's edge domain granting `service::SYNC`, for the signing node (`Subject::Node`) or its member (`Subject::Member`). Its limits (`STORAGE_BYTES`, `ITEMS`, `REQUESTS_PER_HOUR`, capped by the operator) become the tenant's. Every later request re-checks it against the installed revocation snapshot (whose number never goes down, also across restarts); an expired or revoked ticket lapses the tenant: reads, renewals and log updates still work, writes do not, and after 30 days of grace the tenant is deleted. One ticket holder has at most four tenants. A self-hosted instance runs without `[tickets]` and gives every tenant the default quota; it then must list the groups it serves (`[tenants] allow`, genesis hashes) or say `[tenants] open = true`, or it refuses to start, so an instance behind a public proxy is not open storage for any group by accident. A lapsed or suspended tenant's existing drop boxes keep working (outbox entries and wakes still pass) until the tenant is deleted after the grace period; no new box is admitted meanwhile.
- **Bounded.** Per tenant: bytes (records plus 128 bytes each), records, requests per hour, 16 boxes, 4 open slots, 4,096 log entries and 4 MiB of log (enrolled in one request; `AppendLog` carries at most 1,024 entries). Per instance: tenants, open slots, the replay cache, the verified logs in memory. A tenant nobody uses for 180 days is deleted.

## The drop service beside it

`apps/blind` serves baton's drop protocol on the same port (`/v1/info`, `/v1/request`) with the same realm. Its admission is closed except for a `BoxGate` (added to `baton-drop` for this): a box may be created only when a live, non-lapsed tenant reserved its id for its reader with `ReserveBox`. A reservation carries the box's reader key, whose id must be `BoxId::of_reader` of it, and the reader key's signature over the realm, the tenant and the box id (context `rowboat/blind/reserve/1`), so nobody squats another group's box id; the gate compares the reader the drop service passes. Such boxes get the token quotas. `ReleaseBox` and tenant deletion queue the box, and upkeep deletes it from the drop store; until then nobody, its own tenant included, can reserve it again (`Busy`), so a queued deletion is never cancelled and a fresh reservation never points at a box being deleted.

## Pairing codes

A node opens a slot and gets its locator. The code it shows is the locator (8 Crockford base32 characters) and a secret it picked (6 to 16 characters, `code::format_code`). The joiner sends only the locator; the secret is the password of the PAKE (`baton_identity::Pake`) the two run through the slot. The first joiner's key binds the slot; others are refused. The service sees the locator and the PAKE messages and can at most make one online guess per slot, as any squatter could, never an offline one; the devices still confirm fingerprints as GROUP.md says.

## What the server can see

Stated plainly, as the product must:

- **Group structure.** The stored log: member and node public keys, their roles and classes, when entries were signed, resource ids, key epoch commitments and sealed key boxes (ciphertext), recovery public keys. Group ids as the group chose them. Not any key that opens anything.
- **Who and when.** Which node key made which request, and when; the instance sees the network address of each request (it does not store it).
- **Sizes and counts.** Each record's kind, key (a meaningless hash), revision, size, time stored and time to live; usage totals; box ids and how many messages of which size pass through them and when; slot locators and message sizes.
- **Tickets.** The ticket's holder handle (pseudonymous), plan, limits and expiry.
- **Nothing else.** No mail, subject, address, draft text, contact or calendar entry, no credential, no group or resource key. A copy of the whole store leaks the items above and ciphertext (tested: `a_dump_of_the_store_reveals_no_plaintext_and_no_key`, and the server test reading both redb files).

What blind sync cannot do, by design: send push notifications with sender and subject, fetch mail while every device sleeps, or restore anything a group cannot open itself.

## Wire

`[1] ‖ postcard { head, body, signature }`, as `baton-drop`'s requests: the head names the operation, the scope (`Tenant(genesis hash)` or `Rendezvous(locator)` for a joiner), the key, the time, the nonce and the body's hash. Replies are `[1] ‖ postcard(Result<Reply, BlindError>)`. HTTP: `GET /blind/v1/info` (realm, node key, KEM key, whether tickets are needed, limits), `POST /blind/v1/request`, `POST /blind/v1/proof` (the instance's half of its blind node certificate for a member and an expiry, always class `Blind`). There is no management route.

## Tests

`crates/blind/src/tests.rs`: forged, unsigned, wrong-context, wrong-realm, bit-flipped, truncated and oversized requests; replayed, stale and future ones; a full replay cache; strangers, member keys, blind nodes and nodes of another group; logs of another group, without the instance, with the instance as another class, tampered, reordered or from the future; revoked nodes, forks, gaps; revocation of the instance and removal of its member deleting the tenant for good; suspension by an expired certificate and its renewal; tickets forged, for another subject, without the grant, expired, revoked by snapshot, capped, and the holder cap; lapse, grace and deletion; quotas, cache eviction, record size, revisions that never roll back; expiry to the millisecond, idle tenants; the hourly rate; box reservations and the gate; the rendezvous binding one joiner; the proof only for blind nodes; a store failure; a dump revealing no plaintext. `crates/blind/src/tests/review.rs` (review of 2026-11-29): a 1,500-entry log enrolling, the request bound, refused requests counting and not replayable, 5,000 requests in one window at the highest rate, the replay share bound, queued box deletions not cancelled, reservations needing the reader's consent, the enrollment allowlist, revocation queuing boxes at once; the dump test now stores a log with a sealed resource key epoch and real PAKE messages and finds no resource, KEM, recovery or node key and no pairing secret. `apps/blind/tests/service.rs`: the whole server over loopback HTTP, boxes through `mailbox-drop`, a restart, revocation removing the drop box without waiting for the upkeep interval, the files on disk, tickets and the revocation floor across restarts. Fuzz targets `blind_wire` and `blind_records` (`fuzz/`).
