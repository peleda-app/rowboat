# rowboat-blind

The blind sync service's rules ([BLIND.md](../../../docs/BLIND.md)): tenants bound to group logs, sealed records, drop box reservations and the pairing rendezvous, over a transactional key-value seam. A service library: no I/O of its own; time, randomness and storage come in as `Clock`, `Random` and `Arc<dyn BlindStore>`. The server is `apps/blind`.

## API

| Item | Guarantees |
| --- | --- |
| `BlindService::new(store, config, instance, tickets, clock, random)` | refuses a configuration out of range (`BlindConfig::check`) |
| `BlindService::execute(raw)` / `handle(raw)` | one request: `wire::open` (size, version, envelope, body hash, operation, freshness, signature), then in one store transaction the tenant, the signer counting in its stored log, this instance's standing in that log, the ticket, the hourly rate, the operation's checks and quotas, and last the nonce. A refused request changes nothing, except that a log revoking this instance deletes the tenant (`Gone`) and queues its boxes, a ticket found lapsed records the lapse, and a request by a counting signer that the operation refused still counts against the hourly rate with its nonce remembered. Never panics on any input |
| `BlindService::box_admits(box_id, reader)` | true only for a box reserved for that reader by a tenant that is neither lapsed nor being deleted; false on a store failure |
| `BlindService::set_release_hook(hook)` | called after a request queued boxes for deletion (a release, a revocation), on the request's thread |
| `released_boxes(limit)`, `forget_released(ids)` | boxes given up or of deleted tenants, for the drop store to delete; a queued box cannot be reserved again (`Busy`) until forgotten; forgetting is idempotent |
| `sweep()` | one bounded step (`sweep_batch` keys per phase): expired records, deleted revisions and slots; purging deleted tenants; deleting tenants lapsed past `grace_ms` or idle past `idle_ms`; `more` when another step has work |
| `proof(request)` | the instance's half of a certificate for the member and expiry asked, always class `Blind`; refuses a past expiry |
| `info()`, `install_revocations(bytes)`, `revocations_number()` | what clients need; the ticket verifier's snapshot (never rolls back) and its number to persist |
| `Instance::new(identity, kem)` | the instance's node key and the KEM key its certificates carry (the caller drops the KEM secret) |
| `TicketPolicy::{Open, Required(verifier)}` | no tickets, or a `baton-ticket` verifier for `service::SYNC` |
| `wire` | `seal`, `open`, `encode_reply`/`decode_reply`, `encode_info`/`decode_info`, `encode_proof_request`/`decode_proof_request`, `reserve_message` and `RESERVE_CONTEXT` for a box reader's consent; every decoder size-checked, without trailing bytes, panic-free |
| `record` | the stored formats (`[1] ‖ postcard`) and the key layout; strict decoders |
| `code` | pairing codes: `encode_locator`, `format_code`, `parse_code` (forgiving typing, bounded input) |
| `BlindStore`, `ReadTxn`, `WriteTxn`, `MemoryStore` | the storage seam and its in-memory store (`dump()` shows what a thief of the store would see) |

`BlindError` names the kind only: `Malformed`, `TooLarge`, `Version`, `Stale`, `BadSignature`, `Replayed`, `UnknownTenant`, `Exists`, `Gone`, `NotMember`, `Log`, `Ticket`, `Lapsed`, `Suspended`, `Quota`, `RateLimited`, `Conflict`, `NotFound`, `Denied`, `Busy`, `Unavailable`.

## Store seam

A `BlindStore` keeps byte values under byte keys. `write(f)` applies all of `f`'s writes atomically and durably when it returns `Ok` and none otherwise, serialized with other writes; reads inside see the transaction's own writes; `read(f)` sees a consistent snapshot; `range(from, to, limit)` is half-open, ordered and bounded. The suite is `testing::store(&store)` (feature `testing`); `MemoryStore` runs it here, `apps/blind`'s `RedbBlindStore` there. Every rule lives once in the service over this seam.

## Limits (`BlindConfig::new`)

| Setting | Default |
| --- | --- |
| `freshness_ms` | 300,000 (±5 min) |
| `max_request`, `max_record` | 4 MiB + 24 KiB (`enroll_request_bound` of the log caps, checked), 1 MiB |
| `default_quota` | 256 MiB, 100,000 records, 36,000 requests per hour |
| `max_quota` (cap on ticket limits) | 16 GiB, 1,000,000 records, 360,000 requests per hour |
| `cache_percent` | 25 |
| `draft_ttl_ms`, `snapshot_ttl_ms`, `cache_ttl_ms` | 90, 30, 7 days |
| `max_tenants`, `max_tenants_per_holder` | 100,000, 4 |
| `max_log_entries`, `max_log_bytes`, `log_skew_ms` | 4,096, 4 MiB, 5 min |
| `max_boxes`, `max_slots_per_tenant`, `max_slots`, `max_slot_ttl_ms` | 16, 4, 65,536, 15 min |
| `grace_ms`, `idle_ms` | 30 days, 180 days |
| `replay_capacity`, `replay_per_scope` | 262,144, 60,000 (checked: covers `max_quota.requests_per_hour` over twice `freshness_ms`) |
| `enroll_allow` | `None` (any group); a set of genesis hashes limits enrollment (`Denied`) |
| `log_cache`, `sweep_batch` | 1,024, 1,024 |

## Known limits

- The replay cache is in memory: after a restart a request of the last five minutes could run once more. Puts and deletes are refused by their revision; log updates, reservations and releases are idempotent (a released box cannot be reserved again until it is deleted); usage, reads and lists return what they would anyway; a replayed `Open` opens one more slot within the tenant's cap.
- A node that was revoked in the real log but holds an older copy could enroll a group that never enrolled here, with a fork it signs from before its revocation, if the fork certifies this instance (it needs a ticket on Peleda's instance). It stores only its own data; the real group then sees `Exists` with another head in `Usage` (question 138).

## Tests

`cargo nextest run --workspace -E 'package(rowboat-blind)'`: see BLIND.md "Tests". Fuzz targets `blind_wire`, `blind_records` in the root `fuzz/` workspace.
