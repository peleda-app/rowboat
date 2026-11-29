# rowboat-blind-client

The node's side of blind sync ([BLIND.md](../../../docs/BLIND.md)): signed requests to an instance, enrollment, sealed drafts and journal snapshots, the outbox through drop boxes and short pairing codes. A library: the transport, the drop mailbox, time and randomness come in as `Arc<dyn Transport>`, `Arc<dyn Mailbox>`, `Clock` and `Random`; sealing uses `baton-seal` (its nonces from the operating system) and PAKE runs use `baton-identity`.

## API

| Item | Guarantees |
| --- | --- |
| `Transport` | `info`, `request`, `proof`: raw bytes to one instance, returned unchanged, never retried. `InProcess(Arc<BlindService>)` for tests and an instance in the same process; HTTP lives in the composition root |
| `BlindClient::connect(transport, realm, pin, node, tenant, clock, random)` | refuses an instance of another realm or, with `pin`, another node key (`WrongInstance`); every request signed by the node key under the realm, stamped with the client's clock and a fresh 16-byte nonce; replies bounded and decoded strictly; typed calls for every operation; `list_all` pages through a kind with a cap |
| `Joiner` | requests in a slot's rendezvous scope under a fresh ephemeral key |
| `enroll::certificate(transport, info, member, expires)` | the instance's blind node certificate, assembled from its proof and checked for class `Blind` |
| `enroll::catch_up(client, log, ticket)` | enrolls the group when the instance has no tenant, otherwise checks the instance's head is in `log` (a fork is `Refused(Log)`) and sends the entries after it in batches of 1,024; `Behind` when the instance is ahead |
| `Sealer::new(epoch, key)`, `with_older`, `at`, `epochs`, `key_at` | `[1] ‖ epoch ‖ baton-seal envelope`, bound to purpose and object; opens any epoch it holds a key of, anything else is `Sealed`; record keys are keyed BLAKE3 hashes of a label and a name |
| `drafts::DraftMirror` | `save`, `remove` (tombstone), `get`, `restore`: a revision per draft id under the scope (an account), sealed and bound to record key, scope, id and revision; a lower revision is `Superseded`; `restore` (or `restore_at_most(cap)`) returns the highest revision of every draft that opens, skipping forged, moved, relabelled and foreign records, and `truncated` when it stopped at its cap; an honest instance never brings a deleted draft back, a dishonest one can replay an older revision it kept; payloads up to `max_payload()` (the instance's record size minus framing); record keys start with 8 bytes of the account and epoch, so `restore` lists only its account; reads look under every epoch held |
| `snapshots::Snapshots` | `write(seq, bytes)`: chunks of `chunk_size()` then a manifest (sequence number, length, chunk count, BLAKE3 hash) whose revision is the sequence number; an older snapshot is `Superseded`; chunks are named by a random write id kept in the manifest, so retries, lost replies and two writers at one sequence number never share or delete each other's chunks; the previous chunks are deleted after the manifest moved. `read(floor)`: `Stale` below the floor or with a chunk missing, `Sealed` for anything that does not open or match; at most 1,024 chunks; a write deletes its own chunks only after a refusal or a newer manifest, never after an unknown outcome; reads take the newest manifest under any epoch held |
| `outbox::Outbox` | `new(client, mailbox, sealer, scope, replies)`; `park(queue, command)`: the command sealed with the issuer's reply box id and writer seed into the account's outbox box (reader and writer keys derived from the account's key, the box reserved for the tenant with the reader's consent); `drain(handler)`: oldest first through the owner's `Handler`, answers sealed under the account's key into each issuer's reply box, acknowledges only what came before the first `Ran::Later` or an answer the drop service could not take for a passing reason, drops what does not open, counts answers whose reply box is gone, full or refuses the writer as `undelivered`; one epoch's boxes per `Outbox` (drain an older epoch with `Sealer::at`, then `release` it); drain works while the tenant is lapsed or suspended |
| `outbox::Replies` | `new(client, mailbox, own_seed)`: this node's one reply box per tenant, for every account and epoch; `collect(accounts, settle)`: the answers, oldest first, each opened under the account it names among `accounts` (answers under none are removed), kept until `Settle` takes them, also while the tenant is lapsed; `release` |
| `outbox::Settle` | the issuer's side: must take (`true`) an answer for a queue id already settled or unknown, since answers arrive more than once |
| `outbox::Handler` | the owner's command path: at most once per queue id (a `cmdkey` record), answers a repeat from its record, `Later` on a node that does not lead the account; concurrent drains are kept apart by it, not by the outbox |
| `pairing::CodeInvite` | `open(client, invite, params)`, `code()`, `step()`, `cancel()`: one hello answered, the invite sealed under the CPace session over the code's secret, `Delivered` only after the joiner's key confirmation, `Failed` (slot closed, code used up) on a wrong code, a malformed message, no confirmation within `CONFIRM_MS` or the code's expiry; copies of the hello are skipped |
| `pairing::CodeJoin` | `new(transport, realm, code, ..)`, `hello()`, `poll()`: sends only the locator and the PAKE message, the same bytes again when `hello` is retried after a lost reply; returns the invite only after the inviter's confirmation checked and the invite opened; any failure is `CodeRejected` |
| `fuzz_decoders(bytes)` | every decoder of bytes from the instance, a drop box or a joiner; never panics |

`ClientError` names the kind only: `Unreachable`, `Refused(BlindError)`, `Unexpected`, `Sealed`, `TooLarge`, `WrongInstance`, `Stale`, `CodeRejected`, `Mailbox`, `TimedOut`.

## Limits

| What | Limit |
| --- | --- |
| Draft payload, snapshot chunk | the instance's `max_record` minus sealing and framing |
| Snapshot | 1,024 chunks |
| Restore | 4,096 draft records, `truncated` beyond |
| Parked command | the drop service's message size minus sealing and framing (64 KiB by default); queue ids up to 64 bytes |
| Drain, collect | 64 messages per call |
| Boxes | one outbox per account and live epoch, one reply box per node (the instance allows 16 per tenant) |
| Invite through a slot | 3 KiB |
| Code | 8 locator characters and 6 to 16 secret characters (8 by default, 40 bits) |

## Tests

`cargo nextest run --workspace -E 'package(rowboat-blind-client)'`, against the real `BlindService` and a `DropService` gated by it, on a manual clock: enrollment, catch-up, a fork and a stranger refused, another realm or pinned key refused; a draft typed while the owner is away restored days later, newer revisions winning, tombstones staying, records moved or relabelled by the instance or sealed with another key not opening, old epochs; chunked snapshots for a new device, floors, an older snapshot refused, swapped and missing chunks, expiry, a retry after a refused chunk, a manifest stored whose reply was lost, two writers at one sequence number; a restore that stops at its cap saying so; revocation of the instance; sealed values against every bit flip and truncation; the outbox with the owner offline then back (parked twice, sent once, settled back), a node that does not lead, a crash before the ack and a takeover (answered from the record), concurrent drains (every command answered and settled, the handler's record keeping it to one send), an answer not taken, a full reply box not holding up another issuer's command, a lapsed tenant draining and collecting after a restart, five accounts on three devices across a rotation within the box quota and answers of several accounts in one reply box, strangers and garbage, a box bound to another reader, revocation closing the boxes; short codes delivered, a wrong secret burning the code, a joiner that never confirms, a squatter, a hello whose reply was lost sent again, expiry, brute force of locators, bad codes and parameters; drafts, snapshots and the outbox across a key rotation; a restore reading only its own account; an answer to a reply box that is gone. Fuzz target `blind_client` in the root `fuzz/`.
