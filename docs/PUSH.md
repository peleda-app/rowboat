# Push

The server side of push for Peleda v1 ([PLAN.md](PLAN.md), phase 4): the node that leads an account fetches the mail, classifies it, decides with the person's own rules and bento's notification policy what notifies, and sends each of the person's devices a sealed notification, directly over the group's link when the device is online and through its push service otherwise. Built on 2026-11-27; the app side (registering, the notification extensions, showing and deduplicating) is in `../app`. Where this document and the crates disagree, the crates' `docs/README.md` win.

## Crates

| Crate | Kind | Does |
| --- | --- | --- |
| `rowboat-push` (`crates/push`) | library | the sealed notification payload, its padding and keys, the device registration |
| `rowboat-rules` (`crates/rules`) | library | the person's rules: what never notifies, quiet hours, their time zone |
| `rowboat-group` `records` | library module | signed group records beside the group log, and their exchange |
| `rowboat-push-send` (`crates/push-send`) | contract | deliver one sealed payload to one device; conformance suite |
| `rowboat-push-send-link` | implementation | straight to an online device over the node's link |
| `rowboat-push-send-unifiedpush` | implementation | UnifiedPush and ntfy endpoints over HTTP, self-hostable |
| `rowboat-push-send-apns` | implementation | APNs, HTTP/2, ES256 provider tokens |
| `rowboat-push-send-fcm` | implementation | FCM HTTP v1, service account OAuth |
| `rowboat-push-send-null` | implementation | accepts and drops |
| `rowboat-push-send-gateway` | implementation | through a blind push gateway under a capability the device signed |
| `rowboat-push-gateway` | library | the push gateway's signed wire formats, byte-compatible with the gateway |
| `rowboat-push-mock` | test | the loopback HTTP server that plays APNs, FCM and ntfy in tests |
| `rowboat-push-gateway-mock` | test | a loopback copy of the push gateway's API |
| `rowboat-node` `push` | library module | records, the notify pipeline, the device side, the API |

## When a notification is produced

A notification is produced for new mail the node that leads the account fetched: Skein's engine journals the arrival, the follower commits it to the mail database page by page, and every committed page that added unread messages after the account's first sync reaches the pipeline with its journal checkpoint (a rebuild and the first sync never count). The node reads what it needs from its own database (mailbox role, flags, the server's receive time, tags written by the spam and category hooks, the single `From` address and display name); no message text reaches the decision.

Each node also shows its own local notifications (`NodeEvent::NewMail`) for what it follows, as before; push is for the devices that do not run, or do not follow the account, at that moment.

## Exactly one node notifies

Only the node that holds the account's lease (GROUP.md) pushes for it, so one device or server notifies for each message. Readers keep the pages they commit (at most 64 per account) in case they lead next.

The **ledger** (`rowboat/notified/{account}` in the leader's control records) holds the journal checkpoint of the last page decided, the 1,024 notification keys decided last and the **outbox** of deliveries decided and not yet made (at most 256; a delivery expires after an hour). A page is decided only when its checkpoint is above the cursor; a message only when its key ([`notify_key`]: the account and the message id, the same on every node and in every mailbox) is not in the ledger. The ledger is written before anything is delivered; a delivery leaves the outbox when it is made, when its device's registration is gone, when it expires, or when the service refuses it for good.

**Handover.** The ledger is one of the records that move with the account's state (`rowboat-sync` handover, `NODE_RECORDS`). On a cooperative handover the holder stops the pipeline for the account (waiting for its current round) before it exports the state, so the offer carries every page it decided and every delivery still owed; the next holder imports it, resumes, decides its own kept pages above the cursor and delivers the outbox. Nothing is decided twice and nothing decided is dropped. A kept page holds the ids of its arrivals, not a snapshot: they are read from the database when the page is decided. When a reader installed the head before its peers handed over the originals, a message is stored without sender, recipients or tags, which the mutes and the spam check need; a page with such an arrival waits (and the pages after it wait behind it) until skein-view fills the message, at most 60 s from when the node saw it, and past that the arrival is decided as not pushing. Each node's own `NewMail` waits the same way, per message. Holders also offer their state whenever the ledger changes (the offer's key includes the ledger's generation), and an offer under the same journal head with other state replaces the held one (it used to be refused, which left the next holder with a stale ledger and pushed messages twice: the regression test `a_newer_state_under_the_same_head_replaces_the_held_offer` and the multi-node test below found it).

**The windows that remain**, written down honestly:

- **Takeover from a vanished holder.** The next holder continues from the last offer it received. Pages the vanished holder decided and delivered after that offer are decided again: a device may get a second push for a message. The window is the time between the holder's last offer and its death (offers follow every head and ledger change within a tick, and at least every 20 ticks). Pushes carry a collapse id derived from the key (APNs `apns-collapse-id`, FCM `collapse_key`, Web Push `Topic`), so the push service replaces rather than adds, and the device drops a key it already showed.
- **Delivered but not recorded.** A crash after a service accepted a push and before the ledger dropped it from the outbox sends it once more after the restart (at least once; the same collapse and device deduplication applies).
- **A holder with no offer at all** (it leads with its own record and credentials, `can_lead_alone`) starts from its own ledger or none and decides its kept pages again; bento's 24-hour freshness bounds what can push again.
- **A full chore queue.** The follower hands pages to the node through a bounded queue of 1,024; a page that does not fit is logged and not notified.
- **Pending pages are in memory.** A reader that restarts and then leads loses the pages it kept; mail of that window does not push if the previous holder had not decided it.
- **Forked journals.** A deposed writer's dropped tail may have pushed messages the new journal then fetches again; they push again (same deduplication).

## The person's rules

The rules model ([`rowboat-rules`](../crates/rules/docs/README.md)) is what the person can say never notifies, plus when and where:

- senders (an address) and domains (with their subdomains);
- categories (a class id of bento's taxonomy, or a prefix such as `promo`);
- accounts and single mailboxes;
- aliases (an alias address; matched against the alias the node recognizes a message came through, ALIASES.md, since 2026-11-28);
- quiet hours (windows on weekdays) in a fixed UTC offset the app writes again when daylight saving changes.

The node checks the person's mutes first, then asks bento's policy (`bento_notify::decide_in_place`, target phone for push, desktop for local notifications) with the quiet hours and local time from the rules, the account's own notify switch and skipped mailboxes, the folder role, freshness (unread, server receive time within 24 hours and never in the future), spam tags, the category's kind, and trust `unknown` (nothing escalates until authentication facts are stored, question 44). A mute or a rule can only lower attention: a forged `From` gains nothing. Only alerts push; silent updates and digests stay on the devices that see the mail anyway. bento's token buckets (per account, per sender, burst mode) bound how many alerts one node decides; their state lives in memory per node and does not move at a handover.

**Where the rules live.** The rules are one signed group record (key `NotifyRules`; the group's takeover delay, key `TakeoverDelay`, travels the same way, GROUP.md) every node of the group holds and applies alike. Baton's group log is generic with a closed set of operations, so the node keeps its own **group records** beside it ([`rowboat_group::records`](../crates/group/docs/README.md)): each signed by the node that wrote it under a context bound to the group id and genesis hash, with a version; the newest per key wins (higher version, then the higher signer key and signature bytes, so every node picks the same one in any order); a record is checked against the group log when it arrives and again on every use, so a record of a node that no longer counts is never applied. Only a device (a desktop or phone certificate that counts) may write the rules; a server never does. Records travel on the `records` link protocol: when they change, and every 150 ticks (10 in tests), the node sends its set to every counting peer and merges the answer. At most 256 records of 64 KiB each.

## What a notification contains

[`rowboat-push`](../crates/push/docs/README.md): the account id, the message id, the category's class id, the sender's display text when bento's show policy allows it (the display name, with the domain beside it for senders that are not aligned; normalized and cut to 64 graphemes), alert or silent, the server's receive time. Never a subject, a body or an address the policy did not allow; the type has no field for them. The app reads everything else from its own database once it opens the message.

**Sealed to the device.** Each payload is sealed to one device's push key (HPKE with X-Wing through `baton-keys`, bound to the device's node key) and padded to 256 or 512 bytes, so the push service (and a push gateway later) sees a device token, a size from two buckets and timing, nothing readable. APNs gets a fixed visible text ("New mail", `mutable-content`) that the notification service extension replaces with what it opens; FCM gets a data-only message; UnifiedPush gets the bytes as the body.

## Device registrations

A device registers with `register_push`: the node keeps a push key in its keystore (`rowboat.push-key`, created on first use), and signs a registration record (key `PushRegistration(<its node key>)`) with the platform (APNs production or sandbox with the app's topic, FCM, UnifiedPush endpoint, or link only), the token and the push public key. Only that device may write its registration; any node that counts may withdraw it with a tombstone at the version of the registration it withdraws (and only while that registration still carries the token the service refused), so the node a push service told that a token is gone withdraws it for everyone while a registration the device renewed meanwhile survives. Removing a device from the group ends its registration at once: records whose device or signer no longer counts are never used and are pruned.

The leader delivers to every live registration except its own device. For each delivery it first tries the link (once), and uses the device's push service when the device is not reachable; a link-only registration waits for the device to come back until the delivery expires.

## Delivery

[`rowboat-push-send`](../crates/push-send/docs/README.md) is the contract; a node is built with the services it holds credentials for (`NodeBuilder::push_senders`, `PushSenders { apns, fcm, unifiedpush }`), the link always on. The headless server reads `[notify]` from its configuration: the APNs `.p8` key file with its key id and team id, the FCM service account file, UnifiedPush on by default (`allow_private` for a ntfy server on the operator's network); the files are read once when `serve` starts and never copied into the configuration. A node without a push service for a device's platform uses the push gateway when it has one and the device's registration carries a capability for it (below).

**Limits and answers.** Each device has a bucket of 10 pushes refilling one per 6 s; a delivery over it waits. `Unregistered` (APNs 410 or `BadDeviceToken`, FCM `UNREGISTERED`/404, UnifiedPush 404 or 410) withdraws the registration (when it still carries that token) and drops every delivery to that device. `RateLimited` (429, with `Retry-After` or a minute) holds every delivery to that device until then. `Unavailable` and `Offline` retry with exponential backoff (or the service's `Retry-After`), at most 8 times. `TooLarge`, `Rejected`, `Auth` and `Unsupported` drop the delivery and log the kind. At most 32 deliveries per account per round.

## Push gateway

Self-hosted servers and desktop leaders hold no APNs or FCM keys (they cannot ship in an app or be handed to every operator), so they reach sleeping phones through a blind push gateway: Peleda's `alerts.page` or a self-hosted copy (question 85, built 2026-11-29). The gateway sees a push target, a pseudonymous group id, a device key, a sender key, a size from two buckets and timing; never anything readable. Its wire formats live here in [`rowboat-push-gateway`](../crates/push-gateway/docs/README.md) (the gateway's repository is private and depends on this one, dojo LIC-5), byte for byte with shared test vectors.

**Enrolling (device).** A node built with `NodeBuilder::push_gateway(GatewayConfig)` posts a signed `Register` for its target when `register_push` names a platform the gateway serves (not the link). The gateway pushes a challenge (`0x02 || issued_ms || code`) to the target; the app's push handler branches on the first byte (`0x01` sealed notification, `0x00` wake, `0x02` challenge) and hands a challenge to `push_gateway_challenge`. The node posts `Confirm`, gets the gateway's receipt, generates a fresh Ed25519 sender key and signs a `Capability` naming the gateway, the group (`blake3` of the group id and genesis hash, the same on every node), its node key, the sender key, the target and the receipt, valid for 30 days. It publishes it in its push registration (`Registration` version 2, `gateway: GatewayGrant { audience, url, capability, senders, revoke_before_ms }`) with the sender key sealed to every other node that counts (HPKE to the KEM key of each node's certificate, bound to the group, the device, the node and the capability's id; at most 32 nodes), never in the clear. Registering again with the same platform, token and topic keeps the grant while the node is configured with the gateway the grant names; a new token or another gateway needs a new enrollment, and the dropped grant's live revoke goes into the next one. The grant is written only over the registration it was made for: a registration changed meanwhile (unregistered, a new token, another challenge) is left alone and the challenge answers `NotFound`.

**Upkeep (device, every tick of the push task).** The device signs a new capability with a new sender key when a node joined (it gets the key), when a node it had sealed to no longer counts (and then posts a `Revoke` with `before_ms` at the new capability's start, so the former member's capability stops at once instead of at its expiry), and at the capability's half-life; it posts the revoke the record carries at once and again every hour until the capabilities it covers have expired (30 days and five minutes of skew after `before_ms`), since the gateway forgets revocations on restart; the schedule is derived from the record, so a restarted node posts at once, and a failed revoke is retried every minute. Before its receipt is a year old, or when the node was switched to another gateway, it registers again.

**Sending (any node).** `rowboat-push-send-gateway`'s `GatewaySender` is used for a delivery when the node has no own sender for the platform and the registration carries a grant: it opens the sealed sender key with the node's KEM key, checks that the capability is the device's, for this gateway, this target and this sender key and not expired by its clock, signs a `Push` with a fresh id and posts it. A transport error, `503` or `429` is retried with the same bytes after a short `Retry-After` within four minutes of signing (longer waits go back to the pipeline's backoff as `RateLimited` or `Unavailable`); `409` counts as delivered; `410` withdraws the registration like any gone token; `401`/`403` (expired, revoked, refused receipt) mark the records for exchange and sign once more with a newer capability if the group has one; a revoked or expired capability with no newer one yet goes back to the pipeline as `Unavailable` after 30 s (the device's re-signed record is spreading), any other refusal as `Rejected`. A payload that is neither the wake byte nor the sealed shape is never posted. The one-byte payload `[0]` goes as a content-free wake. A server reads `[notify.gateway] url, audience` (off unless present; Peleda's gateway by default).

## The app's surface

`NodeApi` (documented in [NODE.md](NODE.md), "Push and notification rules"): `notify_rules`, `set_notify_rules`, `register_push`, `unregister_push`, `push_devices` (with `via_gateway`), `push_gateway_challenge`, `push_secret` (the push key for a notification extension that opens pushes while the app is not running), `open_notification`, and `push_events` (sealed notifications that arrived over the link). The reserved command classes are `notify-rules` and `push-register`.

## Tests

- Rules: `rowboat-rules` unit and property tests; the pipeline's `decide` against muted senders, domains, categories, accounts and mailboxes, quiet hours in the rules' time zone, spam, freshness and the account switch, bento's buckets under a flood, once per page and once per ledger; local notifications follow the same mutes and quiet hours.
- Exactly once across a handover: `crates/node/tests/push.rs` `exactly_one_node_pushes_and_a_handover_neither_repeats_nor_drops` (a desktop, a phone that registered, a server that takes the account and hands it back; every fresh message reaches the phone exactly once, over the link or the FCM stand-ins).
- The payload never carries a subject or body: `the_sealed_payload_never_carries_a_subject_or_body` and the multi-node test's checks on what the phone opens; the `Notification` type has no field for them.
- Attacks: forged registrations (another device's, a broken signature, another group's records, a replay of an older registration, a record of a removed device) in `forged_and_replayed_registrations_are_refused` and `rowboat-group` `records` tests; a removed device gets nothing (`a_removed_device_gets_nothing`); hostile payloads, frames and service answers in the crates' tests and fuzz targets; internal UnifiedPush endpoints refused.
- Services: APNs, FCM and ntfy against `rowboat-push-mock` with every error code of the conformance suite, 410/`UNREGISTERED` removing the registration and 429 backing off (`a_gone_token_is_withdrawn_and_a_rate_limit_is_waited_out` at the node level).
- Push gateway: `rowboat-push-gateway`'s pinned vectors shared with the gateway; `rowboat-push-send-gateway` against `rowboat-push-gateway-mock` (conformance, retries with the same bytes, 429 and 410, expired and revoked capabilities renewed or refused, forged and foreign capabilities never posted); `crates/node/tests/gateway.rs`: `a_node_without_push_services_reaches_an_offline_phone_through_the_gateway`, `a_node_leaving_rotates_the_sender_key_and_revokes_the_old_capabilities` (the old capability refused, the rotated one accepted, the revoke posted again by a restarted phone to a gateway that forgot it), `hostile_challenges_are_refused`, `unregistering_during_a_slow_confirm_is_never_undone`, `switching_the_gateway_enrolls_again`.
- Fuzz targets (`fuzz/`): `push_payload`, `push_records`, `push_answers`, `push_gateway_wire`.

[`notify_key`]: ../crates/push/docs/README.md
