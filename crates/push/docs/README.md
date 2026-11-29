# rowboat-push

Library. What a push carries and where it goes ([PUSH.md](../../../docs/PUSH.md)): the sealed new-mail notification a node sends to one device, and the device's push registration its group stores as a signed record. Pure but for the operating system's random source behind `PushSecret::generate` and the fresh encapsulation in `seal` (through `baton-keys`; DECISIONS.md 2026-11-27). `token_ok(platform, token, topic)` says whether a token has the form a registration accepts, for devices checking what their platform gave them.

## Notification

`Notification::new(account, message, category, sender, attention, at_ms)` holds the account id, the message id (64 lowercase hex), the category's class id, the sender's display text when the person's policy shows it, `Alert` or `Silent`, and the server's receive time. There is no field for a subject, a body or an address the policy did not allow. The sender is normalized by `rinse-text` (bidi controls, invisible and control characters removed, NFC, repeated to a fixed point) and cut to 64 graphemes and 256 bytes; `Debug` hides it.

`notify_key(account, message)` (also `Notification::key`) is the 32-byte key a notification is deduplicated by: the same on every node and for every mailbox the message sits in. The node's ledger remembers the keys it decided; a device remembers the keys it showed.

## Sealing

`seal(push_public, device_node_key, &notification)` encrypts with HPKE base mode through `baton-keys` (X-Wing, HKDF-SHA256, ChaCha20-Poly1305), with the associated data `"rowboat-push/v1" || version || device node key`, so a payload sealed for one device never opens as another's even with the same push key. Wire: `version (1) || u16be(len(enc)) || enc || ciphertext || tag (16)`. The plaintext is `u16be(len) || body || zero padding` to 256 or 512 bytes (`BUCKETS`), so the length tells nothing about the text: sealed payloads are 1,395 or 1,651 bytes (`MAX_SEALED` caps what `open` reads).

`open(push_secret, own_node_key, bytes)` returns a notification only for unchanged bytes, this key and this device, a known version, zero padding and fields that pass `Notification::new` unchanged (a careless node cannot slip unnormalized text through); otherwise `Truncated`, `UnsupportedVersion`, `Invalid`, `TooLarge` or `Unopenable`. Never panics.

## Keys

`PushSecret` (32-byte X-Wing seed, wiped on drop, `Debug` redacted, `expose`/`from_bytes` for the keystore) and `PushPublic` (checked on construction). The secret stays on the device: in its keystore, and in the notification extension's own store when the platform opens pushes there.

## Registration

`Registration { v, platform, token, topic, key, created_ms, gateway }` (version 2 since 2026-11-29; version 1 had no `gateway` and is refused), `Platform` one of `Apns`, `ApnsSandbox`, `Fcm`, `UnifiedPush`, `Link`. `Registration::new` checks the token's form per platform (APNs: 64 to 200 lowercase hex characters and a topic; FCM: up to 4,096 bytes of `[A-Za-z0-9_:.-]`; UnifiedPush: an `http(s)://` URL of printable ASCII up to 2,048 bytes; link: no token) and the push key. `encode`/`decode` are canonical postcard (`decode` refuses a second encoding, over 60 KiB, or a value that fails `check`). `Debug` hides the token.

`gateway: Option<GatewayGrant>` is the device's push gateway grant (PUSH.md "Push gateway"), set with `with_gateway`, never on a link registration: `GatewayGrant { audience, url, capability, senders, revoke_before_ms }` with a gateway name of `[a-z0-9.-]` up to 253 bytes, an `http(s)://` URL up to 2,048 bytes, the signed capability up to 4 KiB, at most 32 `SealedSender { node, enc, ct }` in strictly increasing node order (`sender_for(node)` finds one), a revoke time that is not negative. `Debug` shows only how many senders.

## Limits

HPKE base mode does not authenticate the sender: anyone holding a device's push public key and its push token could send it a payload that opens. The public key travels only inside the signed group record, and the device keeps the notification keys it showed, so a forged notification can at most name a message id; the app shows nothing it cannot read from its own database (QUESTIONS.md).

## Tests

`cargo test -p rowboat-push`: round trips, every bit flip and truncation refused, another device or key refused, the length depends only on the bucket, the sender normalized and hidden in `Debug`, ids that break their rules, unnormalized or dirty plaintexts refused, property tests over arbitrary plaintexts. Fuzzing: `push_payload` in `fuzz/`.
