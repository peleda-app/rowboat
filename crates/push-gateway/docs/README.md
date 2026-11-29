# rowboat-push-gateway

Library. The push gateway's signed wire formats and every check that needs no state ([PUSH.md](../../../docs/PUSH.md) "Push gateway"). Pure: time and the binding keys come in as arguments. Byte for byte the formats of Peleda's gateway (`alerts.page`); the gateway's own repository is private, so the formats live here (dojo LIC-5) and the gateway may depend on this crate. The pinned digests in `src/tests.rs` (`encodings_are_pinned_for_other_implementations`) are the shared test vectors: the same fixed keys (`SigningKey::from_bytes(&[n; 32])`, binding key `[42; 32]`) give the same bytes in both implementations.

## Objects

Every signed object is `postcard(Wire { body, signature })` with a 64-byte Ed25519 signature over `context || body`, the context ending in NUL, verified with `verify_strict` under a non-weak key. `Signer` signs `name || 0 || body`, the framing of baton's `Identity::sign`, and is implemented for `ed25519_dalek::SigningKey` and `baton_identity::Identity`, so a node signs with its identity without exposing it.

| Object | Signed by | Context | Max |
| --- | --- | --- | --- |
| `Register { v, audience, device, target, at_ms }` | device node key | `alerts-register/v1` | 4 KiB |
| `Confirm { v, audience, device, target, issued_ms, code }` | device node key | `alerts-confirm/v1` | 4 KiB |
| `Capability { v, audience, group, device, sender, target, receipt, not_before_ms, expires_ms }` | device node key | `alerts-capability/v1` | 4 KiB |
| `Push { v, capability, id, at_ms, content, priority, ttl_secs, collapse_id }` | the capability's `sender` key | `alerts-push/v1` | 8 KiB |
| `Revoke { v, audience, group, device, target, receipt, before_ms, at_ms }` | device node key | `alerts-revoke/v1` | 4 KiB |

`Platform` is `Apns, ApnsSandbox, Fcm, Wns, UnifiedPush` (postcard variants 0 to 4; `from_rowboat` maps a registration's platform, `None` for the link); `Priority` is `High, Normal`; `Content` is `Sealed(bytes)` or `Wake`. `Receipt { v, issued_ms, mac }` is a keyed BLAKE3 under the gateway's binding key over the device key, the target and the issue time. A challenge travels as the push payload `0x02 || issued_ms (8, BE) || code (32)`; a wake is `0x00`; a sealed payload starts with rowboat-push's version `0x01`.

## Checks

- `verify_register`, `verify_confirm` (returns the `Receipt`), `verify_capability`, `verify_push` (returns `VerifiedPush`), `verify_revoke`: what the gateway runs on each request (signatures, versions, audience, target form, windows of at most 90 days, receipts at most 400 days old, five minutes of skew, the sealed payload's shape with `sealed_shape_ok`, ttl and collapse id within `rowboat-push-send`'s limits).
- `open_capability(bytes)`: what a node runs before it uses a capability from the group's records: the device's signature and the version only; the window is read from the result to renew in time.
- `Target::ok`, `Target::digest` (canonical form for UnifiedPush and WNS URLs), `Target::host_digest`, `capability_id`, `issue_challenge`, `encode_challenge`/`decode_challenge`, `decode_receipt`.

Every decoder is canonical, bounded and panic-free. `WireError` names kinds only; `Debug` of `Target`, `Content`, `VerifiedPush` and `BindingKeys` hides tokens, payloads and keys.

## Tests

`src/tests.rs`: the whole flow, forgery, strangers, foreign receipts, binding key rotation, audiences, windows, stale requests, context confusion, malformed and oversized payloads, every bit flip and truncation refused, arbitrary bytes never panic, the pinned vectors, a node identity signing the same bytes as its key. Fuzz target: `push_gateway_wire` in the root `fuzz/` workspace.
