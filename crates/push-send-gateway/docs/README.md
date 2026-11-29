# rowboat-push-send-gateway

Implementation of `rowboat-push-send` for nodes without APNs or FCM keys of their own (a self-hosted server, a desktop that leads an account): it posts to a blind push gateway (Peleda's `alerts.page` or a self-hosted copy) under a capability the device signed ([PUSH.md](../../../docs/PUSH.md) "Push gateway"). Serves `Apns`, `ApnsSandbox`, `Fcm` and `UnifiedPush`.

## API

- `GatewayConfig { url, audience, timeout, max_attempts, max_wait, allow_loopback_http }`; `GatewayConfig::default()` is `https://alerts.page` named `alerts.page`, 10 s per request, 4 attempts, waits up to 15 s. `check()` refuses a name outside `[a-z0-9.-]`, a URL that is not `https://` (plain http only to loopback when allowed, for tests), has a path, query, fragment or user info.
- `GatewaySender::new(config, credentials)` (or `with_pace` with an injected clock and timer). `Credentials` is the node's: `credential(device)` returns the newest `GatewayCredential { capability, sender }` the group's records hold for that device (the sender key opened by this node), `problem(device, CapabilityProblem)` hears what was wrong with it.
- `GatewayClient`: the device side of the API, `register`, `confirm` (returns the receipt) and `revoke`, and `post` for any route. Redirects are never followed; answers are read up to 256 bytes.

## Delivery

1. `check_delivery`; the link and platforms the gateway does not serve are `Unsupported`; a device without a credential is `Unsupported` (the node falls back to the link).
2. The capability is opened (the device's signature) and must name this device, this gateway, exactly the delivery's target and the credential's sender key (`Mismatch`, `Unreadable`, both `Rejected`); one that has expired by the sender's clock is never posted (`Expired`), and the credential is asked for once more in case the group has a newer one.
3. `Push { capability, id: 16 random bytes, at_ms: now, content, priority, ttl_secs, collapse_id }` signed with the sender key; the one-byte payload `[0]` (`WAKE_PAYLOAD`) is sent as a content-free `Wake`, anything else as `Sealed`.
4. Answers: `202` and `409` (an earlier copy was delivered) are `Ok`; `410` `Unregistered`; `413` `TooLarge`; `501` `Unsupported`; `401`/`403` report the problem (`expired`, `not-yet-valid` and `bad-window` as `Expired`, `revoked` as `Revoked`, the rest `Refused`) and sign again once with the group's newest capability if it changed, else `Rejected`; other `4xx` `Rejected`; `429` `RateLimited` and `5xx` or a transport error `Unavailable`, both retried with the same bytes after the `Retry-After` (or 0.5 s doubling for failures without one) while it is at most `max_wait`, attempts are left and the push's timestamp stays within four minutes (`RETRY_WINDOW_MS`, inside the gateway's five-minute window), so the gateway's replay memory never lets a retry deliver twice.

Nothing logs; `Debug` of the credential, client and sender hides everything; errors are kinds.

## Tests

`src/tests.rs` against `rowboat-push-gateway-mock` (a device enrolled through the real register and confirm flow): the conformance suite (`cargo nextest run --workspace -E 'package(rowboat-push-send-gateway)'`; the gateway reports its upstream's refused credentials as `502`, so `AuthFailed` is not a case), sealed payloads and wakes unchanged, a short rate limit waited out with the same bytes, a long one handed back, bounded retries, the retry window, an unreachable gateway, `410` remembered by the gateway, `409` as success, expired capabilities never posted and renewed from the group, an expiry only the gateway sees, revoked capabilities refused and replaced by the rotated one, forged and foreign capabilities and sender keys never posted, configuration checks.
