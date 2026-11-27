# rowboat-push-send-unifiedpush

Implementation of `rowboat-push-send` for UnifiedPush endpoints: the URL the device's distributor gave it, typically a ntfy server (self-hosted or not). Needs no credentials.

## Requests

`POST <endpoint>` with the sealed payload as the body (`application/octet-stream`, unchanged) and the Web Push headers distributors read: `TTL`, `Urgency` (`high` or `normal`), `Topic` (the collapse id, when it fits 32 bytes). Redirects are never followed.

## The endpoint is untrusted

It comes from a device's registration, so `endpoint_allowed` runs before every request: at most 2,048 bytes, https only, no user info or fragment, and no host that is an address literal (or `localhost`) in a private, loopback, link-local, carrier-grade NAT, benchmarking (198.18.0.0/15), IETF protocol (192.0.0.0/24), unspecified, broadcast, documentation or multicast range, IPv4-mapped, IPv4-compatible, NAT64 (`64:ff9b::/96` over an internal address, and `64:ff9b:1::/48`) and 6to4 over an internal address included; `localhost` and `*.localhost` with or without a trailing dot. `UnifiedPushConfig { allow_private }` lifts the address rule for a ntfy server on the operator's own network (`[notify.unifiedpush] allow_private` on the server); `allow_loopback_http` allows plain http to loopback, for tests only. A host name is resolved by the client's own resolver (`Lookup`, the system resolver by default; `UnifiedPushSender::with_lookup` for tests), which drops every internal address under the same rule before the connection is made, so a name that resolves or rebinds to an internal address reaches nothing.

## Answers

2xx is delivered; 404 and 410 are `Unregistered`; 413 `TooLarge`; 429 `RateLimited`; 5xx `Unavailable`; the rest `Rejected`.

## Tests

Against `rowboat-push-mock`: the conformance suite, the body and headers, a redirect to an internal address not followed, and endpoints that reach inside refused.
