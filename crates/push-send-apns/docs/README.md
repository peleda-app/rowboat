# rowboat-push-send-apns

Implementation of `rowboat-push-send` for the Apple Push Notification service with token-based authentication.

## Configuration

`ApnsConfig::new(key_path, key_id, team_id)`: the `.p8` key file (PKCS#8 PEM, P-256) from the developer account, its 10-character key id and the 10-character team id; `production` (`https://api.push.apple.com`) and `sandbox` (`https://api.sandbox.push.apple.com`) endpoints and a 10 s timeout by default. `ApnsSender::from_config` reads the key file once; `with_key` takes the PEM directly. Endpoints must be https (http only to a loopback address, for tests). `ApnsSetupError`: `KeyFile`, `Key`, `Config`, `Client`; never key material. The server names the file in `[notify.apns]` of its configuration.

## Requests

`POST /3/device/<token>` over HTTP/2 (negotiated by ALPN), `authorization: bearer <JWT>` with an ES256 token (header `kid`, claims `iss` = team id, `iat`), signed once and reused for 50 minutes, forgotten at once when APNs answers 403. Headers `apns-topic` (the registration's topic), `apns-push-type` (`alert` or `background`), `apns-priority` (10 or 5), `apns-expiration`, `apns-collapse-id`. An alert's body is a fixed `{"aps":{"alert":{"title":"Peleda","body":"New mail"},"mutable-content":1,"sound":"default"},"p":<base64 payload>}`: the notification service extension decrypts `p` and replaces the text; if it cannot run, the lock screen shows nothing of the message. A silent update is `{"aps":{"content-available":1},"p":...}`.

## Answers

2xx is delivered; 410 and 400 `BadDeviceToken` are `Unregistered`; 403 is `Auth`; 413 and 400 `PayloadTooLarge` are `TooLarge`; 429 is `RateLimited` (with `Retry-After` when given, else one minute); 5xx is `Unavailable`; anything else `Rejected`. Error bodies over 16 KiB are not read. A token that is not hex, a registration without a topic, or a topic not in `ApnsConfig::topics` (by default `DEFAULT_TOPIC`, the Peleda app's `app.peleda.mobile`; an empty list does not build) is `Rejected` without a request, so the team-wide key never pushes to another app of the team.

## Tests

Against `rowboat-push-mock` with a key generated per test (no real key is ever read): the conformance suite, the JWT verified with the public key (algorithm, `kid`, `iss`, `iat`), headers and a body holding nothing but the fixed alert and the payload, background pushes and the sandbox endpoint, token reuse and renewal after 403, `BadDeviceToken`, malformed devices, oversized error bodies, and every configuration error. Fuzzing: `push_answers`.
