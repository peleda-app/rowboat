# rowboat-push-send-fcm

Implementation of `rowboat-push-send` for Firebase Cloud Messaging HTTP v1.

## Configuration

`FcmConfig::new(service_account_path)`: the service account's JSON key file; `project_id` (the account's own by default), `endpoint` (`https://fcm.googleapis.com`), `token_endpoint` (the account's `token_uri` by default) and a 10 s timeout. `FcmSender::from_config` reads the file once (at most 64 KiB); `with_service_account` takes the JSON. The file must be of type `service_account` with an RSA private key; endpoints must be https (http only to loopback, for tests); the project id `[a-z0-9-]`, at most 64 bytes. `FcmSetupError`: `File`, `ServiceAccount`, `Config`, `Client`. The server names the file in `[notify.fcm]`.

## Requests

An RS256 assertion (header `kid` = the key id; claims `iss` = the account's address, `scope` = `https://www.googleapis.com/auth/firebase.messaging`, `aud` = the token endpoint, `iat`, `exp` one hour later) is traded at the token endpoint (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`) for an access token, cached until a minute before it expires (its lifetime clamped to one hour) and forgotten when FCM answers 401 or 403. A token answer over 64 KiB or with an unprintable token is refused. Each push is `POST /v1/projects/<project>/messages:send` with a data-only message: `{"message":{"token":..,"data":{"p":<base64 payload>},"android":{"priority":"HIGH"|"NORMAL","ttl":"<s>s","collapse_key":..}}}`; nothing readable goes through Google.

## Answers

2xx is delivered; `UNREGISTERED` (any status) and 404 are `Unregistered`; 401, 403, `SENDER_ID_MISMATCH` and `THIRD_PARTY_AUTH_ERROR` are `Auth`; 413 is `TooLarge`; 429 and `QUOTA_EXCEEDED` are `RateLimited`; 5xx, `UNAVAILABLE` and `INTERNAL` are `Unavailable`; the rest `Rejected`. A token endpoint failure is `Unavailable` (5xx, 429) or `Auth`. A registration token outside `[A-Za-z0-9_:.-]` is `Rejected` without a request.

## Tests

Against `rowboat-push-mock` with an RSA key generated per run (no real service account is ever read): the conformance suite, the assertion verified with the public key, one token for many sends, renewal after 401, token endpoint failures, malformed and unregistered tokens, configuration errors. Fuzzing: `push_answers`.
