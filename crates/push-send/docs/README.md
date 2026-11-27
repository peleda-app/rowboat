# rowboat-push-send

Contract. Hands one sealed notification payload to one device ([PUSH.md](../../../docs/PUSH.md), "Delivery"). A sender never sees a notification in the clear: it passes on the bytes `rowboat-push` sealed for the device.

## API

- `PushSender::platforms()` and `PushSender::deliver(&Delivery) -> Result<(), PushSendError>` (`#[async_trait]`, object-safe).
- `Delivery { device: Device { platform, token, topic, node }, payload, collapse_id, priority, ttl_secs }`; `Device`'s `Debug` hides the token.
- `check_delivery`: the payload is 1 to `MAX_PAYLOAD` (2,400) bytes, the collapse id `[A-Za-z0-9_-]` up to 64 bytes, the ttl at most 28 days.
- `retry_after_ms(header)`: whole seconds only, capped at one hour; `DEFAULT_BACKOFF_MS` (one minute) when a rate limit names no time.
- `PushSendError`: `Unregistered` (the registration should go), `RateLimited { retry_after_ms }`, `TooLarge`, `Rejected`, `Auth`, `Unavailable { retry_after_ms }`, `Unsupported`, `Offline`. Kinds only: never a token or a payload.

## What an implementation must do

Run `check_delivery` first and send nothing when it fails; pass the payload unchanged (base64 where the service needs text); answer `Unsupported` for a platform it does not handle; map the service's answers to the error kinds above; never log the token or the payload; bound every call by a timeout.

## Conformance suite

Feature `testing`: implement `testing::Harness` (the sender pointed at a fake service, a device the service knows, `reply_next(Reply)` scripting the service's next answer in its own words, `received()` decoding what it got back to payload bytes, `supports(Reply)`) and call `testing::conformance(&harness).await`. It checks: the payload arrives unchanged; oversized and malformed deliveries send nothing; another platform is `Unsupported`; gone, rate limited (with and without `Retry-After`), too large, bad request, refused credentials, server error and unavailable map to their kinds; the sender works again after errors.

Implementations: `push-send-apns`, `push-send-fcm`, `push-send-unifiedpush`, `push-send-link`, `push-send-null`.
