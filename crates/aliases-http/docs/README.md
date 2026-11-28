# rowboat-aliases-http

Library. The HTTP plumbing the alias providers (`rowboat-aliases-simplelogin`, `rowboat-aliases-addy`, `rowboat-aliases-firefox`, `rowboat-aliases-duck`) share, so neither copies it. No trait, no state beyond one call, no contract: providers map its `Failure` to their contract's errors.

## API

- `Http::new(endpoint, timeout) -> Result<Http, Setup>`: one client per connector. The endpoint must pass `endpoint_ok` (`https`, or `http` on `127.0.0.0/8`, `::1` or `localhost`; no user, password, query or fragment). Redirects are never followed, so a credential header never reaches another host; every request ends after `timeout`. A plain `http` (loopback) endpoint ignores the system proxies (`HTTP_PROXY`, `ALL_PROXY` and the rest), so its credential never leaves the host in clear text; HTTPS endpoints keep them. Clones share the client.
- `Http::call(method, path, headers, json_body) -> Result<Answer, Failure>`: `path` starts with one `/`, is visible ASCII and at most `MAX_PATH` (2,048) bytes, else `BadPath` without a request. Sends `accept: application/json` (and `content-type: application/json` with a body). Status 401 is `Unauthorized`, 429 is `Throttled(retry_after)`, any 5xx is `ServerError`; a refused, broken or timed-out connection is `Unreachable`; a body announced or read past `MAX_BODY` (1 MiB) is `TooLarge`. Every other status comes back as `Answer { status, retry_after, body }` for the provider to read.
- `Header::sensitive(bytes)` marks a credential header sensitive for the HTTP stack; `Debug` never shows a header. `Header::plain(&'static str)` for fixed values.
- `timestamp(text)`: `YYYY-MM-DD HH:MM:SS` or `YYYY-MM-DDTHH:MM:SS` (any fraction or zone after it ignored, read as UTC) in Unix milliseconds, years 1970 to 9999; anything else gives `None`. Pure.
- `retry_after(value)`: a numeric `Retry-After` in seconds, capped at `MAX_RETRY_AFTER_SECS` (a day); a date gives `None` (no wall clock).

## Tests

A loopback axum server: the statuses above, a redirect that is not followed, announced and streamed bodies over the cap, a hanging server timing out, a closed port, bad paths that never leave, headers and bodies arriving, endpoint and `Retry-After` rules; a child process with every proxy variable pointing at a listener reaches a loopback endpoint directly.
