# rowboat-remote-http

The HTTP implementation of [`rowboat-remote`](../../remote/docs/README.md)'s `RemoteFetcher`, over `reqwest` with rustls. The node builder uses it by default outside the test profile.

## Behavior

- Names go through a resolver that keeps only addresses passing `rowboat_remote::address_ok`: a public name pointing at a loopback, private, link-local or metadata address is refused (`Refused`) before a connection, and the answer is judged on every resolution, so DNS rebinding gains nothing. IP literals are judged by `url_ok` before the request. No proxy is used, so the checked address is the one connected to.
- Redirects are never followed by `reqwest`; the fetcher reads `Location`, resolves it against the current URL, checks it with `url_ok` and requests it, at most `MAX_REDIRECTS` times (`Failed` after).
- Every request is a `GET` with `User-Agent: Mozilla/5.0` (`USER_AGENT`, the same for every node and person) and `Accept: image/*`; no cookie store, no `Referer`, no `Accept-Encoding` (no compressed bodies to inflate), no credentials.
- A `Content-Length` over `max_bytes` is `TooLarge` before the body; otherwise the body is read in chunks and cut at `max_bytes`. The whole call, redirects included, runs under `timeout_ms`; connecting under 10 s.
- Errors: `Refused` (no public address, a redirect to a refused URL), `Timeout`, `Unreachable` (name not found, connection or TLS failure), `Failed` (a status outside 2xx, too many redirects), `TooLarge`.

## Configuration

`HttpFetcher::new()` over the system resolver. `HttpFetcher::for_tests(names, allow_loopback)` (feature `testing`, never for production) resolves only the names given and, with `allow_loopback`, lets a loopback server stand in for a remote one.

## Tests

The conformance suite, plus tests against a loopback `axum` server: a body fetched with no identifying header, a name resolving to loopback (with loopback not allowed) never dialed, names resolving to private, metadata and IPv6 local addresses refused, redirects to `localhost`, a loopback IP and the metadata address refused without the target being requested, redirect chains stopped after the limit, announced and streamed bodies over the cap refused, a 404 and a slow answer typed.
