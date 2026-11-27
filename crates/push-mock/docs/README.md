# rowboat-push-mock

Test crate. A loopback HTTP/1.1 server (axum on `127.0.0.1:0`) that plays APNs, FCM and UnifiedPush in the push senders' tests, so no test leaves the machine (TEST-3).

- `MockServer::start().await`, `url()` (`http://127.0.0.1:<port>`), stopped when dropped.
- `reply_next(Reply)` queues an answer for the next request whose path it matches (`Reply::new(status, body).header(..).on(prefix)`); `reply_always(Reply)` answers every matching request no queued answer took; anything else gets `200` with an empty body.
- `requests()`: every request so far (method, path and query, lowercase headers, body), in order.
