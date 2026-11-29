# baton-relay-local

A test crate: an iroh relay server (`iroh-relay` 1.5 with its `server` feature) on `127.0.0.1` over plain HTTP, for tests of `baton-link-iroh` and everything built on it. Nothing leaves the machine.

- `LocalRelay::spawn(policy)`: binds on a random loopback port and asks `policy(key, token) -> Admit` about every client after the relay handshake proved its key; `Admit::Allow(label)` admits it, `Admit::Deny(reason)` refuses it as an authentication denial the client sees. A policy modelling a tiered relay admits a bad ticket as free and denies only when the relay is full (`"relay busy"`). `LocalRelay::spawn_open()` admits everyone as `"free"`.
- `url()`: `http://127.0.0.1:<port>`, which `baton-link-iroh` accepts because the host is loopback.
- `admissions()`, `admissions_of(key)`: every decision in order (key, bearer token, decision), so a test sees whether a ticket was presented and how it was treated.
- `stop()`: shuts the server down (idempotent); dropping it stops it too.

It builds rustls with `ring` (the relay server's feature set), which is why it is a dev-dependency only.
