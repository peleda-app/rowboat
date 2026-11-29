# rowboat-relay-memory

`rowboat-relay`'s `TicketSource` in memory: signs relay tickets with an edge key it holds, for the keys it was told are entitled. For tests and development builds until the portal API's renewal route exists.

- `MemoryTickets::new(domain, signing_key, clock, lifetime_ms)`: tickets under `domain`, stamped with `clock` (milliseconds since the Unix epoch), valid for `lifetime_ms` (1 ms to 31 days); subject `Member(key)`, plan `memory`, one relay grant at `MemoryTickets::RATE` bytes per second, rising ids.
- `signer()`: the public key nodes pin. `entitle(key)`, `revoke(key)`: the entitlement. `unavailable(true)`: every call answers `Unavailable`. `issued()`: tickets issued so far.

Runs `rowboat_relay::testing::ticket_source`.
