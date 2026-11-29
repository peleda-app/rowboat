# rowboat-endpoint-iroh

`rowboat-endpoint` over `baton-link-iroh`. Every endpoint is an iroh QUIC endpoint keyed by the identity it was bound for, with Baton's TLS policy (X25519MLKEM768 required by default) and the ALPN prefix `peleda` (`peleda/<protocol>/1`), whatever the configuration's prefix says.

## Configuration

- `IrohEndpoints::new(IrohConfig)`: relays, discovery, bind addresses and timeouts as in `baton-link-iroh` (relays and discovery off by default).
- `IrohEndpoints::loopback()`: `127.0.0.1`, random ports, no relay, no discovery; what tests use.
- `advertise(addrs)`: direct addresses added to every hint (a port of `0` takes the endpoint's own port), unless the configuration has no direct paths (`direct: false`).
- `with_fleet(FleetRelays { domain, fleet, latencies })` / `set_fleet(..)`: a fleet document the caller verified (`baton_fleet::verify_fleet` or a `FleetState`, Peleda's domain from `rowboat_edge::domain()`) and the round trips measured to its regions (at most 32 kept). The configuration's `relays` stay first and free; the fleet's healthy servers follow in `RelayPlan::from_fleet` order for the group set with `Relays::set_group`. `relay_plan()` shows the plan endpoints get now.
- `measure_latencies(fleet, port, timeout)`: the TCP connect time to each region's first healthy server, regions in parallel, silent regions left out.

## Relays

`IrohEndpoints` implements `Relays` and returns itself from `Endpoints::relays()`. Every endpoint it binds gets the current plan, and the ticket only when the endpoint's key is the ticket's subject (so a pairing endpoint never shows the node's ticket, and the relay never links a pairing to a holder). `set_ticket` and `set_group` reach every live endpoint (`baton-link-iroh`'s `set_relay_ticket`, `set_relay_plan`); `status()` reports the oldest live endpoint with a relay; `path(peer)` is `Direct` if any endpoint has a direct path to the peer, `Relay` if only relayed ones. A ticket in `IrohConfig::relay_ticket` is dropped, since it names no key.

## Hints

The hint holds the bound addresses that name a specific IP (an endpoint bound to `0.0.0.0` contributes only what `advertise` adds) and the relay the endpoint uses now (the plan's current entry), so an invite carries the group's relay: its own server's when configured, otherwise the fleet relay its group hashes to. Finding the device's own local-network addresses is the composition root's job; see `docs/QUESTIONS.md`.

## Tests

`rowboat_endpoint::testing::endpoints` on loopback and through a local relay with no direct paths; `rowboat_endpoint::testing::relays` through a local relay with and without direct paths; the hint carries the relay in use; only the endpoint of the ticket's key presents it (a pairing endpoint never does); a fleet follows the own relays and two devices of one group get the same plan; latencies measured against a loopback listener; hints and the prefix.
