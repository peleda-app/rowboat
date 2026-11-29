# rowboat-endpoint

The contract of the factory of link endpoints. The node binds one long-lived endpoint for its own identity, trusting exactly the nodes its group log counts, and one short-lived endpoint with an ephemeral identity for every pending pairing invite, trusting anyone until the invite is used up or expires.

## API

- `Endpoints::bind(identity, trust) -> Endpoint`: a new `baton_link::Link` keyed by `identity` and trusting what `trust` allows, plus the `PeerHint` other endpoints dial it with.
- `Endpoints::relays() -> Option<Arc<dyn Relays>>`: the relay side of the factory, `None` (the default) for transports without relays.
- `Relays::status() -> RelayState` (relay URL, own or fleet, connected, ticket held, `TicketUse::{None, Presented}`; a relay never says whether it pays for a ticket), `Relays::path(peer) -> Option<TrafficPath>` (`Direct`, `Relay`, `None` without a live connection), `Relays::hint(key) -> Option<PeerHint>` (the live endpoint's hint of now: its relay after a failover, its sockets after a rebind), `Relays::set_ticket(subject, Option<bytes>)` (the relay ticket of the endpoint keyed by `subject`, shown only by that endpoint and only to fleet relays, never to the group's own and never by pairing endpoints), `Relays::set_group(group)` (the group id that picks the fleet relay by rendezvous hashing).
- `EndpointError`: `Unavailable` (could not bind; may be retried), `Closed`.

## What an implementation must do

- The link's `local()` is the identity's key and the link keeps every guarantee of `baton_link::Link`.
- The hint is enough for another endpoint of the same factory to reach this one.
- Endpoints are independent: closing one never affects another.

A factory with relays also: answers `status`, `path` and `hint` at once, applies `set_ticket` and `set_group` to every bound endpoint and every later one, idempotently, trying every endpoint even when one fails, and keeps its endpoints usable when they fail.

Run the suites from the implementation's tests with the `testing` feature: `rowboat_endpoint::testing::endpoints(&factory).await`, and for a factory with relays `rowboat_endpoint::testing::relays(&factory).await` (on a multi-threaded runtime).
