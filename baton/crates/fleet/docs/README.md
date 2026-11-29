# baton-fleet

The signed fleet document (regions, servers and their health) and how a client picks a server: by measured latency across regions, then by rendezvous hashing (highest random weight) of its group id over a region's healthy servers. Pure library (no I/O; the caller measures latencies). The signature scheme is `baton-ticket`'s envelope scheme with the context `<domain>/fleet/v1\0`; the rendezvous hash is keyed with `<domain> fleet rendezvous v1`. Under Peleda's domain (`rowboat-edge`) the bytes equal Hallway's former `hallway-fleet` (shared vectors in `crates/edge/tests/vectors/edge.json`).

## Format

```json
{"version":1,"body":"<base64url, no padding>","signature":"<base64url, no padding>"}
```

`body` is the JSON encoding of a `Fleet` and is signed verbatim (no canonical JSON needed): Ed25519 over the context followed by the body bytes, `verify_strict`, non-weak key. Unknown fields are refused in the document and the body; at most `MAX_FLEET_DOCUMENT` (128 KiB).

```rust
pub struct Fleet { pub version: u8, pub serial: u64, pub issued_at: u64, pub regions: Vec<Region> }
pub struct Region { pub id: String, pub servers: Vec<Server> }
pub struct Server { pub id: String, pub host: String, pub healthy: bool }
```

Rules (`Fleet::check`): version 1, serial at least 1, 1 to 32 regions with unique ids, 1 to 64 servers per region, server ids unique across the fleet, ids `[a-z0-9-]{1,24}`, hosts lowercase DNS names with at least two labels.

## API

| Item | Guarantees |
| --- | --- |
| `verify_fleet(domain, document, signer)` | size, document shape and version, canonical base64url, strict signature, body shape and `Fleet::check` |
| `FleetState::new(domain, signer, floor)` / `accept(document)` | the held serial never goes down: lower (or below the floor) is `Rollback`, the same serial with other content `Conflict`, the same document `Unchanged`; a refusal changes nothing |
| `encode_fleet_body`, `fleet_context`, `fleet_message`, `fleet_document`, `sign_fleet` | what a signer signs and transports |
| `score(domain, group, server)` | BLAKE3 (derived key `<domain> fleet rendezvous v1`) over the group's length, the group and the server id; first 8 bytes little-endian |
| `rank(domain, group, servers)` | healthy servers by descending score, ties by id; independent of input order; removing a server reorders nobody else |
| `preferred(domain, group, region)` | the first of `rank` |
| `order_regions(fleet, latencies)` | regions with a healthy server and a measurement by latency then id, then unmeasured ones by id; regions without a healthy server are left out |
| `route(domain, fleet, group, latencies)` | every healthy server in try order: the group's home first, then its failover order, the same on every device that measured the same latencies |

## Tests

Property tests: rank is deterministic and order-independent; when a server leaves (unhealthy or removed) only its groups move, each to its second choice; a new server only takes groups for itself; 4 000 groups spread within 40 % of the mean over 2 to 8 servers, and 20 000 groups within 10 % over 5. Unit tests for every body rule, the largest fleet, rollback, conflict and floor, forged and wrong-context signatures (another domain included), unknown fields, trailing data, tampered base64 and weak keys. Fuzz target: `fleet_verify` (`baton/fuzz`).
