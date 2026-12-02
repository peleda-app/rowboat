# rowboat-edge

Peleda's edge domain and the shared test vectors of its edge formats.

- `DOMAIN` = `peleda-edge` and `domain()`: the `baton_ticket::Domain` every ticket, revocation snapshot, presentation and fleet document of Peleda's infrastructure is signed under (`peleda-edge/ticket/v1\0`, `peleda-edge/revocations/v1\0`, `peleda-edge/present/v1\0`, `peleda-edge/fleet/v1\0`) and the rendezvous hash and ticket digest are keyed with.
- `tests/vectors/edge.json`: signed tickets (with their bodies and digests), revocation snapshots and which tickets they revoke, presentations, fleet documents, rendezvous scores, routes for several groups and latencies, and refusals (expired, future, bit flip, trailing byte, forged, wrong contexts, unknown versions, unknown fields) with the error each must give. Keys are fixed test seeds.
- Feature `vectors`: `EDGE_VECTORS`, the exact contents of `tests/vectors/edge.json` as a `&str`. Other repositories take it through a dev-dependency (`rowboat-edge = { workspace = true, features = ["vectors"] }`) instead of reading the file by a relative path beside their checkout.

The formats themselves live in `baton-ticket` and `baton-fleet`. The private repositories (Hallway's issuer, the relay, the push gateway) depend on these crates instead of keeping their own copies (licensing: rowboat may not depend on them, they may depend on rowboat). On 2026-11-29 the vectors were checked against Hallway's `hallway-ticket` and `hallway-fleet` with a scratch program: every byte, digest, score, route and refusal agreed, so Hallway can switch without a format change.

## Tests

`tests/vectors.rs`: the code reproduces the file exactly; every vector verifies from its bytes alone; every refusal gives its error; the file covers every kind. With `--features vectors`, a unit test checks that `EDGE_VECTORS` is the file. `cargo test -p rowboat-edge --test vectors -- --ignored` rewrites the file, only for a deliberate format change.
