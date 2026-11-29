# rowboat-blind-server

The blind sync server ([BLIND.md](../../../docs/BLIND.md)): `rowboat-blind`'s rules over a redb store, with baton's drop service beside it for the outbox and wake boxes, both served over HTTP/1.1 on one port through `baton-drop-http`'s connection handling (timeouts, connection caps, TLS, graceful shutdown). A separate binary, `rowboat-blind`, not a profile of `apps/rowboat`: it links no mail engine, no rinse and no node, and holds no key of any group.

## Commands

- `rowboat-blind serve --config FILE`: runs until SIGINT or SIGTERM.
- `rowboat-blind identity --config FILE`: prints the instance's node id (creating the key on first use).

## Configuration

```toml
listen = "127.0.0.1:8480"          # behind a TLS-terminating proxy, or with [tls]
data_dir = "blind-data"            # blind.redb, drop.redb, instance.key (0600), instance.kem
realm = "sync.example.com"         # what clients sign for, for both services

[tickets]                          # leave out on a self-hosted instance
signer = "<64 hex characters>"     # the issuer's Ed25519 key (Peleda's edge key)
revocations_file = "revocations.bin"  # installed at start and at every upkeep round

[tenants]                          # optional overrides of rowboat_blind::BlindConfig
default_bytes = 268435456
max_record = 1048576
max_boxes = 16
grace_days = 30
idle_days = 180
allow = ["<64 hex characters>"]   # genesis hashes of the groups served; without [tickets]
open = false                       # or true: any group may enroll; without [tickets] one is needed

[drop]                             # baton-drop-service's [limits]
[http]                             # baton-drop-service's [http]
[tls]                              # cert, key (0600)
sweep_secs = 60
```

Without `[tickets]` the server refuses to start unless `[tenants] allow` lists the groups it serves or `open = true` says any group on the network may enroll (`/blind/v1/proof` answers anyone, so an instance behind a public proxy is otherwise open storage). With an allowlist, other groups are `Denied` before their log is read. Tickets verify under `rowboat_edge::domain()`. The installed revocation snapshot's number is kept in `blind.redb` and is the next start's floor: an older snapshot file refuses to start.

## Routes

`/blind/v1/info`, `/blind/v1/request`, `/blind/v1/proof` (module `http`) beside the drop service's `/v1/info` and `/v1/request`. The drop service admits only boxes a tenant reserved (`BoxGate`), with the token quotas. Nothing logs ids, keys, content or addresses; upkeep logs counts.

## Upkeep

Every `sweep_secs`, and right away (at most once a second) when a request queued boxes for deletion (a release, a revocation): the revocation snapshot if it changed, the blind sweep until it has no more work (at most 64 steps), released boxes deleted from the drop store, the drop service's sweep. `Running::upkeep_now` runs one round.

## Tests

`src/store.rs`: the store suite on redb and durability across a reopen. `src/config.rs`: defaults, unknown fields, limits, the allowlist and the refusal to start open by accident. `tests/service.rs`: the whole server on 127.0.0.1 (see BLIND.md "Tests").
