# rowboat-aliases-memory

Implementation of `rowboat-aliases`: one alias service in memory, for tests and the test profile. Clones of `MemoryAliases` share one service.

## Configuration

- `MemoryAliases::new(credential)`: the default description (`default_info()`): kind `memory`, every capability, `ReplyMode::ReverseLookup`, forwarding domain `relay.example.net`, reply domain `reply.relay.example.net`, recipient header `x-memory-original-to`, custom aliases under `relay.example.net`. `with_info(info, credential)` for other capabilities.
- Knobs: `set_limit`, `set_replies` (the plan's reply option), `set_page_size` (1 to 500), `set_credential`, `fail_next(AliasError)` (the next call that reaches the service), `set_hostile(Some(Hostile::..))` (answers that break the contract: reverse addresses at the recipient or outside the reply domains, duplicated or looping pages, notes with line breaks, a different created address), `calls()`, `aliases()`, `insert(alias)` (an alias made elsewhere).

## Behavior

Random aliases are `alias{n}@relay.example.net` with ids `m{n:08}`; pages follow id order with the last id as the token; reverse addresses are `r{n}.{id}@reply.relay.example.net`, stable per alias and recipient. It runs the contract's conformance suite with the default description, with few capabilities and without replies.
