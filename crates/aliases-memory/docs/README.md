# rowboat-aliases-memory

Implementation of `rowboat-aliases`: one alias service in memory, for tests and the test profile. Clones of `MemoryAliases` share one service.

## Configuration

- `MemoryAliases::new(credential)`: the default description (`default_info()`): kind `memory`, every capability, `ReplyMode::ReverseLookup`, forwarding domain `relay.example.net`, reply domain `reply.relay.example.net`, recipient header `x-memory-original-to`, custom aliases under `relay.example.net`. `with_info(info, credential)` for other capabilities.
- Knobs: `set_limit`, `set_replies` (the plan's reply option), `set_page_size` (1 to 500), `set_credential`, `fail_next(AliasError)` (the next call that reaches the service), `set_hostile(Some(Hostile::..))` (answers that break the contract: reverse addresses at the recipient or outside the reply domains, duplicated or looping pages, notes with line breaks, a different created address), `calls()`, `aliases()`, `insert(alias)` (an alias made elsewhere), `hold_lists()` (every listing waits after reading the state until the returned hold is released, to race a stale page against other calls).

## Behavior

Random aliases are `alias{n}@relay.example.net` with ids `m{n:08}`; pages follow id order with the last id as the token; reverse addresses are `r{n}.{id}@` the first reply domain, stable per alias and recipient. `is_reverse` accepts addresses under a reply domain whose local part is `r{digits}.{rest}` or contains `_at_` (the form of reverse addresses in forwarded mail); custom aliases in that form are `Refused`, so a description whose reply domains equal its forwarding domains still tells aliases and reverse addresses apart. It runs the contract's conformance suite with the default description, with reply domains equal to its forwarding domains, with few capabilities and without replies.
