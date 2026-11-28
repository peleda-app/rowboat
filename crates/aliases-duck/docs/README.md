# rowboat-aliases-duck

Implementation of `rowboat-aliases` for DuckDuckGo Email Protection. Kind `duck`. DuckDuckGo publishes no API reference; the connector makes only the two calls DuckDuckGo's own extensions and the password managers that integrate with it make with the person's token. Never called by tests: they run against a loopback server that answers as the service does.

## Configuration

`Duck::new(DuckConfig { endpoint, timeout, domain })`; `DuckConfig::default()` is the service (`https://quack.duckduckgo.com`, 15 s per request, `duck.com`). `SetupError::Config` for an endpoint that is not HTTPS (HTTP only on loopback) or a domain that is not a domain. The credential is the token from the Email Protection autofill settings, sent only as `Authorization: Bearer …`.

## Calls

| Contract | DuckDuckGo |
| --- | --- |
| `limits` | `GET /api/email/dashboard`: proves the token; `stats.addresses_generated` is `used`; no limit; replies on every account. Only that count is read; the rest of the answer (the person's forwarding address among it) is skipped |
| `create` random | `POST /api/email/addresses` without a body: `{"address": "<local part>"}`; the alias is `<local part>@duck.com`, its id the local part |
| `list`, `set_enabled`, `delete`, `reverse_address`, custom, notes | `Unsupported` without a request |

Capabilities: random creation and `ReplyMode::ReverseAddress` with the reply domain `duck.com`, nothing else. `is_reverse`: on exactly the domain, a local part `recipient_at_domain_alias` (`reverse_form`): a private address's local part after the last `_`, and before it a local part, `_at_` and a domain. `reverse_for(alias, recipient)` builds that form, the one DuckDuckGo documents for writing from a Duck Address.

## Errors

401 `AuthFailed`; 429 `Throttled` with `Retry-After` seconds (at most a day); 5xx, timeouts and broken connections `Unreachable`; redirects are not followed and any other status is `Refused`; a body over 1 MiB, a body that is not a JSON object, or an address that is not a private address's local part (`[a-z0-9-]`, 1 to 64 bytes, no `-` at either end, so never the reverse form) `Malformed`. Letters are lowercased first.

## Limits and quirks

- No list: the node keeps the aliases it made through the connector and nothing else; addresses made elsewhere (the browser extension, the website) are not known and not recognized.
- No enabling, disabling or deletion with a token: the person deactivates an address through the link in a forwarded message. The node cannot know an address was deactivated.
- No custom addresses and no notes.
- A created address that fails the checks cannot be deleted again; the create is `Malformed` and the address stays at DuckDuckGo, unused.
- Replies: forwarded mail names the correspondent as `sender_at_domain_alias@duck.com` in `From`, so the node replies to forwards it can account for. A lookup for a new correspondent would need to know that an id is one of the person's addresses, which the connector cannot tell without a list, so `reverse_address` is `Unsupported` (question 113).
- The forwarding signer (`duck.com`) and both calls are not documented (question 113).

## Tests

`tests/service.rs` against `tests/server` (a loopback DuckDuckGo): the conformance suite; created addresses and their count; everything DuckDuckGo lacks answered without a request; the token only in its header and no request body; throttling with and without `Retry-After`, refusals, outages, a refused token; oversized bodies, addresses in the reverse form, with a domain, injected lines, bad hyphens, empty, dotted, too long, not a string, not an object, a count that is not a number; redirects not followed; the reverse form of created addresses. Unit and property tests of the decoders (hostile bytes never panic), the local-part rule and the reverse form (every built reverse address has it, no private address does); the fuzz target `alias_answers`.
