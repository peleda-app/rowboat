# rowboat-aliases-firefox

Implementation of `rowboat-aliases` for Firefox Relay, over its documented public API (relay.firefox.com/api/v1/docs). Kind `firefox`. Never called by tests: they run against a loopback server that answers as the documentation says.

## Configuration

`Firefox::new(FirefoxConfig { endpoint, timeout, alias_domains, forwarding_domains, reply_domain, subdomain_parent, free_masks, page_size })`; `FirefoxConfig::default()` is the hosted service (`https://relay.firefox.com`, 15 s per request, masks and forwarding signers `mozmail.com` and `relay.firefox.com`, the reply address `replies@relay.firefox.com`, custom masks on `<subdomain>.mozmail.com`, five masks on the free plan, 500 aliases per page). `SetupError::Config` for an endpoint that is not HTTPS (HTTP only on loopback), a domain failing the contract's checks or a page size outside 1 to 500. The credential is the API key from the Relay settings page, sent only as `Authorization: Token …`.

## Calls

| Contract | Firefox Relay |
| --- | --- |
| `limits` | `GET /api/v1/profiles/` (exactly one profile): premium has no limit and replies; the free plan has `free_masks` with `total_masks` as `used`, and no replies |
| `list` | `GET /api/v1/relayaddresses/`, then `GET /api/v1/domainaddresses/`; Relay answers each list whole, the connector sorts it by id and cuts it into pages (tokens `r<offset>` and `d<offset>`); a 403 on the custom list is an empty list; `total` is not given |
| `create` random | `POST /api/v1/relayaddresses/` with `enabled` and the note as `description` |
| `create` custom | `POST /api/v1/domainaddresses/` with `address`; the domain must be one label under `subdomain_parent`, and the returned address must be exactly the one asked for |
| `set_enabled` | `PATCH /api/v1/{relayaddresses,domainaddresses}/{n}/` with `enabled` |
| `delete` | `DELETE /api/v1/{relayaddresses,domainaddresses}/{n}/` |
| `reverse_address` | `Unsupported` without a request |

Capabilities: list, random and custom creation, enabling, deleting, notes, `ReplyMode::ReverseAddress` with the reply domain `relay.firefox.com`. `is_reverse`: exactly `replies@<reply_domain>`.

## Errors

401 `AuthFailed`; 429 `Throttled` with `Retry-After` seconds (at most a day); 5xx, timeouts and broken connections `Unreachable`; 404 `NotFound`; on a create, 403 `free_tier_limit` or `free_tier_no_subdomain_masks` `LimitReached`, `need_subdomain` `Unsupported`, 409 or 400 `duplicate_address`/`address_unavailable` `Taken`, anything else (such as `account_is_paused`) `Refused`; redirects are not followed (`Refused`); a body over 1 MiB, invalid JSON or an answer failing the contract's checks `Malformed`.

## Limits and quirks

- Relay numbers random and custom masks separately, so ids are `r<n>` and `d<n>`; any other id is `NotFound` without a request, so an id never walks to another endpoint.
- Relay does not page its lists. Each page request fetches the whole list again, so a list that changes between pages may repeat or skip a mask (the node keeps repeats once and lists again on its next refresh). An answer is cut at 1 MiB, about 1,500 masks per list; a longer list is `Malformed`.
- Masks must live under `alias_domains` and never be the reply address; a mask elsewhere makes the answer `Malformed`. A created mask that fails the checks is deleted again (`Refused` for a custom mask Relay put at another address, `Malformed` for the rest; `Unreachable` or `Throttled` when that delete fails).
- Descriptions are at most 64 characters at Relay; a longer note is `InvalidInput` without a request. Descriptions written on the website are cleaned with `check::clean_note`; an empty one is no note.
- Custom local parts are `[a-z0-9.-]`; custom masks need premium and a chosen subdomain.
- Deleted addresses cannot be made again (`Taken`).
- Replies need premium. Relay names `replies@relay.firefox.com` in a forward's `Reply-To` and finds the mask and the correspondent from the reply's `In-Reply-To`; there is no reverse address per correspondent and no way to write to a new one from a mask. The node accounts for a reverse address only through `alias_reply_address` or a forward's `From`, so it sends no replies through Relay until the view keeps `Reply-To` (question 112).
- Forwarding signers are not documented (question 111).
- Masks carry no mailboxes in the API; `mailboxes` is empty.

## Tests

`tests/service.rs` against `tests/server` (a loopback Relay with pages of 7): the conformance suite on premium and its plan-independent parts on the free plan; the plan's limits, replies and custom masks; the key only in its header; throttling, a paused account, outages, a refused key, `need_subdomain`; custom masks only on the person's subdomain and with local parts and notes Relay takes, a mask Relay moved deleted again, deleted addresses `Taken`; ids and tokens that never leave; both lists listed with colliding numbers; a forbidden custom list; no reverse lookups; oversized and non-list bodies, duplicate ids and addresses, masks outside the domains, the reply address or injected addresses, created masks that fail the checks deleted again (`Unreachable` when that fails), toggles answering another mask or the wrong state; redirects not followed; pages over a moving list. Unit and property tests of the decoders (hostile JSON never panics), ids, tokens, the error mapping and the reverse form; the fuzz target `alias_answers`.
