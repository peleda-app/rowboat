# rowboat-aliases-simplelogin

Implementation of `rowboat-aliases` for SimpleLogin, over its documented public API (`docs/api.md` of simple-login/app). Kind `simplelogin`. Never called by tests: they run against a loopback server that answers as the documentation says.

## Configuration

`SimpleLogin::new(SimpleLoginConfig { endpoint, timeout, forwarding_domains, reply_domains })`; `SimpleLoginConfig::default()` is the hosted service (`https://app.simplelogin.io`, 15 s per request, `simplelogin.co` for both lists). A self-hosted instance sets its endpoint and domains. `SetupError::Config` for an endpoint that is not HTTPS (HTTP only on loopback) or domains failing `check::info`. The credential is an API key (printable ASCII, at most 4,096 bytes), sent only in the `Authentication` header.

## Calls

| Contract | SimpleLogin |
| --- | --- |
| `limits` | `GET /api/user_info` and `GET /api/stats`: `max_aliases` is `max_alias_free_plan` unless premium or in trial, `used` is `nb_alias`, replies on every plan |
| `list` | `GET /api/v2/aliases?page_id=N` (20 to a page today, not relied on: a page may hold up to the contract's 500); the token is the next page number; an empty page is the last; the first and the last page carry `nb_alias` of `GET /api/stats` as `total` |
| `create` random | `POST /api/alias/random/new` with the note (the account's own random mode) |
| `create` custom | `GET /api/v5/alias/options` for a suffix exactly `@domain`, `GET /api/v2/mailboxes` for the default mailbox, `POST /api/v3/alias/custom/new` |
| `set_enabled` | `GET /api/aliases/{id}`, then `POST /api/aliases/{id}/toggle` only when the state differs |
| `delete` | `DELETE /api/aliases/{id}` (`{"deleted": true}`) |
| `reverse_address` | `GET /api/aliases/{id}`, then `POST /api/aliases/{id}/contacts` with the recipient; `reverse_alias_address` (or the address in `reverse_alias`), whose local part may reach `MAX_REVERSE_LOCAL` (200) bytes since `…_at_…` names the contact |

Capabilities: every one, notes, `ReplyMode::ReverseLookup`, custom aliases on any domain the account has an exact suffix for (`custom_domains` empty). `is_reverse`: under a reply domain with a local part `ra+…`, `reply+…` or containing `_at_`.

## Errors

401 `AuthFailed`; 429 `Throttled` with `Retry-After` seconds (at most a day); 5xx, timeouts and broken connections `Unreachable`; 403 and 404 on an alias `NotFound` (SimpleLogin answers `Forbidden` for another person's id); 409 on a create `Taken`; 400 or 403 on a create `LimitReached` when the options say `can_create: false`, else `Refused`; 403 on contacts `Unsupported` (the plan); redirects are not followed (`Refused`); any other status `Refused`; a body over 1 MiB, invalid JSON or an answer failing the contract's checks `Malformed`.

## Limits and quirks

- Custom aliases only on the person's own domains: on SimpleLogin's domains a random word is added to the prefix, which the contract's exact address cannot express (question 110). Prefixes follow SimpleLogin's rule (`[a-z0-9._-]`, 1 to 40) and never contain `_at_`, so an alias never has a reverse form.
- A listing reaches 4,000 aliases within the node's 200 pages per refresh at today's 20 a page, and costs one empty page and two `/api/stats` requests more than the pages themselves.
- A created alias that fails the checks (unreadable, disabled, in a reverse form, another custom address) is deleted again by its id; when that delete fails the create is `Unreachable` (or `Throttled`), not a refusal, so the caller refreshes.
- Enabling is a toggle at SimpleLogin: it is read first and toggled at most twice when another client toggles at the same time; a state that still differs is `Malformed`.
- Notes written on the website may span lines; they are cleaned with `check::clean_note`.
- Ids are SimpleLogin's numeric ids; anything else is `NotFound` without a request. Page tokens are checked page numbers.
- `recipient_header` is none: SimpleLogin's own headers are not known to be signed.

## Tests

`tests/service.rs` against `tests/server` (a loopback SimpleLogin): the conformance suite on a free plan (limit 5) and a premium one; the plan; the key only in its header and never in a URL; rate limits, outages, a hanging and an absent service; the free plan's limit against other refusals; custom aliases only on an exact suffix and reverse-looking prefixes that never leave; ids and tokens that never leave; oversized and invalid bodies, duplicate ids, pages longer than 500, listings at 10, 20 and 25 a page, injected and disabled and reverse-form created aliases deleted again (and `Unreachable` when that delete fails), a different custom address, a toggle that lies, reverse aliases at the recipient, outside the reply domain or without the reverse form, a reverse alias naming a 60-character contact; a plan without reverse aliases; redirects not followed; multi-line notes. Unit and property tests of the decoders (hostile JSON never panics), ids, prefixes and the reverse form; the fuzz target `alias_answers`.
