# rowboat-aliases-addy

Implementation of `rowboat-aliases` for addy.io (formerly AnonAddy), over its documented public API (app.addy.io/docs). Kind `addy`. Never called by tests: they run against a loopback server that answers as the documentation says.

## Configuration

`Addy::new(AddyConfig { endpoint, timeout, forwarding_domains, reply_domains, replies_without_subscription })`; `AddyConfig::default()` is the hosted service (`https://app.addy.io`, 15 s per request, `addy.io`, `anonaddy.com` and `anonaddy.me` for both lists, replies only on a paid subscription). A self-hosted instance sets its endpoint and domains and `replies_without_subscription`. `SetupError::Config` for an endpoint that is not HTTPS (HTTP only on loopback) or domains failing `check::info`. The credential is an API key, sent only as `Authorization: Bearer …` with `X-Requested-With: XMLHttpRequest`.

## Calls

| Contract | addy.io |
| --- | --- |
| `limits` | `GET /api/v1/account-details`: `max_aliases` is `active_shared_domain_alias_limit` when above 0 (with its count as `used`), replies when `subscription` is set and not `free` |
| `list` | `GET /api/v1/aliases?page[number]=N&page[size]=100` (deleted aliases excluded, and skipped if any arrive); `meta.current_page` must be N; the token is the next page number while it is below `meta.last_page`; `meta.total` is the page's `total` |
| `create` random | `GET /api/v1/account-details` for `default_alias_domain` (else `anonaddy.me`), then `POST /api/v1/aliases` with `format: random_characters` and the note as `description` |
| `create` custom | `POST /api/v1/aliases` with `format: custom`, `local_part`, `domain` |
| `set_enabled` | on: `POST /api/v1/active-aliases`; off: `DELETE /api/v1/active-aliases/{id}`, then `GET /api/v1/aliases/{id}` |
| `delete` | `DELETE /api/v1/aliases/{id}` (soft delete) |
| `reverse_address` | `GET /api/v1/aliases/{id}`, then built locally: `alias+recipient=domain@alias-domain` |

Capabilities: every one, notes, `ReplyMode::ReverseLookup`, custom aliases on any domain (`custom_domains` empty). `is_reverse`: under a reply domain with a local part that has something before a `+` and a `=` after it.

## Errors

401 `AuthFailed`; 429 `Throttled` with `Retry-After` seconds (at most a day), except on a create without `Retry-After`, which is the alias limit (`LimitReached`; addy.io documents 429 for both); 5xx, timeouts and broken connections `Unreachable`; 404 `NotFound` (also 422 when activating); 422 naming `local_part` on a create `Taken`; redirects are not followed (`Refused`); any other status `Refused`; a body over 1 MiB, invalid JSON or an answer failing the contract's checks `Malformed`.

## Limits and quirks

- Replies and sends from aliases need a paid plan; on the free plan `Limits::replies` is false and the node refuses replies.
- addy.io may add a suffix to a custom local part (always on shared domains, on others when the account's setting says so). A created alias whose address differs from the request is deleted again and the create is `Refused`; any other created alias failing the checks (random ones included) is deleted again and `Malformed`. When that delete fails the create is `Unreachable` (or `Throttled`), so the caller refreshes. Custom local parts never contain `+` or `=`, so an alias never has the reverse form.
- `delete` is addy.io's soft delete: mail to the alias is refused, the website can restore it, and the address stays taken; `forget` is not used (question 109).
- Reverse addresses exist only for aliases under the reply domains (and without `+` or `=`), and for recipients without `=` whose reverse local part fits `MAX_REVERSE_LOCAL` (200) bytes and the whole address 254; others are `Unsupported`. No request creates them, so they are stable.
- The forwarding signer and the premium shared domains are not documented (question 108).
- A listing reaches 20,000 aliases within the node's 200 pages per refresh. Ids are `[A-Za-z0-9-]`, at most 64 bytes; anything else is `NotFound` without a request. `created_at` is read as UTC.
- Notes (descriptions) written on the website may span lines; they are cleaned with `check::clean_note`.

## Tests

`tests/service.rs` against `tests/server` (a loopback addy.io with small pages): the conformance suite with a shared-domain limit of 5 and without one; replies by subscription and for self-hosted instances; the key only in its header with `X-Requested-With`; throttling against the alias limit, outages, a refused key; a custom alias the service changed, and reverse-form or unreadable random ones, deleted again (`Unreachable` when that delete fails); reverse-form local parts, foreign ids and bad tokens that never leave; reverse addresses built without a request, carrying recipients of 53 and 60 characters from default and UUID-long aliases, `Unsupported` for a recipient with `=` and for an alias on the person's own domain; oversized and non-object bodies, duplicate ids, a page that is not the one asked for, pages over 100, reverse-form and disabled created aliases, an activation answering another alias or an inactive one, a deactivation the read contradicts, an injected address; redirects not followed; every page followed, deleted aliases skipped, multi-line notes cleaned. Unit and property tests of the decoders (hostile JSON never panics), timestamps, ids, the reverse form (every built reverse address has it, no alias does); the fuzz target `alias_answers`.
