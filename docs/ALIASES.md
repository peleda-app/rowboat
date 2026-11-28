# Aliases

[PLAN.md](PLAN.md) item 4 and phase 5: email aliases from external services (SimpleLogin, addy.io, Firefox Relay, DuckDuckGo Email Protection). The person creates, lists, enables, disables and deletes aliases from the app; incoming mail is marked with the alias it came through; replies go out from the alias where the service supports it; the person's notification rules can mute an alias.

Status: the contract (`rowboat-aliases`), the memory service (`rowboat-aliases-memory`) and the node's wiring were built on 2026-11-28; the SimpleLogin and addy.io providers (`aliases-simplelogin`, `aliases-addy`, with the shared `aliases-http`) and the Firefox Relay and DuckDuckGo providers (`aliases-firefox`, `aliases-duck`) on 2026-11-29. Where this document and the code disagree, the crates' `docs/README.md` win.

## Crates

| Crate | Package | Kind | Job |
| --- | --- | --- | --- |
| `crates/aliases` | `rowboat-aliases` | contract | `AliasConnector` and `AliasService`, the types in their signatures, `AliasError`, the checks of every answer, the recognition rules, the conformance suite |
| `crates/aliases-memory` | `rowboat-aliases-memory` | implementation | one service in memory with failure and hostile-answer injection; the test profile's fakes reach it as kind `memory` |
| `crates/aliases-http` | `rowboat-aliases-http` | library | the HTTP plumbing the providers share: no redirects, a timeout per request, HTTPS endpoints (HTTP on loopback), answers cut at 1 MiB, 401/429/5xx, timestamps |
| `crates/aliases-simplelogin` | `rowboat-aliases-simplelogin` | implementation | SimpleLogin over its public API, kind `simplelogin` |
| `crates/aliases-addy` | `rowboat-aliases-addy` | implementation | addy.io over its public API, kind `addy` |
| `crates/aliases-firefox` | `rowboat-aliases-firefox` | implementation | Firefox Relay over its public API, kind `firefox` |
| `crates/aliases-duck` | `rowboat-aliases-duck` | implementation | DuckDuckGo Email Protection over the calls its extensions make, kind `duck` |

The node takes its connectors from `NodeBuilder::alias_services(Vec<Arc<dyn AliasConnector>>)` (none by default; a connector whose description fails `check::info` or repeats a kind is left out).

## The contract

A connector describes its service (`ServiceInfo`: kind, display name, `Capabilities`, the DKIM domains it forwards from, the domains of its reverse addresses, an optional recipient header, the domains custom aliases may use) and turns a credential into an `AliasService` without I/O. The service answers `limits` (the plan: alias limit, aliases used, whether replies are included; also proves the credential), `list` (pages of at most 500 with an opaque token), `create` (random or `local_part@domain`, with an optional note), `set_enabled`, `delete` and `reverse_address` (the address that makes mail to a recipient go out from the alias). Errors are kinds: `InvalidInput`, `AuthFailed`, `NotFound`, `Unsupported`, `LimitReached`, `Taken`, `Throttled { retry_after_secs }`, `Unreachable`, `Refused`, `Malformed`.

Replies (`ReplyMode`) differ per service: `none`; `reverse_address`, where forwarded mail names a reverse address in `From` or `Reply-To` and replying to it from a mailbox of the alias goes out from the alias; `reverse_lookup`, where the service also hands out a reverse address for any recipient, so new mail can go out from the alias. A plan without replies (`Limits::replies` false) counts as `none`.

Everything a service returns is untrusted. The node runs `check::page`, `check::created`, `check::toggled` and `check::reverse` on every answer, and an answer that fails changes nothing and is `ServerRefused`. Addresses (`AliasAddress`) are strict lowercase dot-atoms on DNS names, local parts of at most 64 bytes except reverse addresses (200, since they carry the whole recipient); ids, tokens and addresses check themselves when deserialized and hide themselves in `Debug`.

## Credentials

A service is connected to one account: the account its aliases forward to. `connect_alias_service` checks the credential with the service first (nothing is stored when it is refused), then seals it under the account's keyring scope at `credentials/{account}/alias-{kind}`, as the mail password is sealed at `credentials/{account}/password`, and keeps the alias list at `rowboat/aliases/{account}/{kind}`. Both live in the sealed objects: the credential is never on disk in the clear, never returned, logged or put into an event or error.

Both move with the account's lease. `rowboat_sync::handover::export` takes every secret under `credentials/{account}/` (opened and carried inside the offer sealed with the account resource's secret key) and the node tree `rowboat/aliases` (`ALIAS_RECORDS`); `import` seals the credential again under the new holder's keyring. When the account is removed, the credential goes with the account's credentials and keyring scope and the records are deleted; the aliases stay at the service. This answers the second half of question 6: only the account's leader calls a service.

## The node's calls

| Operation | Does | Class |
| --- | --- | --- |
| `alias_services()` | the services the node can reach, by kind | |
| `connect_alias_service(account, service, credential)` | checks the credential, seals it, reads the aliases (a service that cannot list keeps what the node made), returns `AliasConnection`; connecting again replaces the credential | `alias-connect` |
| `disconnect_alias_service(account, service)` | forgets the credential and the aliases (they stay at the service); `false` when not connected | `alias-connect` |
| `alias_connections(account?)` | `AliasConnection { account, service, connected_at, refreshed_at, limits, aliases, truncated, health }` by account then kind | |
| `refresh_aliases(account, service)` | reads the plan and the aliases again; `health` back to `ok` | `alias-refresh` |
| `list_aliases(account, service?)` | `AliasInfo { account, service, id, address, enabled, note, mailboxes, created_at, reply }`, sorted by address | |
| `create_alias(account, service, CreateAlias)` | creates and keeps it; `Unsupported` for a mode or note the service lacks, `QuotaFull` past the plan, `AddressTaken`, `InvalidInput` for a request breaking `check::alias_request` or the service's domains | `alias-create` |
| `set_alias_enabled(account, service, alias, enabled)` | at the service, then kept | `alias-update` |
| `delete_alias(account, service, alias)` | at the service for good; `false` when neither knew it | `alias-delete` |
| `alias_reply_address(account, service, alias, recipient)` | the recipient itself when it is a reverse address the node can account for (see "Replies from an alias"), `InvalidInput` for any other address in the service's reverse form or for a known alias of the account, else the service's reverse address for it (`reverse_lookup` only, else `Unsupported`), checked and remembered; never logged | `mail-send` |
| `send_from_alias(draft, service, alias)` | `send` after the checks below | `mail-send` |

Every call that reaches a service runs only on the account's leader; another node answers `Unavailable`, as `update_password` does. A failed call records the connection's `health` (`auth_failed`, `throttled`, `unreachable`); `AuthFailed` asks the person for a new credential. The requests are reserved as Baton payloads (`Request::ConnectAliasService` without the credential, `DisconnectAliasService`, `RefreshAliases`, `CreateAlias`, `SetAliasEnabled`, `DeleteAlias`, `SendFromAlias`), and the five `alias-*` classes are granted with every account (accounts made before they existed get them on the first alias call, from a node of their creator). New errors: `NodeError::Unsupported` and `NodeError::AddressTaken`.

## Recognizing the alias of a message

The node never parses message bytes, so recognition uses what rinse's checked render gives and what the database stores.

1. **Forwarded by the service.** The parser adapter tags a message `alias.via.<kind>` when the topmost `Authentication-Results` field (position 0) has an authserv-id of the account's own receivers (`rowboat_spam_signals::is_receiver`, the same rule the spam filter uses) and reports `dkim=pass` for one of the service's forwarding domains or a name under one (`check::forwarded_by`). Fields lower in the header, and fields from any other server, are written by the sender and never count. At most two such tags. The parser's version names the services and their forwarding domains, so a change re-parses.
2. **Which alias.** On read (`get_message`) and for every arrival the notify pipeline decides, `check::recognize` looks at the `To` and `Cc` addresses against the aliases the leader keeps for the account: a recipient that is an alias of a service that forwarded the message is preferred, a recipient that is any known alias comes next, and both are attached unverified. The service's signature does not tie the forward to the alias in `To`: anybody with an account at the same service can send to their own alias with `To: <the person's alias>`, have the service forward and sign it, and replay the signed message to the person's real address. Only the service's own signed recipient header (step 3) verifies. Only known aliases are ever attached: an unknown address at a service's domain is nothing.
3. **The service's own header.** A service may write the alias into a header of its own (`ServiceInfo::recipient_header`). `check::header_recipient` trusts it only under a DKIM signature of one of the service's forwarding domains that covers the field and that the receiver passed for exactly that signer; a header the service does not sign, or one signed by anybody else, is ignored. Rinse does not expose header values or the signed field list today, so the node passes none, recognition rests on steps 1 and 2, and no match is `verified` yet (question 105).

`MessageDetail::alias` carries the result as `AliasMatch { service, alias, address, verified }`. The app shows an unverified match as unconfirmed. A match only ever lowers attention (a mute) or labels; it never raises a grade (SEC-8).

## Rules and notifications

`NotifyRules::muted_aliases` (reserved in PUSH.md) now applies: an arrival whose recognized alias address is muted never notifies on the desktop (`NewMail`) and is never pushed. A sender who writes a muted alias into `To` can only silence their own mail.

## Replies from an alias

`send_from_alias` sends only when the reply can leave through the service and nowhere else:

- the alias is one the leader keeps for the draft's account, and enabled (`InvalidInput` otherwise);
- the service and the plan allow replies (`Unsupported` otherwise);
- when the service names the alias's mailboxes, the account's address is one of them (`InvalidInput`), since the service relays only from them;
- every recipient in `to`, `cc` and `bcc` is a reverse address the node can account for (`InvalidInput` otherwise), so the person's own address never reaches a correspondent directly. An address counts when it is in the connector's reverse form (`check::is_reverse`: under a reply domain and `AliasConnector::is_reverse`, since services keep ordinary aliases on the same domains, such as `bob@duck.com` beside `bob_at_example.org_..@duck.com`), is no known alias of any of the account's connections, and either the service handed it out for this alias (`alias_reply_address`) or it is the `From` of a message the service is shown to have forwarded (`alias.via.<kind>`) addressed to this alias in `To` or `Cc` (the newest 5,000 such messages are searched). Either way the node remembers it in the connection record, at most 1,024 per connection, oldest first out, dropped with their alias. For a new correspondent the app asks `alias_reply_address` first.

Calls that read a service and store what it said (connect, disconnect, refresh, create, enable or disable, delete) hold a lock per account and service for the whole call, so a listing read before a create, a toggle or a delete never overwrites it.

The message is then sent like any other from the account's address; the service rewrites the sender to the alias. A send cancelled inside its undo window comes back as an ordinary draft.

## Providers

Each provider uses only the service's documented public API, checks every answer against the contract before returning it, follows no redirect, bounds every request by a timeout (15 s by default) and every answer by 1 MiB, puts the credential only in its header, and keeps ids and page tokens from reaching a path unless they have the service's own form. Notes the person wrote on the service's website are cleaned into one line (`check::clean_note`). Details and every status mapping are in each crate's `docs/README.md`.

| | SimpleLogin (`simplelogin`) | addy.io (`addy`) | Firefox Relay (`firefox`) | DuckDuckGo (`duck`) |
| --- | --- | --- | --- | --- |
| API | documented | documented | documented | none published: the two calls DuckDuckGo's extensions and the integrating password managers make (question 113) |
| Credential | API key in `Authentication` | API key as `Authorization: Bearer` | API key as `Authorization: Token` | autofill token as `Authorization: Bearer` |
| Endpoint | `https://app.simplelogin.io` or a self-hosted instance (`SimpleLoginConfig`) | `https://app.addy.io` or a self-hosted instance (`AddyConfig`) | `https://relay.firefox.com` (`FirefoxConfig`) | `https://quack.duckduckgo.com` (`DuckConfig`) |
| List | 20 a page today, not relied on: an empty page ends the listing (4,000 aliases within the node's 200 pages) | 100 a page (20,000) | whole lists of random then custom masks, cut into pages of 500 by the connector; an answer over 1 MiB (about 1,500 masks per list) is `Malformed` | none: the node keeps only what it made |
| Plan limit | `max_alias_free_plan` on the free plan, none for premium or trial | the shared-domain alias limit, none when 0 | five masks on the free plan, none on premium | none |
| Random aliases | the account's own mode | `random_characters` on the account's default domain | a random mask | a private Duck Address |
| Custom aliases | only on the person's own domains (an exact `@domain` suffix); SimpleLogin adds a word on its shared domains (question 110) | any domain; an address the service changed (a suffix) is deleted again and `Refused` | premium, on the person's `<subdomain>.mozmail.com` (read from the profile first; another subdomain never reaches Relay), `[a-z0-9.-]`; a mask Relay put elsewhere is deleted again and `Refused` | `Unsupported` |
| Notes | yes | yes | yes, at most 64 characters | `Unsupported` |
| Enable, disable | read, then toggle when the state differs | activate, or deactivate and read | `PATCH` with `enabled` | `Unsupported` (the person uses the link in a forward) |
| Delete | for good | soft delete: refused mail, restorable on the website (question 109) | for good; the address can never be made again | `Unsupported` |
| Replies | `ReverseLookup` through the alias's contacts, every plan; reverse aliases `ra+…`, `reply+…` or `…_at_…` under `simplelogin.co` | `ReverseLookup` built locally as `alias+recipient=domain@alias-domain`, paid plans only; only aliases under the reply domains, recipients without `=` | `ReverseAddress`, premium only: `replies@relay.firefox.com` in a forward's `Reply-To`, matched by Relay through `In-Reply-To`; the node sends none until the view keeps `Reply-To` (question 112) | `ReverseAddress`, every account: `recipient_at_domain_alias@duck.com` in a forward's `From`; no lookup, since the connector cannot tell the person's addresses without a list (question 113) |
| Forwarding signer | `simplelogin.co` | `addy.io`, `anonaddy.com`, `anonaddy.me` (question 108) | `mozmail.com`, `relay.firefox.com` (question 111) | `duck.com` (question 113) |
| Rate limits | 429 is `Throttled` with `Retry-After` | 429 with `Retry-After` is `Throttled`; without it on a create, the alias limit (`LimitReached`) | 429 is `Throttled` with `Retry-After`; the free limit is a 403 `free_tier_limit` (`LimitReached`) | 429 is `Throttled` with `Retry-After` |

Since the node keeps one connector per kind, a node reaches either the hosted service or one self-hosted instance of each (question 107).

## Limits

At most `MAX_KEPT_ALIASES` (10,000) aliases per connection (the rest marks it `truncated` and is not recognized), 200 pages per refresh, a repeated page token is `Malformed`, an alias id a later page repeats is kept once (both services page by offset over a list that moves while it is read), and when the first or last page's `total` differs from the distinct aliases listed the node lists once more and marks a second disagreement `truncated`, at most 100 recipients read per message, 500 aliases per page, 16 mailboxes per alias, notes of 256 characters, credentials of 4,096 printable bytes.

## Tests

- `rowboat-aliases-http`: statuses, redirects not followed, oversized answers, timeouts, closed ports, bad paths, endpoint and `Retry-After` rules against a loopback server.
- `rowboat-aliases-simplelogin`, `rowboat-aliases-addy`, `rowboat-aliases-firefox`, `rowboat-aliases-duck`: the conformance suite against loopback servers that answer as each service documents (with and without a plan limit), errors and rate limits, hostile answers (oversized, invalid, duplicate, too long, injected addresses, lying toggles, reverse addresses at the recipient or outside the reply domains), ids and tokens that never reach a path, the credential only in its header, redirects; for Firefox Relay also the free plan's parts of the suite, both mask lists with colliding numbers, custom masks only on the person's subdomain (checked against the profile before the create), masks deleted between pages never skipped, notes over Relay's 64 characters; for DuckDuckGo everything it lacks answered without a request and created addresses in the reverse form refused; property tests and the fuzz target `alias_answers` for their decoders.
- `rowboat-aliases`: unit and property tests of every check (strict addresses and their injections, hostile pages, created and toggled answers, reverse addresses at the recipient or outside the reply domains, forwarding only from the receiver's own field, headers only under the service's signature, recognition that never invents an alias); the conformance suite `testing::service`.
- `rowboat-aliases-memory`: the suite with every capability, with few, and without replies; hostile answers fail the callers' checks; injected failures.
- `rowboat-api`: alias requests round trip and are checked on decode (custom addresses, notes, forged kinds and ids); error mapping without content.
- `rowboat-node` (`tests/aliases.rs`): the credential is checked before anything is stored; create, custom, taken, toggle, delete, limits, throttling and a rotated credential with the health they leave; recognition with a forward signed by the service that stays unverified, a forward claimed by an outside authserv-id, a forged field under the receiver's, another signer, an unknown address at the service; replies refused to a direct recipient or a hidden `Bcc`, to another person's alias when reverse addresses share the alias domain, to the person's own alias, to a reverse-looking address no service answer or forward named, from a disabled alias, accepted to the `From` of a forward through the alias, without the plan's replies, from an alias of another mailbox, and sent to the reverse address only; hostile service answers change nothing; a refresh racing a disable never turns the alias back on; a service that cannot list; removal forgets records and credentials; the credential and alias addresses never reach logs, answers or the objects directory in the clear. `tests/handover.rs`: the credential and the aliases move to the server with the account, open there, and come back with a withdrawal; only the leader calls the service. Unit tests: a muted alias never notifies and is never pushed.
