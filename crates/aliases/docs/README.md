# rowboat-aliases

Contract. Email alias services (SimpleLogin, addy.io, Firefox Relay, DuckDuckGo Email Protection) as the node uses them ([ALIASES.md](../../../docs/ALIASES.md)): create, list, enable, disable and delete a person's aliases, replies from an alias where the service allows them, the service's own limits and errors, and the pure rules that recognize the alias a message came through.

## API

- `AliasConnector` (sync, no I/O): `info() -> &ServiceInfo`, `connect(&Secret) -> Arc<dyn AliasService>` (`InvalidInput` for an empty credential, one over `MAX_CREDENTIAL` (4,096) bytes or not printable ASCII), `is_reverse(&AliasAddress)` (pure: the service's reverse-address format, true for every address `reverse_address` returns and never for an alias).
- `AliasService` (`#[async_trait]`, object-safe): `limits()` (also proves the credential), `list(after)`, `create(&CreateAlias)`, `set_enabled(id, on)` (idempotent), `delete(id)`, `reverse_address(id, recipient)` (stable per pair; `ReplyMode::ReverseLookup` only).
- `ServiceInfo { kind, name, capabilities, forwarding_domains, reply_domains, recipient_header, custom_domains }`; `Capabilities { list, create_random, create_custom, enable, delete, notes, reply }`; `ReplyMode`: `none`, `reverse_address` (replies to the reverse address the service wrote into forwarded mail go out from the alias), `reverse_lookup` (and the service hands out a reverse address for any recipient).
- `Limits { max_aliases, used, replies }`; `Alias { id, address, enabled, note, mailboxes, created_at }`; `AliasPage { aliases, next, total }` (at most `MAX_PAGE`, 500; `total` is how many aliases the service held when it answered, when it says); `CreateAlias { mode: Random | Custom { local_part, domain }, note }`.
- Ids check themselves when built and deserialized: `ServiceKind` (`[a-z0-9-]`, 1 to 32, a letter first), `AliasId` (1 to 128 bytes of printable ASCII), `AliasAddress` (lowercased dot-atom local part of 1 to `MAX_LOCAL` (64) bytes, or `MAX_REVERSE_LOCAL` (200) through `new_reverse`/`reverse_from_parts` for a reverse address that carries a whole recipient, and a DNS name of two or more labels, at most 254 bytes; no quoted parts, literals or Unicode; deserializing accepts either; `is_ordinary` tells the 64-byte kind), `PageToken` (1 to 512 printable bytes). `Debug` of an address, id or token shows only its length.
- `AliasError`: `InvalidInput`, `AuthFailed`, `NotFound`, `Unsupported`, `LimitReached`, `Taken`, `Throttled { retry_after_secs }`, `Unreachable`, `Refused`, `Malformed`. Kinds only.

## Checks (`check`)

Callers run these on everything a service returns; implementations run `create` before a request leaves.

- `info`: one-line name, plausible distinct domains, reply domains exactly when replies exist, a recipient header only with forwarding domains.
- `create`: the mode is supported (`Unsupported`), a custom address is exactly `local_part@domain` in lowercase on an allowed domain, a note only where notes exist, one line of at most 256 characters without control, bidi or invisible characters.
- `clean_note(raw)`: a note as a service keeps it (perhaps written on its website over several lines) made into one that passes `note`: whitespace and control runs become one space, bidi and invisible characters go, cut at 256 characters; `None` when nothing is left.
- `alias` (an ordinary address and mailboxes), `page` (each id and address once, a next token unlike the one asked with), `created` (enabled, exactly the custom address asked for), `toggled` (the id and state asked for): `Malformed` otherwise.
- `reverse(info, recipient, got)`: a reverse address must sit under a reply domain and never be the recipient itself, so a reply never leaves straight for the correspondent with the person's own address. `is_reverse_address(info, address)` (the domain only: necessary, never sufficient, since services keep aliases on their reply domains) and `is_reverse(connector, address)` (the domain and the connector's format). Neither proves the service handed the address out for this person; the node also requires that it can account for it.
- Recognition: `forwarded_by(info, &ReceiverAuth)` (a DKIM pass for a forwarding domain in the topmost `Authentication-Results` field of the account's own receiver); `header_recipient(info, auth, &[SignedHeader])` (the service's recipient header counts only when a signature of a forwarding domain covers it and the receiver passed exactly that signer); `recognize(&Evidence, &[Known])`: only known aliases, in order vouched-and-forwarded (`verified`), recipient-and-forwarded, recipient alone (both unverified, since a signed forward can be replayed with another person's alias in `To`); ties to the first recipient and the smallest kind; at most `MAX_RECIPIENTS` (100) recipients read.

## What an implementation must do

Map the service's answers to the error kinds; refuse unsupported calls without reaching the service; run `check::create` first; keep reverse addresses stable; bound every call by a timeout; never log the credential, an address or a note.

## Conformance suite

Feature `testing`: `testing::service(|| Fixture { connector, good, bad, limit, custom_domain })` with a fresh service per fixture. It checks: the description passes `check::info`; malformed credentials never connect and a refused one is `AuthFailed` everywhere, changing nothing; create, list, disable, enable and delete round trip with `NotFound` for unknown ids and a second delete; custom addresses exactly and `Taken` the second time; unsupported calls; the plan's limit (`LimitReached`); stable reverse addresses that pass `check::reverse` and `check::is_reverse`, created aliases and plain addresses at the service's domains that never do; hostile requests (an `@`, CR LF, empty, uppercase, a bad domain, a multi-line note) never leave; paging gives every alias once.

Implementations: `aliases-memory`, `aliases-simplelogin`, `aliases-addy` (`aliases-firefox` and `aliases-duck` come next).
