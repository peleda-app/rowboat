# rowboat-rules

Library. The person's notification rules ([PUSH.md](../../../docs/PUSH.md), "The person's rules"): which mail never notifies, the quiet hours and the time zone they are read in. Every node of the group applies the same rules: they travel as one signed group record (`rowboat_group::records`, key `NotifyRules`). Pure: no I/O, no clock.

## API

- `NotifyRules { v, muted_senders, muted_categories, muted_accounts, muted_mailboxes, muted_aliases, quiet_hours, utc_offset_minutes }`; the default mutes nothing and has no quiet hours.
- `check()`: version 1; at most 256 entries per list, 254 bytes per entry, no control characters; senders are lowercase addresses (`ada@example.com`) or domains (`example.com`); categories are class ids or prefixes (`[a-z0-9._-]`); aliases are addresses; every list sorted without duplicates (one encoding per rule set); at most 14 quiet windows on real weekdays and minutes; the offset within ±14 hours; the encoding at most 64 KiB.
- `normalized()`: lowercases senders, aliases and categories, sorts and deduplicates every list, so what the app typed passes `check` when its entries are well formed.
- `encode()`/`decode()`: canonical postcard; `decode` refuses a second encoding and anything `check` refuses; never panics.
- `muted(&rules, &Facts { account, mailbox, sender, category, alias }) -> Option<Muted>`: the first reason in the order account, mailbox, alias, sender address, sender domain (the domain and its subdomains), category (the class id or a prefix ending at a dot). Addresses and domains compare without ASCII case.
- `local_time(now_ms) -> (weekday, minute)`: Monday is 0, in the rules' fixed offset.

## How the node uses it

The node checks `muted` first; the rest goes to bento's notification policy (`bento_notify`) with the quiet hours as `QuietWindow`s and the local time from `local_time`. Muting only lowers attention, so a forged `From` gains nothing; nothing here can make mail alert (SEC-8).

## Tests

`cargo test -p rowboat-rules`: senders, domains, subdomains and look-alike domains, category prefixes, accounts, mailboxes, aliases, broken rule sets refused, canonical encoding, local time and its offset, property tests over arbitrary bytes and normalized entries. Fuzzing: `push_records` in `fuzz/`.
