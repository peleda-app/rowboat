# Fuzzing the node layer

Coverage-guided fuzz targets (cargo-fuzz, libFuzzer) for every decoder of the node layer (`crates/`), beside `baton/fuzz` and `skein/fuzz`. Each target must never panic and never allocate without bound, and checks a round trip where one exists.

The crate is its own workspace outside the root one, on the nightly pinned in `rust-toolchain.toml`; `mise run check` formats it and compiles its targets on stable. Run with `mise run fuzz-node -- <target> [secs]`, `-- all [secs]`, `-- build`, `-- list`.

| Target | What it reads |
| --- | --- |
| `api_cursor` | list cursors as the app hands them back (`rowboat_api::cursor::decode`); an accepted cursor re-encodes to the same position |
| `api_request` | mutating calls as JSON payloads (`rowboat_api::decode_request`, the future Baton command payloads); an accepted request passes its checks and round-trips |
| `node_records` | the node's stored records (`rowboat_node::records`): the node record, local drafts and account records; each accepted one round-trips; the server's leaving notice (`rowboat_node::fuzz_leaving`) and a device's withdrawal request (`rowboat_node::fuzz_withdraw`) |
| `discover_autoconfig` | a domain's autoconfig file (`rowboat_discover_autoconfig::parse`); every candidate is valid, at most 16, and the same bytes give the same answer |
| `group_codes` | what a person scans or types to pair (`rowboat_group::invite`): QR payloads, short codes, pairing addresses; each accepted one round-trips |
| `group_wire` | pairing messages before and after the key confirmation and group log exchange messages from peers (`rowboat_group::pairing::fuzz_decoders`, `rowboat_group::sync::fuzz_decoders`) |
| `sync_wire` | head protocol messages and the heads they carry, command protocol messages, remote command payloads, outbox and `cmdkey` records, journal head attestations (versions 1 and 2) and the lease grants they carry, segment locators of fetch requests, drafts protocol messages, draft index entries and unsent draft records, activity frames and their sealed payloads (`rowboat_sync::heads::fuzz_decoder`, `rowboat_sync::commands::fuzz_decoders`, `rowboat_sync::fuzz_attestation`, `rowboat_sync::fuzz_grant`, `rowboat_sync::fuzz_locator`, `rowboat_sync::drafts::fuzz_drafts`, `rowboat_sync::activity::fuzz_activity`) |
| `push_payload` | sealed notifications a device opens (`rowboat_push::open` with a fixed key), their padded plaintext and device push registrations (each accepted one round-trips), and frames of the `push` link protocol (`rowboat_push_send_link::decode_frame`) |
| `push_records` | signed group records and their exchange messages and stored form from peers (`rowboat_group::records::fuzz_decoders`), and the person's notification rules (`rowboat_rules::NotifyRules::decode`, round trip) |
| `takeover_record` | the body of the group's takeover delay record (`rowboat_group::records::fuzz_takeover`): whatever decodes is within its bounds and encodes back to the same bytes |
| `remote_senders` | the body of the group's remote content consent record (`rowboat_remote::RemoteSenders::decode`): whatever decodes checks, encodes back to the same bytes, and matching and editing it never panic |
| `wipe_payload` | a wipe command's sealed payload and the wipe group record's body (`rowboat_group::wipe::fuzz_decoders`), and the stored membership confirmation (`rowboat_group::confirm::fuzz_decoders`); each accepted one encodes back to the same bytes |
| `wipe_notice` | a revocation notice extended with a wipe, as a peer sends it to a revoked device (`rowboat_group::notice::fuzz_receive` against a fixed group whose device was revoked and wiped): frames taken from the input, with the genuine wipe command flipped at a position the input picks; nothing applies unless it chains and verifies |
| `push_answers` | answers of APNs and FCM (status and error body, FCM's token answer) as the senders classify them (`fuzz_answers`) |
| `pim_objects` | calendar objects and contact cards the app writes, framing only (`rowboat_api::pim::check_object` for both collection kinds) |
| `portal_answers` | answers of the portal's device routes as `rowboat-relay-http` decodes them (pending and issued answers, refusals, request ids, ticket spellings and the ticket checks; `fuzz_answers`) |
| `alias_answers` | answers of SimpleLogin, addy.io, Firefox Relay and DuckDuckGo as their connectors decode them (aliases, masks, pages, lists, plans, profiles, options, contacts, created addresses, dashboards, validation errors and error codes; `fuzz_answers`), and notes cleaned for the contract (`rowboat_aliases::check::clean_note`) |
| `push_gateway_wire` | the push gateway's signed objects as the gateway checks them and a node reads them (`rowboat_push_gateway`: `verify_register`, `verify_confirm`, `verify_capability`, `verify_push`, `verify_revoke`, `open_capability`), receipts and challenges (each accepted one round-trips), sealed payload shapes, and push targets with their canonical digests |
| `blind_wire` | blind sync requests as the service opens them (`rowboat_blind::wire::open`: size, version, envelope, body, freshness, signature), its replies, instance info and proof requests (each accepted one round-trips), and pairing codes as typed (`rowboat_blind::code::parse_code`) |
| `blind_records` | what the blind sync store keeps (`rowboat_blind::record`: tenants, gone markers, records, rendezvous slots, counters); each accepted one round-trips |
| `blind_client` | what a node reads from a blind sync instance, its drop boxes or a joiner (`rowboat_blind_client::fuzz_decoders`: sealed values, mirrored drafts, snapshot manifests and chunks, parked commands and answers, short-code pairing messages) |
| `discover_dns` | DNS answers to an SRV question (`rowboat_discover_net::dns::parse_answer`); the id and question are taken from the input so the reader gets past the header; at most 32 records |

Seeds are hand-written files in `corpus/<target>/`. Runs write to `work/<target>/` and crashes to `artifacts/<target>/`; both are ignored by git.
