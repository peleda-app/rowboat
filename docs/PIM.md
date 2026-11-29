# Calendars and contacts

Phase 6 of [PLAN.md](PLAN.md): an account's calendars and address books through Skein's PIM providers, under the same record, lease, journal and handover as its mail; writes and answers to invitations through the account's owner; and proposals the node finds in mail, which the person accepts in the app and which are never added on their own. Built 2026-11-29.

## Where they are

`NodeApi::set_calendars(account, Some(PimSetup), secret)` stores where the account's calendars and contacts are, in Skein's account record (`AccountRecord::pim`), so they move with the account's state whenever its lease changes hands, exactly as its mail settings do (the record, the sealed credentials under `credentials/{account}/`, the engine's `pim-cursors/` and `pim-state/`, GROUP.md "Credentials move with the lease").

- **Kinds.** `dav` (CalDAV and CardDAV through `skein-pim-dav`: a server, DAV root, principal, home set or collection; `/.well-known/caldav` and `/.well-known/carddav` are asked) and `jmap` (`skein-pim-jmap`, `calendars` is the JMAP session address). `google` and `graph` need OAuth, which the node does not offer yet: `Unsupported` (question 119).
- **Credentials.** Without a `secret` the calendars sign in with the account's mail password (the common case: Fastmail, iCloud with an app password, Nextcloud, Radicale). With one, it is sealed at `credentials/{account}/pim-password` under the account's keyring scope and used instead (`PimAuth::Password`).
- **Checked first.** The node signs in and lists the collections before storing anything; a refusal is `AuthFailed` (or `ServerUnreachable`, `TlsFailed`) and changes nothing. Addresses must be `https` (plain `http` only to loopback), without credentials (`pim::check_setup`, also run by the request decoder).
- **Only on the leader.** Another node answers `Unavailable`, as for the mail password. `None` turns calendars off and drops the sealed password.
- **Command class.** `pim-setup` (granted with every account resource; nodes re-grant the classes of their accounts on start, so accounts added before phase 6 gain them).

The engine's worker of an account is restarted when its calendars are turned on or off (it compares the include and exclude lists and whether calendars are on), and Skein's directory reads the account's current settings each time it connects to the calendars, so a changed address applies on the next run.

## Sync

Skein's engine already syncs collections into the journal (`collection_upserted`, `object_upserted` with the original bytes as a blob, `object_removed`, `resync_required`), with the same write order and fencing as mail; the node only hands it the provider (`Directory::with_pim`). Readers get the events through journal replication and `skein-view` indexes them on every node (collections, objects with their placements, contacts in the search index).

What the app reads (`list_collections`, `list_events`, `list_contacts`) comes from this node's replica: display fields that `skein-view` read from the original object with its own bounded line reader (question 118), normalized for display by `rinse-text` (one line, no bidi controls or invisible characters, capped), colors only as `#rrggbb` or `#rrggbbaa`, versions only as printable ASCII. `object_raw` returns the original bytes for the app to show through its sandbox or to edit.

## Writes

`put_object(PutObject, bytes)`, `delete_object(object, if_version, notify)` and `respond_event(object, answer, comment)` queue Skein's `put_object`, `delete_object` and `respond_object` commands. On the leader they are submitted directly; elsewhere they travel to the owner as Baton commands through the durable outbox (`pim-write`, `pim-respond`), and a write's blob is fetched by the owner from the issuer before it runs, exactly as a send's message is. Outcomes settle as `NodeEvent::CommandSettled` (`Applied`, `Conflict` when the version moved, `Failed`).

Before anything is queued the node checks:

- the collection is one of the account's, of the right kind (an iCalendar object only to a calendar, a vCard only to an address book), and not read-only (`Forbidden`); a replaced or deleted item exists;
- **the object's framing** (`pim::check_object`, the same check the app runs): at most 1 MiB of UTF-8, no control characters other than tab, CR and LF, every CR followed by LF (no bare-CR line injection), at most 20,000 lines of at most 16 KiB, every line `name:value` or a continuation, `BEGIN`/`END` balanced to depth 6, exactly one top-level `VCALENDAR` with at least one `VEVENT`, `VTODO` or `VJOURNAL` and no `METHOD` (stored objects never carry one; only iTIP messages do), or exactly one `VCARD` with nothing nested. The node never reads what an object says; servers and Skein's provider do.

## Invitations

- **In a calendar** (`respond_event`): the owner answers through the provider (`PimWrite::Respond`); where the server does not schedule, Skein mails the iTIP `REPLY` from the account (`skein-itip`).
- **By mail** (`respond_invitation(account, message, answer, comment)`): the node renders the message through rinse, requires rinse's facts to show a `METHOD:REQUEST` invitation, has rinse decode the `text/calendar` (or `application/ics`) part, keeps those bytes as a blob and queues Skein's `respond_invitation` with the account's address as the attendee. The engine runs `without_message_inspection`, which since phase 6 accepts an iCalendar object on its own (`skein_itip::imip::is_calendar_object`) and still refuses a whole message, so no MIME parser runs in the node's process. The reply carries no `In-Reply-To` (the bare calendar has no message headers; question 116).
- **Spoofed attendees.** An owner refuses a `respond_invitation` command from another node unless its attendee is the account's own address (`wrong_sender`), as it refuses a send from another address.

## Proposals

Events and contacts found in mail are suggestions only. Nothing a peer sends ever becomes a proposal and accepting one takes only its id, so what is written is what this node found.

- **Trust.** The parser adapter decides the sender's trust from the topmost `Authentication-Results` field, and only when one of the account's receivers wrote it: aligned on a DMARC pass for the `From`'s registrable domain, or a DKIM pass for it when every `DKIM-Signature` of that domain signs `From` and has no `l=` and none was cut off; unverified on a DMARC failure or any other result; unknown without the receiver's field. One `From` field with one mailbox is required. An aligned message is tagged `sender.aligned`.
- **Events.** bento-events' planner runs on every message with the bento input built from rinse's facts (subject, text, the single sender, the trust above, Pellet's bucket, the invitation and the schema.org reservations; when bento's `verify` refuses the facts, without them). Its own gate withholds every proposal from a sender that is not aligned, from suspicious mail and from impersonation. A message with proposals is tagged `proposal.events` and its proposals are kept at `rowboat/proposals/{account}/{message}` on this node. `event_proposals` lists them newest message first, without cancellations, dismissed ones, and additions a calendar of the account already holds by `UID`.
- **Accepting an event** (`accept_event_proposal(account, id, calendar)`): the node composes one `VEVENT` from the proposal (the invitation's `UID`, else `{key}@proposal.peleda.invalid`; times in their zone, a named zone as `TZID` only when it is a plain identifier, an all-day end exclusive; every text escaped and folded so message text never adds a property), checks it like an app write and queues it through the owner. Accepting again returns the first command (`rowboat/proposals-accepted/`). Once the event is in the calendar the proposal leaves the list on every node that reads it.
- **Contacts.** `contact_candidates` reads the account's last 5,000 messages from the replica: per address the display names, aligned and unaligned messages (the `sender.aligned` tag), messages the account sent to it (its sent mailbox), whether a card holds it; and the address sets of its cards. bento-contacts joins only addresses that are on a card, written to, or always aligned, never across lookalike domains or on a name alone; addresses already together on a card are not offered. Reply-to links and signatures are not read yet (question 117). `accept_contact_candidate(account, key, address_book)` composes one vCard 3.0 (the most frequent name, every address, organization and role) and queues it.
- **Dismissals** stay on this device (`rowboat/proposals-dismissed/`, `rowboat/candidates-dismissed/` with bento-contacts' version so a rule change may offer a candidate again; question 87).

## Tests

- `crates/api`: framing (`well_formed_objects_pass`, `vuln_hostile_framing_is_refused`: bare CR, NUL, escape sequences, unbalanced or wrong components, two objects, `METHOD`, nesting, oversized lines, line counts and sizes, invalid UTF-8, a vCard with components), a property test that it never panics, setups, versions, comments, candidate keys, the PIM requests' round trips and classes.
- `crates/sync`: `calendar_writes_carry_their_blobs_and_invitations_answer_only_as_the_account`.
- `crates/node/src/proposals.rs`: composed events and cards pass the framing check, keep zones and all-day ends; `vuln_message_text_never_adds_a_property`, `vuln_card_values_never_add_a_property`; candidates need aligned senders and skip cards and dismissals.
- `crates/node/tests/pim.rs` on a manual clock against Skein's `FakePim`: sync and reads (bidi controls removed), setups stored only after signing in (and the own password sealed on disk), writes through the owner with hostile objects that never reach the server, conflicts and deletes, read-only calendars, an invitation in a calendar answered from the account, an invitation by mail answered from its decoded part, event proposals only from authenticated senders and never added on their own (forged ids, another account's proposals, accepting twice), dismissals, contact candidates.
- `crates/node/tests/two_devices.rs`: `calendars_follow_the_account_lease_between_devices` (a reader reads the replica and writes through the owner, only the leader stores the setup, the phone syncs with the moved credentials and cursor after the desktop sleeps).
- Skein: `without_message_inspection_a_decoded_calendar_part_is_answered`, `turning_calendars_on_and_off_restarts_the_worker_with_them`, `calendars_connect_with_the_settings_stored_now`, `object_at` in `skein-view`.
- Fuzz: `pim_objects` (the framing check).
