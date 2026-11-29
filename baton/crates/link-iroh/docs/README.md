# baton-link-iroh

`baton-link` over [iroh](https://github.com/n0-computer/iroh) 1.5 (MIT OR Apache-2.0): QUIC (iroh's `noq` fork of quinn) with TLS 1.3 using raw public keys, so each side is authenticated by its pinned Ed25519 node key; direct paths with hole punching, relays as fallback. No iroh type crosses the public API.

## API

- `IrohLink::bind(identity, trust, config)`: binds an endpoint whose secret key is the node's identity. The 32 secret bytes go from `Identity::secret_bytes()` (zeroized on drop) straight into iroh's `SecretKey` (an `ed25519_dalek::SigningKey`, built with the `zeroize` feature in this workspace); the endpoint id equals the node's public key.
- `IrohLink::bound_addrs()`: local socket addresses, to hand to peers as hints (an unspecified IP means every interface).
- `IrohLink` implements `Link`.
- `IrohLink::current_relay()`, `relay_status()` (`RelayStatus`: relay, own or fleet, connected, ticket held, `TicketUse::{None, Presented}`, position in the plan), `path(peer)` (`PathKind::{Direct, Relay}` from the selected path of the live connections, `None` without one), `set_relay_plan(RelayPlan)`, `set_relay_ticket(Option<Vec<u8>>)`: see "Relays" below.
- `RelayPlan::from_fleet(own, domain, fleet, group, latencies)`, `RelayPlan::order()`, `server_relay(server)` (`https://<host>`), `relay_token(ticket)` (unpadded base64url).
- `alpn(prefix, protocol)` = `<prefix>/<protocol>/1`; `generic_alpn(prefix)` = `<prefix>/link/1`; the prefix comes from `IrohConfig::alpn_prefix` (`AlpnPrefix`, 1–16 bytes of `[a-z0-9-]`, `baton` by default), so different applications on Baton never land on each other's protocols.

## Configuration (`IrohConfig`)

| Field | Default | Meaning |
| --- | --- | --- |
| `relays` | empty | the group's own relays (its server's): first in the plan, never shown a ticket. With `fleet_relays` also empty, relays are disabled. No public relay is used unless listed. Plain `http` relays (here, in `fleet_relays` and in hints) are refused unless the host is loopback (`127.0.0.0/8`, `::1`, `localhost`): over plain HTTP the relay protocol shows on-path observers the endpoint id and each packet's destination id |
| `fleet_relays` | empty | the fleet's relays in failover order, usually `RelayPlan::from_fleet(..).fleet`; the ticket is presented to these |
| `relay_ticket` | `None` | the relay ticket's bytes, sent to fleet relays as `Authorization: Bearer <relay_token(ticket)>` |
| `relay_failover` | 15 s | how long the home relay may stay unconnected before the link moves to the next relay of the plan (wrapping after the last) |
| `direct` | `true` | `false` binds no UDP socket: every connection goes through a relay (networks that block UDP, tests of separate networks) |
| `discovery` | `Discovery::Disabled` | `Disabled` uses only `add_hint`; `Pkarr { relay, dns_origin }` publishes signed address records to that pkarr relay and resolves through it (and DNS under `dns_origin`). The relay operator learns which keys exist and their addresses. Plain `http` is refused unless the host is loopback |
| `bind` | empty: all interfaces, IPv4 and IPv6, random ports | explicit socket addresses, for example `127.0.0.1:0` in tests |
| `post_quantum` | `PostQuantum::Required` | `Required`: a peer connection that did not negotiate X25519MLKEM768 is closed before any stream; `Preferred`: hybrid first, classical accepted |
| `alpn_prefix` | `baton` | the first part of every ALPN offered and accepted; Peleda sets `peleda` |
| `open_timeout` | 10 s | total time one `open` may take: waiting for the pooled connection, connecting and the peer accepting the stream, under one deadline |

## Wire layout

- One QUIC connection per peer and protocol, reused by later `open` calls. Concurrent opens on a live pooled connection run in parallel; only replacing a dead connection is serialized. The dialer offers `<prefix>/<protocol>/1` and `<prefix>/link/1`; the acceptor serves the ALPN of every protocol it listens for plus `<prefix>/link/1`, so a connection lands on the protocol's own ALPN when someone listens for it and on the generic one otherwise. (Without the fallback, a TLS `no_application_protocol` alert never reached the dialer in iroh 1.5 and `open` hung until its timeout.)
- Every stream starts with a header from the opener: `0x50`, a length byte and the protocol name. The acceptor answers one byte, `1` (accepted) or `0` (refused), before any application byte; the opener writes nothing else until it has the answer. On a protocol-specific connection the header must name that protocol, otherwise the stream is reset.
- Close codes: 403 untrusted, 426 hybrid key exchange required, 401 revoked by `disconnect_untrusted`, 0 link closed.

## Trust

Checked four times: before dialing (`open` returns `Untrusted`), in an endpoint hook before an outgoing connection starts, in an endpoint hook right after every TLS handshake in both directions (the connection is closed with 403 before any stream is accepted), and for every stream on the accepting side (refused with `0`). So a revocation applies to the next stream even on a pooled connection. `disconnect_untrusted` closes every live connection to peers the trust no longer allows.

## Relays

- **Plan.** The own relays come first, then the fleet's, a URL listed twice keeping its first place (`RelayPlan::order`, property-tested). `RelayPlan::from_fleet` takes a fleet verified with `baton-fleet` and lists every healthy server as `https://<host>` in `baton_fleet::route` order: regions by the measured latencies, servers by rendezvous hashing of the group id, so every device of a group lands on the same relay and fails over in the same order.
- **One home relay.** The endpoint's relay map holds only the plan's current relay, so iroh's own latency choice never overrides the plan. Peers reach the link through it: hints and invites carry `current_relay()`.
- **Failover.** A watcher polls the endpoint's home relay status every 100 ms. When the current relay stays unconnected for `relay_failover` (down, or denying the connection as busy), the link moves to the next relay of the plan (wrapping around): by swapping the relay map entry when the new relay gets no token, by rebuilding the endpoint when it does. `set_relay_plan` with a new plan moves the link to its first relay; the same plan again changes nothing. A link bound with relays off turns them on with a plan (rebuilt on the same sockets, failover started); an empty plan is `InvalidHint`.
- **Tickets.** iroh 1.5 sends a relay's auth token as a bearer header and fixes it when it first dials that relay, and keeps relay connections by URL (also ones dialed for a peer homed on a relay outside the map), so a new token (renewal, clearing) for the relay in use, and a move to a relay that gets a token, rebuild the endpoint: same key, the old sockets (every handle to the old endpoint is dropped first; tried again for up to a second, then the configured addresses, which `bound_addrs` then reports), the new token; live connections close and are redialed by the next `open`. Own relays never get the token, and relays dialed for peers get none (enough for rendezvous). A relay never says whether it pays for a ticket: one it does not accept is admitted on its free tier. A deny means the relay is busy, so the link keeps its token, reconnects with it, and fails over a relay that stays busy.
- **What a relay checks.** The relay handshake proves the endpoint key; a relay decodes the token and verifies the ticket offline (`baton_ticket::Verifier::check` with `Subject::Node(<endpoint key>)` and service `RELAY`). The relay itself (a private repository) is not part of this crate.

## Post-quantum key exchange

Findings for iroh 1.5.0 with rustls 0.23.46:

- iroh's QUIC handshake is rustls TLS 1.3, and iroh lets the application pass its own rustls `CryptoProvider` (`Builder::crypto_provider`). It does not choose a key exchange group itself.
- rustls' `ring` provider has no ML-KEM. Its `aws-lc-rs` provider has `X25519MLKEM768` (the hybrid of X25519 and ML-KEM-768 standardized for TLS); it is offered first only with rustls' `prefer-post-quantum` feature.
- This crate therefore builds iroh with `tls-aws-lc-rs` only (no `ring` backend, no default features) and installs an aws-lc-rs provider whose groups are `X25519MLKEM768, X25519, secp256r1`, in that order. Between two Peleda nodes the hybrid group is always negotiated; the tests check `negotiated_key_exchange_group` on live connections for both policies.
- Classical groups stay in the provider because iroh uses the same provider for TLS to relays and discovery servers, which may not support ML-KEM. That outer TLS carries only already end-to-end encrypted QUIC packets. Peer connections are held to the policy by the after-handshake hook: with `Required`, a peer that negotiated anything else is closed (code 426) before any stream; a test dials with an X25519-only peer and is refused, and the same peer is served under `Preferred`.
- A man in the middle cannot downgrade the group selection without breaking the handshake, which is signed by the Ed25519 keys; `Required` makes that a hard rule rather than a property of the peers' configuration.
- What stays classical: authentication (Ed25519 raw public keys in TLS, Ed25519 frame signatures in `baton-mesh`). A future quantum computer could not decrypt recorded traffic, but an attacker who has one at connection time could impersonate a node. That needs post-quantum signatures in TLS and in the roster, which neither iroh nor rustls offer today.
- 0-RTT is not used, so no data travels under keys from a resumed classical session.

Fallback plan, if a target platform cannot build aws-lc (so only `ring` would be available): run an extra hybrid KEM handshake (X25519 + ML-KEM-768) as the first message of every connection, bind it to the TLS session with exported keying material, and encrypt the streams' content under the derived key. It is not implemented because the native TLS path works on every target we build today.

## Dependencies and licenses

iroh, iroh-base, noq (MIT OR Apache-2.0); `baton-fleet`, `baton-ticket` and `data-encoding` (MIT) for the plan and the token; `iroh-relay` with its `server` feature only as a dev-dependency through `baton-relay-local` (it builds rustls with `ring` too, in test builds only; every TLS configuration in the workspace passes its provider explicitly, so both providers present changes nothing); rustls (Apache-2.0 OR ISC OR MIT); aws-lc-rs (ISC AND (Apache-2.0 OR ISC)); aws-lc-sys (ISC, Apache-2.0, MIT, BSD-3-Clause combinations); url (MIT OR Apache-2.0). The rest of the tree is MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0 and CDLA-Permissive-2.0 (webpki roots), with a few Unlicense crates used only on wasm. aws-lc-sys compiles C code with the `cc` crate at build time (no CMake needed on macOS).

## Limits and platform notes

- Default features of iroh are off: no port mapping (UPnP/NAT-PMP/PCP), no metrics, no fast Apple datapath. Hole punching through relays still works when relays are configured.
- With relays disabled and no discovery, a peer is reachable only on the direct addresses given as hints.
- Connections are pooled per peer and protocol and kept until they idle out or fail; a failed pooled connection is redialed once per `open`.
- A stream accepted right as its listener is dropped can be reset after the accept byte was sent.
- Not yet checked: behavior in the iOS and Android background, binary size per platform.

## Tests

`cargo test -p baton-link-iroh` runs on loopback only, with discovery disabled. Relay tests (`src/relay_tests.rs`) run a real iroh relay server on `127.0.0.1` over plain HTTP (`baton-relay-local`) with relay-only links (`direct: false`): two links talk through the relay and report `PathKind::Relay`, links on one network report `Direct`, the ticket goes to a fleet relay and never to an own relay, a ticket the relay does not pay for stays presented on its free tier (the relay never says) and a good ticket then lifts it, a busy deny keeps the ticket for the next admission, a relay that stays busy is failed over with the ticket, a failover to a relay already dialed for a peer rebuilds so the ticket is presented there, setting, renewing (new bytes reach the relay) and clearing a ticket reconnect with and without it, a dead relay fails over to the next in order and a new plan returns to its own relay, a first relay down at bind sends the link to the second, a link bound without relays turns them on with a plan on the same sockets, plain `http` fleet relays off loopback are refused, and the plan's order and the fleet's rendezvous order are property-tested. The rest, with relays disabled: the conformance suite, endpoint id equals the identity key, hybrid group negotiated under both policies, a classical-only peer refused under `Required` and served under `Preferred` in both directions (dialing it and being dialed by it), hint merging and relay URL checks, discovery URL checks, plain `http` relay and pkarr URLs allowed only to loopback.
