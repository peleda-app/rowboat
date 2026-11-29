# rowboat-remote

Contract of remote content (NODE.md, "Original view and Rinse"): the person's per-sender consent and the fetcher that loads a message's remote images. Nothing here fetches.

## Consent

`RemoteSenders { v, senders }`: the senders whose messages may load remote content. An address entry (`ada@example.com`) allows that address, a domain entry (`example.com`) the domain and its subdomains, compared without ASCII case (`rowboat_rules::sender_listed`, shared with the notification mutes). Lowercase, sorted, no duplicates, at most `MAX_SENDERS` (200) entries and `MAX_SENDERS_BYTES` encoded: one canonical postcard encoding (`encode`, `decode` refuses anything else, fuzzed as `remote_senders`). `with(entry, allowed)` trims and lowercases an entry and adds or removes it. The default allows nobody. The node keeps it as the signed group record `RecordKey::RemoteContent`, written only by a counting desktop or phone.

## Fetcher

`RemoteFetcher::fetch(FetchRequest { url, max_bytes, timeout_ms }) -> Result<Bytes, RemoteError>`, `#[async_trait]`, `Send + Sync`. Every implementation guarantees:

- `FetchRequest::check` first: `Invalid` for `max_bytes` outside 1..=`MAX_FETCH_BYTES` (16 MiB) or `timeout_ms` outside 1..=`MAX_FETCH_MS` (60 s), `Refused` for a URL failing `url_ok` (rinse's `remote_image_url_ok` within `MAX_URL`); nothing is sent for a refused request;
- connections only to addresses passing `address_ok` (public by rinse's rules, IPv4-mapped and NAT64 forms judged by their IPv4 part), checked on the address actually connected to, never through a proxy;
- at most `MAX_REDIRECTS` (3) redirects, each target checked like the first URL before it is requested; one more is `Failed`;
- no cookie, `Referer`, credential or header naming the person, node or message;
- the body cut at `max_bytes` (`TooLarge`) and the whole call within `timeout_ms` (`Timeout`); other failures `Unreachable` or `Failed`;
- URLs and bodies never logged; concurrent calls allowed.

`RemoteError` (`Invalid`, `Refused`, `TooLarge`, `Timeout`, `Unreachable`, `Failed`) carries no URL, address or body.

## Conformance suite

`testing::run(&dyn RemoteFetcher)` (feature `testing`): every URL of `testing::HOSTILE_URLS` (loopback, private, link-local, metadata, CGNAT, mapped and NAT64 forms, local names, numeric hosts, credentials, other schemes, malformed) and an overlong URL are `Refused`, every out-of-range limit `Invalid`, all without a request. What needs a network (the address connected to, redirects, size, time, headers) each implementation tests against a loopback server. `testing::RecordingFetcher` serves fixed bodies and records every URL it would have requested, for callers' tests that prove nothing left.
