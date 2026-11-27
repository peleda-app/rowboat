# rowboat-push-send-link

Implementation of `rowboat-push-send`: delivery straight to an online device of the group over the node's link (`baton-link`, protocol `push`), with no push service in between. The link admits only nodes the group log counts, both ways.

- `LinkSender::new(source, limit)`: `source` (`LinkSource`) gives the node's link while it is up; every delivery is bounded by `limit` (the node uses 3 s). It handles every platform: the node tries the link first for any device, once per delivery, and falls back to the device's push service when the link answers `Offline`.
- Wire: the opener writes `u32be(len) || version (1) || payload`; the device answers one byte, `1` when it took the payload (it opened with its push key) and `0` otherwise (`Rejected`). A peer the link cannot reach or does not trust is `Offline`.
- `receive(stream, limit)`, `ack(stream, taken)`: the device's side; `decode_frame(bytes)` reads a whole frame the same way (fuzz target `push_payload`). Frames of 1 to `MAX_PAYLOAD` payload bytes only.

Tests: the conformance suite over `baton-link-memory`, untrusted and unreachable devices, no link, hostile frames.
