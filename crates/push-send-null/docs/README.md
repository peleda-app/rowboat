# rowboat-push-send-null

Implementation of `rowboat-push-send` that accepts every well-formed delivery for every platform and drops it. For nodes without push services and for tests: `taken()` counts the deliveries it took, `last()` returns the last payload. Runs the conformance suite (`cargo test -p rowboat-push-send-null`).
