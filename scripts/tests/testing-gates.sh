#!/usr/bin/env bash
# Switches that weaken durability exist only behind a `testing` feature: a crate outside the
# workspace that depends on skein-storage-fs without it cannot turn off flushing, and can with it.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() {
  echo "testing-gates test: $1" >&2
  exit 1
}

probe() {
  local dir="$tmp/$1" features="$2"
  mkdir -p "$dir/src"
  cat >"$dir/Cargo.toml" <<EOF
[package]
name = "gate-probe"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
skein-storage-fs = { path = "$root/skein/crates/storage-fs", features = [$features] }
EOF
  cat >"$dir/src/lib.rs" <<'EOF'
pub fn unflushed(p: &std::path::Path) -> skein_storage_fs::FsObjects {
    skein_storage_fs::FsObjects::open(p).unwrap().without_flush()
}
EOF
  cp "$root/Cargo.lock" "$dir/Cargo.lock"
  (cd "$root" && cargo check -q --offline --manifest-path "$dir/Cargo.toml" --target-dir "$tmp/target" 2>"$dir/err")
}

(cd "$root" && cargo fetch -q) || fail "cargo fetch failed for the workspace"

if probe plain ""; then
  fail "FsObjects::without_flush is reachable without the testing feature"
fi
grep -q "without_flush" "$tmp/plain/err" || {
  cat "$tmp/plain/err" >&2
  fail "the plain probe failed for another reason than without_flush"
}
probe testing '"testing"' || {
  cat "$tmp/testing/err" >&2
  fail "FsObjects::without_flush is missing with the testing feature"
}
echo "testing-gates test: ok"
