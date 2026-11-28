#!/usr/bin/env bash
# check-fast.sh picks the changed workspace packages, never a nested fuzz workspace, and widens to
# the whole workspace on workspace-wide files.
set -euo pipefail
script="$(cd "$(dirname "$0")/.." && pwd)/check-fast.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

fail() {
  echo "check-fast test: $1" >&2
  exit 1
}

package() {
  mkdir -p "$1/src"
  printf '[package]\nname = "%s"\nversion = "0.0.0"\n\n[dependencies]\nname = "decoy"\n' "$2" >"$1/Cargo.toml"
  echo "pub fn f() {}" >"$1/src/lib.rs"
}

git init -q .
git config user.email t@example.com
git config user.name t
git config commit.gpgsign false
printf '[workspace]\nmembers = ["crates/*"]\n' >Cargo.toml
echo "# r" >README.md
package crates/alpha demo-alpha
package crates/beta demo-beta
package "crates/with space" demo-space
package fuzz demo-fuzz
printf '\n[workspace]\n' >>fuzz/Cargo.toml
mkdir -p docs
echo "x" >docs/NOTES.md
git add -A
git commit -qm init

plan() { bash "$script" --print "$@"; }
reset() { git checkout -q -- . && git clean -qfd; }

out="$(plan)"
grep -q "no workspace package changed" <<<"$out" || fail "a clean tree selected packages"
grep -q "^run:" <<<"$out" && fail "a clean tree planned commands"

echo "// x" >>crates/alpha/src/lib.rs
out="$(plan)"
grep -q "changed packages: demo-alpha$" <<<"$out" || fail "missed a changed package"
grep -qF "run: cargo nextest run --workspace --no-tests=pass -E 'rdeps(=demo-alpha)'" <<<"$out" || fail "nextest filter is not rdeps of the package"
grep -qF "run: cargo clippy --workspace --all-targets -- -D warnings" <<<"$out" || fail "clippy is not workspace-wide"
reset

echo "// x" >>crates/beta/src/lib.rs
echo "x" >"crates/with space/new file.rs"
git rm -q crates/alpha/src/lib.rs
out="$(plan)"
grep -q "changed packages: demo-alpha demo-beta demo-space$" <<<"$out" || fail "missed deleted, untracked or spaced paths: $out"
grep -qF "'rdeps(=demo-alpha) | rdeps(=demo-beta) | rdeps(=demo-space)'" <<<"$out" || fail "filter does not join every package"
git reset -q
reset

echo "// x" >>fuzz/src/lib.rs
echo "y" >>docs/NOTES.md
echo "y" >>README.md
out="$(plan)"
grep -q "no workspace package changed" <<<"$out" || fail "fuzz or docs selected a package: $out"
reset

echo "# x" >>Cargo.toml
out="$(plan --args "--all-features" --also demo-beta "echo extra")"
grep -q "workspace-wide change" <<<"$out" || fail "root manifest did not widen to the workspace"
grep -qF "run: cargo nextest run --workspace --all-features" <<<"$out" || fail "workspace-wide nextest missing or filtered"
grep -qF "run: cargo clippy --workspace --all-targets --all-features -- -D warnings" <<<"$out" || fail "args not passed to clippy"
grep -qF "run: echo extra" <<<"$out" || fail "--also skipped on a workspace-wide change"
reset

mkdir -p .config
echo "[profile.default]" >.config/nextest.toml
grep -q "workspace-wide change" <<<"$(plan)" || fail "nextest config did not widen to the workspace"
reset

echo "// x" >>crates/alpha/src/lib.rs
out="$(plan --also demo-beta "echo beta-extra" --also demo-alpha "echo alpha-extra" --note crates/alpha "alpha note" --note crates/beta "beta note")"
grep -qF "run: echo alpha-extra" <<<"$out" || fail "--also missed its package"
grep -qF "beta-extra" <<<"$out" && fail "--also ran for an unchanged package"
grep -qF "note: alpha note" <<<"$out" || fail "--note missed its path"
grep -qF "beta note" <<<"$out" && fail "--note fired for an unchanged path"
reset

echo "x" >>docs/NOTES.md
out="$(plan --when docs/ "echo docs-changed" --when crates/ "echo crates-changed")"
grep -qF "run: echo docs-changed" <<<"$out" || fail "--when missed its path"
grep -qF "crates-changed" <<<"$out" && fail "--when fired for an unchanged path"
reset

git commit -q --allow-empty -m empty
echo "// x" >>crates/beta/src/lib.rs
git commit -qam beta
grep -q "no workspace package changed" <<<"$(plan)" || fail "committed work selected against HEAD"
grep -q "changed packages: demo-beta$" <<<"$(CHECK_FAST_BASE=HEAD~2 plan)" || fail "CHECK_FAST_BASE ignored"

bash "$script" --bogus >/dev/null 2>&1 && fail "accepted an unknown argument"
echo "check-fast: ok"
