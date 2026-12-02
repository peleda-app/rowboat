#!/usr/bin/env bash
# Prints `<name>=<commit>` for every sibling pinned in siblings.toml, for "$GITHUB_OUTPUT".
# With SIBLINGS=head it prints `<name>=` instead, so actions/checkout takes the default branch.
set -euo pipefail
export LC_ALL=C
file="$(cd "$(dirname "$0")/.." && pwd)/siblings.toml"
mode="${SIBLINGS:-pinned}"

fail() {
  echo "siblings-refs: $*" >&2
  exit 1
}

case "$mode" in
  pinned | head) ;;
  *) fail "SIBLINGS must be pinned or head, not '$mode'" ;;
esac
[ -f "$file" ] && [ ! -L "$file" ] || fail "$file is missing or not a regular file"

header='^[[:space:]]*\[siblings\][[:space:]]*(#.*)?$'
entry='^[[:space:]]*([a-z0-9][a-z0-9_-]*)[[:space:]]*=[[:space:]]*"([0-9a-f]{40})"[[:space:]]*(#.*)?$'
table=0
prev=""
out=()
n=0
while IFS= read -r line || [ -n "$line" ]; do
  n=$((n + 1))
  line="${line%$'\r'}"
  if [[ $line =~ ^[[:space:]]*(#.*)?$ ]]; then
    continue
  elif [[ $line =~ $header ]]; then
    [ "$table" -eq 0 ] || fail "line $n: [siblings] appears twice"
    table=1
  elif [[ $line =~ ^[[:space:]]*\[ ]]; then
    fail "line $n: only the [siblings] table is allowed"
  elif [[ $line =~ $entry ]]; then
    name="${BASH_REMATCH[1]}"
    sha="${BASH_REMATCH[2]}"
    [ "$table" -eq 1 ] || fail "line $n: an entry before [siblings]"
    if [ -n "$prev" ] && ! [[ $prev < $name ]]; then
      fail "line $n: siblings must be sorted by name and appear once"
    fi
    prev="$name"
    if [ "$mode" = head ]; then
      out+=("$name=")
    else
      out+=("$name=$sha")
    fi
  else
    fail "line $n: expected name = \"<40 lowercase hex digits>\""
  fi
done <"$file"
[ "$table" -eq 1 ] || fail "the [siblings] table is missing"
[ "${#out[@]}" -eq 0 ] || printf '%s\n' "${out[@]}"
