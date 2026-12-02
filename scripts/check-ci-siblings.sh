#!/usr/bin/env bash
# Fails when a job in .github/workflows/ci.yml checks out too few sibling repositories for Cargo to
# resolve the workspace and the fuzz workspace (each job's siblings copied alone into a scratch
# tree), or checks out a sibling the build does not need (dojo excepted).
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$(basename "$PWD")"
parent="$(dirname "$PWD")"
workflow=.github/workflows/ci.yml
manifests=(Cargo.toml)
[ -f fuzz/Cargo.toml ] && manifests+=(fuzz/Cargo.toml)
scratch="$(mktemp -d)"
restore() {
  local i
  for i in "${!manifests[@]}"; do
    local saved="$scratch/lock.$i" lock
    lock="$(dirname "${manifests[$i]}")/Cargo.lock"
    [ -f "$saved" ] && ! cmp -s "$saved" "$lock" && cp "$saved" "$lock"
  done
  rm -rf "$scratch"
}
trap restore EXIT
for i in "${!manifests[@]}"; do
  m="${manifests[$i]}"
  lock="$(dirname "$m")/Cargo.lock"
  [ -f "$lock" ] || continue
  cp "$lock" "$scratch/lock.$i"
  cargo fetch -q --manifest-path "$m" || { echo "ci-siblings: cargo fetch failed for $m" >&2; exit 2; }
done

jobs="$(awk '
  /^[[:space:]]*#/ { next }
  { line = $0; sub(/[[:space:]]+#.*$/, "", line) }
  line ~ /^jobs:[[:space:]]*$/ { in_jobs = 1; indent = -1; next }
  in_jobs && line ~ /^[^ ]/ { in_jobs = 0 }
  in_jobs && line ~ /[^[:space:]]/ {
    match(line, /^ */)
    if (indent < 0) indent = RLENGTH
    if (RLENGTH == indent && line ~ /^ *[A-Za-z0-9_-]+:[[:space:]]*$/) { job = line; gsub(/[ :]/, "", job); print job "\t" }
  }
  in_jobs && job && line ~ /repository:[[:space:]]*["\047]?peleda-app\// {
    r = line; sub(/.*peleda-app\//, "", r); sub(/[[:space:]"\047].*/, "", r); print job "\t" r
  }
' "$workflow")"

copy() {
  mkdir -p "$2"
  rsync -a --prune-empty-dirs --exclude target/ --exclude .git/ --exclude node_modules/ \
    --include '*/' --include '*.toml' --include Cargo.lock --include '*.rs' --exclude '*' \
    "$1/" "$2/"
}

resolves() {
  local tree="$1"
  shift
  rm -rf "$tree"
  mkdir -p "$tree"
  copy "$PWD" "$tree/$repo"
  for s in "$@"; do
    [ -d "$parent/$s" ] || { echo "ci-siblings: $s is not checked out beside $repo" >&2; return 2; }
    copy "$parent/$s" "$tree/$s"
  done
  for m in "${manifests[@]}"; do
    (cd "$tree/$repo" && cargo metadata --offline --format-version 1 --manifest-path "$m" >/dev/null 2>&1) || return 1
  done
}

status=0
for job in $(cut -f1 <<<"$jobs" | sort -u); do
  siblings=()
  while IFS= read -r s; do
    [ -n "$s" ] && [ "$s" != "$repo" ] && [ "$s" != dojo ] && siblings+=("$s")
  done < <(awk -F'\t' -v j="$job" '$1 == j { print $2 }' <<<"$jobs" | sort -u)
  rc=0
  resolves "$scratch/tree" ${siblings[@]+"${siblings[@]}"} || rc=$?
  if [ "$rc" -ne 0 ]; then
    [ "$rc" -eq 1 ] && echo "ci-siblings: job $job checks out too few siblings for Cargo (has: ${siblings[*]:-none})" >&2
    status=1
    continue
  fi
  for drop in ${siblings[@]+"${siblings[@]}"}; do
    rest=()
    for s in "${siblings[@]}"; do [ "$s" != "$drop" ] && rest+=("$s"); done
    if resolves "$scratch/tree" ${rest[@]+"${rest[@]}"}; then
      echo "ci-siblings: job $job checks out $drop, which the build does not need" >&2
      status=1
    fi
  done
done
exit "$status"
