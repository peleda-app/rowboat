#!/usr/bin/env bash
# The quick check agents run while iterating (`mise run check-fast`): clippy over the workspace and
# nextest for the workspace packages changed against CHECK_FAST_BASE (HEAD by default), with their
# dependents. A change in a separate workspace (fuzz/, an excluded or nested workspace) gets a cargo
# check of that workspace instead. Doctests, dojo and platform checks are left to `mise run check`.
#
#   --args "<cargo args>"   extra arguments for clippy and nextest (e.g. --all-features)
#   --also <package> "<cmd>" run cmd when that package changed
#   --when <prefix> "<cmd>"  run cmd when a changed path starts with prefix
#   --note <prefix> "<text>" print text when a changed path starts with prefix
#   --print                 print the plan instead of running it
set -euo pipefail

args=""
print=0
also=()
when=()
notes=()
while [ $# -gt 0 ]; do
  case "$1" in
    --args) args="$2"; shift 2 ;;
    --also) also+=("$2" "$3"); shift 3 ;;
    --when) when+=("$2" "$3"); shift 3 ;;
    --note) notes+=("$2" "$3"); shift 3 ;;
    --print) print=1; shift ;;
    *) echo "check-fast: unknown argument $1" >&2; exit 2 ;;
  esac
done

cd "$(git rev-parse --show-toplevel)"
base="${CHECK_FAST_BASE:-HEAD}"

has_section() {
  grep -Eq "^\[$2\][[:space:]]*(#.*)?$" "$1/Cargo.toml"
}

package_name() {
  awk '/^\[/{p=($0 ~ /^\[package\][[:space:]]*(#.*)?$/)} p&&/^name *= *"/{sub(/^name *= *"/,"");sub(/".*/,"");print;exit}' "$1/Cargo.toml"
}

excludes() {
  awk '
    /^\[/ { ws = ($0 ~ /^\[workspace\][[:space:]]*(#.*)?$/); grab = 0 }
    ws && /^[[:space:]]*exclude[[:space:]]*=/ { grab = 1 }
    grab {
      line = $0
      sub(/#.*/, "", line)
      rest = line
      while (match(rest, /"[^"]*"/)) {
        e = substr(rest, RSTART + 1, RLENGTH - 2)
        sub(/^\.\//, "", e)
        sub(/\/+$/, "", e)
        print e
        rest = substr(rest, RSTART + RLENGTH)
      }
      if (line ~ /\]/) grab = 0
    }
  ' "$1/Cargo.toml"
}

excluded() {
  local root="$1" dir="$2" rel e
  if [ "$root" = "." ]; then rel="$dir"; else rel="${dir#"$root"/}"; fi
  while IFS= read -r e; do
    [ -n "$e" ] || continue
    case "$rel" in
      "$e" | "$e"/*) return 0 ;;
    esac
  done < <(excludes "$root")
  return 1
}

workspace_of() {
  local dir="$1" w
  if has_section "$dir" workspace; then
    echo "$dir"
    return
  fi
  w="$dir"
  while [ "$w" != "." ]; do
    w="$(dirname "$w")"
    if [ -f "$w/Cargo.toml" ] && has_section "$w" workspace; then
      if excluded "$w" "$dir"; then echo "$dir"; else echo "$w"; fi
      return
    fi
  done
  echo "$dir"
}

owner_of() {
  local d
  d="$(dirname "$1")"
  while :; do
    if [ -f "$d/Cargo.toml" ] && { has_section "$d" package || has_section "$d" workspace; }; then
      break
    fi
    if [ "$d" = "." ]; then return; fi
    d="$(dirname "$d")"
  done
  if [ "$d" = "." ]; then
    if has_section . package; then echo "package $(package_name .)"; fi
    return
  fi
  local w
  w="$(workspace_of "$d")"
  if [ "$w" = "." ]; then
    if has_section "$d" package; then echo "package $(package_name "$d")"; fi
  else
    echo "workspace $w"
  fi
}

all=0
packages=()
workspaces=()
paths=()
while IFS= read -r f; do
  [ -n "$f" ] || continue
  paths+=("$f")
  case "$f" in
    Cargo.toml | Cargo.lock | rust-toolchain.toml | clippy.toml | .clippy.toml | rustfmt.toml | .rustfmt.toml | .config/nextest.toml | .cargo/*)
      all=1
      continue
      ;;
  esac
  where="$(owner_of "$f")"
  case "$where" in
    "package "*)
      p="${where#package }"
      if ! [[ "$p" =~ ^[A-Za-z0-9_-]+$ ]]; then
        echo "check-fast: refusing package name of $f" >&2
        exit 2
      fi
      packages+=("$p")
      ;;
    "workspace "*) workspaces+=("${where#workspace }") ;;
  esac
done < <({ git diff --name-only "$base" --; git ls-files --others --exclude-standard; } | sort -u)

if [ ${#packages[@]} -gt 0 ]; then
  sorted=()
  while IFS= read -r p; do sorted+=("$p"); done < <(printf '%s\n' "${packages[@]}" | sort -u)
  packages=("${sorted[@]}")
fi
if [ ${#workspaces[@]} -gt 0 ]; then
  sorted=()
  while IFS= read -r p; do sorted+=("$p"); done < <(printf '%s\n' "${workspaces[@]}" | sort -u)
  workspaces=("${sorted[@]}")
fi

plan=()
if [ "$all" = 1 ] || [ ${#packages[@]} -gt 0 ]; then
  plan+=("cargo clippy --workspace --all-targets${args:+ $args} -- -D warnings")
  if [ "$all" = 1 ]; then
    plan+=("cargo nextest run --workspace${args:+ $args}")
  else
    filter=""
    for p in "${packages[@]}"; do
      filter="${filter:+$filter | }rdeps(=$p)"
    done
    plan+=("cargo nextest run --workspace${args:+ $args} --no-tests=pass -E '$filter'")
  fi
fi
for w in ${workspaces[@]+"${workspaces[@]}"}; do
  plan+=("cargo check --manifest-path $(printf '%q' "$w/Cargo.toml") --all-targets")
done
i=0
while [ $i -lt ${#also[@]} ]; do
  hit="$all"
  for p in ${packages[@]+"${packages[@]}"}; do
    if [ "$p" = "${also[$i]}" ]; then hit=1; fi
  done
  if [ "$hit" = 1 ]; then plan+=("${also[$((i + 1))]}"); fi
  i=$((i + 2))
done
touched() {
  local f
  for f in ${paths[@]+"${paths[@]}"}; do
    case "$f" in
      "$1"*) return 0 ;;
    esac
  done
  return 1
}
i=0
while [ $i -lt ${#when[@]} ]; do
  if touched "${when[$i]}"; then plan+=("${when[$((i + 1))]}"); fi
  i=$((i + 2))
done
messages=()
i=0
while [ $i -lt ${#notes[@]} ]; do
  if touched "${notes[$i]}"; then messages+=("${notes[$((i + 1))]}"); fi
  i=$((i + 2))
done

if [ "$all" = 1 ]; then
  echo "check-fast: workspace-wide change, every package"
elif [ ${#packages[@]} -gt 0 ]; then
  echo "check-fast: changed packages: ${packages[*]}"
else
  echo "check-fast: no workspace package changed against $base"
fi
if [ ${#workspaces[@]} -gt 0 ]; then
  echo "check-fast: separate workspaces: ${workspaces[*]}"
fi
for c in ${plan[@]+"${plan[@]}"}; do
  if [ "$print" = 1 ]; then
    echo "run: $c"
  else
    echo "check-fast: $c"
    bash -c "$c"
  fi
done
for m in ${messages[@]+"${messages[@]}"}; do
  echo "note: $m"
done
