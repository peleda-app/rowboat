#!/usr/bin/env bash
# The quick check agents run while iterating (`mise run check-fast`): clippy over the workspace and
# nextest for the workspace packages changed against CHECK_FAST_BASE (HEAD by default), with their
# dependents. Fuzz workspaces, doctests, dojo and platform checks are left to `mise run check`.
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

package_of() {
  local d
  d="$(dirname "$1")"
  while :; do
    if [ -f "$d/Cargo.toml" ]; then
      if [ "$d" != "." ] && grep -q '^\[workspace\]' "$d/Cargo.toml"; then
        return
      fi
      if grep -q '^\[package\]' "$d/Cargo.toml"; then
        awk '/^\[/{p=($0=="[package]")} p&&/^name *= *"/{sub(/^name *= *"/,"");sub(/".*/,"");print;exit}' "$d/Cargo.toml"
        return
      fi
    fi
    if [ "$d" = "." ]; then return; fi
    d="$(dirname "$d")"
  done
}

all=0
packages=()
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
  p="$(package_of "$f")"
  if [ -n "$p" ]; then packages+=("$p"); fi
done < <({ git diff --name-only "$base" --; git ls-files --others --exclude-standard; } | sort -u)

if [ ${#packages[@]} -gt 0 ]; then
  sorted=()
  while IFS= read -r p; do sorted+=("$p"); done < <(printf '%s\n' "${packages[@]}" | sort -u)
  packages=("${sorted[@]}")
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
