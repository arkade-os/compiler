#!/bin/sh
# Says whether every compiled Arkade Script accepts exactly the spends the HIR interpreter does.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

vectors=$(mktemp)
trap 'rm -f "$vectors"' EXIT
HIR_VECTORS="$vectors" cargo test --manifest-path "$root/Cargo.toml" --lib \
  write_differential_vectors -- --ignored --nocapture
HIR_VECTORS="$vectors" go test -C "$root/tests/e2e" -run TestHIRInterpreterMatchesVM "$@"
