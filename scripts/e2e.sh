#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

cargo build --manifest-path "$root/Cargo.toml" --workspace --bins
vectors=$(mktemp)
trap 'rm -f "$vectors"' EXIT
"$root/target/debug/superopt" vectors >"$vectors"
ARKADEC="$root/target/debug/arkadec" SUPEROPT_VECTORS="$vectors" go test -C "$root/tests/e2e" "$@"
# Optimized and unoptimized Arkade Scripts must behave identically on the Arkade VM.
ARKADEC="$root/target/debug/arkadec" ARKADEC_NO_OPTIMIZE=1 go test -C "$root/tests/e2e" "$@"
