#!/bin/sh
# Says whether superopt still agrees with the compiler and the Arkade VM.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
manifest="$here/Cargo.toml"

# The tests skip their proofs without Z3, which would pass a rewrite table nobody proved.
command -v z3 >/dev/null || { echo "z3 is not on the path (brew install z3)" >&2; exit 1; }

cargo fmt --manifest-path "$manifest" --check
cargo clippy --manifest-path "$manifest" --all-targets -- -D warnings
cargo test --manifest-path "$manifest"

vectors=$(mktemp)
trap 'rm -f "$vectors"' EXIT
cargo run --quiet --manifest-path "$manifest" -- vectors >"$vectors"
SUPEROPT_VECTORS="$vectors" go test -C "$root/tests/e2e" -run TestSuperoptInterpreterMatchesVM
