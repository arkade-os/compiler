#!/bin/sh
# Compile examples/, tests/e2e/contracts/ and the differential fuzzer's cases with arkadec built
# from <ref> and from the working tree, optimized and not, and list each one whose exit status or
# codeHash differs, except a contract only the working tree accepts, which had no output to change.
# codeHash covers every artifact field that determines the scripts and none of source, compiler,
# updatedAt or fingerprint. Exits 1 when any differs, 2 on any other failure.
set -eu

[ $# = 1 ] || { echo "usage: $0 <git ref>" >&2; exit 2; }
ref=$1
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d) || exit 2
# set -e exits with the failing command's own status, often 1; only a difference may exit 1.
trap 'status=$?; rm -rf "$work"; [ "$status" = 0 ] || [ -n "${differ-}" ] || exit 2; exit "$status"' EXIT

code_hash() {
  sed -n 's/^  "codeHash": "\(sha256:[0-9a-f]*\)",$/\1/p' "$1" | grep .
}

mkdir "$work/base" "$work/fuzz"
git -C "$root" archive -o "$work/base.tar" "$ref"
# -m stamps the files with the current time, so cargo rebuilds the crate instead of reusing a
# binary built from other sources of the same version.
tar -m -x -f "$work/base.tar" -C "$work/base"
cargo build --quiet --manifest-path "$work/base/Cargo.toml" --target-dir "$root/target/compare-output" --bin arkadec
cargo build --quiet --manifest-path "$root/Cargo.toml" --target-dir "$root/target" --bin arkadec
base="$root/target/compare-output/debug/arkadec"
head="$root/target/debug/arkadec"
ARKADE_FUZZ_CORPUS="$work/fuzz" go test -C "$root/tests/e2e" -run '^TestWriteFuzzCorpus$'

cd "$root"
find examples tests/e2e/contracts "$work/fuzz" -name '*.ark' >"$work/found"
sort "$work/found" >"$work/corpus"
total=0
changed=0
while IFS= read -r contract; do
  for flag in "" "--no-optimize"; do
    total=$((total + 1))
    "$base" "$contract" $flag -o "$work/base.json" </dev/null >/dev/null 2>&1 && b=0 || b=$?
    "$head" "$contract" $flag -o "$work/head.json" </dev/null >/dev/null 2>&1 && h=0 || h=$?
    # arkadec exits 1 on a rejected contract; anything else is a crash or a failed launch.
    case $b$h in
      [01][01]) ;;
      *)
        echo "compare-output: arkadec $ref exited with $b and the working tree's with $h on $contract $flag" >&2
        exit 2
        ;;
    esac
    [ "$b$h" != 10 ] || continue
    if [ "$b" != "$h" ]; then
      echo "${contract#"$work/fuzz/"} $flag: exit status $b -> $h"
      changed=$((changed + 1))
      continue
    fi
    [ "$h" = 0 ] || continue
    b=$(code_hash "$work/base.json") && h=$(code_hash "$work/head.json") ||
      { echo "compare-output: no codeHash in the artifacts of $contract" >&2; exit 2; }
    if [ "$b" != "$h" ]; then
      echo "${contract#"$work/fuzz/"} $flag: codeHash differs"
      changed=$((changed + 1))
    fi
  done
done <"$work/corpus"

echo "$changed of $total compilations differ from $ref"
[ "$changed" = 0 ] || { differ=1; exit 1; }
