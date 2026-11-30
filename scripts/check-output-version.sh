#!/bin/sh
# Compile examples/, tests/e2e/contracts/ and the differential fuzzer's cases with the last
# release's arkadec and with the working tree's, optimized and not, and list each one whose
# exit status or codeHash differs. codeHash covers every artifact field that determines the
# scripts and none of source, compiler, updatedAt or fingerprint. Fail when any differs while
# the working tree's version still satisfies `^<last release>`: such a change must bump the
# version, so `pragma arkade ^...` no longer admits the new compiler and every contract opts in
# by raising its pragma.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
last=$(git -C "$root" describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' HEAD)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

code_hash() {
  sed -n 's/^  "codeHash": "\(sha256:[0-9a-f]*\)",$/\1/p' "$1" | grep .
}

mkdir "$work/base" "$work/fuzz"
git -C "$root" archive -o "$work/base.tar" "$last"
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
        echo "check-output-version: arkadec $last exited with $b and the working tree's with $h on $contract $flag" >&2
        exit 1
        ;;
    esac
    if [ "$b" != "$h" ]; then
      echo "${contract#"$work/fuzz/"} $flag: exit status $b -> $h"
      changed=$((changed + 1))
      continue
    fi
    [ "$h" = 0 ] || continue
    b=$(code_hash "$work/base.json") && h=$(code_hash "$work/head.json") ||
      { echo "check-output-version: no codeHash in the artifacts of $contract" >&2; exit 1; }
    if [ "$b" != "$h" ]; then
      echo "${contract#"$work/fuzz/"} $flag: codeHash differs"
      changed=$((changed + 1))
    fi
  done
done <"$work/corpus"

echo "$changed of $total compilations differ from $last"
[ "$changed" = 0 ] && exit 0

# arkadec rejects this pragma before reading the contract, and only when its version leaves the
# range; any other outcome, a crash included, fails.
echo "pragma arkade ^${last#v} || <${last#v}; contract C() {}" >"$work/probe.ark"
if ! "$head" --check "$work/probe.ark" | grep 'pragma requires arkade' >/dev/null; then
  echo "::error::Compiled contracts differ from $last (listed above). Bump the version in Cargo.toml [workspace.package] and npm/package.json out of ^${last#v}, then raise \`pragma arkade\` in examples/ and tests/e2e/contracts/."
  exit 1
fi
echo "Compiled contracts differ from $last; the version leaves ^${last#v}."
