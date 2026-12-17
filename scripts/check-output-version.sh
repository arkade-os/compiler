#!/bin/sh
# Compare compiled contracts with the last release's (scripts/compare-output.sh). Fail when any
# differs while the working tree's version still satisfies `^<last release>`: such a change must
# bump the version, so `pragma arkade ^...` no longer admits the new compiler and every contract
# opts in by raising its pragma.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
last=$(git -C "$root" describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' HEAD)
status=0
"$root/scripts/compare-output.sh" "$last" || status=$?
case $status in
  0) exit 0 ;;
  1) ;;
  *) exit "$status" ;;
esac

# arkadec rejects this pragma before reading the contract, and only when its version leaves the
# range; any other outcome, a crash included, fails.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
echo "pragma arkade ^${last#v} || <${last#v}; contract C() {}" >"$work/probe.ark"
if ! "$root/target/debug/arkadec" --check "$work/probe.ark" | grep 'pragma requires arkade' >/dev/null; then
  echo "::error::Compiled contracts differ from $last (listed above). Bump the version in Cargo.toml [workspace.package] and npm/package.json out of ^${last#v}, then raise \`pragma arkade\` in examples/ and tests/e2e/contracts/."
  exit 1
fi
echo "Compiled contracts differ from $last; the version leaves ^${last#v}."
