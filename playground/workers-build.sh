#!/bin/bash
# Build the playground on Workers Builds. That image has Node.js and does not include Rust or wasm-pack.
# Workers Builds persists ~/.npm between builds and nothing else, so the toolchain, registry, and
# compile output live there. A later build reuses them instead of downloading Rust again.

set -euo pipefail

cd "$(dirname "$0")/.."

if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ]; then
  echo "workers-build.sh installs the Linux x86_64 wasm-pack binary. Use ./playground/build.sh locally." >&2
  exit 1
fi

RUST_CACHE="${HOME}/.npm/arkade-rust"
export RUSTUP_HOME="${RUST_CACHE}/rustup"
export CARGO_HOME="${RUST_CACHE}/cargo"
export CARGO_TARGET_DIR="${RUST_CACHE}/target"
# Release builds are not incremental unless asked. Cached output then recompiles only what changed.
export CARGO_INCREMENTAL=1
export PATH="${CARGO_HOME}/bin:${PATH}"
# The playground build typechecks with typescript and does not launch a browser.
export PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable --target wasm32-unknown-unknown --no-modify-path
fi
if ! rustup target list --installed | grep -qx 'wasm32-unknown-unknown'; then
  rustup target add wasm32-unknown-unknown
fi

if ! command -v wasm-pack >/dev/null 2>&1 || [ "$(wasm-pack --version)" != "wasm-pack 0.15.1" ]; then
  tmp="$(mktemp -d)"
  curl -fsSL "https://github.com/wasm-bindgen/wasm-pack/releases/download/v0.15.1/wasm-pack-v0.15.1-x86_64-unknown-linux-musl.tar.gz" | tar -xz -C "$tmp"
  mkdir -p "${CARGO_HOME}/bin"
  install "$tmp/wasm-pack-v0.15.1-x86_64-unknown-linux-musl/wasm-pack" "${CARGO_HOME}/bin/wasm-pack"
  rm -rf "$tmp"
fi

./playground/build.sh
node playground/imports.test.mjs
node playground/completions.test.mjs
