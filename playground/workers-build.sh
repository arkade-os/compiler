#!/bin/bash
# Build the playground on Workers Builds. That image has Node.js and does not include Rust or wasm-pack.

set -euo pipefail

cd "$(dirname "$0")/.."

if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ]; then
  echo "workers-build.sh installs the Linux x86_64 wasm-pack binary. Use ./playground/build.sh locally." >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable --target wasm32-unknown-unknown
fi
if [ -f "$HOME/.cargo/env" ]; then
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
if ! rustup target list --installed | grep -qx 'wasm32-unknown-unknown'; then
  rustup target add wasm32-unknown-unknown
fi

if ! command -v wasm-pack >/dev/null 2>&1 || [ "$(wasm-pack --version)" != "wasm-pack 0.15.1" ]; then
  tmp="$(mktemp -d)"
  curl -fsSL "https://github.com/wasm-bindgen/wasm-pack/releases/download/v0.15.1/wasm-pack-v0.15.1-x86_64-unknown-linux-musl.tar.gz" | tar -xz -C "$tmp"
  mkdir -p "$HOME/.cargo/bin"
  install "$tmp/wasm-pack-v0.15.1-x86_64-unknown-linux-musl/wasm-pack" "$HOME/.cargo/bin/wasm-pack"
  rm -rf "$tmp"
fi

./playground/build.sh
node playground/imports.test.mjs
node playground/completions.test.mjs
