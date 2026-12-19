#!/bin/bash
# The web UI is part of the server: build and test them together, always.
# Builds the wasm module and web bundle, bakes the bundle into the server binary,
# runs every Rust test, then drives that single binary with a real browser.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH=$HOME/.hermes/tools/node-26.15.1-darwin-arm64/bin:/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:$PATH

echo "== web: wasm + bundle"
(cd web && npm run wasm >/dev/null 2>&1 && npx svelte-check --tsconfig ./tsconfig.json --threshold error && npx vite build >/dev/null)

echo "== server with the UI embedded"
cargo build --features embed-web -p compendium-server

echo "== rust tests (protocol, server, OIDC, wasm build)"
cargo test --workspace --features compendium-server/embed-web
cargo check -p compendium-wasm --target wasm32-unknown-unknown

echo "== browser tests against the embedded binary (no COMPENDIUM_WEB_DIR)"
(cd web && E2E_EMBEDDED=1 npx playwright test)
