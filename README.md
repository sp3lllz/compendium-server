# Compendium server

Self-hosted, end-to-end encrypted sync server for **Compendium**, a digital commonplace book (links, notes, quotes, photos, reminders). The apps work fully on their own; this server is optional and lets your devices, a web UI and browser extensions share one encrypted collection.

- `crates/compendium-protocol` (Apache-2.0): encryption, recovery phrase, device keys, per-field merge, wire types. Used by the apps too.
- `crates/compendium-server` (AGPL-3.0): the sync server.

**Zero knowledge:** records and photos are encrypted on your devices (XChaCha20-Poly1305). The server stores ciphertext only. Your vault key is recoverable only with a 24-word phrase that never leaves you. Devices authenticate with Ed25519 signatures, so there are no passwords; sign-in to your account will be via OpenID Connect (Pocket ID or any provider).

## Status
Working and tested: device enrolment and revocation, signature auth, versioned record sync with conflict detection, content-addressed blob storage with quotas, escrow storage, change feed and server-sent events. Not yet: OIDC sign-in (a dev-only bypass exists), the web UI, rate limiting.

## Run (development)
```
COMPENDIUM_DEV_INSECURE=1 cargo run -p compendium-server   # disables sign-in; never expose it
```
`COMPENDIUM_DATA_DIR` (default `./data`) and `COMPENDIUM_BIND` (default `0.0.0.0:8080`) are configurable. Put a TLS reverse proxy in front for real use. See `docker/compose.example.yml`.

## Test
`cargo test`
