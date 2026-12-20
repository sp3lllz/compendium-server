# Compendium server

Self-hosted, end-to-end encrypted sync server for **Compendium**, a digital commonplace book (links, notes, quotes, photos, reminders). The apps work fully on their own; this server is optional and lets your devices, a web UI and browser extensions share one encrypted collection.

- `crates/compendium-protocol` (Apache-2.0): encryption, recovery phrase, device keys, per-field merge, wire types. Used by the apps too.
- `crates/compendium-server` (AGPL-3.0): the sync server.

**Zero knowledge:** records and photos are encrypted on your devices (XChaCha20-Poly1305). The server stores ciphertext only. Your vault key is recoverable only with a 24-word phrase that never leaves you. Devices authenticate with Ed25519 signatures, so there are no passwords; sign-in to your account will be via OpenID Connect (Pocket ID or any provider).

## Status
Working and tested: OpenID Connect sign-in (Authorization Code + PKCE, tested against a mock provider including forged tokens), device enrolment and revocation, signature auth, versioned record sync with conflict detection, immutable encrypted blob storage with quotas, escrow storage, change feed and server-sent events. Not yet: the web UI, rate limiting.

## Running behind Traefik on your own domain
See `deploy/traefik/docker-compose.example.yml`. In Pocket ID create an OIDC client with the callback URL `https://compendium.myhomelab.com/v1/auth/oidc/callback` (PKCE on), and set `COMPENDIUM_PUBLIC_URL` to the same public address. Notes:
- Serve it over HTTPS: browsers only allow the web app's encryption APIs on secure origins.
- Traefik only routes containers whose Docker health check is passing, so give it about 30 seconds after a restart.
- Live updates use server-sent events; Traefik passes these through unbuffered by default.
- If your identity provider uses a private/homelab CA, mount its certificate and set `COMPENDIUM_EXTRA_CA_FILE`.
- `deploy/traefik-test/run.sh` builds this whole shape locally (Traefik with a throwaway CA, real Pocket ID, Compendium) and drives it with browsers: sign-in through Pocket ID, vault creation, a second browser, live updates, large photos, device removal, and the phone-app redirect flow.

## Sign-in (OpenID Connect)
Works with Pocket ID or any provider that supports Authorization Code + PKCE. Create an OIDC client whose redirect URI is `<COMPENDIUM_PUBLIC_URL>/v1/auth/oidc/callback`, then set:

| Variable | Meaning |
|---|---|
| `COMPENDIUM_OIDC_ISSUER` | Provider URL (https required) |
| `COMPENDIUM_OIDC_CLIENT_ID` / `COMPENDIUM_OIDC_CLIENT_SECRET` | Client credentials (secret optional for public clients) |
| `COMPENDIUM_PUBLIC_URL` | Public URL of this server |
| `COMPENDIUM_REDIRECT_URIS` | Comma-separated client redirect URIs (default `compendium://auth`; add the web UI's) |
| `COMPENDIUM_ALLOWED_SUBS` | Optional comma-separated allow-list of provider user ids |

Clients never talk to the provider directly. They get a one-time code from this server and exchange it with their own PKCE verifier. After the first sign-in each device authenticates with its own key, so no provider tokens are stored on phones.

## Run (development)
```
COMPENDIUM_DEV_INSECURE=1 cargo run -p compendium-server   # disables sign-in; never expose it
```
`COMPENDIUM_DATA_DIR` (default `./data`) and `COMPENDIUM_BIND` (default `0.0.0.0:8080`) are configurable. Put a TLS reverse proxy in front for real use. See `docker/compose.example.yml`.

## Build and test (server and web UI are one product)
The web UI is compiled into the server binary (`--features embed-web`), so the UI you ship is always the one that was tested against that server.

`scripts/test-all.sh` builds the wasm module and web bundle, builds the single binary with the UI embedded, runs every Rust test, then drives that binary with a real browser (Playwright). `docker build .` produces the same single binary.

During development you can serve a freshly built `web/dist` from disk with `COMPENDIUM_WEB_DIR`.
