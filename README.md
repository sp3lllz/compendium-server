# Compendium server

Self-hosted, end-to-end encrypted sync server, web UI and protocol crate for **Compendium**, a digital commonplace book (links, notes, quotes, photos, reminders).

Status: early design. See the protocol crate in `crates/compendium-protocol` (Apache-2.0, so the closed-source apps can link it). The server and web UI are AGPL-3.0.

The server never sees plaintext: records are encrypted client-side (XChaCha20-Poly1305), the vault key is recoverable only with a 24-word phrase, and sign-in is passwordless via OIDC.
