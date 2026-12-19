//! Compendium sync server. Stores only ciphertext; authenticates devices by Ed25519 signature.
pub mod api;
pub mod oidc;
pub mod store;

pub use api::{app, AppState, Config};
