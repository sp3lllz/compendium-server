//! Compendium protocol: encryption, recovery phrase and per-field merge.
//! Licensed Apache-2.0 so closed-source clients can link it.
pub mod aead;
pub mod device;
pub mod entry;
pub mod wire;
pub mod keys;
pub mod merge;
pub mod passkey;
pub mod recovery;
pub mod session;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("decryption failed")]
    Decrypt,
    #[error("unsupported format version {0}")]
    Version(u8),
    #[error("malformed data")]
    Malformed,
    #[error("invalid recovery phrase")]
    Phrase,
    #[error("random number generator failure")]
    Rng,
}
pub type Result<T> = std::result::Result<T, Error>;
