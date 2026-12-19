//! Device identity keys (Ed25519) and the challenge-response used to authenticate to the server.
use crate::{keys::random_bytes, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceKey([u8; 32]);

impl DeviceKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes::<32>()?))
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
    pub fn public(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.0).verifying_key().to_bytes()
    }
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        SigningKey::from_bytes(&self.0).sign(msg).to_bytes()
    }
}

pub fn verify(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    match VerifyingKey::from_bytes(public) {
        Ok(vk) => vk.verify(msg, &Signature::from_bytes(sig)).is_ok(),
        Err(_) => false,
    }
}

/// The exact bytes a device signs to prove it holds its key. Domain-separated and bound to
/// the server-issued nonce and the device id so a signature cannot be replayed elsewhere.
pub fn auth_message(device_id: &str, nonce: &[u8]) -> Vec<u8> {
    let mut m = b"compendium/auth/v1\0".to_vec();
    m.extend_from_slice(&(device_id.len() as u32).to_be_bytes());
    m.extend_from_slice(device_id.as_bytes());
    m.extend_from_slice(nonce);
    m
}

/// Content address of an encrypted blob: lowercase hex BLAKE3 of the ciphertext.
pub fn blob_id(ciphertext: &[u8]) -> String {
    blake3::hash(ciphertext).to_hex().to_string()
}
