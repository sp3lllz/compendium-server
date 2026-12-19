//! XChaCha20-Poly1305 sealed boxes: `version(1) || nonce(24) || ciphertext+tag`.
use crate::{keys::random_bytes, Error, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};

pub const FORMAT_V1: u8 = 1;

pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = random_bytes::<24>()?;
    let c = XChaCha20Poly1305::new(Key::from_slice(key));
    let ct = c
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::Decrypt)?;
    let mut out = Vec::with_capacity(25 + ct.len());
    out.push(FORMAT_V1);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < 25 + 16 {
        return Err(Error::Malformed);
    }
    if sealed[0] != FORMAT_V1 {
        return Err(Error::Version(sealed[0]));
    }
    let c = XChaCha20Poly1305::new(Key::from_slice(key));
    c.decrypt(XNonce::from_slice(&sealed[1..25]), Payload { msg: &sealed[25..], aad })
        .map_err(|_| Error::Decrypt)
}

/// AAD binding a record ciphertext to its vault, id and key epoch.
pub fn record_aad(vault_id: &[u8], record_id: &[u8], epoch: u32) -> Vec<u8> {
    let mut a = Vec::new();
    for part in [b"compendium/record/v1".as_slice(), vault_id, record_id] {
        a.extend_from_slice(&(part.len() as u32).to_be_bytes());
        a.extend_from_slice(part);
    }
    a.extend_from_slice(&epoch.to_be_bytes());
    a
}
