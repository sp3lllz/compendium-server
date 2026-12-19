//! Unlocking a vault with a passkey (WebAuthn PRF extension) instead of typing the recovery phrase.
//!
//! The authenticator derives a 32-byte secret from a fixed salt (`PRF_SALT`). We use it as a key
//! to wrap the vault key and recovery secret. Nothing here talks to a server: the passkey is used
//! purely as a key source, so it can be scoped to any relying-party id the app can use.
use crate::{aead, keys, keys::VaultKey, recovery::RecoverySecret, Error, Result};
use zeroize::Zeroize;

/// The PRF `first` input every client must use. Changing it would orphan existing slots.
pub const PRF_SALT: &[u8] = b"compendium/passkey-unlock/v1";

fn wrap_key(prf: &[u8]) -> Result<[u8; 32]> {
    if prf.len() != 32 {
        return Err(Error::Malformed);
    }
    Ok(keys::derive(prf, b"compendium/v1/passkey-slot"))
}

fn aad(epoch: u32) -> Vec<u8> {
    let mut a = b"compendium/slot/v1".to_vec();
    a.extend_from_slice(&epoch.to_be_bytes());
    a
}

/// Wrap the vault key and recovery secret under a passkey's PRF output.
pub fn slot_wrap(prf: &[u8], vk: &VaultKey, rs: &RecoverySecret, epoch: u32) -> Result<Vec<u8>> {
    let mut plain = Vec::with_capacity(64);
    plain.extend_from_slice(vk.as_bytes());
    plain.extend_from_slice(rs.as_bytes());
    let out = aead::seal(&wrap_key(prf)?, &aad(epoch), &plain);
    plain.zeroize();
    out
}

pub fn slot_unwrap(prf: &[u8], blob: &[u8], epoch: u32) -> Result<(VaultKey, RecoverySecret)> {
    let mut plain = aead::open(&wrap_key(prf)?, &aad(epoch), blob)?;
    if plain.len() != 64 {
        plain.zeroize();
        return Err(Error::Malformed);
    }
    let (mut k, mut r) = ([0u8; 32], [0u8; 32]);
    k.copy_from_slice(&plain[..32]);
    r.copy_from_slice(&plain[32..]);
    plain.zeroize();
    Ok((VaultKey::from_bytes(k), RecoverySecret::from_bytes(r)))
}
