//! 24-word recovery phrase and the server-held escrow blob.
use crate::{aead, keys, keys::VaultKey, Error, Result};
use bip39::{Language, Mnemonic};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoverySecret([u8; 32]);

impl RecoverySecret {
    pub fn generate() -> Result<Self> {
        Ok(Self(keys::random_bytes::<32>()?))
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn to_phrase(&self) -> String {
        Mnemonic::from_entropy_in(Language::English, &self.0).expect("32 bytes").to_string()
    }
    pub fn from_phrase(phrase: &str) -> Result<Self> {
        let m = Mnemonic::parse_in_normalized(Language::English, &phrase.trim().to_lowercase())
            .map_err(|_| Error::Phrase)?;
        let (e, n) = m.to_entropy_array();
        if n != 32 {
            return Err(Error::Phrase);
        }
        let mut s = [0u8; 32];
        s.copy_from_slice(&e[..32]);
        Ok(Self(s))
    }
    fn wrap_key(&self) -> [u8; 32] {
        keys::derive(&self.0, b"compendium/v1/escrow")
    }
}

fn escrow_aad(epoch: u32) -> Vec<u8> {
    let mut a = b"compendium/escrow/v1".to_vec();
    a.extend_from_slice(&epoch.to_be_bytes());
    a
}

/// Wrap a vault key for server-side storage. The server cannot open it.
pub fn escrow_wrap(rs: &RecoverySecret, vk: &VaultKey, epoch: u32) -> Result<Vec<u8>> {
    aead::seal(&rs.wrap_key(), &escrow_aad(epoch), vk.as_bytes())
}

pub fn escrow_unwrap(rs: &RecoverySecret, blob: &[u8], epoch: u32) -> Result<VaultKey> {
    let mut pt = aead::open(&rs.wrap_key(), &escrow_aad(epoch), blob)?;
    if pt.len() != 32 {
        pt.zeroize();
        return Err(Error::Malformed);
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&pt);
    pt.zeroize();
    Ok(VaultKey::from_bytes(k))
}
