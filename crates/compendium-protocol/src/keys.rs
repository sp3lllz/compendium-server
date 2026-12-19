use crate::{Error, Result};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|_| Error::Rng)?;
    Ok(b)
}

/// 256-bit vault key for one key epoch.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey(pub(crate) [u8; 32]);

impl VaultKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(random_bytes::<32>()?))
    }
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    /// Derive a labelled 256-bit subkey ("records", "blobs", "index").
    pub fn subkey(&self, label: &str) -> [u8; 32] {
        derive(&self.0, format!("compendium/v1/{label}").as_bytes())
    }
    /// Stable public identifier of this vault (not secret), bound into record AAD.
    pub fn vault_id(&self) -> String {
        derive(&self.0, b"compendium/v1/vault-id")[..16].iter().map(|b| format!("{b:02x}")).collect()
    }
    /// Per-blob key bound to the blob id.
    pub fn blob_key(&self, blob_id: &[u8]) -> [u8; 32] {
        let mut info = b"compendium/v1/blob/".to_vec();
        info.extend_from_slice(blob_id);
        derive(&self.subkey("blobs"), &info)
    }
}

pub(crate) fn derive(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).expect("32 bytes is a valid HKDF length");
    out
}
