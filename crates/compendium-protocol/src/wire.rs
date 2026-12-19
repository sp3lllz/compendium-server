//! JSON wire types shared by the server and clients. Binary fields are standard base64.
use serde::{Deserialize, Serialize};

pub mod b64 {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct RegisterDevice {
    #[serde(with = "b64")]
    pub public_key: Vec<u8>,
    /// Device name, encrypted by the client so the server cannot read it.
    #[serde(with = "b64")]
    pub name_enc: Vec<u8>,
}
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct DeviceInfo {
    pub id: String,
    #[serde(with = "b64")]
    pub public_key: Vec<u8>,
    #[serde(with = "b64")]
    pub name_enc: Vec<u8>,
    pub created: i64,
    pub last_seen: i64,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct ChallengeReq {
    pub device_id: String,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Challenge {
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct TokenReq {
    pub device_id: String,
    #[serde(with = "b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Token {
    pub token: String,
    pub expires_in: u64,
}
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct PutRecord {
    pub epoch: u32,
    /// Version the client last saw (0 for a new record).
    pub base_version: u64,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct RecordOut {
    pub id: String,
    pub version: u64,
    pub seq: u64,
    pub epoch: u32,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct PutResult {
    pub version: u64,
    pub seq: u64,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Changes {
    pub records: Vec<RecordOut>,
    pub cursor: u64,
    pub more: bool,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Escrow {
    pub epoch: u32,
    #[serde(with = "b64")]
    pub blob: Vec<u8>,
}

/// A passkey-protected copy of the vault key. The server stores it but cannot open it: the key
/// that wraps it comes from the passkey's PRF output, which never leaves the authenticator.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Slot {
    /// WebAuthn credential id (base64url, as the platform reports it).
    pub credential_id: String,
    /// Relying-party id the passkey was created for, so clients know which passkeys they can use.
    pub rp_id: String,
    pub epoch: u32,
    #[serde(with = "b64")]
    pub blob: Vec<u8>,
}
