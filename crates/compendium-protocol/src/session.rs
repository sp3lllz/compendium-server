//! An in-memory decrypted view of a vault for clients that keep no database (the web UI, browser
//! extensions). Handles unlocking, merging pulled records, local edits and sealing for upload.
use crate::{
    aead, device,
    entry::{self, EntryPatch, EntryView, NewEntry},
    keys::{random_bytes, VaultKey},
    merge::{Hlc, Payload},
    recovery::{escrow_unwrap, RecoverySecret},
    wire::{b64, RecordOut},
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

struct Slot {
    payload: Payload,
    /// Server version this copy is based on.
    base_version: u64,
    dirty: bool,
    epoch: u32,
}

pub struct Session {
    key: VaultKey,
    vault_id: String,
    epoch: u32,
    device: u64,
    clock: Hlc,
    slots: BTreeMap<String, Slot>,
}

/// One record ready to upload: send `{epoch, base_version, data}` to `PUT /v1/records/{id}`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct DirtyOut {
    pub id: String,
    pub epoch: u32,
    pub base_version: u64,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
    pub digest: String,
}

fn new_id() -> Result<String> {
    let r = random_bytes::<10>()?;
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let mut b = [0u8; 16];
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6..].copy_from_slice(&r);
    b[6] = (b[6] & 0x0f) | 0x70; // version 7
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

impl Session {
    /// Create a brand-new vault. Returns the session, the 24-word phrase to show the user once,
    /// and the escrow blob to upload (`PUT /v1/escrow/1`).
    pub fn new_vault() -> Result<(Session, String, Vec<u8>)> {
        let key = VaultKey::generate()?;
        let rs = RecoverySecret::generate()?;
        let escrow = crate::recovery::escrow_wrap(&rs, &key, 1)?;
        Ok((Self::from_key(key, 1)?, rs.to_phrase(), escrow))
    }

    /// Unlock with the recovery phrase and the escrow blob fetched from the server.
    pub fn unlock(phrase: &str, escrow: &[u8], epoch: u32) -> Result<Session> {
        let rs = RecoverySecret::from_phrase(phrase)?;
        let key = escrow_unwrap(&rs, escrow, epoch)?;
        Self::from_key(key, epoch)
    }

    pub fn from_key(key: VaultKey, epoch: u32) -> Result<Session> {
        let device = u64::from_be_bytes(random_bytes::<8>()?);
        Ok(Session { vault_id: key.vault_id(), key, epoch, device, clock: Hlc { wall_ms: 0, counter: 0, device }, slots: BTreeMap::new() })
    }

    /// For "remember me": the raw vault key, to be wrapped by the caller.
    pub fn key_bytes(&self) -> [u8; 32] { *self.key.as_bytes() }
    pub fn vault_id(&self) -> &str { &self.vault_id }
    pub fn epoch(&self) -> u32 { self.epoch }

    fn tick(&mut self, now_ms: u64) -> Hlc {
        self.clock = Hlc::tick(self.clock, now_ms, self.device);
        self.clock
    }

    pub fn seal_device_name(&self, name: &str) -> Result<Vec<u8>> {
        aead::seal(&self.key.subkey("device-name"), b"", name.as_bytes())
    }
    pub fn open_device_name(&self, data: &[u8]) -> Option<String> {
        aead::open(&self.key.subkey("device-name"), b"", data).ok().and_then(|b| String::from_utf8(b).ok())
    }

    /// Merge records pulled from the server. Returns (applied, failed).
    pub fn apply_remote(&mut self, records: &[RecordOut], now_ms: u64) -> (u32, u32) {
        let (mut ok, mut bad) = (0, 0);
        for r in records {
            let aad = aead::record_aad(self.vault_id.as_bytes(), r.id.as_bytes(), r.epoch);
            let remote: Payload = match aead::open(&self.key.subkey("records"), &aad, &r.data).ok().and_then(|p| serde_json::from_slice(&p).ok()) {
                Some(p) => p,
                None => { bad += 1; continue; }
            };
            if let Some(max) = remote.fields.values().map(|f| f.hlc).max() {
                self.clock = Hlc::observe(self.clock, max, now_ms, self.device);
            }
            let merged = match self.slots.get(&r.id) { Some(s) => s.payload.merge(&remote), None => remote.clone() };
            let dirty = merged != remote;
            self.slots.insert(r.id.clone(), Slot { payload: merged, base_version: r.version, dirty, epoch: r.epoch });
            ok += 1;
        }
        (ok, bad)
    }

    pub fn entries(&self) -> Vec<EntryView> {
        let mut v: Vec<EntryView> = self.slots.iter().filter(|(_, s)| !entry::is_deleted(&s.payload)).map(|(id, s)| EntryView::from_payload(id, &s.payload)).collect();
        v.sort_by(|a, b| b.pinned.cmp(&a.pinned).then(b.modified_ms.cmp(&a.modified_ms)).then(b.id.cmp(&a.id)));
        v
    }

    pub fn create(&mut self, n: &NewEntry, now_ms: u64) -> Result<String> {
        let h = self.tick(now_ms);
        let p = entry::new_payload(n, h)?;
        let id = new_id()?;
        self.slots.insert(id.clone(), Slot { payload: p, base_version: 0, dirty: true, epoch: self.epoch });
        Ok(id)
    }

    pub fn update(&mut self, id: &str, patch: &EntryPatch, now_ms: u64) -> Result<()> {
        let h = self.tick(now_ms);
        let slot = self.slots.get_mut(id).ok_or(Error::Malformed)?;
        if entry::is_deleted(&slot.payload) { return Err(Error::Malformed); }
        let before = slot.payload.clone();
        entry::apply_patch(&mut slot.payload, patch, h)?;
        if slot.payload != before { slot.dirty = true; }
        Ok(())
    }

    pub fn remove(&mut self, id: &str, now_ms: u64) -> Result<()> {
        let h = self.tick(now_ms);
        let slot = self.slots.get_mut(id).ok_or(Error::Malformed)?;
        entry::mark_deleted(&mut slot.payload, h);
        slot.dirty = true;
        Ok(())
    }

    pub fn dirty(&self) -> Result<Vec<DirtyOut>> {
        let mut out = vec![];
        for (id, s) in self.slots.iter().filter(|(_, s)| s.dirty) {
            let json = serde_json::to_string(&s.payload).map_err(|_| Error::Malformed)?;
            let aad = aead::record_aad(self.vault_id.as_bytes(), id.as_bytes(), self.epoch);
            out.push(DirtyOut { id: id.clone(), epoch: self.epoch, base_version: s.base_version, data: aead::seal(&self.key.subkey("records"), &aad, json.as_bytes())?, digest: device::blob_id(json.as_bytes()) });
        }
        Ok(out)
    }

    /// The server accepted `digest` as `version`.
    pub fn pushed(&mut self, id: &str, version: u64, digest: &str) {
        if let Some(s) = self.slots.get_mut(id) {
            let now = serde_json::to_string(&s.payload).ok().map(|j| device::blob_id(j.as_bytes()));
            s.base_version = version;
            s.epoch = self.epoch;
            if now.as_deref() == Some(digest) { s.dirty = false; }
        }
    }

    // ---- blobs ----
    pub fn new_blob_id(&self) -> Result<String> { new_id() }
    fn blob_aad(&self, id: &str) -> Vec<u8> {
        let mut a = b"compendium/blob/v1".to_vec();
        a.extend_from_slice(self.vault_id.as_bytes());
        a.extend_from_slice(id.as_bytes());
        a
    }
    pub fn seal_blob(&self, id: &str, data: &[u8]) -> Result<Vec<u8>> {
        aead::seal(&self.key.blob_key(id.as_bytes()), &self.blob_aad(id), data)
    }
    pub fn open_blob(&self, id: &str, sealed: &[u8]) -> Result<Vec<u8>> {
        aead::open(&self.key.blob_key(id.as_bytes()), &self.blob_aad(id), sealed)
    }
}
