//! Thin wasm-bindgen wrapper around `compendium_protocol::session::Session`.
//! Structured data crosses the boundary as JSON strings so JavaScript never has to
//! understand (or mangle) the 64-bit ids inside records.
use compendium_protocol::{entry::{EntryPatch, NewEntry}, session, wire::RecordOut};
use wasm_bindgen::prelude::*;

fn now() -> u64 { js_sys::Date::now() as u64 }
fn err<E: std::fmt::Display>(e: E) -> JsError { JsError::new(&e.to_string()) }

#[wasm_bindgen]
pub struct Session(session::Session);

#[wasm_bindgen]
impl Session {
    /// Start a new vault. Returns JSON `{phrase, escrow(base64)}`; keep the returned session.
    #[wasm_bindgen(js_name = newVault)]
    pub fn new_vault() -> Result<NewVault, JsError> {
        let (s, phrase, escrow) = session::Session::new_vault().map_err(err)?;
        Ok(NewVault { session: Some(Session(s)), phrase, escrow })
    }

    /// Unlock with the recovery phrase and the escrow blob from `GET /v1/escrow`.
    pub fn unlock(phrase: &str, escrow: &[u8], epoch: u32) -> Result<Session, JsError> {
        session::Session::unlock(phrase, escrow, epoch).map(Session).map_err(|_| JsError::new("That recovery phrase does not match this account."))
    }

    /// Restore from a vault key saved with `key_bytes` (the "remember on this device" path).
    #[wasm_bindgen(js_name = fromKey)]
    pub fn from_key(key: &[u8], epoch: u32) -> Result<Session, JsError> {
        let k: [u8; 32] = key.try_into().map_err(|_| JsError::new("bad key length"))?;
        session::Session::from_key(compendium_protocol::keys::VaultKey::from_bytes(k), epoch).map(Session).map_err(err)
    }

    /// The salt every client gives the passkey's PRF extension.
    #[wasm_bindgen(js_name = passkeySalt)]
    pub fn passkey_salt() -> Vec<u8> { compendium_protocol::passkey::PRF_SALT.to_vec() }

    #[wasm_bindgen(js_name = passkeySlot)]
    pub fn passkey_slot(&self, prf: &[u8], phrase: &str) -> Result<Vec<u8>, JsError> {
        self.0.passkey_slot(prf, phrase).map_err(|_| JsError::new("That recovery phrase is not valid."))
    }

    /// Unlock with a passkey's PRF output and a slot from `GET /v1/slots`.
    #[wasm_bindgen(js_name = unlockWithPasskey)]
    pub fn unlock_with_passkey(prf: &[u8], slot: &[u8], epoch: u32) -> Result<Session, JsError> {
        session::Session::unlock_with_passkey(prf, slot, epoch).map(|(s, _)| Session(s)).map_err(|_| JsError::new("That passkey does not unlock this account."))
    }

    #[wasm_bindgen(js_name = keyBytes)]
    pub fn key_bytes(&self) -> Vec<u8> { self.0.key_bytes().to_vec() }
    pub fn epoch(&self) -> u32 { self.0.epoch() }

    #[wasm_bindgen(js_name = sealDeviceName)]
    pub fn seal_device_name(&self, name: &str) -> Result<Vec<u8>, JsError> { self.0.seal_device_name(name).map_err(err) }
    #[wasm_bindgen(js_name = openDeviceName)]
    pub fn open_device_name(&self, data: &[u8]) -> Option<String> { self.0.open_device_name(data) }

    /// `records_json` is the `records` array from `GET /v1/changes`. Returns "applied,failed".
    #[wasm_bindgen(js_name = applyRemote)]
    pub fn apply_remote(&mut self, records_json: &str) -> Result<String, JsError> {
        let recs: Vec<RecordOut> = serde_json::from_str(records_json).map_err(err)?;
        let (a, f) = self.0.apply_remote(&recs, now());
        Ok(format!("{a},{f}"))
    }

    /// JSON array of live entries, newest first.
    pub fn entries(&self) -> Result<String, JsError> { serde_json::to_string(&self.0.entries()).map_err(err) }

    pub fn create(&mut self, entry_json: &str) -> Result<String, JsError> {
        let n: NewEntry = serde_json::from_str(entry_json).map_err(err)?;
        self.0.create(&n, now()).map_err(|_| JsError::new("That entry is missing something it needs."))
    }

    pub fn update(&mut self, id: &str, patch_json: &str) -> Result<(), JsError> {
        let p: EntryPatch = serde_json::from_str(patch_json).map_err(err)?;
        self.0.update(id, &p, now()).map_err(|_| JsError::new("Could not update that entry."))
    }

    pub fn remove(&mut self, id: &str) -> Result<(), JsError> { self.0.remove(id, now()).map_err(|_| JsError::new("Could not delete that entry.")) }

    /// JSON array of `{id, epoch, base_version, data(base64), digest}` waiting to upload.
    pub fn dirty(&self) -> Result<String, JsError> { serde_json::to_string(&self.0.dirty().map_err(err)?).map_err(err) }

    pub fn pushed(&mut self, id: &str, version: f64, digest: &str) { self.0.pushed(id, version as u64, digest) }

    #[wasm_bindgen(js_name = newBlobId)]
    pub fn new_blob_id(&self) -> Result<String, JsError> { self.0.new_blob_id(now()).map_err(err) }
    #[wasm_bindgen(js_name = sealBlob)]
    pub fn seal_blob(&self, id: &str, data: &[u8]) -> Result<Vec<u8>, JsError> { self.0.seal_blob(id, data).map_err(err) }
    #[wasm_bindgen(js_name = openBlob)]
    pub fn open_blob(&self, id: &str, sealed: &[u8]) -> Result<Vec<u8>, JsError> { self.0.open_blob(id, sealed).map_err(|_| JsError::new("Could not decrypt this attachment.")) }
}

#[wasm_bindgen]
pub struct NewVault {
    session: Option<Session>,
    phrase: String,
    escrow: Vec<u8>,
}

#[wasm_bindgen]
impl NewVault {
    #[wasm_bindgen(getter)]
    pub fn phrase(&self) -> String { self.phrase.clone() }
    #[wasm_bindgen(getter)]
    pub fn escrow(&self) -> Vec<u8> { self.escrow.clone() }
    /// Takes the session out (can be called once).
    #[wasm_bindgen(js_name = takeSession)]
    pub fn take_session(&mut self) -> Result<Session, JsError> { self.session.take().ok_or_else(|| JsError::new("already taken")) }
}
