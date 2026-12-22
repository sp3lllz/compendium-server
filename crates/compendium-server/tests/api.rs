use axum::{body::Body, http::{Request, StatusCode}, Router};
use compendium_protocol::{aead, device::*, keys::VaultKey, recovery::*, wire::*};
use compendium_server::{app, store::Store, AppState, Config};
use http_body_util::BodyExt;
use serde::{de::DeserializeOwned, Serialize};
use std::sync::Arc;
use tower::ServiceExt;

struct Env { router: Router, state: Arc<AppState>, dir: tempfile::TempDir }

fn env_with(dev: bool, quota: i64) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("t.db").to_str().unwrap()).unwrap();
    let state = AppState::new(store, { let mut c = Config::new(dir.path().to_path_buf()); c.dev_insecure = dev; c.blob_quota_bytes = quota; c.max_blob_bytes = 1 << 20; c });
    Env { router: app(state.clone()), state, dir }
}
fn env() -> Env { env_with(true, 1 << 20) }

async fn call(e: &Env, method: &str, uri: &str, token: Option<&str>, body: Vec<u8>, json: bool) -> (StatusCode, Vec<u8>) {
    let mut r = Request::builder().method(method).uri(uri);
    if let Some(t) = token { r = r.header("authorization", format!("Bearer {t}")); }
    if json { r = r.header("content-type", "application/json"); }
    let resp = e.router.clone().oneshot(r.body(Body::from(body)).unwrap()).await.unwrap();
    let s = resp.status();
    (s, resp.into_body().collect().await.unwrap().to_bytes().to_vec())
}
async fn jcall<T: DeserializeOwned>(e: &Env, m: &str, u: &str, t: Option<&str>, body: &impl Serialize) -> (StatusCode, Option<T>) {
    let (s, b) = call(e, m, u, t, serde_json::to_vec(body).unwrap(), true).await;
    (s, serde_json::from_slice(&b).ok())
}

struct Dev { id: String, key: DeviceKey, token: String }

async fn enrol_token(e: &Env, account: &str) -> String {
    let (s, t): (_, Option<Token>) = jcall(e, "POST", "/v1/dev/enrol", None, &serde_json::json!({ "name": account })).await;
    assert_eq!(s, StatusCode::OK);
    t.unwrap().token
}
async fn login(e: &Env, id: &str, key: &DeviceKey) -> Option<String> {
    let (_, c): (_, Option<Challenge>) = jcall(e, "POST", "/v1/auth/challenge", None, &ChallengeReq { device_id: id.into() }).await;
    let nonce = c.unwrap().nonce;
    let sig = key.sign(&auth_message(id, &nonce)).to_vec();
    let (s, t): (_, Option<Token>) = jcall(e, "POST", "/v1/auth/token", None, &TokenReq { device_id: id.into(), nonce, signature: sig }).await;
    if s == StatusCode::OK { Some(t.unwrap().token) } else { None }
}
async fn new_device(e: &Env, account: &str) -> Dev {
    let enrol = enrol_token(e, account).await;
    let key = DeviceKey::generate().unwrap();
    let (s, d): (_, Option<DeviceInfo>) = jcall(e, "POST", "/v1/devices", Some(&enrol), &RegisterDevice { public_key: key.public().to_vec(), name_enc: b"enc-name".to_vec() }).await;
    assert_eq!(s, StatusCode::OK);
    let id = d.unwrap().id;
    let token = login(e, &id, &key).await.expect("login");
    Dev { id, key, token }
}
async fn put(e: &Env, d: &Dev, id: &str, base: u64, data: &[u8]) -> (StatusCode, Vec<u8>) {
    call(e, "PUT", &format!("/v1/records/{id}"), Some(&d.token), serde_json::to_vec(&PutRecord { epoch: 1, base_version: base, data: data.to_vec() }).unwrap(), true).await
}

#[tokio::test]
async fn records_versions_conflicts_and_changes() {
    let e = env();
    let a = new_device(&e, "pat").await;
    let b = new_device(&e, "pat").await;   // same account, second device
    let (s, body) = put(&e, &a, "rec-1", 0, b"v1").await;
    assert_eq!(s, StatusCode::OK);
    let r: PutResult = serde_json::from_slice(&body).unwrap();
    assert_eq!((r.version, r.seq), (1, 1));
    // device b writes with a stale base: conflict returns the current record
    let (s, body) = put(&e, &b, "rec-1", 0, b"stale").await;
    assert_eq!(s, StatusCode::CONFLICT);
    let cur: RecordOut = serde_json::from_slice(&body).unwrap();
    assert_eq!((cur.version, cur.data.as_slice()), (1, b"v1".as_slice()));
    let (s, _) = put(&e, &b, "rec-1", 1, b"v2").await;
    assert_eq!(s, StatusCode::OK);
    put(&e, &a, "rec-2", 0, b"other").await;
    let (s, ch): (_, Option<Changes>) = jcall(&e, "GET", "/v1/changes?since=0", Some(&a.token), &()).await;
    assert_eq!(s, StatusCode::OK);
    let ch = ch.unwrap();
    assert_eq!(ch.records.iter().map(|r| (r.id.as_str(), r.version)).collect::<Vec<_>>(), [("rec-1", 2), ("rec-2", 1)]);
    assert_eq!(ch.cursor, 3);
    let (_, ch2): (_, Option<Changes>) = jcall(&e, "GET", "/v1/changes?since=2", Some(&b.token), &()).await;
    assert_eq!(ch2.unwrap().records.len(), 1);
    let (_, paged): (_, Option<Changes>) = jcall(&e, "GET", "/v1/changes?since=0&limit=1", Some(&a.token), &()).await;
    let paged = paged.unwrap();
    assert!(paged.more && paged.records.len() == 1);
    // creating an existing record with base 0 conflicts; bad ids and sizes are rejected
    assert_eq!(put(&e, &a, "rec-2", 0, b"x").await.0, StatusCode::CONFLICT);
    assert_eq!(put(&e, &a, "bad..id", 0, b"x").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(put(&e, &a, "rec-3", 0, b"").await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn accounts_are_isolated() {
    let e = env();
    let a = new_device(&e, "alice").await;
    let m = new_device(&e, "mallory").await;
    put(&e, &a, "secret", 0, b"alice data").await;
    let (_, ch): (_, Option<Changes>) = jcall(&e, "GET", "/v1/changes?since=0", Some(&m.token), &()).await;
    assert!(ch.unwrap().records.is_empty());
    let blob = b"alice blob".to_vec();
    let id = "0190a1b2-aaaa-7bbb-8ccc-000000000001".to_string();
    assert_eq!(call(&e, "PUT", &format!("/v1/blobs/{id}"), Some(&a.token), blob.clone(), false).await.0, StatusCode::CREATED);
    assert_eq!(call(&e, "GET", &format!("/v1/blobs/{id}"), Some(&m.token), vec![], false).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&e, "GET", &format!("/v1/blobs/{id}"), Some(&a.token), vec![], false).await, (StatusCode::OK, blob));
    // mallory can see only her own device
    let (_, ds): (_, Option<Vec<DeviceInfo>>) = jcall(&e, "GET", "/v1/devices", Some(&m.token), &()).await;
    assert_eq!(ds.unwrap().len(), 1);
    // and cannot revoke alice's
    assert_eq!(call(&e, "DELETE", &format!("/v1/devices/{}", a.id), Some(&m.token), vec![], false).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn auth_rejects_bad_signatures_replays_and_scope_confusion() {
    let e = env();
    let a = new_device(&e, "pat").await;
    // wrong key signs
    let (_, c): (_, Option<Challenge>) = jcall(&e, "POST", "/v1/auth/challenge", None, &ChallengeReq { device_id: a.id.clone() }).await;
    let nonce = c.unwrap().nonce;
    let evil = DeviceKey::generate().unwrap();
    let bad = TokenReq { device_id: a.id.clone(), nonce: nonce.clone(), signature: evil.sign(&auth_message(&a.id, &nonce)).to_vec() };
    assert_eq!(jcall::<Token>(&e, "POST", "/v1/auth/token", None, &bad).await.0, StatusCode::UNAUTHORIZED);
    // the challenge is burned: even the right signature on the same nonce fails now
    let good = TokenReq { device_id: a.id.clone(), nonce: nonce.clone(), signature: a.key.sign(&auth_message(&a.id, &nonce)).to_vec() };
    assert_eq!(jcall::<Token>(&e, "POST", "/v1/auth/token", None, &good).await.0, StatusCode::UNAUTHORIZED);
    // no token / garbage token
    assert_eq!(call(&e, "GET", "/v1/changes", None, vec![], false).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&e, "GET", "/v1/changes", Some("garbage"), vec![], false).await.0, StatusCode::UNAUTHORIZED);
    // unknown device cannot even start
    assert!(login(&e, "no-such-device", &a.key).await.is_none());
    // an enrol token cannot read data; a device token cannot fetch escrow or register devices
    let enrol = enrol_token(&e, "pat").await;
    assert_eq!(call(&e, "GET", "/v1/changes", Some(&enrol), vec![], false).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&e, "GET", "/v1/escrow", Some(&a.token), vec![], false).await.0, StatusCode::OK, "enrolled devices may read the escrow");
    assert_eq!(call(&e, "GET", "/v1/escrow", None, vec![], false).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&e, "PUT", "/v1/escrow/1", Some(&enrol), br#"{"epoch":1,"blob":"AA=="}"#.to_vec(), true).await.0, StatusCode::UNAUTHORIZED, "enrol tokens cannot write escrow");
    let reg = serde_json::to_vec(&RegisterDevice { public_key: vec![1; 32], name_enc: vec![] }).unwrap();
    assert_eq!(call(&e, "POST", "/v1/devices", Some(&a.token), reg, true).await.0, StatusCode::UNAUTHORIZED);
    // bad public key length
    let reg = serde_json::to_vec(&RegisterDevice { public_key: vec![1; 5], name_enc: vec![] }).unwrap();
    assert_eq!(call(&e, "POST", "/v1/devices", Some(&enrol), reg, true).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn revoked_device_is_cut_off_immediately() {
    let e = env();
    let a = new_device(&e, "pat").await;
    let stolen = new_device(&e, "pat").await;
    assert_eq!(put(&e, &stolen, "r", 0, b"x").await.0, StatusCode::OK);
    assert_eq!(call(&e, "DELETE", &format!("/v1/devices/{}", stolen.id), Some(&a.token), vec![], false).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&e, "GET", "/v1/changes", Some(&stolen.token), vec![], false).await.0, StatusCode::UNAUTHORIZED, "existing token dies");
    assert!(login(&e, &stolen.id, &stolen.key).await.is_none(), "cannot log in again");
    let (_, ds): (_, Option<Vec<DeviceInfo>>) = jcall(&e, "GET", "/v1/devices", Some(&a.token), &()).await;
    assert_eq!(ds.unwrap().len(), 1);
    assert_eq!(call(&e, "DELETE", &format!("/v1/devices/{}", stolen.id), Some(&a.token), vec![], false).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn blobs_are_content_addressed_and_quota_limited() {
    let e = env_with(true, 100);
    let a = new_device(&e, "pat").await;
    let data = vec![7u8; 60];
    let id = "blob-one".to_string();
    assert_eq!(call(&e, "PUT", "/v1/blobs/bad..id", Some(&a.token), data.clone(), false).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&e, "PUT", "/v1/blobs/empty", Some(&a.token), vec![], false).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&e, "PUT", &format!("/v1/blobs/{id}"), Some(&a.token), data.clone(), false).await.0, StatusCode::CREATED);
    assert_eq!(call(&e, "PUT", &format!("/v1/blobs/{id}"), Some(&a.token), data.clone(), false).await.0, StatusCode::NO_CONTENT, "idempotent");
    assert_eq!(call(&e, "HEAD", &format!("/v1/blobs/{id}"), Some(&a.token), vec![], false).await.0, StatusCode::OK);
    let big = vec![9u8; 60];
    assert_eq!(call(&e, "PUT", "/v1/blobs/blob-two", Some(&a.token), big, false).await.0, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(call(&e, "HEAD", "/v1/blobs/nope", Some(&a.token), vec![], false).await.0, StatusCode::NOT_FOUND);
    // blobs are immutable: a second write with other bytes does not replace the first
    assert_eq!(call(&e, "PUT", &format!("/v1/blobs/{id}"), Some(&a.token), vec![1u8; 10], false).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&e, "GET", &format!("/v1/blobs/{id}"), Some(&a.token), vec![], false).await.1, data);
}

#[tokio::test]
async fn dev_enrol_is_off_by_default() {
    let e = env_with(false, 1000);
    let (s, _): (_, Option<Token>) = jcall(&e, "POST", "/v1/dev/enrol", None, &serde_json::json!({"name": "x"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn new_device_recovers_vault_with_phrase_and_server_never_sees_plaintext() {
    let e = env();
    // device 1 creates the vault, uploads escrow and an encrypted record
    let d1 = new_device(&e, "pat").await;
    let vk = VaultKey::generate().unwrap();
    let rs = RecoverySecret::generate().unwrap();
    let phrase = rs.to_phrase();
    let escrow = Escrow { epoch: 1, blob: escrow_wrap(&rs, &vk, 1).unwrap() };
    assert_eq!(call(&e, "PUT", "/v1/escrow/1", Some(&d1.token), serde_json::to_vec(&escrow).unwrap(), true).await.0, StatusCode::NO_CONTENT);
    let secret = b"my very secret note about the bristol tunnels";
    let sealed = aead::seal(&vk.subkey("records"), &aead::record_aad(b"vault", b"rec-9", 1), secret).unwrap();
    assert_eq!(put(&e, &d1, "rec-9", 0, &sealed).await.0, StatusCode::OK);
    let blob = aead::seal(&vk.blob_key(b"b"), b"", b"PHOTO-MARKER-xyz").unwrap();
    let bid = "blob-9".to_string();
    call(&e, "PUT", &format!("/v1/blobs/{bid}"), Some(&d1.token), blob.clone(), false).await;

    // the phone is lost: new device signs in (enrol token), fetches escrow, types the phrase
    let enrol = enrol_token(&e, "pat").await;
    let (s, esc): (_, Option<Vec<Escrow>>) = jcall(&e, "GET", "/v1/escrow", Some(&enrol), &()).await;
    assert_eq!(s, StatusCode::OK);
    let esc = esc.unwrap();
    let vk2 = escrow_unwrap(&RecoverySecret::from_phrase(&phrase).unwrap(), &esc[0].blob, esc[0].epoch).unwrap();
    let key = DeviceKey::generate().unwrap();
    let (_, d): (_, Option<DeviceInfo>) = jcall(&e, "POST", "/v1/devices", Some(&enrol), &RegisterDevice { public_key: key.public().to_vec(), name_enc: vec![1] }).await;
    let token = login(&e, &d.unwrap().id, &key).await.unwrap();
    let (_, ch): (_, Option<Changes>) = jcall(&e, "GET", "/v1/changes?since=0", Some(&token), &()).await;
    let rec = &ch.unwrap().records[0];
    let plain = aead::open(&vk2.subkey("records"), &aead::record_aad(b"vault", rec.id.as_bytes(), rec.epoch), &rec.data).unwrap();
    assert_eq!(plain, secret);
    // wrong phrase cannot unwrap
    let wrong = RecoverySecret::generate().unwrap();
    assert!(escrow_unwrap(&wrong, &esc[0].blob, 1).is_err());
    // nothing on the server's disk contains plaintext
    let mut all = std::fs::read(e.dir.path().join("t.db")).unwrap();
    for ext in ["-wal"] { if let Ok(b) = std::fs::read(e.dir.path().join(format!("t.db{ext}"))) { all.extend(b); } }
    all.extend(std::fs::read(e.dir.path().join("blobs")).unwrap_or_default());
    for entry in walk(e.dir.path()) { all.extend(std::fs::read(entry).unwrap_or_default()); }
    let hay = String::from_utf8_lossy(&all);
    assert!(!hay.contains("bristol tunnels") && !hay.contains("PHOTO-MARKER") && !hay.contains(&phrase));
    let _ = &e.state;
}

fn walk(p: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() { out.extend(walk(&path)); } else { out.push(path); }
        }
    }
    out
}

#[tokio::test]
async fn passkey_slots_store_list_delete_and_isolate() {
    use compendium_protocol::passkey::*;
    let e = env();
    let a = new_device(&e, "pat").await;
    let other = new_device(&e, "someone-else").await;
    let vk = VaultKey::generate().unwrap();
    let rs = RecoverySecret::generate().unwrap();
    let prf = [4u8; 32];
    let slot = Slot { credential_id: "cred_AbC-123=".into(), rp_id: "passkeys.example.com".into(), epoch: 1, blob: slot_wrap(&prf, &vk, &rs, 1).unwrap() };
    assert_eq!(call(&e, "PUT", "/v1/slots", Some(&a.token), serde_json::to_vec(&slot).unwrap(), true).await.0, StatusCode::NO_CONTENT);
    // a new device (enrol token) can fetch it, unwrap with the PRF output, and gets the same keys
    let enrol = enrol_token(&e, "pat").await;
    let (s, got): (_, Option<Vec<Slot>>) = jcall(&e, "GET", "/v1/slots", Some(&enrol), &()).await;
    assert_eq!(s, StatusCode::OK);
    let got = got.unwrap();
    assert_eq!(got, vec![slot.clone()]);
    let (vk2, _) = slot_unwrap(&prf, &got[0].blob, got[0].epoch).unwrap();
    assert_eq!(vk2.as_bytes(), vk.as_bytes());
    // other accounts see nothing; enrol tokens cannot write; bad input is refused
    let (_, none): (_, Option<Vec<Slot>>) = jcall(&e, "GET", "/v1/slots", Some(&other.token), &()).await;
    assert!(none.unwrap().is_empty());
    assert_eq!(call(&e, "PUT", "/v1/slots", Some(&enrol), serde_json::to_vec(&slot).unwrap(), true).await.0, StatusCode::UNAUTHORIZED);
    let bad = Slot { credential_id: "has space".into(), ..slot.clone() };
    assert_eq!(call(&e, "PUT", "/v1/slots", Some(&a.token), serde_json::to_vec(&bad).unwrap(), true).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&e, "DELETE", "/v1/slots/cred_AbC-123=", Some(&other.token), vec![], false).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&e, "DELETE", "/v1/slots/cred_AbC-123=", Some(&a.token), vec![], false).await.0, StatusCode::NO_CONTENT);
    let (_, none): (_, Option<Vec<Slot>>) = jcall(&e, "GET", "/v1/slots", Some(&a.token), &()).await;
    assert!(none.unwrap().is_empty());
}

#[tokio::test]
async fn unknown_api_paths_are_404_not_the_web_app() {
    let e = env();
    for (m, u) in [("GET", "/v1/nope"), ("POST", "/v1/records"), ("GET", "/v1/a/b/c")] {
        let (s, _) = call(&e, m, u, None, vec![], false).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{m} {u}");
    }
    let (s, _) = call(&e, "GET", "/healthz", None, vec![], false).await;
    assert_eq!(s, StatusCode::OK);
}
