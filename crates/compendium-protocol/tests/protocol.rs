use compendium_protocol::{aead, keys::VaultKey, merge::*, recovery::*, Error};
use serde_json::json;

#[test]
fn seal_open_roundtrip_and_tamper() {
    let k = VaultKey::generate().unwrap().subkey("records");
    let aad = aead::record_aad(b"v", b"r1", 1);
    let s = aead::seal(&k, &aad, b"hello").unwrap();
    assert_eq!(aead::open(&k, &aad, &s).unwrap(), b"hello");
    let mut t = s.clone();
    *t.last_mut().unwrap() ^= 1;
    assert_eq!(aead::open(&k, &aad, &t), Err(Error::Decrypt));
    assert_eq!(aead::open(&k, &aead::record_aad(b"v", b"r2", 1), &s), Err(Error::Decrypt));
    assert_eq!(aead::open(&k, &aead::record_aad(b"v", b"r1", 2), &s), Err(Error::Decrypt));
    let other = VaultKey::generate().unwrap().subkey("records");
    assert_eq!(aead::open(&other, &aad, &s), Err(Error::Decrypt));
    let mut v = s.clone();
    v[0] = 9;
    assert_eq!(aead::open(&k, &aad, &v), Err(Error::Version(9)));
    assert_eq!(aead::open(&k, &aad, &s[..10]), Err(Error::Malformed));
}

#[test]
fn nonces_are_unique() {
    let k = [7u8; 32];
    let a = aead::seal(&k, b"", b"x").unwrap();
    let b = aead::seal(&k, b"", b"x").unwrap();
    assert_ne!(a[1..25], b[1..25]);
}

#[test]
fn subkeys_are_domain_separated() {
    let vk = VaultKey::from_bytes([1u8; 32]);
    assert_ne!(vk.subkey("records"), vk.subkey("blobs"));
    assert_ne!(vk.blob_key(b"a"), vk.blob_key(b"b"));
    assert_eq!(vk.blob_key(b"a"), vk.blob_key(b"a"));
}

#[test]
fn recovery_phrase_roundtrip_and_escrow() {
    let rs = RecoverySecret::generate().unwrap();
    let phrase = rs.to_phrase();
    assert_eq!(phrase.split_whitespace().count(), 24);
    let rs2 = RecoverySecret::from_phrase(&format!("  {}  ", phrase.to_uppercase())).unwrap();
    let vk = VaultKey::generate().unwrap();
    let blob = escrow_wrap(&rs, &vk, 3).unwrap();
    let got = escrow_unwrap(&rs2, &blob, 3).unwrap();
    assert_eq!(got.as_bytes(), vk.as_bytes());
    assert!(escrow_unwrap(&rs2, &blob, 4).is_err(), "epoch is bound");
    let wrong = RecoverySecret::generate().unwrap();
    assert!(escrow_unwrap(&wrong, &blob, 3).is_err());
}

#[test]
fn bad_phrases_rejected() {
    assert_eq!(RecoverySecret::from_phrase("not a phrase").err(), Some(Error::Phrase));
    // valid 12-word phrase is the wrong length for us
    let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    assert_eq!(RecoverySecret::from_phrase(twelve).err(), Some(Error::Phrase));
    // bad checksum
    let rs = RecoverySecret::generate().unwrap().to_phrase();
    let mut w: Vec<&str> = rs.split(' ').collect();
    w[23] = if w[23] == "zoo" { "abandon" } else { "zoo" };
    assert!(RecoverySecret::from_phrase(&w.join(" ")).is_err());
}

fn h(w: u64, c: u32, d: u64) -> Hlc { Hlc { wall_ms: w, counter: c, device: d } }

#[test]
fn merge_is_lww_per_field_and_convergent() {
    let mut a = Payload::default();
    a.set("title", json!("A"), h(10, 0, 1));
    a.set("body", json!("old"), h(5, 0, 1));
    let mut b = Payload::default();
    b.set("title", json!("B"), h(9, 0, 2));
    b.set("body", json!("new"), h(11, 0, 2));
    b.set("deleted", json!(false), h(1, 0, 2));
    let ab = a.merge(&b);
    let ba = b.merge(&a);
    assert_eq!(ab, ba);
    assert_eq!(ab.get("title"), Some(&json!("A")));
    assert_eq!(ab.get("body"), Some(&json!("new")));
    assert_eq!(ab.merge(&ab), ab);
    let mut c = Payload::default();
    c.set("title", json!("C"), h(10, 0, 3)); // same wall, device id tiebreak
    assert_eq!(ab.merge(&c).get("title"), Some(&json!("C")));
    assert_eq!(c.merge(&ab).get("title"), Some(&json!("C")));
}

#[test]
fn hlc_is_monotonic() {
    let a = h(100, 0, 1);
    assert!(Hlc::tick(a, 50, 1) > a);
    assert!(Hlc::tick(a, 200, 1) > a);
    let r = h(500, 4, 2);
    assert!(Hlc::observe(a, r, 100, 1) > r);
}

#[test]
fn device_signatures() {
    use compendium_protocol::device::*;
    let k = DeviceKey::generate().unwrap();
    let msg = auth_message("dev1", b"nonce-bytes");
    let sig = k.sign(&msg);
    assert!(verify(&k.public(), &msg, &sig));
    assert!(!verify(&k.public(), &auth_message("dev2", b"nonce-bytes"), &sig), "bound to device id");
    assert!(!verify(&k.public(), &auth_message("dev1", b"other"), &sig), "bound to nonce");
    let other = DeviceKey::generate().unwrap();
    assert!(!verify(&other.public(), &msg, &sig));
    assert!(!verify(&[0u8; 32], &msg, &sig));
    assert_eq!(DeviceKey::from_bytes(k.to_bytes()).public(), k.public());
    assert_eq!(blob_id(b"abc").len(), 64);
    assert_ne!(blob_id(b"abc"), blob_id(b"abd"));
    let v = VaultKey::from_bytes([3; 32]);
    assert_eq!(v.vault_id().len(), 32);
    assert_eq!(v.vault_id(), VaultKey::from_bytes([3; 32]).vault_id());
    assert_ne!(v.vault_id(), VaultKey::from_bytes([4; 32]).vault_id());
}
