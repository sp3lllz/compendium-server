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

#[test]
fn entry_model_roundtrip_and_validation() {
    use compendium_protocol::entry::*;
    let h = |w| compendium_protocol::merge::Hlc { wall_ms: w, counter: 0, device: u64::MAX };
    let mut p = new_payload(&NewEntry { kind: "reminder".into(), due_ms: Some(5), body: "hi".into(), tags: vec!["#B".into(), "a".into(), "b".into()], ..Default::default() }, h(10)).unwrap();
    let v = EntryView::from_payload("x", &p);
    assert_eq!((v.kind.as_str(), v.body.as_str(), v.tags.clone(), v.created_ms, v.modified_ms), ("reminder", "hi", vec!["a".to_string(), "b".into()], 10, 10));
    apply_patch(&mut p, &EntryPatch { title: Some("T".into()), body: Some("hi".into()), ..Default::default() }, h(20)).unwrap();
    let v = EntryView::from_payload("x", &p);
    assert_eq!((v.title.as_str(), v.modified_ms), ("T", 20));
    assert_eq!(p.fields["body"].hlc.wall_ms, 10, "unchanged fields keep their timestamp");
    // the u64::MAX device id survives a JSON round trip inside the payload
    let back: compendium_protocol::merge::Payload = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
    assert_eq!(back, p);
    assert!(new_payload(&NewEntry { kind: "link".into(), ..Default::default() }, h(1)).is_err());
    assert!(new_payload(&NewEntry { kind: "reminder".into(), ..Default::default() }, h(1)).is_err());
    assert!(new_payload(&NewEntry { kind: "bogus".into(), ..Default::default() }, h(1)).is_err());
    assert!(apply_patch(&mut p, &EntryPatch { repeat_rule: Some("hourly".into()), ..Default::default() }, h(30)).is_err());
    mark_deleted(&mut p, h(40));
    assert!(is_deleted(&p));
}

#[test]
fn session_edits_merge_and_seal() {
    use compendium_protocol::{entry::*, session::Session, wire::RecordOut};
    let vk = VaultKey::generate().unwrap();
    let rs = RecoverySecret::generate().unwrap();
    let esc = escrow_wrap(&rs, &vk, 1).unwrap();
    assert!(Session::unlock("bad phrase", &esc, 1).is_err());
    assert!(Session::unlock(&RecoverySecret::generate().unwrap().to_phrase(), &esc, 1).is_err());
    let mut a = Session::unlock(&rs.to_phrase(), &esc, 1).unwrap();
    let mut b = Session::unlock(&rs.to_phrase(), &esc, 1).unwrap();
    let id = a.create(&NewEntry { title: "T".into(), body: "B".into(), ..Default::default() }, 1000).unwrap();
    let to_remote = |s: &mut Session, ver: u64| -> Vec<RecordOut> {
        let d = s.dirty().unwrap();
        let out = d.iter().map(|d| RecordOut { id: d.id.clone(), version: ver, seq: ver, epoch: d.epoch, data: d.data.clone() }).collect();
        for x in &d { s.pushed(&x.id, ver, &x.digest); }
        out
    };
    let r1 = to_remote(&mut a, 1);
    assert!(a.dirty().unwrap().is_empty());
    assert_eq!(b.apply_remote(&r1, 1001), (1, 0));
    assert_eq!(b.entries()[0].title, "T");
    // concurrent edits on different fields
    a.update(&id, &EntryPatch { title: Some("A".into()), ..Default::default() }, 2000).unwrap();
    b.update(&id, &EntryPatch { body: Some("Bb".into()), ..Default::default() }, 2001).unwrap();
    let ra = to_remote(&mut a, 2);
    b.apply_remote(&ra, 2002);
    assert_eq!(b.dirty().unwrap().len(), 1, "b still has a change the server lacks");
    let rb = to_remote(&mut b, 3);
    a.apply_remote(&rb, 2003);
    for s in [&a, &b] { let e = &s.entries()[0]; assert_eq!((e.title.as_str(), e.body.as_str()), ("A", "Bb")); }
    // tampered and foreign records are rejected
    let mut bad = rb.clone();
    bad[0].data[30] ^= 1;
    assert_eq!(a.apply_remote(&bad, 9), (0, 1));
    let mut moved = rb.clone();
    moved[0].id = "other".into();
    assert_eq!(a.apply_remote(&moved, 9), (0, 1));
    a.remove(&id, 4000).unwrap();
    assert!(a.entries().is_empty());
    // blobs and device names
    let sealed = a.seal_blob("blob-1", b"photo").unwrap();
    assert_eq!(b.open_blob("blob-1", &sealed).unwrap(), b"photo");
    assert!(b.open_blob("blob-2", &sealed).is_err());
    assert_eq!(b.open_device_name(&a.seal_device_name("Firefox").unwrap()).as_deref(), Some("Firefox"));
}

#[test]
fn ids_are_unique_and_time_ordered() {
    use compendium_protocol::session::Session;
    let (s, _, _) = Session::new_vault().unwrap();
    let a = s.new_blob_id(1_000).unwrap();
    let b = s.new_blob_id(2_000).unwrap();
    assert_ne!(a, b);
    assert!(a < b, "later ids sort after earlier ones");
    assert_eq!(a.len(), 36);
    assert_eq!(&a[14..15], "7");
}

#[test]
fn passkey_slot_roundtrip_and_isolation() {
    use compendium_protocol::passkey::*;
    let vk = VaultKey::generate().unwrap();
    let rs = RecoverySecret::generate().unwrap();
    let prf = [9u8; 32];
    let blob = slot_wrap(&prf, &vk, &rs, 2).unwrap();
    let (vk2, rs2) = slot_unwrap(&prf, &blob, 2).unwrap();
    assert_eq!((vk2.as_bytes(), rs2.as_bytes()), (vk.as_bytes(), rs.as_bytes()));
    assert!(slot_unwrap(&[8u8; 32], &blob, 2).is_err(), "other passkey cannot open it");
    assert!(slot_unwrap(&prf, &blob, 3).is_err(), "epoch is bound");
    assert!(slot_unwrap(&prf[..16], &blob, 2).is_err());
    assert!(slot_wrap(&prf[..31], &vk, &rs, 2).is_err());
    // the phrase-wrapped escrow and a passkey slot are different ciphertexts under different keys
    assert_ne!(blob, escrow_wrap(&rs, &vk, 2).unwrap());
    assert!(escrow_unwrap(&rs, &blob, 2).is_err());
}

#[test]
fn rich_reminders_urgent_place_and_compat() {
    use compendium_protocol::entry::*;
    use compendium_protocol::merge::{Hlc, Payload};
    let h = |w| Hlc { wall_ms: w, counter: 0, device: 7 };
    // time + urgent
    let p = new_payload(&NewEntry { kind: "reminder".into(), due_ms: Some(9), urgent: true, ..Default::default() }, h(1)).unwrap();
    let v = EntryView::from_payload("a", &p);
    assert!(v.urgent && v.location_trigger.is_empty() && v.latitude.is_none());
    assert_eq!(v.radius_m, DEFAULT_RADIUS_M);
    // place only (no time), default radius
    let mut p = new_payload(&NewEntry { kind: "reminder".into(), title: "milk".into(), location_name: "Shop".into(), latitude: Some(51.46), longitude: Some(-2.58), location_trigger: "arrive".into(), ..Default::default() }, h(2)).unwrap();
    let v = EntryView::from_payload("b", &p);
    assert_eq!((v.due_ms, v.location_name.as_str(), v.location_trigger.as_str(), v.radius_m), (None, "Shop", "arrive", 200));
    assert_eq!((v.latitude, v.longitude), (Some(51.46), Some(-2.58)));
    // survives a JSON round trip
    let back: Payload = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
    assert_eq!(EntryView::from_payload("b", &back), v);
    // patch: radius, trigger, urgent, then add a time and clear the place
    apply_patch(&mut p, &EntryPatch { radius_m: Some(500), location_trigger: Some("leave".into()), urgent: Some(true), due_ms: Some(77), ..Default::default() }, h(3)).unwrap();
    let v = EntryView::from_payload("b", &p);
    assert_eq!((v.radius_m, v.location_trigger.as_str(), v.urgent, v.due_ms), (500, "leave", true, Some(77)));
    apply_patch(&mut p, &EntryPatch { location_trigger: Some(String::new()), ..Default::default() }, h(4)).unwrap();
    let v = EntryView::from_payload("b", &p);
    assert!(v.location_trigger.is_empty() && v.latitude.is_none() && v.location_name.is_empty());
    apply_patch(&mut p, &EntryPatch { clear_due: Some(true), ..Default::default() }, h(5)).unwrap();
    assert_eq!(EntryView::from_payload("b", &p).due_ms, None);
    // validation
    let rem = |f: &dyn Fn(&mut NewEntry)| { let mut n = NewEntry { kind: "reminder".into(), due_ms: Some(1), ..Default::default() }; f(&mut n); new_payload(&n, h(1)) };
    assert!(rem(&|n| n.location_trigger = "arrive".into()).is_err(), "place needs coordinates");
    assert!(rem(&|n| { n.location_trigger = "sideways".into(); n.latitude = Some(1.0); n.longitude = Some(1.0); }).is_err());
    assert!(rem(&|n| { n.location_trigger = "arrive".into(); n.latitude = Some(91.0); n.longitude = Some(1.0); }).is_err());
    assert!(rem(&|n| { n.location_trigger = "arrive".into(); n.latitude = Some(1.0); n.longitude = Some(181.0); }).is_err());
    assert!(rem(&|n| { n.location_trigger = "arrive".into(); n.latitude = Some(1.0); n.longitude = Some(1.0); n.radius_m = 10; }).is_err());
    assert!(rem(&|n| { n.location_trigger = "arrive".into(); n.latitude = Some(1.0); n.longitude = Some(1.0); n.radius_m = 60_000; }).is_err());
    assert!(new_payload(&NewEntry { kind: "reminder".into(), ..Default::default() }, h(1)).is_err(), "needs time or place");
    // backward compatibility: a record written by an older client has none of the new fields
    let old = r#"{"fields":{"kind":{"value":"reminder","hlc":{"wall_ms":5,"counter":0,"device":1}},"due":{"value":777,"hlc":{"wall_ms":5,"counter":0,"device":1}}}}"#;
    let v = EntryView::from_payload("o", &serde_json::from_str(old).unwrap());
    assert_eq!((v.due_ms, v.urgent, v.location_trigger.as_str(), v.radius_m), (Some(777), false, "", 200));
    // a record with a half-written place (trigger but no coordinates) reads as no place
    let half = r#"{"fields":{"kind":{"value":"reminder","hlc":{"wall_ms":5,"counter":0,"device":1}},"loc_trigger":{"value":"arrive","hlc":{"wall_ms":5,"counter":0,"device":1}}}}"#;
    assert_eq!(EntryView::from_payload("h", &serde_json::from_str(half).unwrap()).location_trigger, "");
}
