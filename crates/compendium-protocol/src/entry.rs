//! The entry data model: how a decrypted record payload maps to a note, link, photo or
//! reminder. This is part of the protocol so every client reads and writes records the same way.
use crate::merge::{Hlc, Payload};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const KINDS: [&str; 4] = ["note", "link", "photo", "reminder"];
pub const REPEATS: [&str; 5] = ["", "daily", "weekly", "monthly", "yearly"];
/// Location triggers: "" means the reminder has no place.
pub const TRIGGERS: [&str; 3] = ["", "arrive", "leave"];
pub const MIN_RADIUS_M: i64 = 50;
pub const MAX_RADIUS_M: i64 = 50_000;
pub const DEFAULT_RADIUS_M: i64 = 200;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EntryView {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub url: String,
    pub attribution: String,
    pub tags: Vec<String>,
    pub pinned: bool,
    pub archived: bool,
    pub created_ms: i64,
    pub modified_ms: i64,
    pub description: String,
    pub due_ms: Option<i64>,
    pub done: bool,
    pub repeat_rule: String,
    pub urgent: bool,
    pub location_name: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub radius_m: i64,
    /// "", "arrive" or "leave".
    pub location_trigger: String,
    pub blob_id: String,
    pub thumb_id: String,
    pub snapshot_id: String,
}

fn s(p: &Payload, k: &str) -> String {
    p.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}
fn b(p: &Payload, k: &str) -> bool {
    p.get(k).and_then(Value::as_bool).unwrap_or(false)
}

/// The trigger is only meaningful when both coordinates are present and valid, so a record
/// written by a client that sets half a place reads as "no place" everywhere.
fn location_trigger(p: &Payload) -> String {
    let t = s(p, "loc_trigger");
    let ok = TRIGGERS.contains(&t.as_str())
        && valid_coords(p.get("loc_lat").and_then(Value::as_f64), p.get("loc_lon").and_then(Value::as_f64));
    if ok { t } else { String::new() }
}

pub fn valid_coords(lat: Option<f64>, lon: Option<f64>) -> bool {
    matches!((lat, lon), (Some(a), Some(o)) if (-90.0..=90.0).contains(&a) && (-180.0..=180.0).contains(&o))
}

pub fn is_deleted(p: &Payload) -> bool {
    b(p, "deleted")
}

pub fn normalise_tags(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        let t = t.trim().trim_start_matches('#').trim().to_lowercase();
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out.sort();
    out
}

impl EntryView {
    pub fn from_payload(id: &str, p: &Payload) -> EntryView {
        let tags = p
            .get("tags")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let created = p.get("created").and_then(Value::as_i64).unwrap_or(0);
        let modified = p.fields.values().map(|f| f.hlc.wall_ms as i64).max().unwrap_or(created);
        let kind = s(p, "kind");
        EntryView {
            id: id.to_string(),
            kind: if KINDS.contains(&kind.as_str()) { kind } else { "note".into() },
            title: s(p, "title"),
            body: s(p, "body"),
            url: s(p, "url"),
            attribution: s(p, "attribution"),
            tags,
            pinned: b(p, "pinned"),
            archived: b(p, "archived"),
            created_ms: created,
            modified_ms: modified,
            description: s(p, "description"),
            due_ms: p.get("due").and_then(Value::as_i64),
            done: b(p, "done"),
            repeat_rule: s(p, "repeat"),
            urgent: b(p, "urgent"),
            location_name: s(p, "loc_name"),
            latitude: p.get("loc_lat").and_then(Value::as_f64),
            longitude: p.get("loc_lon").and_then(Value::as_f64),
            radius_m: p.get("loc_radius").and_then(Value::as_i64).unwrap_or(DEFAULT_RADIUS_M),
            location_trigger: location_trigger(p),
            blob_id: s(p, "blob"),
            thumb_id: s(p, "thumb"),
            snapshot_id: s(p, "snapshot"),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NewEntry {
    pub kind: String,
    pub title: String,
    pub body: String,
    pub url: String,
    pub attribution: String,
    pub tags: Vec<String>,
    pub description: String,
    pub due_ms: Option<i64>,
    pub repeat_rule: String,
    pub urgent: bool,
    pub location_name: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// 0 means the default radius.
    pub radius_m: i64,
    pub location_trigger: String,
    pub blob_id: String,
    pub thumb_id: String,
    pub snapshot_id: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EntryPatch {
    pub title: Option<String>,
    pub body: Option<String>,
    pub url: Option<String>,
    pub attribution: Option<String>,
    pub tags: Option<Vec<String>>,
    pub pinned: Option<bool>,
    pub archived: Option<bool>,
    pub description: Option<String>,
    pub due_ms: Option<i64>,
    pub done: Option<bool>,
    pub repeat_rule: Option<String>,
    /// Remove the due time (a reminder must keep a due time or a place).
    pub clear_due: Option<bool>,
    pub urgent: Option<bool>,
    pub location_name: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub radius_m: Option<i64>,
    /// "arrive" or "leave" sets the place; "" removes it.
    pub location_trigger: Option<String>,
    pub blob_id: Option<String>,
    pub thumb_id: Option<String>,
    pub snapshot_id: Option<String>,
}

fn check_repeat(r: &str) -> Result<()> {
    if REPEATS.contains(&r) { Ok(()) } else { Err(Error::Malformed) }
}

fn check_radius(r: i64) -> Result<()> {
    if r == 0 || (MIN_RADIUS_M..=MAX_RADIUS_M).contains(&r) { Ok(()) } else { Err(Error::Malformed) }
}

fn check_place(trigger: &str, lat: Option<f64>, lon: Option<f64>) -> Result<()> {
    if !TRIGGERS.contains(&trigger) {
        return Err(Error::Malformed);
    }
    if !trigger.is_empty() && !valid_coords(lat, lon) {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// Build the payload for a new entry, with the same validation every client applies.
pub fn new_payload(n: &NewEntry, h: Hlc) -> Result<Payload> {
    let kind = if n.kind.is_empty() { "note" } else { n.kind.as_str() };
    if !KINDS.contains(&kind) {
        return Err(Error::Malformed);
    }
    if kind == "link" && n.url.trim().is_empty() {
        return Err(Error::Malformed);
    }
    check_repeat(&n.repeat_rule)?;
    check_radius(n.radius_m)?;
    check_place(&n.location_trigger, n.latitude, n.longitude)?;
    let mut p = Payload::default();
    p.set("kind", json!(kind), h);
    p.set("created", json!(h.wall_ms as i64), h);
    p.set("title", json!(n.title), h);
    p.set("body", json!(n.body), h);
    p.set("url", json!(n.url.trim()), h);
    p.set("attribution", json!(n.attribution), h);
    p.set("tags", json!(normalise_tags(&n.tags)), h);
    p.set("description", json!(n.description), h);
    p.set("repeat", json!(n.repeat_rule), h);
    if kind == "reminder" {
        // A reminder needs a time, a place, or both.
        if n.due_ms.is_none() && n.location_trigger.is_empty() {
            return Err(Error::Malformed);
        }
        if let Some(d) = n.due_ms {
            p.set("due", json!(d), h);
        }
        p.set("done", json!(false), h);
        if n.urgent {
            p.set("urgent", json!(true), h);
        }
        if !n.location_trigger.is_empty() {
            p.set("loc_name", json!(n.location_name), h);
            p.set("loc_lat", json!(n.latitude), h);
            p.set("loc_lon", json!(n.longitude), h);
            let r = if n.radius_m == 0 { DEFAULT_RADIUS_M } else { n.radius_m };
            p.set("loc_radius", json!(r), h);
            p.set("loc_trigger", json!(n.location_trigger), h);
        }
    }
    p.set("blob", json!(n.blob_id), h);
    p.set("thumb", json!(n.thumb_id), h);
    p.set("snapshot", json!(n.snapshot_id), h);
    Ok(p)
}

/// Apply only the fields that actually change, each stamped with `h`.
pub fn apply_patch(p: &mut Payload, patch: &EntryPatch, h: Hlc) -> Result<()> {
    if let Some(r) = patch.radius_m {
        check_radius(r)?;
    }
    if let Some(t) = &patch.location_trigger {
        // Validate against the coordinates the record will have after this patch.
        let lat = patch.latitude.or_else(|| p.get("loc_lat").and_then(Value::as_f64));
        let lon = patch.longitude.or_else(|| p.get("loc_lon").and_then(Value::as_f64));
        check_place(t, lat, lon)?;
    }
    let mut set = |name: &str, v: Value| {
        if p.get(name) != Some(&v) {
            p.set(name, v, h);
        }
    };
    if let Some(r) = &patch.repeat_rule {
        check_repeat(r)?;
    }
    if let Some(v) = &patch.title { set("title", json!(v)); }
    if let Some(v) = &patch.body { set("body", json!(v)); }
    if let Some(v) = &patch.url { set("url", json!(v.trim())); }
    if let Some(v) = &patch.attribution { set("attribution", json!(v)); }
    if let Some(v) = &patch.tags { set("tags", json!(normalise_tags(v))); }
    if let Some(v) = patch.pinned { set("pinned", json!(v)); }
    if let Some(v) = patch.archived { set("archived", json!(v)); }
    if let Some(v) = &patch.description { set("description", json!(v)); }
    if patch.clear_due == Some(true) {
        set("due", Value::Null);
    }
    if let Some(v) = patch.due_ms { set("due", json!(v)); }
    if let Some(v) = patch.urgent { set("urgent", json!(v)); }
    if patch.location_trigger.as_deref() == Some("") {
        set("loc_trigger", json!(""));
        set("loc_name", json!(""));
        set("loc_lat", Value::Null);
        set("loc_lon", Value::Null);
    } else {
        if let Some(v) = &patch.location_name { set("loc_name", json!(v)); }
        if let Some(v) = patch.latitude { set("loc_lat", json!(v)); }
        if let Some(v) = patch.longitude { set("loc_lon", json!(v)); }
        if let Some(v) = patch.radius_m { set("loc_radius", json!(if v == 0 { DEFAULT_RADIUS_M } else { v })); }
        if let Some(v) = &patch.location_trigger { set("loc_trigger", json!(v)); }
    }
    if let Some(v) = patch.done { set("done", json!(v)); }
    if let Some(v) = &patch.repeat_rule { set("repeat", json!(v)); }
    if let Some(v) = &patch.blob_id { set("blob", json!(v)); }
    if let Some(v) = &patch.thumb_id { set("thumb", json!(v)); }
    if let Some(v) = &patch.snapshot_id { set("snapshot", json!(v)); }
    Ok(())
}

pub fn mark_deleted(p: &mut Payload, h: Hlc) {
    p.set("deleted", json!(true), h);
}
