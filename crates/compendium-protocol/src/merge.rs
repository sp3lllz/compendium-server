//! Hybrid logical clocks and per-field last-writer-wins merge.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Hlc {
    pub wall_ms: u64,
    pub counter: u32,
    pub device: u64,
}

impl Hlc {
    /// Next timestamp for a local write, never behind `last` or `now_ms`.
    pub fn tick(last: Hlc, now_ms: u64, device: u64) -> Hlc {
        if now_ms > last.wall_ms {
            Hlc { wall_ms: now_ms, counter: 0, device }
        } else {
            Hlc { wall_ms: last.wall_ms, counter: last.counter + 1, device }
        }
    }
    /// Advance past a remote timestamp when receiving it.
    pub fn observe(local: Hlc, remote: Hlc, now_ms: u64, device: u64) -> Hlc {
        let wall = now_ms.max(local.wall_ms).max(remote.wall_ms);
        let counter = if wall == local.wall_ms && wall == remote.wall_ms {
            local.counter.max(remote.counter) + 1
        } else if wall == local.wall_ms {
            local.counter + 1
        } else if wall == remote.wall_ms {
            remote.counter + 1
        } else {
            0
        };
        Hlc { wall_ms: wall, counter, device }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub value: Value,
    pub hlc: Hlc,
}

/// Decrypted record payload: a record type plus timestamped fields.
/// Deletion is the field `deleted = true`, so it merges like anything else.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct Payload {
    pub fields: BTreeMap<String, Field>,
}

impl Payload {
    pub fn set(&mut self, name: &str, value: Value, hlc: Hlc) {
        self.fields.insert(name.to_string(), Field { value, hlc });
    }
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.fields.get(name).map(|f| &f.value)
    }
    /// Commutative, associative, idempotent: highest HLC wins per field.
    pub fn merge(&self, other: &Payload) -> Payload {
        let mut out = self.clone();
        for (k, f) in &other.fields {
            match out.fields.get(k) {
                Some(mine) if mine.hlc >= f.hlc => {}
                _ => {
                    out.fields.insert(k.clone(), f.clone());
                }
            }
        }
        out
    }
}
