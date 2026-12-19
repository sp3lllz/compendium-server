use compendium_protocol::wire::{DeviceInfo, PutRecord, PutResult, RecordOut};
use rusqlite::{params, Connection, OptionalExtension};
use std::sync::Mutex;

pub struct Store {
    conn: Mutex<Connection>,
}

pub enum PutOutcome {
    Ok(PutResult),
    Conflict(Option<RecordOut>),
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

const SCHEMA: &str = "
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, issuer TEXT NOT NULL, sub TEXT NOT NULL, created INTEGER NOT NULL,
  seq INTEGER NOT NULL DEFAULT 0, UNIQUE(issuer, sub));
CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(id), public_key BLOB NOT NULL,
  name_enc BLOB NOT NULL, created INTEGER NOT NULL, last_seen INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS escrow (account TEXT NOT NULL REFERENCES accounts(id), epoch INTEGER NOT NULL, blob BLOB NOT NULL,
  PRIMARY KEY(account, epoch));
CREATE TABLE IF NOT EXISTS slots (account TEXT NOT NULL REFERENCES accounts(id), credential_id TEXT NOT NULL, rp_id TEXT NOT NULL,
  epoch INTEGER NOT NULL, blob BLOB NOT NULL, created INTEGER NOT NULL, PRIMARY KEY(account, credential_id));
CREATE TABLE IF NOT EXISTS records (account TEXT NOT NULL REFERENCES accounts(id), id TEXT NOT NULL, version INTEGER NOT NULL,
  seq INTEGER NOT NULL, epoch INTEGER NOT NULL, data BLOB NOT NULL, device TEXT NOT NULL, PRIMARY KEY(account, id));
CREATE INDEX IF NOT EXISTS records_seq ON records(account, seq);
CREATE TABLE IF NOT EXISTS blobs (account TEXT NOT NULL REFERENCES accounts(id), id TEXT NOT NULL, size INTEGER NOT NULL,
  PRIMARY KEY(account, id));
";

impl Store {
    pub fn open(path: &str) -> rusqlite::Result<Store> {
        let c = Connection::open(path)?;
        c.pragma_update(None, "journal_mode", "WAL")?;
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        c.execute_batch(SCHEMA)?;
        Ok(Store { conn: Mutex::new(c) })
    }

    pub fn upsert_account(&self, issuer: &str, sub: &str) -> rusqlite::Result<String> {
        let c = self.conn.lock().unwrap();
        if let Some(id) = c.query_row("SELECT id FROM accounts WHERE issuer=?1 AND sub=?2", [issuer, sub], |r| r.get(0)).optional()? {
            return Ok(id);
        }
        let id = uuid::Uuid::now_v7().to_string();
        c.execute("INSERT INTO accounts(id,issuer,sub,created) VALUES(?1,?2,?3,?4)", params![id, issuer, sub, now()])?;
        Ok(id)
    }

    pub fn account_count(&self) -> rusqlite::Result<i64> {
        self.conn.lock().unwrap().query_row("SELECT count(*) FROM accounts", [], |r| r.get(0))
    }

    pub fn add_device(&self, account: &str, public_key: &[u8], name_enc: &[u8]) -> rusqlite::Result<DeviceInfo> {
        let c = self.conn.lock().unwrap();
        let id = uuid::Uuid::now_v7().to_string();
        let t = now();
        c.execute("INSERT INTO devices(id,account,public_key,name_enc,created,last_seen) VALUES(?1,?2,?3,?4,?5,?5)", params![id, account, public_key, name_enc, t])?;
        Ok(DeviceInfo { id, public_key: public_key.to_vec(), name_enc: name_enc.to_vec(), created: t, last_seen: t })
    }

    pub fn list_devices(&self, account: &str) -> rusqlite::Result<Vec<DeviceInfo>> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare("SELECT id,public_key,name_enc,created,last_seen FROM devices WHERE account=?1 AND revoked=0 ORDER BY created")?;
        let rows = st.query_map([account], |r| Ok(DeviceInfo { id: r.get(0)?, public_key: r.get(1)?, name_enc: r.get(2)?, created: r.get(3)?, last_seen: r.get(4)? }))?;
        rows.collect()
    }

    pub fn revoke_device(&self, account: &str, id: &str) -> rusqlite::Result<bool> {
        let c = self.conn.lock().unwrap();
        Ok(c.execute("UPDATE devices SET revoked=1 WHERE id=?1 AND account=?2 AND revoked=0", [id, account])? > 0)
    }

    /// (account, public key) for an active device.
    pub fn device_key(&self, id: &str) -> rusqlite::Result<Option<(String, Vec<u8>)>> {
        let c = self.conn.lock().unwrap();
        c.query_row("SELECT account,public_key FROM devices WHERE id=?1 AND revoked=0", [id], |r| Ok((r.get(0)?, r.get(1)?))).optional()
    }

    pub fn device_active(&self, account: &str, id: &str) -> rusqlite::Result<bool> {
        let c = self.conn.lock().unwrap();
        Ok(c.query_row("SELECT count(*) FROM devices WHERE id=?1 AND account=?2 AND revoked=0", [id, account], |r| r.get::<_, i64>(0))? > 0)
    }

    pub fn touch_device(&self, id: &str) -> rusqlite::Result<()> {
        self.conn.lock().unwrap().execute("UPDATE devices SET last_seen=?2 WHERE id=?1", params![id, now()])?;
        Ok(())
    }

    pub fn put_escrow(&self, account: &str, epoch: u32, blob: &[u8]) -> rusqlite::Result<()> {
        self.conn.lock().unwrap().execute(
            "INSERT INTO escrow(account,epoch,blob) VALUES(?1,?2,?3) ON CONFLICT(account,epoch) DO UPDATE SET blob=?3", params![account, epoch, blob])?;
        Ok(())
    }

    pub fn get_escrow(&self, account: &str) -> rusqlite::Result<Vec<(u32, Vec<u8>)>> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare("SELECT epoch,blob FROM escrow WHERE account=?1 ORDER BY epoch")?;
        let rows = st.query_map([account], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    }

    pub fn put_slot(&self, account: &str, s: &compendium_protocol::wire::Slot) -> rusqlite::Result<()> {
        self.conn.lock().unwrap().execute(
            "INSERT INTO slots(account,credential_id,rp_id,epoch,blob,created) VALUES(?1,?2,?3,?4,?5,?6)
             ON CONFLICT(account,credential_id) DO UPDATE SET rp_id=?3,epoch=?4,blob=?5",
            params![account, s.credential_id, s.rp_id, s.epoch, s.blob, now()])?;
        Ok(())
    }

    pub fn list_slots(&self, account: &str) -> rusqlite::Result<Vec<compendium_protocol::wire::Slot>> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare("SELECT credential_id,rp_id,epoch,blob FROM slots WHERE account=?1 ORDER BY created")?;
        let rows = st.query_map([account], |r| Ok(compendium_protocol::wire::Slot { credential_id: r.get(0)?, rp_id: r.get(1)?, epoch: r.get(2)?, blob: r.get(3)? }))?;
        rows.collect()
    }

    pub fn delete_slot(&self, account: &str, credential_id: &str) -> rusqlite::Result<bool> {
        Ok(self.conn.lock().unwrap().execute("DELETE FROM slots WHERE account=?1 AND credential_id=?2", [account, credential_id])? > 0)
    }

    pub fn put_record(&self, account: &str, device: &str, id: &str, p: &PutRecord) -> rusqlite::Result<PutOutcome> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction()?;
        let cur: Option<RecordOut> = tx.query_row(
            "SELECT id,version,seq,epoch,data FROM records WHERE account=?1 AND id=?2", [account, id], row_to_record).optional()?;
        let cur_version = cur.as_ref().map(|r| r.version).unwrap_or(0);
        if cur_version != p.base_version {
            return Ok(PutOutcome::Conflict(cur));
        }
        tx.execute("UPDATE accounts SET seq=seq+1 WHERE id=?1", [account])?;
        let seq: u64 = tx.query_row("SELECT seq FROM accounts WHERE id=?1", [account], |r| r.get(0))?;
        let version = cur_version + 1;
        tx.execute(
            "INSERT INTO records(account,id,version,seq,epoch,data,device) VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(account,id) DO UPDATE SET version=?3,seq=?4,epoch=?5,data=?6,device=?7",
            params![account, id, version, seq, p.epoch, p.data, device])?;
        tx.commit()?;
        Ok(PutOutcome::Ok(PutResult { version, seq }))
    }

    pub fn changes(&self, account: &str, since: u64, limit: u32) -> rusqlite::Result<(Vec<RecordOut>, bool)> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare("SELECT id,version,seq,epoch,data FROM records WHERE account=?1 AND seq>?2 ORDER BY seq LIMIT ?3")?;
        let mut rows: Vec<RecordOut> = st.query_map(params![account, since, limit + 1], row_to_record)?.collect::<Result<_, _>>()?;
        let more = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        Ok((rows, more))
    }

    pub fn latest_seq(&self, account: &str) -> rusqlite::Result<u64> {
        self.conn.lock().unwrap().query_row("SELECT seq FROM accounts WHERE id=?1", [account], |r| r.get(0))
    }

    pub fn blob_usage(&self, account: &str) -> rusqlite::Result<i64> {
        self.conn.lock().unwrap().query_row("SELECT COALESCE(SUM(size),0) FROM blobs WHERE account=?1", [account], |r| r.get(0))
    }
    pub fn add_blob(&self, account: &str, id: &str, size: i64) -> rusqlite::Result<()> {
        self.conn.lock().unwrap().execute("INSERT OR IGNORE INTO blobs(account,id,size) VALUES(?1,?2,?3)", params![account, id, size])?;
        Ok(())
    }
    pub fn has_blob(&self, account: &str, id: &str) -> rusqlite::Result<bool> {
        Ok(self.conn.lock().unwrap().query_row("SELECT count(*) FROM blobs WHERE account=?1 AND id=?2", [account, id], |r| r.get::<_, i64>(0))? > 0)
    }
}

fn row_to_record(r: &rusqlite::Row) -> rusqlite::Result<RecordOut> {
    Ok(RecordOut { id: r.get(0)?, version: r.get(1)?, seq: r.get(2)?, epoch: r.get(3)?, data: r.get(4)? })
}
