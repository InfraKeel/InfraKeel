use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use keel_core::{Claim, Instance, Operation, Plan, Receipt};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};

pub const STATE_SCHEMA_V1: i64 = 1;
pub const STATE_SCHEMA_V2: i64 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostMetaRecord {
    pub state_schema: i64,
    pub host_id: String,
    pub trust_epoch: u64,
    pub generation: u64,
    pub frozen_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetAuditRecord {
    pub audit_id: String,
    pub principal: String,
    pub recorded_at_utc: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DerivedHostLock {
    pub schema_version: String,
    pub host_id: String,
    pub trust_epoch: u64,
    pub generation: u64,
    pub exported_at_utc: DateTime<Utc>,
    pub claimed_instances: Vec<String>,
    pub claim_count: usize,
}

pub struct StateStore {
    conn: Connection,
}

impl StateStore {
    /// Opens an existing `state.db` strictly read-only without creating any directory or file if absent (G01 / K03).
    pub fn open_readonly_if_exists(db_path: &Path) -> Result<Option<Self>, String> {
        if !db_path.is_file() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("failed opening state.db read-only: {e}"))?;
        Ok(Some(Self { conn }))
    }

    pub fn open_existing(db_path: &Path) -> Result<Self, String> {
        if !db_path.is_file() {
            return Err(format!(
                "state ledger `{}` does not exist",
                db_path.display()
            ));
        }
        let conn =
            Connection::open(db_path).map_err(|e| format!("failed opening state.db: {e}"))?;
        let _ = conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
        Ok(Self { conn })
    }

    pub fn open_or_init(
        db_path: &Path,
        default_host_id: &str,
        default_epoch: u64,
    ) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating state dir `{}`: {e}", parent.display()))?;
        }
        let conn =
            Connection::open(db_path).map_err(|e| format!("failed opening state.db: {e}"))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS host_meta (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 state_schema INTEGER NOT NULL,
                 host_id TEXT NOT NULL,
                 trust_epoch INTEGER NOT NULL,
                 generation INTEGER NOT NULL,
                 frozen_reason TEXT
             );
             CREATE TABLE IF NOT EXISTS plans (
                 plan_id TEXT PRIMARY KEY,
                 plan_json TEXT NOT NULL,
                 created_at_utc TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS instances (
                 instance_id TEXT PRIMARY KEY,
                 instance_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS claims (
                 claim_id TEXT PRIMARY KEY,
                 instance_id TEXT NOT NULL,
                 resource_id TEXT NOT NULL,
                 claim_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS operations (
                 operation_id TEXT PRIMARY KEY,
                 idempotency_key TEXT NOT NULL UNIQUE,
                 plan_id TEXT NOT NULL,
                 status TEXT NOT NULL,
                 accepted_seq INTEGER NOT NULL,
                 operation_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS receipts (
                 receipt_id TEXT PRIMARY KEY,
                 operation_id TEXT NOT NULL UNIQUE,
                 recorded_seq INTEGER NOT NULL,
                 receipt_json TEXT NOT NULL
             );",
        )
        .map_err(|e| format!("failed initializing SQLite schema: {e}"))?;

        conn.execute(
            "INSERT OR IGNORE INTO host_meta (singleton, state_schema, host_id, trust_epoch, generation, frozen_reason)
             VALUES (1, ?1, ?2, ?3, 0, NULL)",
            params![STATE_SCHEMA_V1, default_host_id, default_epoch as i64],
        )
        .map_err(|e| format!("failed seeding host_meta: {e}"))?;

        Ok(Self { conn })
    }

    pub fn read_host_meta(&self) -> Result<HostMetaRecord, String> {
        self.conn
            .query_row(
                "SELECT state_schema, host_id, trust_epoch, generation, frozen_reason FROM host_meta WHERE singleton = 1",
                [],
                |row| {
                    Ok(HostMetaRecord {
                        state_schema: row.get(0)?,
                        host_id: row.get(1)?,
                        trust_epoch: row.get::<_, i64>(2)? as u64,
                        generation: row.get::<_, i64>(3)? as u64,
                        frozen_reason: row.get(4)?,
                    })
                },
            )
            .map_err(|e| format!("failed reading host_meta: {e}"))
    }

    pub fn set_frozen_reason(&self, reason: Option<&str>) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE host_meta SET frozen_reason = ?1 WHERE singleton = 1",
                params![reason],
            )
            .map_err(|e| format!("failed updating frozen_reason: {e}"))?;
        Ok(())
    }

    pub fn rotate_host_epoch(&self, new_host_id: Option<&str>) -> Result<HostMetaRecord, String> {
        let current = self.read_host_meta()?;
        let next_epoch = current.trust_epoch + 1;
        let host_id = new_host_id.unwrap_or(&current.host_id);
        self.conn
            .execute(
                "UPDATE host_meta SET host_id = ?1, trust_epoch = ?2 WHERE singleton = 1",
                params![host_id, next_epoch as i64],
            )
            .map_err(|e| format!("failed rotating host epoch: {e}"))?;
        self.read_host_meta()
    }

    pub fn upgrade_schema_v1_to_v2(
        &self,
        db_path: &Path,
        backup_path: &Path,
    ) -> Result<HostMetaRecord, String> {
        fs::copy(db_path, backup_path).map_err(|e| {
            format!(
                "failed backing up state.db to `{}`: {e}",
                backup_path.display()
            )
        })?;
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS fleet_audit_log (
                     audit_id TEXT PRIMARY KEY,
                     principal TEXT NOT NULL,
                     recorded_at_utc TEXT NOT NULL,
                     summary TEXT NOT NULL
                 );
                 UPDATE host_meta SET state_schema = 2 WHERE singleton = 1;",
            )
            .map_err(|e| format!("failed upgrading state schema to v2: {e}"))?;
        self.read_host_meta()
    }

    pub fn restore_schema_from_backup(
        db_path: &Path,
        backup_path: &Path,
    ) -> Result<HostMetaRecord, String> {
        if !backup_path.is_file() {
            return Err(format!(
                "rollback backup `{}` does not exist",
                backup_path.display()
            ));
        }
        let wal = Path::new(&format!("{}-wal", db_path.display())).to_path_buf();
        let shm = Path::new(&format!("{}-shm", db_path.display())).to_path_buf();
        let _ = fs::remove_file(&wal);
        let _ = fs::remove_file(&shm);
        let tmp = db_path.with_extension("rollback.tmp");
        fs::copy(backup_path, &tmp)
            .map_err(|e| format!("failed staging state.db rollback copy: {e}"))?;
        fs::rename(&tmp, db_path)
            .map_err(|e| format!("failed atomically restoring state.db from backup: {e}"))?;
        let reopened = Self::open_existing(db_path)?;
        reopened.read_host_meta()
    }

    pub fn record_fleet_audit(
        &self,
        audit_id: &str,
        principal: &str,
        summary: &str,
    ) -> Result<(), String> {
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS fleet_audit_log (
                     audit_id TEXT PRIMARY KEY,
                     principal TEXT NOT NULL,
                     recorded_at_utc TEXT NOT NULL,
                     summary TEXT NOT NULL
                 );",
            )
            .map_err(|e| format!("failed ensuring fleet_audit_log table: {e}"))?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO fleet_audit_log (audit_id, principal, recorded_at_utc, summary)
                 VALUES (?1, ?2, ?3, ?4)",
                params![audit_id, principal, Utc::now().to_rfc3339(), summary],
            )
            .map_err(|e| format!("failed writing fleet_audit_log: {e}"))?;
        Ok(())
    }

    pub fn list_fleet_audits(&self) -> Result<Vec<FleetAuditRecord>, String> {
        let table_exists: Option<String> = self
            .conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='fleet_audit_log'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if table_exists.is_none() {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT audit_id, principal, recorded_at_utc, summary FROM fleet_audit_log ORDER BY recorded_at_utc ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(FleetAuditRecord {
                    audit_id: r.get(0)?,
                    principal: r.get(1)?,
                    recorded_at_utc: r.get(2)?,
                    summary: r.get(3)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn save_plan(&self, plan: &Plan) -> Result<(), String> {
        let json = serde_json::to_string(plan).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO plans (plan_id, plan_json, created_at_utc) VALUES (?1, ?2, ?3)",
                params![plan.plan_id, json, plan.created_at_utc.to_rfc3339()],
            )
            .map_err(|e| format!("failed saving plan: {e}"))?;
        Ok(())
    }

    pub fn get_plan(&self, plan_id: &str) -> Result<Option<Plan>, String> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT plan_json FROM plans WHERE plan_id = ?1",
                params![plan_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("failed querying plan: {e}"))?;
        match raw {
            Some(s) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| format!("corrupt plan JSON: {e}")),
            None => Ok(None),
        }
    }

    pub fn upsert_operation(&self, op: &Operation) -> Result<(), String> {
        let json = serde_json::to_string(op).map_err(|e| e.to_string())?;
        let seq = Utc::now().timestamp_micros();
        self.conn
            .execute(
                "INSERT INTO operations (operation_id, idempotency_key, plan_id, status, accepted_seq, operation_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(operation_id) DO UPDATE SET status = excluded.status, operation_json = excluded.operation_json",
                params![
                    op.operation_id,
                    op.idempotency_key,
                    op.plan_id,
                    format!("{:?}", op.status),
                    seq,
                    json
                ],
            )
            .map_err(|e| format!("failed persisting operation: {e}"))?;
        Ok(())
    }

    pub fn find_operation_by_idempotency_key(
        &self,
        key: &str,
    ) -> Result<Option<Operation>, String> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT operation_json FROM operations WHERE idempotency_key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("failed querying idempotency_key: {e}"))?;
        match raw {
            Some(s) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| e.to_string()),
            None => Ok(None),
        }
    }

    pub fn get_operation(&self, operation_id: &str) -> Result<Option<Operation>, String> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT operation_json FROM operations WHERE operation_id = ?1",
                params![operation_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("failed querying operation: {e}"))?;
        match raw {
            Some(s) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| e.to_string()),
            None => Ok(None),
        }
    }

    pub fn get_receipt_for_operation(&self, operation_id: &str) -> Result<Option<Receipt>, String> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT receipt_json FROM receipts WHERE operation_id = ?1",
                params![operation_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("failed querying receipt: {e}"))?;
        match raw {
            Some(s) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| e.to_string()),
            None => Ok(None),
        }
    }

    pub fn commit_phase2(
        &self,
        new_generation: u64,
        instances: &[Instance],
        claims: &[Claim],
        operation: &Operation,
        receipt: &Receipt,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("failed starting transaction: {e}"))?;

        tx.execute(
            "UPDATE host_meta SET generation = ?1 WHERE singleton = 1",
            params![new_generation as i64],
        )
        .map_err(|e| format!("failed advancing generation: {e}"))?;

        for inst in instances {
            let json = serde_json::to_string(inst).map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT OR REPLACE INTO instances (instance_id, instance_json) VALUES (?1, ?2)",
                params![inst.instance_id, json],
            )
            .map_err(|e| format!("failed writing instance: {e}"))?;
        }

        for cl in claims {
            let json = serde_json::to_string(cl).map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT OR REPLACE INTO claims (claim_id, instance_id, resource_id, claim_json) VALUES (?1, ?2, ?3, ?4)",
                params![cl.claim_id, cl.instance_id, cl.resource_id, json],
            )
            .map_err(|e| format!("failed writing claim: {e}"))?;
        }

        let op_json = serde_json::to_string(operation).map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE operations SET status = ?1, operation_json = ?2 WHERE operation_id = ?3",
            params![
                format!("{:?}", operation.status),
                op_json,
                operation.operation_id
            ],
        )
        .map_err(|e| format!("failed updating operation: {e}"))?;

        let rcpt_json = serde_json::to_string(receipt).map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT OR REPLACE INTO receipts (receipt_id, operation_id, recorded_seq, receipt_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                receipt.receipt_id,
                receipt.operation_id,
                Utc::now().timestamp_micros(),
                rcpt_json
            ],
        )
        .map_err(|e| format!("failed saving receipt: {e}"))?;

        tx.commit()
            .map_err(|e| format!("failed committing phase-2 transaction: {e}"))?;
        Ok(())
    }

    pub fn remove_instance_claims_only(
        &self,
        instance_id: &str,
        new_generation: u64,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("tx start failed: {e}"))?;
        let removed = tx
            .execute(
                "DELETE FROM instances WHERE instance_id = ?1",
                params![instance_id],
            )
            .map_err(|e| format!("delete instance failed: {e}"))?;
        if removed == 0 {
            return Err(format!("instance `{instance_id}` is not claimed"));
        }
        tx.execute(
            "DELETE FROM claims WHERE instance_id = ?1",
            params![instance_id],
        )
        .map_err(|e| format!("delete claims failed: {e}"))?;
        tx.execute(
            "UPDATE host_meta SET generation = ?1 WHERE singleton = 1",
            params![new_generation as i64],
        )
        .map_err(|e| format!("update generation failed: {e}"))?;
        tx.commit().map_err(|e| format!("tx commit failed: {e}"))?;
        Ok(())
    }

    pub fn list_instance_ids(&self) -> Result<Vec<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT instance_id FROM instances ORDER BY instance_id ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn list_claims(&self) -> Result<Vec<Claim>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT claim_json FROM claims ORDER BY claim_id ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let s = r.map_err(|e| e.to_string())?;
            out.push(serde_json::from_str(&s).map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn list_operations(&self) -> Result<Vec<Operation>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT operation_json FROM operations ORDER BY accepted_seq ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let s = r.map_err(|e| e.to_string())?;
            out.push(serde_json::from_str(&s).map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn list_receipts(&self) -> Result<Vec<Receipt>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT receipt_json FROM receipts ORDER BY recorded_seq ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {
            let s = r.map_err(|e| e.to_string())?;
            out.push(serde_json::from_str(&s).map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Atomically exports derived `host.lock` (`write tmp -> rename`), rebuildable at any time from `state.db` (K24 / A14).
    pub fn export_derived_host_lock(&self, lock_file: &Path) -> Result<DerivedHostLock, String> {
        if let Some(parent) = lock_file.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let meta = self.read_host_meta()?;
        let claimed_instances = self.list_instance_ids()?;
        let claims = self.list_claims()?;
        let derived = DerivedHostLock {
            schema_version: "keel.host-lock.v1".to_string(),
            host_id: meta.host_id,
            trust_epoch: meta.trust_epoch,
            generation: meta.generation,
            exported_at_utc: Utc::now(),
            claimed_instances,
            claim_count: claims.len(),
        };
        let bytes = serde_json::to_vec_pretty(&derived).map_err(|e| e.to_string())?;
        let tmp = lock_file.with_extension("lock.tmp");
        fs::write(&tmp, &bytes).map_err(|e| format!("failed writing temp host.lock: {e}"))?;
        fs::rename(&tmp, lock_file).map_err(|e| format!("failed renaming host.lock: {e}"))?;
        Ok(derived)
    }
}
