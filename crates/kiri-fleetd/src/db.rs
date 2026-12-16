//! Crash-safe SQLite (WAL) persistence backend for `kiri-fleetd`.
//!
//! Stores the authoritative Fleet state inside `<data-dir>/fleet-state.db` using
//! `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = NORMAL` inside atomic
//! `BEGIN IMMEDIATE ... COMMIT` transactions. Also maintains indexed projection tables
//! (`machines`, `clusters`, `tokens`, `users`, `audit_events`) so external observability
//! and disaster-recovery tools can inspect Fleet state with standard `sqlite3`.
//!
//! Automatically migrates legacy `<data-dir>/fleet-state.json` on first open.

use kiri_node_proto::fleet::AuditEvent;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA_VERSION: &str = "1";

/// Indexed row data written alongside the full JSON snapshot inside one atomic transaction.
#[derive(Debug, Clone)]
pub struct MachineIndexRow {
    pub id: String,
    pub hostname: String,
    pub state: String,
    pub cluster: Option<String>,
    pub role: Option<String>,
    pub mesh_ip: String,
    pub last_seen_epoch_secs: u64,
}

#[derive(Debug, Clone)]
pub struct ClusterIndexRow {
    pub name: String,
    pub desired_image: String,
    pub k3s_enabled: bool,
    pub control_plane_count: usize,
    pub worker_count: usize,
}

#[derive(Debug, Clone)]
pub struct TokenIndexRow {
    pub id: String,
    pub prefix: String,
    pub revoked: bool,
    pub expires_epoch_secs: u64,
}

#[derive(Debug, Clone)]
pub struct UserIndexRow {
    pub id: String,
    pub name: String,
    pub role: String,
    pub revoked: bool,
}

/// Complete transactional write payload committed atomically to SQLite WAL.
#[derive(Debug)]
pub struct StateWriteBatch<'a> {
    pub fleet_name: &'a str,
    pub next_mesh_host: u32,
    pub snapshot_json: &'a str,
    pub machines: &'a [MachineIndexRow],
    pub clusters: &'a [ClusterIndexRow],
    pub tokens: &'a [TokenIndexRow],
    pub users: &'a [UserIndexRow],
}

/// Thread-safe SQLite WAL handle owned by [`crate::state::FleetStore`].
pub struct FleetDb {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for FleetDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FleetDb").field("path", &self.path).finish()
    }
}

impl FleetDb {
    /// Opens (or creates) `<path>` in SQLite WAL mode and initializes the Fleet schema.
    pub fn open(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let conn = Connection::open(&path).map_err(|e| format!("open sqlite {}: {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS fleet_snapshot (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 updated_epoch_secs INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS machines (
                 id TEXT PRIMARY KEY,
                 hostname TEXT NOT NULL,
                 state TEXT NOT NULL,
                 cluster TEXT,
                 role TEXT,
                 mesh_ip TEXT NOT NULL,
                 last_seen_epoch_secs INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS clusters (
                 name TEXT PRIMARY KEY,
                 desired_image TEXT NOT NULL,
                 k3s_enabled INTEGER NOT NULL,
                 control_plane_count INTEGER NOT NULL,
                 worker_count INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS tokens (
                 id TEXT PRIMARY KEY,
                 prefix TEXT NOT NULL,
                 revoked INTEGER NOT NULL,
                 expires_epoch_secs INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS users (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 role TEXT NOT NULL,
                 revoked INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_events (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 epoch_secs INTEGER NOT NULL,
                 actor TEXT NOT NULL,
                 action TEXT NOT NULL,
                 target TEXT NOT NULL,
                 detail TEXT NOT NULL
             );",
        )
        .map_err(|e| format!("init sqlite schema {}: {e}", path.display()))?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![SCHEMA_VERSION],
        )
        .map_err(|e| format!("write schema_version: {e}"))?;

        Ok(Self {
            path,
            conn: Mutex::new(conn),
        })
    }

    /// Path to the `.db` file on disk.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reports the active SQLite `journal_mode` (expected `"wal"`).
    pub fn journal_mode(&self) -> Result<String, String> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
            .map_err(|e| format!("query journal_mode: {e}"))
    }

    /// Loads the latest persisted JSON snapshot, or `Ok(None)` for a freshly created database.
    pub fn load_snapshot_json(&self) -> Result<Option<String>, String> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.query_row(
            "SELECT payload_json FROM fleet_snapshot WHERE id = 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| format!("load sqlite snapshot: {e}"))
    }

    /// Atomically commits the full Fleet state snapshot and refreshes indexed projection tables
    /// in a single `BEGIN IMMEDIATE ... COMMIT` WAL transaction.
    pub fn save_state(&self, batch: &StateWriteBatch<'_>) -> Result<(), String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin sqlite tx: {e}"))?;

        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('fleet_name', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![batch.fleet_name],
        )
        .map_err(|e| format!("upsert meta fleet_name: {e}"))?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('next_mesh_host', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![batch.next_mesh_host.to_string()],
        )
        .map_err(|e| format!("upsert meta next_mesh_host: {e}"))?;

        tx.execute(
            "INSERT INTO fleet_snapshot (id, updated_epoch_secs, payload_json)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
               updated_epoch_secs = excluded.updated_epoch_secs,
               payload_json = excluded.payload_json",
            params![now, batch.snapshot_json],
        )
        .map_err(|e| format!("upsert fleet_snapshot: {e}"))?;

        tx.execute("DELETE FROM machines", []).map_err(|e| format!("clear machines: {e}"))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO machines (id, hostname, state, cluster, role, mesh_ip, last_seen_epoch_secs)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(|e| format!("prepare machines insert: {e}"))?;
            for m in batch.machines {
                stmt.execute(params![
                    m.id,
                    m.hostname,
                    m.state,
                    m.cluster,
                    m.role,
                    m.mesh_ip,
                    m.last_seen_epoch_secs as i64
                ])
                .map_err(|e| format!("insert machine {}: {e}", m.id))?;
            }
        }

        tx.execute("DELETE FROM clusters", []).map_err(|e| format!("clear clusters: {e}"))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO clusters (name, desired_image, k3s_enabled, control_plane_count, worker_count)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|e| format!("prepare clusters insert: {e}"))?;
            for c in batch.clusters {
                stmt.execute(params![
                    c.name,
                    c.desired_image,
                    i64::from(c.k3s_enabled),
                    c.control_plane_count as i64,
                    c.worker_count as i64
                ])
                .map_err(|e| format!("insert cluster {}: {e}", c.name))?;
            }
        }

        tx.execute("DELETE FROM tokens", []).map_err(|e| format!("clear tokens: {e}"))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO tokens (id, prefix, revoked, expires_epoch_secs)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|e| format!("prepare tokens insert: {e}"))?;
            for t in batch.tokens {
                stmt.execute(params![
                    t.id,
                    t.prefix,
                    i64::from(t.revoked),
                    t.expires_epoch_secs as i64
                ])
                .map_err(|e| format!("insert token {}: {e}", t.id))?;
            }
        }

        tx.execute("DELETE FROM users", []).map_err(|e| format!("clear users: {e}"))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO users (id, name, role, revoked)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|e| format!("prepare users insert: {e}"))?;
            for u in batch.users {
                stmt.execute(params![u.id, u.name, u.role, i64::from(u.revoked)])
                    .map_err(|e| format!("insert user {}: {e}", u.id))?;
            }
        }

        tx.commit().map_err(|e| format!("commit sqlite tx: {e}"))?;
        Ok(())
    }

    /// Appends one audit event directly to the durable `audit_events` WAL table.
    pub fn append_audit(&self, ev: &AuditEvent) -> Result<(), String> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        conn.execute(
            "INSERT INTO audit_events (epoch_secs, actor, action, target, detail)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![ev.epoch_secs as i64, ev.actor, ev.action, ev.target, ev.detail],
        )
        .map_err(|e| format!("insert audit_event: {e}"))?;
        Ok(())
    }

    /// Queries the latest `limit` audit events in chronological order.
    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditEvent>, String> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn
            .prepare(
                "SELECT epoch_secs, actor, action, target, detail
                 FROM (SELECT seq, epoch_secs, actor, action, target, detail
                       FROM audit_events ORDER BY seq DESC LIMIT ?1)
                 ORDER BY seq ASC",
            )
            .map_err(|e| format!("prepare audit query: {e}"))?;
        let rows = stmt
            .query_map(params![limit.max(1) as i64], |r| {
                Ok(AuditEvent {
                    epoch_secs: r.get::<_, i64>(0).unwrap_or(0).max(0) as u64,
                    actor: r.get(1)?,
                    action: r.get(2)?,
                    target: r.get(3)?,
                    detail: r.get(4)?,
                })
            })
            .map_err(|e| format!("query audit_events: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("decode audit row: {e}"))?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_wal_persists_snapshot_projections_and_audit() {
        let dir = std::env::temp_dir().join(format!("kiri-fleet-db-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = FleetDb::open(dir.join("fleet-state.db")).expect("open wal db");
        assert_eq!(db.journal_mode().unwrap().to_ascii_lowercase(), "wal");
        assert!(db.load_snapshot_json().unwrap().is_none());

        let m = vec![MachineIndexRow {
            id: "km-1".into(),
            hostname: "edge-01".into(),
            state: "running".into(),
            cluster: Some("prod".into()),
            role: Some("control-plane".into()),
            mesh_ip: "100.88.0.10".into(),
            last_seen_epoch_secs: 1_700_000_000,
        }];
        let c = vec![ClusterIndexRow {
            name: "prod".into(),
            desired_image: "Kiri Linux 0.2.4".into(),
            k3s_enabled: true,
            control_plane_count: 3,
            worker_count: 2,
        }];
        db.save_state(&StateWriteBatch {
            fleet_name: "Prod Fleet",
            next_mesh_host: 11,
            snapshot_json: r#"{"fleet_name":"Prod Fleet"}"#,
            machines: &m,
            clusters: &c,
            tokens: &[],
            users: &[],
        })
        .expect("save state");

        db.append_audit(&AuditEvent {
            epoch_secs: 100,
            actor: "admin".into(),
            action: "TEST".into(),
            target: "prod".into(),
            detail: "wal ok".into(),
        })
        .expect("append audit");

        drop(db);
        let reopened = FleetDb::open(dir.join("fleet-state.db")).expect("reopen wal db");
        assert_eq!(
            reopened.load_snapshot_json().unwrap().as_deref(),
            Some(r#"{"fleet_name":"Prod Fleet"}"#)
        );
        let audit = reopened.recent_audit(10).unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].action, "TEST");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
