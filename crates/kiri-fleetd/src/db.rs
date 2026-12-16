//! Crash-safe persistence backends for `kiri-fleetd`.
//!
//! - **Default:** embedded SQLite (WAL) inside `<data-dir>/fleet-state.db` with
//!   zero external dependencies (`PRAGMA journal_mode = WAL`, `BEGIN IMMEDIATE`).
//! - **Optional:** PostgreSQL via `--database-url postgres://...` (or
//!   `KIRI_DATABASE_URL`) for multi-replica HA `kiri-fleetd` deployments behind a
//!   load balancer.
//!
//! Both backends persist the authoritative Fleet JSON snapshot alongside indexed
//! projection tables (`machines`, `clusters`, `tokens`, `users`, `audit_events`)
//! inside a single atomic transaction.

use crate::pg::{PgClient, PgConfig};
use kiri_node_proto::fleet::AuditEvent;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA_VERSION: &str = "2";
const PG_FLEET_LOCK_KEY: &str = "75474931";

const PG_INIT_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fleet_pki (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    ca_cert_pem TEXT NOT NULL,
    ca_key_pem TEXT NOT NULL,
    admin_token_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fleet_snapshot (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    rev BIGINT NOT NULL DEFAULT 0,
    updated_epoch_secs BIGINT NOT NULL,
    payload_json TEXT NOT NULL
);
ALTER TABLE fleet_snapshot ADD COLUMN IF NOT EXISTS rev BIGINT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS machines (
    id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    state TEXT NOT NULL,
    cluster TEXT,
    role TEXT,
    mesh_ip TEXT NOT NULL,
    last_seen_epoch_secs BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS clusters (
    name TEXT PRIMARY KEY,
    desired_image TEXT NOT NULL,
    k3s_enabled BOOLEAN NOT NULL,
    control_plane_count INTEGER NOT NULL,
    worker_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    id TEXT PRIMARY KEY,
    prefix TEXT NOT NULL,
    revoked BOOLEAN NOT NULL,
    expires_epoch_secs BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    revoked BOOLEAN NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    seq BIGSERIAL PRIMARY KEY,
    epoch_secs BIGINT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL
);
";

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

/// Shared Fleet Root CA + bootstrap admin token hash stored in PostgreSQL so
/// multiple stateless `kiri-fleetd` replicas share one cryptographic identity (`kiri.ca_fp`).
#[derive(Clone)]
pub struct SharedPkiRecord {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub admin_token_hash: String,
}

impl std::fmt::Debug for SharedPkiRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedPkiRecord")
            .field("ca_cert_pem_len", &self.ca_cert_pem.len())
            .field("ca_key_pem", &"<redacted>")
            .field("admin_token_hash", &self.admin_token_hash)
            .finish()
    }
}

/// Complete transactional write payload committed atomically to SQLite WAL or PostgreSQL.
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

enum DbBackend {
    Sqlite {
        path: PathBuf,
        conn: Mutex<Connection>,
    },
    Postgres {
        redacted_url: String,
        client: Mutex<PgClient>,
    },
}

/// Thread-safe persistence handle (embedded SQLite WAL by default, optional PostgreSQL)
/// owned by [`crate::state::FleetStore`].
pub struct FleetDb {
    backend: DbBackend,
}

impl std::fmt::Debug for FleetDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.backend {
            DbBackend::Sqlite { path, .. } => f
                .debug_struct("FleetDb")
                .field("backend", &"sqlite-wal")
                .field("path", path)
                .finish(),
            DbBackend::Postgres { redacted_url, .. } => f
                .debug_struct("FleetDb")
                .field("backend", &"postgres")
                .field("url", redacted_url)
                .finish(),
        }
    }
}

impl FleetDb {
    /// Opens the configured backend: embedded SQLite WAL at `default_sqlite_path` when
    /// `database_url` is `None`/empty (or `sqlite://...`), or PostgreSQL when
    /// `database_url` starts with `postgres://` / `postgresql://`.
    pub fn open_configured(
        default_sqlite_path: PathBuf,
        database_url: Option<&str>,
    ) -> Result<Self, String> {
        let Some(raw) = database_url.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self::open(default_sqlite_path);
        };
        if raw.starts_with("postgres://") || raw.starts_with("postgresql://") {
            return Self::open_postgres(raw);
        }
        if let Some(rest) = raw.strip_prefix("sqlite://") {
            let path = if rest.is_empty() {
                default_sqlite_path
            } else {
                PathBuf::from(rest)
            };
            return Self::open(path);
        }
        Err(format!(
            "unsupported --database-url scheme (expected postgres://, postgresql://, or sqlite://): '{raw}'"
        ))
    }

    /// Opens (or creates) `<path>` in SQLite WAL mode and initializes the Fleet schema.
    pub fn open(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let conn =
            Connection::open(&path).map_err(|e| format!("open sqlite {}: {e}", path.display()))?;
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
             CREATE TABLE IF NOT EXISTS fleet_pki (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 ca_cert_pem TEXT NOT NULL,
                 ca_key_pem TEXT NOT NULL,
                 admin_token_hash TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS fleet_snapshot (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 rev INTEGER NOT NULL DEFAULT 0,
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
        // Upgrade legacy v1 SQLite databases that predate the monotonic `rev` column.
        let _ = conn.execute(
            "ALTER TABLE fleet_snapshot ADD COLUMN rev INTEGER NOT NULL DEFAULT 0",
            [],
        );
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![SCHEMA_VERSION],
        )
        .map_err(|e| format!("write schema_version: {e}"))?;

        Ok(Self {
            backend: DbBackend::Sqlite {
                path,
                conn: Mutex::new(conn),
            },
        })
    }

    /// Connects to a PostgreSQL database and initializes the Fleet schema idempotently.
    pub fn open_postgres(url: &str) -> Result<Self, String> {
        let cfg = PgConfig::parse(url)?;
        let redacted_url = cfg.redacted_url();
        let mut client = PgClient::connect(cfg)?;
        client.execute_batch(PG_INIT_SCHEMA)?;
        client.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', $1)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            &[Some(SCHEMA_VERSION)],
        )?;
        Ok(Self {
            backend: DbBackend::Postgres {
                redacted_url,
                client: Mutex::new(client),
            },
        })
    }

    /// Returns `true` when backed by PostgreSQL rather than embedded SQLite WAL.
    pub fn is_postgres(&self) -> bool {
        matches!(self.backend, DbBackend::Postgres { .. })
    }

    /// Human-readable storage description with any credentials redacted.
    pub fn backend_label(&self) -> String {
        match &self.backend {
            DbBackend::Sqlite { path, .. } => format!("SQLite WAL ({})", path.display()),
            DbBackend::Postgres { redacted_url, .. } => format!("PostgreSQL ({redacted_url})"),
        }
    }

    /// Path to the SQLite `.db` file on disk, or `None` when using PostgreSQL.
    pub fn path(&self) -> Option<&Path> {
        match &self.backend {
            DbBackend::Sqlite { path, .. } => Some(path),
            DbBackend::Postgres { .. } => None,
        }
    }

    /// Reports the active SQLite `journal_mode` (expected `"wal"`), or `"postgres"` on PostgreSQL.
    pub fn journal_mode(&self) -> Result<String, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                conn.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
                    .map_err(|e| format!("query journal_mode: {e}"))
            }
            DbBackend::Postgres { .. } => Ok("postgres".to_string()),
        }
    }

    /// Atomically loads the shared Fleet Root CA and admin token hash from the database,
    /// inserting `candidate` first if none exists yet (serialized via `pg_advisory_xact_lock`
    /// on PostgreSQL so racing replicas never diverge on `kiri.ca_fp`).
    pub fn load_or_init_shared_pki(
        &self,
        candidate: &SharedPkiRecord,
    ) -> Result<SharedPkiRecord, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let mut conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| format!("begin sqlite pki tx: {e}"))?;
                tx.execute(
                    "INSERT INTO fleet_pki (id, ca_cert_pem, ca_key_pem, admin_token_hash)
                     VALUES (1, ?1, ?2, ?3)
                     ON CONFLICT(id) DO NOTHING",
                    params![
                        candidate.ca_cert_pem,
                        candidate.ca_key_pem,
                        candidate.admin_token_hash
                    ],
                )
                .map_err(|e| format!("insert sqlite fleet_pki: {e}"))?;
                let rec = tx
                    .query_row(
                        "SELECT ca_cert_pem, ca_key_pem, admin_token_hash FROM fleet_pki WHERE id = 1",
                        [],
                        |r| {
                            Ok(SharedPkiRecord {
                                ca_cert_pem: r.get(0)?,
                                ca_key_pem: r.get(1)?,
                                admin_token_hash: r.get(2)?,
                            })
                        },
                    )
                    .map_err(|e| format!("read sqlite fleet_pki: {e}"))?;
                tx.commit().map_err(|e| format!("commit sqlite pki tx: {e}"))?;
                Ok(rec)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                client.transaction(|tx| {
                    tx.execute(
                        "SELECT pg_advisory_xact_lock($1::bigint)",
                        &[Some(PG_FLEET_LOCK_KEY)],
                    )?;
                    tx.execute(
                        "INSERT INTO fleet_pki (id, ca_cert_pem, ca_key_pem, admin_token_hash)
                         VALUES (1, $1, $2, $3)
                         ON CONFLICT (id) DO NOTHING",
                        &[
                            Some(candidate.ca_cert_pem.as_str()),
                            Some(candidate.ca_key_pem.as_str()),
                            Some(candidate.admin_token_hash.as_str()),
                        ],
                    )?;
                    let rows = tx.query(
                        "SELECT ca_cert_pem, ca_key_pem, admin_token_hash FROM fleet_pki WHERE id = 1",
                        &[],
                    )?;
                    let row = rows
                        .into_iter()
                        .next()
                        .ok_or_else(|| "postgres fleet_pki missing after upsert".to_string())?;
                    if row.len() < 3 {
                        return Err("malformed postgres fleet_pki row".to_string());
                    }
                    Ok(SharedPkiRecord {
                        ca_cert_pem: row[0].clone().unwrap_or_default(),
                        ca_key_pem: row[1].clone().unwrap_or_default(),
                        admin_token_hash: row[2].clone().unwrap_or_default(),
                    })
                })
            }
        }
    }

    /// Returns the monotonic snapshot revision stored in the database (`0` if empty).
    pub fn current_rev(&self) -> Result<u64, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let rev = conn
                    .query_row("SELECT rev FROM fleet_snapshot WHERE id = 1", [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .optional()
                    .map_err(|e| format!("query sqlite rev: {e}"))?;
                Ok(rev.unwrap_or(0).max(0) as u64)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let rows = client.query(
                    "SELECT rev::text FROM fleet_snapshot WHERE id = 1",
                    &[],
                )?;
                Ok(rows
                    .into_iter()
                    .next()
                    .and_then(|r| r.into_iter().next())
                    .flatten()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0)
                    .max(0) as u64)
            }
        }
    }

    /// Loads the latest persisted `(rev, payload_json)`, or `Ok(None)` for a freshly created database.
    pub fn load_snapshot_with_rev(&self) -> Result<Option<(u64, String)>, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                conn.query_row(
                    "SELECT rev, payload_json FROM fleet_snapshot WHERE id = 1",
                    [],
                    |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, String>(1)?)),
                )
                .optional()
                .map_err(|e| format!("load sqlite snapshot: {e}"))
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let rows = client.query(
                    "SELECT rev::text, payload_json FROM fleet_snapshot WHERE id = 1",
                    &[],
                )?;
                let Some(row) = rows.into_iter().next() else {
                    return Ok(None);
                };
                if row.len() < 2 {
                    return Err("malformed postgres fleet_snapshot row".to_string());
                }
                let rev = row[0]
                    .as_deref()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0)
                    .max(0) as u64;
                let Some(json) = row[1].clone() else {
                    return Ok(None);
                };
                Ok(Some((rev, json)))
            }
        }
    }

    /// Loads the latest persisted JSON snapshot, or `Ok(None)` for a freshly created database.
    pub fn load_snapshot_json(&self) -> Result<Option<String>, String> {
        Ok(self.load_snapshot_with_rev()?.map(|(_, json)| json))
    }

    /// Atomically commits the full Fleet state snapshot and refreshes indexed projection tables
    /// in a single transaction, returning the new monotonic snapshot revision.
    pub fn save_state(&self, batch: &StateWriteBatch<'_>) -> Result<u64, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => save_state_sqlite(conn, now, batch),
            DbBackend::Postgres { client, .. } => save_state_postgres(client, now, batch),
        }
    }

    /// Appends one audit event directly to the durable `audit_events` table.
    pub fn append_audit(&self, ev: &AuditEvent) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                conn.execute(
                    "INSERT INTO audit_events (epoch_secs, actor, action, target, detail)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![ev.epoch_secs as i64, ev.actor, ev.action, ev.target, ev.detail],
                )
                .map_err(|e| format!("insert audit_event: {e}"))?;
                Ok(())
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let epoch = (ev.epoch_secs as i64).to_string();
                client.execute(
                    "INSERT INTO audit_events (epoch_secs, actor, action, target, detail)
                     VALUES ($1::bigint, $2, $3, $4, $5)",
                    &[
                        Some(epoch.as_str()),
                        Some(ev.actor.as_str()),
                        Some(ev.action.as_str()),
                        Some(ev.target.as_str()),
                        Some(ev.detail.as_str()),
                    ],
                )
            }
        }
    }

    /// Queries the latest `limit` audit events in chronological order.
    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditEvent>, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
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
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let lim = (limit.max(1) as i64).to_string();
                let rows = client.query(
                    "SELECT epoch_secs::text, actor, action, target, detail
                     FROM (SELECT seq, epoch_secs, actor, action, target, detail
                           FROM audit_events ORDER BY seq DESC LIMIT $1::bigint) AS sub
                     ORDER BY seq ASC",
                    &[Some(lim.as_str())],
                )?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    if r.len() < 5 {
                        return Err("malformed postgres audit_events row".to_string());
                    }
                    let epoch_secs = r[0]
                        .as_deref()
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0)
                        .max(0) as u64;
                    out.push(AuditEvent {
                        epoch_secs,
                        actor: r[1].clone().unwrap_or_default(),
                        action: r[2].clone().unwrap_or_default(),
                        target: r[3].clone().unwrap_or_default(),
                        detail: r[4].clone().unwrap_or_default(),
                    });
                }
                Ok(out)
            }
        }
    }
}

fn save_state_sqlite(
    conn_mutex: &Mutex<Connection>,
    now: i64,
    batch: &StateWriteBatch<'_>,
) -> Result<u64, String> {
    let mut conn = conn_mutex.lock().unwrap_or_else(PoisonError::into_inner);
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

    let new_rev: i64 = tx
        .query_row(
            "INSERT INTO fleet_snapshot (id, rev, updated_epoch_secs, payload_json)
             VALUES (1, 1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
               rev = fleet_snapshot.rev + 1,
               updated_epoch_secs = excluded.updated_epoch_secs,
               payload_json = excluded.payload_json
             RETURNING rev",
            params![now, batch.snapshot_json],
            |r| r.get(0),
        )
        .map_err(|e| format!("upsert fleet_snapshot: {e}"))?;

    tx.execute("DELETE FROM machines", [])
        .map_err(|e| format!("clear machines: {e}"))?;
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

    tx.execute("DELETE FROM clusters", [])
        .map_err(|e| format!("clear clusters: {e}"))?;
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

    tx.execute("DELETE FROM tokens", [])
        .map_err(|e| format!("clear tokens: {e}"))?;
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

    tx.execute("DELETE FROM users", [])
        .map_err(|e| format!("clear users: {e}"))?;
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
    Ok(new_rev.max(0) as u64)
}

fn save_state_postgres(
    client_mutex: &Mutex<PgClient>,
    now: i64,
    batch: &StateWriteBatch<'_>,
) -> Result<u64, String> {
    let mut client = client_mutex.lock().unwrap_or_else(PoisonError::into_inner);
    let now_s = now.to_string();
    let next_host_s = batch.next_mesh_host.to_string();
    client.transaction(|tx| {
        tx.execute(
            "SELECT pg_advisory_xact_lock($1::bigint)",
            &[Some(PG_FLEET_LOCK_KEY)],
        )?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('fleet_name', $1)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            &[Some(batch.fleet_name)],
        )?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('next_mesh_host', $1)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            &[Some(next_host_s.as_str())],
        )?;
        let rev_rows = tx.query(
            "INSERT INTO fleet_snapshot (id, rev, updated_epoch_secs, payload_json)
             VALUES (1, 1, $1::bigint, $2)
             ON CONFLICT (id) DO UPDATE SET
               rev = fleet_snapshot.rev + 1,
               updated_epoch_secs = EXCLUDED.updated_epoch_secs,
               payload_json = EXCLUDED.payload_json
             RETURNING rev::text",
            &[Some(now_s.as_str()), Some(batch.snapshot_json)],
        )?;
        let new_rev = rev_rows
            .into_iter()
            .next()
            .and_then(|r| r.into_iter().next())
            .flatten()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(1)
            .max(0) as u64;

        tx.execute("DELETE FROM machines", &[])?;
        for m in batch.machines {
            let seen = (m.last_seen_epoch_secs as i64).to_string();
            tx.execute(
                "INSERT INTO machines (id, hostname, state, cluster, role, mesh_ip, last_seen_epoch_secs)
                 VALUES ($1, $2, $3, $4, $5, $6, $7::bigint)",
                &[
                    Some(m.id.as_str()),
                    Some(m.hostname.as_str()),
                    Some(m.state.as_str()),
                    m.cluster.as_deref(),
                    m.role.as_deref(),
                    Some(m.mesh_ip.as_str()),
                    Some(seen.as_str()),
                ],
            )?;
        }

        tx.execute("DELETE FROM clusters", &[])?;
        for c in batch.clusters {
            let k3s_s = if c.k3s_enabled { "true" } else { "false" };
            let cp_s = (c.control_plane_count as i64).to_string();
            let wk_s = (c.worker_count as i64).to_string();
            tx.execute(
                "INSERT INTO clusters (name, desired_image, k3s_enabled, control_plane_count, worker_count)
                 VALUES ($1, $2, $3::boolean, $4::integer, $5::integer)",
                &[
                    Some(c.name.as_str()),
                    Some(c.desired_image.as_str()),
                    Some(k3s_s),
                    Some(cp_s.as_str()),
                    Some(wk_s.as_str()),
                ],
            )?;
        }

        tx.execute("DELETE FROM tokens", &[])?;
        for t in batch.tokens {
            let rev_s = if t.revoked { "true" } else { "false" };
            let exp_s = (t.expires_epoch_secs as i64).to_string();
            tx.execute(
                "INSERT INTO tokens (id, prefix, revoked, expires_epoch_secs)
                 VALUES ($1, $2, $3::boolean, $4::bigint)",
                &[
                    Some(t.id.as_str()),
                    Some(t.prefix.as_str()),
                    Some(rev_s),
                    Some(exp_s.as_str()),
                ],
            )?;
        }

        tx.execute("DELETE FROM users", &[])?;
        for u in batch.users {
            let rev_s = if u.revoked { "true" } else { "false" };
            tx.execute(
                "INSERT INTO users (id, name, role, revoked)
                 VALUES ($1, $2, $3, $4::boolean)",
                &[
                    Some(u.id.as_str()),
                    Some(u.name.as_str()),
                    Some(u.role.as_str()),
                    Some(rev_s),
                ],
            )?;
        }

        Ok(new_rev)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn sqlite_wal_persists_snapshot_projections_and_audit() {
        let dir = std::env::temp_dir().join(format!("kiri-fleet-db-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = FleetDb::open_configured(dir.join("fleet-state.db"), None).expect("open wal db");
        assert!(!db.is_postgres());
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

    #[test]
    fn open_configured_rejects_unknown_scheme() {
        let err = FleetDb::open_configured(PathBuf::from("fleet.db"), Some("mysql://localhost/db"))
            .unwrap_err();
        assert!(err.contains("unsupported --database-url scheme"));
    }

    fn pg_write(sock: &mut TcpStream, tag: u8, body: &[u8]) {
        let len = (body.len() + 4) as u32;
        sock.write_all(&[tag]).unwrap();
        sock.write_all(&len.to_be_bytes()).unwrap();
        sock.write_all(body).unwrap();
    }

    fn pg_write_row(sock: &mut TcpStream, cols: &[Option<&str>]) {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(cols.len() as u16).to_be_bytes());
        for c in cols {
            match c {
                Some(s) => {
                    buf.extend_from_slice(&(s.len() as i32).to_be_bytes());
                    buf.extend_from_slice(s.as_bytes());
                }
                None => buf.extend_from_slice(&(-1i32).to_be_bytes()),
            }
        }
        pg_write(sock, b'D', &buf);
    }

    #[test]
    fn postgres_backend_roundtrips_snapshot_and_audit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).unwrap();
            let n = u32::from_be_bytes(len_buf) as usize;
            let mut startup = vec![0u8; n - 4];
            sock.read_exact(&mut startup).unwrap();
            pg_write(&mut sock, b'R', &0u32.to_be_bytes());
            pg_write(&mut sock, b'Z', b"I");

            let mut snapshot: Option<(u64, String)> = None;
            let mut audits: Vec<(String, String, String, String, String)> = Vec::new();
            let mut last_sql = String::new();
            let mut last_params: Vec<Option<String>> = Vec::new();

            loop {
                let mut hdr = [0u8; 5];
                if sock.read_exact(&mut hdr).is_err() {
                    break;
                }
                let tag = hdr[0];
                let blen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
                let mut body = vec![0u8; blen];
                if blen > 0 {
                    sock.read_exact(&mut body).unwrap();
                }
                match tag {
                    b'Q' => {
                        pg_write(&mut sock, b'C', b"OK\0");
                        pg_write(&mut sock, b'Z', b"I");
                    }
                    b'P' => {
                        let rest = &body[1..];
                        let nul = rest.iter().position(|&b| b == 0).unwrap();
                        last_sql = String::from_utf8(rest[..nul].to_vec()).unwrap();
                        pg_write(&mut sock, b'1', &[]);
                    }
                    b'B' => {
                        // portal\0 stmt\0 fmt_cnt(2) param_cnt(2) params...
                        let param_cnt = u16::from_be_bytes([body[4], body[5]]) as usize;
                        let mut pos = 6;
                        last_params.clear();
                        for _ in 0..param_cnt {
                            let pl = i32::from_be_bytes([
                                body[pos],
                                body[pos + 1],
                                body[pos + 2],
                                body[pos + 3],
                            ]);
                            pos += 4;
                            if pl < 0 {
                                last_params.push(None);
                            } else {
                                let l = pl as usize;
                                last_params.push(Some(
                                    String::from_utf8(body[pos..pos + l].to_vec()).unwrap(),
                                ));
                                pos += l;
                            }
                        }
                        pg_write(&mut sock, b'2', &[]);
                    }
                    b'E' => {
                        if last_sql.contains("INSERT INTO fleet_snapshot") {
                            let next_rev = snapshot.as_ref().map(|(r, _)| r + 1).unwrap_or(1);
                            if let Some(json) = last_params.get(1).cloned().flatten() {
                                snapshot = Some((next_rev, json));
                            }
                            let r_s = next_rev.to_string();
                            pg_write_row(&mut sock, &[Some(r_s.as_str())]);
                        } else if last_sql.contains("SELECT rev::text, payload_json FROM fleet_snapshot") {
                            if let Some((r, ref s)) = snapshot {
                                let r_s = r.to_string();
                                pg_write_row(&mut sock, &[Some(r_s.as_str()), Some(s.as_str())]);
                            }
                        } else if last_sql.contains("SELECT rev::text FROM fleet_snapshot") {
                            if let Some((r, _)) = snapshot {
                                let r_s = r.to_string();
                                pg_write_row(&mut sock, &[Some(r_s.as_str())]);
                            }
                        } else if last_sql.contains("INSERT INTO audit_events") {
                            audits.push((
                                last_params[0].clone().unwrap_or_default(),
                                last_params[1].clone().unwrap_or_default(),
                                last_params[2].clone().unwrap_or_default(),
                                last_params[3].clone().unwrap_or_default(),
                                last_params[4].clone().unwrap_or_default(),
                            ));
                        } else if last_sql.contains("FROM audit_events") {
                            for a in &audits {
                                pg_write_row(
                                    &mut sock,
                                    &[
                                        Some(a.0.as_str()),
                                        Some(a.1.as_str()),
                                        Some(a.2.as_str()),
                                        Some(a.3.as_str()),
                                        Some(a.4.as_str()),
                                    ],
                                );
                            }
                        }
                        pg_write(&mut sock, b'C', b"OK\0");
                    }
                    b'S' => {
                        pg_write(&mut sock, b'Z', b"I");
                    }
                    _ => {}
                }
            }
        });

        let url = format!("postgres://kiri:pw@127.0.0.1:{}/fleet?sslmode=disable", addr.port());
        let db = FleetDb::open_configured(PathBuf::from("unused.db"), Some(&url))
            .expect("open postgres backend");
        assert!(db.is_postgres());
        assert_eq!(db.journal_mode().unwrap(), "postgres");
        assert!(db.backend_label().contains("postgres://kiri:***@127.0.0.1"));
        assert!(!db.backend_label().contains(":pw@"));
        assert!(db.load_snapshot_json().unwrap().is_none());

        db.save_state(&StateWriteBatch {
            fleet_name: "HA Fleet",
            next_mesh_host: 5,
            snapshot_json: r#"{"fleet_name":"HA Fleet"}"#,
            machines: &[],
            clusters: &[],
            tokens: &[],
            users: &[],
        })
        .expect("save state to postgres");
        assert_eq!(
            db.load_snapshot_json().unwrap().as_deref(),
            Some(r#"{"fleet_name":"HA Fleet"}"#)
        );

        db.append_audit(&AuditEvent {
            epoch_secs: 42,
            actor: "admin".into(),
            action: "PG_TEST".into(),
            target: "ha".into(),
            detail: "ok".into(),
        })
        .expect("append audit to postgres");
        let events = db.recent_audit(10).expect("recent audit");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, "PG_TEST");
        assert_eq!(events[0].epoch_secs, 42);

        drop(db);
        srv.join().unwrap();
    }
}
