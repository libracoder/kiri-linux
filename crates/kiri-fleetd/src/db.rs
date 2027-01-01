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
use kiri_node_proto::observe::{
    AlertSeverity, FlowDirection, FlowVerdict, GpuTelemetrySample, HostMetricSample,
    MachineGpuTelemetry, MachineMetricPoint, MachineNetworkFlow, NetworkFlow, ObserveSnapshot,
    RuntimeSecurityAlert, SecurityAction,
};
use rusqlite::{
    Connection, OptionalExtension, TransactionBehavior, params, params_from_iter,
    types::Value as SqlValue,
};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA_VERSION: &str = "3";
/// Error marker returned by [`FleetDb::save_hive_cas`] when another PostgreSQL replica
/// committed a newer `hive_snapshot.rev` before this transaction acquired the lock.
pub(crate) const PG_CAS_CONFLICT: &str = "pg_cas_conflict";

const PG_FLEET_LOCK_KEY: &str = "75474931";
const PG_HIVE_LOCK_KEY: &str = "75474932";
const MAX_FLOWS_PER_SYNC: usize = 256;
const MAX_OBSERVE_METRICS_ROWS: usize = 20_000;
const MAX_OBSERVE_FLOWS_ROWS: usize = 50_000;
const MAX_OBSERVE_GPU_ROWS: usize = 20_000;
const MAX_OBSERVE_ALERT_ROWS: usize = 10_000;

#[derive(Debug, Clone, Copy)]
struct ObserveRetention {
    metrics: usize,
    flows: usize,
    gpus: usize,
    alerts: usize,
}

impl ObserveRetention {
    const DEFAULT: Self = Self {
        metrics: MAX_OBSERVE_METRICS_ROWS,
        flows: MAX_OBSERVE_FLOWS_ROWS,
        gpus: MAX_OBSERVE_GPU_ROWS,
        alerts: MAX_OBSERVE_ALERT_ROWS,
    };
}

/// Latest per-machine observability status extracted from `observe_metrics`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatestMachineObserve {
    pub machine_id: String,
    pub hostname: String,
    pub epoch_secs: u64,
    pub ebpf_active: bool,
    pub security_mode: String,
    pub active_flows: usize,
    pub dropped_packets: u64,
    pub sec_enforced_blocks: u64,
}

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
CREATE TABLE IF NOT EXISTS hive_snapshot (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    rev BIGINT NOT NULL DEFAULT 0,
    updated_epoch_secs BIGINT NOT NULL,
    payload_json TEXT NOT NULL
);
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
CREATE TABLE IF NOT EXISTS observe_metrics (
    seq BIGSERIAL PRIMARY KEY,
    epoch_secs BIGINT NOT NULL,
    machine_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    ebpf_active BOOLEAN NOT NULL,
    security_mode TEXT NOT NULL,
    load_1m DOUBLE PRECISION NOT NULL,
    load_5m DOUBLE PRECISION NOT NULL,
    load_15m DOUBLE PRECISION NOT NULL,
    mem_total_kib BIGINT NOT NULL,
    mem_used_kib BIGINT NOT NULL,
    mem_available_kib BIGINT NOT NULL,
    rx_bytes BIGINT NOT NULL,
    tx_bytes BIGINT NOT NULL,
    active_flows BIGINT NOT NULL,
    dropped_packets BIGINT NOT NULL,
    running_containers BIGINT NOT NULL,
    uptime_secs BIGINT NOT NULL,
    sec_enforced_blocks BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_observe_metrics_machine_epoch ON observe_metrics (machine_id, epoch_secs);
CREATE INDEX IF NOT EXISTS idx_observe_metrics_epoch ON observe_metrics (epoch_secs);
CREATE TABLE IF NOT EXISTS observe_flows (
    seq BIGSERIAL PRIMARY KEY,
    epoch_secs BIGINT NOT NULL,
    machine_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    proto TEXT NOT NULL,
    direction TEXT NOT NULL,
    packets BIGINT NOT NULL,
    bytes BIGINT NOT NULL,
    dropped_packets BIGINT NOT NULL,
    pid INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    container_id TEXT,
    verdict TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_observe_flows_machine_epoch ON observe_flows (machine_id, epoch_secs);
CREATE INDEX IF NOT EXISTS idx_observe_flows_epoch ON observe_flows (epoch_secs);
CREATE TABLE IF NOT EXISTS observe_gpu_metrics (
    seq BIGSERIAL PRIMARY KEY,
    epoch_secs BIGINT NOT NULL,
    machine_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    bdf TEXT NOT NULL,
    vendor TEXT NOT NULL,
    model TEXT NOT NULL,
    driver TEXT NOT NULL,
    temp_celsius DOUBLE PRECISION,
    power_watts DOUBLE PRECISION,
    power_limit_watts DOUBLE PRECISION,
    vram_used_mib BIGINT,
    vram_total_mib BIGINT,
    utilization_pct INTEGER,
    fan_pct INTEGER
);
CREATE INDEX IF NOT EXISTS idx_observe_gpu_machine_bdf_epoch ON observe_gpu_metrics (machine_id, bdf, epoch_secs);
CREATE TABLE IF NOT EXISTS observe_security_alerts (
    id TEXT PRIMARY KEY,
    epoch_secs BIGINT NOT NULL,
    machine_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    action TEXT NOT NULL,
    syscall TEXT NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    comm TEXT NOT NULL,
    exe TEXT NOT NULL,
    cmdline TEXT NOT NULL,
    container_id TEXT,
    target_path TEXT,
    detail TEXT NOT NULL,
    acknowledged BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_observe_alerts_epoch ON observe_security_alerts (epoch_secs);
CREATE INDEX IF NOT EXISTS idx_observe_alerts_sev_ack ON observe_security_alerts (severity, acknowledged);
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
             PRAGMA synchronous = FULL;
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
             CREATE TABLE IF NOT EXISTS hive_snapshot (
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
             );
             CREATE TABLE IF NOT EXISTS observe_metrics (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 epoch_secs INTEGER NOT NULL,
                 machine_id TEXT NOT NULL,
                 hostname TEXT NOT NULL,
                 ebpf_active INTEGER NOT NULL,
                 security_mode TEXT NOT NULL,
                 load_1m REAL NOT NULL,
                 load_5m REAL NOT NULL,
                 load_15m REAL NOT NULL,
                 mem_total_kib INTEGER NOT NULL,
                 mem_used_kib INTEGER NOT NULL,
                 mem_available_kib INTEGER NOT NULL,
                 rx_bytes INTEGER NOT NULL,
                 tx_bytes INTEGER NOT NULL,
                 active_flows INTEGER NOT NULL,
                 dropped_packets INTEGER NOT NULL,
                 running_containers INTEGER NOT NULL,
                 uptime_secs INTEGER NOT NULL,
                 sec_enforced_blocks INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_observe_metrics_machine_epoch ON observe_metrics (machine_id, epoch_secs);
             CREATE INDEX IF NOT EXISTS idx_observe_metrics_epoch ON observe_metrics (epoch_secs);
             CREATE TABLE IF NOT EXISTS observe_flows (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 epoch_secs INTEGER NOT NULL,
                 machine_id TEXT NOT NULL,
                 hostname TEXT NOT NULL,
                 src_ip TEXT NOT NULL,
                 src_port INTEGER NOT NULL,
                 dst_ip TEXT NOT NULL,
                 dst_port INTEGER NOT NULL,
                 proto TEXT NOT NULL,
                 direction TEXT NOT NULL,
                 packets INTEGER NOT NULL,
                 bytes INTEGER NOT NULL,
                 dropped_packets INTEGER NOT NULL,
                 pid INTEGER NOT NULL,
                 process_name TEXT NOT NULL,
                 container_id TEXT,
                 verdict TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_observe_flows_machine_epoch ON observe_flows (machine_id, epoch_secs);
             CREATE INDEX IF NOT EXISTS idx_observe_flows_epoch ON observe_flows (epoch_secs);
             CREATE TABLE IF NOT EXISTS observe_gpu_metrics (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 epoch_secs INTEGER NOT NULL,
                 machine_id TEXT NOT NULL,
                 hostname TEXT NOT NULL,
                 bdf TEXT NOT NULL,
                 vendor TEXT NOT NULL,
                 model TEXT NOT NULL,
                 driver TEXT NOT NULL,
                 temp_celsius REAL,
                 power_watts REAL,
                 power_limit_watts REAL,
                 vram_used_mib INTEGER,
                 vram_total_mib INTEGER,
                 utilization_pct INTEGER,
                 fan_pct INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_observe_gpu_machine_bdf_epoch ON observe_gpu_metrics (machine_id, bdf, epoch_secs);
             CREATE TABLE IF NOT EXISTS observe_security_alerts (
                 id TEXT PRIMARY KEY,
                 epoch_secs INTEGER NOT NULL,
                 machine_id TEXT NOT NULL,
                 hostname TEXT NOT NULL,
                 rule_id TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 action TEXT NOT NULL,
                 syscall TEXT NOT NULL,
                 pid INTEGER NOT NULL,
                 ppid INTEGER NOT NULL,
                 uid INTEGER NOT NULL,
                 comm TEXT NOT NULL,
                 exe TEXT NOT NULL,
                 cmdline TEXT NOT NULL,
                 container_id TEXT,
                 target_path TEXT,
                 detail TEXT NOT NULL,
                 acknowledged INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_observe_alerts_epoch ON observe_security_alerts (epoch_secs);
             CREATE INDEX IF NOT EXISTS idx_observe_alerts_sev_ack ON observe_security_alerts (severity, acknowledged);
             CREATE TABLE IF NOT EXISTS machine_telemetry (
                 machine_id TEXT PRIMARY KEY,
                 cpu_pct REAL NOT NULL DEFAULT 0.0,
                 mem_used_mb INTEGER NOT NULL DEFAULT 0,
                 mem_total_mb INTEGER NOT NULL DEFAULT 0,
                 disk_used_gb REAL NOT NULL DEFAULT 0.0,
                 disk_total_gb REAL NOT NULL DEFAULT 0.0,
                 slot_active TEXT NOT NULL DEFAULT 'A',
                 slot_staged TEXT,
                 rootfs_sha256 TEXT NOT NULL DEFAULT '',
                 kernel_version TEXT NOT NULL DEFAULT '',
                 tpm_status TEXT NOT NULL DEFAULT 'unknown',
                 nics_json TEXT NOT NULL DEFAULT '[]',
                 drives_json TEXT NOT NULL DEFAULT '[]',
                 cordoned INTEGER NOT NULL DEFAULT 0,
                 updated_at INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS machine_health_daily (
                 machine_id TEXT NOT NULL,
                 day_utc TEXT NOT NULL,
                 samples INTEGER NOT NULL,
                 cpu_avg_pct REAL NOT NULL,
                 mem_avg_pct REAL,
                 disk_avg_pct REAL,
                 ok_samples INTEGER NOT NULL,
                 warn_samples INTEGER NOT NULL,
                 crit_samples INTEGER NOT NULL,
                 mem_samples INTEGER NOT NULL DEFAULT 0,
                 disk_samples INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (machine_id, day_utc)
             );
             CREATE INDEX IF NOT EXISTS idx_machine_health_day ON machine_health_daily(day_utc);
             CREATE TABLE IF NOT EXISTS hypervisor_vms (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 machine_id TEXT NOT NULL DEFAULT '',
                 guest_os TEXT NOT NULL DEFAULT 'kiri-linux',
                 vcpus INTEGER NOT NULL,
                 memory_mb INTEGER NOT NULL,
                 disk_gb INTEGER NOT NULL,
                 ip_address TEXT NOT NULL DEFAULT '',
                 status TEXT NOT NULL DEFAULT 'queued',
                 status_detail TEXT NOT NULL DEFAULT '',
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vm_snapshots (
                 id TEXT PRIMARY KEY,
                 vm_id TEXT NOT NULL,
                 name TEXT NOT NULL,
                 size_mb INTEGER,
                 status TEXT NOT NULL DEFAULT 'queued',
                 created_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_vm_snapshots_vm ON vm_snapshots (vm_id, created_at);
             CREATE TABLE IF NOT EXISTS vm_backups (
                 id TEXT PRIMARY KEY,
                 vm_id TEXT NOT NULL,
                 machine_id TEXT NOT NULL,
                 name TEXT NOT NULL,
                 status TEXT NOT NULL DEFAULT 'queued',
                 size_mb INTEGER,
                 sha256 TEXT,
                 created_at INTEGER NOT NULL,
                 detail TEXT NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS idx_vm_backups_vm ON vm_backups (vm_id, created_at);
             CREATE TABLE IF NOT EXISTS vm_console_tickets (
                 ticket TEXT PRIMARY KEY,
                 vm_id TEXT NOT NULL,
                 actor TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 used INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS machine_logs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 machine_id TEXT NOT NULL,
                 unit TEXT NOT NULL,
                 level TEXT NOT NULL,
                 message TEXT NOT NULL,
                 ts INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_machine_logs_machine_unit_ts ON machine_logs (machine_id, unit, ts);
             CREATE TABLE IF NOT EXISTS machine_config_revisions (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 machine_id TEXT NOT NULL,
                 revision INTEGER NOT NULL,
                 config_yaml TEXT NOT NULL,
                 fleet_rev INTEGER NOT NULL DEFAULT 0,
                 actor TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE UNIQUE INDEX IF NOT EXISTS idx_machine_cfg_rev ON machine_config_revisions (machine_id, revision);",
        )
        .map_err(|e| format!("init sqlite schema {}: {e}", path.display()))?;
        // Upgrade legacy v1 SQLite databases that predate the monotonic `rev` column.
        let _ = conn.execute(
            "ALTER TABLE fleet_snapshot ADD COLUMN rev INTEGER NOT NULL DEFAULT 0",
            [],
        );
        // Apply to both new installs and databases with existing rows.
        for (table, column, kind) in [
            ("machine_telemetry", "cpu_temp_c", "REAL"),
            ("machine_telemetry", "power_watts", "REAL"),
            (
                "machine_telemetry",
                "rtt_probes_json",
                "TEXT NOT NULL DEFAULT '[]'",
            ),
            ("machine_telemetry", "disk_used_pct", "REAL"),
            ("hypervisor_vms", "image_url", "TEXT"),
            ("hypervisor_vms", "iso_url", "TEXT"),
            ("hypervisor_vms", "ssh_public_key", "TEXT"),
            ("hypervisor_vms", "cloud_init_user_data", "TEXT"),
            ("hypervisor_vms", "network_bridge", "TEXT"),
            ("hypervisor_vms", "uefi", "INTEGER"),
            ("hypervisor_vms", "gpu_pci_bdf", "TEXT"),
            (
                "hypervisor_vms",
                "is_template",
                "INTEGER NOT NULL DEFAULT 0",
            ),
            ("hypervisor_vms", "template_id", "TEXT"),
        ] {
            if !conn
                .column_exists(None, table, column)
                .map_err(|e| format!("inspect {table}: {e}"))?
            {
                conn.execute(
                    &format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"),
                    [],
                )
                .map_err(|e| format!("add {table}.{column}: {e}"))?;
            }
        }
        // Columns added after the console tables were first created.
        for add in [
            "ALTER TABLE hypervisor_vms ADD COLUMN status_detail TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE vm_snapshots ADD COLUMN status TEXT NOT NULL DEFAULT 'queued'",
            "ALTER TABLE machine_config_revisions ADD COLUMN fleet_rev INTEGER NOT NULL DEFAULT 0",
        ] {
            let _ = conn.execute(add, []);
        }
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

    /// Reads a key from the `meta` table (works identically on SQLite WAL and PostgreSQL HA).
    pub fn get_meta(&self, key: &str) -> Result<Option<String>, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                conn.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |row| {
                    row.get(0)
                })
                .optional()
                .map_err(|e| format!("read meta '{key}': {e}"))
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let rows = client.query(
                    "SELECT value FROM meta WHERE key = $1",
                    &[Some(key)],
                )?;
                Ok(rows.into_iter().next().and_then(|r| r.into_iter().next()).flatten())
            }
        }
    }

    /// Writes a key/value entry into the `meta` table (durable on both SQLite WAL and PostgreSQL HA).
    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![key, value],
                )
                .map_err(|e| format!("write meta '{key}': {e}"))?;
                Ok(())
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                client.execute(
                    "INSERT INTO meta (key, value) VALUES ($1, $2)
                     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                    &[Some(key), Some(value)],
                )?;
                Ok(())
            }
        }
    }

    /// Atomically reads, transforms, and writes a key in the `meta` table inside a serialized
    /// SQLite `IMMEDIATE` transaction or PostgreSQL advisory-locked transaction.
    pub fn update_meta<F, R>(&self, key: &str, f: F) -> Result<R, String>
    where
        F: FnOnce(Option<String>) -> Result<(Option<String>, R), String>,
    {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let mut conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let tx = conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(|e| format!("begin meta tx '{key}': {e}"))?;
                let existing: Option<String> = tx
                    .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |row| {
                        row.get(0)
                    })
                    .optional()
                    .map_err(|e| format!("read meta '{key}': {e}"))?;
                let (next_val, out) = f(existing)?;
                if let Some(val) = next_val {
                    tx.execute(
                        "INSERT INTO meta (key, value) VALUES (?1, ?2)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        params![key, val],
                    )
                    .map_err(|e| format!("write meta '{key}': {e}"))?;
                }
                tx.commit()
                    .map_err(|e| format!("commit meta tx '{key}': {e}"))?;
                Ok(out)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let mut f_opt = Some(f);
                client.transaction(|tx| {
                    tx.execute(
                        "SELECT pg_advisory_xact_lock($1::bigint)",
                        &[Some(PG_FLEET_LOCK_KEY)],
                    )?;
                    let rows = tx.query(
                        "SELECT value FROM meta WHERE key = $1",
                        &[Some(key)],
                    )?;
                    let existing = rows
                        .into_iter()
                        .next()
                        .and_then(|r| r.into_iter().next())
                        .flatten();
                    let func = f_opt.take().ok_or_else(|| "meta closure consumed".to_string())?;
                    let (next_val, out) = func(existing)?;
                    if let Some(val) = next_val {
                        tx.execute(
                            "INSERT INTO meta (key, value) VALUES ($1, $2)
                             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                            &[Some(key), Some(val.as_str())],
                        )?;
                    }
                    Ok(out)
                })
            }
        }
    }

    /// Runs a closure with exclusive access to the underlying SQLite connection.
    pub(crate) fn with_sqlite<F, T>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut Connection) -> Result<T, String>,
    {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let mut guard = conn.lock().unwrap_or_else(PoisonError::into_inner);
                f(&mut guard)
            }
            DbBackend::Postgres { .. } => {
                Err("operation requires embedded SQLite backend".to_string())
            }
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
                tx.commit()
                    .map_err(|e| format!("commit sqlite pki tx: {e}"))?;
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
                let rows =
                    client.query("SELECT rev::text FROM fleet_snapshot WHERE id = 1", &[])?;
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
        self.save_state_with(batch, |_| Ok(()))
    }

    /// Run related writes in the snapshot transaction. On PostgreSQL the callback receives
    /// no SQLite connection and can reject unsupported operations before any state is saved.
    pub(crate) fn save_state_with(
        &self,
        batch: &StateWriteBatch<'_>,
        related: impl FnOnce(Option<&Connection>) -> Result<(), String>,
    ) -> Result<u64, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => save_state_sqlite(conn, now, batch, related),
            DbBackend::Postgres { client, .. } => {
                related(None)?;
                save_state_postgres(client, now, batch)
            }
        }
    }

    /// Loads the persisted Kiri Hive snapshot and monotonic revision (`hive_snapshot`),
    /// completely isolated from `fleet_snapshot` so Fleet and Hive writes never overwrite each other.
    pub(crate) fn load_hive_with_rev(&self) -> Result<Option<(u64, String)>, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                conn.query_row(
                    "SELECT rev, payload_json FROM hive_snapshot WHERE id = 1",
                    [],
                    |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, String>(1)?)),
                )
                .optional()
                .map_err(|e| format!("load sqlite hive_snapshot: {e}"))
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let rows = client.query(
                    "SELECT rev::text, payload_json FROM hive_snapshot WHERE id = 1",
                    &[],
                )?;
                let Some(row) = rows.into_iter().next() else {
                    return Ok(None);
                };
                if row.len() < 2 {
                    return Err("malformed postgres hive_snapshot row".to_owned());
                }
                let rev = row[0]
                    .as_deref()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0)
                    .max(0) as u64;
                let json = row[1].clone().unwrap_or_default();
                Ok(Some((rev, json)))
            }
        }
    }

    /// Returns the latest committed `hive_snapshot.rev` (`0` if never written).
    pub(crate) fn current_hive_rev(&self) -> Result<u64, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let rev: Option<i64> = conn
                    .query_row("SELECT rev FROM hive_snapshot WHERE id = 1", [], |r| {
                        r.get(0)
                    })
                    .optional()
                    .map_err(|e| format!("read sqlite hive_snapshot rev: {e}"))?;
                Ok(rev.unwrap_or(0).max(0) as u64)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let rows =
                    client.query("SELECT rev::text FROM hive_snapshot WHERE id = 1", &[])?;
                let rev = rows
                    .into_iter()
                    .next()
                    .and_then(|r| r.into_iter().next())
                    .flatten()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0)
                    .max(0) as u64;
                Ok(rev)
            }
        }
    }

    /// Saves `hive_snapshot` atomically with compare-and-swap (`rev == expected_rev`) on both
    /// SQLite WAL and PostgreSQL HA (using `pg_advisory_xact_lock(PG_HIVE_LOCK_KEY)`). When an
    /// `AuditEvent` is supplied, the audit row commits in the exact same database transaction so
    /// an audit write failure rolls back the Hive state change cleanly.
    pub(crate) fn save_hive_cas(
        &self,
        expected_rev: u64,
        payload_json: &str,
        audit: Option<&AuditEvent>,
    ) -> Result<u64, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let mut conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| format!("begin sqlite hive tx: {e}"))?;
                let cur_rev: i64 = tx
                    .query_row(
                        "SELECT COALESCE((SELECT rev FROM hive_snapshot WHERE id = 1), 0)",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|e| format!("read sqlite hive rev: {e}"))?;
                if cur_rev.max(0) as u64 != expected_rev {
                    return Err(PG_CAS_CONFLICT.to_owned());
                }
                let next_rev = (expected_rev + 1) as i64;
                tx.execute(
                    "INSERT INTO hive_snapshot (id, rev, updated_epoch_secs, payload_json)
                     VALUES (1, ?1, ?2, ?3)
                     ON CONFLICT(id) DO UPDATE SET
                       rev = excluded.rev,
                       updated_epoch_secs = excluded.updated_epoch_secs,
                       payload_json = excluded.payload_json",
                    params![next_rev, now, payload_json],
                )
                .map_err(|e| format!("upsert sqlite hive_snapshot: {e}"))?;
                if let Some(ev) = audit {
                    Self::insert_audit_sqlite(&tx, ev)?;
                }
                tx.commit()
                    .map_err(|e| format!("commit sqlite hive tx: {e}"))?;
                Ok(next_rev as u64)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let now_s = now.to_string();
                let next_rev_s = (expected_rev + 1).to_string();
                client.transaction(|tx| {
                    tx.execute(
                        "SELECT pg_advisory_xact_lock($1::bigint)",
                        &[Some(PG_HIVE_LOCK_KEY)],
                    )?;
                    let cur_rows = tx.query(
                        "SELECT COALESCE((SELECT rev FROM hive_snapshot WHERE id = 1), 0)::text",
                        &[],
                    )?;
                    let cur_rev = cur_rows
                        .into_iter()
                        .next()
                        .and_then(|r| r.into_iter().next())
                        .flatten()
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0)
                        .max(0) as u64;
                    if cur_rev != expected_rev {
                        return Err(PG_CAS_CONFLICT.to_owned());
                    }
                    let rev_rows = tx.query(
                        "INSERT INTO hive_snapshot (id, rev, updated_epoch_secs, payload_json)
                         VALUES (1, $1::bigint, $2::bigint, $3)
                         ON CONFLICT (id) DO UPDATE SET
                           rev = EXCLUDED.rev,
                           updated_epoch_secs = EXCLUDED.updated_epoch_secs,
                           payload_json = EXCLUDED.payload_json
                         RETURNING rev::text",
                        &[
                            Some(next_rev_s.as_str()),
                            Some(now_s.as_str()),
                            Some(payload_json),
                        ],
                    )?;
                    if let Some(ev) = audit {
                        let epoch = (ev.epoch_secs as i64).to_string();
                        tx.execute(
                            "INSERT INTO audit_events (epoch_secs, actor, action, target, detail)
                             VALUES ($1::bigint, $2, $3, $4, $5)",
                            &[
                                Some(epoch.as_str()),
                                Some(ev.actor.as_str()),
                                Some(ev.action.as_str()),
                                Some(ev.target.as_str()),
                                Some(ev.detail.as_str()),
                            ],
                        )?;
                    }
                    let new_rev = rev_rows
                        .into_iter()
                        .next()
                        .and_then(|r| r.into_iter().next())
                        .flatten()
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or((expected_rev + 1) as i64)
                        .max(0) as u64;
                    Ok(new_rev)
                })
            }
        }
    }

    pub(crate) fn insert_audit_sqlite(conn: &Connection, ev: &AuditEvent) -> Result<(), String> {
        conn.execute(
            "INSERT INTO audit_events (epoch_secs, actor, action, target, detail)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                ev.epoch_secs as i64,
                ev.actor,
                ev.action,
                ev.target,
                ev.detail
            ],
        )
        .map_err(|e| format!("insert audit_event: {e}"))?;
        Ok(())
    }

    /// Appends one audit event directly to the durable `audit_events` table.
    pub fn append_audit(&self, ev: &AuditEvent) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                Self::insert_audit_sqlite(&conn, ev)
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

    /// Queries the latest `limit` audit events ordered newest-first for unified audit search.
    pub fn list_all_audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>, String> {
        let lim = limit.clamp(1, 50_000) as i64;
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let mut stmt = conn
                    .prepare(
                        "SELECT epoch_secs, actor, action, target, detail
                         FROM audit_events
                         ORDER BY seq DESC
                         LIMIT ?1",
                    )
                    .map_err(|e| format!("prepare list_all_audit_events: {e}"))?;
                let rows = stmt
                    .query_map(params![lim], |r| {
                        Ok(AuditEvent {
                            epoch_secs: r.get::<_, i64>(0).unwrap_or(0).max(0) as u64,
                            actor: r.get(1)?,
                            action: r.get(2)?,
                            target: r.get(3)?,
                            detail: r.get(4)?,
                        })
                    })
                    .map_err(|e| format!("query list_all_audit_events: {e}"))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(|e| format!("decode audit row: {e}"))?);
                }
                Ok(out)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let lim_s = lim.to_string();
                let rows = client.query(
                    "SELECT epoch_secs::text, actor, action, target, detail
                     FROM audit_events
                     ORDER BY seq DESC
                     LIMIT $1::bigint",
                    &[Some(lim_s.as_str())],
                )?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    if r.len() < 5 {
                        return Err("malformed postgres audit_events row".to_string());
                    }
                    out.push(AuditEvent {
                        epoch_secs: pg_parse_u64(r[0].as_deref()),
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

    /// Returns total count of persisted Fleet control-plane audit events.
    pub fn count_audit_events(&self) -> Result<usize, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let count: i64 = conn
                    .query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get(0))
                    .map_err(|e| format!("count sqlite audit_events: {e}"))?;
                Ok(count.max(0) as usize)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let rows = client.query("SELECT COUNT(*)::text FROM audit_events", &[])?;
                Ok(rows
                    .into_iter()
                    .next()
                    .and_then(|r| r.into_iter().next())
                    .flatten()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0)
                    .max(0) as usize)
            }
        }
    }

    /// Atomically ingests a machine's observability snapshot (host metrics, up to 256 network
    /// flows, GPU samples, and deduplicated runtime security alerts) and prunes old rows so
    /// time-series tables stay bounded.
    pub fn ingest_observe_snapshot(
        &self,
        machine_id: &str,
        hostname: &str,
        snap: &ObserveSnapshot,
    ) -> Result<(), String> {
        self.ingest_observe_snapshot_with_retention(
            machine_id,
            hostname,
            snap,
            ObserveRetention::DEFAULT,
        )
    }

    fn ingest_observe_snapshot_with_retention(
        &self,
        machine_id: &str,
        hostname: &str,
        snap: &ObserveSnapshot,
        retention: ObserveRetention,
    ) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                ingest_observe_sqlite(conn, machine_id, hostname, snap, retention)
            }
            DbBackend::Postgres { client, .. } => {
                ingest_observe_postgres(client, machine_id, hostname, snap, retention)
            }
        }
    }

    /// Queries time-series host metrics, returning up to `limit` latest rows in chronological order.
    pub fn query_observe_metrics(
        &self,
        machine: Option<&str>,
        since: Option<u64>,
        limit: usize,
    ) -> Result<Vec<MachineMetricPoint>, String> {
        let machine = machine.map(str::trim).filter(|s| !s.is_empty());
        let lim = limit.clamp(1, 5_000) as i64;
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let mut clauses: Vec<String> = Vec::new();
                let mut binds: Vec<SqlValue> = Vec::new();
                if let Some(m) = machine {
                    let i1 = binds.len() + 1;
                    let i2 = binds.len() + 2;
                    clauses.push(format!("(machine_id = ?{i1} OR hostname = ?{i2})"));
                    binds.push(SqlValue::Text(m.to_string()));
                    binds.push(SqlValue::Text(m.to_string()));
                }
                if let Some(s) = since {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("epoch_secs >= ?{i1}"));
                    binds.push(SqlValue::Integer(s as i64));
                }
                let where_sql = if clauses.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", clauses.join(" AND "))
                };
                let lim_idx = binds.len() + 1;
                binds.push(SqlValue::Integer(lim));
                let sql = format!(
                    "SELECT machine_id, hostname, ebpf_active, sec_enforced_blocks,
                            epoch_secs, load_1m, load_5m, load_15m,
                            mem_total_kib, mem_used_kib, mem_available_kib,
                            rx_bytes, tx_bytes, active_flows, dropped_packets,
                            running_containers, uptime_secs
                     FROM (
                         SELECT seq, machine_id, hostname, ebpf_active, sec_enforced_blocks,
                                epoch_secs, load_1m, load_5m, load_15m,
                                mem_total_kib, mem_used_kib, mem_available_kib,
                                rx_bytes, tx_bytes, active_flows, dropped_packets,
                                running_containers, uptime_secs
                         FROM observe_metrics
                         {where_sql}
                         ORDER BY epoch_secs DESC, seq DESC
                         LIMIT ?{lim_idx}
                     )
                     ORDER BY epoch_secs ASC, seq ASC"
                );
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| format!("prepare query_observe_metrics: {e}"))?;
                let rows = stmt
                    .query_map(params_from_iter(binds), |r| {
                        Ok(MachineMetricPoint {
                            machine_id: r.get(0)?,
                            hostname: r.get(1)?,
                            ebpf_active: r.get::<_, i64>(2)? != 0,
                            sec_enforced_blocks: r.get::<_, i64>(3)?.max(0) as u64,
                            sample: HostMetricSample {
                                epoch_secs: r.get::<_, i64>(4)?.max(0) as u64,
                                load_1m: r.get::<_, f64>(5)? as f32,
                                load_5m: r.get::<_, f64>(6)? as f32,
                                load_15m: r.get::<_, f64>(7)? as f32,
                                mem_total_kib: r.get::<_, i64>(8)?.max(0) as u64,
                                mem_used_kib: r.get::<_, i64>(9)?.max(0) as u64,
                                mem_available_kib: r.get::<_, i64>(10)?.max(0) as u64,
                                rx_bytes: r.get::<_, i64>(11)?.max(0) as u64,
                                tx_bytes: r.get::<_, i64>(12)?.max(0) as u64,
                                active_flows: r.get::<_, i64>(13)?.max(0) as usize,
                                dropped_packets: r.get::<_, i64>(14)?.max(0) as u64,
                                running_containers: r.get::<_, i64>(15)?.max(0) as usize,
                                uptime_secs: r.get::<_, i64>(16)?.max(0) as u64,
                            },
                        })
                    })
                    .map_err(|e| format!("query observe_metrics: {e}"))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(|e| format!("decode observe_metrics row: {e}"))?);
                }
                Ok(out)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let mut clauses: Vec<String> = Vec::new();
                let mut binds: Vec<Option<String>> = Vec::new();
                if let Some(m) = machine {
                    let i1 = binds.len() + 1;
                    let i2 = binds.len() + 2;
                    clauses.push(format!("(machine_id = ${i1} OR hostname = ${i2})"));
                    binds.push(Some(m.to_string()));
                    binds.push(Some(m.to_string()));
                }
                if let Some(s) = since {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("epoch_secs >= ${i1}::bigint"));
                    binds.push(Some((s as i64).to_string()));
                }
                let where_sql = if clauses.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", clauses.join(" AND "))
                };
                let lim_idx = binds.len() + 1;
                binds.push(Some(lim.to_string()));
                let sql = format!(
                    "SELECT machine_id, hostname, ebpf_active::text, sec_enforced_blocks::text,
                            epoch_secs::text, load_1m::text, load_5m::text, load_15m::text,
                            mem_total_kib::text, mem_used_kib::text, mem_available_kib::text,
                            rx_bytes::text, tx_bytes::text, active_flows::text, dropped_packets::text,
                            running_containers::text, uptime_secs::text
                     FROM (
                         SELECT seq, machine_id, hostname, ebpf_active, sec_enforced_blocks,
                                epoch_secs, load_1m, load_5m, load_15m,
                                mem_total_kib, mem_used_kib, mem_available_kib,
                                rx_bytes, tx_bytes, active_flows, dropped_packets,
                                running_containers, uptime_secs
                         FROM observe_metrics
                         {where_sql}
                         ORDER BY epoch_secs DESC, seq DESC
                         LIMIT ${lim_idx}::bigint
                     ) AS sub
                     ORDER BY epoch_secs ASC, seq ASC"
                );
                let refs: Vec<Option<&str>> = binds.iter().map(|v| v.as_deref()).collect();
                let rows = client.query(&sql, &refs)?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    if r.len() < 17 {
                        return Err("malformed postgres observe_metrics row".to_string());
                    }
                    out.push(MachineMetricPoint {
                        machine_id: r[0].clone().unwrap_or_default(),
                        hostname: r[1].clone().unwrap_or_default(),
                        ebpf_active: pg_parse_bool(r[2].as_deref()),
                        sec_enforced_blocks: pg_parse_u64(r[3].as_deref()),
                        sample: HostMetricSample {
                            epoch_secs: pg_parse_u64(r[4].as_deref()),
                            load_1m: pg_parse_f32(r[5].as_deref()),
                            load_5m: pg_parse_f32(r[6].as_deref()),
                            load_15m: pg_parse_f32(r[7].as_deref()),
                            mem_total_kib: pg_parse_u64(r[8].as_deref()),
                            mem_used_kib: pg_parse_u64(r[9].as_deref()),
                            mem_available_kib: pg_parse_u64(r[10].as_deref()),
                            rx_bytes: pg_parse_u64(r[11].as_deref()),
                            tx_bytes: pg_parse_u64(r[12].as_deref()),
                            active_flows: pg_parse_u64(r[13].as_deref()) as usize,
                            dropped_packets: pg_parse_u64(r[14].as_deref()),
                            running_containers: pg_parse_u64(r[15].as_deref()) as usize,
                            uptime_secs: pg_parse_u64(r[16].as_deref()),
                        },
                    });
                }
                Ok(out)
            }
        }
    }

    /// Queries stored L4 network flows ordered newest-first.
    pub fn query_observe_flows(
        &self,
        machine: Option<&str>,
        proto: Option<&str>,
        verdict: Option<&str>,
        since: Option<u64>,
        limit: usize,
    ) -> Result<Vec<MachineNetworkFlow>, String> {
        let machine = machine.map(str::trim).filter(|s| !s.is_empty());
        let proto = proto.map(str::trim).filter(|s| !s.is_empty());
        let verdict = verdict.map(str::trim).filter(|s| !s.is_empty());
        let lim = limit.clamp(1, 5_000) as i64;
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let mut clauses: Vec<String> = Vec::new();
                let mut binds: Vec<SqlValue> = Vec::new();
                if let Some(m) = machine {
                    let i1 = binds.len() + 1;
                    let i2 = binds.len() + 2;
                    clauses.push(format!("(machine_id = ?{i1} OR hostname = ?{i2})"));
                    binds.push(SqlValue::Text(m.to_string()));
                    binds.push(SqlValue::Text(m.to_string()));
                }
                if let Some(p) = proto {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("LOWER(proto) = LOWER(?{i1})"));
                    binds.push(SqlValue::Text(p.to_string()));
                }
                if let Some(v) = verdict {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("LOWER(verdict) = LOWER(?{i1})"));
                    binds.push(SqlValue::Text(v.to_string()));
                }
                if let Some(s) = since {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("epoch_secs >= ?{i1}"));
                    binds.push(SqlValue::Integer(s as i64));
                }
                let where_sql = if clauses.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", clauses.join(" AND "))
                };
                let lim_idx = binds.len() + 1;
                binds.push(SqlValue::Integer(lim));
                let sql = format!(
                    "SELECT machine_id, hostname, src_ip, src_port, dst_ip, dst_port,
                            proto, direction, packets, bytes, dropped_packets,
                            pid, process_name, container_id, verdict, epoch_secs
                     FROM observe_flows
                     {where_sql}
                     ORDER BY epoch_secs DESC, seq DESC
                     LIMIT ?{lim_idx}"
                );
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| format!("prepare query_observe_flows: {e}"))?;
                let rows = stmt
                    .query_map(params_from_iter(binds), |r| {
                        let dir_s: String = r.get(7)?;
                        let verdict_s: String = r.get(14)?;
                        Ok(MachineNetworkFlow {
                            machine_id: r.get(0)?,
                            hostname: r.get(1)?,
                            flow: NetworkFlow {
                                src_ip: r.get(2)?,
                                src_port: r.get::<_, i64>(3)?.clamp(0, u16::MAX as i64) as u16,
                                dst_ip: r.get(4)?,
                                dst_port: r.get::<_, i64>(5)?.clamp(0, u16::MAX as i64) as u16,
                                proto: r.get(6)?,
                                direction: parse_flow_direction(&dir_s),
                                packets: r.get::<_, i64>(8)?.max(0) as u64,
                                bytes: r.get::<_, i64>(9)?.max(0) as u64,
                                dropped_packets: r.get::<_, i64>(10)?.max(0) as u64,
                                pid: r.get::<_, i64>(11)?.clamp(0, u32::MAX as i64) as u32,
                                process_name: r.get(12)?,
                                container_id: r.get(13)?,
                                verdict: parse_flow_verdict(&verdict_s),
                                last_seen_epoch_secs: r.get::<_, i64>(15)?.max(0) as u64,
                            },
                        })
                    })
                    .map_err(|e| format!("query observe_flows: {e}"))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(|e| format!("decode observe_flows row: {e}"))?);
                }
                Ok(out)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let mut clauses: Vec<String> = Vec::new();
                let mut binds: Vec<Option<String>> = Vec::new();
                if let Some(m) = machine {
                    let i1 = binds.len() + 1;
                    let i2 = binds.len() + 2;
                    clauses.push(format!("(machine_id = ${i1} OR hostname = ${i2})"));
                    binds.push(Some(m.to_string()));
                    binds.push(Some(m.to_string()));
                }
                if let Some(p) = proto {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("LOWER(proto) = LOWER(${i1})"));
                    binds.push(Some(p.to_string()));
                }
                if let Some(v) = verdict {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("LOWER(verdict) = LOWER(${i1})"));
                    binds.push(Some(v.to_string()));
                }
                if let Some(s) = since {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("epoch_secs >= ${i1}::bigint"));
                    binds.push(Some((s as i64).to_string()));
                }
                let where_sql = if clauses.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", clauses.join(" AND "))
                };
                let lim_idx = binds.len() + 1;
                binds.push(Some(lim.to_string()));
                let sql = format!(
                    "SELECT machine_id, hostname, src_ip, src_port::text, dst_ip, dst_port::text,
                            proto, direction, packets::text, bytes::text, dropped_packets::text,
                            pid::text, process_name, container_id, verdict, epoch_secs::text
                     FROM observe_flows
                     {where_sql}
                     ORDER BY epoch_secs DESC, seq DESC
                     LIMIT ${lim_idx}::bigint"
                );
                let refs: Vec<Option<&str>> = binds.iter().map(|v| v.as_deref()).collect();
                let rows = client.query(&sql, &refs)?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    if r.len() < 16 {
                        return Err("malformed postgres observe_flows row".to_string());
                    }
                    out.push(MachineNetworkFlow {
                        machine_id: r[0].clone().unwrap_or_default(),
                        hostname: r[1].clone().unwrap_or_default(),
                        flow: NetworkFlow {
                            src_ip: r[2].clone().unwrap_or_default(),
                            src_port: pg_parse_u64(r[3].as_deref()).min(u16::MAX as u64) as u16,
                            dst_ip: r[4].clone().unwrap_or_default(),
                            dst_port: pg_parse_u64(r[5].as_deref()).min(u16::MAX as u64) as u16,
                            proto: r[6].clone().unwrap_or_default(),
                            direction: parse_flow_direction(r[7].as_deref().unwrap_or("egress")),
                            packets: pg_parse_u64(r[8].as_deref()),
                            bytes: pg_parse_u64(r[9].as_deref()),
                            dropped_packets: pg_parse_u64(r[10].as_deref()),
                            pid: pg_parse_u64(r[11].as_deref()).min(u32::MAX as u64) as u32,
                            process_name: r[12].clone().unwrap_or_default(),
                            container_id: r[13].clone(),
                            verdict: parse_flow_verdict(r[14].as_deref().unwrap_or("allow")),
                            last_seen_epoch_secs: pg_parse_u64(r[15].as_deref()),
                        },
                    });
                }
                Ok(out)
            }
        }
    }

    /// Queries GPU telemetry history ordered chronologically (up to `limit` latest rows).
    pub fn query_observe_gpus(
        &self,
        machine: Option<&str>,
        since: Option<u64>,
        limit: usize,
    ) -> Result<Vec<MachineGpuTelemetry>, String> {
        let machine = machine.map(str::trim).filter(|s| !s.is_empty());
        let lim = limit.clamp(1, 5_000) as i64;
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let mut clauses: Vec<String> = Vec::new();
                let mut binds: Vec<SqlValue> = Vec::new();
                if let Some(m) = machine {
                    let i1 = binds.len() + 1;
                    let i2 = binds.len() + 2;
                    clauses.push(format!("(machine_id = ?{i1} OR hostname = ?{i2})"));
                    binds.push(SqlValue::Text(m.to_string()));
                    binds.push(SqlValue::Text(m.to_string()));
                }
                if let Some(s) = since {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("epoch_secs >= ?{i1}"));
                    binds.push(SqlValue::Integer(s as i64));
                }
                let where_sql = if clauses.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", clauses.join(" AND "))
                };
                let lim_idx = binds.len() + 1;
                binds.push(SqlValue::Integer(lim));
                let sql = format!(
                    "SELECT epoch_secs, machine_id, hostname, bdf, vendor, model, driver,
                            temp_celsius, power_watts, power_limit_watts,
                            vram_used_mib, vram_total_mib, utilization_pct, fan_pct
                     FROM (
                         SELECT seq, epoch_secs, machine_id, hostname, bdf, vendor, model, driver,
                                temp_celsius, power_watts, power_limit_watts,
                                vram_used_mib, vram_total_mib, utilization_pct, fan_pct
                         FROM observe_gpu_metrics
                         {where_sql}
                         ORDER BY epoch_secs DESC, seq DESC
                         LIMIT ?{lim_idx}
                     )
                     ORDER BY epoch_secs ASC, seq ASC"
                );
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| format!("prepare query_observe_gpus: {e}"))?;
                let rows = stmt
                    .query_map(params_from_iter(binds), decode_sqlite_gpu_row)
                    .map_err(|e| format!("query observe_gpu_metrics: {e}"))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(|e| format!("decode observe_gpu_metrics row: {e}"))?);
                }
                Ok(out)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let mut clauses: Vec<String> = Vec::new();
                let mut binds: Vec<Option<String>> = Vec::new();
                if let Some(m) = machine {
                    let i1 = binds.len() + 1;
                    let i2 = binds.len() + 2;
                    clauses.push(format!("(machine_id = ${i1} OR hostname = ${i2})"));
                    binds.push(Some(m.to_string()));
                    binds.push(Some(m.to_string()));
                }
                if let Some(s) = since {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("epoch_secs >= ${i1}::bigint"));
                    binds.push(Some((s as i64).to_string()));
                }
                let where_sql = if clauses.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", clauses.join(" AND "))
                };
                let lim_idx = binds.len() + 1;
                binds.push(Some(lim.to_string()));
                let sql = format!(
                    "SELECT epoch_secs::text, machine_id, hostname, bdf, vendor, model, driver,
                            temp_celsius::text, power_watts::text, power_limit_watts::text,
                            vram_used_mib::text, vram_total_mib::text,
                            utilization_pct::text, fan_pct::text
                     FROM (
                         SELECT seq, epoch_secs, machine_id, hostname, bdf, vendor, model, driver,
                                temp_celsius, power_watts, power_limit_watts,
                                vram_used_mib, vram_total_mib, utilization_pct, fan_pct
                         FROM observe_gpu_metrics
                         {where_sql}
                         ORDER BY epoch_secs DESC, seq DESC
                         LIMIT ${lim_idx}::bigint
                     ) AS sub
                     ORDER BY epoch_secs ASC, seq ASC"
                );
                let refs: Vec<Option<&str>> = binds.iter().map(|v| v.as_deref()).collect();
                let rows = client.query(&sql, &refs)?;
                rows.iter().map(|r| decode_pg_gpu_row(r)).collect()
            }
        }
    }

    /// Queries runtime security alerts ordered newest-first.
    pub fn query_observe_alerts(
        &self,
        machine: Option<&str>,
        severity: Option<&str>,
        rule_id: Option<&str>,
        unacked_only: bool,
        limit: usize,
    ) -> Result<Vec<RuntimeSecurityAlert>, String> {
        let machine = machine.map(str::trim).filter(|s| !s.is_empty());
        let severity = severity.map(str::trim).filter(|s| !s.is_empty());
        let rule_id = rule_id.map(str::trim).filter(|s| !s.is_empty());
        let lim = limit.clamp(1, 10_000) as i64;
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let mut clauses: Vec<String> = Vec::new();
                let mut binds: Vec<SqlValue> = Vec::new();
                if let Some(m) = machine {
                    let i1 = binds.len() + 1;
                    let i2 = binds.len() + 2;
                    clauses.push(format!("(machine_id = ?{i1} OR hostname = ?{i2})"));
                    binds.push(SqlValue::Text(m.to_string()));
                    binds.push(SqlValue::Text(m.to_string()));
                }
                if let Some(sev) = severity {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("LOWER(severity) = LOWER(?{i1})"));
                    binds.push(SqlValue::Text(sev.to_string()));
                }
                if let Some(rule) = rule_id {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("rule_id = ?{i1}"));
                    binds.push(SqlValue::Text(rule.to_string()));
                }
                if unacked_only {
                    clauses.push("acknowledged = 0".to_string());
                }
                let where_sql = if clauses.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", clauses.join(" AND "))
                };
                let lim_idx = binds.len() + 1;
                binds.push(SqlValue::Integer(lim));
                let sql = format!(
                    "SELECT id, epoch_secs, machine_id, hostname, rule_id, severity, action,
                            syscall, pid, ppid, uid, comm, exe, cmdline,
                            container_id, target_path, detail, acknowledged
                     FROM observe_security_alerts
                     {where_sql}
                     ORDER BY epoch_secs DESC, id DESC
                     LIMIT ?{lim_idx}"
                );
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| format!("prepare query_observe_alerts: {e}"))?;
                let rows = stmt
                    .query_map(params_from_iter(binds), |r| {
                        let sev_s: String = r.get(5)?;
                        let act_s: String = r.get(6)?;
                        Ok(RuntimeSecurityAlert {
                            id: r.get(0)?,
                            epoch_secs: r.get::<_, i64>(1)?.max(0) as u64,
                            machine_id: r.get(2)?,
                            hostname: r.get(3)?,
                            rule_id: r.get(4)?,
                            severity: AlertSeverity::parse_str(&sev_s)
                                .unwrap_or(AlertSeverity::Medium),
                            action: SecurityAction::parse_str(&act_s)
                                .unwrap_or(SecurityAction::Alerted),
                            syscall: r.get(7)?,
                            pid: r.get::<_, i64>(8)?.clamp(0, u32::MAX as i64) as u32,
                            ppid: r.get::<_, i64>(9)?.clamp(0, u32::MAX as i64) as u32,
                            uid: r.get::<_, i64>(10)?.clamp(0, u32::MAX as i64) as u32,
                            comm: r.get(11)?,
                            exe: r.get(12)?,
                            cmdline: r.get(13)?,
                            container_id: r.get(14)?,
                            target_path: r.get(15)?,
                            detail: r.get(16)?,
                            acknowledged: r.get::<_, i64>(17)? != 0,
                        })
                    })
                    .map_err(|e| format!("query observe_security_alerts: {e}"))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(|e| format!("decode observe_security_alerts row: {e}"))?);
                }
                Ok(out)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let mut clauses: Vec<String> = Vec::new();
                let mut binds: Vec<Option<String>> = Vec::new();
                if let Some(m) = machine {
                    let i1 = binds.len() + 1;
                    let i2 = binds.len() + 2;
                    clauses.push(format!("(machine_id = ${i1} OR hostname = ${i2})"));
                    binds.push(Some(m.to_string()));
                    binds.push(Some(m.to_string()));
                }
                if let Some(sev) = severity {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("LOWER(severity) = LOWER(${i1})"));
                    binds.push(Some(sev.to_string()));
                }
                if let Some(rule) = rule_id {
                    let i1 = binds.len() + 1;
                    clauses.push(format!("rule_id = ${i1}"));
                    binds.push(Some(rule.to_string()));
                }
                if unacked_only {
                    clauses.push("acknowledged = FALSE".to_string());
                }
                let where_sql = if clauses.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", clauses.join(" AND "))
                };
                let lim_idx = binds.len() + 1;
                binds.push(Some(lim.to_string()));
                let sql = format!(
                    "SELECT id, epoch_secs::text, machine_id, hostname, rule_id, severity, action,
                            syscall, pid::text, ppid::text, uid::text, comm, exe, cmdline,
                            container_id, target_path, detail, acknowledged::text
                     FROM observe_security_alerts
                     {where_sql}
                     ORDER BY epoch_secs DESC, id DESC
                     LIMIT ${lim_idx}::bigint"
                );
                let refs: Vec<Option<&str>> = binds.iter().map(|v| v.as_deref()).collect();
                let rows = client.query(&sql, &refs)?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    if r.len() < 18 {
                        return Err("malformed postgres observe_security_alerts row".to_string());
                    }
                    out.push(RuntimeSecurityAlert {
                        id: r[0].clone().unwrap_or_default(),
                        epoch_secs: pg_parse_u64(r[1].as_deref()),
                        machine_id: r[2].clone().unwrap_or_default(),
                        hostname: r[3].clone().unwrap_or_default(),
                        rule_id: r[4].clone().unwrap_or_default(),
                        severity: AlertSeverity::parse_str(r[5].as_deref().unwrap_or("medium"))
                            .unwrap_or(AlertSeverity::Medium),
                        action: SecurityAction::parse_str(r[6].as_deref().unwrap_or("alerted"))
                            .unwrap_or(SecurityAction::Alerted),
                        syscall: r[7].clone().unwrap_or_default(),
                        pid: pg_parse_u64(r[8].as_deref()).min(u32::MAX as u64) as u32,
                        ppid: pg_parse_u64(r[9].as_deref()).min(u32::MAX as u64) as u32,
                        uid: pg_parse_u64(r[10].as_deref()).min(u32::MAX as u64) as u32,
                        comm: r[11].clone().unwrap_or_default(),
                        exe: r[12].clone().unwrap_or_default(),
                        cmdline: r[13].clone().unwrap_or_default(),
                        container_id: r[14].clone(),
                        target_path: r[15].clone(),
                        detail: r[16].clone().unwrap_or_default(),
                        acknowledged: pg_parse_bool(r[17].as_deref()),
                    });
                }
                Ok(out)
            }
        }
    }

    /// Marks a security alert as acknowledged. Returns `Ok(true)` if the alert existed, `Ok(false)` otherwise.
    pub fn ack_observe_alert(&self, alert_id: &str) -> Result<bool, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let changed = conn
                    .execute(
                        "UPDATE observe_security_alerts SET acknowledged = 1 WHERE id = ?1",
                        params![alert_id],
                    )
                    .map_err(|e| format!("ack sqlite alert '{alert_id}': {e}"))?;
                Ok(changed > 0)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let rows = client.query(
                    "UPDATE observe_security_alerts
                     SET acknowledged = TRUE
                     WHERE id = $1
                     RETURNING id",
                    &[Some(alert_id)],
                )?;
                Ok(!rows.is_empty())
            }
        }
    }

    /// Returns the latest `observe_metrics` status row per `machine_id`.
    pub fn latest_machine_observe_status(&self) -> Result<Vec<LatestMachineObserve>, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let mut stmt = conn
                    .prepare(
                        "SELECT m.machine_id, m.hostname, m.epoch_secs, m.ebpf_active,
                                m.security_mode, m.active_flows, m.dropped_packets,
                                m.sec_enforced_blocks
                         FROM observe_metrics m
                         INNER JOIN (
                             SELECT machine_id, MAX(seq) AS max_seq
                             FROM observe_metrics
                             GROUP BY machine_id
                         ) latest ON m.seq = latest.max_seq
                         ORDER BY m.machine_id ASC",
                    )
                    .map_err(|e| format!("prepare latest_machine_observe_status: {e}"))?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok(LatestMachineObserve {
                            machine_id: r.get(0)?,
                            hostname: r.get(1)?,
                            epoch_secs: r.get::<_, i64>(2)?.max(0) as u64,
                            ebpf_active: r.get::<_, i64>(3)? != 0,
                            security_mode: r.get(4)?,
                            active_flows: r.get::<_, i64>(5)?.max(0) as usize,
                            dropped_packets: r.get::<_, i64>(6)?.max(0) as u64,
                            sec_enforced_blocks: r.get::<_, i64>(7)?.max(0) as u64,
                        })
                    })
                    .map_err(|e| format!("query latest_machine_observe_status: {e}"))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(
                        row.map_err(|e| format!("decode latest_machine_observe_status: {e}"))?,
                    );
                }
                Ok(out)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let rows = client.query(
                    "SELECT m.machine_id, m.hostname, m.epoch_secs::text, m.ebpf_active::text,
                            m.security_mode, m.active_flows::text, m.dropped_packets::text,
                            m.sec_enforced_blocks::text
                     FROM observe_metrics m
                     INNER JOIN (
                         SELECT machine_id, MAX(seq) AS max_seq
                         FROM observe_metrics
                         GROUP BY machine_id
                     ) latest ON m.seq = latest.max_seq
                     ORDER BY m.machine_id ASC",
                    &[],
                )?;
                let mut out = Vec::with_capacity(rows.len());
                for r in rows {
                    if r.len() < 8 {
                        return Err("malformed postgres latest_machine_observe_status row".into());
                    }
                    out.push(LatestMachineObserve {
                        machine_id: r[0].clone().unwrap_or_default(),
                        hostname: r[1].clone().unwrap_or_default(),
                        epoch_secs: pg_parse_u64(r[2].as_deref()),
                        ebpf_active: pg_parse_bool(r[3].as_deref()),
                        security_mode: r[4].clone().unwrap_or_default(),
                        active_flows: pg_parse_u64(r[5].as_deref()) as usize,
                        dropped_packets: pg_parse_u64(r[6].as_deref()),
                        sec_enforced_blocks: pg_parse_u64(r[7].as_deref()),
                    });
                }
                Ok(out)
            }
        }
    }

    /// Returns the latest GPU telemetry sample per `(machine_id, bdf)`.
    pub fn latest_observe_gpus(&self) -> Result<Vec<MachineGpuTelemetry>, String> {
        match &self.backend {
            DbBackend::Sqlite { conn, .. } => {
                let conn = conn.lock().unwrap_or_else(PoisonError::into_inner);
                let mut stmt = conn
                    .prepare(
                        "SELECT g.epoch_secs, g.machine_id, g.hostname, g.bdf, g.vendor, g.model,
                                g.driver, g.temp_celsius, g.power_watts, g.power_limit_watts,
                                g.vram_used_mib, g.vram_total_mib, g.utilization_pct, g.fan_pct
                         FROM observe_gpu_metrics g
                         INNER JOIN (
                             SELECT machine_id, bdf, MAX(seq) AS max_seq
                             FROM observe_gpu_metrics
                             GROUP BY machine_id, bdf
                         ) latest ON g.seq = latest.max_seq
                         ORDER BY g.machine_id ASC, g.bdf ASC",
                    )
                    .map_err(|e| format!("prepare latest_observe_gpus: {e}"))?;
                let rows = stmt
                    .query_map([], decode_sqlite_gpu_row)
                    .map_err(|e| format!("query latest_observe_gpus: {e}"))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row.map_err(|e| format!("decode latest_observe_gpus: {e}"))?);
                }
                Ok(out)
            }
            DbBackend::Postgres { client, .. } => {
                let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
                let rows = client.query(
                    "SELECT g.epoch_secs::text, g.machine_id, g.hostname, g.bdf, g.vendor, g.model,
                            g.driver, g.temp_celsius::text, g.power_watts::text, g.power_limit_watts::text,
                            g.vram_used_mib::text, g.vram_total_mib::text,
                            g.utilization_pct::text, g.fan_pct::text
                     FROM observe_gpu_metrics g
                     INNER JOIN (
                         SELECT machine_id, bdf, MAX(seq) AS max_seq
                         FROM observe_gpu_metrics
                         GROUP BY machine_id, bdf
                     ) latest ON g.seq = latest.max_seq
                     ORDER BY g.machine_id ASC, g.bdf ASC",
                    &[],
                )?;
                rows.iter().map(|r| decode_pg_gpu_row(r)).collect()
            }
        }
    }
}

fn parse_flow_direction(raw: &str) -> FlowDirection {
    if raw.eq_ignore_ascii_case("ingress") {
        FlowDirection::Ingress
    } else {
        FlowDirection::Egress
    }
}

fn parse_flow_verdict(raw: &str) -> FlowVerdict {
    if raw.eq_ignore_ascii_case("drop") {
        FlowVerdict::Drop
    } else {
        FlowVerdict::Allow
    }
}

fn pg_parse_bool(val: Option<&str>) -> bool {
    val.is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "t" | "true" | "1"))
}

fn pg_parse_u64(val: Option<&str>) -> u64 {
    val.and_then(|s| s.parse::<i64>().ok()).unwrap_or(0).max(0) as u64
}

fn pg_parse_opt_u64(val: Option<&str>) -> Option<u64> {
    val.and_then(|s| s.parse::<i64>().ok())
        .map(|v| v.max(0) as u64)
}

fn pg_parse_f32(val: Option<&str>) -> f32 {
    val.and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0) as f32
}

fn pg_parse_opt_f32(val: Option<&str>) -> Option<f32> {
    val.and_then(|s| s.parse::<f64>().ok()).map(|v| v as f32)
}

fn pg_parse_opt_u8(val: Option<&str>) -> Option<u8> {
    val.and_then(|s| s.parse::<i64>().ok())
        .map(|v| v.clamp(0, u8::MAX as i64) as u8)
}

fn decode_sqlite_gpu_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<MachineGpuTelemetry> {
    Ok(MachineGpuTelemetry {
        epoch_secs: r.get::<_, i64>(0)?.max(0) as u64,
        machine_id: r.get(1)?,
        hostname: r.get(2)?,
        gpu: GpuTelemetrySample {
            bdf: r.get(3)?,
            vendor: r.get(4)?,
            model: r.get(5)?,
            driver: r.get(6)?,
            temp_celsius: r.get::<_, Option<f64>>(7)?.map(|v| v as f32),
            power_watts: r.get::<_, Option<f64>>(8)?.map(|v| v as f32),
            power_limit_watts: r.get::<_, Option<f64>>(9)?.map(|v| v as f32),
            vram_used_mib: r.get::<_, Option<i64>>(10)?.map(|v| v.max(0) as u64),
            vram_total_mib: r.get::<_, Option<i64>>(11)?.map(|v| v.max(0) as u64),
            utilization_pct: r
                .get::<_, Option<i64>>(12)?
                .map(|v| v.clamp(0, u8::MAX as i64) as u8),
            fan_pct: r
                .get::<_, Option<i64>>(13)?
                .map(|v| v.clamp(0, u8::MAX as i64) as u8),
        },
    })
}

fn decode_pg_gpu_row(r: &[Option<String>]) -> Result<MachineGpuTelemetry, String> {
    if r.len() < 14 {
        return Err("malformed postgres observe_gpu_metrics row".to_string());
    }
    Ok(MachineGpuTelemetry {
        epoch_secs: pg_parse_u64(r[0].as_deref()),
        machine_id: r[1].clone().unwrap_or_default(),
        hostname: r[2].clone().unwrap_or_default(),
        gpu: GpuTelemetrySample {
            bdf: r[3].clone().unwrap_or_default(),
            vendor: r[4].clone().unwrap_or_default(),
            model: r[5].clone().unwrap_or_default(),
            driver: r[6].clone().unwrap_or_default(),
            temp_celsius: pg_parse_opt_f32(r[7].as_deref()),
            power_watts: pg_parse_opt_f32(r[8].as_deref()),
            power_limit_watts: pg_parse_opt_f32(r[9].as_deref()),
            vram_used_mib: pg_parse_opt_u64(r[10].as_deref()),
            vram_total_mib: pg_parse_opt_u64(r[11].as_deref()),
            utilization_pct: pg_parse_opt_u8(r[12].as_deref()),
            fan_pct: pg_parse_opt_u8(r[13].as_deref()),
        },
    })
}

fn ingest_observe_sqlite(
    conn_mutex: &Mutex<Connection>,
    machine_id: &str,
    hostname: &str,
    snap: &ObserveSnapshot,
    retention: ObserveRetention,
) -> Result<(), String> {
    let mut conn = conn_mutex.lock().unwrap_or_else(PoisonError::into_inner);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("begin sqlite observe tx: {e}"))?;

    let metric_epoch = if snap.host_metrics.epoch_secs > 0 {
        snap.host_metrics.epoch_secs
    } else {
        snap.collected_epoch_secs
    };
    let sample_epoch = if snap.collected_epoch_secs > 0 {
        snap.collected_epoch_secs
    } else {
        metric_epoch
    };

    tx.execute(
        "INSERT INTO observe_metrics (
             epoch_secs, machine_id, hostname, ebpf_active, security_mode,
             load_1m, load_5m, load_15m,
             mem_total_kib, mem_used_kib, mem_available_kib,
             rx_bytes, tx_bytes, active_flows, dropped_packets,
             running_containers, uptime_secs, sec_enforced_blocks
         ) VALUES (
             ?1, ?2, ?3, ?4, ?5,
             ?6, ?7, ?8,
             ?9, ?10, ?11,
             ?12, ?13, ?14, ?15,
             ?16, ?17, ?18
         )",
        params![
            metric_epoch as i64,
            machine_id,
            hostname,
            i64::from(snap.ebpf_active),
            snap.security_mode,
            f64::from(snap.host_metrics.load_1m),
            f64::from(snap.host_metrics.load_5m),
            f64::from(snap.host_metrics.load_15m),
            snap.host_metrics.mem_total_kib as i64,
            snap.host_metrics.mem_used_kib as i64,
            snap.host_metrics.mem_available_kib as i64,
            snap.host_metrics.rx_bytes as i64,
            snap.host_metrics.tx_bytes as i64,
            snap.host_metrics.active_flows as i64,
            snap.host_metrics.dropped_packets as i64,
            snap.host_metrics.running_containers as i64,
            snap.host_metrics.uptime_secs as i64,
            snap.sec_enforced_blocks as i64,
        ],
    )
    .map_err(|e| format!("insert sqlite observe_metrics: {e}"))?;

    if !snap.network_flows.is_empty() {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO observe_flows (
                     epoch_secs, machine_id, hostname, src_ip, src_port, dst_ip, dst_port,
                     proto, direction, packets, bytes, dropped_packets,
                     pid, process_name, container_id, verdict
                 ) VALUES (
                     ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                     ?8, ?9, ?10, ?11, ?12,
                     ?13, ?14, ?15, ?16
                 )",
            )
            .map_err(|e| format!("prepare sqlite observe_flows insert: {e}"))?;
        for f in snap.network_flows.iter().take(MAX_FLOWS_PER_SYNC) {
            let flow_epoch = if f.last_seen_epoch_secs > 0 {
                f.last_seen_epoch_secs
            } else {
                sample_epoch
            };
            stmt.execute(params![
                flow_epoch as i64,
                machine_id,
                hostname,
                f.src_ip,
                i64::from(f.src_port),
                f.dst_ip,
                i64::from(f.dst_port),
                f.proto,
                f.direction.as_str(),
                f.packets as i64,
                f.bytes as i64,
                f.dropped_packets as i64,
                i64::from(f.pid),
                f.process_name,
                f.container_id,
                f.verdict.as_str(),
            ])
            .map_err(|e| format!("insert sqlite observe_flows: {e}"))?;
        }
    }

    if !snap.gpu_metrics.is_empty() {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO observe_gpu_metrics (
                     epoch_secs, machine_id, hostname, bdf, vendor, model, driver,
                     temp_celsius, power_watts, power_limit_watts,
                     vram_used_mib, vram_total_mib, utilization_pct, fan_pct
                 ) VALUES (
                     ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                     ?8, ?9, ?10,
                     ?11, ?12, ?13, ?14
                 )",
            )
            .map_err(|e| format!("prepare sqlite observe_gpu_metrics insert: {e}"))?;
        for g in &snap.gpu_metrics {
            stmt.execute(params![
                sample_epoch as i64,
                machine_id,
                hostname,
                g.bdf,
                g.vendor,
                g.model,
                g.driver,
                g.temp_celsius.map(f64::from),
                g.power_watts.map(f64::from),
                g.power_limit_watts.map(f64::from),
                g.vram_used_mib.map(|v| v as i64),
                g.vram_total_mib.map(|v| v as i64),
                g.utilization_pct.map(i64::from),
                g.fan_pct.map(i64::from),
            ])
            .map_err(|e| format!("insert sqlite observe_gpu_metrics: {e}"))?;
        }
    }

    if !snap.security_alerts.is_empty() {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO observe_security_alerts (
                     id, epoch_secs, machine_id, hostname, rule_id, severity, action,
                     syscall, pid, ppid, uid, comm, exe, cmdline,
                     container_id, target_path, detail, acknowledged
                 ) VALUES (
                     ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                     ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                     ?15, ?16, ?17, ?18
                 )",
            )
            .map_err(|e| format!("prepare sqlite observe_security_alerts insert: {e}"))?;
        for a in &snap.security_alerts {
            if a.id.trim().is_empty() {
                continue;
            }
            let alert_epoch = if a.epoch_secs > 0 {
                a.epoch_secs
            } else {
                sample_epoch
            };
            stmt.execute(params![
                a.id,
                alert_epoch as i64,
                machine_id,
                hostname,
                a.rule_id,
                a.severity.as_str(),
                a.action.as_str(),
                a.syscall,
                i64::from(a.pid),
                i64::from(a.ppid),
                i64::from(a.uid),
                a.comm,
                a.exe,
                a.cmdline,
                a.container_id,
                a.target_path,
                a.detail,
                i64::from(a.acknowledged),
            ])
            .map_err(|e| format!("insert sqlite observe_security_alerts: {e}"))?;
        }
    }

    // Prune each observe table to keep bounded disk/query usage.
    tx.execute(
        "DELETE FROM observe_metrics WHERE seq <= (
             SELECT seq FROM observe_metrics ORDER BY seq DESC LIMIT 1 OFFSET ?1
         )",
        params![retention.metrics as i64],
    )
    .map_err(|e| format!("prune sqlite observe_metrics: {e}"))?;

    if !snap.network_flows.is_empty() {
        tx.execute(
            "DELETE FROM observe_flows WHERE seq <= (
                 SELECT seq FROM observe_flows ORDER BY seq DESC LIMIT 1 OFFSET ?1
             )",
            params![retention.flows as i64],
        )
        .map_err(|e| format!("prune sqlite observe_flows: {e}"))?;
    }

    if !snap.gpu_metrics.is_empty() {
        tx.execute(
            "DELETE FROM observe_gpu_metrics WHERE seq <= (
                 SELECT seq FROM observe_gpu_metrics ORDER BY seq DESC LIMIT 1 OFFSET ?1
             )",
            params![retention.gpus as i64],
        )
        .map_err(|e| format!("prune sqlite observe_gpu_metrics: {e}"))?;
    }

    if !snap.security_alerts.is_empty() {
        tx.execute(
            "DELETE FROM observe_security_alerts
             WHERE id IN (
                 SELECT id FROM observe_security_alerts
                 ORDER BY epoch_secs DESC, id DESC
                 LIMIT -1 OFFSET ?1
             )",
            params![retention.alerts as i64],
        )
        .map_err(|e| format!("prune sqlite observe_security_alerts: {e}"))?;
    }

    tx.commit()
        .map_err(|e| format!("commit sqlite observe tx: {e}"))
}

fn ingest_observe_postgres(
    client_mutex: &Mutex<PgClient>,
    machine_id: &str,
    hostname: &str,
    snap: &ObserveSnapshot,
    retention: ObserveRetention,
) -> Result<(), String> {
    let mut client = client_mutex.lock().unwrap_or_else(PoisonError::into_inner);
    let metric_epoch = if snap.host_metrics.epoch_secs > 0 {
        snap.host_metrics.epoch_secs
    } else {
        snap.collected_epoch_secs
    };
    let sample_epoch = if snap.collected_epoch_secs > 0 {
        snap.collected_epoch_secs
    } else {
        metric_epoch
    };

    client.transaction(|tx| {
        let ep_s = (metric_epoch as i64).to_string();
        let ebpf_s = if snap.ebpf_active { "true" } else { "false" };
        let l1_s = f64::from(snap.host_metrics.load_1m).to_string();
        let l5_s = f64::from(snap.host_metrics.load_5m).to_string();
        let l15_s = f64::from(snap.host_metrics.load_15m).to_string();
        let mt_s = (snap.host_metrics.mem_total_kib as i64).to_string();
        let mu_s = (snap.host_metrics.mem_used_kib as i64).to_string();
        let ma_s = (snap.host_metrics.mem_available_kib as i64).to_string();
        let rx_s = (snap.host_metrics.rx_bytes as i64).to_string();
        let tx_s = (snap.host_metrics.tx_bytes as i64).to_string();
        let af_s = (snap.host_metrics.active_flows as i64).to_string();
        let dp_s = (snap.host_metrics.dropped_packets as i64).to_string();
        let rc_s = (snap.host_metrics.running_containers as i64).to_string();
        let up_s = (snap.host_metrics.uptime_secs as i64).to_string();
        let sb_s = (snap.sec_enforced_blocks as i64).to_string();

        tx.execute(
            "INSERT INTO observe_metrics (
                 epoch_secs, machine_id, hostname, ebpf_active, security_mode,
                 load_1m, load_5m, load_15m,
                 mem_total_kib, mem_used_kib, mem_available_kib,
                 rx_bytes, tx_bytes, active_flows, dropped_packets,
                 running_containers, uptime_secs, sec_enforced_blocks
             ) VALUES (
                 $1::bigint, $2, $3, $4::boolean, $5,
                 $6::double precision, $7::double precision, $8::double precision,
                 $9::bigint, $10::bigint, $11::bigint,
                 $12::bigint, $13::bigint, $14::bigint, $15::bigint,
                 $16::bigint, $17::bigint, $18::bigint
             )",
            &[
                Some(ep_s.as_str()),
                Some(machine_id),
                Some(hostname),
                Some(ebpf_s),
                Some(snap.security_mode.as_str()),
                Some(l1_s.as_str()),
                Some(l5_s.as_str()),
                Some(l15_s.as_str()),
                Some(mt_s.as_str()),
                Some(mu_s.as_str()),
                Some(ma_s.as_str()),
                Some(rx_s.as_str()),
                Some(tx_s.as_str()),
                Some(af_s.as_str()),
                Some(dp_s.as_str()),
                Some(rc_s.as_str()),
                Some(up_s.as_str()),
                Some(sb_s.as_str()),
            ],
        )?;

        for f in snap.network_flows.iter().take(MAX_FLOWS_PER_SYNC) {
            let flow_epoch = if f.last_seen_epoch_secs > 0 {
                f.last_seen_epoch_secs
            } else {
                sample_epoch
            };
            let f_ep = (flow_epoch as i64).to_string();
            let sp = f.src_port.to_string();
            let dp = f.dst_port.to_string();
            let pkts = (f.packets as i64).to_string();
            let bytes = (f.bytes as i64).to_string();
            let drops = (f.dropped_packets as i64).to_string();
            let pid = f.pid.to_string();
            tx.execute(
                "INSERT INTO observe_flows (
                     epoch_secs, machine_id, hostname, src_ip, src_port, dst_ip, dst_port,
                     proto, direction, packets, bytes, dropped_packets,
                     pid, process_name, container_id, verdict
                 ) VALUES (
                     $1::bigint, $2, $3, $4, $5::integer, $6, $7::integer,
                     $8, $9, $10::bigint, $11::bigint, $12::bigint,
                     $13::integer, $14, $15, $16
                 )",
                &[
                    Some(f_ep.as_str()),
                    Some(machine_id),
                    Some(hostname),
                    Some(f.src_ip.as_str()),
                    Some(sp.as_str()),
                    Some(f.dst_ip.as_str()),
                    Some(dp.as_str()),
                    Some(f.proto.as_str()),
                    Some(f.direction.as_str()),
                    Some(pkts.as_str()),
                    Some(bytes.as_str()),
                    Some(drops.as_str()),
                    Some(pid.as_str()),
                    Some(f.process_name.as_str()),
                    f.container_id.as_deref(),
                    Some(f.verdict.as_str()),
                ],
            )?;
        }

        let gpu_ep = (sample_epoch as i64).to_string();
        for g in &snap.gpu_metrics {
            let temp = g.temp_celsius.map(|v| f64::from(v).to_string());
            let power = g.power_watts.map(|v| f64::from(v).to_string());
            let plim = g.power_limit_watts.map(|v| f64::from(v).to_string());
            let vused = g.vram_used_mib.map(|v| (v as i64).to_string());
            let vtot = g.vram_total_mib.map(|v| (v as i64).to_string());
            let util = g.utilization_pct.map(|v| v.to_string());
            let fan = g.fan_pct.map(|v| v.to_string());
            tx.execute(
                "INSERT INTO observe_gpu_metrics (
                     epoch_secs, machine_id, hostname, bdf, vendor, model, driver,
                     temp_celsius, power_watts, power_limit_watts,
                     vram_used_mib, vram_total_mib, utilization_pct, fan_pct
                 ) VALUES (
                     $1::bigint, $2, $3, $4, $5, $6, $7,
                     $8::double precision, $9::double precision, $10::double precision,
                     $11::bigint, $12::bigint, $13::integer, $14::integer
                 )",
                &[
                    Some(gpu_ep.as_str()),
                    Some(machine_id),
                    Some(hostname),
                    Some(g.bdf.as_str()),
                    Some(g.vendor.as_str()),
                    Some(g.model.as_str()),
                    Some(g.driver.as_str()),
                    temp.as_deref(),
                    power.as_deref(),
                    plim.as_deref(),
                    vused.as_deref(),
                    vtot.as_deref(),
                    util.as_deref(),
                    fan.as_deref(),
                ],
            )?;
        }

        for a in &snap.security_alerts {
            if a.id.trim().is_empty() {
                continue;
            }
            let alert_epoch = if a.epoch_secs > 0 {
                a.epoch_secs
            } else {
                sample_epoch
            };
            let a_ep = (alert_epoch as i64).to_string();
            let pid = a.pid.to_string();
            let ppid = a.ppid.to_string();
            let uid = a.uid.to_string();
            let ack = if a.acknowledged { "true" } else { "false" };
            tx.execute(
                "INSERT INTO observe_security_alerts (
                     id, epoch_secs, machine_id, hostname, rule_id, severity, action,
                     syscall, pid, ppid, uid, comm, exe, cmdline,
                     container_id, target_path, detail, acknowledged
                 ) VALUES (
                     $1, $2::bigint, $3, $4, $5, $6, $7,
                     $8, $9::integer, $10::integer, $11::integer, $12, $13, $14,
                     $15, $16, $17, $18::boolean
                 )
                 ON CONFLICT (id) DO NOTHING",
                &[
                    Some(a.id.as_str()),
                    Some(a_ep.as_str()),
                    Some(machine_id),
                    Some(hostname),
                    Some(a.rule_id.as_str()),
                    Some(a.severity.as_str()),
                    Some(a.action.as_str()),
                    Some(a.syscall.as_str()),
                    Some(pid.as_str()),
                    Some(ppid.as_str()),
                    Some(uid.as_str()),
                    Some(a.comm.as_str()),
                    Some(a.exe.as_str()),
                    Some(a.cmdline.as_str()),
                    a.container_id.as_deref(),
                    a.target_path.as_deref(),
                    Some(a.detail.as_str()),
                    Some(ack),
                ],
            )?;
        }

        let m_lim = (retention.metrics as i64).to_string();
        tx.execute(
            "DELETE FROM observe_metrics WHERE seq <= (
                 SELECT seq FROM observe_metrics ORDER BY seq DESC LIMIT 1 OFFSET $1::bigint
             )",
            &[Some(m_lim.as_str())],
        )?;

        if !snap.network_flows.is_empty() {
            let f_lim = (retention.flows as i64).to_string();
            tx.execute(
                "DELETE FROM observe_flows WHERE seq <= (
                     SELECT seq FROM observe_flows ORDER BY seq DESC LIMIT 1 OFFSET $1::bigint
                 )",
                &[Some(f_lim.as_str())],
            )?;
        }

        if !snap.gpu_metrics.is_empty() {
            let g_lim = (retention.gpus as i64).to_string();
            tx.execute(
                "DELETE FROM observe_gpu_metrics WHERE seq <= (
                     SELECT seq FROM observe_gpu_metrics ORDER BY seq DESC LIMIT 1 OFFSET $1::bigint
                 )",
                &[Some(g_lim.as_str())],
            )?;
        }

        if !snap.security_alerts.is_empty() {
            let a_lim = (retention.alerts as i64).to_string();
            tx.execute(
                "DELETE FROM observe_security_alerts
                 WHERE id IN (
                     SELECT id FROM observe_security_alerts
                     ORDER BY epoch_secs DESC, id DESC
                     OFFSET $1::bigint
                 )",
                &[Some(a_lim.as_str())],
            )?;
        }

        Ok(())
    })
}

fn save_state_sqlite(
    conn_mutex: &Mutex<Connection>,
    now: i64,
    batch: &StateWriteBatch<'_>,
    related: impl FnOnce(Option<&Connection>) -> Result<(), String>,
) -> Result<u64, String> {
    let mut conn = conn_mutex.lock().unwrap_or_else(PoisonError::into_inner);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("begin sqlite tx: {e}"))?;

    related(Some(&tx))?;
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

    if !batch.users.is_empty() {
        tx.execute("DELETE FROM users", [])
            .map_err(|e| format!("clear users: {e}"))?;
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

        if !batch.users.is_empty() {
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
    fn telemetry_upgrade_preserves_old_rows_and_full_sync() {
        let dir = std::env::temp_dir().join(format!("kiri-db-upgrade-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleet.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE machine_telemetry (machine_id TEXT PRIMARY KEY, cpu_pct REAL);
             INSERT INTO machine_telemetry VALUES ('node', 42);",
            )
            .unwrap();
        for _ in 0..2 {
            let db = FleetDb::open(path.clone()).unwrap();
            db.with_sqlite(|conn| {
                let old: f64 = conn.query_row(
                    "SELECT cpu_pct FROM machine_telemetry WHERE machine_id = 'node' AND
                     cpu_temp_c IS NULL AND power_watts IS NULL AND disk_used_pct IS NULL AND rtt_probes_json = '[]'",
                    [], |row| row.get(0),
                ).unwrap();
                assert_eq!(old, 42.0);
                let synchronous: i64 = conn.query_row("PRAGMA synchronous", [], |row| row.get(0)).unwrap();
                assert_eq!(synchronous, 2);
                Ok(())
            }).unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn vm_upgrade_keeps_old_vms() {
        let dir = std::env::temp_dir().join(format!("kiri-db-vm-upgrade-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fleet.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE hypervisor_vms (
                     id TEXT PRIMARY KEY, name TEXT NOT NULL, machine_id TEXT NOT NULL DEFAULT '',
                     guest_os TEXT NOT NULL DEFAULT 'kiri-linux', vcpus INTEGER NOT NULL,
                     memory_mb INTEGER NOT NULL, disk_gb INTEGER NOT NULL,
                     ip_address TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'queued',
                     created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
                 INSERT INTO hypervisor_vms (id, name, vcpus, memory_mb, disk_gb, created_at, updated_at)
                 VALUES ('vm_old', 'old', 2, 2048, 20, 1, 1);",
            )
            .unwrap();
        for _ in 0..2 {
            let db = FleetDb::open(path.clone()).unwrap();
            db.with_sqlite(|conn| {
                let kept: i64 = conn
                    .query_row(
                        "SELECT count(*) FROM hypervisor_vms WHERE id = 'vm_old' AND status_detail = ''
                         AND is_template = 0 AND image_url IS NULL AND iso_url IS NULL AND uefi IS NULL
                         AND ssh_public_key IS NULL AND cloud_init_user_data IS NULL
                         AND network_bridge IS NULL AND gpu_pci_bdf IS NULL AND template_id IS NULL",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(kept, 1);
                let backups: i64 = conn.query_row("SELECT count(*) FROM vm_backups", [], |row| row.get(0)).unwrap();
                assert_eq!(backups, 0);
                Ok(())
            })
            .unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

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
                        } else if last_sql
                            .contains("SELECT rev::text, payload_json FROM fleet_snapshot")
                        {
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

        let url = format!(
            "postgres://kiri:pw@127.0.0.1:{}/fleet?sslmode=disable",
            addr.port()
        );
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

    fn make_test_alert(
        id: &str,
        epoch: u64,
        sev: AlertSeverity,
        act: SecurityAction,
        rule: &str,
    ) -> RuntimeSecurityAlert {
        RuntimeSecurityAlert {
            id: id.into(),
            epoch_secs: epoch,
            machine_id: String::new(),
            hostname: String::new(),
            rule_id: rule.into(),
            severity: sev,
            action: act,
            syscall: "execve".into(),
            pid: 4242,
            ppid: 1,
            uid: 0,
            comm: "sh".into(),
            exe: "/bin/sh".into(),
            cmdline: "sh -c curl evil".into(),
            container_id: Some("ctr-web-1".into()),
            target_path: Some("/etc/shadow".into()),
            detail: format!("rule {rule} matched"),
            acknowledged: false,
        }
    }

    #[test]
    fn sqlite_observe_ingest_filters_dedupe_and_ack_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("kiri-fleet-db-observe-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = FleetDb::open(dir.join("fleet-state.db")).expect("open sqlite db");

        let snap1 = ObserveSnapshot {
            collected_epoch_secs: 1_700_000_100,
            ebpf_active: true,
            collector_mode: "ebpf-cgroup-skb+proc-net".into(),
            security_mode: "enforce".into(),
            host_metrics: HostMetricSample {
                epoch_secs: 1_700_000_100,
                load_1m: 1.25,
                load_5m: 0.90,
                load_15m: 0.75,
                mem_total_kib: 16_000_000,
                mem_used_kib: 6_000_000,
                mem_available_kib: 10_000_000,
                rx_bytes: 120_000,
                tx_bytes: 80_000,
                active_flows: 2,
                dropped_packets: 7,
                running_containers: 5,
                uptime_secs: 3600,
            },
            network_flows: vec![
                NetworkFlow {
                    src_ip: "100.88.0.10".into(),
                    src_port: 51234,
                    dst_ip: "100.88.0.11".into(),
                    dst_port: 6443,
                    proto: "tcp".into(),
                    direction: FlowDirection::Egress,
                    packets: 40,
                    bytes: 32_000,
                    dropped_packets: 0,
                    pid: 1200,
                    process_name: "k3s-agent".into(),
                    container_id: None,
                    verdict: FlowVerdict::Allow,
                    last_seen_epoch_secs: 1_700_000_100,
                },
                NetworkFlow {
                    src_ip: "10.0.0.99".into(),
                    src_port: 44444,
                    dst_ip: "100.88.0.10".into(),
                    dst_port: 22,
                    proto: "udp".into(),
                    direction: FlowDirection::Ingress,
                    packets: 10,
                    bytes: 1_500,
                    dropped_packets: 7,
                    pid: 0,
                    process_name: "kernel".into(),
                    container_id: Some("ctr-net".into()),
                    verdict: FlowVerdict::Drop,
                    last_seen_epoch_secs: 1_700_000_101,
                },
            ],
            gpu_metrics: vec![GpuTelemetrySample {
                bdf: "0000:82:00.0".into(),
                vendor: "NVIDIA".into(),
                model: "H100 PCIe".into(),
                driver: "nvidia".into(),
                temp_celsius: Some(64.5),
                power_watts: Some(285.0),
                power_limit_watts: Some(350.0),
                vram_used_mib: Some(40_960),
                vram_total_mib: Some(81_920),
                utilization_pct: Some(88),
                fan_pct: Some(55),
            }],
            security_alerts: vec![
                make_test_alert(
                    "alrt-1",
                    1_700_000_100,
                    AlertSeverity::Critical,
                    SecurityAction::Blocked,
                    "KIRI-SEC-001",
                ),
                make_test_alert(
                    "alrt-2",
                    1_700_000_105,
                    AlertSeverity::High,
                    SecurityAction::Alerted,
                    "KIRI-SEC-002",
                ),
            ],
            sec_enforced_blocks: 3,
        };

        db.ingest_observe_snapshot("km-1", "gpu-01", &snap1)
            .expect("ingest snap1");

        // Second machine snapshot.
        let snap2 = ObserveSnapshot {
            collected_epoch_secs: 1_700_000_200,
            ebpf_active: false,
            collector_mode: "proc-net".into(),
            security_mode: "audit".into(),
            host_metrics: HostMetricSample {
                epoch_secs: 1_700_000_200,
                load_1m: 0.4,
                active_flows: 1,
                dropped_packets: 0,
                ..Default::default()
            },
            network_flows: vec![],
            gpu_metrics: vec![],
            security_alerts: vec![],
            sec_enforced_blocks: 0,
        };
        db.ingest_observe_snapshot("km-2", "edge-02", &snap2)
            .expect("ingest snap2");

        // Metrics queries + filters.
        let all_m = db.query_observe_metrics(None, None, 100).unwrap();
        assert_eq!(all_m.len(), 2);
        assert_eq!(all_m[0].machine_id, "km-1");
        assert!(all_m[0].ebpf_active);
        assert_eq!(all_m[0].sec_enforced_blocks, 3);
        assert_eq!(all_m[1].machine_id, "km-2");

        let only_km1 = db.query_observe_metrics(Some("km-1"), None, 100).unwrap();
        assert_eq!(only_km1.len(), 1);
        let since_200 = db
            .query_observe_metrics(None, Some(1_700_000_200), 100)
            .unwrap();
        assert_eq!(since_200.len(), 1);
        assert_eq!(since_200[0].hostname, "edge-02");

        // Flow queries + filters.
        let tcp_flows = db
            .query_observe_flows(Some("km-1"), Some("TCP"), Some("allow"), None, 100)
            .unwrap();
        assert_eq!(tcp_flows.len(), 1);
        assert_eq!(tcp_flows[0].flow.dst_port, 6443);

        let drop_flows = db
            .query_observe_flows(None, None, Some("drop"), Some(1_700_000_101), 100)
            .unwrap();
        assert_eq!(drop_flows.len(), 1);
        assert_eq!(drop_flows[0].flow.verdict, FlowVerdict::Drop);
        assert_eq!(drop_flows[0].flow.container_id.as_deref(), Some("ctr-net"));

        // GPU queries.
        let gpus = db.query_observe_gpus(Some("gpu-01"), None, 100).unwrap();
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0].gpu.model, "H100 PCIe");
        assert_eq!(gpus[0].gpu.vram_used_mib, Some(40_960));
        assert_eq!(db.latest_observe_gpus().unwrap().len(), 1);

        // Latest per-machine observe status.
        let latest_status = db.latest_machine_observe_status().unwrap();
        assert_eq!(latest_status.len(), 2);
        assert_eq!(latest_status[0].security_mode, "enforce");
        assert_eq!(latest_status[1].security_mode, "audit");

        // Alert queries, ack, and dedupe preservation.
        let crit = db
            .query_observe_alerts(
                Some("km-1"),
                Some("critical"),
                Some("KIRI-SEC-001"),
                true,
                100,
            )
            .unwrap();
        assert_eq!(crit.len(), 1);
        assert!(!crit[0].acknowledged);

        assert!(!db.ack_observe_alert("alrt-nonexistent").unwrap());
        assert!(db.ack_observe_alert("alrt-1").unwrap());

        // Re-ingesting the same alert ID must NOT overwrite acknowledged=true.
        db.ingest_observe_snapshot("km-1", "gpu-01", &snap1)
            .expect("re-ingest snap1");
        let unacked = db
            .query_observe_alerts(None, None, None, true, 100)
            .unwrap();
        assert_eq!(unacked.len(), 1);
        assert_eq!(unacked[0].id, "alrt-2");

        let all_alerts = db
            .query_observe_alerts(None, None, None, false, 100)
            .unwrap();
        assert_eq!(all_alerts.len(), 2);
        let alrt1 = all_alerts.iter().find(|a| a.id == "alrt-1").unwrap();
        assert!(alrt1.acknowledged);

        // Audit list_all_audit_events + count_audit_events.
        db.append_audit(&AuditEvent {
            epoch_secs: 100,
            actor: "admin".into(),
            action: "A1".into(),
            target: "km-1".into(),
            detail: "first".into(),
        })
        .unwrap();
        db.append_audit(&AuditEvent {
            epoch_secs: 200,
            actor: "admin".into(),
            action: "A2".into(),
            target: "km-2".into(),
            detail: "second".into(),
        })
        .unwrap();
        assert_eq!(db.count_audit_events().unwrap(), 2);
        let listed = db.list_all_audit_events(10).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].action, "A2");
        assert_eq!(listed[1].action, "A1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_observe_pruning_and_per_sync_flow_cap() {
        let dir = std::env::temp_dir().join(format!(
            "kiri-fleet-db-observe-prune-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = FleetDb::open(dir.join("fleet-state.db")).expect("open sqlite db");

        // 1. Per-sync flow cap: 300 flows in one snapshot -> at most 256 stored.
        let mut many_flows = Vec::with_capacity(300);
        for i in 0..300u16 {
            many_flows.push(NetworkFlow {
                src_ip: "100.88.0.10".into(),
                src_port: 10_000 + i,
                dst_ip: "100.88.0.20".into(),
                dst_port: 443,
                proto: "tcp".into(),
                direction: FlowDirection::Egress,
                packets: 1,
                bytes: 64,
                dropped_packets: 0,
                pid: 100,
                process_name: "app".into(),
                container_id: None,
                verdict: FlowVerdict::Allow,
                last_seen_epoch_secs: 1_700_000_000 + u64::from(i),
            });
        }
        let big_snap = ObserveSnapshot {
            collected_epoch_secs: 1_700_000_500,
            ebpf_active: true,
            collector_mode: "ebpf".into(),
            security_mode: "audit".into(),
            host_metrics: HostMetricSample {
                epoch_secs: 1_700_000_500,
                ..Default::default()
            },
            network_flows: many_flows,
            gpu_metrics: vec![],
            security_alerts: vec![],
            sec_enforced_blocks: 0,
        };
        db.ingest_observe_snapshot("km-cap", "cap-node", &big_snap)
            .expect("ingest capped flows");
        let stored_flows = db
            .query_observe_flows(Some("km-cap"), None, None, None, 1000)
            .unwrap();
        assert_eq!(stored_flows.len(), MAX_FLOWS_PER_SYNC);

        // 2. Bounded retention pruning across all 4 tables.
        let limits = ObserveRetention {
            metrics: 3,
            flows: 4,
            gpus: 3,
            alerts: 2,
        };
        for i in 1..=6u64 {
            let snap = ObserveSnapshot {
                collected_epoch_secs: 1_700_001_000 + i,
                ebpf_active: true,
                collector_mode: "ebpf".into(),
                security_mode: "enforce".into(),
                host_metrics: HostMetricSample {
                    epoch_secs: 1_700_001_000 + i,
                    ..Default::default()
                },
                network_flows: vec![NetworkFlow {
                    src_ip: "100.88.0.10".into(),
                    src_port: 20_000 + i as u16,
                    dst_ip: "100.88.0.30".into(),
                    dst_port: 80,
                    proto: "tcp".into(),
                    direction: FlowDirection::Egress,
                    packets: i,
                    bytes: i * 100,
                    dropped_packets: 0,
                    pid: 500,
                    process_name: "curl".into(),
                    container_id: None,
                    verdict: FlowVerdict::Allow,
                    last_seen_epoch_secs: 1_700_001_000 + i,
                }],
                gpu_metrics: vec![GpuTelemetrySample {
                    bdf: "0000:01:00.0".into(),
                    vendor: "AMD".into(),
                    model: "MI300X".into(),
                    driver: "amdgpu".into(),
                    temp_celsius: Some(50.0 + i as f32),
                    power_watts: Some(300.0),
                    power_limit_watts: Some(750.0),
                    vram_used_mib: Some(1024 * i),
                    vram_total_mib: Some(196_608),
                    utilization_pct: Some(50),
                    fan_pct: None,
                }],
                security_alerts: vec![make_test_alert(
                    &format!("alrt-p-{i}"),
                    1_700_001_000 + i,
                    AlertSeverity::High,
                    SecurityAction::Blocked,
                    "KIRI-SEC-009",
                )],
                sec_enforced_blocks: i,
            };
            db.ingest_observe_snapshot_with_retention("km-p", "prune-node", &snap, limits)
                .expect("ingest with tight limits");
        }

        let metrics = db.query_observe_metrics(None, None, 100).unwrap();
        assert_eq!(metrics.len(), 3);
        assert_eq!(metrics[0].sample.epoch_secs, 1_700_001_004);
        assert_eq!(metrics[2].sample.epoch_secs, 1_700_001_006);

        let flows = db.query_observe_flows(None, None, None, None, 100).unwrap();
        assert_eq!(flows.len(), 4);
        assert_eq!(flows[0].flow.last_seen_epoch_secs, 1_700_001_006);

        let gpus = db.query_observe_gpus(None, None, 100).unwrap();
        assert_eq!(gpus.len(), 3);
        assert_eq!(gpus[0].epoch_secs, 1_700_001_004);
        assert_eq!(gpus[2].epoch_secs, 1_700_001_006);

        let alerts = db
            .query_observe_alerts(None, None, None, false, 100)
            .unwrap();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].id, "alrt-p-6");
        assert_eq!(alerts[1].id, "alrt-p-5");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
