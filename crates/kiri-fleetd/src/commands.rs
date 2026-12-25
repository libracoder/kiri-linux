//! Commands the controller asks nodes to run, and what became of them.
//!
//! A command stays `queued` until the node itself says otherwise, so the console never shows work
//! as done that no node has confirmed. There are two ways out of the queue:
//!
//! - **Node API**: `reboot`, `rollback` and certificate renewal are requests every Kiri Linux node
//!   already serves on its mTLS API (`:7443`). When the node checks in, the controller calls it with
//!   an admin certificate from the fleet CA, and the node's answer settles the command.
//! - **Check-in**: everything else (`cordon`, `uncordon`, `drain`, `poweroff` and VM work) is listed in
//!   `pending_commands` of the `/v1/machines/sync` response. The agent reports back in
//!   `command_results` of its next sync. It must report `running` before it starts something that
//!   takes the node down: a command is sent again on every sync until it is acknowledged.
//!
//! A command nobody confirms expires, so an old power-off cannot run weeks later.

use crate::state::{FleetStateData, FleetStore, now_epoch_secs, random_hex};
use kiri_node_proto::fleet::{AuditEvent, MachineState, MachineSyncResponse};
use kiri_node_proto::{ClientRole, Request, Response, Slot, read_frame, tls, write_frame};
use ring::rand::SystemRandom;
use rusqlite::params;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// TCP port of the mTLS node API served by `kiri-initd`.
pub const NODE_API_PORT: u16 = 7443;
/// How long a command waits for a node before it expires.
pub const QUEUE_TTL_SECS: u64 = 15 * 60;
/// How long a node that accepted a command has to finish it.
pub const RUN_TTL_SECS: u64 = 60 * 60;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const RPC_TIMEOUT: Duration = Duration::from_secs(20);
/// Finished commands kept as history, across the fleet.
const MAX_FINISHED: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CommandKind {
    Machine,
    Vm,
    CertRenew,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CommandStatus {
    /// Not confirmed by the node yet.
    Queued,
    /// The node accepted it.
    Running,
    Completed,
    Failed,
    /// The node did not confirm it in time.
    Expired,
}

impl CommandStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Expired => "expired",
        }
    }

    pub fn is_open(self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }
}

/// The virtual machine a VM command is about, with everything a host needs to create it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmCommandSpec {
    pub vm_id: String,
    pub name: String,
    pub guest_os: String,
    pub vcpus: u32,
    pub memory_mb: u64,
    pub disk_gb: u64,
    #[serde(default)]
    pub ip_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_name: Option<String>,
    /// Cloud image (qcow2 or raw) the disk starts from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    /// ISO in the VM's CD-ROM drive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<String>,
    /// Sent with `create` only, and forgotten once the command is settled: it may hold passwords.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_init_user_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_bridge: Option<String>,
    /// The host decides when this is not set: UEFI on arm64, BIOS on x86.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uefi: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_pci_bdf: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_template: bool,
    /// The VM a `clone` copies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_vm_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub full_clone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
    /// Checksum the host must find before it restores a backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeCommand {
    pub id: String,
    pub machine_id: String,
    pub kind: CommandKind,
    pub action: String,
    #[serde(default)]
    pub vm: Option<VmCommandSpec>,
    /// VM status to go back to when the command does not succeed.
    #[serde(default)]
    pub revert_status: String,
    pub status: CommandStatus,
    #[serde(default)]
    pub detail: String,
    pub actor: String,
    pub created_at: u64,
    /// First time the command was included in a sync response.
    #[serde(default)]
    pub sent_at: Option<u64>,
    #[serde(default)]
    pub started_at: Option<u64>,
    #[serde(default)]
    pub finished_at: Option<u64>,
}

impl NodeCommand {
    /// Whether the controller delivers this over the node's mTLS API instead of on check-in.
    fn uses_node_api(&self) -> bool {
        match self.kind {
            CommandKind::CertRenew => true,
            CommandKind::Machine => matches!(self.action.as_str(), "reboot" | "rollback"),
            CommandKind::Vm => false,
        }
    }

    fn vm_id(&self) -> Option<&str> {
        self.vm.as_ref().map(|v| v.vm_id.as_str())
    }

    /// Whether one of the two changes a VM the other one works on. Any number of clones may be
    /// made of the same VM at once.
    fn shares_vm_with(&self, vm: &VmCommandSpec) -> bool {
        self.vm.as_ref().is_some_and(|mine| {
            mine.vm_id == vm.vm_id
                || mine.source_vm_id.as_ref() == Some(&vm.vm_id)
                || vm.source_vm_id.as_ref() == Some(&mine.vm_id)
        })
    }

    fn finish(&mut self, status: CommandStatus, detail: impl Into<String>, now: u64) {
        self.status = status;
        self.detail = detail.into();
        self.finished_at = Some(now);
        if let Some(vm) = &mut self.vm {
            vm.cloud_init_user_data = None;
        }
    }
}

/// A command as the agent sees it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingNodeCommand {
    pub id: String,
    pub kind: CommandKind,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<VmCommandSpec>,
    pub expires_epoch_secs: u64,
}

/// What an agent reports about one command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeCommandResult {
    pub id: String,
    /// `running`, `completed` or `failed`.
    pub status: CommandStatus,
    #[serde(default)]
    pub detail: String,
    /// Address of a VM the host just created or started.
    #[serde(default)]
    pub ip_address: Option<String>,
    /// Size of a VM snapshot or backup the host just took.
    #[serde(default)]
    pub size_mb: Option<u64>,
    /// Checksum of a backup the host just took.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Whether a VM's process is alive on its host.
#[derive(Debug, Clone, Deserialize)]
pub struct VmLiveState {
    pub vm_id: String,
    pub running: bool,
}

/// Fields this controller reads from a sync request on top of `MachineSyncRequest`.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct SyncCommandResults {
    #[serde(default)]
    pub(crate) command_results: Vec<NodeCommandResult>,
    /// Left out by agents that do not know it, and by hosts without VMs.
    #[serde(default)]
    pub(crate) vm_states: Vec<VmLiveState>,
}

/// `MachineSyncResponse` plus the commands waiting for this node. Agents that do not know the
/// extra field ignore it.
#[derive(Debug, Serialize)]
pub(crate) struct SyncResponseWithCommands {
    #[serde(flatten)]
    pub(crate) sync: MachineSyncResponse,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) pending_commands: Vec<PendingNodeCommand>,
}

/// A request to add a command to the queue.
pub(crate) struct NewCommand<'a> {
    pub(crate) machine_id: &'a str,
    pub(crate) kind: CommandKind,
    pub(crate) action: &'a str,
    pub(crate) vm: Option<VmCommandSpec>,
    pub(crate) revert_status: &'a str,
}

/// A settled command and the VM facts its result carried.
struct Settled {
    command: NodeCommand,
    ip_address: Option<String>,
    size_mb: Option<u64>,
    sha256: Option<String>,
}

impl From<&NodeCommand> for Settled {
    fn from(command: &NodeCommand) -> Self {
        Self { command: command.clone(), ip_address: None, size_mb: None, sha256: None }
    }
}

/// Closes commands that ran out of time or whose node is gone, and trims old history.
fn expire_locked(data: &mut FleetStateData, now: u64) -> Vec<Settled> {
    let mut settled = Vec::new();
    for cmd in data.commands.iter_mut().filter(|c| c.status.is_open()) {
        let gone = data
            .machines
            .get(&cmd.machine_id)
            .is_none_or(|m| m.machine.state == MachineState::Revoked);
        if gone {
            cmd.finish(CommandStatus::Failed, "The node was removed from the fleet.", now);
        } else if cmd.status == CommandStatus::Queued && now >= cmd.created_at + QUEUE_TTL_SECS {
            let detail = match (cmd.uses_node_api(), cmd.sent_at) {
                (true, _) if !cmd.detail.is_empty() => format!("Not delivered in 15 minutes. {}", cmd.detail),
                (false, Some(_)) => {
                    "Sent, but the node did not confirm it in 15 minutes. Its agent may not support this command."
                        .to_string()
                }
                _ => "The node did not check in within 15 minutes.".to_string(),
            };
            cmd.finish(CommandStatus::Expired, detail, now);
        } else if cmd.status == CommandStatus::Running
            && now >= cmd.started_at.unwrap_or(cmd.created_at) + RUN_TTL_SECS
        {
            cmd.finish(CommandStatus::Expired, "The node accepted this but never said it finished.", now);
        } else {
            continue;
        }
        settled.push(Settled::from(&*cmd));
    }
    let finished = data.commands.iter().filter(|c| !c.status.is_open()).count();
    let mut drop = finished.saturating_sub(MAX_FINISHED);
    data.commands.retain(|c| {
        let old = drop > 0 && !c.status.is_open();
        drop -= usize::from(old);
        !old
    });
    settled
}

/// An open mTLS connection to a node's API.
struct NodeApi(StreamOwned<ClientConnection, TcpStream>);

impl NodeApi {
    fn send(&mut self, req: &Request) -> Result<(), String> {
        write_frame(&mut self.0, req).map_err(|e| e.to_string())
    }
    fn receive(&mut self) -> Result<Response, String> {
        read_frame(&mut self.0).map_err(|e| e.to_string())
    }
}

/// Where to reach a node and who it must prove to be.
#[derive(Clone)]
struct NodeTarget {
    hostname: String,
    mesh_ip: String,
    lan_ip: Option<String>,
}

fn updates_cordon(kind: CommandKind, action: &str) -> bool {
    kind == CommandKind::Machine && matches!(action, "cordon" | "drain" | "uncordon")
}

impl FleetStore {
    /// Adds a command for an approved node. Fails when the same work is already waiting.
    pub(crate) fn enqueue_command(&self, new: NewCommand<'_>, actor: &str) -> Result<NodeCommand, (u16, String)> {
        if self.db().is_postgres() && updates_cordon(new.kind, new.action) {
            return Err((501, format!("{} requires SQLite inventory and is unavailable on PostgreSQL", new.action)));
        }
        self.settle_commands()?;
        let now = now_epoch_secs();
        let mut current = self.lock_state();
        let hostname = match current.machines.get(new.machine_id) {
            None => return Err((404, format!("machine '{}' not found", new.machine_id))),
            Some(m) if m.machine.state == MachineState::Revoked => {
                return Err((409, format!("{} is revoked", m.machine.hostname)));
            }
            Some(m) if m.machine.state == MachineState::Pending => {
                return Err((409, format!("{} is waiting for approval", m.machine.hostname)));
            }
            Some(m) => m.machine.hostname.clone(),
        };
        if let Some(open) = current.commands.iter().find(|c| {
            c.status.is_open()
                && c.machine_id == new.machine_id
                && c.kind == new.kind
                && new.vm.as_ref().map_or(c.action == new.action, |vm| c.shares_vm_with(vm))
        }) {
            let about = open.vm.as_ref().map_or(hostname.as_str(), |v| v.name.as_str());
            return Err((409, format!("{} is already {} for {about}", open.action, open.status.as_str())));
        }
        let command = NodeCommand {
            id: format!("cmd_{}", random_hex(&SystemRandom::new(), 8).map_err(|e| (500, e.to_string()))?),
            machine_id: new.machine_id.to_string(),
            kind: new.kind,
            action: new.action.to_string(),
            vm: new.vm,
            revert_status: new.revert_status.to_string(),
            status: CommandStatus::Queued,
            detail: String::new(),
            actor: actor.to_string(),
            created_at: now,
            sent_at: None,
            started_at: None,
            finished_at: None,
        };
        let (audit, target, about) = match (command.kind, &command.vm) {
            (CommandKind::Machine, _) => ("MACHINE_ACTION", command.machine_id.clone(), hostname),
            (CommandKind::CertRenew, _) => ("CERT_ROTATE", format!("cert-node-{}", command.machine_id), hostname),
            (CommandKind::Vm, Some(vm)) => ("VM_ACTION", vm.vm_id.clone(), format!("VM {} on {hostname}", vm.name)),
            (CommandKind::Vm, None) => ("VM_ACTION", command.machine_id.clone(), hostname),
        };
        let mut next = current.clone();
        next.commands.push(command.clone());
        let event = AuditEvent {
            epoch_secs: now,
            actor: actor.into(),
            action: audit.into(),
            target,
            detail: format!("Queued {} for {about} ({})", command.action, command.id),
        };
        self.commit_staged(&mut current, next, &[event], |_| Ok(()))?;
        Ok(command)
    }

    /// The commands of one kind for a machine, newest first.
    pub(crate) fn commands_for(&self, machine_id: &str, kind: CommandKind) -> Vec<NodeCommand> {
        let data = self.lock_state();
        let mut out: Vec<_> = data
            .commands
            .iter()
            .filter(|c| c.machine_id == machine_id && c.kind == kind)
            .cloned()
            .collect();
        out.reverse();
        out
    }

    /// Closes commands that expired. Called wherever command state is read.
    pub(crate) fn settle_commands(&self) -> Result<(), (u16, String)> {
        let mut current = self.lock_state();
        if !current.commands.iter().any(|c| c.status.is_open()) {
            return Ok(());
        }
        let mut data = current.clone();
        let settled = expire_locked(&mut data, now_epoch_secs());
        if settled.is_empty() {
            return Ok(());
        }
        self.finish_settled(&mut current, data, settled)
    }

    fn finish_settled(
        &self,
        current: &mut FleetStateData,
        next: FleetStateData,
        settled: Vec<Settled>,
    ) -> Result<(), (u16, String)> {
        let mut events = Vec::new();
        for s in settled.iter().filter(|s| !s.command.status.is_open()) {
            let c = &s.command;
            let detail = format!("{} {} ({}). {}", c.action, c.status.as_str(), c.id, c.detail);
            events.push(AuditEvent {
                epoch_secs: now_epoch_secs(),
                actor: "kiri-fleetd".into(),
                action: "COMMAND_RESULT".into(),
                target: c.vm_id().unwrap_or(&c.machine_id).to_string(),
                detail: detail.trim_end().into(),
            });
        }
        self.commit_staged(current, next, &events, |conn| {
            for s in &settled {
                Self::apply_effect(conn, s)?;
            }
            Ok(())
        })
    }

    /// Updates inventory in the transaction that records the node's result.
    fn apply_effect(conn: Option<&rusqlite::Connection>, s: &Settled) -> Result<(), String> {
        let inventory = || conn.ok_or_else(|| "command inventory requires SQLite".to_string());
        let c = &s.command;
        let ok = c.status == CommandStatus::Completed;
        let now = now_epoch_secs() as i64;
        if ok && updates_cordon(c.kind, &c.action) {
            return inventory()?
                .execute(
                    "INSERT INTO machine_telemetry (machine_id, cordoned, updated_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT(machine_id) DO UPDATE SET cordoned = excluded.cordoned",
                    params![c.machine_id, i64::from(c.action != "uncordon"), now],
                )
                .map(|_| ())
                .map_err(|e| e.to_string());
        }
        let Some(vm) = &c.vm else { return Ok(()) };
        let conn = inventory()?;
        let run = |sql: &str, args: &[&dyn rusqlite::ToSql]| match conn.execute(sql, args).map_err(|e| e.to_string())? {
            1 => Ok(()),
            _ => Err(format!("missing inventory row for command {}", c.id)),
        };
        let clear_related = |sql: &str| {
            conn.execute(sql, params![vm.vm_id])
                .map(|_| ())
                .map_err(|e| e.to_string())
        };
        if let Some(snap) = &vm.snapshot_id {
            return match (c.action.as_str(), c.status) {
                (_, CommandStatus::Queued | CommandStatus::Running) => Ok(()),
                ("snapshot-delete", CommandStatus::Completed) => run("DELETE FROM vm_snapshots WHERE id = ?1", &[snap]),
                ("snapshot-delete", _) => run(
                    "UPDATE vm_snapshots SET status = ?1 WHERE id = ?2",
                    &[&c.revert_status, snap],
                ),
                (_, CommandStatus::Completed) => run(
                    "UPDATE vm_snapshots SET status = 'ready', size_mb = ?1 WHERE id = ?2",
                    &[&s.size_mb.map(|n| n as i64), snap],
                ),
                _ => run("UPDATE vm_snapshots SET status = 'failed' WHERE id = ?1", &[snap]),
            };
        }
        if let Some(backup) = vm.backup_id.as_ref().filter(|_| c.action != "backup-restore") {
            return match (c.action.as_str(), c.status) {
                (_, CommandStatus::Queued | CommandStatus::Running) => Ok(()),
                ("backup-delete", CommandStatus::Completed) => run("DELETE FROM vm_backups WHERE id = ?1", &[backup]),
                ("backup-delete", _) => run(
                    "UPDATE vm_backups SET status = ?1, detail = ?2 WHERE id = ?3",
                    &[&c.revert_status, &c.detail, backup],
                ),
                (_, CommandStatus::Completed) => run(
                    "UPDATE vm_backups SET status = 'ready', detail = ?1, size_mb = ?2, sha256 = ?3
                     WHERE id = ?4",
                    &[&c.detail, &s.size_mb.map(|n| n as i64), &s.sha256, backup],
                ),
                _ => run(
                    "UPDATE vm_backups SET status = 'failed', detail = ?1 WHERE id = ?2",
                    &[&c.detail, backup],
                ),
            };
        }
        if ok && c.action == "backup-restore" {
            // The snapshots were in the disk that is gone, and the new one stands on its own.
            clear_related("DELETE FROM vm_snapshots WHERE vm_id = ?1")?;
            run(
                "UPDATE hypervisor_vms SET template_id = NULL WHERE id = ?1",
                &[&vm.vm_id],
            )?;
        }
        if ok && c.action == "resize" {
            // The detail says when the host starts using it.
            return run(
                "UPDATE hypervisor_vms SET vcpus = ?1, memory_mb = ?2, disk_gb = ?3, iso_url = ?4,
                        network_bridge = ?5, uefi = ?6, gpu_pci_bdf = ?7, is_template = ?8,
                        status = ?9, status_detail = ?10, updated_at = ?11
                 WHERE id = ?12",
                &[
                    &vm.vcpus,
                    &(vm.memory_mb as i64),
                    &(vm.disk_gb as i64),
                    &vm.iso_url,
                    &vm.network_bridge,
                    &vm.uefi,
                    &vm.gpu_pci_bdf,
                    &vm.is_template,
                    &c.revert_status,
                    &c.detail,
                    &now,
                    &vm.vm_id,
                ],
            );
        }
        if ok && c.action == "delete" {
            clear_related("DELETE FROM vm_snapshots WHERE vm_id = ?1")?;
            clear_related("DELETE FROM vm_backups WHERE vm_id = ?1")?;
            clear_related("DELETE FROM vm_console_tickets WHERE vm_id = ?1")?;
            return run("DELETE FROM hypervisor_vms WHERE id = ?1", &[&vm.vm_id]);
        }
        let (status, detail) = match c.status {
            CommandStatus::Queued => return Ok(()),
            CommandStatus::Running if c.action == "create" => ("starting", ""),
            CommandStatus::Running if c.action == "clone" => ("cloning", ""),
            CommandStatus::Running => return Ok(()),
            CommandStatus::Completed
                if matches!(c.action.as_str(), "stop" | "clone" | "backup-restore") || vm.is_template =>
            {
                ("stopped", "")
            }
            CommandStatus::Completed => ("running", ""),
            CommandStatus::Failed | CommandStatus::Expired => (c.revert_status.as_str(), c.detail.as_str()),
        };
        run(
            "UPDATE hypervisor_vms SET status = ?1, status_detail = ?2, updated_at = ?3,
                    ip_address = COALESCE(?4, ip_address)
             WHERE id = ?5",
            &[&status, &detail, &now, &s.ip_address, &vm.vm_id],
        )
    }

    /// Shows VMs as their host found them, for guests that shut down or crashed on their own. VMs
    /// with an open command are left to that command.
    pub(crate) fn reconcile_vm_states(&self, machine_id: &str, states: &[VmLiveState]) -> Result<(), String> {
        if states.is_empty() {
            return Ok(());
        }
        let busy: BTreeSet<String> = self
            .lock_state()
            .commands
            .iter()
            .filter(|c| c.status.is_open() && c.machine_id == machine_id)
            .filter_map(|c| c.vm_id().map(str::to_string))
            .collect();
        self.db().with_sqlite(|conn| {
            let mut update = conn
                .prepare(
                    "UPDATE hypervisor_vms SET status = ?1, status_detail = ?2, updated_at = ?3
                     WHERE id = ?4 AND machine_id = ?5 AND status = ?6",
                )
                .map_err(|e| e.to_string())?;
            for vm in states.iter().filter(|vm| !busy.contains(&vm.vm_id)) {
                let (now, shown, detail) = if vm.running {
                    ("running", "stopped", "")
                } else {
                    ("stopped", "running", "It is no longer running on its host.")
                };
                update
                    .execute(params![now, detail, now_epoch_secs() as i64, vm.vm_id, machine_id, shown])
                    .map_err(|e| e.to_string())?;
            }
            Ok(())
        })
    }

    /// Takes a node's reports, then returns the commands it should run now. `uptime_secs` is what
    /// the node sent in this sync; it is how a reboot is known to have happened.
    pub(crate) fn sync_commands(
        &self,
        machine_id: &str,
        results: Vec<NodeCommandResult>,
        uptime_secs: u64,
    ) -> Result<Vec<PendingNodeCommand>, (u16, String)> {
        let now = now_epoch_secs();
        let mut current = self.lock_state();
        if !current
            .commands
            .iter()
            .any(|c| c.machine_id == machine_id && c.status.is_open())
        {
            return Ok(Vec::new());
        }
        let mut data = current.clone();
        let mut settled = Vec::new();
        for r in results {
            let Some(c) = data
                .commands
                .iter_mut()
                .find(|c| c.id == r.id && c.machine_id == machine_id && c.status.is_open() && !c.uses_node_api())
            else {
                continue;
            };
            let detail: String = r.detail.chars().filter(|c| !c.is_control()).take(500).collect();
            match r.status {
                CommandStatus::Running if c.status == CommandStatus::Queued => {
                    c.status = CommandStatus::Running;
                    c.started_at = Some(now);
                    c.detail = detail;
                }
                CommandStatus::Completed | CommandStatus::Failed => c.finish(r.status, detail, now),
                _ => continue,
            }
            settled.push(Settled {
                command: c.clone(),
                ip_address: r.ip_address.filter(|ip| ip.parse::<IpAddr>().is_ok()),
                size_mb: r.size_mb,
                sha256: r
                    .sha256
                    .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                    .map(|h| h.to_ascii_lowercase()),
            });
        }
        for c in data.commands.iter_mut().filter(|c| {
            c.machine_id == machine_id
                && c.kind == CommandKind::Machine
                && c.action == "reboot"
                && c.status == CommandStatus::Running
        }) {
            // Booted after the node accepted the reboot. The node sends whole seconds, hence the slack.
            let since = now.saturating_sub(c.started_at.unwrap_or(now));
            if uptime_secs > 0 && uptime_secs <= since + 2 && since > 0 {
                c.finish(CommandStatus::Completed, "The node restarted and checked in again.", now);
                settled.push(Settled::from(&*c));
            }
        }
        settled.extend(expire_locked(&mut data, now));

        let mut pending = Vec::new();
        let mut newly_sent = false;
        let mut call_node_api = false;
        for c in data
            .commands
            .iter_mut()
            .filter(|c| c.machine_id == machine_id && c.status == CommandStatus::Queued)
        {
            if c.uses_node_api() {
                call_node_api = true;
                continue;
            }
            if c.sent_at.is_none() {
                c.sent_at = Some(now);
                c.detail = "Sent to the node, which has not confirmed it yet.".into();
                newly_sent = true;
            }
            pending.push(PendingNodeCommand {
                id: c.id.clone(),
                kind: c.kind,
                action: c.action.clone(),
                vm: c.vm.clone(),
                expires_epoch_secs: c.created_at + QUEUE_TTL_SECS,
            });
        }
        if newly_sent || !settled.is_empty() {
            self.finish_settled(&mut current, data, settled)?;
        }
        drop(current);
        if call_node_api && let Some(store) = self.this.upgrade() {
            let id = machine_id.to_string();
            std::thread::spawn(move || store.call_node_api(&id));
        }
        Ok(pending)
    }

    /// Delivers the queued node API commands of one machine, in order. One caller at a time per node.
    fn call_node_api(&self, machine_id: &str) {
        let busy = || self.dispatching.lock().unwrap_or_else(PoisonError::into_inner);
        if !busy().insert(machine_id.to_string()) {
            return;
        }
        while let Some((command, target)) = self.next_node_api_command(machine_id) {
            if let Err(why) = self.deliver_over_node_api(&command, &target) {
                // Nothing was sent, so it stays queued for the next check-in.
                self.update_command(&command.id, None, |c, _| {
                    c.detail = format!("Could not reach the node API: {why}")
                });
                break;
            }
        }
        busy().remove(machine_id);
    }

    fn next_node_api_command(&self, machine_id: &str) -> Option<(NodeCommand, NodeTarget)> {
        let data = self.lock_state();
        let m = &data.machines.get(machine_id)?.machine;
        if matches!(m.state, MachineState::Revoked | MachineState::Pending) {
            return None;
        }
        let command = data
            .commands
            .iter()
            .find(|c| c.machine_id == machine_id && c.status == CommandStatus::Queued && c.uses_node_api())?;
        let target = NodeTarget {
            hostname: m.hostname.clone(),
            mesh_ip: m.mesh_ip.clone(),
            lan_ip: m.lan_ip.clone(),
        };
        Some((command.clone(), target))
    }

    /// Return false only on a persistence failure. A command already settled
    /// by a concurrent check-in needs no further write.
    fn update_command(
        &self,
        id: &str,
        rotated_cert: Option<String>,
        change: impl FnOnce(&mut NodeCommand, u64),
    ) -> bool {
        let now = now_epoch_secs();
        let mut current = self.lock_state();
        let mut data = current.clone();
        let Some(c) = data.commands.iter_mut().find(|c| c.id == id && c.status.is_open()) else {
            return true;
        };
        let before = (c.status, c.detail.clone());
        change(c, now);
        if before == (c.status, c.detail.clone()) {
            return true;
        }
        if let Some(cert) = rotated_cert
            && let Some(machine) = data.machines.get_mut(&c.machine_id)
        {
            machine.node_cert_pem = Some(cert);
            machine.node_cert_rotated_at = Some(now);
        }
        let settled = Settled::from(&*c);
        if let Err((_, e)) = self.finish_settled(&mut current, data, vec![settled]) {
            eprintln!("[kiri-fleetd] warn: could not record command {id}: {e}");
            return false;
        }
        true
    }

    /// Runs one command on the node. `Err` means nothing was sent.
    fn deliver_over_node_api(&self, command: &NodeCommand, target: &NodeTarget) -> Result<(), String> {
        let mut api = self.connect_node_api(target)?;
        let mut new_cert = None;
        let request = match (command.kind, command.action.as_str()) {
            (CommandKind::CertRenew, _) => {
                let (cert, key) = self
                    .issue_machine_cert(
                        &command.machine_id,
                        &target.hostname,
                        &target.mesh_ip,
                        target.lan_ip.as_deref(),
                    )
                    .map_err(|(_, e)| e)?;
                new_cert = Some(cert.clone());
                Request::RotateCerts {
                    ca_cert_pem: Some(self.ca_cert_pem().to_string()),
                    node_cert_pem: cert,
                    node_key_pem: key,
                }
            }
            (_, "rollback") => Request::Rollback,
            _ => Request::Reboot,
        };

        // Claimed before it is sent: a lost answer must never make the node do it twice.
        let mut claimed = false;
        let saved = self.update_command(&command.id, None, |c, now| {
            if c.status == CommandStatus::Queued {
                c.status = CommandStatus::Running;
                c.started_at = Some(now);
                c.detail = "Sent to the node.".into();
                claimed = true;
            }
        });
        if !claimed {
            return Ok(());
        }

        if !saved {
            return Err("could not persist command claim".into());
        }
        let answer = api.send(&request).and_then(|()| api.receive());
        drop(api);
        drop(request);
        let rotated_cert = new_cert.filter(|_| matches!(answer, Ok(Response::CertsRotated)));
        let record_answer = |c: &mut NodeCommand, now| match &answer {
            Ok(Response::Rebooting) => {
                c.detail = "The node accepted the reboot. Waiting for it to check in again.".into();
            }
            Ok(Response::RolledBack { active_slot, image }) => {
                let slot = if *active_slot == Slot::A { "A" } else { "B" };
                c.finish(CommandStatus::Completed, format!("The node switched to slot {slot} ({image})."), now);
            }
            Ok(Response::CertsRotated) => {
                c.finish(CommandStatus::Completed, "The node installed its new certificate.", now);
            }
            Ok(Response::Error { message }) => {
                c.finish(CommandStatus::Failed, format!("The node refused: {message}"), now);
            }
            Ok(_) => c.finish(CommandStatus::Failed, "The node sent an answer that does not fit.", now),
            Err(_) if c.action == "reboot" => {
                c.detail = "The node closed the connection. Waiting for it to check in again.".into();
            }
            Err(e) => c.finish(
                CommandStatus::Failed,
                format!("The connection broke before the node answered, so it may or may not have run: {e}"),
                now,
            ),
        };

        // Retry only the database write. Never resend an acknowledged operation or
        // sleep with the state lock held. Each attempt starts from the latest snapshot.
        let started = std::time::Instant::now();
        let mut backoff = Duration::from_millis(100);
        while !self.update_command(&command.id, rotated_cert.clone(), record_answer) {
            if started.elapsed() >= Duration::from_secs(RUN_TTL_SECS) {
                eprintln!("[kiri-fleetd] error: could not save node answer for {} before expiry", command.id);
                break;
            }
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
        Ok(())
    }

    /// Opens the node API on the LAN address, then the mesh address. The certificate must name the
    /// node's mesh IP, which the fleet CA gives to one node only, so another node cannot answer.
    fn connect_node_api(&self, target: &NodeTarget) -> Result<NodeApi, String> {
        let (cert, key) =
            tls::issue_client_cert(self.ca_cert_pem(), &self.ca_key_pem, "kiri-fleetd", ClientRole::Admin)
                .map_err(|e| e.to_string())?;
        let config =
            tls::client_config_from_pem(self.ca_cert_pem(), &cert, &key).map_err(|e| e.to_string())?;
        let mesh: IpAddr = target.mesh_ip.parse().map_err(|_| "the node has no mesh IP".to_string())?;
        let lan = target.lan_ip.as_deref().and_then(|ip| ip.trim().parse::<IpAddr>().ok());
        let port = self.node_api_port.load(Ordering::Relaxed);
        let mut last = String::new();
        for ip in lan.into_iter().chain([mesh]) {
            let addr = SocketAddr::new(ip, port);
            let opened = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
                .map_err(|e| e.to_string())
                .and_then(|mut tcp| {
                    let _ = tcp.set_read_timeout(Some(RPC_TIMEOUT));
                    let _ = tcp.set_write_timeout(Some(RPC_TIMEOUT));
                    let mut conn = ClientConnection::new(config.clone(), ServerName::IpAddress(mesh.into()))
                        .map_err(|e| e.to_string())?;
                    while conn.is_handshaking() {
                        conn.complete_io(&mut tcp).map_err(|e| e.to_string())?;
                    }
                    Ok(NodeApi(StreamOwned::new(conn, tcp)))
                });
            match opened {
                Ok(api) => return Ok(api),
                Err(e) => last = format!("{addr}: {e}"),
            }
        }
        Err(last)
    }
}
