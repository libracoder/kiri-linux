//! Deterministic scheduling, reconciliation, and rollout state machine for Kiri Stacks.
//!
//! Pure logic only: zero wall-clock reads, zero filesystem or network I/O, and
//! strictly deterministic tie-breaking (`BTreeMap` / `BTreeSet` ordered by IDs).
//! Phase 1 drives this inside `kiri-fleetd`'s SQLite transactions; Phase 2 can
//! plug Raft consensus underneath the exact same `StackStateMachine` trait.

use std::collections::{BTreeMap, BTreeSet};

use kiri_stacks_proto::{PROTOCOL_VERSION, check_protocol_version};

mod apply;
mod cron;
mod reconcile;
mod redact;
mod routing;
mod scheduler;
mod state;
mod stop_first;
#[cfg(test)]
mod tests;

pub use state::*;

/// Deterministic state machine contract for Kiri Stacks.
pub trait StackStateMachine {
    /// Applies one authoritative command at logical timestamp `now_ms`,
    /// returning the deterministic side effects to dispatch.
    fn apply(&mut self, now_ms: u64, command: Command) -> Result<Vec<Effect>, ApplyError>;

    /// Returns a complete serializable snapshot of current cluster state.
    fn snapshot(&self) -> ClusterSnapshot;
}

/// Pure in-memory implementation of [`StackStateMachine`].
#[derive(Debug, Clone)]
pub struct InMemoryStateMachine {
    state: ClusterSnapshot,
}

impl Default for InMemoryStateMachine {
    fn default() -> Self {
        Self::new(1)
    }
}

impl InMemoryStateMachine {
    /// Creates an empty state machine starting at manager `epoch`.
    pub fn new(epoch: u64) -> Self {
        Self {
            state: ClusterSnapshot {
                protocol_version: PROTOCOL_VERSION,
                epoch: epoch.max(1),
                next_task_seq: 1,
                next_generation: 1,
                next_idempotency_seq: 1,
                route_generation: 0,
                acked_route_generation: 0,
                published_routes: Vec::new(),
                acked_routes: Vec::new(),
                unacked_route_tables: BTreeMap::new(),
                nodes: BTreeMap::new(),
                operator_cordoned_nodes: BTreeSet::new(),
                secrets: BTreeMap::new(),
                stacks: BTreeMap::new(),
                retired_stack_revisions: BTreeMap::new(),
                tasks: BTreeMap::new(),
                idempotency_keys: BTreeMap::new(),
                last_scheduled_minute: BTreeMap::new(),
                pending_cron_runs: BTreeMap::new(),
                domain_owners: BTreeMap::new(),
                service_crash_backoff: BTreeMap::new(),
            },
        }
    }

    /// Restores a state machine from a persisted [`ClusterSnapshot`], validating its
    /// protocol version and incrementing `epoch` (use on controller startup / restart).
    pub fn try_from_snapshot(mut snapshot: ClusterSnapshot) -> Result<Self, ApplyError> {
        check_protocol_version(snapshot.protocol_version)?;
        snapshot.epoch = snapshot.epoch.saturating_add(1);
        Ok(Self { state: snapshot })
    }

    /// Restores a state machine from an in-process [`ClusterSnapshot`] without incrementing
    /// `epoch` (use when applying commands inside a running controller instance).
    pub fn from_snapshot_same_epoch(snapshot: ClusterSnapshot) -> Result<Self, ApplyError> {
        check_protocol_version(snapshot.protocol_version)?;
        Ok(Self { state: snapshot })
    }

    /// Restores a state machine from a persisted [`ClusterSnapshot`], incrementing `epoch`.
    /// Panics if `snapshot.protocol_version != PROTOCOL_VERSION`; prefer [`Self::try_from_snapshot`].
    pub fn from_snapshot(snapshot: ClusterSnapshot) -> Self {
        Self::try_from_snapshot(snapshot).expect("snapshot protocol version mismatch")
    }

    /// Returns a read-only view of the current state.
    pub fn state(&self) -> &ClusterSnapshot {
        &self.state
    }
}

impl StackStateMachine for InMemoryStateMachine {
    fn apply(&mut self, now_ms: u64, command: Command) -> Result<Vec<Effect>, ApplyError> {
        let backup = self.state.clone();
        match self.apply_inner(now_ms, command) {
            Ok(effects) => Ok(effects),
            Err(err) => {
                self.state = backup;
                Err(err)
            }
        }
    }

    fn snapshot(&self) -> ClusterSnapshot {
        self.state.clone()
    }
}
