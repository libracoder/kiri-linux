use std::collections::BTreeSet;

use crate::InMemoryStateMachine;
use crate::state::*;
use kiri_hive_proto::{
    ConcurrencyPolicy, DeploymentEvent, EventKind, ServiceSpec, TaskState, cron_matches_utc_minute,
};

impl InMemoryStateMachine {
    pub(crate) fn dispatch_pending_cron_runs(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        let pending: Vec<(String, u64)> = self
            .state
            .pending_cron_runs
            .iter()
            .map(|(k, &m)| (k.clone(), m))
            .collect();
        for (key, epoch_minute) in pending {
            let Some((hive_name, svc_name)) = key.split_once('/') else {
                self.state.pending_cron_runs.remove(&key);
                continue;
            };
            let Some(hive) = self.state.hives.get(hive_name).cloned() else {
                self.state.pending_cron_runs.remove(&key);
                continue;
            };
            if !matches!(
                hive.status,
                RolloutStatus::Steady | RolloutStatus::RolledBack
            ) {
                continue;
            }
            let rev = hive.active_revision;
            if rev == 0 {
                self.state.pending_cron_runs.remove(&key);
                continue;
            }
            let Some(svc_spec) = hive
                .revisions
                .get(&rev)
                .and_then(|s| s.services.get(svc_name))
                .cloned()
            else {
                self.state.pending_cron_runs.remove(&key);
                continue;
            };
            if svc_spec.schedule.is_none() {
                self.state.pending_cron_runs.remove(&key);
                continue;
            }
            let any_unconfirmed = self.state.tasks.values().any(|t| {
                t.hive == hive_name
                    && t.service == svc_name
                    && t.scheduled_run
                    && (t.is_active() || (t.state == TaskState::Lost && !t.fenced))
            });
            if any_unconfirmed
                || self
                    .any_writable_volume_locked(hive_name, &svc_spec)
                    .is_some()
            {
                continue;
            }
            if self
                .spawn_task(now_ms, hive_name, svc_name, rev, &svc_spec, true, effects)
                .is_ok()
            {
                self.state.pending_cron_runs.remove(&key);
                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    hive: hive_name.to_owned(),
                    service: Some(svc_name.to_owned()),
                    revision: rev,
                    kind: EventKind::ScheduledRunStarted,
                    message: format!("dispatched scheduled run at UTC minute {epoch_minute}"),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
            }
        }
    }

    pub(crate) fn trigger_scheduled_jobs(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        let epoch_minute = now_ms / 60_000;
        let candidates: Vec<(String, String, u64, ServiceSpec)> = self
            .state
            .hives
            .values()
            .filter(|s| {
                s.active_revision > 0
                    && matches!(s.status, RolloutStatus::Steady | RolloutStatus::RolledBack)
            })
            .flat_map(|s| {
                s.revisions
                    .get(&s.active_revision)
                    .into_iter()
                    .flat_map(move |spec| {
                        spec.services.iter().filter_map(move |(svc_name, svc)| {
                            svc.schedule.as_ref().map(|_| {
                                (
                                    s.name.clone(),
                                    svc_name.clone(),
                                    s.active_revision,
                                    svc.clone(),
                                )
                            })
                        })
                    })
            })
            .collect();

        for (hive_name, svc_name, rev, svc_spec) in candidates {
            let Some(sched) = &svc_spec.schedule else {
                continue;
            };
            let key = format!("{hive_name}/{svc_name}");
            if self.state.last_scheduled_minute.get(&key) == Some(&epoch_minute) {
                continue;
            }
            if cron_matches_utc_minute(&sched.cron, epoch_minute) != Ok(true) {
                continue;
            }
            self.state
                .last_scheduled_minute
                .insert(key.clone(), epoch_minute);

            let active_runs: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.hive == hive_name
                        && t.service == svc_name
                        && t.scheduled_run
                        && t.is_active()
                })
                .map(|t| t.task_id.clone())
                .collect();
            let has_unfenced_lost_run = self.state.tasks.values().any(|t| {
                t.hive == hive_name
                    && t.service == svc_name
                    && t.scheduled_run
                    && t.state == TaskState::Lost
                    && !t.fenced
            });

            if !active_runs.is_empty() || has_unfenced_lost_run {
                match sched.concurrency {
                    ConcurrencyPolicy::Forbid => continue,
                    ConcurrencyPolicy::Replace => {
                        self.emit_stop_for_tasks(
                            &active_runs,
                            svc_spec.update.drain_timeout_secs,
                            effects,
                        );
                        // Wait for confirmed termination or fencing before dispatching replacement.
                        self.state.pending_cron_runs.insert(key, epoch_minute);
                        continue;
                    }
                }
            }

            if self
                .spawn_task(
                    now_ms,
                    &hive_name,
                    &svc_name,
                    rev,
                    &svc_spec,
                    true,
                    effects,
                )
                .is_ok()
            {
                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    hive: hive_name,
                    service: Some(svc_name),
                    revision: rev,
                    kind: EventKind::ScheduledRunStarted,
                    message: format!("dispatched scheduled run at UTC minute {epoch_minute}"),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
            }
        }
        self.dispatch_pending_cron_runs(now_ms, effects);
    }

    pub(crate) fn prune_terminal_tasks(&mut self) {
        let mut removable: Vec<(u64, String)> = self
            .state
            .tasks
            .values()
            .filter(|t| !t.holds_reservation() && !t.holds_gpu_lock() && !t.holds_volume_lock())
            .map(|t| (t.generation, t.task_id.clone()))
            .collect();
        if removable.len() <= MAX_TERMINAL_TASKS {
            return;
        }
        removable.sort_by_key(|(g, _)| *g);
        let to_drop = removable.len() - MAX_TERMINAL_TASKS;
        for (_, id) in removable.into_iter().take(to_drop) {
            self.state.tasks.remove(&id);
        }
    }

    pub(crate) fn prune_hive_revisions(&mut self, hive_name: &str) {
        let active_task_revs: BTreeSet<u64> = self
            .state
            .tasks
            .values()
            .filter(|t| t.hive == hive_name && t.is_active())
            .map(|t| t.revision)
            .collect();
        let Some(hive) = self.state.hives.get_mut(hive_name) else {
            return;
        };
        if hive.revisions.len() <= MAX_RETAINED_REVISIONS {
            return;
        }
        let latest = hive.latest_revision();
        let mut keep = active_task_revs;
        keep.insert(latest);
        if hive.active_revision > 0 {
            keep.insert(hive.active_revision);
        }
        if let Some(p) = hive.previous_revision {
            keep.insert(p);
        }
        if let Some(r) = hive.rolling_revision {
            keep.insert(r);
        }
        let all_revs: Vec<u64> = hive.revisions.keys().copied().collect();
        let drop_budget = all_revs.len().saturating_sub(MAX_RETAINED_REVISIONS);
        let mut dropped = 0;
        for rev in all_revs {
            if dropped >= drop_budget {
                break;
            }
            if !keep.contains(&rev) {
                hive.revisions.remove(&rev);
                hive.revision_secrets.remove(&rev);
                dropped += 1;
            }
        }
    }
}
