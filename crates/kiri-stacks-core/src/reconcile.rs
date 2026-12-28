use std::collections::{BTreeMap, BTreeSet};

use crate::InMemoryStateMachine;
use crate::redact::{sanitize_diagnostic_line, sanitize_logs};
use crate::state::*;
use kiri_stacks_proto::{
    DeploymentEvent, EventKind, FailureAction, HealthState, SecretRef, StackSpec, TaskObservation,
    TaskState, UpdateOrder,
};

impl InMemoryStateMachine {
    /// Reconciles one stack toward its desired state.
    ///
    /// `strict_scope` controls whether capacity errors propagate as `Err`:
    /// `None` = best-effort background reconcile, `Some(None)` = all services strict (`DeployStack`),
    /// `Some(Some(svc))` = only `svc` strict (`ScaleService` scale-up).
    pub(crate) fn reconcile_stack(
        &mut self,
        now_ms: u64,
        stack_name: &str,
        strict_scope: Option<Option<&str>>,
        effects: &mut Vec<Effect>,
    ) -> Result<(), ApplyError> {
        let Some(stack) = self.state.stacks.get(stack_name).cloned() else {
            return Ok(());
        };

        // Failed initial stacks (no stable active revision) do not auto-spawn tasks,
        // and finish stopping any tasks once edge routes have drained.
        if stack.status == RolloutStatus::Failed {
            self.sync_routes(now_ms, stack_name, stack.active_revision, effects);
            let unrouted_failed: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.is_active()
                        && !t.stop_requested
                        && !t.scheduled_run
                        && !self.task_still_routed_by_edge(&t.task_id)
                })
                .map(|t| t.task_id.clone())
                .collect();
            self.emit_stop_for_tasks(&unrouted_failed, 5, effects);
            return Ok(());
        }

        // Paused stacks do NOT spawn rolling_revision tasks, but DO stop unhealthy/pending-drain
        // tasks once unrouted (even on initial deploy with active_revision == 0), honor manual
        // scale-down across both active and rolling tasks, heal active_revision if serving capacity
        // drops below desired, and keep routes synchronized.
        if stack.status == RolloutStatus::Paused {
            self.sync_routes(now_ms, stack_name, stack.active_revision, effects);
            let unhealthy_active: Vec<(String, u32)> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.is_active()
                        && !t.stop_requested
                        && (t.stop_pending_drain
                            || (t.state == TaskState::Running
                                && t.health == HealthState::Unhealthy))
                        && !self.task_still_routed_by_edge(&t.task_id)
                })
                .map(|t| {
                    let drain = stack
                        .revisions
                        .get(&t.revision)
                        .and_then(|sp| sp.services.get(&t.service))
                        .map_or(5, |s| s.update.drain_timeout_secs);
                    (t.task_id.clone(), drain)
                })
                .collect();
            for (id, drain) in unhealthy_active {
                self.emit_stop_for_task(&id, drain, effects);
            }

            if stack.active_revision == 0
                && let Some(rolling_rev) = stack.rolling_revision
                && let Some(rolling_spec) = stack.revisions.get(&rolling_rev).cloned()
            {
                // Initial Paused deployment: never spawn new tasks, but honor manual scale-down.
                for (svc_name, svc_spec) in &rolling_spec.services {
                    if svc_spec.schedule.is_some() {
                        continue;
                    }
                    let desired = stack.effective_replicas(rolling_rev, svc_name) as usize;
                    let requires_mesh = !svc_spec.domains.is_empty();
                    let mut live_ids: Vec<String> = self
                        .state
                        .tasks
                        .values()
                        .filter(|t| {
                            t.stack == stack_name
                                && t.service == *svc_name
                                && t.is_active()
                                && !t.stop_requested
                                && !t.scheduled_run
                        })
                        .map(|t| t.task_id.clone())
                        .collect();
                    if live_ids.len() > desired {
                        let excess = live_ids.len() - desired;
                        let has_hc = svc_spec.healthcheck.is_some();
                        live_ids.sort_by(|a_id, b_id| {
                            let a_routed = self.task_still_routed_by_edge(a_id);
                            let b_routed = self.task_still_routed_by_edge(b_id);
                            let a_ready = self
                                .state
                                .tasks
                                .get(a_id)
                                .is_some_and(|t| t.is_ready(has_hc));
                            let b_ready = self
                                .state
                                .tasks
                                .get(b_id)
                                .is_some_and(|t| t.is_ready(has_hc));
                            let a_gen = self.state.tasks.get(a_id).map_or(0, |t| t.generation);
                            let b_gen = self.state.tasks.get(b_id).map_or(0, |t| t.generation);
                            a_routed
                                .cmp(&b_routed)
                                .then_with(|| a_ready.cmp(&b_ready))
                                .then_with(|| b_gen.cmp(&a_gen))
                                .then_with(|| b_id.cmp(a_id))
                        });
                        let mut stopped_count = 0usize;
                        for id in live_ids {
                            if stopped_count >= excess {
                                break;
                            }
                            if !requires_mesh || !self.task_still_routed_by_edge(&id) {
                                self.emit_stop_for_task(
                                    &id,
                                    svc_spec.update.drain_timeout_secs,
                                    effects,
                                );
                                stopped_count += 1;
                            }
                        }
                    }
                }
            } else if stack.active_revision > 0
                && let Some(active_spec) = stack.revisions.get(&stack.active_revision).cloned()
            {
                for (svc_name, svc_spec) in &active_spec.services {
                    if svc_spec.schedule.is_some() {
                        continue;
                    }
                    let desired =
                        stack.effective_replicas(stack.active_revision, svc_name) as usize;
                    let requires_mesh = !svc_spec.domains.is_empty();

                    // Honor manual scale-to-0 across all revisions of the service.
                    if desired == 0 {
                        let all_service_active: Vec<String> = self
                            .state
                            .tasks
                            .values()
                            .filter(|t| {
                                t.stack == stack_name
                                    && t.service == *svc_name
                                    && t.is_active()
                                    && !t.stop_requested
                                    && !t.scheduled_run
                                    && !self.task_still_routed_by_edge(&t.task_id)
                            })
                            .map(|t| t.task_id.clone())
                            .collect();
                        for id in all_service_active {
                            self.emit_stop_for_task(
                                &id,
                                svc_spec.update.drain_timeout_secs,
                                effects,
                            );
                        }
                        continue;
                    }

                    // Compute ONE unified serving-capacity set used by BOTH scale-down and healing:
                    // active_revision live tasks + domain-compatible ready rolling_revision tasks.
                    // Using one set guarantees healing can never trigger an eviction of its own task.
                    let mut serving_ids: Vec<String> = self
                        .state
                        .tasks
                        .values()
                        .filter(|t| {
                            self.task_matches_service_revision(
                                stack_name,
                                svc_name,
                                stack.active_revision,
                                t,
                            ) && t.is_active()
                                && !t.stop_requested
                                && !t.stop_pending_drain
                                && t.health != HealthState::Unhealthy
                        })
                        .map(|t| t.task_id.clone())
                        .collect();

                    if let Some(r) = stack.rolling_revision
                        && let Some(rolling_svc) = stack
                            .revisions
                            .get(&r)
                            .and_then(|s| s.services.get(svc_name))
                    {
                        let domains_compatible = svc_spec.domains.iter().all(|ad| {
                            rolling_svc.domains.iter().any(|rd| {
                                rd.host == ad.host
                                    && rd.tls == ad.tls
                                    && rd.proxy_protocol == ad.proxy_protocol
                            })
                        });
                        if domains_compatible {
                            let rolling_hc = rolling_svc.healthcheck.is_some();
                            serving_ids.extend(
                                self.state
                                    .tasks
                                    .values()
                                    .filter(|t| {
                                        !self.task_matches_service_revision(
                                            stack_name,
                                            svc_name,
                                            stack.active_revision,
                                            t,
                                        ) && self.task_matches_service_revision(
                                            stack_name, svc_name, r, t,
                                        ) && t.is_ready(rolling_hc)
                                    })
                                    .map(|t| t.task_id.clone()),
                            );
                        }
                    }

                    if serving_ids.len() > desired {
                        let excess = serving_ids.len() - desired;
                        serving_ids.sort_by(|a_id, b_id| {
                            let a_routed = self.task_still_routed_by_edge(a_id);
                            let b_routed = self.task_still_routed_by_edge(b_id);
                            let a_task = self.state.tasks.get(a_id);
                            let b_task = self.state.tasks.get(b_id);
                            let a_ready = a_task.is_some_and(|t| {
                                let hc = stack
                                    .revisions
                                    .get(&t.revision)
                                    .and_then(|sp| sp.services.get(svc_name))
                                    .is_some_and(|s| s.healthcheck.is_some());
                                t.is_ready(hc)
                            });
                            let b_ready = b_task.is_some_and(|t| {
                                let hc = stack
                                    .revisions
                                    .get(&t.revision)
                                    .and_then(|sp| sp.services.get(svc_name))
                                    .is_some_and(|s| s.healthcheck.is_some());
                                t.is_ready(hc)
                            });
                            let a_gen = a_task.map_or(0, |t| t.generation);
                            let b_gen = b_task.map_or(0, |t| t.generation);
                            a_routed
                                .cmp(&b_routed)
                                .then_with(|| a_ready.cmp(&b_ready))
                                .then_with(|| b_gen.cmp(&a_gen))
                                .then_with(|| b_id.cmp(a_id))
                        });
                        let mut stopped_count = 0usize;
                        for id in serving_ids {
                            if stopped_count >= excess {
                                break;
                            }
                            if !requires_mesh || !self.task_still_routed_by_edge(&id) {
                                self.emit_stop_for_task(
                                    &id,
                                    svc_spec.update.drain_timeout_secs,
                                    effects,
                                );
                                stopped_count += 1;
                            }
                        }
                        continue;
                    }

                    let backoff_key = format!("{stack_name}/{svc_name}");
                    let in_crash_backoff = self
                        .state
                        .service_crash_backoff
                        .get(&backoff_key)
                        .is_some_and(|b| now_ms < b.next_allowed_spawn_ms);
                    if in_crash_backoff {
                        continue;
                    }
                    let effective_live = serving_ids.len();
                    if effective_live < desired
                        && self
                            .any_writable_volume_locked(stack_name, svc_spec)
                            .is_none()
                    {
                        for _ in effective_live..desired {
                            if self
                                .spawn_task(
                                    now_ms,
                                    stack_name,
                                    svc_name,
                                    stack.active_revision,
                                    svc_spec,
                                    false,
                                    effects,
                                )
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
            self.sync_routes(now_ms, stack_name, stack.active_revision, effects);
            return Ok(());
        }

        let target_rev = match (stack.status, stack.rolling_revision) {
            (RolloutStatus::RollingOut, Some(rev)) => rev,
            _ => {
                if stack.active_revision == 0 {
                    self.sync_routes(now_ms, stack_name, 0, effects);
                    return Ok(());
                }
                stack.active_revision
            }
        };

        let Some(target_spec) = stack.revisions.get(&target_rev).cloned() else {
            return Ok(());
        };
        let is_rolling =
            stack.status == RolloutStatus::RollingOut && stack.rolling_revision == Some(target_rev);
        let mut published_gen: Option<u64> = None;

        // 1. Stop obsolete tasks (superseded revisions, removed services, StopFirst waves honoring
        //    parallelism, or Rollback cleanup once replacement capacity is ready).
        let is_rolled_back = stack.status == RolloutStatus::RolledBack;
        let stop_first_wave = if is_rolling || is_rolled_back {
            self.stop_first_tasks_to_drain(&stack, target_rev)
        } else {
            BTreeSet::new()
        };

        // For StopFirst routed services (both forward rollouts and rollbacks), sync routes first
        // so tasks in `stop_first_wave` are removed from `published_routes` before stopping them.
        if !stop_first_wave.is_empty()
            && let Some(g) = self.sync_routes(now_ms, stack_name, target_rev, effects)
        {
            published_gen = Some(g);
        }

        let obsolete_to_stop: Vec<(String, u32)> = self
            .state
            .tasks
            .values()
            .filter(|t| {
                t.stack == stack_name
                    && t.is_active()
                    && !t.stop_requested
                    && !t.scheduled_run
                    && !self.task_matches_service_revision(stack_name, &t.service, target_rev, t)
                    && {
                        if stop_first_wave.contains(&t.task_id) {
                            true
                        } else if is_rolling {
                            if target_spec.services.contains_key(&t.service) {
                                let is_active_rev_service = stack.active_revision > 0
                                    && self.task_matches_service_revision(
                                        stack_name,
                                        &t.service,
                                        stack.active_revision,
                                        t,
                                    );
                                if is_active_rev_service {
                                    t.stop_pending_drain
                                        || (t.state == TaskState::Running
                                            && t.health == HealthState::Unhealthy)
                                } else {
                                    // Keep healthy superseded tasks serving until wave retirement
                                    // or cutover, while immediately retiring unready ones.
                                    let task_hc = stack
                                        .revisions
                                        .get(&t.revision)
                                        .and_then(|s| s.services.get(&t.service))
                                        .is_some_and(|s| s.healthcheck.is_some());
                                    !t.is_ready(task_hc)
                                }
                            } else {
                                true
                            }
                        } else if is_rolled_back {
                            // During rollback recovery:
                            // - Removed services are stopped immediately (once unrouted).
                            // - StopFirst/volume services are drained strictly via stop_first_wave
                            //   (or immediately if unready).
                            // - StartFirst services keep healthy fallback tasks alive and retire
                            //   them one-for-one in Step 2 as active_revision replacements come up.
                            let Some(svc_spec) = target_spec.services.get(&t.service) else {
                                return true;
                            };
                            let task_hc = stack
                                .revisions
                                .get(&t.revision)
                                .and_then(|s| s.services.get(&t.service))
                                .is_some_and(|s| s.healthcheck.is_some());
                            if !t.is_ready(task_hc) {
                                true
                            } else if svc_spec.update.order == UpdateOrder::StopFirst
                                || svc_spec.has_writable_volume()
                                || self.needs_port_stop_first(svc_spec)
                            {
                                false
                            } else {
                                let desired =
                                    stack.effective_replicas(target_rev, &t.service) as usize;
                                desired == 0
                            }
                        } else {
                            true
                        }
                    }
            })
            .map(|t| {
                let drain = target_spec
                    .services
                    .get(&t.service)
                    .map_or(30, |s| s.update.drain_timeout_secs);
                (t.task_id.clone(), drain)
            })
            .collect();

        for (id, drain) in obsolete_to_stop {
            if !self.task_still_routed_by_edge(&id) {
                self.emit_stop_for_task(&id, drain, effects);
            }
        }

        // 2. Reconcile each non-scheduled service's desired vs actual replica count.
        for (svc_name, svc_spec) in &target_spec.services {
            if svc_spec.schedule.is_some() {
                continue;
            }
            let desired = stack.effective_replicas(target_rev, svc_name) as usize;
            let has_hc = svc_spec.healthcheck.is_some();
            let requires_mesh = !svc_spec.domains.is_empty();
            let strict_this_svc = match strict_scope {
                Some(None) => true,
                Some(Some(s)) => s == svc_name,
                None => false,
            };

            let compatible_undrained: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                        && t.is_active()
                        && !t.stop_requested
                        && !t.stop_pending_drain
                        && t.health != HealthState::Unhealthy
                })
                .map(|t| t.task_id.clone())
                .collect();

            // Stop any unhealthy or pending-drain tasks (including carry-over tasks during a
            // sibling service rollout) as soon as edge routes no longer reference them.
            let pending_or_unhealthy: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                        && t.is_active()
                        && !t.stop_requested
                        && (t.stop_pending_drain
                            || (t.state == TaskState::Running
                                && t.health == HealthState::Unhealthy))
                        && !self.task_still_routed_by_edge(&t.task_id)
                })
                .map(|t| t.task_id.clone())
                .collect();
            for id in pending_or_unhealthy {
                self.emit_stop_for_task(&id, svc_spec.update.drain_timeout_secs, effects);
            }

            let old_active_same_svc: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.service == *svc_name
                        && t.is_active()
                        && !self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                })
                .map(|t| t.task_id.clone())
                .collect();

            let old_undrained_same_svc: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.service == *svc_name
                        && t.is_active()
                        && !t.stop_requested
                        && !self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                })
                .map(|t| t.task_id.clone())
                .collect();

            // Excess compatible replicas (scale-down): remove from routes first, then stop once unrouted.
            if compatible_undrained.len() > desired {
                if requires_mesh
                    && let Some(g) = self.sync_routes(now_ms, stack_name, target_rev, effects)
                {
                    published_gen = Some(g);
                }
                let excess = compatible_undrained.len() - desired;
                let to_stop =
                    self.pick_tasks_to_stop(stack_name, svc_name, target_rev, has_hc, excess);
                for id in to_stop {
                    if !requires_mesh || !self.task_still_routed_by_edge(&id) {
                        self.emit_stop_for_task(&id, svc_spec.update.drain_timeout_secs, effects);
                    }
                }
                continue;
            }

            if desired == 0 {
                continue;
            }

            // Never spawn a second writer if any writable volume is currently locked.
            if self
                .any_writable_volume_locked(stack_name, svc_spec)
                .is_some()
            {
                continue;
            }

            // Respect steady-state crash-loop backoff during background reconciliation.
            let backoff_key = format!("{stack_name}/{svc_name}");
            let in_crash_backoff = strict_scope.is_none()
                && !is_rolling
                && self
                    .state
                    .service_crash_backoff
                    .get(&backoff_key)
                    .is_some_and(|b| now_ms < b.next_allowed_spawn_ms);

            // StopFirst (and StartFirst when exclusive host ports are saturated by same-stack
            // old tasks on every eligible node) only spawns into slots vacated by stopped old
            // tasks (`old_active + new < desired`). If obsolete tasks or scaled-down/draining
            // sibling services in the same stack are still freeing capacity that
            // `can_structurally_place` already verified will be available, defer spawning until
            // their stop completes instead of failing the deploy.
            let effective_port_stop_first =
                (is_rolling || is_rolled_back) && self.needs_port_stop_first(svc_spec);
            if svc_spec.update.order == UpdateOrder::StopFirst || effective_port_stop_first {
                if !in_crash_backoff {
                    let has_capacity_freeing_same_stack =
                        self.state.tasks.values().any(|t| {
                            t.stack == stack_name
                                && t.is_active()
                                && !t.scheduled_run
                                && (t.stop_requested
                                    || !self.task_matches_service_revision(
                                        stack_name, &t.service, target_rev, t,
                                    ))
                        }) || target_spec.services.iter().any(|(other_svc, other_spec)| {
                            if other_spec.schedule.is_some() {
                                return false;
                            }
                            let other_desired =
                                stack.effective_replicas(target_rev, other_svc) as usize;
                            let other_active = self
                                .state
                                .tasks
                                .values()
                                .filter(|t| {
                                    t.stack == stack_name
                                        && t.service == *other_svc
                                        && t.is_active()
                                        && !t.scheduled_run
                                })
                                .count();
                            other_active > other_desired
                        });
                    let open_slots = desired.saturating_sub(old_active_same_svc.len());
                    let current_new = compatible_undrained.len();
                    if current_new < open_slots {
                        for _ in current_new..open_slots {
                            match self.spawn_task(
                                now_ms, stack_name, svc_name, target_rev, svc_spec, false, effects,
                            ) {
                                Ok(_) => {}
                                Err(ApplyError::InsufficientCapacity { .. })
                                    if has_capacity_freeing_same_stack =>
                                {
                                    break;
                                }
                                Err(err) if strict_this_svc => return Err(err),
                                Err(_) => break,
                            }
                        }
                    }
                }
                continue;
            }

            // Wave-by-wave surge cap honoring UpdatePolicy::parallelism (including domain changes).
            let domains_changed = is_rolling
                && stack.active_revision > 0
                && stack
                    .revisions
                    .get(&stack.active_revision)
                    .and_then(|s| s.services.get(svc_name))
                    .is_some_and(|old_svc| old_svc.domains != svc_spec.domains);
            let parallelism = svc_spec.update.parallelism.max(1) as usize;
            let new_ready_now = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                        && if requires_mesh {
                            t.is_routable(has_hc)
                        } else {
                            t.is_ready(has_hc)
                        }
                })
                .count();
            let allowed_new = if is_rolling && !old_undrained_same_svc.is_empty() {
                if domains_changed {
                    desired.min(new_ready_now.saturating_add(parallelism))
                } else {
                    desired.min(
                        desired
                            .saturating_sub(old_undrained_same_svc.len())
                            .saturating_add(parallelism),
                    )
                }
            } else {
                desired
            };

            let has_port_freeing_same_stack = (is_rolling || is_rolled_back) && {
                let req_ports = svc_spec.required_host_ports();
                !req_ports.is_empty()
                    && self.state.tasks.values().any(|t| {
                        t.stack == stack_name
                            && t.is_active()
                            && !t.scheduled_run
                            && t.reserved_ports.iter().any(|p| req_ports.contains(p))
                            && (t.stop_requested
                                || !self.task_matches_service_revision(
                                    stack_name, &t.service, target_rev, t,
                                )
                                || stack.effective_replicas(target_rev, &t.service) == 0)
                    })
            };
            let current_new = compatible_undrained.len();
            if !in_crash_backoff && current_new < allowed_new {
                for _ in current_new..allowed_new {
                    match self.spawn_task(
                        now_ms, stack_name, svc_name, target_rev, svc_spec, false, effects,
                    ) {
                        Ok(_) => {}
                        Err(ApplyError::InsufficientCapacity { .. })
                            if has_port_freeing_same_stack =>
                        {
                            break;
                        }
                        Err(err) if strict_this_svc => return Err(err),
                        Err(_) => break,
                    }
                }
            }

            // During multi-replica StartFirst rollouts AND rollback recovery, retire old tasks
            // one-for-one as target replacements become ready (preferring unrouted/unready old
            // tasks first and never stopping a task still referenced by kiri-edge).
            if (is_rolling || is_rolled_back)
                && svc_spec.update.order == UpdateOrder::StartFirst
                && !domains_changed
                && !old_undrained_same_svc.is_empty()
            {
                let new_ready = self
                    .state
                    .tasks
                    .values()
                    .filter(|t| {
                        self.task_matches_service_revision(stack_name, svc_name, target_rev, t)
                            && if requires_mesh {
                                t.is_routable(has_hc)
                            } else {
                                t.is_ready(has_hc)
                            }
                    })
                    .count();
                let surplus = (old_undrained_same_svc.len() + new_ready).saturating_sub(desired);
                if surplus > 0 && new_ready > 0 {
                    if requires_mesh
                        && let Some(g) = self.sync_routes(now_ms, stack_name, target_rev, effects)
                    {
                        published_gen = Some(g);
                    }
                    let mut retire = old_undrained_same_svc;
                    retire.sort_by(|a_id, b_id| {
                        let a_routed = self.task_still_routed_by_edge(a_id);
                        let b_routed = self.task_still_routed_by_edge(b_id);
                        let a_ready = self
                            .state
                            .tasks
                            .get(a_id)
                            .is_some_and(|t| t.is_ready(has_hc));
                        let b_ready = self
                            .state
                            .tasks
                            .get(b_id)
                            .is_some_and(|t| t.is_ready(has_hc));
                        a_routed
                            .cmp(&b_routed)
                            .then_with(|| a_ready.cmp(&b_ready))
                            .then_with(|| b_id.cmp(a_id))
                    });
                    let mut retired_count = 0usize;
                    for id in retire {
                        if retired_count >= surplus {
                            break;
                        }
                        if !requires_mesh || !self.task_still_routed_by_edge(&id) {
                            self.emit_stop_for_task(
                                &id,
                                svc_spec.update.drain_timeout_secs,
                                effects,
                            );
                            retired_count += 1;
                        }
                    }
                    if retired_count > 0 && !in_crash_backoff {
                        let updated_old_undrained = self
                            .state
                            .tasks
                            .values()
                            .filter(|t| {
                                t.stack == stack_name
                                    && t.service == *svc_name
                                    && t.is_active()
                                    && !t.stop_requested
                                    && !self.task_matches_service_revision(
                                        stack_name, svc_name, target_rev, t,
                                    )
                            })
                            .count();
                        let next_allowed = if is_rolling {
                            desired.min(
                                desired
                                    .saturating_sub(updated_old_undrained)
                                    .saturating_add(parallelism),
                            )
                        } else {
                            desired
                        };
                        let now_new = self
                            .state
                            .tasks
                            .values()
                            .filter(|t| {
                                self.task_matches_service_revision(
                                    stack_name, svc_name, target_rev, t,
                                ) && t.is_active()
                                    && !t.stop_requested
                            })
                            .count();
                        for _ in now_new..next_allowed {
                            if self
                                .spawn_task(
                                    now_ms, stack_name, svc_name, target_rev, svc_spec, false,
                                    effects,
                                )
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        }

        // 3. Always keep published routes synchronized with current state.
        if let Some(g) = self.sync_routes(now_ms, stack_name, target_rev, effects) {
            published_gen = Some(g);
        }

        // 4. Check rollout cutover & convergence.
        if !is_rolling {
            return Ok(());
        }

        if !self.is_target_revision_all_ready(&stack, target_rev) {
            return Ok(());
        }

        if let Some(new_gen) = published_gen {
            if let Some(rec) = self.state.stacks.get_mut(stack_name) {
                rec.pending_route_generation = Some(new_gen);
            }
            return Ok(());
        }

        // Wait for any pending route generation acknowledgement before retiring routed tasks.
        if let Some(pending_gen) = self
            .state
            .stacks
            .get(stack_name)
            .and_then(|r| r.pending_route_generation)
            && self.state.acked_route_generation < pending_gen
        {
            return Ok(());
        }

        let remaining_old: Vec<(String, u32)> = self
            .state
            .tasks
            .values()
            .filter(|t| {
                t.stack == stack_name
                    && t.is_active()
                    && !t.stop_requested
                    && !t.scheduled_run
                    && !self.task_matches_service_revision(stack_name, &t.service, target_rev, t)
            })
            .map(|t| {
                let drain = target_spec
                    .services
                    .get(&t.service)
                    .map_or(30, |s| s.update.drain_timeout_secs);
                (t.task_id.clone(), drain)
            })
            .collect();

        // Hard safety gate: never emit StopTask for a task still referenced by kiri-edge!
        if remaining_old
            .iter()
            .any(|(id, _)| self.task_still_routed_by_edge(id))
        {
            return Ok(());
        }

        for (id, drain) in remaining_old {
            self.emit_stop_for_task(&id, drain, effects);
        }

        let max_monitor_secs = target_spec
            .services
            .values()
            .filter(|s| s.schedule.is_none())
            .map(|s| s.update.monitor_secs)
            .max()
            .unwrap_or(0);

        if let Some(rec) = self.state.stacks.get_mut(stack_name) {
            let had_prev = rec.active_revision > 0 && rec.active_revision != target_rev;
            if had_prev {
                rec.previous_revision = Some(rec.active_revision);
            }
            rec.active_revision = target_rev;
            rec.rolling_revision = None;
            rec.pending_route_generation = None;
            rec.rollout_started_at_ms = None;
            rec.previous_replica_overrides = std::mem::replace(
                &mut rec.service_replica_overrides,
                std::mem::take(&mut rec.rolling_replica_overrides),
            );
            rec.status = RolloutStatus::Steady;
            rec.monitoring_until_ms = if had_prev && max_monitor_secs > 0 {
                Some(now_ms.saturating_add(u64::from(max_monitor_secs) * 1000))
            } else {
                None
            };
        }

        // Sync domain ownership & routes after promotion and prune stale history.
        self.sync_domain_owners();
        self.sync_routes(now_ms, stack_name, target_rev, effects);
        self.prune_stack_revisions(stack_name);

        effects.push(Effect::EmitEvent(DeploymentEvent {
            timestamp_ms: now_ms,
            stack: stack_name.to_owned(),
            service: None,
            revision: target_rev,
            kind: EventKind::DeployCompleted,
            message: format!("stack {stack_name:?} converged on revision {target_rev}"),
            exit_code: None,
            last_logs: Vec::new(),
        }));
        Ok(())
    }

    pub(crate) fn reconcile_all_stacks(&mut self, now_ms: u64, effects: &mut Vec<Effect>) {
        let names: Vec<String> = self.state.stacks.keys().cloned().collect();
        for name in names {
            let _ = self.reconcile_stack(now_ms, &name, None, effects);
        }
        // Finish stopping any orphaned tasks from removed stacks once edge routes have drained.
        let orphaned: Vec<String> = self
            .state
            .tasks
            .values()
            .filter(|t| {
                t.is_active()
                    && !t.stop_requested
                    && !self.state.stacks.contains_key(&t.stack)
                    && !self.task_still_routed_by_edge(&t.task_id)
            })
            .map(|t| t.task_id.clone())
            .collect();
        self.emit_stop_for_tasks(&orphaned, 30, effects);
        self.dispatch_pending_cron_runs(now_ms, effects);
        // If all stacks were removed, ensure empty route table is published.
        if self.state.stacks.is_empty() && !self.state.published_routes.is_empty() {
            self.sync_routes(now_ms, "", 0, effects);
        }
        self.prune_terminal_tasks();
    }

    pub(crate) fn trigger_auto_rollback(
        &mut self,
        now_ms: u64,
        stack_name: &str,
        failed_service: &str,
        failed_rev: u64,
        obs: &TaskObservation,
        effects: &mut Vec<Effect>,
    ) {
        let Some(stack) = self.state.stacks.get(stack_name).cloned() else {
            return;
        };
        // Guard against duplicate or stale failures for a revision that is no longer rolling or
        // actively monitored (prevents double-timeouts from wiping out the healthy stable revision).
        let is_active_rolling =
            stack.status == RolloutStatus::RollingOut && stack.rolling_revision == Some(failed_rev);
        let is_active_monitored = stack.status == RolloutStatus::Steady
            && stack.active_revision == failed_rev
            && stack.previous_revision.is_some()
            && stack.monitoring_until_ms.is_some_and(|u| now_ms < u);
        if !is_active_rolling && !is_active_monitored {
            return;
        }

        let failure_action = stack
            .revisions
            .get(&failed_rev)
            .and_then(|s| s.services.get(failed_service))
            .map_or(FailureAction::Rollback, |s| s.update.failure_action);

        let sanitized_logs = sanitize_logs(&obs.last_logs);
        let sanitized_err = obs.error.as_deref().map(sanitize_diagnostic_line);

        // Mark the triggering active task `stop_pending_drain` so later Unknown heartbeats
        // cannot revive it (for both Pause and Rollback paths).
        if !obs.task_id.is_empty()
            && let Some(t) = self.state.tasks.get_mut(&obs.task_id)
            && t.is_active()
            && !t.stop_requested
        {
            t.stop_pending_drain = true;
        }

        if failure_action == FailureAction::Pause {
            if let Some(rec) = self.state.stacks.get_mut(stack_name) {
                rec.status = RolloutStatus::Paused;
            }
            // Withdraw any failed/unhealthy backend from published routes immediately, then stop
            // the triggering task if kiri-edge no longer references it.
            self.sync_routes(now_ms, stack_name, failed_rev, effects);
            if !obs.task_id.is_empty() && !self.task_still_routed_by_edge(&obs.task_id) {
                self.emit_stop_for_task(&obs.task_id, 5, effects);
            }
            effects.push(Effect::EmitEvent(DeploymentEvent {
                timestamp_ms: now_ms,
                stack: stack_name.to_owned(),
                service: Some(failed_service.to_owned()),
                revision: failed_rev,
                kind: EventKind::RolloutPaused,
                message: sanitized_err
                    .unwrap_or_else(|| "replacement failed; rollout paused".to_owned()),
                exit_code: obs.exit_code,
                last_logs: sanitized_logs,
            }));
            return;
        }

        let fallback_rev = if is_active_rolling {
            (stack.active_revision > 0).then_some(stack.active_revision)
        } else {
            stack.previous_revision
        };

        let Some(fb) = fallback_rev else {
            // Initial deploy (rev 1) failed: withdraw routes FIRST so routed backends drain
            // before stopping, and never roll back rev 1 to itself.
            if let Some(rec) = self.state.stacks.get_mut(stack_name) {
                rec.rolling_revision = None;
                rec.pending_route_generation = None;
                rec.monitoring_until_ms = None;
                rec.rollout_started_at_ms = None;
                rec.rolling_replica_overrides.clear();
                rec.status = RolloutStatus::Failed;
            }
            self.sync_domain_owners();
            self.sync_routes(now_ms, stack_name, failed_rev, effects);
            let stop_ids: Vec<String> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack_name
                        && t.is_active()
                        && !t.stop_requested
                        && !t.scheduled_run
                        && !self.task_still_routed_by_edge(&t.task_id)
                })
                .map(|t| t.task_id.clone())
                .collect();
            self.emit_stop_for_tasks(&stop_ids, 5, effects);
            self.prune_stack_revisions(stack_name);
            effects.push(Effect::EmitEvent(DeploymentEvent {
                timestamp_ms: now_ms,
                stack: stack_name.to_owned(),
                service: Some(failed_service.to_owned()),
                revision: failed_rev,
                kind: EventKind::DeployFailed,
                message: format!(
                    "initial revision {failed_rev} failed on {failed_service} ({}); no previous revision to restore",
                    sanitized_err.as_deref().unwrap_or(if obs.oom_killed {
                        "OOMKilled"
                    } else {
                        "unhealthy or exited"
                    })
                ),
                exit_code: obs.exit_code,
                last_logs: sanitized_logs,
            }));
            return;
        };

        // Always stop the specific unhealthy/failed triggering task if still running and unrouted.
        if !obs.task_id.is_empty()
            && self
                .state
                .tasks
                .get(&obs.task_id)
                .is_some_and(|t| t.is_active() && !t.stop_requested)
            && !self.task_still_routed_by_edge(&obs.task_id)
        {
            self.emit_stop_for_task(&obs.task_id, 5, effects);
        }

        if let Some(rec) = self.state.stacks.get_mut(stack_name) {
            rec.active_revision = fb;
            rec.rolling_revision = None;
            rec.pending_route_generation = None;
            rec.monitoring_until_ms = None;
            rec.rollout_started_at_ms = None;
            rec.rolling_replica_overrides.clear();
            if is_active_monitored {
                rec.service_replica_overrides = std::mem::take(&mut rec.previous_replica_overrides);
            }
            rec.status = RolloutStatus::RolledBack;
        }

        self.sync_domain_owners();
        // Reconcile immediately: keeps healthy stateless fallback backends serving until `fb`
        // replacements are ready, stops unready/StopFirst/GPU/volume tasks (without dropping
        // locks early), republishes routes back to `fb`, and prunes old failed revisions.
        let _ = self.reconcile_stack(now_ms, stack_name, None, effects);
        self.prune_stack_revisions(stack_name);

        effects.push(Effect::EmitEvent(DeploymentEvent {
            timestamp_ms: now_ms,
            stack: stack_name.to_owned(),
            service: Some(failed_service.to_owned()),
            revision: fb,
            kind: EventKind::AutoRollback,
            message: format!(
                "revision {failed_rev} failed on {failed_service} ({}); reverted to revision {fb}",
                sanitized_err.as_deref().unwrap_or(if obs.oom_killed {
                    "OOMKilled"
                } else {
                    "unhealthy or exited"
                })
            ),
            exit_code: obs.exit_code,
            last_logs: sanitized_logs,
        }));
    }

    pub(crate) fn start_rollout(
        &mut self,
        now_ms: u64,
        spec: StackSpec,
        expected_revision: Option<u64>,
        pinned_secret_override: Option<BTreeMap<String, SecretRef>>,
        effects: &mut Vec<Effect>,
    ) -> Result<u64, ApplyError> {
        spec.validate()?;

        // Check cross-stack domain uniqueness against authoritative domain ownership.
        for domain in spec.services.values().flat_map(|s| s.domains.iter()) {
            if let Some(owner) = self.state.domain_owners.get(&domain.host)
                && owner != &spec.name
                && self.state.stacks.contains_key(owner)
            {
                return Err(ApplyError::DomainConflict {
                    host: domain.host.clone(),
                    existing_stack: owner.clone(),
                });
            }
        }

        // Pre-check structural placement for StopFirst, writable-volume, and host-port-bound
        // services before stopping any healthy running revision (prevents permanent outage from
        // unplaceable specs or cross-stack port conflicts).
        // Services scaled to replicas == 0 in the incoming spec free their resources too.
        let retained_stack_services: BTreeSet<String> = spec
            .services
            .iter()
            .filter(|(_, s)| s.schedule.is_some() || s.replicas > 0)
            .map(|(name, _)| name.clone())
            .collect();
        for (svc_name, svc_spec) in &spec.services {
            if svc_spec.schedule.is_none()
                && svc_spec.replicas > 0
                && (svc_spec.update.order == UpdateOrder::StopFirst
                    || svc_spec.has_writable_volume()
                    || !svc_spec.required_host_ports().is_empty())
                && !self.can_structurally_place(
                    now_ms,
                    &spec.name,
                    svc_name,
                    svc_spec,
                    &retained_stack_services,
                )
            {
                return Err(ApplyError::InsufficientCapacity {
                    stack: spec.name.clone(),
                    service: svc_name.clone(),
                    reason: if let Some(pin) = &svc_spec.placement.node {
                        format!("pinned node {pin:?} is unavailable or does not exist")
                    } else if !svc_spec.required_host_ports().is_empty() {
                        format!(
                            "not enough eligible workers with free host port(s) {:?} for {} replica(s)",
                            svc_spec
                                .required_host_ports()
                                .into_iter()
                                .collect::<Vec<_>>(),
                            svc_spec.replicas
                        )
                    } else {
                        "no eligible healthy worker can host this stop-first service".to_owned()
                    },
                });
            }
        }

        // Resolve or use pinned secret versions for every secret referenced in this stack.
        let mut rev_secrets = BTreeMap::new();
        for svc in spec.services.values() {
            if let Some(ref override_map) = pinned_secret_override {
                for name in &svc.secrets {
                    if let Some(r) = override_map.get(name) {
                        rev_secrets.insert(name.clone(), r.clone());
                    } else {
                        let resolved = self.resolve_current_secrets(std::slice::from_ref(name))?;
                        rev_secrets.extend(resolved);
                    }
                }
            } else {
                let resolved = self.resolve_current_secrets(&svc.secrets)?;
                rev_secrets.extend(resolved);
            }
        }

        let existing = self.state.stacks.get(&spec.name).cloned();
        let latest_rev = existing
            .as_ref()
            .map(StackRecord::latest_revision)
            .or_else(|| self.state.retired_stack_revisions.get(&spec.name).copied())
            .unwrap_or(0);

        if let Some(exp) = expected_revision
            && exp != latest_rev
        {
            return Err(ApplyError::RevisionConflict {
                stack: spec.name.clone(),
                expected: exp,
                current: latest_rev,
            });
        }

        let next_rev = latest_rev + 1;
        let mut revisions = existing
            .as_ref()
            .map_or_else(BTreeMap::new, |s| s.revisions.clone());
        revisions.insert(next_rev, spec.clone());

        let mut revision_secrets = existing
            .as_ref()
            .map_or_else(BTreeMap::new, |s| s.revision_secrets.clone());
        revision_secrets.insert(next_rev, rev_secrets);

        let stack_record = StackRecord {
            name: spec.name.clone(),
            active_revision: existing.as_ref().map_or(0, |s| s.active_revision),
            previous_revision: existing.as_ref().and_then(|s| s.previous_revision),
            rolling_revision: Some(next_rev),
            status: RolloutStatus::RollingOut,
            pending_route_generation: None,
            monitoring_until_ms: None,
            rollout_started_at_ms: Some(now_ms),
            revisions,
            revision_secrets,
            service_replica_overrides: existing
                .as_ref()
                .map_or_else(BTreeMap::new, |s| s.service_replica_overrides.clone()),
            previous_replica_overrides: existing
                .as_ref()
                .map_or_else(BTreeMap::new, |s| s.previous_replica_overrides.clone()),
            rolling_replica_overrides: BTreeMap::new(),
        };
        let stack_prefix = format!("{}/", spec.name);
        self.state
            .service_crash_backoff
            .retain(|k, _| !k.starts_with(&stack_prefix));
        self.state.stacks.insert(spec.name.clone(), stack_record);
        self.state.retired_stack_revisions.remove(&spec.name);
        self.sync_domain_owners();

        effects.push(Effect::EmitEvent(DeploymentEvent {
            timestamp_ms: now_ms,
            stack: spec.name.clone(),
            service: None,
            revision: next_rev,
            kind: EventKind::DeployStarted,
            message: format!("starting deployment of {:?} revision {next_rev}", spec.name),
            exit_code: None,
            last_logs: Vec::new(),
        }));

        self.reconcile_stack(now_ms, &spec.name, Some(None), effects)?;
        Ok(next_rev)
    }
}
