use crate::InMemoryStateMachine;
use crate::redact::{command_fingerprint, sanitize_diagnostic_line, sanitize_logs};
use crate::state::*;
use kiri_stacks_proto::{
    DeploymentEvent, EventKind, HealthState, MAX_REPLICAS, ServiceSpec, TaskObservation, TaskState,
    ValidationError, validate_secret_digest, validate_secret_name,
};

impl InMemoryStateMachine {
    pub(crate) fn apply_inner(
        &mut self,
        now_ms: u64,
        command: Command,
    ) -> Result<Vec<Effect>, ApplyError> {
        let mut effects = Vec::new();

        match command {
            Command::UpsertNode(mut node) => {
                node.validate()?;
                let machine_id = node.machine_id.clone();
                if self.state.operator_cordoned_nodes.contains(&machine_id) {
                    node.cordoned = true;
                }
                let node_returned_healthy =
                    node.approved && node.healthy && node.lease_expires_at_ms > now_ms;
                self.state.nodes.insert(machine_id.clone(), node);

                // If a node returns healthy, instruct it to stop any previously Lost unfenced
                // zombie tasks so it confirms termination and releases GPU/volume locks safely.
                if node_returned_healthy {
                    let zombie_stops: Vec<(String, String)> = self
                        .state
                        .tasks
                        .values()
                        .filter(|t| {
                            t.machine_id == machine_id && t.state == TaskState::Lost && !t.fenced
                        })
                        .map(|t| (t.task_id.clone(), t.attempt_id.clone()))
                        .collect();
                    for (task_id, attempt_id) in zombie_stops {
                        effects.push(Effect::StopTask {
                            machine_id: machine_id.clone(),
                            task_id,
                            attempt_id,
                            drain_timeout_secs: 5,
                        });
                    }
                }
                self.reconcile_all_stacks(now_ms, &mut effects);
            }

            Command::CordonNode {
                machine_id,
                cordoned,
            } => {
                let node = self
                    .state
                    .nodes
                    .get_mut(&machine_id)
                    .ok_or_else(|| ApplyError::NodeNotFound(machine_id.clone()))?;
                node.cordoned = cordoned;
                if cordoned {
                    self.state.operator_cordoned_nodes.insert(machine_id);
                } else {
                    self.state.operator_cordoned_nodes.remove(&machine_id);
                    self.reconcile_all_stacks(now_ms, &mut effects);
                }
            }

            Command::ConfirmNodeFenced { machine_id } => {
                if !self.state.nodes.contains_key(&machine_id) {
                    return Err(ApplyError::NodeNotFound(machine_id));
                }
                if let Some(node) = self.state.nodes.get_mut(&machine_id) {
                    node.healthy = false;
                }
                for task in self.state.tasks.values_mut() {
                    if task.machine_id == machine_id {
                        if task.is_active() {
                            task.state = TaskState::Lost;
                        }
                        if task.state == TaskState::Lost {
                            task.fenced = true;
                        }
                    }
                }
                self.reconcile_all_stacks(now_ms, &mut effects);
            }

            Command::Tick => {
                // 1. Close expired post-cutover monitoring windows.
                for stack in self.state.stacks.values_mut() {
                    if stack.monitoring_until_ms.is_some_and(|u| now_ms >= u) {
                        stack.monitoring_until_ms = None;
                    }
                }

                // 2. Fence tasks on ANY node whose lease expired or whose approval was revoked,
                //    even if `node.healthy` was already false.
                let nodes_to_fence: Vec<String> = self
                    .state
                    .nodes
                    .values()
                    .filter(|n| !n.approved || n.lease_expires_at_ms <= now_ms)
                    .map(|n| n.machine_id.clone())
                    .collect();

                for machine_id in nodes_to_fence {
                    if let Some(n) = self.state.nodes.get_mut(&machine_id) {
                        n.healthy = false;
                    }
                    let affected: Vec<(String, String, u64, bool)> = self
                        .state
                        .tasks
                        .values_mut()
                        .filter(|t| t.machine_id == machine_id && t.is_active())
                        .map(|t| {
                            t.state = TaskState::Lost;
                            (t.stack.clone(), t.service.clone(), t.revision, t.stateful)
                        })
                        .collect();

                    for (stack, service, rev, stateful) in affected {
                        effects.push(Effect::EmitEvent(DeploymentEvent {
                            timestamp_ms: now_ms,
                            stack,
                            service: Some(service),
                            revision: rev,
                            kind: EventKind::NodeFenced,
                            message: if stateful {
                                format!(
                                    "node {machine_id} lease expired; stateful task fenced and NOT rescheduled to prevent split-brain"
                                )
                            } else {
                                format!(
                                    "node {machine_id} lease expired; task marked lost and reconciled"
                                )
                            },
                            exit_code: None,
                            last_logs: Vec::new(),
                        }));
                    }
                }

                // 3. Enforce readiness deadlines for rolling-out tasks (including compatible
                //    carry-over tasks and missing mesh_ip on routed services). NEVER release
                //    volume/GPU locks early: request StopTask so locks stay held until confirmed.
                let timed_out: Vec<(String, String, String, u64)> = self
                    .state
                    .tasks
                    .values()
                    .filter_map(|t| {
                        if !t.is_active()
                            || t.stop_requested
                            || t.stop_pending_drain
                            || t.scheduled_run
                        {
                            return None;
                        }
                        let stack = self.state.stacks.get(&t.stack)?;
                        if stack.status != RolloutStatus::RollingOut {
                            return None;
                        }
                        let rolling_rev = stack.rolling_revision?;
                        if !self.task_matches_service_revision(&t.stack, &t.service, rolling_rev, t)
                        {
                            return None;
                        }
                        let svc = stack
                            .revisions
                            .get(&rolling_rev)?
                            .services
                            .get(&t.service)?;
                        let has_hc = svc.healthcheck.is_some();
                        let ready = if !svc.domains.is_empty() {
                            t.is_routable(has_hc)
                        } else {
                            t.is_ready(has_hc)
                        };
                        if ready {
                            return None;
                        }
                        let deadline_ms = match t.state {
                            TaskState::Starting => {
                                IMAGE_PULL_DEADLINE_MS.max(readiness_deadline_ms(svc))
                            }
                            _ => readiness_deadline_ms(svc),
                        };
                        let mut progress_ts = t.last_progress_at_ms.max(t.created_at_ms);
                        if t.revision != rolling_rev
                            && let Some(rollout_ts) = stack.rollout_started_at_ms
                        {
                            progress_ts = progress_ts.max(rollout_ts);
                        }
                        if now_ms >= progress_ts.saturating_add(deadline_ms) {
                            Some((
                                t.task_id.clone(),
                                t.stack.clone(),
                                t.service.clone(),
                                rolling_rev,
                            ))
                        } else {
                            None
                        }
                    })
                    .collect();

                // Mark EVERY timed-out task `stop_pending_drain = true` first so later Unknown
                // heartbeats cannot revive it and simultaneous timeouts all drain cleanly once
                // unrouted (never emitting StopTask while kiri-edge still references the task).
                for (task_id, _, _, _) in &timed_out {
                    if let Some(t) = self.state.tasks.get_mut(task_id) {
                        t.stop_pending_drain = true;
                        if t.state == TaskState::Running {
                            t.health = HealthState::Unhealthy;
                        }
                    }
                }

                for (task_id, stack_name, svc_name, rolling_rev) in timed_out {
                    let still_rolling = self.state.stacks.get(&stack_name).is_some_and(|s| {
                        s.status == RolloutStatus::RollingOut
                            && s.rolling_revision == Some(rolling_rev)
                    });
                    if !still_rolling {
                        if !self.task_still_routed_by_edge(&task_id) {
                            self.emit_stop_for_task(&task_id, 5, &mut effects);
                        }
                        continue;
                    }
                    let synthetic_obs = TaskObservation {
                        task_id,
                        attempt_id: String::new(),
                        generation: 0,
                        container_id: None,
                        mesh_ip: None,
                        state: TaskState::Draining,
                        health: HealthState::Unhealthy,
                        exit_code: None,
                        oom_killed: false,
                        error: Some("readiness deadline exceeded".to_owned()),
                        last_logs: Vec::new(),
                    };
                    self.trigger_auto_rollback(
                        now_ms,
                        &stack_name,
                        &svc_name,
                        rolling_rev,
                        &synthetic_obs,
                        &mut effects,
                    );
                }

                // 3b. Rollout-level stall deadline: rolls back only when no forward rollout
                //     progress has happened for at least `max(300s, service readiness deadline)`.
                let stalled_rollouts: Vec<(String, String, u64)> = self
                    .state
                    .stacks
                    .values()
                    .filter_map(|s| {
                        if s.status != RolloutStatus::RollingOut {
                            return None;
                        }
                        let rolling_rev = s.rolling_revision?;
                        let last_progress = s.rollout_started_at_ms?;
                        let sp = s.revisions.get(&rolling_rev)?;
                        let max_svc_deadline = sp
                            .services
                            .values()
                            .filter(|svc| svc.schedule.is_none())
                            .map(|svc| {
                                IMAGE_PULL_DEADLINE_MS
                                    .max(readiness_deadline_ms(svc))
                                    .saturating_add(u64::from(svc.update.drain_timeout_secs) * 1000)
                            })
                            .max()
                            .unwrap_or(300_000)
                            .max(300_000);
                        if now_ms >= last_progress.saturating_add(max_svc_deadline) {
                            // Prefer attributing the stall to an unconverged non-scheduled service.
                            let svc_name = sp
                                .services
                                .iter()
                                .find(|(name, svc)| {
                                    if svc.schedule.is_some() {
                                        return false;
                                    }
                                    let desired = s.effective_replicas(rolling_rev, name) as usize;
                                    let has_hc = svc.healthcheck.is_some();
                                    let requires_mesh = !svc.domains.is_empty();
                                    let ready = self
                                        .state
                                        .tasks
                                        .values()
                                        .filter(|t| {
                                            self.task_matches_service_revision(
                                                &s.name,
                                                name,
                                                rolling_rev,
                                                t,
                                            ) && if requires_mesh {
                                                t.is_routable(has_hc)
                                            } else {
                                                t.is_ready(has_hc)
                                            }
                                        })
                                        .count();
                                    ready < desired
                                })
                                .or_else(|| {
                                    sp.services.iter().find(|(_, svc)| svc.schedule.is_none())
                                })
                                .or_else(|| sp.services.iter().next())
                                .map_or_else(|| "stack".to_owned(), |(name, _)| name.clone());
                            Some((s.name.clone(), svc_name, rolling_rev))
                        } else {
                            None
                        }
                    })
                    .collect();

                for (stack_name, svc_name, rolling_rev) in stalled_rollouts {
                    let synthetic_obs = TaskObservation {
                        task_id: String::new(),
                        attempt_id: String::new(),
                        generation: 0,
                        container_id: None,
                        mesh_ip: None,
                        state: TaskState::Failed,
                        health: HealthState::Unhealthy,
                        exit_code: None,
                        oom_killed: false,
                        error: Some("rollout deadline exceeded".to_owned()),
                        last_logs: Vec::new(),
                    };
                    self.trigger_auto_rollback(
                        now_ms,
                        &stack_name,
                        &svc_name,
                        rolling_rev,
                        &synthetic_obs,
                        &mut effects,
                    );
                }

                // 4. Clear crash-loop backoffs for services that have remained at full desired
                //    ready capacity for at least CRASH_BACKOFF_RESET_STABLE_MS, then reconcile.
                self.maybe_clear_stabilized_backoffs(now_ms);
                self.reconcile_all_stacks(now_ms, &mut effects);
                self.trigger_scheduled_jobs(now_ms, &mut effects);
            }

            Command::PutSecret { name, digest } => {
                validate_secret_name(&name)?;
                validate_secret_digest(&digest)?;
                let next_ver = self.state.secrets.get(&name).map_or(1, |m| m.version + 1);
                self.state.secrets.insert(
                    name.clone(),
                    SecretMeta {
                        name,
                        version: next_ver,
                        digest,
                    },
                );
            }

            Command::DeleteSecret { name } => {
                validate_secret_name(&name)?;
                if !self.state.secrets.contains_key(&name) {
                    return Err(ApplyError::SecretNotFound(name));
                }
                for (stack_name, rec) in &self.state.stacks {
                    let used_in_spec = rec.revisions.values().any(|spec| {
                        spec.secrets.contains(&name)
                            || spec
                                .services
                                .values()
                                .any(|svc| svc.secrets.iter().any(|s| s == &name))
                    });
                    let used_in_pins = rec
                        .revision_secrets
                        .values()
                        .any(|pins| pins.contains_key(&name));
                    if used_in_spec || used_in_pins {
                        return Err(ApplyError::SecretInUse {
                            secret: name,
                            stack: stack_name.clone(),
                        });
                    }
                }
                for task in self.state.tasks.values() {
                    if (task.is_active() || (task.state == TaskState::Lost && !task.fenced))
                        && task.pinned_secrets.iter().any(|s| s.name == name)
                    {
                        return Err(ApplyError::SecretInUse {
                            secret: name,
                            stack: task.stack.clone(),
                        });
                    }
                }
                self.state.secrets.remove(&name);
            }

            Command::DeployStack {
                idempotency_key,
                expected_revision,
                spec,
            } => {
                let fp = command_fingerprint("DeployStack", &(&expected_revision, &spec));
                if self.check_idempotency(&idempotency_key, &fp)? {
                    return Ok(Vec::new());
                }
                self.start_rollout(now_ms, spec, expected_revision, None, &mut effects)?;
                self.record_idempotency(idempotency_key, fp);
            }

            Command::ScaleService {
                idempotency_key,
                stack,
                service,
                replicas,
            } => {
                let fp = command_fingerprint("ScaleService", &(&stack, &service, replicas));
                if self.check_idempotency(&idempotency_key, &fp)? {
                    return Ok(Vec::new());
                }
                if replicas > MAX_REPLICAS {
                    return Err(ApplyError::Validation(ValidationError::InvalidService {
                        service,
                        message: format!("replicas ({replicas}) exceeds maximum ({MAX_REPLICAS})"),
                    }));
                }
                let stack_rec = self
                    .state
                    .stacks
                    .get(&stack)
                    .cloned()
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                let target_rev = match (stack_rec.status, stack_rec.rolling_revision) {
                    (RolloutStatus::RollingOut, Some(rev)) => rev,
                    (RolloutStatus::Paused, Some(rev)) if stack_rec.active_revision == 0 => rev,
                    _ => stack_rec.active_revision,
                };
                let spec = stack_rec
                    .revisions
                    .get(&target_rev)
                    .cloned()
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                let svc_spec =
                    spec.services
                        .get(&service)
                        .ok_or_else(|| ApplyError::ServiceNotFound {
                            stack: stack.clone(),
                            service: service.clone(),
                        })?;

                if svc_spec.schedule.is_some() {
                    return Err(ApplyError::Validation(ValidationError::InvalidService {
                        service,
                        message: "scheduled jobs cannot be manually scaled".to_owned(),
                    }));
                }
                if let Some(bounds) = svc_spec.scale
                    && replicas != 0
                    && (replicas < bounds.min || replicas > bounds.max)
                {
                    return Err(ApplyError::ScaleOutOfBounds {
                        stack,
                        service,
                        requested: replicas,
                        min: bounds.min,
                        max: bounds.max,
                    });
                }
                if svc_spec.has_writable_volume() && replicas > 1 {
                    return Err(ApplyError::Validation(ValidationError::InvalidService {
                        service,
                        message:
                            "services with writable persistent volumes cannot exceed 1 replica"
                                .to_owned(),
                    }));
                }

                // Store scale override without mutating immutable revision specs.
                self.state
                    .service_crash_backoff
                    .remove(&format!("{stack}/{service}"));
                let prev_desired = stack_rec.effective_replicas(target_rev, &service);
                if let Some(rec) = self.state.stacks.get_mut(&stack) {
                    if (rec.status == RolloutStatus::RollingOut
                        || (rec.status == RolloutStatus::Paused && rec.active_revision == 0))
                        && rec.rolling_revision == Some(target_rev)
                    {
                        rec.rolling_replica_overrides
                            .insert(service.clone(), replicas);
                    } else {
                        rec.service_replica_overrides
                            .insert(service.clone(), replicas);
                    }
                }

                // Only enforce strict capacity on the scaled service when scaling up;
                // scaling down to free capacity must never be blocked by another service.
                let strict_scope = (replicas > prev_desired).then_some(Some(service.as_str()));
                self.reconcile_stack(now_ms, &stack, strict_scope, &mut effects)?;

                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    stack,
                    service: Some(service.clone()),
                    revision: target_rev,
                    kind: EventKind::ServiceScaled,
                    message: format!("scaled {service} to {replicas} replica(s)"),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
                self.record_idempotency(idempotency_key, fp);
            }

            Command::RollbackStack {
                idempotency_key,
                stack,
                target_revision,
            } => {
                let fp = command_fingerprint("RollbackStack", &(&stack, &target_revision));
                if self.check_idempotency(&idempotency_key, &fp)? {
                    return Ok(Vec::new());
                }
                let stack_rec = self
                    .state
                    .stacks
                    .get(&stack)
                    .cloned()
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                let target = target_revision
                    .or(stack_rec.previous_revision)
                    .unwrap_or_else(|| stack_rec.active_revision.saturating_sub(1));
                let target_spec = stack_rec.revisions.get(&target).cloned().ok_or_else(|| {
                    ApplyError::RollbackUnavailable {
                        stack: stack.clone(),
                        target,
                    }
                })?;
                let target_secrets = stack_rec.revision_secrets.get(&target).cloned();

                let next_rev = self.start_rollout(
                    now_ms,
                    target_spec,
                    Some(stack_rec.latest_revision()),
                    target_secrets,
                    &mut effects,
                )?;
                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    stack,
                    service: None,
                    revision: next_rev,
                    kind: EventKind::ManualRollback,
                    message: format!(
                        "manual rollback from revision {} to spec of revision {target} (new revision {next_rev})",
                        stack_rec.active_revision
                    ),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
                self.record_idempotency(idempotency_key, fp);
            }

            Command::RemoveStack {
                idempotency_key,
                stack,
            } => {
                let fp = command_fingerprint("RemoveStack", &stack);
                if self.check_idempotency(&idempotency_key, &fp)? {
                    return Ok(Vec::new());
                }
                let removed = self
                    .state
                    .stacks
                    .remove(&stack)
                    .ok_or_else(|| ApplyError::StackNotFound(stack.clone()))?;
                self.state
                    .retired_stack_revisions
                    .insert(stack.clone(), removed.latest_revision());
                let prefix = format!("{stack}/");
                self.state
                    .pending_cron_runs
                    .retain(|k, _| !k.starts_with(&prefix));
                self.state
                    .service_crash_backoff
                    .retain(|k, _| !k.starts_with(&prefix));
                self.sync_domain_owners();
                // Withdraw routes FIRST so routed backends wait for edge ack before stopping.
                self.sync_routes(now_ms, &stack, removed.active_revision, &mut effects);
                let ids: Vec<String> = self
                    .state
                    .tasks
                    .values()
                    .filter(|t| {
                        t.stack == stack
                            && t.is_active()
                            && !t.stop_requested
                            && !self.task_still_routed_by_edge(&t.task_id)
                    })
                    .map(|t| t.task_id.clone())
                    .collect();
                self.emit_stop_for_tasks(&ids, 30, &mut effects);
                effects.push(Effect::EmitEvent(DeploymentEvent {
                    timestamp_ms: now_ms,
                    stack,
                    service: None,
                    revision: removed.active_revision,
                    kind: EventKind::StackRemoved,
                    message: "stack removed".to_owned(),
                    exit_code: None,
                    last_logs: Vec::new(),
                }));
                self.record_idempotency(idempotency_key, fp);
            }

            Command::ReportObservation {
                machine_id,
                observation,
            } => {
                let Some(existing) = self.state.tasks.get(&observation.task_id).cloned() else {
                    return Ok(Vec::new());
                };
                // Strict generation equality and node/attempt match.
                if existing.machine_id != machine_id
                    || existing.attempt_id != observation.attempt_id
                    || observation.generation != existing.generation
                {
                    return Ok(Vec::new());
                }

                // Terminal states are FINAL and can NEVER be resurrected.
                if existing.state.is_terminal() {
                    if existing.state == TaskState::Lost
                        && !existing.fenced
                        && matches!(observation.state, TaskState::Stopped | TaskState::Failed)
                    {
                        if let Some(task) = self.state.tasks.get_mut(&observation.task_id) {
                            task.fenced = true;
                        }
                        self.reconcile_all_stacks(now_ms, &mut effects);
                    } else if !observation.state.is_terminal() {
                        // Zombie container still running on worker after terminal state: kill it!
                        effects.push(Effect::StopTask {
                            machine_id,
                            task_id: existing.task_id,
                            attempt_id: existing.attempt_id,
                            drain_timeout_secs: 5,
                        });
                    }
                    return Ok(effects);
                }

                // Before mutating task state, check whether the service had already achieved
                // CRASH_BACKOFF_RESET_STABLE_MS of continuous full readiness up to `now_ms`,
                // so a crash after >= 30s uptime without an intervening Tick resets backoff first.
                if !existing.stop_requested && !existing.scheduled_run {
                    self.maybe_clear_service_backoff(now_ms, &existing.stack, &existing.service);
                }

                // Once stop_requested, do not regress Draining back to Running/Starting/Assigned.
                let next_state = if existing.stop_requested && !observation.state.is_terminal() {
                    TaskState::Draining
                } else {
                    observation.state
                };

                let prev_health_before_obs = existing.health;
                let mut forward_rollout_progress = false;
                if let Some(task) = self.state.tasks.get_mut(&observation.task_id) {
                    let prev_state = task.state;
                    let prev_health = task.health;
                    task.state = next_state;
                    task.health = observation.health;
                    // Track forward lifecycle progress so slow image pulls (Assigned -> Starting)
                    // and healthy multi-wave rollouts do not prematurely trip deadlines.
                    if matches!(
                        (prev_state, next_state),
                        (
                            TaskState::Assigned,
                            TaskState::Starting | TaskState::Running
                        ) | (TaskState::Starting, TaskState::Running)
                    ) {
                        task.last_progress_at_ms = now_ms;
                        forward_rollout_progress = true;
                    }
                    if prev_health != HealthState::Healthy
                        && observation.health == HealthState::Healthy
                        && next_state == TaskState::Running
                    {
                        forward_rollout_progress = true;
                    }
                    if prev_health == HealthState::Healthy
                        && observation.health != HealthState::Healthy
                        && next_state == TaskState::Running
                    {
                        // Reset readiness clock on regression out of Healthy so carry-over or
                        // previously healthy tasks get a full deadline window instead of expiring
                        // instantaneously on the next Tick.
                        task.last_progress_at_ms = now_ms;
                    }
                    if existing.stop_requested && next_state.is_terminal() {
                        forward_rollout_progress = true;
                    }
                    if let Some(ip) = &observation.mesh_ip
                        && let Some(valid_ip) = kiri_stacks_proto::parse_routable_mesh_ip(ip)
                    {
                        task.mesh_ip = Some(valid_ip.to_string());
                    }
                }

                let stack_name = existing.stack;
                let svc_name = existing.service;
                let task_rev = existing.revision;
                let stop_requested = existing.stop_requested;
                let scheduled_run = existing.scheduled_run;

                if forward_rollout_progress
                    && let Some(rec) = self.state.stacks.get_mut(&stack_name)
                    && rec.status == RolloutStatus::RollingOut
                {
                    rec.rollout_started_at_ms = Some(now_ms);
                }

                // Clear crash-loop backoff ONLY once the entire service has been at full desired
                // ready capacity for at least CRASH_BACKOFF_RESET_STABLE_MS since the last failure.
                if !stop_requested && !scheduled_run {
                    self.maybe_clear_service_backoff(now_ms, &stack_name, &svc_name);
                }

                // Scheduled one-shot jobs exiting cleanly require no respawn or rollback.
                if scheduled_run {
                    self.reconcile_all_stacks(now_ms, &mut effects);
                    return Ok(effects);
                }

                let is_unexpected_exit = !stop_requested && observation.state == TaskState::Stopped;
                let is_failure = !stop_requested
                    && (observation.state == TaskState::Failed
                        || observation.oom_killed
                        || is_unexpected_exit
                        || (observation.state == TaskState::Running
                            && observation.health == HealthState::Unhealthy));

                let (is_rolling_target, in_monitor_window) = self
                    .state
                    .stacks
                    .get(&stack_name)
                    .map_or((false, false), |s| {
                        let rolling = s.status == RolloutStatus::RollingOut
                            && s.rolling_revision == Some(task_rev);
                        let monitoring = s.status == RolloutStatus::Steady
                            && s.active_revision == task_rev
                            && s.previous_revision.is_some()
                            && s.monitoring_until_ms.is_some_and(|u| now_ms < u);
                        (rolling, monitoring)
                    });

                if is_failure && (is_rolling_target || in_monitor_window) {
                    self.trigger_auto_rollback(
                        now_ms,
                        &stack_name,
                        &svc_name,
                        task_rev,
                        &observation,
                        &mut effects,
                    );
                } else if is_failure {
                    let repeated_unhealthy_heartbeat = observation.state == TaskState::Running
                        && observation.health == HealthState::Unhealthy
                        && prev_health_before_obs == HealthState::Unhealthy;

                    if !repeated_unhealthy_heartbeat {
                        // Record exponential crash-loop backoff (immediate on 1st failure, then
                        // 1s, 2s, 4s, ..., capped at 60s) so crash loops cannot flood dispatches.
                        let backoff_key = format!("{stack_name}/{svc_name}");
                        let prev_count = self
                            .state
                            .service_crash_backoff
                            .get(&backoff_key)
                            .map_or(0, |b| b.consecutive_failures);
                        let next_count = prev_count.saturating_add(1);
                        let delay_ms = if next_count <= 1 {
                            0
                        } else {
                            (1000u64 << (next_count - 2).min(6)).min(60_000)
                        };
                        self.state.service_crash_backoff.insert(
                            backoff_key,
                            CrashBackoffState {
                                consecutive_failures: next_count,
                                next_allowed_spawn_ms: now_ms.saturating_add(delay_ms),
                                last_failure_at_ms: now_ms,
                                stable_since_ms: None,
                            },
                        );
                    }

                    // Mark pending-drain and withdraw unhealthy task from routes FIRST so routed
                    // backends wait for edge acknowledgement before stopping, preventing drops.
                    if observation.state == TaskState::Running {
                        if let Some(t) = self.state.tasks.get_mut(&observation.task_id) {
                            t.stop_pending_drain = true;
                        }
                        self.sync_routes(now_ms, &stack_name, task_rev, &mut effects);
                        if !self.task_still_routed_by_edge(&observation.task_id) {
                            self.emit_stop_for_task(&observation.task_id, 5, &mut effects);
                        }
                    }
                    if !repeated_unhealthy_heartbeat {
                        let sanitized_logs = sanitize_logs(&observation.last_logs);
                        let sanitized_err =
                            observation.error.as_deref().map(sanitize_diagnostic_line);
                        effects.push(Effect::EmitEvent(DeploymentEvent {
                            timestamp_ms: now_ms,
                            stack: stack_name.clone(),
                            service: Some(svc_name),
                            revision: task_rev,
                            kind: EventKind::TaskReplaced,
                            message: sanitized_err.unwrap_or_else(|| {
                                if is_unexpected_exit {
                                    "steady-state task exited unexpectedly; reconciling replacement"
                                        .to_owned()
                                } else if observation.oom_killed {
                                    "steady-state task OOMKilled; reconciling replacement"
                                        .to_owned()
                                } else {
                                    "steady-state task unhealthy or failed; reconciling replacement"
                                        .to_owned()
                                }
                            }),
                            exit_code: observation.exit_code,
                            last_logs: sanitized_logs,
                        }));
                    }
                    self.reconcile_all_stacks(now_ms, &mut effects);
                } else {
                    self.reconcile_all_stacks(now_ms, &mut effects);
                }
            }

            Command::AckRouteGeneration { route_generation } => {
                if route_generation > self.state.route_generation {
                    return Err(ApplyError::InvalidRouteGeneration {
                        acked: route_generation,
                        current: self.state.route_generation,
                    });
                }
                if route_generation > self.state.acked_route_generation {
                    let prev_acked_gen = self.state.acked_route_generation;
                    let prev_acked = self.state.acked_routes.clone();
                    self.state.acked_route_generation = route_generation;
                    if let Some(table) = self.state.unacked_route_tables.remove(&route_generation) {
                        self.state.acked_routes = table;
                    }
                    self.state
                        .unacked_route_tables
                        .retain(|&g, _| g > route_generation);
                    // Only advance a rolling stack's stall timer if THIS ack first crossed its
                    // pending route generation or THIS stack's acknowledged routes actually changed.
                    let new_acked = &self.state.acked_routes;
                    for rec in self.state.stacks.values_mut() {
                        let crossed_pending = rec
                            .pending_route_generation
                            .is_some_and(|pg| pg > prev_acked_gen && pg <= route_generation);
                        if rec
                            .pending_route_generation
                            .is_some_and(|pg| pg <= route_generation)
                        {
                            rec.pending_route_generation = None;
                        }
                        if rec.status != RolloutStatus::RollingOut {
                            continue;
                        }
                        let routes_changed = prev_acked
                            .iter()
                            .filter(|r| r.stack == rec.name)
                            .ne(new_acked.iter().filter(|r| r.stack == rec.name));
                        if crossed_pending || routes_changed {
                            rec.rollout_started_at_ms = Some(now_ms);
                        }
                    }
                }
                self.reconcile_all_stacks(now_ms, &mut effects);
            }
        }

        Ok(effects)
    }

    pub(crate) fn maybe_clear_service_backoff(
        &mut self,
        now_ms: u64,
        stack_name: &str,
        svc_name: &str,
    ) {
        let key = format!("{stack_name}/{svc_name}");
        if !self.state.service_crash_backoff.contains_key(&key) {
            return;
        }
        let Some(stack) = self.state.stacks.get(stack_name) else {
            self.state.service_crash_backoff.remove(&key);
            return;
        };
        let rev = stack.active_revision;
        if rev == 0 {
            return;
        }
        let Some(svc_spec) = stack
            .revisions
            .get(&rev)
            .and_then(|sp| sp.services.get(svc_name))
        else {
            self.state.service_crash_backoff.remove(&key);
            return;
        };
        let desired = stack.effective_replicas(rev, svc_name) as usize;
        if desired == 0 {
            self.state.service_crash_backoff.remove(&key);
            return;
        }
        let has_hc = svc_spec.healthcheck.is_some();
        let ready_count = self
            .state
            .tasks
            .values()
            .filter(|t| {
                self.task_matches_service_revision(stack_name, svc_name, rev, t)
                    && t.is_ready(has_hc)
            })
            .count();
        if ready_count < desired {
            if let Some(b) = self.state.service_crash_backoff.get_mut(&key) {
                b.stable_since_ms = None;
            }
            return;
        }
        let should_clear = if let Some(b) = self.state.service_crash_backoff.get_mut(&key) {
            match b.stable_since_ms {
                None => {
                    b.stable_since_ms = Some(now_ms);
                    false
                }
                Some(since) => now_ms >= since.saturating_add(CRASH_BACKOFF_RESET_STABLE_MS),
            }
        } else {
            false
        };
        if should_clear {
            self.state.service_crash_backoff.remove(&key);
        }
    }

    pub(crate) fn maybe_clear_stabilized_backoffs(&mut self, now_ms: u64) {
        let keys: Vec<String> = self.state.service_crash_backoff.keys().cloned().collect();
        for key in keys {
            if let Some((stack_name, svc_name)) = key.split_once('/') {
                self.maybe_clear_service_backoff(now_ms, stack_name, svc_name);
            }
        }
    }
}

pub(crate) fn readiness_deadline_ms(svc: &ServiceSpec) -> u64 {
    if let Some(hc) = &svc.healthcheck {
        let secs = u64::from(hc.start_period_secs)
            .saturating_add(u64::from(hc.interval_secs).saturating_mul(u64::from(hc.retries)))
            .saturating_add(u64::from(hc.timeout_secs))
            .max(30);
        secs.saturating_mul(1000)
    } else {
        60_000
    }
}
