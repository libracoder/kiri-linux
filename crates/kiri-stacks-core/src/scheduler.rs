use std::collections::{BTreeMap, BTreeSet};

use crate::InMemoryStateMachine;
use crate::state::*;
use kiri_stacks_proto::{
    Assignment, GpuDevice, GpuRequirement, HealthState, NodeInfo, PROTOCOL_VERSION, SecretRef,
    ServiceSpec, SpreadStrategy, TaskState, ValidationError, is_specific_gpu_cdi_id,
};

impl InMemoryStateMachine {
    pub(crate) fn check_idempotency(
        &self,
        key: &str,
        fingerprint: &str,
    ) -> Result<bool, ApplyError> {
        if key.trim().is_empty() || key.len() > 256 || key.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ApplyError::Validation(ValidationError::InvalidField {
                kind: "idempotency_key",
                message: "must be 1 to 256 printable characters".to_owned(),
            }));
        }
        if let Some(entry) = self.state.idempotency_keys.get(key) {
            if entry.fingerprint == fingerprint {
                return Ok(true);
            }
            return Err(ApplyError::IdempotencyConflict {
                key: key.to_owned(),
            });
        }
        Ok(false)
    }

    pub(crate) fn record_idempotency(&mut self, key: String, fingerprint: String) {
        let seq = self.state.next_idempotency_seq;
        self.state.next_idempotency_seq = self.state.next_idempotency_seq.saturating_add(1);
        self.state
            .idempotency_keys
            .insert(key, IdempotencyEntry { seq, fingerprint });
        while self.state.idempotency_keys.len() > MAX_IDEMPOTENCY_KEYS {
            if let Some(oldest_key) = self
                .state
                .idempotency_keys
                .iter()
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone())
            {
                self.state.idempotency_keys.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    pub(crate) fn resolve_current_secrets(
        &self,
        names: &[String],
    ) -> Result<BTreeMap<String, SecretRef>, ApplyError> {
        let mut refs = BTreeMap::new();
        for name in names {
            let meta = self
                .state
                .secrets
                .get(name)
                .ok_or_else(|| ApplyError::SecretNotFound(name.clone()))?;
            refs.insert(
                name.clone(),
                SecretRef {
                    name: meta.name.clone(),
                    version: meta.version,
                    digest: meta.digest.clone(),
                },
            );
        }
        Ok(refs)
    }

    pub(crate) fn resolve_revision_secrets(
        &self,
        stack_name: &str,
        revision: u64,
        names: &[String],
    ) -> Result<Vec<SecretRef>, ApplyError> {
        let pinned = self
            .state
            .stacks
            .get(stack_name)
            .and_then(|s| s.revision_secrets.get(&revision));
        let mut refs = Vec::with_capacity(names.len());
        for name in names {
            if let Some(secret_ref) = pinned.and_then(|m| m.get(name)) {
                refs.push(secret_ref.clone());
            } else {
                let meta = self
                    .state
                    .secrets
                    .get(name)
                    .ok_or_else(|| ApplyError::SecretNotFound(name.clone()))?;
                refs.push(SecretRef {
                    name: meta.name.clone(),
                    version: meta.version,
                    digest: meta.digest.clone(),
                });
            }
        }
        Ok(refs)
    }

    pub(crate) fn is_volume_locked(&self, stack: &str, volume: &str) -> bool {
        self.state.tasks.values().any(|t| {
            t.stack == stack
                && t.holds_volume_lock()
                && t.writable_volumes.iter().any(|v| v == volume)
        })
    }

    pub(crate) fn any_writable_volume_locked(
        &self,
        stack: &str,
        spec: &ServiceSpec,
    ) -> Option<String> {
        spec.writable_volume_names()
            .into_iter()
            .find(|vol| self.is_volume_locked(stack, vol))
    }

    pub(crate) fn used_resources_excluding(
        &self,
        machine_id: &str,
        exclude_stack: Option<&str>,
        exclude_service: Option<&str>,
        retained_stack_services: Option<&BTreeSet<String>>,
    ) -> (u32, u64, BTreeSet<String>, BTreeSet<String>, BTreeSet<u16>) {
        let mut cpu = 0u32;
        let mut mem = 0u64;
        let mut gpus_phys = BTreeSet::new();
        let mut gpus_cdi = BTreeSet::new();
        let mut ports = BTreeSet::new();
        for task in self.state.tasks.values() {
            if task.machine_id != machine_id {
                continue;
            }
            if let Some(ex_stack) = exclude_stack
                && task.stack == ex_stack
            {
                let is_same_service = exclude_service == Some(task.service.as_str());
                let is_removed_service =
                    retained_stack_services.is_some_and(|kept| !kept.contains(&task.service));
                if is_same_service || is_removed_service {
                    continue;
                }
            }
            if task.holds_reservation() {
                cpu = cpu.saturating_add(task.cpu_millicores);
                mem = mem.saturating_add(task.memory_mib);
                for &p in &task.reserved_ports {
                    ports.insert(p);
                }
            }
            if task.holds_gpu_lock() {
                for g in &task.gpu_physical_ids {
                    gpus_phys.insert(g.clone());
                }
                for c in &task.gpu_cdi_ids {
                    gpus_cdi.insert(c.clone());
                }
            }
        }
        (cpu, mem, gpus_phys, gpus_cdi, ports)
    }

    pub(crate) fn used_resources(
        &self,
        machine_id: &str,
    ) -> (u32, u64, BTreeSet<String>, BTreeSet<String>, BTreeSet<u16>) {
        self.used_resources_excluding(machine_id, None, None, None)
    }

    pub(crate) fn gpu_device_matches(dev: &GpuDevice, req: &GpuRequirement) -> bool {
        if !dev.hooks_free || dev.vfio_bound {
            return false;
        }
        if dev.physical_id.trim().is_empty() || !is_specific_gpu_cdi_id(&dev.cdi_id) {
            return false;
        }
        if dev.vendor != req.vendor {
            return false;
        }
        if let Some(model) = &req.model
            && dev.model != *model
        {
            return false;
        }
        if let Some(min_vram) = req.min_vram_mib {
            match dev.vram_mib {
                Some(v) if v >= min_vram => {}
                _ => return false,
            }
        }
        true
    }

    pub(crate) fn select_gpus(
        node: &NodeInfo,
        req: &GpuRequirement,
        reserved_phys: &BTreeSet<String>,
        reserved_cdi: &BTreeSet<String>,
    ) -> Option<(Vec<String>, Vec<String>)> {
        let mut seen_physical = BTreeSet::new();
        let mut seen_cdi = BTreeSet::new();
        let mut chosen_phys = Vec::new();
        let mut chosen_cdi = Vec::new();

        // Sort deterministically by physical_id then cdi_id.
        let mut candidates: Vec<_> = node.gpus.iter().collect();
        candidates.sort_by(|a, b| {
            a.physical_id
                .cmp(&b.physical_id)
                .then_with(|| a.cdi_id.cmp(&b.cdi_id))
        });

        for dev in candidates {
            if !Self::gpu_device_matches(dev, req) {
                continue;
            }
            if reserved_phys.contains(&dev.physical_id)
                || reserved_cdi.contains(&dev.cdi_id)
                || !seen_physical.insert(dev.physical_id.clone())
                || !seen_cdi.insert(dev.cdi_id.clone())
            {
                continue;
            }
            chosen_phys.push(dev.physical_id.clone());
            chosen_cdi.push(dev.cdi_id.clone());
            if chosen_phys.len() == req.count as usize {
                return Some((chosen_phys, chosen_cdi));
            }
        }
        None
    }

    /// Verifies that enough currently eligible nodes can host `spec` once `(stack_name, svc_name)`'s
    /// own old tasks and any services removed/renamed in the incoming deploy are stopped
    /// (accounting for CPU, RAM, GPUs, and exclusive host ports held by all other stacks and kept
    /// sibling services).
    pub(crate) fn can_structurally_place(
        &self,
        now_ms: u64,
        stack_name: &str,
        svc_name: &str,
        spec: &ServiceSpec,
        retained_stack_services: &BTreeSet<String>,
    ) -> bool {
        let req_cpu = spec.resources.cpu_millicores.unwrap_or(0);
        let req_mem = spec.resources.memory_mib.unwrap_or(0);
        let req_ports = spec.required_host_ports();
        let needed_distinct_nodes = if req_ports.is_empty() {
            1usize
        } else {
            (spec.replicas as usize).max(1)
        };
        let mut eligible_count = 0usize;
        for node in self.state.nodes.values() {
            if !node.approved
                || !node.healthy
                || node.cordoned
                || node.lease_expires_at_ms <= now_ms
            {
                continue;
            }
            if let Some(pin) = &spec.placement.node
                && node.machine_id != *pin
            {
                continue;
            }
            if let Some(arch) = &spec.arch
                && node.arch != *arch
            {
                continue;
            }
            if !spec
                .placement
                .labels
                .iter()
                .all(|(k, v)| node.labels.get(k) == Some(v))
            {
                continue;
            }
            let (used_cpu, used_mem, reserved_phys, reserved_cdi, reserved_ports) = self
                .used_resources_excluding(
                    &node.machine_id,
                    Some(stack_name),
                    Some(svc_name),
                    Some(retained_stack_services),
                );
            if !req_ports.is_disjoint(&reserved_ports) {
                continue;
            }
            if used_cpu.saturating_add(req_cpu) > node.cpu_millicores_total
                || used_mem.saturating_add(req_mem) > node.memory_mib_total
            {
                continue;
            }
            if let Some(gpu_req) = &spec.gpu
                && Self::select_gpus(node, gpu_req, &reserved_phys, &reserved_cdi).is_none()
            {
                continue;
            }
            eligible_count += 1;
            if eligible_count >= needed_distinct_nodes {
                return true;
            }
        }
        false
    }

    /// Returns true when a `StartFirst` service requires exclusive host ports and no currently
    /// eligible node can host another replica without first stopping a port-conflicting task.
    pub(crate) fn needs_port_stop_first(&self, spec: &ServiceSpec) -> bool {
        if spec.update.order == kiri_stacks_proto::UpdateOrder::StopFirst {
            return false;
        }
        let req_ports = spec.required_host_ports();
        if req_ports.is_empty() {
            return false;
        }
        let req_cpu = spec.resources.cpu_millicores.unwrap_or(0);
        let req_mem = spec.resources.memory_mib.unwrap_or(0);
        let any_free_node = self.state.nodes.values().any(|node| {
            if !node.approved || !node.healthy || node.cordoned {
                return false;
            }
            if let Some(pin) = &spec.placement.node
                && node.machine_id != *pin
            {
                return false;
            }
            if let Some(arch) = &spec.arch
                && node.arch != *arch
            {
                return false;
            }
            if !spec
                .placement
                .labels
                .iter()
                .all(|(k, v)| node.labels.get(k) == Some(v))
            {
                return false;
            }
            let (used_cpu, used_mem, reserved_phys, reserved_cdi, reserved_ports) =
                self.used_resources(&node.machine_id);
            if !req_ports.is_disjoint(&reserved_ports) {
                return false;
            }
            if used_cpu.saturating_add(req_cpu) > node.cpu_millicores_total
                || used_mem.saturating_add(req_mem) > node.memory_mib_total
            {
                return false;
            }
            if let Some(gpu_req) = &spec.gpu
                && Self::select_gpus(node, gpu_req, &reserved_phys, &reserved_cdi).is_none()
            {
                return false;
            }
            true
        });
        !any_free_node
    }

    pub(crate) fn choose_node(
        &self,
        now_ms: u64,
        stack: &str,
        service: &str,
        spec: &ServiceSpec,
        existing_counts_by_node: &BTreeMap<String, usize>,
        existing_counts_by_label: &BTreeMap<Option<String>, usize>,
    ) -> Result<(String, Vec<String>, Vec<String>), ApplyError> {
        let req_cpu = spec.resources.cpu_millicores.unwrap_or(0);
        let req_mem = spec.resources.memory_mib.unwrap_or(0);
        let req_ports = spec.required_host_ports();

        struct ScoredCandidate {
            spread_score: usize,
            node_count: usize,
            machine_id: String,
            phys_gpus: Vec<String>,
            cdi_gpus: Vec<String>,
        }

        let mut scored: Vec<ScoredCandidate> = Vec::new();
        let mut saw_port_conflict = false;

        for node in self.state.nodes.values() {
            if !node.approved
                || !node.healthy
                || node.cordoned
                || node.lease_expires_at_ms <= now_ms
            {
                continue;
            }
            if let Some(pin) = &spec.placement.node
                && node.machine_id != *pin
            {
                continue;
            }
            if let Some(arch) = &spec.arch
                && node.arch != *arch
            {
                continue;
            }
            if !spec
                .placement
                .labels
                .iter()
                .all(|(k, v)| node.labels.get(k) == Some(v))
            {
                continue;
            }

            let (used_cpu, used_mem, reserved_phys, reserved_cdi, reserved_ports) =
                self.used_resources(&node.machine_id);
            if !req_ports.is_disjoint(&reserved_ports) {
                saw_port_conflict = true;
                continue;
            }
            if used_cpu.saturating_add(req_cpu) > node.cpu_millicores_total {
                continue;
            }
            if used_mem.saturating_add(req_mem) > node.memory_mib_total {
                continue;
            }

            let (phys_gpus, cdi_gpus) = if let Some(gpu_req) = &spec.gpu {
                match Self::select_gpus(node, gpu_req, &reserved_phys, &reserved_cdi) {
                    Some(pair) => pair,
                    None => continue,
                }
            } else {
                (Vec::new(), Vec::new())
            };

            let node_count = *existing_counts_by_node.get(&node.machine_id).unwrap_or(&0);
            let spread_score = match &spec.placement.spread {
                Some(SpreadStrategy::Label { key }) => {
                    let bucket = node.labels.get(key).cloned();
                    *existing_counts_by_label.get(&bucket).unwrap_or(&0)
                }
                Some(SpreadStrategy::Node) | None => node_count,
            };

            scored.push(ScoredCandidate {
                spread_score,
                node_count,
                machine_id: node.machine_id.clone(),
                phys_gpus,
                cdi_gpus,
            });
        }

        // Deterministic sort: lowest spread bucket, lowest node count, lexicographic machine_id.
        scored.sort_by(|a, b| {
            a.spread_score
                .cmp(&b.spread_score)
                .then_with(|| a.node_count.cmp(&b.node_count))
                .then_with(|| a.machine_id.cmp(&b.machine_id))
        });

        if let Some(best) = scored.into_iter().next() {
            Ok((best.machine_id, best.phys_gpus, best.cdi_gpus))
        } else {
            let reason = if saw_port_conflict {
                format!(
                    "required host port(s) {:?} are already in use on all eligible workers",
                    req_ports.into_iter().collect::<Vec<_>>()
                )
            } else if spec.gpu.is_some() {
                "no eligible healthy worker with required hook-free GPU capacity".to_owned()
            } else if let Some(pin) = &spec.placement.node {
                format!("pinned node {pin:?} is unavailable or lacks capacity")
            } else {
                "no eligible healthy worker meets placement and resource constraints".to_owned()
            };
            Err(ApplyError::InsufficientCapacity {
                stack: stack.to_owned(),
                service: service.to_owned(),
                reason,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_task(
        &mut self,
        now_ms: u64,
        stack: &str,
        service: &str,
        revision: u64,
        spec: &ServiceSpec,
        scheduled_run: bool,
        effects: &mut Vec<Effect>,
    ) -> Result<String, ApplyError> {
        // Hard single-writer defense-in-depth gate: never dispatch a second writable volume holder.
        if let Some(locked_vol) = self.any_writable_volume_locked(stack, spec) {
            return Err(ApplyError::InsufficientCapacity {
                stack: stack.to_owned(),
                service: service.to_owned(),
                reason: format!(
                    "writable volume {locked_vol:?} is still locked by an active or unfenced task"
                ),
            });
        }

        let secrets = self.resolve_revision_secrets(stack, revision, &spec.secrets)?;

        let mut counts_by_node: BTreeMap<String, usize> = BTreeMap::new();
        let mut counts_by_label: BTreeMap<Option<String>, usize> = BTreeMap::new();
        for t in self.state.tasks.values() {
            if t.stack == stack
                && t.service == service
                && t.holds_reservation()
                && !t.stop_requested
                && self.task_matches_service_revision(stack, service, revision, t)
            {
                *counts_by_node.entry(t.machine_id.clone()).or_insert(0) += 1;
                if let Some(SpreadStrategy::Label { key }) = &spec.placement.spread {
                    let bucket = self
                        .state
                        .nodes
                        .get(&t.machine_id)
                        .and_then(|n| n.labels.get(key).cloned());
                    *counts_by_label.entry(bucket).or_insert(0) += 1;
                }
            }
        }

        let (machine_id, gpu_physical_ids, gpu_cdi_ids) = self.choose_node(
            now_ms,
            stack,
            service,
            spec,
            &counts_by_node,
            &counts_by_label,
        )?;

        let seq = self.state.next_task_seq;
        self.state.next_task_seq += 1;
        let generation = self.state.next_generation;
        self.state.next_generation += 1;

        let task_id = format!("{stack}-{service}-r{revision}-{seq}");
        let attempt_id = format!("{task_id}-a1");
        let writable_volumes = spec.writable_volume_names();
        let stateful = !writable_volumes.is_empty();

        let assignment = Assignment {
            protocol_version: PROTOCOL_VERSION,
            task_id: task_id.clone(),
            attempt_id: attempt_id.clone(),
            stack: stack.to_owned(),
            service: service.to_owned(),
            revision,
            generation,
            epoch: self.state.epoch,
            spec: spec.clone(),
            devices: gpu_cdi_ids.clone(),
            secrets: secrets.clone(),
            lease_secs: stateful.then_some(DEFAULT_STATEFUL_LEASE_SECS),
        };

        let record = TaskRecord {
            task_id: task_id.clone(),
            attempt_id,
            stack: stack.to_owned(),
            service: service.to_owned(),
            revision,
            machine_id: machine_id.clone(),
            generation,
            cpu_millicores: spec.resources.cpu_millicores.unwrap_or(0),
            memory_mib: spec.resources.memory_mib.unwrap_or(0),
            gpu_physical_ids,
            gpu_cdi_ids,
            reserved_ports: spec.required_host_ports().into_iter().collect(),
            writable_volumes,
            pinned_secrets: secrets,
            stateful,
            scheduled_run,
            created_at_ms: now_ms,
            last_progress_at_ms: now_ms,
            state: TaskState::Assigned,
            health: HealthState::Unknown,
            mesh_ip: None,
            stop_requested: false,
            stop_pending_drain: false,
            fenced: false,
        };

        self.state.tasks.insert(task_id.clone(), record);
        effects.push(Effect::DispatchAssignment {
            machine_id,
            assignment: Box::new(assignment),
        });
        Ok(task_id)
    }

    pub(crate) fn emit_stop_for_task(
        &mut self,
        task_id: &str,
        drain_timeout_secs: u32,
        effects: &mut Vec<Effect>,
    ) {
        if let Some(task) = self.state.tasks.get_mut(task_id)
            && task.is_active()
            && !task.stop_requested
        {
            task.stop_requested = true;
            task.state = TaskState::Draining;
            effects.push(Effect::StopTask {
                machine_id: task.machine_id.clone(),
                task_id: task.task_id.clone(),
                attempt_id: task.attempt_id.clone(),
                drain_timeout_secs,
            });
        }
    }

    pub(crate) fn emit_stop_for_tasks(
        &mut self,
        task_ids: &[String],
        drain_timeout_secs: u32,
        effects: &mut Vec<Effect>,
    ) {
        for id in task_ids {
            self.emit_stop_for_task(id, drain_timeout_secs, effects);
        }
    }

    /// True if `task` satisfies the container specification and secret versions of
    /// `(stack_name, service, target_rev)`. Unchanged services (`Noop` or pure `Scale`)
    /// stay compatible across revisions so healthy containers are never unnecessarily restarted.
    pub(crate) fn task_matches_service_revision(
        &self,
        stack_name: &str,
        service: &str,
        target_rev: u64,
        task: &TaskRecord,
    ) -> bool {
        if task.stack != stack_name || task.service != service {
            return false;
        }
        if task.revision == target_rev {
            return true;
        }
        let Some(stack) = self.state.stacks.get(stack_name) else {
            return false;
        };
        let (Some(task_svc), Some(target_svc)) = (
            stack
                .revisions
                .get(&task.revision)
                .and_then(|s| s.services.get(service)),
            stack
                .revisions
                .get(&target_rev)
                .and_then(|s| s.services.get(service)),
        ) else {
            return false;
        };
        let mut a = task_svc.clone();
        let mut b = target_svc.clone();
        a.replicas = 0;
        b.replicas = 0;
        if a != b {
            return false;
        }
        // Check pinned secret versions match as well.
        let target_secrets = stack.revision_secrets.get(&target_rev);
        for secret_name in &target_svc.secrets {
            let expected = target_secrets.and_then(|m| m.get(secret_name));
            let actual = task.pinned_secrets.iter().find(|r| r.name == *secret_name);
            if expected != actual {
                return false;
            }
        }
        true
    }

    pub(crate) fn is_target_revision_all_ready(
        &self,
        stack: &StackRecord,
        target_rev: u64,
    ) -> bool {
        let Some(target_spec) = stack.revisions.get(&target_rev) else {
            return false;
        };
        for (svc_name, svc_spec) in &target_spec.services {
            if svc_spec.schedule.is_some() {
                continue;
            }
            let desired = stack.effective_replicas(target_rev, svc_name) as usize;
            let has_hc = svc_spec.healthcheck.is_some();
            let requires_mesh = !svc_spec.domains.is_empty();
            let ready_count = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(&stack.name, svc_name, target_rev, t)
                        && if requires_mesh {
                            t.is_routable(has_hc)
                        } else {
                            t.is_ready(has_hc)
                        }
                })
                .count();
            if ready_count < desired {
                return false;
            }
        }
        true
    }
}
