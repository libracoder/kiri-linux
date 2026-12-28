use std::collections::BTreeSet;

use crate::InMemoryStateMachine;
use crate::state::*;
use kiri_stacks_proto::{NodeInfo, ServiceSpec, UpdateOrder};

impl InMemoryStateMachine {
    /// Computes the set of old-revision task IDs that must stop BEFORE replacement tasks can
    /// start (`StopFirst` or writable-volume conflict), honoring `parallelism`.
    pub(crate) fn stop_first_tasks_to_drain(
        &self,
        stack: &StackRecord,
        target_rev: u64,
    ) -> BTreeSet<String> {
        let mut to_drain = BTreeSet::new();
        let Some(target_spec) = stack.revisions.get(&target_rev) else {
            return to_drain;
        };
        let target_writable_vols: BTreeSet<String> = target_spec
            .services
            .values()
            .flat_map(ServiceSpec::writable_volume_names)
            .collect();

        // Any active obsolete task holding a writable volume needed by a service in target_spec.
        for t in self.state.tasks.values() {
            if t.stack == stack.name
                && t.is_active()
                && !t.stop_requested
                && !t.scheduled_run
                && !self.task_matches_service_revision(&stack.name, &t.service, target_rev, t)
                && t.writable_volumes
                    .iter()
                    .any(|v| target_writable_vols.contains(v))
            {
                to_drain.insert(t.task_id.clone());
            }
        }

        // 1. For each StopFirst service (or StartFirst service whose exclusive host ports are
        //    occupied on every eligible node), drain up to `parallelism` of its OWN old tasks at
        //    a time, accounting for draining old tasks, vacant slots, and unready replacement
        //    tasks so at most `parallelism` replicas are unavailable at once.
        for (svc_name, svc_spec) in &target_spec.services {
            let effective_sf = svc_spec.update.order == UpdateOrder::StopFirst
                || self.needs_port_stop_first(svc_spec);
            if svc_spec.schedule.is_some() || !effective_sf {
                continue;
            }
            let desired = stack.effective_replicas(target_rev, svc_name) as usize;
            let parallelism = svc_spec.update.parallelism.max(1) as usize;
            let has_hc = svc_spec.healthcheck.is_some();
            let requires_mesh = !svc_spec.domains.is_empty();
            let mut old_active: Vec<&TaskRecord> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack.name
                        && t.service == *svc_name
                        && t.is_active()
                        && !self.task_matches_service_revision(&stack.name, svc_name, target_rev, t)
                })
                .collect();
            let old_draining_count = old_active.iter().filter(|t| t.stop_requested).count();
            let old_undrained_count = old_active.len().saturating_sub(old_draining_count);
            let new_active: Vec<&TaskRecord> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(&stack.name, svc_name, target_rev, t)
                        && t.is_active()
                        && !t.stop_requested
                })
                .collect();
            let new_active_count = new_active.len();
            let new_unready_count = new_active
                .iter()
                .filter(|t| {
                    if requires_mesh {
                        !t.is_routable(has_hc)
                    } else {
                        !t.is_ready(has_hc)
                    }
                })
                .count();
            let vacant_slots =
                desired.saturating_sub(old_active.len().saturating_add(new_active_count));
            let in_flight = old_draining_count
                .saturating_add(new_unready_count)
                .saturating_add(vacant_slots);
            let budget = if desired == 0 {
                old_undrained_count
            } else if svc_spec.update.order != UpdateOrder::StopFirst {
                // StartFirst port-conflict fallback: never drain an old task while any
                // replacement is already in flight or when target replica count is already
                // placed, and cap draining to the ready surplus (min 1 when saturated) so
                // spare-node surge rollouts keep full ready capacity throughout.
                if new_unready_count > 0
                    || old_draining_count > 0
                    || vacant_slots > 0
                    || new_active_count >= desired
                {
                    0
                } else {
                    let surplus = old_undrained_count
                        .saturating_add(new_active_count)
                        .saturating_sub(desired);
                    let cap = surplus.max(1);
                    parallelism
                        .min(cap)
                        .min(desired.saturating_sub(new_active_count))
                        .min(old_undrained_count)
                }
            } else {
                parallelism
                    .saturating_sub(in_flight)
                    .min(old_undrained_count)
            };
            old_active.retain(|t| !t.stop_requested);
            old_active.sort_by(|a, b| a.task_id.cmp(&b.task_id));
            for t in old_active.into_iter().take(budget) {
                to_drain.insert(t.task_id.clone());
            }
        }

        // 2. For any StopFirst service in `target_spec` that actually has an open slot to fill
        //    right now (`new_active + own_old_active < desired`), check whether an eligible
        //    healthy node fits once ONLY tasks already stopping (`stop_requested` or in
        //    `to_drain`) release their resources. Only if NO eligible node fits:
        //      a) pick an eligible node where freeing an inclusion-minimal set of removed or
        //         scaled-to-zero service tasks unblocks placement, preferring fewer routed drains
        //         then fewer total drains;
        //      b) if no removed/zeroed subset alone unblocks placement AND `svc_name` has no
        //         tasks currently in flight, evaluate both own-only and combined (removed + own)
        //         inclusion-minimal sets across all eligible nodes in one unified pass, preferring
        //         fewer own drains, then fewer routed drains, then fewer total drains.
        //    After the loop, run one global redundancy-pruning pass over task IDs added by Loop 2
        //    so mixed-resource multi-service targets never leave an earlier drain behind once a
        //    later service's drain satisfies every Loop 2 service on its own.
        let retained_services: BTreeSet<String> = target_spec
            .services
            .iter()
            .filter(|(name, svc)| {
                svc.schedule.is_some() || stack.effective_replicas(target_rev, name) > 0
            })
            .map(|(name, _)| name.clone())
            .collect();
        let used_after_stopping =
            |draining: &BTreeSet<String>,
             machine_id: &str|
             -> (u32, u64, BTreeSet<String>, BTreeSet<String>, BTreeSet<u16>) {
                let mut cpu = 0u32;
                let mut mem = 0u64;
                let mut gpus_phys = BTreeSet::new();
                let mut gpus_cdi = BTreeSet::new();
                let mut ports = BTreeSet::new();
                for task in self.state.tasks.values() {
                    if task.machine_id != machine_id {
                        continue;
                    }
                    let is_stopping_same_stack = task.stack == stack.name
                        && task.is_active()
                        && !task.scheduled_run
                        && (task.stop_requested || draining.contains(&task.task_id));
                    if is_stopping_same_stack {
                        continue;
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
            };
        let fits_spec_on_node = |node: &NodeInfo,
                                 spec: &ServiceSpec,
                                 used_cpu: u32,
                                 used_mem: u64,
                                 reserved_phys: &BTreeSet<String>,
                                 reserved_cdi: &BTreeSet<String>,
                                 reserved_ports: &BTreeSet<u16>| {
            let r_cpu = spec.resources.cpu_millicores.unwrap_or(0);
            let r_mem = spec.resources.memory_mib.unwrap_or(0);
            if !spec.required_host_ports().is_disjoint(reserved_ports) {
                return false;
            }
            if used_cpu.saturating_add(r_cpu) > node.cpu_millicores_total
                || used_mem.saturating_add(r_mem) > node.memory_mib_total
            {
                return false;
            }
            if let Some(gpu_req) = &spec.gpu
                && Self::select_gpus(node, gpu_req, reserved_phys, reserved_cdi).is_none()
            {
                return false;
            }
            true
        };
        let mut stop_first_services: Vec<(&String, &ServiceSpec)> = target_spec
            .services
            .iter()
            .filter(|(_, svc)| {
                svc.schedule.is_none()
                    && (svc.update.order == UpdateOrder::StopFirst
                        || self.needs_port_stop_first(svc))
            })
            .collect();
        stop_first_services.sort_by(|(a_name, a_spec), (b_name, b_spec)| {
            let a_gpu = a_spec.gpu.as_ref().map_or(0, |g| g.count);
            let b_gpu = b_spec.gpu.as_ref().map_or(0, |g| g.count);
            let a_cpu = a_spec.resources.cpu_millicores.unwrap_or(0);
            let b_cpu = b_spec.resources.cpu_millicores.unwrap_or(0);
            let a_mem = a_spec.resources.memory_mib.unwrap_or(0);
            let b_mem = b_spec.resources.memory_mib.unwrap_or(0);
            b_gpu
                .cmp(&a_gpu)
                .then_with(|| b_cpu.cmp(&a_cpu))
                .then_with(|| b_mem.cmp(&a_mem))
                .then_with(|| a_name.cmp(b_name))
        });

        let mut loop2_added: Vec<String> = Vec::new();
        let mut loop2_added_set: BTreeSet<String> = BTreeSet::new();
        let mut loop2_satisfied: Vec<(&ServiceSpec, Vec<&NodeInfo>)> = Vec::new();

        for (svc_name, svc_spec) in stop_first_services {
            let desired = stack.effective_replicas(target_rev, svc_name) as usize;
            if desired == 0 {
                continue;
            }
            let has_hc = svc_spec.healthcheck.is_some();
            let requires_mesh = !svc_spec.domains.is_empty();
            let new_active_tasks: Vec<&TaskRecord> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    self.task_matches_service_revision(&stack.name, svc_name, target_rev, t)
                        && t.is_active()
                        && !t.stop_requested
                })
                .collect();
            let new_active = new_active_tasks.len();
            let own_old_tasks: Vec<&TaskRecord> = self
                .state
                .tasks
                .values()
                .filter(|t| {
                    t.stack == stack.name
                        && t.service == *svc_name
                        && t.is_active()
                        && !self.task_matches_service_revision(&stack.name, svc_name, target_rev, t)
                })
                .collect();
            let own_old_active = own_old_tasks.len();
            // Skip if no open slot exists to spawn into right now (matches `open_slots` in
            // `reconcile_stack` so healthy removed services are never drained unnecessarily).
            if new_active.saturating_add(own_old_active) >= desired {
                continue;
            }
            let req_cpu = svc_spec.resources.cpu_millicores.unwrap_or(0);
            let req_mem = svc_spec.resources.memory_mib.unwrap_or(0);
            let eligible_nodes: Vec<&NodeInfo> = self
                .state
                .nodes
                .values()
                .filter(|node| {
                    node.approved
                        && node.healthy
                        && !node.cordoned
                        && svc_spec
                            .placement
                            .node
                            .as_ref()
                            .is_none_or(|pin| node.machine_id == *pin)
                        && svc_spec.arch.as_ref().is_none_or(|arch| node.arch == *arch)
                        && svc_spec
                            .placement
                            .labels
                            .iter()
                            .all(|(k, v)| node.labels.get(k) == Some(v))
                })
                .collect();

            let fits_on_node = |node: &NodeInfo,
                                used_cpu: u32,
                                used_mem: u64,
                                reserved_phys: &BTreeSet<String>,
                                reserved_cdi: &BTreeSet<String>,
                                reserved_ports: &BTreeSet<u16>| {
                fits_spec_on_node(
                    node,
                    svc_spec,
                    used_cpu,
                    used_mem,
                    reserved_phys,
                    reserved_cdi,
                    reserved_ports,
                )
            };

            let fits_after_own_stopping = eligible_nodes.iter().any(|node| {
                let (u_cpu, u_mem, r_phys, r_cdi, r_ports) =
                    used_after_stopping(&to_drain, &node.machine_id);
                fits_on_node(node, u_cpu, u_mem, &r_phys, &r_cdi, &r_ports)
            });
            if fits_after_own_stopping {
                loop2_satisfied.push((svc_spec, eligible_nodes));
                continue;
            }

            // Selects an inclusion-minimal subset of `candidates` on `node` whose removal makes
            // `svc_spec` fit. Each candidate is `(task, is_own)`. Ordering puts removed/zeroed
            // tasks before own tasks, unrouted tasks before routed tasks, and higher deficit
            // coverage (including exact GPU device matches) first; reverse pruning then drops any
            // unneeded task (dropping excess own tasks, routed tasks when unrouted tasks suffice,
            // and smaller/non-matching tasks first).
            let select_minimal_drain_on_node = |node: &NodeInfo,
                                                candidates: Vec<(&TaskRecord, bool)>,
                                                base_draining: &BTreeSet<String>|
             -> Option<(usize, usize, Vec<String>)> {
                let (base_cpu, base_mem, base_phys, base_cdi, base_ports) =
                    used_after_stopping(base_draining, &node.machine_id);
                if fits_on_node(node, base_cpu, base_mem, &base_phys, &base_cdi, &base_ports) {
                    return Some((0, 0, Vec::new()));
                }

                let mut seen_ids = BTreeSet::new();
                let filtered: Vec<(&TaskRecord, bool)> = candidates
                    .into_iter()
                    .filter(|(t, _)| {
                        !base_draining.contains(&t.task_id) && seen_ids.insert(t.task_id.as_str())
                    })
                    .collect();
                if filtered.is_empty() {
                    return None;
                }

                let mut trial = base_draining.clone();
                for (t, _) in &filtered {
                    trial.insert(t.task_id.clone());
                }
                let (all_cpu, all_mem, all_phys, all_cdi, all_ports) =
                    used_after_stopping(&trial, &node.machine_id);
                if !fits_on_node(node, all_cpu, all_mem, &all_phys, &all_cdi, &all_ports) {
                    return None;
                }

                let cpu_deficit = base_cpu
                    .saturating_add(req_cpu)
                    .saturating_sub(node.cpu_millicores_total);
                let mem_deficit = base_mem
                    .saturating_add(req_mem)
                    .saturating_sub(node.memory_mib_total);
                let gpu_deficit: usize = if let Some(gpu_req) = &svc_spec.gpu {
                    if Self::select_gpus(node, gpu_req, &base_phys, &base_cdi).is_some() {
                        0
                    } else {
                        let mut free_phys = BTreeSet::new();
                        let mut free_cdi = BTreeSet::new();
                        let mut free_matching = 0usize;
                        for dev in &node.gpus {
                            if Self::gpu_device_matches(dev, gpu_req)
                                && !base_phys.contains(&dev.physical_id)
                                && !base_cdi.contains(&dev.cdi_id)
                                && free_phys.insert(dev.physical_id.as_str())
                                && free_cdi.insert(dev.cdi_id.as_str())
                            {
                                free_matching += 1;
                            }
                        }
                        (gpu_req.count as usize)
                            .saturating_sub(free_matching)
                            .max(1)
                    }
                } else {
                    0
                };

                let score_task = |t: &TaskRecord| -> u128 {
                    let mut score = 0u128;
                    if cpu_deficit > 0 && t.cpu_millicores > 0 {
                        score += (t.cpu_millicores.min(cpu_deficit) as u128) * 1_000_000
                            / (cpu_deficit as u128);
                    }
                    if mem_deficit > 0 && t.memory_mib > 0 {
                        score += (t.memory_mib.min(mem_deficit) as u128) * 1_000_000
                            / (mem_deficit as u128);
                    }
                    if gpu_deficit > 0
                        && let Some(gpu_req) = &svc_spec.gpu
                    {
                        let mut seen_phys = BTreeSet::new();
                        let mut seen_cdi = BTreeSet::new();
                        let mut matching = 0usize;
                        for dev in &node.gpus {
                            if Self::gpu_device_matches(dev, gpu_req)
                                && (t.gpu_physical_ids.contains(&dev.physical_id)
                                    || t.gpu_cdi_ids.contains(&dev.cdi_id))
                                && seen_phys.insert(dev.physical_id.as_str())
                                && seen_cdi.insert(dev.cdi_id.as_str())
                            {
                                matching += 1;
                            }
                        }
                        if matching > 0 {
                            score += (matching.min(gpu_deficit) as u128) * 1_000_000
                                / (gpu_deficit as u128);
                        }
                    }
                    score
                };

                let mut scored: Vec<(&TaskRecord, bool, bool, u128)> = filtered
                    .into_iter()
                    .map(|(t, is_own)| {
                        (
                            t,
                            is_own,
                            self.task_still_routed_by_edge(&t.task_id),
                            score_task(t),
                        )
                    })
                    .collect();

                scored.sort_by(|a, b| {
                    a.1.cmp(&b.1)
                        .then_with(|| a.2.cmp(&b.2))
                        .then_with(|| b.3.cmp(&a.3))
                        .then_with(|| a.0.task_id.cmp(&b.0.task_id))
                });

                for (t, _, _, _) in scored.iter().rev() {
                    trial.remove(&t.task_id);
                    let (u_cpu, u_mem, r_phys, r_cdi, r_ports) =
                        used_after_stopping(&trial, &node.machine_id);
                    if !fits_on_node(node, u_cpu, u_mem, &r_phys, &r_cdi, &r_ports) {
                        trial.insert(t.task_id.clone());
                    }
                }

                let mut own_drained = 0usize;
                let mut routed_drained = 0usize;
                let mut chosen = Vec::new();
                for (t, is_own, is_routed, _) in scored {
                    if trial.contains(&t.task_id) {
                        if is_own {
                            own_drained += 1;
                        }
                        if is_routed {
                            routed_drained += 1;
                        }
                        chosen.push(t.task_id.clone());
                    }
                }
                Some((own_drained, routed_drained, chosen))
            };

            let removed_candidates_on_node = |machine_id: &str| -> Vec<(&TaskRecord, bool)> {
                let mut v: Vec<(&TaskRecord, bool)> = self
                    .state
                    .tasks
                    .values()
                    .filter(|t| {
                        t.stack == stack.name
                            && t.machine_id == machine_id
                            && t.is_active()
                            && !t.stop_requested
                            && !t.scheduled_run
                            && !retained_services.contains(&t.service)
                    })
                    .map(|t| (t, false))
                    .collect();
                v.sort_by(|(a, _), (b, _)| a.task_id.cmp(&b.task_id));
                v
            };

            let own_candidates_on_node = |machine_id: &str| -> Vec<(&TaskRecord, bool)> {
                let mut v: Vec<(&TaskRecord, bool)> = own_old_tasks
                    .iter()
                    .copied()
                    .filter(|t| t.machine_id == machine_id && !t.stop_requested)
                    .map(|t| (t, true))
                    .collect();
                v.sort_by(|(a, _), (b, _)| a.task_id.cmp(&b.task_id));
                v
            };

            // (a) Pick an eligible node where freeing an inclusion-minimal set of removed/zeroed
            //     service tasks makes `svc_spec` fit, preferring fewer routed drains, then fewer
            //     total drains.
            if let Some(best_ids) = eligible_nodes
                .iter()
                .filter_map(|node| {
                    let cands = removed_candidates_on_node(&node.machine_id);
                    select_minimal_drain_on_node(node, cands, &to_drain).map(
                        |(_, routed_drained, ids)| {
                            (routed_drained, ids.len(), node.machine_id.as_str(), ids)
                        },
                    )
                })
                .min_by(|a, b| {
                    a.0.cmp(&b.0)
                        .then_with(|| a.1.cmp(&b.1))
                        .then_with(|| a.2.cmp(b.2))
                })
                .map(|(_, _, _, ids)| ids)
            {
                for id in best_ids {
                    if to_drain.insert(id.clone()) && loop2_added_set.insert(id.clone()) {
                        loop2_added.push(id);
                    }
                }
                loop2_satisfied.push((svc_spec, eligible_nodes));
                continue;
            }

            // (b) Unified fallback for self-blocking StopFirst scale-ups and 2D rebalancing: if
            //     nothing is in flight for `svc_name`, evaluate both own-only and combined
            //     (removed + own) inclusion-minimal sets across every eligible node and pick the
            //     candidate minimizing `(own_drained, routed_drained, total_drained, machine_id)`.
            //     This prevents an own-only solution draining 2 replicas from short-circuiting a
            //     combined solution that drains only 1 own replica plus a removed sibling.
            let has_own_in_flight = own_old_tasks
                .iter()
                .any(|t| t.stop_requested || to_drain.contains(&t.task_id))
                || new_active_tasks.iter().any(|t| {
                    if requires_mesh {
                        !t.is_routable(has_hc)
                    } else {
                        !t.is_ready(has_hc)
                    }
                });
            if !has_own_in_flight
                && let Some(best_ids) = eligible_nodes
                    .iter()
                    .flat_map(|node| {
                        let own = own_candidates_on_node(&node.machine_id);
                        let mut combined = removed_candidates_on_node(&node.machine_id);
                        combined.extend(own.iter().copied());
                        let own_sol = select_minimal_drain_on_node(node, own, &to_drain);
                        let combined_sol = select_minimal_drain_on_node(node, combined, &to_drain);
                        [own_sol, combined_sol].into_iter().flatten().map(
                            move |(own_drained, routed_drained, ids)| {
                                (
                                    own_drained,
                                    routed_drained,
                                    ids.len(),
                                    node.machine_id.as_str(),
                                    ids,
                                )
                            },
                        )
                    })
                    .min_by(|a, b| {
                        a.0.cmp(&b.0)
                            .then_with(|| a.1.cmp(&b.1))
                            .then_with(|| a.2.cmp(&b.2))
                            .then_with(|| a.3.cmp(b.3))
                    })
                    .map(|(_, _, _, _, ids)| ids)
            {
                for id in best_ids {
                    if to_drain.insert(id.clone()) && loop2_added_set.insert(id.clone()) {
                        loop2_added.push(id);
                    }
                }
                loop2_satisfied.push((svc_spec, eligible_nodes));
            }
        }

        // Global redundancy-pruning pass over task IDs added in Loop 2: try removing retained
        // (own) tasks first, then routed tasks, then earlier-added tasks; keep any removal when
        // every Loop 2 satisfied StopFirst service still fits on at least one eligible node.
        if loop2_added.len() > 1 {
            let mut prune_order: Vec<(usize, String)> =
                loop2_added.into_iter().enumerate().collect();
            prune_order.sort_by(|(a_idx, a_id), (b_idx, b_id)| {
                let a_own = self
                    .state
                    .tasks
                    .get(a_id)
                    .is_some_and(|t| retained_services.contains(&t.service));
                let b_own = self
                    .state
                    .tasks
                    .get(b_id)
                    .is_some_and(|t| retained_services.contains(&t.service));
                let a_routed = self.task_still_routed_by_edge(a_id);
                let b_routed = self.task_still_routed_by_edge(b_id);
                b_own
                    .cmp(&a_own)
                    .then_with(|| b_routed.cmp(&a_routed))
                    .then_with(|| a_idx.cmp(b_idx))
            });
            for (_, id) in prune_order {
                to_drain.remove(&id);
                let all_fit = loop2_satisfied.iter().all(|(spec, nodes)| {
                    nodes.iter().any(|node| {
                        let (u_cpu, u_mem, r_phys, r_cdi, r_ports) =
                            used_after_stopping(&to_drain, &node.machine_id);
                        fits_spec_on_node(node, spec, u_cpu, u_mem, &r_phys, &r_cdi, &r_ports)
                    })
                });
                if !all_fit {
                    to_drain.insert(id);
                }
            }
        }
        to_drain
    }
}
