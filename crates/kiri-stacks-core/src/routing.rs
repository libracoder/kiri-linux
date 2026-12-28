use std::collections::{BTreeMap, BTreeSet};

use crate::InMemoryStateMachine;
use crate::state::*;
use kiri_stacks_proto::{DeploymentEvent, DomainSpec, EventKind, PublishedRoute, RouteBackend};

impl InMemoryStateMachine {
    pub(crate) fn task_in_routes(routes: &[PublishedRoute], task_id: &str) -> bool {
        routes
            .iter()
            .any(|r| r.backends.iter().any(|b| b.task_id == task_id))
    }

    pub(crate) fn task_still_routed_by_edge(&self, task_id: &str) -> bool {
        Self::task_in_routes(&self.state.acked_routes, task_id)
            || Self::task_in_routes(&self.state.published_routes, task_id)
            || self
                .state
                .unacked_route_tables
                .values()
                .any(|tbl| Self::task_in_routes(tbl, task_id))
    }

    pub(crate) fn sync_domain_owners(&mut self) {
        // Retain existing owners whose active/rolling revision still declares that host.
        self.state.domain_owners.retain(|host, owner| {
            self.state.stacks.get(owner).is_some_and(|s| {
                [Some(s.active_revision), s.rolling_revision]
                    .into_iter()
                    .flatten()
                    .filter(|&r| r > 0)
                    .filter_map(|r| s.revisions.get(&r))
                    .any(|spec| {
                        spec.services
                            .values()
                            .flat_map(|svc| svc.domains.iter())
                            .any(|d| d.host == *host)
                    })
            })
        });
        // Assign any unclaimed domain from active/rolling stacks deterministically.
        for stack in self.state.stacks.values() {
            for rev in [Some(stack.active_revision), stack.rolling_revision]
                .into_iter()
                .flatten()
                .filter(|&r| r > 0)
            {
                if let Some(spec) = stack.revisions.get(&rev) {
                    for domain in spec.services.values().flat_map(|svc| svc.domains.iter()) {
                        self.state
                            .domain_owners
                            .entry(domain.host.clone())
                            .or_insert_with(|| stack.name.clone());
                    }
                }
            }
        }
    }

    pub(crate) fn build_published_routes(&self) -> Vec<PublishedRoute> {
        let mut routes = Vec::new();
        let mut emitted_hosts = BTreeSet::new();

        for stack in self.state.stacks.values() {
            let rolling_cutover = match (stack.status, stack.rolling_revision) {
                (RolloutStatus::RollingOut, Some(target_rev))
                    if self.is_target_revision_all_ready(stack, target_rev) =>
                {
                    Some(target_rev)
                }
                _ => None,
            };

            let route_rev = if let Some(target_rev) = rolling_cutover {
                target_rev
            } else if stack.active_revision > 0 {
                stack.active_revision
            } else {
                continue;
            };

            let Some(spec) = stack.revisions.get(&route_rev) else {
                continue;
            };

            let stop_first_draining = match (stack.status, stack.rolling_revision) {
                (RolloutStatus::RollingOut, Some(r)) if rolling_cutover.is_none() => {
                    self.stop_first_tasks_to_drain(stack, r)
                }
                (RolloutStatus::RolledBack, _) if stack.active_revision > 0 => {
                    self.stop_first_tasks_to_drain(stack, stack.active_revision)
                }
                _ => BTreeSet::new(),
            };

            for (svc_name, svc_spec) in &spec.services {
                if svc_spec.domains.is_empty() {
                    continue;
                }
                let desired = stack.effective_replicas(route_rev, svc_name) as usize;
                let has_hc = svc_spec.healthcheck.is_some();

                for domain in &svc_spec.domains {
                    // Never emit duplicate hosts across stacks (e.g. if another stack claimed a
                    // dropped host during monitoring before a rollback).
                    if let Some(owner) = self.state.domain_owners.get(&domain.host)
                        && owner != &stack.name
                    {
                        continue;
                    }
                    if !emitted_hosts.insert(domain.host.clone()) {
                        continue;
                    }

                    let domain_host_compatible = |candidate: &DomainSpec| {
                        candidate.host == domain.host
                            && candidate.tls == domain.tls
                            && candidate.proxy_protocol == domain.proxy_protocol
                    };

                    let mut chosen: Vec<&TaskRecord> = if desired == 0 {
                        Vec::new()
                    } else {
                        let target_ready: Vec<&TaskRecord> = self
                            .state
                            .tasks
                            .values()
                            .filter(|t| {
                                self.task_matches_service_revision(
                                    &stack.name,
                                    svc_name,
                                    route_rev,
                                    t,
                                ) && t.is_routable(has_hc)
                                    && !stop_first_draining.contains(&t.task_id)
                            })
                            .collect();

                        if rolling_cutover == Some(route_rev) {
                            // Cutover: route to up to `desired` ready target tasks.
                            let mut sorted = target_ready;
                            sorted.sort_by(|a, b| a.task_id.cmp(&b.task_id));
                            sorted.truncate(desired);
                            sorted
                        } else if matches!(
                            stack.status,
                            RolloutStatus::RollingOut | RolloutStatus::Paused
                        ) && let Some(rolling_rev) = stack.rolling_revision
                        {
                            let rolling_svc_matches_domain = stack
                                .revisions
                                .get(&rolling_rev)
                                .and_then(|s| s.services.get(svc_name))
                                .filter(|rs| rs.domains.iter().any(&domain_host_compatible));

                            let mut old_only: Vec<&TaskRecord> = self
                                .state
                                .tasks
                                .values()
                                .filter(|t| {
                                    t.stack == stack.name
                                        && t.service == *svc_name
                                        && !stop_first_draining.contains(&t.task_id)
                                        && !self.task_matches_service_revision(
                                            &stack.name,
                                            svc_name,
                                            rolling_rev,
                                            t,
                                        )
                                        && stack
                                            .revisions
                                            .get(&t.revision)
                                            .and_then(|s| s.services.get(svc_name))
                                            .is_some_and(|task_svc| {
                                                task_svc.domains.iter().any(&domain_host_compatible)
                                                    && t.is_routable(task_svc.healthcheck.is_some())
                                            })
                                })
                                .collect();
                            old_only.sort_by(|a, b| {
                                a.revision
                                    .cmp(&b.revision)
                                    .then_with(|| a.task_id.cmp(&b.task_id))
                            });

                            if let Some(rolling_svc) = rolling_svc_matches_domain {
                                let new_hc = rolling_svc.healthcheck.is_some();
                                let rolling_desired =
                                    stack.effective_replicas(rolling_rev, svc_name) as usize;
                                let mut new_ready: Vec<&TaskRecord> = self
                                    .state
                                    .tasks
                                    .values()
                                    .filter(|t| {
                                        self.task_matches_service_revision(
                                            &stack.name,
                                            svc_name,
                                            rolling_rev,
                                            t,
                                        ) && t.is_routable(new_hc)
                                    })
                                    .collect();
                                new_ready.sort_by(|a, b| a.task_id.cmp(&b.task_id));

                                // Before any new task is ready, preserve active_revision's current
                                // capacity (`desired`). While paused, cap strictly to `desired`
                                // (keeping lowest generation/id first, matching scale-down eviction).
                                // During active rollout with ready new tasks, blend toward `rolling_desired`.
                                if stack.status == RolloutStatus::Paused {
                                    let mut combined: Vec<&TaskRecord> = new_ready;
                                    combined.extend(old_only);
                                    combined.sort_by(|a, b| {
                                        a.generation
                                            .cmp(&b.generation)
                                            .then_with(|| a.task_id.cmp(&b.task_id))
                                    });
                                    combined.truncate(desired);
                                    combined
                                } else {
                                    let blend_cap = if new_ready.is_empty() {
                                        desired
                                    } else {
                                        rolling_desired
                                    };
                                    let keep_old = blend_cap.saturating_sub(new_ready.len());
                                    let mut blended: Vec<&TaskRecord> =
                                        old_only.into_iter().rev().take(keep_old).collect();
                                    blended.extend(new_ready.into_iter().take(blend_cap));
                                    blended
                                }
                            } else if stack.status == RolloutStatus::Paused {
                                old_only.sort_by(|a, b| {
                                    a.generation
                                        .cmp(&b.generation)
                                        .then_with(|| a.task_id.cmp(&b.task_id))
                                });
                                old_only.into_iter().take(desired).collect()
                            } else {
                                // Rolling revision changed TLS/proxy-protocol or removed this host;
                                // keep healthy tasks from active and superseded revisions serving
                                // until full cutover.
                                old_only.into_iter().rev().take(desired).collect()
                            }
                        } else if stack.status == RolloutStatus::RolledBack
                            && target_ready.len() < desired
                        {
                            // During rollback recovery, keep healthy non-draining tasks from other
                            // revisions serving when their own revision declared a compatible host
                            // (each backend uses its own revision's port) and passes its own probe.
                            let mut fallback_healthy: Vec<&TaskRecord> = self
                                .state
                                .tasks
                                .values()
                                .filter(|t| {
                                    t.stack == stack.name
                                        && t.service == *svc_name
                                        && !stop_first_draining.contains(&t.task_id)
                                        && !self.task_matches_service_revision(
                                            &stack.name,
                                            svc_name,
                                            route_rev,
                                            t,
                                        )
                                        && stack
                                            .revisions
                                            .get(&t.revision)
                                            .and_then(|s| s.services.get(svc_name))
                                            .is_some_and(|task_svc| {
                                                task_svc.domains.iter().any(&domain_host_compatible)
                                                    && t.is_routable(task_svc.healthcheck.is_some())
                                            })
                                })
                                .collect();
                            fallback_healthy.sort_by(|a, b| a.task_id.cmp(&b.task_id));
                            let need = desired.saturating_sub(target_ready.len());
                            let mut blended = target_ready;
                            blended.extend(fallback_healthy.into_iter().take(need));
                            blended
                        } else {
                            // Steady state: cap to `desired` by dropping the exact excess tasks
                            // that `pick_tasks_to_stop` will retire so scale-down drains routes first.
                            let mut steady = target_ready;
                            if steady.len() > desired {
                                let excess = steady.len() - desired;
                                let drop_ids: BTreeSet<String> = self
                                    .pick_tasks_to_stop(
                                        &stack.name,
                                        svc_name,
                                        route_rev,
                                        has_hc,
                                        excess,
                                    )
                                    .into_iter()
                                    .collect();
                                steady.retain(|t| !drop_ids.contains(&t.task_id));
                            }
                            steady
                        }
                    };
                    chosen.sort_by(|a, b| a.task_id.cmp(&b.task_id));

                    let backends = chosen
                        .iter()
                        .filter_map(|t| {
                            let backend_port = stack
                                .revisions
                                .get(&t.revision)
                                .and_then(|s| s.services.get(svc_name))
                                .and_then(|ts| {
                                    ts.domains.iter().find(|d| domain_host_compatible(d))
                                })
                                .map_or(domain.port, |d| d.port);
                            t.mesh_ip.as_ref().map(|ip| RouteBackend {
                                task_id: t.task_id.clone(),
                                machine_id: t.machine_id.clone(),
                                address: ip.clone(),
                                port: backend_port,
                            })
                        })
                        .collect();
                    routes.push(PublishedRoute {
                        stack: stack.name.clone(),
                        service: svc_name.clone(),
                        domain: domain.clone(),
                        backends,
                    });
                }
            }
        }
        routes
    }

    pub(crate) fn sync_routes(
        &mut self,
        now_ms: u64,
        stack_name: &str,
        revision: u64,
        effects: &mut Vec<Effect>,
    ) -> Option<u64> {
        let desired = self.build_published_routes();
        if desired == self.state.published_routes {
            return None;
        }
        self.state.route_generation += 1;
        let generation = self.state.route_generation;
        self.state.published_routes = desired.clone();
        self.state
            .unacked_route_tables
            .insert(generation, desired.clone());
        effects.push(Effect::PublishRouteGeneration {
            generation,
            routes: desired,
        });
        effects.push(Effect::EmitEvent(DeploymentEvent {
            timestamp_ms: now_ms,
            stack: stack_name.to_owned(),
            service: None,
            revision,
            kind: EventKind::RoutesPublished,
            message: format!("published route generation {generation}"),
            exit_code: None,
            last_logs: Vec::new(),
        }));
        Some(generation)
    }

    /// Selects `count` task IDs to stop for scale-down, preferring unready tasks,
    /// nodes with higher replica concentration, and newer generations.
    pub(crate) fn pick_tasks_to_stop(
        &self,
        stack: &str,
        service: &str,
        revision: u64,
        has_hc: bool,
        count: usize,
    ) -> Vec<String> {
        let mut node_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut candidates: Vec<&TaskRecord> = self
            .state
            .tasks
            .values()
            .filter(|t| {
                self.task_matches_service_revision(stack, service, revision, t)
                    && t.is_active()
                    && !t.stop_requested
            })
            .collect();
        for t in &candidates {
            *node_counts.entry(t.machine_id.clone()).or_insert(0) += 1;
        }
        candidates.sort_by(|a, b| {
            a.is_ready(has_hc)
                .cmp(&b.is_ready(has_hc))
                .then_with(|| {
                    let ca = node_counts.get(&a.machine_id).copied().unwrap_or(0);
                    let cb = node_counts.get(&b.machine_id).copied().unwrap_or(0);
                    cb.cmp(&ca)
                })
                .then_with(|| b.generation.cmp(&a.generation))
                .then_with(|| b.task_id.cmp(&a.task_id))
        });
        candidates
            .into_iter()
            .take(count)
            .map(|t| t.task_id.clone())
            .collect()
    }
}
