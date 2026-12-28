import type { ServiceSpec, StackEventKind, StackRecord, StackSpec, StackStatus, StackSummary } from "../api/types";
import { enc } from "../api/client";

export const stackPath = (name: string): string => `/api/v1/stacks/${enc(name)}`;
export const MAX_REPLICAS = 1024;

export type Tone = "ok" | "warn" | "bad";
const STATUS: Record<StackStatus, [Tone, string]> = { steady: ["ok", "Steady"], "rolling-out": ["warn", "Rolling out"], paused: ["bad", "Paused"], "rolled-back": ["warn", "Rolled back"], failed: ["bad", "Failed"] };
/** The controller calls a stack steady once its revision has converged. One that has since lost replicas reads as degraded. */
export function stackStatus(status: StackStatus, running: number, desired: number): [Tone, string] {
  return status === "steady" && running < desired ? ["bad", "Degraded"] : STATUS[status] ?? ["warn", status];
}
export const summaryStatus = (s: StackSummary): [Tone, string] => stackStatus(s.status, s.running_tasks, s.desired_replicas);

export const EVENT: Record<StackEventKind, [string, Tone | "off"]> = {
  "deploy-started": ["Deploy started", "off"], "routes-published": ["Routes published", "off"], "deploy-completed": ["Deploy completed", "ok"], "deploy-failed": ["Deploy failed", "bad"], "auto-rollback": ["Automatic rollback", "bad"], "rollout-paused": ["Rollout paused", "bad"],
  "manual-rollback": ["Rollback asked for", "warn"], "service-scaled": ["Scaled", "off"], "task-replaced": ["Task replaced", "warn"], "scheduled-run-started": ["Scheduled run", "off"], "node-fenced": ["Node fenced", "warn"], "stack-removed": ["Stack removed", "off"],
};

/** The revision people mean when they look at a stack: the one rolling out, else the active one. */
export const shownRevision = (r: StackRecord): number => r.rolling_revision ?? r.active_revision;
/** Replicas asked for, counting what was scaled by hand. Same rule as StackRecord::effective_replicas. */
export function wantedReplicas(r: StackRecord, revision: number, service: string): number {
  const by = r.rolling_revision === revision ? r.rolling_replica_overrides[service] : r.active_revision === revision ? r.service_replica_overrides[service] : undefined;
  return by ?? r.revisions[revision]?.services[service]?.replicas ?? 0;
}
export const latestRevision = (r: StackRecord): number => Math.max(r.active_revision, ...Object.keys(r.revisions).map(Number));
/** Revisions a rollback can go to, newest first. */
export const rollbackTargets = (r: StackRecord): number[] => Object.keys(r.revisions).map(Number).filter((n) => n !== shownRevision(r)).sort((a, b) => b - a);
export const maxReplicas = (s: ServiceSpec): number => (s.volumes.some((v) => !v.read_only) ? 1 : s.scale?.max ?? MAX_REPLICAS);

/** Whether a setting looks like a credential. Same rule as is_likely_secret_env in kiri-stacks-compose. */
export function looksSecret(key: string, value: string): boolean {
  const v = value.trim(), k = key.toUpperCase();
  if (!v) return false;
  if (/:\/\/[^/?]*?:[^/?]+@[^/?@]+/.test(v)) return true;
  if (/_(FILE|PATH|HOST|PORT|USER|USERNAME|ENABLED|LIMIT|COUNT|TOKENS)$/.test(k) || /^(ALLOW_EMPTY_|MAX_|MIN_)/.test(k) || /^(true|false|yes|no|on|off)$/i.test(v)) return false;
  return /PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIAL|_(PASS|PWD|KEY)$|^(PASS|AUTH)$/.test(k);
}
/** A spec that is safe to put on screen: settings that look like credentials lose their value. */
export function safeSpec(spec: StackSpec): { spec: StackSpec; hidden: number } {
  let hidden = 0;
  const env = (e: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(e).map(([k, v]) => (looksSecret(k, v) ? (hidden++, [k, "(hidden)"]) : [k, v])));
  return { spec: { ...spec, services: Object.fromEntries(Object.entries(spec.services).map(([n, s]) => [n, { ...s, env: env(s.env) }])) }, hidden };
}

/** Reads NAME=value lines the way a .env file is written. Answers the first line it cannot read. */
export function parseEnv(text: string): { env: Record<string, string>; bad: number } {
  const env: Record<string, string> = {}, lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]!.trim();
    if (!l || l.startsWith("#")) continue;
    const m = /^(?:export\s+)?([A-Za-z_][\w.-]*)\s*=\s*(.*)$/.exec(l);
    if (!m) return { env, bad: i + 1 };
    const quoted = /^(["'])(.*)\1\s*(?:#.*)?$/.exec(m[2]!);
    env[m[1]!] = quoted ? quoted[2]! : m[2]!.replace(/\s+#.*$/, "");
  }
  return { env, bad: 0 };
}
