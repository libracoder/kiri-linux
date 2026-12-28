import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, enc, errorText } from "../api/client";
import type {
  ComposeInput, DeploymentEvent, Diagnostic, GpuVendor, NodeInfo, PublishedRouteTable, SecretCandidate, SecretMetadata, ServicePlanAction, ServiceSpec, StackActionResponse, StackDeployRequest, StackDeployResponse, StackDetailResponse, StackMigrateResponse, StackPlanResponse,
  StackRecord, StackSummary, TaskRecord, TaskState,
} from "../api/types";
import { confirm, Foot, openModal, SidePanel } from "../components/overlay";
import { Banner, Btn, CodeBlock, copyText, cx, Empty, Field, Kv, Mono, Muted, Pager, Pill, Row, RowMenu, Search, Sec, Seg, Select, St, Sub, Table, Tabs, usePaged } from "../components/ui";
import { hostOf } from "../lib/fleet";
import { download, fmtAgo, fmtBytes, fmtMb, plural, sum } from "../lib/format";
import { EVENT, latestRevision, maxReplicas, parseEnv, rollbackTargets, safeSpec, shownRevision, stackPath, stackStatus, summaryStatus, wantedReplicas, type Tone } from "../lib/stacks";
import { closeDrawer, getRoute, go, navigate, openDrawer, setDrawerTab, setQuery, useRoute } from "../state/router";
import { canEdit, change, useStore } from "../state/store";
import { useApi } from "../state/useApi";

const revs = (s: StackSummary): string => (s.rolling_revision === null ? `r${s.active_revision}` : s.active_revision ? `r${s.active_revision} to r${s.rolling_revision}` : `r${s.rolling_revision}`);
const VENDOR: Record<GpuVendor, string> = { nvidia: "NVIDIA", amd: "AMD", intel: "Intel" };
const ago = (ms: number): string => fmtAgo(Math.floor(ms / 1000));

/* ---- Changes ---- */
const scaleTo = (stack: string, service: string, replicas: number): Promise<boolean> => change("Scale", () => api<StackActionResponse>("POST", `${stackPath(stack)}/scale`, { service, replicas }), () => `${service} is scaling to ${plural(replicas, "replica")}`);
const removeStack = (name: string): void => confirm({
  title: `Remove ${name}?`, text: "All of its tasks are stopped and its domains stop answering. Named volumes and secrets stay.", label: "Remove stack",
  run: async () => { if (await change("Remove", () => api<StackActionResponse>("DELETE", stackPath(name)), () => `${name} removed`) && getRoute().drawer?.id === name) closeDrawer(); },
});
const askRollback = (name: string): void => openModal(`Roll back ${name}`, (close) => <RollbackForm name={name} close={close} />);
const askScale = (name: string): void => openModal(`Scale ${name}`, (close) => <ScaleForm name={name} close={close} />);

function RollbackForm({ name, close }: { name: string; close: () => void }) {
  const got = useApi<StackDetailResponse>(stackPath(name)), [pick, setPick] = useState("");
  if (!got.data) return got.error ? <Banner title="Could not load this stack">{got.error}</Banner> : <Muted>Loading</Muted>;
  const r = got.data.stack, to = rollbackTargets(r), target = Number(pick) || (to.includes(r.previous_revision ?? 0) ? r.previous_revision! : to[0]), old = target ? r.revisions[target] : undefined;
  if (!target || !old) return <><p style={{ margin: 0 }}>This stack has no earlier revision to go back to.</p><Foot><Btn onClick={close}>Close</Btn></Foot></>;
  return (
    <><Field label="Go back to">{(id) => <Select id={id} label="Go back to" value={String(target)} onChange={setPick} options={to.map((n) => ({ value: String(n), label: `Revision ${n}${n === r.previous_revision ? ", the one before" : ""}` }))} />}</Field>
      <Kv rows={Object.entries(old.services).map(([n, s]) => [n, <Mono key={n}>{s.image}</Mono>])} />
      <p className="muted" style={{ margin: 0 }}>It rolls out as revision {latestRevision(r) + 1}, with the secret versions that revision {target} used.</p>
      <Foot><Btn onClick={close}>Cancel</Btn><Btn tone="p" icon="undo" edit onClick={() => { close(); void change("Rollback", () => api<StackActionResponse>("POST", `${stackPath(name)}/rollback`, { target_revision: target }), () => `${name} is rolling back to revision ${target}`); }}>Roll back</Btn></Foot></>
  );
}
function ScaleForm({ name, close }: { name: string; close: () => void }) {
  const got = useApi<StackDetailResponse>(stackPath(name));
  if (!got.data) return got.error ? <Banner title="Could not load this stack">{got.error}</Banner> : <Muted>Loading</Muted>;
  const d = got.data, spec = d.rolling_spec ?? d.active_spec, can = Object.entries(spec?.services ?? {}).filter(([, s]) => !s.schedule);
  return <>{can.length ? can.map(([n, s]) => <div className="li" key={n}><div><b>{n}</b><Sub>{bounds(s)}</Sub></div><Scaler stack={d.stack} name={n} spec={s} /></div>) : <Muted>Its services run on a schedule, so there is nothing to scale.</Muted>}<Foot><Btn onClick={close}>Done</Btn></Foot></>;
}
const bounds = (s: ServiceSpec): string => (s.volumes.some((v) => !v.read_only) ? "One replica at most: it writes to a volume" : s.scale ? `${s.scale.min} to ${s.scale.max}, or 0 to pause it` : "0 pauses it");
function Scaler({ stack, name, spec }: { stack: StackRecord; name: string; spec: ServiceSpec }) {
  const want = wantedReplicas(stack, shownRevision(stack), name), [draft, setDraft] = useState<string | null>(null), [busy, setBusy] = useState(false), max = maxReplicas(spec), text = draft ?? String(want), n = /^\d+$/.test(text) ? Number(text) : NaN;
  const ok = n === 0 || (n >= (spec.scale?.min ?? 0) && n <= max), step = (by: number): void => setDraft(String(Math.min(max, Math.max(0, (Number.isNaN(n) ? want : n) + by))));
  const send = async (e: FormEvent): Promise<void> => { e.preventDefault(); if (!ok || n === want || busy) return; setBusy(true); if (await scaleTo(stack.name, name, n)) setDraft(null); setBusy(false); };
  return (
    <form className="scaler" onSubmit={(e) => void send(e)}><Btn small aria-label={`One replica fewer for ${name}`} edit disabled={busy || n <= 0} onClick={() => step(-1)}>-</Btn>
      <input className="inp mono" inputMode="numeric" aria-label={`Replicas of ${name}`} aria-invalid={!ok} title={ok ? undefined : bounds(spec)} value={text} disabled={busy || !canEdit()} onChange={(e) => setDraft(e.target.value.trim())} />
      <Btn small aria-label={`One replica more for ${name}`} edit disabled={busy || n >= max} onClick={() => step(1)}>+</Btn><Btn small type="submit" edit disabled={busy || !ok || n === want}>Scale</Btn></form>
  );
}

/* ---- The page ---- */
export function Stacks() {
  const s = useStore(), { tab } = useRoute();
  return (
    <section className="page on" id="p-stacks">
      <Tabs label="Stacks sections" at={tab} onPick={(t) => navigate({ ...getRoute(), tab: t, q: {} })} items={[{ id: "list", label: "Stacks", n: s.stacks?.stacks.length ?? null }, { id: "deploy", label: "Deploy", more: "and migrate" }, { id: "secrets", label: "Secrets" }, { id: "routes", label: "Routes", more: "and nodes" }]}
        end={tab === "list" && <span className="end"><Btn tone="p" small edit icon="plus" onClick={() => go("stacks", { tab: "deploy" })}>Deploy stack</Btn></span>} />
      {tab === "deploy" ? <Deploy /> : tab === "secrets" ? <Secrets /> : tab === "routes" ? <RoutesAndNodes /> : <List />}
    </section>
  );
}
const Fact = ({ name, value, of, note }: { name: string; value: ReactNode; of?: string; note: string }) => <div className="stat"><small>{name}</small><b>{value}{of && <em> {of}</em>}</b><i>{note}</i></div>;
const ackText = (at: number, target: number): string => (at >= target ? `Edge is on generation ${target}` : `Edge is on ${at}, moving to ${target}`);

function List() {
  const { stacks: got } = useStore(), { q } = useRoute(), table = useApi<PublishedRouteTable>("/api/v1/stack-routes", 5000).data, nodes = useApi<NodeInfo[]>("/api/v1/stack-nodes", 5000).data, all = got?.stacks ?? [], find = (q.q ?? "").trim().toLowerCase();
  const word = (s: StackSummary): string => summaryStatus(s)[1], states = [...new Set(all.map(word))].sort(), st = states.includes(q.state ?? "") ? q.state! : "";
  const rows = all.filter((s) => (!st || word(s) === st) && (!find || `${s.name} ${s.domains.join(" ")}`.toLowerCase().includes(find))), { shown, page, setPage } = usePaged(rows, 15, `${find}${st}`);
  if (!got) return <div className="card"><Empty icon="stack" title="The controller did not list any stacks" text="This controller may be older than Kiri Stacks. Update it, then come back." /></div>;
  const busy = all.filter((s) => s.status !== "steady" || s.running_tasks < s.desired_replicas).length, off = nodes?.filter((n) => n.cordoned || !n.healthy).length ?? 0;
  return (
    <><div className="grid g4" id="stack-facts">
      <Fact name="Stacks" value={all.length} note={busy ? `${busy} not steady` : "All steady"} />
      <Fact name="Active routes" value={table?.routes.length ?? "n/a"} note={ackText(got.acked_route_generation, got.route_generation)} />
      <Fact name="Scheduler epoch" value={got.epoch} note="Goes up when the scheduler restarts" />
      <Fact name="Worker nodes" value={got.nodes_count} note={off ? `${off} not taking new tasks` : "All taking new tasks"} /></div>
      {!all.length ? <div className="card"><Empty icon="stack" title="No stacks yet" text="A stack is a set of services that run together across your nodes. Bring a Docker Compose file and Kiri Linux checks it before anything runs."><Btn tone="p" icon="plus" edit onClick={() => go("stacks", { tab: "deploy" })}>Deploy stack</Btn></Empty></div>
        : <div className="card"><div className="toolbar"><Search value={q.q ?? ""} onChange={(v) => setQuery({ q: v })} placeholder="Filter by name or domain" label="Filter stacks" /><Select label="Filter by status" value={st} onChange={(v) => setQuery({ state: v })} options={[{ value: "", label: "Any status" }, ...states.map((x) => ({ value: x, label: x }))]} />
          <span className="meta">{rows.length === all.length ? plural(all.length, "stack") : `${rows.length} of ${all.length}`}</span></div>
          <Table cols={["Stack", "Status", "~Revision", "Replicas", "~Domains", { label: "", right: true }]} empty="No stacks match your filter.">{shown.map((s) => {
            const [tone, label] = summaryStatus(s);
            return (
              <Row key={s.name} onOpen={() => openDrawer("stack", s.name)}><td><b>{s.name}</b><Sub>{plural(s.services_count, "service")}</Sub></td><td><Pill tone={tone}>{label}</Pill></td><td className="lo mono nw">{revs(s)}</td><td className="nw">{s.desired_replicas || s.running_tasks ? <><b className="mono">{s.running_tasks}</b> <Muted>of {s.desired_replicas}</Muted></> : <Muted>None kept running</Muted>}</td>
                <td className="lo mono">{s.domains.length ? <>{s.domains[0]}{s.domains.length > 1 && <Sub>and {s.domains.length - 1} more</Sub>}</> : <Muted>None</Muted>}</td>
                <td className="r"><RowMenu label={`Actions for ${s.name}`} items={[{ label: "Open", icon: "look", edit: false, run: () => openDrawer("stack", s.name) }, { label: "Scale", icon: "sort", run: () => askScale(s.name) }, { label: "Roll back", icon: "undo", off: s.latest_revision < 2, run: () => askRollback(s.name) }, { label: "Remove", icon: "trash", danger: true, run: () => removeStack(s.name) }]} /></td></Row>
            ); })}</Table>
          <Pager page={page} per={15} total={rows.length} noun="stacks" onPage={setPage} /></div>}</>
  );
}

/* ---- One stack ---- */
export function StackDrawer({ name, tab }: { name: string; tab: string }) {
  useStore();
  const got = useApi<StackDetailResponse>(stackPath(name)), d = got.data, at = ["tasks", "events", "compose"].includes(tab) ? tab : "overview";
  if (!d || got.error.includes("not found")) return <SidePanel title={name} onClose={closeDrawer}>{got.error ? <Banner title="Could not open this stack">{got.error}</Banner> : <Muted>Loading</Muted>}</SidePanel>;
  const r = d.stack, spec = d.rolling_spec ?? d.active_spec, rev = shownRevision(r), wanted = sum(Object.entries(spec?.services ?? {}).filter(([, s]) => !s.schedule), ([n]) => wantedReplicas(r, rev, n)), [tone, label] = stackStatus(r.status, d.tasks.filter(up).length, wanted);
  return (
    <SidePanel title={name} onClose={closeDrawer}>
      <div className="acts-row"><Pill tone={tone}>{label}</Pill><Muted>{r.rolling_revision === null ? `Revision ${r.active_revision}` : r.active_revision ? `Revision ${r.active_revision}, moving to ${r.rolling_revision}` : `First revision, ${r.rolling_revision}`}</Muted></div>
      {canEdit() && <div className="acts-row"><Btn small icon="undo" edit disabled={!rollbackTargets(r).length} onClick={() => askRollback(name)}>Roll back</Btn><Btn small tone="d" icon="trash" edit onClick={() => removeStack(name)}>Remove stack</Btn></div>}
      <Tabs label={`${name} details`} at={at} onPick={setDrawerTab} items={[{ id: "overview", label: "Overview" }, { id: "tasks", label: "Tasks", n: d.tasks.length }, { id: "events", label: "Events" }, { id: "compose", label: "Spec" }]} />
      {at === "tasks" ? <Tasks tasks={d.tasks} events={d.events} /> : at === "events" ? <Events events={d.events} /> : at === "compose" ? <Spec d={d} /> : <Overview d={d} />}
    </SidePanel>
  );
}
const up = (t: TaskRecord): boolean => t.state === "running" && !t.stop_requested;
function Overview({ d }: { d: StackDetailResponse }) {
  const r = d.stack, rev = shownRevision(r), spec = d.rolling_spec ?? d.active_spec;
  if (!spec) return <Muted>This revision has no spec to show.</Muted>;
  const failed = [...d.events].reverse().find((e) => e.kind === "deploy-failed" || e.kind === "auto-rollback" || e.kind === "rollout-paused");
  return (
    <>{failed && r.status !== "steady" && r.status !== "rolling-out" && <Banner tone="warnb" title={EVENT[failed.kind][0]}>{failed.message}</Banner>}
      {Object.entries(spec.services).map(([n, s]) => {
        const want = wantedReplicas(r, rev, n), on = d.tasks.filter((t) => t.service === n && up(t)).length, pins = r.revision_secrets[rev] ?? {};
        return (
          <Sec key={n} title={n} note={s.schedule ? "Scheduled job" : <St tone={on >= want ? (want ? "ok" : "off") : "warn"}>{want ? `${on} of ${want} running` : "Scaled to 0"}</St>}><Kv rows={[
            ["Image", <Mono>{s.image}</Mono>],
            s.schedule ? ["Runs at", <><Mono>{s.schedule.cron}</Mono><Sub>{s.schedule.concurrency === "forbid" ? "Skips a run while the last one is still going" : "A new run replaces one still going"}</Sub></>] : canEdit() ? ["Replicas", <><Scaler stack={r} name={n} spec={s} /><Sub>{bounds(s)}</Sub></>] : ["Replicas", want],
            ["Domains", s.domains.length ? s.domains.map((x) => <div key={x.host}><Mono>{x.host}</Mono> <Muted>HTTP to port {x.port}{x.tls === "auto" ? " (auto TLS planned)" : ", no TLS"}</Muted></div>) : <Muted>No public edge route (uses node network)</Muted>],
            s.gpu && ["GPU", `${s.gpu.count} x ${VENDOR[s.gpu.vendor]}${s.gpu.model ? ` ${s.gpu.model}` : ""}${s.gpu.min_vram_mib ? `, ${fmtMb(s.gpu.min_vram_mib)} or more` : ""}`],
            s.volumes.length > 0 && ["Volumes", s.volumes.map((v) => <div key={v.target}><Mono>{v.volume}</Mono> <Muted>at {v.target}{v.read_only ? ", read only" : ""}</Muted></div>)],
            s.secrets.length > 0 && ["Secrets", s.secrets.map((x) => <div key={x}><Mono>{x}</Mono> {pins[x] && <Muted>v{pins[x].version}</Muted>}</div>)]]} /></Sec>
        ); })}</>
  );
}
const TASK: Record<TaskState, ["ok" | "warn" | "bad" | "off", string]> = { assigned: ["warn", "Assigned"], starting: ["warn", "Starting"], running: ["ok", "Running"], draining: ["warn", "Draining"], stopped: ["off", "Stopped"], failed: ["bad", "Failed"], lost: ["bad", "Lost"] };
function Tasks({ tasks, events }: { tasks: TaskRecord[]; events: DeploymentEvent[] }) {
  const over = (t: TaskRecord): number => (["stopped", "failed", "lost"].includes(t.state) ? 1 : 0), rows = [...tasks].sort((a, b) => over(a) - over(b) || b.created_at_ms - a.created_at_ms || a.task_id.localeCompare(b.task_id)), { shown, page, setPage } = usePaged(rows, 20);
  // Exit codes come with events, which name a service and a revision but not a task.
  const why = (t: TaskRecord): DeploymentEvent | undefined => (t.state === "failed" ? [...events].reverse().find((e) => e.service === t.service && e.revision === t.revision && e.exit_code !== null) : undefined);
  return (
    <div><Table cols={["Task", "State", "Health", "Node", "Rev", "Gen"]} empty="No tasks yet.">{shown.map((t) => {
      const [tone, label] = TASK[t.state] ?? ["off", t.state], e = why(t);
      return <tr key={`${t.task_id}${t.attempt_id}`}><td><b>{t.service}</b><Sub className="mono nw">{t.task_id}</Sub></td><td className="nw"><St tone={tone}>{label}</St>{t.scheduled_run && <Sub>Scheduled run</Sub>}{e && <Sub>{e.service} last exited with {e.exit_code}</Sub>}</td><td>{t.health === "healthy" ? "Healthy" : t.health === "unhealthy" ? <span className="t-crit">Unhealthy</span> : <Muted>{over(t) ? "n/a" : "Not known"}</Muted>}</td>
        <td className="nw">{hostOf(t.machine_id)}{t.mesh_ip && <Sub className="mono">{t.mesh_ip}</Sub>}</td><td className="mono">{t.revision}</td><td className="mono">{t.generation}</td></tr>;
    })}</Table><Pager page={page} per={20} total={rows.length} noun="tasks" onPage={setPage} /></div>
  );
}
function Events({ events }: { events: DeploymentEvent[] }) {
  if (!events.length) return <Muted>Nothing has been recorded for this stack since the controller last cleared old events.</Muted>;
  return <div>{events.map((e, i) => [e, i] as const).sort((a, b) => b[0].timestamp_ms - a[0].timestamp_ms || b[1] - a[1]).map(([e, i]) => { const [label, tone] = EVENT[e.kind] ?? [e.kind, "off"]; return (
    <div className="ev" key={i}><time>{ago(e.timestamp_ms)}</time><span><St tone={tone}>{label}</St><Sub>{e.message}{e.service && `, service ${e.service}`}{!e.message.includes("revision") && `, revision ${e.revision}`}</Sub>{e.exit_code !== null && <Sub>Exit code {e.exit_code}</Sub>}{e.last_logs.length > 0 && <pre className="snip" style={{ marginTop: 6 }}>{e.last_logs.join("\n")}</pre>}</span></div>
  ); })}</div>;
}
function Spec({ d }: { d: StackDetailResponse }) {
  const [at, setAt] = useState<"active" | "rolling">(d.rolling_spec ? "rolling" : "active"), rolling = d.rolling_spec !== null && (at === "rolling" || !d.active_spec), spec = rolling ? d.rolling_spec : d.active_spec, rev = rolling ? d.stack.rolling_revision! : d.stack.active_revision;
  if (!spec) return <Muted>No revision has finished rolling out yet.</Muted>;
  const safe = safeSpec(spec), pins = Object.values(d.stack.revision_secrets[rev] ?? {});
  return (
    <>{d.rolling_spec && d.active_spec && <Seg label="Which revision" at={rolling ? "rolling" : "active"} onPick={setAt} items={[{ id: "active", label: `Active, r${d.stack.active_revision}` }, { id: "rolling", label: `Rolling out, r${d.stack.rolling_revision}` }]} />}
      <Kv rows={[["Revision", rev], ["Services", Object.keys(spec.services).join(", ")], ["Volumes", spec.volumes.length ? spec.volumes.join(", ") : <Muted>None</Muted>], ["Secrets", pins.length ? pins.map((p) => <div key={p.name}><Mono>{p.name}</Mono> <Muted>v{p.version}</Muted>{p.digest && <Sub className="mono">{short(p.digest)}</Sub>}</div>) : <Muted>None</Muted>]]} />
      {safe.hidden > 0 && <Banner tone="warnb" title={`${plural(safe.hidden, "setting")} hidden`}>{safe.hidden === 1 ? "It looks" : "They look"} like a credential written into the Compose file. Move it to a secret.</Banner>}
      <CodeBlock label="Spec" text={JSON.stringify(safe.spec, null, 2)} /></>
  );
}

/* ---- Deploy and migrate ---- */
const EXAMPLE = `name: guestbook
services:
  web:
    image: ghcr.io/example/guestbook:1.4.0
    ports:
      - "8080:80"
    environment:
      LOG_LEVEL: \${LOG_LEVEL:-info}
      SMTP_PASSWORD: change-me
    deploy:
      replicas: 2
    x-kiri:
      domains: ["guestbook.example.com:80"]
    depends_on: [cache]
  cache:
    image: valkey/valkey:8.0
`;
type Result = { kind: "migrate"; r: StackMigrateResponse } | { kind: "plan"; r: StackPlanResponse };
const NONE = { yaml: "", name: "", env: "", profiles: "" };
function Deploy() {
  const s = useStore(), [f, setF] = useState(NONE), [got, setGot] = useState<Result | null>(null), [err, setErr] = useState(""), [busy, setBusy] = useState(""), ask = useRef(0), ro = !canEdit();
  // An answer belongs to the exact text it was asked about, so any edit clears it.
  const upd = (p: Partial<typeof f>): void => { ask.current++; setF({ ...f, ...p }); setGot(null); setErr(""); };
  const input = (): ComposeInput | null => {
    const { env, bad } = parseEnv(f.env), profiles = f.profiles.split(/[\s,]+/).filter(Boolean), stack_name = f.name.trim();
    const wrong = !f.yaml.trim() ? "Paste a Compose file first." : bad ? `Line ${bad} of the .env box is not NAME=value.` : "";
    setErr(wrong);
    return wrong ? null : { compose_yaml: f.yaml, env, profiles, ...(stack_name ? { stack_name } : {}) };
  };
  const check = async (kind: Result["kind"]): Promise<void> => {
    const body = input(), mine = ++ask.current;
    if (!body) return;
    setBusy(kind);
    try { const r = await api<StackMigrateResponse & StackPlanResponse>("POST", `/api/v1/stacks/${kind}`, body); if (mine === ask.current) setGot({ kind, r }); }
    catch (e) { if (mine === ask.current) { setGot(null); setErr(errorText(e)); } }
    setBusy("");
  };
  const deploy = async (): Promise<void> => {
    const body: StackDeployRequest | null = input(), plan = got?.kind === "plan" ? got.r.plan : null;
    if (!body) return;
    // With a plan on screen, refuse to deploy over a revision that landed after it was made.
    if (plan && s.stacks?.stacks.some((x) => x.name === plan.stack)) body.expected_revision = plan.next_revision - 1;
    let name = "";
    setBusy("deploy");
    const ok = await change("Deploy", async () => { try { return await api<StackDeployResponse>("POST", "/api/v1/stacks", body); } catch (e) { setErr(errorText(e)); throw e; } }, (r) => { name = r.stack.name; return `${name} is rolling out revision ${shownRevision(r.stack)}`; });
    setBusy("");
    if (ok) go("stacks", { drawer: { kind: "stack", id: name, tab: "" } });
  };
  return (
    <div className="grid g3"><div className="card"><form className="card-b form" noValidate onSubmit={(e) => { e.preventDefault(); void check("plan"); }}>
      {ro && <Banner tone="warnb" title="You are signed in as a viewer">Checking, planning and deploying a stack need the operator or admin role.</Banner>}
      <div className="f"><div className="code-h"><label htmlFor="compose-yaml" style={{ margin: 0 }}>Compose file</label><Btn small disabled={ro} onClick={() => upd({ ...NONE, yaml: EXAMPLE })}>Use an example</Btn></div>
        <textarea id="compose-yaml" className="inp mono" rows={18} spellCheck={false} wrap="off" disabled={ro} value={f.yaml} onChange={(e) => upd({ yaml: e.target.value })} placeholder={"services:\n  web:\n    image: nginx:1.27"} /></div>
      <div className="row2"><Field label="Stack name (optional)" help="Used in place of the name in the file.">{(id) => <input id={id} className="inp" maxLength={63} disabled={ro} value={f.name} onChange={(e) => upd({ name: e.target.value })} placeholder="Taken from the file" autoComplete="off" spellCheck={false} />}</Field>
        <Field label="Profiles (optional)" help="Separate them with commas.">{(id) => <input id={id} className="inp" disabled={ro} value={f.profiles} onChange={(e) => upd({ profiles: e.target.value })} placeholder="debug, tools" autoComplete="off" spellCheck={false} />}</Field></div>
      <Field label=".env values (optional)" help="One NAME=value on each line. They fill in ${NAME} in the file and end up in the stack's settings, so keep passwords in Secrets.">{(id) => <textarea id={id} className="inp mono" rows={3} spellCheck={false} disabled={ro} value={f.env} onChange={(e) => upd({ env: e.target.value })} placeholder="LOG_LEVEL=info" />}</Field>
      {err && <Banner title="That did not work">{err}</Banner>}
      <div className="acts-row"><Btn icon="find" edit disabled={!!busy} onClick={() => void check("migrate")}>Analyze migration</Btn><Btn icon="look" edit type="submit" disabled={!!busy}>Dry-run plan</Btn><Btn tone="p" icon="up" edit disabled={!!busy || got?.r.deployable === false} onClick={() => void deploy()}>{busy === "deploy" ? "Deploying" : "Deploy stack"}</Btn></div></form></div>
      <div className="card" id="stack-result" aria-live="polite">{got ? <Answer got={got} /> : <Empty icon="stack" title={busy ? "Checking the file" : "Check it before it runs"} text="Analyze migration tells you what Kiri Linux will change or refuse in the file. Dry-run plan compares it with what is running. Neither changes anything." />}</div></div>
  );
}
const ACT: Record<ServicePlanAction, [string, string]> = { create: ["Create", "ok"], update: ["Update", "warn"], scale: ["Scale", "warn"], noop: ["Unchanged", ""], remove: ["Remove", "bad"] };
function Answer({ got }: { got: Result }) {
  const { r } = got, plan = got.kind === "plan" ? got.r.plan : null, yaml = got.kind === "migrate" ? got.r.rendered_yaml : null, errors = r.diagnostics.filter((d) => d.severity === "error").length;
  return (
    <><div className="card-h"><h3>{got.kind === "plan" ? "Dry-run plan" : "Migration check"}</h3><Pill tone={r.deployable ? "ok" : "bad"}>{r.deployable ? "Ready to deploy" : errors ? `${plural(errors, "problem")} to fix` : "Cannot be deployed"}</Pill></div>
      <div className="card-b stk-ans">
        {plan && <Sec title={plan.stack} note={plan.current_revision ? `Revision ${plan.current_revision} to ${plan.next_revision}` : `New stack, revision ${plan.next_revision}`}><div className="lis" id="stack-plan">{Object.entries(plan.services).map(([n, a]) => { const s = r.spec?.services[n]; return <div className="li" key={n}><div style={{ display: "block" }}><b>{n}</b>{s && <Sub className="mono wrap">{s.image}{s.schedule ? "" : ` x ${s.replicas}`}</Sub>}</div><Pill tone={ACT[a]?.[1]}>{ACT[a]?.[0] ?? a}</Pill></div>; })}</div></Sec>}
        <Diagnostics list={r.diagnostics} />
        {r.secret_candidates.length > 0 && <Candidates list={r.secret_candidates} />}
        {yaml && <CodeBlock label="Normalized Compose file" text={yaml} file={{ name: `${r.spec?.name ?? "stack"}.compose.yml`, save: download }} />}
      </div></>
  );
}
const SEV: Record<Diagnostic["severity"], [string, Tone | ""]> = { error: ["Error", "bad"], warning: ["Warning", "warn"], info: ["Info", ""] };
function Diagnostics({ list }: { list: Diagnostic[] }) {
  if (!list.length) return <Muted>Nothing to point out in this file.</Muted>;
  const order = { error: 0, warning: 1, info: 2 }, n = (s: Diagnostic["severity"]): number => list.filter((d) => d.severity === s).length;
  return (
    <Sec title="What we found" note={[n("error") && plural(n("error"), "error"), n("warning") && plural(n("warning"), "warning"), n("info") && `${n("info")} info`].filter(Boolean).join(", ")}><ul className="diag" id="stack-diagnostics">{[...list].sort((a, b) => order[a.severity] - order[b.severity]).map((d, i) => (
      <li key={i}><Pill tone={SEV[d.severity][1]}>{SEV[d.severity][0]}</Pill><div><Mono>{d.path}</Mono><p>{d.message}</p>{d.hint && <p className="muted">Fix: {d.hint}</p>}</div></li>))}</ul></Sec>
  );
}
function Candidates({ list }: { list: SecretCandidate[] }) {
  return (
    <Sec title="Move these to secrets" note={plural(list.length, "setting")}><div className="lis" id="stack-candidates">{list.map((c) => { const cmd = `kirictl stack secret set ${c.suggested_secret} --from-stdin`; return (
      <div className="li" key={`${c.service}/${c.env_key}`} style={{ flexWrap: "wrap" }}><div style={{ display: "block", flexBasis: 200 }}><b>{c.env_key}</b> <Muted>in {c.service}</Muted><Sub className="mono wrap">{cmd}</Sub></div>
        <span className="acts-row"><Btn small icon="copy" aria-label={`Copy the command for ${c.suggested_secret}`} onClick={() => void copyText(cmd, "Command copied")}>Copy</Btn><Btn small icon="key" edit onClick={() => openModal(`Set ${c.suggested_secret}`, (close) => <SecretForm name={c.suggested_secret} done={close} />)}>Set value</Btn></span></div>); })}</div></Sec>
  );
}

/* ---- Secrets: names, versions and sizes. A value goes to the controller once and never comes back. ---- */
const short = (digest: string): string => (digest.length > 24 ? `${digest.slice(0, 19)}...` : digest);
function SecretForm({ name: fixed, done }: { name?: string; done?: () => void }) {
  const [name, setName] = useState(fixed ?? ""), [err, setErr] = useState(""), [busy, setBusy] = useState(false), box = useRef<HTMLInputElement>(null);
  const submit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    // The value is read from the field and the field is emptied at once: it is never kept in the page's state.
    const id = name.trim(), value = box.current?.value ?? "", bad = !/^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$/.test(id) ? "Use 1 to 63 lowercase letters, numbers, hyphens and underscores in the name." : !value ? "Type the value." : "";
    setErr(bad);
    if (bad || busy) return;
    if (box.current) box.current.value = "";
    setBusy(true);
    const ok = await change("Saving the secret", () => api<SecretMetadata>("PUT", `/api/v1/secrets/${enc(id)}`, { value }), (m) => `${m.name} saved as version ${m.version}`);
    setBusy(false);
    if (ok) { if (!fixed) setName(""); done?.(); }
  };
  return (
    <form className="form" noValidate autoComplete="off" onSubmit={(e) => void submit(e)}>
      {!fixed && <Field label="Name" help="A name that is already used gets a new version.">{(id) => <input id={id} className="inp mono" maxLength={63} value={name} onChange={(e) => { setName(e.target.value); setErr(""); }} placeholder="db_password" autoComplete="off" spellCheck={false} />}</Field>}
      <Field label="Value" help="You cannot read it back later. For a value with several lines, use kirictl stack secret set with --from-file.">{(id) => <input id={id} ref={box} className="inp mono" type="password" autoComplete="new-password" />}</Field>
      <Muted>Running stacks keep the version they were deployed with. Deploy again to move them to the new one.</Muted>
      {err && <div className="err t-crit" role="alert">{err}</div>}
      <div className="acts-row">{done && <Btn onClick={done}>Cancel</Btn>}<Btn type="submit" tone="p" icon="key" edit disabled={busy}>Save secret</Btn></div></form>
  );
}
function Secrets() {
  const got = useApi<SecretMetadata[]>("/api/v1/secrets"), list = got.data, edit = canEdit(), digests = !!list?.some((s) => s.digest);
  const del = (s: SecretMetadata): void => confirm({ title: `Delete ${s.name}?`, text: "Every version of it is deleted and cannot be brought back. A secret that a stack still uses is kept.", label: "Delete secret", run: () => change("Delete", () => api("DELETE", `/api/v1/secrets/${enc(s.name)}`), () => `${s.name} deleted`) });
  return (
    <div className={cx("grid", edit && "g3")}><div className="card" id="secret-list">{got.error && <div className="card-b"><Banner title="Could not load the secrets">{got.error}</Banner></div>}
      {!list ? !got.error && <div className="card-b"><Muted>Loading</Muted></div> : !list.length ? <Empty icon="key" title="No secrets yet" text="A secret is kept encrypted on the controller and given only to the services that name it." />
        : <Table cols={["Name", "Version", "~Size", "Updated", ...(digests ? ["~Digest"] : []), ...(edit ? [{ label: "", right: true }] : [])]}>{list.map((s) => (
          <tr key={s.name}><td className="mono"><b>{s.name}</b></td><td className="mono">v{s.version}</td><td className="lo nw">{fmtBytes(s.byte_len)}</td><td className="nw muted">{ago(s.updated_at_ms)}</td>{digests && <td className="lo mono nw muted" title={s.digest}>{s.digest ? short(s.digest) : ""}</td>}
            {edit && <td className="r"><RowMenu label={`Actions for ${s.name}`} items={[{ label: "Rotate", icon: "refresh", run: () => openModal(`Rotate ${s.name}`, (close) => <SecretForm name={s.name} done={close} />) }, { label: "Delete", icon: "trash", danger: true, run: () => del(s) }]} /></td>}</tr>))}</Table>}</div>
      {edit && <div className="card"><div className="card-h"><h3>Add or rotate a secret</h3></div><div className="card-b"><SecretForm /></div></div>}</div>
  );
}

/* ---- Routes and worker nodes, side by side ---- */
function RoutesAndNodes() {
  const table = useApi<PublishedRouteTable>("/api/v1/stack-routes"), nodes = useApi<NodeInfo[]>("/api/v1/stack-nodes"), t = table.data;
  return (
    <div className="grid stk-net"><div className="card" id="stack-routes"><div className="card-h"><h3>Published routes</h3>{t && <St tone={t.acked_generation >= t.generation ? "ok" : "warn"}>{ackText(t.acked_generation, t.generation)}</St>}</div>
      {table.error && <div className="card-b"><Banner title="Could not load the routes">{table.error}</Banner></div>}
      {t && <Table cols={["Domain", "Healthy backends"]} empty="No stack has a public domain yet.">{t.routes.map((r) => (
        <Row key={r.domain.host} onOpen={() => openDrawer("stack", r.stack)}><td><b className="mono wrap">{r.domain.host}</b><Sub>{r.stack} / {r.service} · HTTP{r.domain.tls === "auto" ? " (auto TLS planned)" : ", no TLS"}</Sub></td><td className="mono nw">{r.backends.length ? r.backends.map((b) => <div key={b.task_id} title={hostOf(b.machine_id)}>{b.address}:{b.port}</div>) : <St tone="bad">None</St>}</td></Row>))}</Table>}</div>
      <div className="card" id="stack-nodes"><div className="card-h"><h3>Worker nodes</h3>{nodes.data && <span>{plural(nodes.data.length, "node")}</span>}</div>
        {nodes.error && <div className="card-b"><Banner title="Could not load the worker nodes">{nodes.error}</Banner></div>}
        {nodes.data && <Table cols={["Node", "State", "~Capacity", "~GPUs", "~Labels", ...(canEdit() ? [{ label: "", right: true }] : [])]} empty="No node runs Kiri Stacks yet. A node shows up here once its worker checks in.">{nodes.data.map((n) => <NodeRow key={n.machine_id} n={n} />)}</Table>}</div></div>
  );
}
function NodeRow({ n }: { n: NodeInfo }) {
  const act = n.cordoned ? "uncordon" : "cordon", host = hostOf(n.machine_id), [tone, label] = !n.approved ? (["bad", "Not approved"] as const) : !n.healthy ? (["bad", "Not healthy"] as const) : n.cordoned ? (["warn", "Cordoned"] as const) : (["ok", "Healthy"] as const), models = [...new Set(n.gpus.map((g) => g.model))];
  return (
    <tr><td><b>{host}</b><Sub className="mono nw">{host === n.machine_id ? n.arch : `${n.machine_id} ${n.arch}`}</Sub></td><td><St tone={tone}>{label}</St></td><td className="lo nw">{n.cpu_millicores_total / 1000} cores<Sub>{fmtMb(n.memory_mib_total)}</Sub></td>
      <td className="lo">{n.gpus.length ? models.map((m) => <div key={m}>{n.gpus.filter((g) => g.model === m).length} x {m}</div>) : <Muted>None</Muted>}</td><td className="lo mono stk-labels">{Object.entries(n.labels).map(([k, v]) => <div key={k}>{k}={v}</div>)}</td>
      {canEdit() && <td className="r"><Btn small edit aria-label={`${n.cordoned ? "Uncordon" : "Cordon"} ${host}`} onClick={() => void change(n.cordoned ? "Uncordon" : "Cordon", () => api<StackActionResponse>("POST", `/api/v1/stack-nodes/${enc(n.machine_id)}/${act}`), () => (n.cordoned ? `${host} takes new tasks again` : `${host} takes no new tasks; what runs there stays`))}>{n.cordoned ? "Uncordon" : "Cordon"}</Btn></td>}</tr>
  );
}
