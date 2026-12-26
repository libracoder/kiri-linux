import { useState, type FormEvent, type ReactNode } from "react";
import { api, enc, errorText } from "../api/client";
import type { BootProfile, BootProfileRequest, JoinToken, MintedToken, MintTokenRequest } from "../api/types";
import { Icon, type IconName } from "../components/icons";
import { confirm } from "../components/overlay";
import { Banner, Btn, Check, copyText, Empty, Field, Kv, Link, Muted, opts, Select, St, Sub, Table, Tabs } from "../components/ui";
import { approve, reject } from "../lib/actions";
import { nodePlace } from "../lib/fleet";
import { download, fmtAgo, fmtMem, fmtUntil, now, plural, shortImage } from "../lib/format";
import { getRoute, go, navigate, useRoute } from "../state/router";
import { canEdit, change, S, toast, useStore } from "../state/store";

/* The full token is shown once. It stays here until the page is reloaded, so moving between tabs does not lose it. */
let minted: MintedToken | null = null;
export function Pairing() {
  const s = useStore(), { tab } = useRoute(), waiting = s.machines.filter((m) => m.state === "pending").length;
  return (
    <section className="page on" id="p-media">
      <Tabs label="Pairing sections" at={tab} onPick={(t) => navigate({ ...getRoute(), tab: t })} items={[{ id: "waiting", label: "Waiting", more: "for approval", n: waiting, tone: waiting ? "warn" : "" }, { id: "new", label: "New join token" }, { id: "tokens", label: "Join tokens", n: s.tokens.length }, { id: "boot", label: "Boot profile" }]} />
      {tab === "new" ? <NewToken /> : tab === "tokens" ? <Tokens /> : tab === "boot" ? <BootForm /> : <Waiting />}
    </section>
  );
}
function Waiting() {
  const pending = useStore().machines.filter((m) => m.state === "pending");
  if (!pending.length) return <div className="card"><Empty icon="pair" title="No machines are waiting" text="They show up here as soon as they boot with a valid join token."><Btn icon="key" onClick={() => go("media", { tab: "new" })}>Generate a join token</Btn></Empty></div>;
  return (
    <div className="card"><div className="pane-h" style={{ border: 0 }}>Match each code to the one on the machine's screen before you approve it. Nothing runs on a machine until it is approved.</div>
      <Table cols={["Machine", "Pairing code", "~Hardware", "~Kiri Linux", "~Address", "~Last seen", { label: "", right: true }]}>{pending.map((m) => (
        <tr key={m.id}><td><b>{m.hostname}</b><Sub>{nodePlace(m)}</Sub></td><td><span className="pcode">{m.pairing_code}</span></td><td className="lo">{plural(m.cpu_cores, "core")}, {fmtMem(m.mem_total_kib)}<Sub>{m.arch}</Sub></td><td className="lo mono">{shortImage(m.os_image)}</td><td className="lo mono">{m.lan_ip ?? "unknown"}</td><td className="lo muted nw">{fmtAgo(m.last_seen_epoch_secs)}</td>
          <td className="r"><span className="acts-row" style={{ justifyContent: "flex-end" }}><Btn small edit tone="d" icon="xCircle" onClick={() => reject(m)}>Reject</Btn><Btn small edit tone="p" icon="ok" onClick={() => void approve(m)}>Approve</Btn></span></td></tr>))}</Table></div>
  );
}

type Boot = "iso" | "pxe" | "cloud" | "disk";
const BOOTS: [Boot, IconName, string, string, string][] = [["iso", "usb", "USB or ISO", "Bare metal, Proxmox, VMware", "Append them to the boot line of the Kiri Linux ISO or USB stick."], ["pxe", "net", "Network (PXE)", "Racks, many at once", "Add them to the APPEND line of your PXE entry, or build a boot profile for a ready-made iPXE script."], ["cloud", "node", "Cloud image", "A virtual machine on your cloud", "Pass them as the kernel command line of the Kiri Linux image."], ["disk", "disk", "Disk image", "qcow2, raw", "Add them to the kernel command line of the disk image."]];
const LABEL = /^[A-Za-z0-9._/-]+=[A-Za-z0-9._-]+$/, keyOf = (x: string): string => x.slice(0, x.indexOf("="));
function NewToken() {
  const s = useStore(), [boot, setBoot] = useState<Boot>("iso"), [name, setName] = useState(""), [labels, setLabels] = useState<string[]>([]), [typing, setTyping] = useState(""), [uses, setUses] = useState("1"), [ttl, setTtl] = useState("3600"), [auto, setAuto] = useState(false), [err, setErr] = useState(""), [busy, setBusy] = useState(false);
  const counts = new Map<string, number>();
  s.machines.forEach((m) => Object.entries(m.labels).forEach(([k, v]) => counts.set(`${k}=${v}`, (counts.get(`${k}=${v}`) ?? 0) + 1)));
  const often = [...counts].filter(([x]) => !labels.some((y) => keyOf(y) === keyOf(x))).sort((a, b) => b[1] - a[1]).slice(0, 4);
  const add = (raw: string): string[] | null => { const parts = raw.split(",").map((x) => x.trim()).filter(Boolean); if (!parts.every((x) => LABEL.test(x))) { toast("Write a label as key=value, for example rack=c5"); return null; } const next = [...labels.filter((x) => !parts.some((y) => keyOf(y) === keyOf(x))), ...parts]; setLabels(next); setTyping(""); return next; };
  const submit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    const all = add(typing), n = Number(uses);
    if (!all) return;
    if (!Number.isInteger(n) || n < 1 || n > 1000) { setErr("Give 1 to 1000 machines."); return; }
    setErr(""); setBusy(true);
    const body: MintTokenRequest = { label: name.trim() || "Join token", labels: Object.fromEntries(all.map((x) => [keyOf(x), x.slice(x.indexOf("=") + 1)])), ttl_secs: Number(ttl), max_uses: n, auto_approve: auto };
    await change("Token", async () => (minted = await api<MintedToken>("POST", "/api/v1/tokens", body)), () => "Join token made. Copy it now");
    setBusy(false);
  };
  const m = minted, ov = s.overview;
  return (
    <div className="grid g3"><div className="card"><div className="card-h"><h3>Add nodes</h3></div><form className="card-b form" noValidate onSubmit={(e) => void submit(e)}>
      <p className="note" style={{ margin: 0 }}>A join token is a one-time password for new machines. A machine that boots Kiri Linux with it shows up under Waiting for approval; one without it is turned away.</p>
      <div className="f"><span className="lbl">How will the machines boot?</span><div className="seg" role="group" aria-label="How will the machines boot?">{BOOTS.map(([id, icon, t, d]) => <button type="button" key={id} className={boot === id ? "on" : ""} aria-pressed={boot === id} onClick={() => setBoot(id)}><Icon n={icon} /><span>{t}<small>{d}</small></span></button>)}</div></div>
      <div className="row2"><Field label="Name, so you can find it later">{(id) => <input id={id} className="inp" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} placeholder="Rack 2 bare metal" autoComplete="off" />}</Field>
        <div className="f"><label htmlFor="tok-lab">Labels each machine starts with</label><div className="chips"><span>{labels.map((x) => <span className="chip" key={x}><i>{keyOf(x)}</i><b>{x.slice(x.indexOf("=") + 1)}</b><button type="button" aria-label={`Remove ${x}`} onClick={() => setLabels(labels.filter((y) => y !== x))}><Icon n="x" /></button></span>)}</span><input id="tok-lab" value={typing} onChange={(e) => setTyping(e.target.value)} onBlur={() => { if (LABEL.test(typing.trim())) add(typing); }} onKeyDown={(e) => { if ((e.key === "Enter" || e.key === ",") && typing.trim()) { e.preventDefault(); add(typing); } else if (e.key === "Backspace" && !typing) setLabels(labels.slice(0, -1)); }} placeholder="key=value, then Enter" autoComplete="off" spellCheck={false} /></div>
          {often.length > 0 && <div className="chip-sug"><span>Used in this fleet</span>{often.map(([x]) => <button type="button" key={x} onClick={() => add(x)}><Icon n="plus" />{x}</button>)}</div>}</div></div>
      <div className="row2"><Field label="How many machines can use it">{(id) => <input id={id} className="inp" type="number" min={1} max={1000} value={uses} onChange={(e) => setUses(e.target.value)} />}</Field><Field label="Stops working after">{(id) => <Select id={id} label="Stops working after" value={ttl} onChange={setTtl} options={opts(["900", "15 minutes"], ["3600", "1 hour"], ["86400", "1 day"], ["604800", "7 days"], ["2592000", "30 days"])} />}</Field></div>
      <Check checked={auto} onChange={setAuto}>Skip the approval step for machines that use this token</Check>
      {err && <div className="err" role="alert">{err}</div>}<div><Btn type="submit" tone="p" edit icon="key" disabled={busy}>Generate join token</Btn></div></form></div>
      <div className="card"><div className="card-h"><h3>What you boot the machine with</h3><span>{m?.summary.prefix}</span></div><div className="card-b" style={{ display: "grid", gap: 16, gridTemplateColumns: "minmax(0,1fr)" }}>
        {m ? <><p className="note" style={{ margin: 0 }}>Copy this now. The full token is shown once and never stored.</p><pre className="snip" tabIndex={0}>{m.kernel_cmdline}</pre><div className="acts-row"><Btn tone="p" icon="copy" onClick={() => void copyText(m.kernel_cmdline, "Boot command copied")}>Copy boot command</Btn><Btn icon="disc" onClick={() => go("media", { tab: "boot" })}>Build a boot profile</Btn></div><p className="note" style={{ margin: 0 }}>{BOOTS.find((b) => b[0] === boot)![4]}</p>
          <Kv rows={[["Uses", m.summary.max_uses === 1 ? "One machine" : `Up to ${m.summary.max_uses} machines`], ["Expires", fmtUntil(m.summary.expires_epoch_secs)], ["Approval", m.summary.auto_approve ? "Automatic" : "You check the pairing code"]]} /></>
          : <><ol className="note" style={{ margin: 0, paddingLeft: 18, display: "grid", gap: 6 }}><li>Generate a token. The boot settings appear here, ready to copy.</li><li>Boot the machine with them. It shows its pairing code on screen.</li><li>Approve it under Waiting for approval.</li></ol><p className="note" style={{ margin: 0 }}>Every machine is tied to this controller and its certificate:</p>{ov && <pre className="snip">{`kiri.fleet=${ov.controller_url}\nkiri.ca_fp=${ov.ca_fingerprint}`}</pre>}</>}</div></div></div>
  );
}
function Tokens() {
  const t = now(), revoke = (x: JoinToken): void => confirm({ title: `Revoke ${x.label || x.prefix}?`, text: "Machines that have not joined with it yet are turned away. Nodes already in the fleet stay.", label: "Revoke token", run: () => change("Revoke", () => api("DELETE", `/api/v1/tokens/${enc(x.id)}`), () => "Join token revoked") });
  return (
    <div className="card"><div className="pane-h"><span>The controller only keeps a SHA-256 hash of each token.</span><Btn small edit icon="plus" onClick={() => go("media", { tab: "new" })}>New join token</Btn></div>
      <Table cols={["Token", "Name", "Uses", "~Approval", "~Labels it adds", "Status", { label: "", right: true }]} empty="No join tokens yet.">{S().tokens.map((x) => { const dead = x.revoked ? "Revoked" : t >= x.expires_epoch_secs ? "Expired" : x.max_uses > 0 && x.used_count >= x.max_uses ? "Used up" : ""; return (
        <tr key={x.id}><td className="mono">{x.prefix}</td><td>{x.label}</td><td className="nw">{x.used_count} of {x.max_uses}</td><td className="lo">{x.auto_approve ? <St tone="warn">Skips approval</St> : "You check the code"}</td><td className="lo mono">{Object.keys(x.labels).length ? Object.entries(x.labels).map(([k, v]) => <span className="tag" key={k}>{k}={v}</span>) : <Muted>None</Muted>}</td><td>{dead ? <St tone="off">{dead}</St> : <><St tone="ok">Active</St><Sub>Expires {fmtUntil(x.expires_epoch_secs)}</Sub></>}</td><td className="r">{!x.revoked && t < x.expires_epoch_secs && <Btn small edit tone="d" icon="prohibit" onClick={() => revoke(x)}>Revoke</Btn>}</td></tr>); })}</Table></div>
  );
}

/* Boot files for one machine: an iPXE script, the kernel arguments and the user data, all from the same answers. */
const OUT = [{ id: "ipxe", label: "iPXE script", key: "ipxeScript", file: "kiri.ipxe" }, { id: "args", label: "Kernel arguments", key: "kernelCmdline", file: "kiri-cmdline.txt" }, { id: "data", label: "User data", key: "userDataToml", file: "user-data.toml" }] as const;
const okIp = (x: string): boolean => /^(\d{1,3}\.){3}\d{1,3}$/.test(x) && x.split(".").every((n) => Number(n) < 256);
function BootForm() {
  const [f, setF] = useState({ token: minted?.token ?? "", arch: "amd64", host: "", disk: "", ip: "", gw: "", vlan: "" }), [out, setOut] = useState<BootProfile | null>(null), [at, setAt] = useState<string>("ipxe"), [err, setErr] = useState(""), [busy, setBusy] = useState(false), up = (p: Partial<typeof f>): void => { setF({ ...f, ...p }); setErr(""); };
  const submit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    const ip = f.ip.trim(), [addr = "", bits = ""] = ip.split("/"), vlan = Number(f.vlan);
    const bad = !f.token.trim() ? "Paste a join token first." : ip && !(okIp(addr) && /^\d{1,2}$/.test(bits) && +bits <= 32) ? "Write the address like 10.0.0.21/24, or leave it empty for DHCP." : ip && !f.gw.trim() ? "A fixed address needs a gateway." : f.gw.trim() && !okIp(f.gw.trim()) ? "Write the gateway like 10.0.0.1." : f.vlan.trim() && !(Number.isInteger(vlan) && vlan >= 1 && vlan <= 4094) ? "A VLAN is a number from 1 to 4094." : f.disk.trim() && !/^\/dev\/[\w/-]+$/.test(f.disk.trim()) ? "Write the disk like /dev/nvme0n1." : "";
    setErr(bad);
    if (bad) return;
    const body: BootProfileRequest = { token: f.token.trim(), arch: f.arch };
    if (f.host.trim()) body.hostname = f.host.trim();
    if (f.disk.trim()) body.installDisk = f.disk.trim();
    if (ip) body.staticIp = ip;
    if (f.gw.trim()) body.gateway = f.gw.trim();
    if (f.vlan.trim()) body.vlanId = vlan;
    setBusy(true);
    try { setOut(await api<BootProfile>("POST", "/api/v1/enrollment/boot-profile", body)); } catch (x) { setErr(errorText(x)); }
    setBusy(false);
  };
  const inp = (label: string, k: keyof typeof f, placeholder: string, more: { max?: number; mono?: boolean; help?: ReactNode } = {}): ReactNode => <Field label={label} help={more.help}>{(id) => <input id={id} className={more.mono === false ? "inp" : "inp mono"} maxLength={more.max} value={f[k]} onChange={(e) => up({ [k]: e.target.value })} placeholder={placeholder} autoComplete="off" spellCheck={false} />}</Field>;
  const cur = OUT.find((x) => x.id === at) ?? OUT[0];
  return (
    <div className="grid g2"><div className="card"><div className="card-h"><h3>Machine</h3></div><form className="card-b form" noValidate onSubmit={(e) => void submit(e)}>
      {inp("Join token", "token", "kjt_...", { help: <>The full token, shown once when you <Link onClick={() => go("media", { tab: "new" })}>generate it</Link>.</> })}
      <div className="f"><span className="lbl">Processor</span><div className="seg" role="group" aria-label="Processor">{([["amd64", "x86_64", "Intel, AMD"], ["arm64", "arm64", "Apple Silicon, Graviton, Pi"]] as const).map(([id, t, d]) => <button type="button" key={id} className={f.arch === id ? "on" : ""} aria-pressed={f.arch === id} onClick={() => up({ arch: id })}><Icon n="cpu" /><span>{t}<small>{d}</small></span></button>)}</div></div>
      <div className="row2">{inp("Hostname", "host", "Optional", { max: 63, mono: false })}{inp("Install disk", "disk", "/dev/nvme0n1", { max: 64, help: "Used when it boots from the ISO or a USB stick." })}</div><div className="row2">{inp("Address", "ip", "Empty for DHCP, or 10.0.0.21/24", { max: 43 })}{inp("Gateway", "gw", "10.0.0.1", { max: 39 })}</div><div className="row2">{inp("VLAN", "vlan", "None", { max: 4 })}<span /></div>
      {err && <div className="err" role="alert">{err}</div>}<div><Btn type="submit" tone="p" icon="disc" disabled={busy || !canEdit()}>Build boot files</Btn></div></form></div>
      <div className="card">{!out ? <><div className="card-h"><h3>Boot files</h3></div><div className="card-b muted">Fill in the form to get an iPXE script, the kernel arguments and cloud user data for this machine.</div></>
        : <><Tabs label="Boot files" items={OUT.map((x) => ({ id: x.id, label: x.label }))} at={cur.id} onPick={setAt} /><div className="card-b" role="tabpanel" style={{ display: "grid", gap: 16, gridTemplateColumns: "minmax(0,1fr)" }}>{out.warnings.length > 0 && <Banner tone="warnb" title="Check before booting">{out.warnings.join(" ")}</Banner>}<pre className="snip" tabIndex={0}>{out[cur.key]}</pre>
          <div className="acts-row"><Btn tone="p" icon="copy" onClick={() => void copyText(out[cur.key], `${cur.label} copied`)}>Copy</Btn><Btn icon="download" onClick={() => download(cur.file, out[cur.key])}>Download</Btn></div><p className="note" style={{ margin: 0 }}>All three contain the join token. Treat them like a password until it expires.</p></div></>}</div></div>
  );
}
