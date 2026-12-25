import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { api } from "../api/client";
import { emptyForm, MIRRORS, readEcr, regionOk, REGIONS, type Login, type RegistryForm, type Resolved, type Source } from "../lib/registry";
import { S } from "../state/store";
import { Icon, RegLogo } from "./icons";
import { Check, CodeBlock, Field, opts, Select, type Option } from "./ui";

export { emptyForm };
const LOGIN: Record<Source, { title: string; user: string; pass: string; help: string }> = {
  hub: { title: "Docker Hub login", user: "Username", pass: "Access token or password", help: "For private images and a higher pull limit. A read-only access token is enough." },
  ghcr: { title: "GitHub login", user: "GitHub username", pass: "Personal Access Token (read:packages)", help: "For private packages. The token only needs read:packages." },
  ecr: { title: "ECR login", user: "Username", pass: "ECR authorization password", help: "AWS ends this password after 12 hours. Send a new one before the node next has to pull." },
  oci: { title: "Registry login", user: "Username", pass: "Password or token", help: "For a registry that asks who you are. An account that can only pull is enough." },
};
const text = { autoComplete: "off", spellCheck: false, autoCapitalize: "off" } as const;

interface ImgHit { name: string; desc: string; official?: boolean; stars?: number }
const CATALOG: Record<Source, ImgHit[]> = {
  hub: [
    { name: "nginx:1.27-alpine", desc: "Official NGINX HTTP server and reverse proxy", official: true, stars: 20400 },
    { name: "postgres:16-alpine", desc: "PostgreSQL relational database", official: true, stars: 13400 },
    { name: "redis:7-alpine", desc: "In-memory key-value store and cache", official: true, stars: 13000 },
    { name: "caddy:2-alpine", desc: "Web server with automatic HTTPS", official: true, stars: 2900 },
    { name: "grafana/grafana:latest", desc: "Observability dashboards and metrics", stars: 6500 },
    { name: "prom/prometheus:latest", desc: "Time-series monitoring and alerting", stars: 5600 },
    { name: "traefik:v3.2", desc: "Cloud-native edge router and proxy", official: true, stars: 2300 },
    { name: "mongo:7", desc: "MongoDB document database", official: true, stars: 10300 },
    { name: "mysql:8.4", desc: "MySQL relational database", official: true, stars: 15400 },
    { name: "node:22-alpine", desc: "Node.js JavaScript runtime", official: true, stars: 13700 },
    { name: "python:3.12-slim", desc: "Python runtime", official: true, stars: 9700 },
    { name: "ubuntu:24.04", desc: "Ubuntu Linux base image", official: true, stars: 17400 },
  ],
  ghcr: [
    { name: "ghcr.io/linuxserver/nginx:latest", desc: "LinuxServer.io NGINX container" },
    { name: "ghcr.io/immich-app/immich-server:release", desc: "Self-hosted photo and video server" },
    { name: "ghcr.io/home-assistant/home-assistant:stable", desc: "Open source home automation" },
    { name: "ghcr.io/open-webui/open-webui:main", desc: "Self-hosted AI web interface" },
    { name: "ghcr.io/tigerbeetle/tigerbeetle:0.16.67", desc: "Distributed financial transactions database" },
  ],
  ecr: [
    { name: "nginx/nginx:latest", desc: "NGINX on Amazon ECR" },
    { name: "docker/library/postgres:16-alpine", desc: "PostgreSQL on Amazon ECR" },
    { name: "docker/library/redis:7-alpine", desc: "Redis on Amazon ECR" },
    { name: "amazonlinux/amazonlinux:2023", desc: "Amazon Linux 2023 base image" },
  ],
  oci: [],
};
const fmtStars = (n?: number): string => (!n ? "" : n >= 1000 ? `${(n / 1000).toFixed(1).replace(/\.0$/, "")}k` : String(n));

function ImageGroup({ id, source, value, placeholder, autoFocus, regSelect, onValue }: {
  id: string; source: Source; value: string; placeholder: string; autoFocus?: boolean; regSelect: ReactNode; onValue: (v: string) => void;
}) {
  const [open, setOpen] = useState(false), [at, setAt] = useState(0), [found, setFound] = useState<{ term: string; hits: ImgHit[]; failed: boolean } | null>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const q = value.trim(), term = q.split(":")[0] ?? "";
  // Live results are for Docker Hub only. `found` keeps the last answer up while the next one is on its way.
  const live = source === "hub" && term.length >= 2 && !S().demo, done = live && found?.term === term ? found : null, loading = live && !done;
  useEffect(() => {
    if (!open || !live) { setFound(null); return; }
    let dead = false;
    const t = window.setTimeout(() => {
      void api<{ error?: string; results: { name: string; description: string; official: boolean; stars: number }[] }>("GET", `/api/v1/registries/search?q=${encodeURIComponent(term)}`)
        .then((r) => { if (!dead) setFound({ term, failed: !!r.error, hits: r.error ? [] : (r.results ?? []).map((x) => ({ name: x.name, desc: x.description, official: x.official, stars: x.stars })) }); })
        .catch(() => { if (!dead) setFound({ term, failed: true, hits: [] }); });
    }, 200);
    return () => { dead = true; clearTimeout(t); };
  }, [open, live, term]);
  useEffect(() => {
    if (!open) return;
    const away = (e: Event): void => { if (!wrap.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("pointerdown", away, true);
    return () => document.removeEventListener("pointerdown", away, true);
  }, [open]);
  const items = useMemo(() => {
    if (live && found?.hits.length) return found.hits;
    const base = CATALOG[source], low = term.toLowerCase();
    return low ? base.filter((x) => x.name.toLowerCase().includes(low) || x.desc.toLowerCase().includes(low)) : base;
  }, [source, term, live, found]);
  const title = loading ? `Searching Docker Hub for "${term}"...`
    : done ? (done.failed ? "Suggested images (live search unavailable)" : done.hits.length ? `Docker Hub results for "${term}"` : "Suggested images")
    : { hub: "Popular on Docker Hub", ghcr: "Popular on GHCR", ecr: "Popular on AWS ECR", oci: "" }[source];
  const showPop = open && (items.length > 0 || loading);
  const pick = (hit: ImgHit): void => { onValue(hit.name); setOpen(false); };
  const onKey = (e: KeyboardEvent<HTMLInputElement>): void => {
    if (!showPop) { if (e.key === "ArrowDown" && CATALOG[source].length) { e.preventDefault(); setOpen(true); setAt(0); } return; }
    if (e.key === "ArrowDown") { e.preventDefault(); if (items.length) setAt((at + 1) % items.length); }
    else if (e.key === "ArrowUp") { e.preventDefault(); if (items.length) setAt((at + items.length - 1) % items.length); }
    else if (e.key === "Enter" && items[at]) { e.preventDefault(); pick(items[at]!); }
    else if (e.key === "Escape") { e.preventDefault(); setOpen(false); }
  };
  return (
    <div className="img-wrap" ref={wrap}>
      <div className="inp-group">
        {regSelect}
        <input id={id} className="inp mono" maxLength={400} value={value} autoFocus={autoFocus} placeholder={placeholder}
          role="combobox" aria-expanded={showPop} aria-autocomplete="list"
          onFocus={() => { if (CATALOG[source].length) { setOpen(true); setAt(0); } }}
          onChange={(e) => { onValue(e.target.value); if (source !== "oci") { setOpen(true); setAt(0); } }}
          onKeyDown={onKey} {...text} />
      </div>
      {showPop && (
        <div className="img-pop" role="listbox" aria-label="Image suggestions">
          <div className="img-hd">
            <span>{title}</span>
            {loading && <Icon n="refresh" className="spin" />}
          </div>
          {items.map((x, i) => (
            <button type="button" key={x.name} role="option" aria-selected={i === at} className={i === at ? "img-row on" : "img-row"} onMouseDown={(e) => e.preventDefault()} onMouseEnter={() => setAt(i)} onClick={() => pick(x)}>
              <div className="img-top">
                <span className="mono">{x.name}</span>
                {x.official && <span className="img-off">Official</span>}
                {x.stars ? <span className="img-st">★ {fmtStars(x.stars)}</span> : null}
              </div>
              {x.desc && <div className="img-desc">{x.desc}</div>}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** Which registry the image is on, the image, the mirror in front of it and the login for it. */
export function RegistryFields({ f, r, onChange }: { f: RegistryForm; r: Resolved; onChange: (f: RegistryForm) => void }) {
  const up = (p: Partial<RegistryForm>): void => onChange({ ...f, ...p });
  // A yes to plain HTTP was for the addresses shown then, so changing one asks again. With no address typed, the image names the registry.
  const move = (p: Partial<RegistryForm>): void => up({ ...p, allowInsecureHttp: undefined }), image = (v: string): void => (f.at === "oci" && /^(https?:\/*)?$/i.test(f.host.trim()) ? move : up)({ image: { ...f.image, [f.at]: v } }), login = (p: Partial<Login>): void => up({ login: { ...f.login, [f.at]: { ...f.login[f.at], ...p } } });
  const ecr = (v: string, other: () => void): void => { const e = readEcr(v); if (e) up({ account: e.account, region: e.region, otherRegion: e.otherRegion, image: { ...f.image, ecr: e.repo || f.image.ecr } }); else other(); };
  // Only a fresh form puts the cursor in the image. Changing the registry leaves it where it is.
  const first = useRef(true);
  useEffect(() => { first.current = false; }, []);
  const l = LOGIN[f.at], saved = r.saved?.username;
  const regOpts: Option[] = [
    { value: "hub", label: "Docker Hub", icon: <RegLogo kind="hub" /> },
    { value: "ghcr", label: "GHCR", icon: <RegLogo kind="ghcr" /> },
    { value: "ecr", label: "AWS ECR", icon: <RegLogo kind="ecr" /> },
    { value: "oci", label: "Custom", icon: <RegLogo kind="oci" /> },
  ];
  const regSelect = <Select label="Registry" value={f.at} onChange={(v) => move({ at: v as Source })} options={regOpts} />;
  return (
    <>
      {f.at === "ecr" ? (
        <Field label="Image" help="Pick a registry or paste a full ECR image address to fill account and region automatically.">
          {(id) => <ImageGroup id={id} source="ecr" value={f.image.ecr} placeholder="team/app:1.4.0" regSelect={regSelect} onValue={(v) => ecr(v, () => image(v))} />}
        </Field>
      ) : (
        <Field key="image" label="Image" help={f.at === "ghcr" ? "You can leave out ghcr.io/. Give a tag, so an upgrade is your choice." : "Give a tag, so an upgrade is your choice."}>
          {(id) => <ImageGroup id={id} source={f.at} value={f.image[f.at]} autoFocus={first.current} placeholder={{ hub: "Search Docker Hub, e.g. nginx:1.27 or postgres:16-alpine", ghcr: "ghcr.io/your-team/app:1.4.0", oci: "team/app:1.4.0", ecr: "" }[f.at]} regSelect={regSelect} onValue={image} />}
        </Field>
      )}
      {f.at === "ecr" && <div className="row2">
        <Field label="AWS account ID">{(id) => <input id={id} className="inp mono" inputMode="numeric" value={f.account} onChange={(e) => { const v = e.target.value; ecr(v, () => up({ account: v.replace(/\D/g, "").slice(0, 12) })); }} placeholder="123456789012" {...text} />}</Field>
        <Field label="Region">{(id) => <Select id={id} label="Region" value={f.otherRegion ? "other" : f.region} onChange={(v) => up(v === "other" ? { otherRegion: true, region: "" } : { otherRegion: false, region: v })} options={[...REGIONS.map((x) => ({ value: x, label: x })), { value: "other", label: "Another region" }]} />}</Field>
        {f.otherRegion && <Field label="Region name">{(id) => <input id={id} className="inp mono" maxLength={32} value={f.region} onChange={(e) => up({ region: e.target.value.trim().toLowerCase() })} placeholder="af-south-1" {...text} />}</Field>}
      </div>}
      {f.at === "oci" && <Field label="Registry address" help="A name or IP address the node can reach, with its port. Start with http:// if it has no certificate.">{(id) => <input id={id} className="inp mono" maxLength={255} value={f.host} onChange={(e) => move({ host: e.target.value })} placeholder="registry.internal:5000" {...text} />}</Field>}
      {f.at === "hub" && <Field label="Public pull-through cache / mirror" help={r.mirror.includes("public.ecr.aws") ? "Carries Docker's official images only. The node gets anything else from Docker Hub." : r.mirror ? "The node looks here first, then on Docker Hub." : "A mirror keeps copies of public images, so the node uses up less of Docker Hub's pull limit."}>{(id) => <Select id={id} label="Public pull-through cache / mirror" value={r.mirror} onChange={(v) => move({ mirror: v })} options={opts(...MIRRORS)} />}</Field>}
      {f.at === "hub" && r.mirror === "custom" && <Field label="Mirror URL">{(id) => <input id={id} className="inp mono" maxLength={400} value={r.mirrorUrl} onChange={(e) => move({ mirror: "custom", mirrorUrl: e.target.value })} placeholder="https://mirror.example.com" {...text} />}</Field>}
      {f.at === "oci" && <Field label="Pull-through mirror URL (optional)" help="The node looks here first, then on the registry itself.">{(id) => <input id={id} className="inp mono" maxLength={400} value={r.mirrorUrl} onChange={(e) => move({ ociMirror: e.target.value })} placeholder="https://mirror.internal" {...text} />}</Field>}
      {r.insecure.length > 0 && <div><Check checked={r.allowInsecure} onChange={(on) => up({ allowInsecureHttp: on })}>Allow unencrypted HTTP for this closed-network registry</Check><div className="help">Images and any login will cross the network without TLS on the way to {r.insecure.map((u) => u.replace(/^http:\/\//i, "")).join(" and ")}. Anyone on that network could read or change them.</div></div>}
      <div style={{ display: "grid", gap: 12 }}>
        <div><Check checked={r.login} onChange={(on) => login({ on })}>{l.title}</Check><div className="help">{r.again ? "The registry's address or mirror changed, so its saved password has to be entered again." : !r.login && saved ? `This node already signs in here as ${saved}. Turn this on only to change that.` : l.help}</div></div>
        {r.login && <div className="row2"><Field label={l.user}>{(id) => <input id={id} className="inp" maxLength={255} value={r.user} onChange={(e) => login({ user: e.target.value })} {...text} />}</Field>
          <Field label={l.pass}>{(id) => <input id={id} className="inp" type="password" value={f.login[f.at].pass} onChange={(e) => login({ pass: e.target.value })} placeholder={r.keep ? "Leave empty to keep the saved one" : ""} {...text} autoComplete="new-password" />}</Field></div>}
        {r.login && f.at === "ecr" && <CodeBlock label="Get the password" text={`aws ecr get-login-password --region ${regionOk(f.region) ? f.region : "<region>"}`} />}
        {r.login && <div className="help" style={{ margin: 0 }}>The login is written into the node's config and used for every image from {r.host && f.at !== "ecr" ? r.host : "this registry"}.</div>}
      </div>
    </>
  );
}
