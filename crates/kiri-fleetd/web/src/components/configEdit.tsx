import { useEffect, useState } from "react";
import { api, errorText, get, enc } from "../api/client";
import type { ConfigDiff, ConfigPushed, NodeConfig } from "../api/types";
import { hostOf } from "../lib/fleet";
import { isToml } from "../lib/nodeConfig";
import { openDrawer } from "../state/router";
import { change } from "../state/store";
import { Foot, openModal } from "./overlay";
import { Banner, Btn, Muted } from "./ui";

const SIGN = { add: "+", del: "-", ctx: " " }, SAY = { add: "Added: ", del: "Removed: ", ctx: "" };
// A login being added is in the text that is sent, but nobody needs to read it off the screen.
const veil = (l: string): string => l.replace(/^(\s*password\s*[=:]\s*)\S.*$/, '$1"<redacted>"');
export function DiffView({ diff }: { diff: ConfigDiff }) {
  return <div className="diff" role="region" tabIndex={0} aria-label="Changes to the config">{diff.diffLines.map((x, i) => <div key={i} className={x.kind === "ctx" ? "" : x.kind}><i aria-hidden="true">{SIGN[x.kind]}</i><span className="sr">{SAY[x.kind]}</span>{veil(x.line)}</div>)}</div>;
}
export const DiffNotes = ({ diff }: { diff: ConfigDiff }) => (diff.warnings.length ? <Banner tone={diff.valid ? "warnb" : ""} title={diff.valid ? "Check before sending" : "This config is not valid"}>{diff.warnings.join(". ")}</Banner> : null);

export const pushConfig = (id: string, text: string): Promise<boolean> =>
  change("Config", () => api<ConfigPushed>("PUT", `/api/v1/machines/${enc(id)}/config`, { configYaml: text }), (r) => `Revision ${r.revision} is ${r.status} for ${hostOf(id)}`);

/** Makes one change to a node's config: works it out, shows what differs, and sends it once a person agrees. */
export function editConfig(id: string, title: string, edit: (text: string) => string, done?: () => void): void {
  openModal(title, (close) => <Review id={id} edit={edit} close={close} done={done} />, true);
}
function Review({ id, edit, close, done }: { id: string; edit: (text: string) => string; close: () => void; done?: () => void }) {
  const [got, setGot] = useState<{ text: string; diff: ConfigDiff } | null>(null), [err, setErr] = useState(""), [busy, setBusy] = useState(false);
  useEffect(() => {
    let live = true;
    (async () => {
      const c = await get<NodeConfig>(`/api/v1/machines/${enc(id)}/config`);
      if (!isToml(c.configYaml)) throw new Error(c.configYaml.trim() ? "this node's config is written as YAML. Change it in the node's Config tab" : "this node has not sent its config yet");
      const text = edit(c.configYaml), diff = await api<ConfigDiff>("POST", `/api/v1/machines/${enc(id)}/config/diff`, { configYaml: text });
      if (live) setGot({ text, diff });
    })().catch((e: unknown) => { if (live) setErr(errorText(e)); });
    return () => { live = false; };
  }, [id, edit]);
  const near = got ? { ...got.diff, diffLines: got.diff.diffLines.filter((x, i, a) => x.kind !== "ctx" || a.slice(Math.max(0, i - 3), i + 4).some((y) => y.kind !== "ctx")) } : null, changed = !!got && got.diff.diffLines.some((x) => x.kind !== "ctx");
  return (
    <>
      {err ? <Banner title="Could not prepare the change">{err}</Banner> : !near ? <Muted>Reading the config of {hostOf(id)}...</Muted> : <>
        <p style={{ margin: 0 }}>{hostOf(id)} applies this when it next checks in. If the change cuts it off from the controller, it goes back to the old config within 90 seconds.</p>
        <DiffNotes diff={near} />{changed ? <DiffView diff={near} /> : <Muted>Nothing would change.</Muted>}</>}
      <Foot>{err && <Btn onClick={() => { close(); openDrawer("node", id, "config"); }}>Open the Config tab</Btn>}<Btn onClick={close}>Cancel</Btn>
        {!err && <Btn tone="p" icon="send" edit data-autofocus="" disabled={!got?.diff.valid || !changed || busy} onClick={() => { setBusy(true); void pushConfig(id, got!.text).then((ok) => { setBusy(false); if (ok) { close(); done?.(); } }); }}>Send to node</Btn>}</Foot>
    </>
  );
}
