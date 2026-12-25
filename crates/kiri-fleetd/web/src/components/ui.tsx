import { Fragment, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ButtonHTMLAttributes, type KeyboardEvent as RKey, type ReactNode } from "react";
import { createPortal } from "react-dom";
import type { MachineState } from "../api/types";
import { level } from "../lib/fleet";
import { canEdit, isAdmin, toast } from "../state/store";
import { Icon, type IconName } from "./icons";

/* The small parts every view is built from. Class names are the design system's own. */

export const cx = (...a: (string | false | null | undefined)[]): string => a.filter(Boolean).join(" ");

interface BtnProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  icon?: IconName;
  small?: boolean;
  tone?: "p" | "d" | "q";
  /** Changes something, so a viewer sees it greyed out. */
  edit?: boolean;
  /** Only an admin may use it. */
  admin?: boolean;
  end?: boolean;
}
export function Btn({ icon, small, tone, edit, admin, end, className, children, disabled, title, ...rest }: BtnProps) {
  const barred = (edit && !canEdit()) || (admin && !isAdmin());
  return (
    <button type="button" {...rest} disabled={disabled || barred} title={barred ? (admin ? "Needs the admin role" : "Viewers can look but not change this") : title}
      className={cx("btn", small && "btn-s", tone && `btn-${tone}`, end && "end", className)}>
      {icon && <Icon n={icon} />}{children}
    </button>
  );
}
export function IconBtn({ icon, label, edit, className, disabled, ...rest }: { icon: IconName; label: string; edit?: boolean } & ButtonHTMLAttributes<HTMLButtonElement>) {
  return <button type="button" {...rest} disabled={disabled || (edit && !canEdit())} className={cx("icb", className)} aria-label={label} title={label}><Icon n={icon} /></button>;
}
export const Link = ({ onClick, children, ...rest }: ButtonHTMLAttributes<HTMLButtonElement>) => (
  <button type="button" className="link" {...rest} onClick={(e) => { e.stopPropagation(); onClick?.(e); }}>{children}</button>
);

export const St = ({ tone, children, title }: { tone: "ok" | "warn" | "bad" | "off"; children: ReactNode; title?: string }) => <span className={`st ${tone}`} title={title}>{children}</span>;
export const Pill = ({ tone = "", children }: { tone?: string; children: ReactNode }) => <span className={cx("pill", tone)}>{children}</span>;
export const Muted = ({ children }: { children: ReactNode }) => <span className="muted">{children}</span>;
export const Mono = ({ children, title }: { children: ReactNode; title?: string }) => <span className="mono" title={title}>{children}</span>;
export const Sub = ({ children, className }: { children: ReactNode; className?: string }) => <span className={cx("sub", className)}>{children}</span>;

const STATE: Record<MachineState, ["ok" | "warn" | "bad" | "off", string]> = {
  running: ["ok", "Running"], free: ["ok", "Free"], pending: ["warn", "Waiting"], upgrading: ["warn", "Upgrading"], rebooting: ["warn", "Rebooting"], draining: ["warn", "Draining"],
  "rolled-back": ["bad", "Rolled back"], revoked: ["bad", "Revoked"], offline: ["off", "Offline"],
};
export const NodeState = ({ state }: { state: MachineState }) => { const [tone, word] = STATE[state] ?? ["off", state]; return <St tone={tone}>{word}</St>; };

export const Meter = ({ value }: { value: number }) => { const v = Math.round(value); return <span className="mt"><span className={cx("bar", level(v))}><i style={{ width: `${v}%` }} /></span><span className="v">{v}%</span></span>; };
export function Usage({ name, value, text }: { name: string; value: number; text: string }) {
  const v = Math.round(value), tone = level(v);
  return (
    <div className="use">
      <div><span>{name}</span><span><b className={tone === "bad" ? "t-crit" : tone === "warn" ? "t-warn" : ""}>{v}%</b>{text}</span></div>
      <span className={cx("bar", tone)} role="img" aria-label={`${name} ${v} percent`}><i style={{ width: `${v}%` }} /></span>
    </div>
  );
}

export function Banner({ tone = "", title, children, end }: { tone?: "" | "warnb" | "okb"; title?: ReactNode; children?: ReactNode; end?: ReactNode }) {
  return <div className={cx("banner", tone)} style={{ margin: 0 }} role={tone === "" ? "alert" : undefined}>{title && <b>{title}</b>}{children && <span>{children}</span>}{end && <span className="end acts-row">{end}</span>}</div>;
}
/** One long bar that says what is going on and what to do about it. With an action the whole bar is a button. */
export function Callout({ tone, icon, title, text, action, onClick }: { tone: string; icon: IconName; title: string; text?: string; action?: string; onClick?: () => void }) {
  const inner = <><Icon n={icon} /><span className="bn-t"><b>{title}</b>{text && <span>{text}</span>}</span>{action && <span className="bn-a">{action}<Icon n="right" /></span>}</>;
  return onClick ? <button type="button" className={`bn ${tone}`} onClick={onClick}>{inner}</button> : <div className={`bn ${tone}`} role="status">{inner}</div>;
}

export interface TabItem { id: string; label: string; more?: string; n?: number | null; tone?: string }
export function Tabs({ items, at, onPick, label, end }: { items: TabItem[]; at: string; onPick: (id: string) => void; label: string; end?: ReactNode }) {
  const bar = useRef<HTMLDivElement>(null);
  const cur = items.some((i) => i.id === at) ? at : items[0]?.id;
  useEffect(() => {
    const b = bar.current?.querySelector<HTMLElement>(".on"), box = bar.current;
    if (!b || !box) return;
    const r = b.getBoundingClientRect(), o = box.getBoundingClientRect();
    if (r.left < o.left) box.scrollLeft -= o.left - r.left + 24;
    else if (r.right > o.right) box.scrollLeft += r.right - o.right + 24;
  }, [cur]);
  const onKey = (e: RKey): void => {
    const i = items.findIndex((x) => x.id === cur), n = items.length;
    const to = e.key === "ArrowRight" ? (i + 1) % n : e.key === "ArrowLeft" ? (i + n - 1) % n : e.key === "Home" ? 0 : e.key === "End" ? n - 1 : -1;
    const next = items[to];
    if (!next) return;
    e.preventDefault();
    onPick(next.id);
    requestAnimationFrame(() => bar.current?.querySelector<HTMLElement>(".on")?.focus({ preventScroll: true }));
  };
  return (
    <div className="tabs-h">
      <div className="tabs" role="tablist" aria-label={label} ref={bar} onKeyDown={onKey}>
        {items.map((i) => (
          <button type="button" role="tab" key={i.id} className={i.id === cur ? "on" : ""} aria-selected={i.id === cur} tabIndex={i.id === cur ? 0 : -1} onClick={() => onPick(i.id)}>
            <span>{i.label}{i.more && <span className="lo"> {i.more}</span>}</span>{i.n != null && <span className={cx("cnt", i.tone)}>{i.n}</span>}
          </button>
        ))}
      </div>
      {end}
    </div>
  );
}

export interface SegItem<T extends string> { id: T; label: string; icon?: IconName; iconOnly?: boolean }
export function Seg<T extends string>({ items, at, onPick, label, className, disabled }: { items: SegItem<T>[]; at: T; onPick: (id: T) => void; label: string; className?: string; disabled?: boolean }) {
  return (
    <span className={cx("btn-seg", className)} role="group" aria-label={label}>
      {items.map((i) => (
        <button type="button" key={i.id} aria-pressed={i.id === at} disabled={disabled} onClick={() => onPick(i.id)} className={i.iconOnly ? "ic" : ""} aria-label={i.iconOnly ? i.label : undefined} title={i.iconOnly ? i.label : undefined}>
          {i.icon && <Icon n={i.icon} />}{!i.iconOnly && i.label}
        </button>
      ))}
    </span>
  );
}
/** The two-way switch in the right panel. */
export const Two = <T extends string,>({ items, at, onPick }: { items: { id: T; label: string }[]; at: T; onPick: (id: T) => void }) => (
  <div className="two" role="group" aria-label="Details shown">{items.map((i) => <button type="button" key={i.id} aria-pressed={i.id === at} onClick={() => onPick(i.id)}>{i.label}</button>)}</div>
);

export const Search = ({ value, onChange, placeholder, label }: { value: string; onChange: (v: string) => void; placeholder: string; label: string }) => (
  <label className="sbox"><Icon n="find" /><input type="search" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} aria-label={label} autoComplete="off" />
    <button type="button" className={cx("clr", value && "on")} aria-label="Clear search" onClick={() => onChange("")}><Icon n="x" /></button></label>
);

export interface Option { value: string; label: string; icon?: ReactNode }
export const opts = (...a: (string | [string, string])[]): Option[] => a.map((x) => (typeof x === "string" ? { value: x, label: x } : { value: x[0], label: x[1] }));
/** A list to pick from, drawn by the page so it looks the same on every system. Long lists can be searched. */
export function Select({ value, onChange, options, label, id, autoFocus, disabled, className }: { value: string; onChange: (v: string) => void; options: Option[]; label: string; id?: string; autoFocus?: boolean; disabled?: boolean; className?: string }) {
  const [open, setOpen] = useState(false), [q, setQ] = useState(""), [at, setAt] = useState(0), [pos, setPos] = useState({ top: -9999, left: 0, minWidth: 180 });
  const btn = useRef<HTMLButtonElement>(null), pop = useRef<HTMLDivElement>(null);
  const long = options.length > 6, hits = useMemo(() => options.filter((o) => o.label.toLowerCase().includes(q.trim().toLowerCase())), [options, q]), cur = options.find((o) => o.value === value);
  const close = (focus = false): void => { setOpen(false); if (focus) btn.current?.focus(); };
  const show = (): void => { if (disabled) return; setQ(""); setAt(Math.max(0, options.findIndex((o) => o.value === value))); setPos({ top: -9999, left: 0, minWidth: 180 }); setOpen(true); };
  const pick = (o: Option | undefined): void => { if (!o) return; close(true); if (o.value !== value) onChange(o.value); };
  useLayoutEffect(() => {
    if (!open || !btn.current || !pop.current) return;
    const r = btn.current.getBoundingClientRect(), h = pop.current.offsetHeight, w = Math.max(pop.current.offsetWidth, r.width), below = innerHeight - r.bottom - 8;
    setPos({ top: below >= h || below >= r.top ? r.bottom + 4 : Math.max(8, r.top - h - 4), left: Math.max(8, Math.min(r.left, innerWidth - w - 8)), minWidth: Math.max(180, r.width) });
    pop.current.querySelector<HTMLElement>(long ? "input" : ".cs-list")?.focus();
  }, [open, long]);
  useEffect(() => {
    if (!open) return;
    const away = (e: Event): void => { const t = e.target as Node; if (!pop.current?.contains(t) && !btn.current?.contains(t)) setOpen(false); };
    const shut = (): void => setOpen(false);
    document.addEventListener("pointerdown", away, true);
    document.addEventListener("scroll", away, true);
    window.addEventListener("resize", shut);
    return () => { document.removeEventListener("pointerdown", away, true); document.removeEventListener("scroll", away, true); window.removeEventListener("resize", shut); };
  }, [open]);
  useEffect(() => { pop.current?.querySelector(".at")?.scrollIntoView({ block: "nearest" }); }, [at, open]);
  const onKey = (e: RKey): void => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); if (hits.length) setAt((at + (e.key === "ArrowDown" ? 1 : hits.length - 1)) % hits.length); }
    else if (e.key === "Enter") { e.preventDefault(); pick(hits[at]); }
    else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(true); }
    else if (e.key === "Tab") close();
  };
  return (
    <span className={cx("csel", className)}>
      <button type="button" ref={btn} id={id} className="sel cs-btn" autoFocus={autoFocus} disabled={disabled} aria-haspopup="listbox" aria-expanded={open} aria-label={`${label}: ${cur?.label ?? "nothing picked"}`}
        onClick={() => (open ? close() : show())} onKeyDown={(e) => { if (!open && (e.key === "ArrowDown" || e.key === "ArrowUp")) { e.preventDefault(); show(); } }}>
        <span className="cs-val">{cur?.icon}<span>{cur?.label ?? ""}</span></span><Icon n="down" />
      </button>
      {open && createPortal(
        <div className="cs-pop on" ref={pop} style={pos} onKeyDown={onKey}>
          {long && <label className="cs-find"><Icon n="find" /><input type="text" value={q} onChange={(e) => { setQ(e.target.value); setAt(0); }} placeholder="Search" autoComplete="off" spellCheck={false} aria-label="Search this list" /></label>}
          <div className="cs-list" role="listbox" tabIndex={-1}>
            {hits.map((o, i) => <button type="button" role="option" tabIndex={-1} key={o.value} aria-selected={o.value === value} className={i === at ? "at" : ""} onClick={() => pick(o)}>{o.icon}<span>{o.label}</span><Icon n="check" className="cs-chk" /></button>)}
            {!hits.length && <div className="cs-none">Nothing matches.</div>}
          </div>
        </div>, document.body)}
    </span>
  );
}

export interface MenuItem { label: string; icon: IconName; run: () => void; danger?: boolean; off?: boolean; edit?: boolean }
/** The three dots at the end of a row. */
export function RowMenu({ items, label }: { items: (MenuItem | false | null)[]; label: string }) {
  const [open, setOpen] = useState(false), [pos, setPos] = useState({ top: -9999, left: 0 });
  const btn = useRef<HTMLButtonElement>(null), pop = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (!open || !btn.current || !pop.current) return;
    const r = btn.current.getBoundingClientRect(), p = pop.current;
    setPos({ top: Math.max(8, r.bottom + 4 + p.offsetHeight > innerHeight - 8 ? r.top - 4 - p.offsetHeight : r.bottom + 4), left: Math.max(8, r.right - p.offsetWidth) });
    p.querySelector<HTMLElement>("button:not([disabled])")?.focus();
    const away = (e: Event): void => { const t = e.target as Node; if (!p.contains(t) && !btn.current?.contains(t)) setOpen(false); };
    const shut = (): void => setOpen(false);
    document.addEventListener("pointerdown", away, true);
    window.addEventListener("scroll", shut, true);
    window.addEventListener("resize", shut);
    return () => { document.removeEventListener("pointerdown", away, true); window.removeEventListener("scroll", shut, true); window.removeEventListener("resize", shut); };
  }, [open]);
  const onKey = (e: RKey): void => {
    if (e.key === "Escape") { e.stopPropagation(); setOpen(false); btn.current?.focus(); return; }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const all = [...(pop.current?.querySelectorAll<HTMLElement>("button:not([disabled])") ?? [])], i = all.indexOf(document.activeElement as HTMLElement);
    all[(i + (e.key === "ArrowDown" ? 1 : all.length - 1)) % all.length]?.focus();
  };
  return (
    <span onClick={(e) => e.stopPropagation()}>
      <button type="button" ref={btn} className="icb rowm" aria-haspopup="menu" aria-expanded={open} aria-label={label} title={label} onClick={() => setOpen(!open)}><Icon n="dots" /></button>
      {open && createPortal(
        <div className="rowpop" role="menu" ref={pop} style={pos} onKeyDown={onKey} onClick={(e) => e.stopPropagation()}>
          {items.filter((i) => !!i).map((i) => <button type="button" role="menuitem" key={i.label} className={i.danger ? "d" : ""} disabled={i.off || (i.edit !== false && !canEdit())} onClick={() => { setOpen(false); i.run(); }}><Icon n={i.icon} />{i.label}</button>)}
        </div>, document.body)}
    </span>
  );
}

export function Pager({ page, per, total, noun, onPage }: { page: number; per: number; total: number; noun: string; onPage: (p: number) => void }) {
  if (!total) return null;
  const pages = Math.max(1, Math.ceil(total / per)), from = (page - 1) * per + 1, shown = Array.from({ length: pages }, (_, i) => i + 1).filter((p) => p === 1 || p === pages || Math.abs(p - page) <= 1);
  return (
    <div className="pager">
      <span>Showing <b>{from}-{Math.min(page * per, total)}</b> of <b>{total}</b> {noun} </span>
      {pages > 1 && <div className="pager-btns">
        <button type="button" className="pg" disabled={page <= 1} onClick={() => onPage(page - 1)}>Prev</button>
        {shown.map((p, i) => <Fragment key={p}>{i > 0 && p - shown[i - 1]! > 1 && <span className="pg-gap">...</span>}<button type="button" className={cx("pg", p === page && "on")} aria-current={p === page ? "page" : undefined} onClick={() => onPage(p)}>{p}</button></Fragment>)}
        <button type="button" className="pg" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </div>}
    </div>
  );
}
/** One page of a list. Goes back to the first page when the filter changes. */
export function usePaged<T>(items: T[], per: number, reset = ""): { shown: T[]; page: number; setPage: (p: number) => void } {
  const [st, setSt] = useState({ page: 1, reset }), pages = Math.max(1, Math.ceil(items.length / per)), page = Math.min(st.reset === reset ? st.page : 1, pages);
  return { shown: items.slice((page - 1) * per, page * per), page, setPage: (p) => setSt({ page: p, reset }) };
}

export interface Col { label: ReactNode; lo?: boolean; right?: boolean; key?: string }
/** Column heads as text; "~" in front hides the column on a narrow screen. */
export function Table({ cols, children, empty, className }: { cols: (string | Col)[]; children: ReactNode; empty?: ReactNode; className?: string }) {
  const bare = Array.isArray(children) ? children.length === 0 : !children;
  return (
    <div className={cx("tw", className)}>
      <table>
        <thead><tr>{cols.map((c, i) => { const col: Col = typeof c === "string" ? { label: c.replace(/^~/, ""), lo: c.startsWith("~") } : c; return <th key={col.key ?? i} className={cx(col.lo && "lo", col.right && "r") || undefined}>{col.label}</th>; })}</tr></thead>
        <tbody>{bare ? <tr><td colSpan={cols.length} className="muted">{empty}</td></tr> : children}</tbody>
      </table>
    </div>
  );
}
/** A row that opens something. */
export const Row = ({ onOpen, children, className }: { onOpen?: () => void; children: ReactNode; className?: string }) => (
  <tr className={cx(onOpen && "click", className) || undefined} tabIndex={onOpen ? 0 : undefined} onClick={onOpen} onKeyDown={onOpen ? (e) => { if (e.key === "Enter" && e.target === e.currentTarget) onOpen(); } : undefined}>{children}</tr>
);

export function Field({ label, help, children, error }: { label: ReactNode; help?: ReactNode; children: (id: string) => ReactNode; error?: string }) {
  const id = useId();
  return <div className="f"><label htmlFor={id}>{label}</label>{children(id)}{(error || help) && <div className={cx("help", error && "t-crit")}>{error || help}</div>}</div>;
}
export const Check = ({ checked, onChange, children, disabled }: { checked: boolean; onChange: (v: boolean) => void; children: ReactNode; disabled?: boolean }) => (
  <div className="chk"><label><input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} /><span>{children}</span></label></div>
);
export const SetRow = ({ title, text, children }: { title: string; text?: ReactNode; children: ReactNode }) => <div className="setrow"><div><b>{title}</b>{text && <span>{text}</span>}</div><div>{children}</div></div>;
export const Sec = ({ title, note, children, style }: { title: ReactNode; note?: ReactNode; children: ReactNode; style?: React.CSSProperties }) => <div className="sec" style={style}><h4>{title}{note != null && note !== "" && <> <span>{note}</span></>}</h4>{children}</div>;
export const Kv = ({ rows, wide }: { rows: ([ReactNode, ReactNode] | false | null | undefined)[]; wide?: boolean }) => (
  <dl className={cx("kv", wide && "wide")}>{rows.filter((r) => !!r).map(([k, v], i) => <Fragment key={i}><dt>{k}</dt><dd>{v}</dd></Fragment>)}</dl>
);
export const Li = ({ title, sub, children }: { title: ReactNode; sub?: ReactNode; children?: ReactNode }) => <div className="li"><div><b>{title}</b>{sub && <span className="sub">{sub}</span>}</div>{children}</div>;
export const Empty = ({ icon, title, text, children }: { icon: IconName; title: string; text?: ReactNode; children?: ReactNode }) => (
  <div className="empty blank"><Icon n={icon} /><h3>{title}</h3>{text && <p>{text}</p>}{children && <div className="acts-row">{children}</div>}</div>
);

export async function copyText(text: string, what = "Copied"): Promise<void> {
  try { await navigator.clipboard.writeText(text); } catch {
    // The clipboard needs a secure page; over plain http the old way still works.
    const t = document.createElement("textarea");
    t.value = text;
    t.style.cssText = "position:fixed;opacity:0";
    document.body.append(t);
    t.select();
    const ok = document.execCommand("copy");
    t.remove();
    if (!ok) { toast("Could not copy. Select the text and copy it by hand"); return; }
  }
  if (what) toast(what);
}
export function CodeBlock({ label, text, file }: { label: string; text: string; file?: { name: string; save: (name: string, text: string) => void } }) {
  return (
    <div className="f"><div className="code-h"><span>{label}</span><span className="acts-row">{file && <Btn small icon="download" onClick={() => file.save(file.name, text)}>Download</Btn>}<Btn small icon="copy" onClick={() => void copyText(text, `${label} copied`)}>Copy</Btn></span></div>
      <pre className="code-b mono" tabIndex={0}>{text}</pre></div>
  );
}
