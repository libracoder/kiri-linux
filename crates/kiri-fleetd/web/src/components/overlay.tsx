import { useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore, type ReactNode, type RefObject } from "react";
import { Icon } from "./icons";
import { Btn, cx } from "./ui";

/* Dialogs open from anywhere: a click handler asks for one and the frame draws it. */

interface Dialog { id: number; title: string; body: (close: () => void) => ReactNode; wide?: boolean }
let dialog: Dialog | null = null;
let ids = 0;
const subs = new Set<() => void>();
const tell = (): void => subs.forEach((f) => f());
export function openModal(title: string, body: Dialog["body"], wide = false): void { dialog = { id: ++ids, title, body, wide }; tell(); }
export function closeModal(): void { dialog = null; tell(); }
export const modalOpen = (): boolean => dialog !== null;
const useDialog = (): Dialog | null => useSyncExternalStore((f) => { subs.add(f); return () => subs.delete(f); }, () => dialog);

export interface Ask { title: string; text: ReactNode; label: string; run: () => unknown; danger?: boolean }
export function confirm({ title, text, label, run, danger = true }: Ask): void {
  openModal(title, (close) => (
    <>
      <p style={{ margin: 0 }}>{text}</p>
      <Foot><Btn onClick={close}>Cancel</Btn><Btn tone={danger ? "d" : "p"} autoFocus onClick={() => { close(); void run(); }}>{label}</Btn></Foot>
    </>
  ));
}
export const Foot = ({ children }: { children: ReactNode }) => <div className="acts-row" style={{ justifyContent: "flex-end" }}>{children}</div>;

/** Keeps Tab inside an open panel and puts focus back where it was when the panel closes. */
export function useTrap(ref: RefObject<HTMLElement | null>, on: boolean): void {
  useEffect(() => {
    const box = ref.current;
    if (!on || !box) return;
    const was = document.activeElement as HTMLElement | null;
    if (!box.contains(was)) (box.querySelector<HTMLElement>("[data-autofocus],[autofocus]") ?? box.querySelector<HTMLElement>("input,textarea,select,.db button") ?? box.querySelector<HTMLElement>("button"))?.focus({ preventScroll: true });
    const key = (e: KeyboardEvent): void => {
      if (e.key !== "Tab" || !box.contains(document.activeElement)) return;
      const all = [...box.querySelectorAll<HTMLElement>('button:not([disabled]):not([tabindex="-1"]),input:not([disabled]),textarea,a[href],[tabindex="0"]')].filter((x) => x.offsetParent !== null), first = all[0], last = all[all.length - 1];
      if (!first || !last) return;
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", key);
    return () => { document.removeEventListener("keydown", key); if (was?.isConnected) was.focus({ preventScroll: true }); };
  }, [on, ref]);
}

export function ModalHost() {
  const d = useDialog(), ref = useRef<HTMLDivElement>(null);
  useTrap(ref, d !== null);
  return (
    <>
      {d && <div className="scrim on top2" onClick={closeModal} />}
      <div className={cx("modal", d && "on", d?.wide && "wide")} ref={ref} role="dialog" aria-modal="true" aria-labelledby="modal-title">
        {d && <><div className="dh"><h3 id="modal-title">{d.title}</h3><button type="button" className="icb" aria-label="Close" onClick={closeModal}><Icon n="x" /></button></div>
          <div className="db" key={d.id}>{d.body(closeModal)}</div></>}
      </div>
    </>
  );
}

/* The side panel. Its left edge can be dragged, and the width is remembered. */
const WIDTH = "kiri_fleet_drawer_w";
const MIN = 420;
const most = (): number => Math.max(MIN, innerWidth - 72);
const big = (): number => Math.max(MIN, innerWidth - 232);
export function SidePanel({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLElement>(null), [w, setW] = useState<number | null>(() => { try { return parseFloat(localStorage.getItem(WIDTH) ?? "") || null; } catch { return null; } }), [drag, setDrag] = useState(false);
  useTrap(ref, true);
  const keep = (v: number | null): void => { setW(v); try { if (v === null) localStorage.removeItem(WIDTH); else localStorage.setItem(WIDTH, String(Math.round(v))); } catch { /* storage blocked */ } };
  useLayoutEffect(() => {
    const root = document.documentElement;
    if (w === null) root.style.removeProperty("--dw"); else root.style.setProperty("--dw", `${Math.round(Math.min(most(), Math.max(MIN, w)))}px`);
  }, [w]);
  useEffect(() => { document.body.classList.toggle("dw-drag", drag); return () => document.body.classList.remove("dw-drag"); }, [drag]);
  const wide = w !== null && w >= big() - 4, label = wide ? "Back to the normal width" : "Make this panel wider";
  return (
    <>
      <div className="scrim on" onClick={onClose} />
      <aside className={cx("drawer on", drag && "sizing")} id="drawer" ref={ref} role="dialog" aria-modal="true" aria-labelledby="drawer-title">
        <div className="dh"><h3 id="drawer-title">{title}</h3>
          <button type="button" className="icb" id="drawer-wide" aria-label={label} title={label} aria-pressed={wide} onClick={() => keep(wide ? null : big())}><Icon n={wide ? "collapse" : "expand"} /></button>
          <button type="button" className="icb" aria-label="Close" onClick={onClose}><Icon n="x" /></button></div>
        <div className="db">{children}</div>
      </aside>
      <div className={cx("drawer-grip", drag && "drag")} role="separator" aria-orientation="vertical" aria-label="Drag to resize the panel" title="Drag to resize. Double-click to reset." onDoubleClick={() => keep(null)}
        onPointerDown={(e) => { e.preventDefault(); e.currentTarget.setPointerCapture(e.pointerId); setDrag(true); }}
        onPointerMove={(e) => { if (drag) setW(innerWidth - e.clientX); }}
        onPointerUp={() => { if (drag) { setDrag(false); keep(w); } }} onPointerCancel={() => setDrag(false)} />
    </>
  );
}
