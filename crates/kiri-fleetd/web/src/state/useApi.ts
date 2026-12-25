import { useCallback, useEffect, useRef, useState } from "react";
import { errorText, get, isUnauthorized } from "../api/client";
import { useStore } from "./store";

export interface Loaded<T> { data: T | null; error: string; loading: boolean; reload: () => void }

/** Loads a path and keeps it fresh with the page's own refresh. `everyMs` spaces out the heavier answers. Null loads nothing. */
export function useApi<T>(path: string | null, everyMs = 0): Loaded<T> {
  return useLoad<T>(path, () => get<T>(path ?? ""), everyMs);
}

export function useLoad<T>(key: string | null, load: () => Promise<T>, everyMs = 0): Loaded<T> {
  const { tick } = useStore();
  const [got, setGot] = useState<{ key: string | null; data: T | null; error: string }>({ key: null, data: null, error: "" });
  const at = useRef(0), seq = useRef(0), shown = useRef<string | null>(null), fn = useRef(load);
  fn.current = load;
  const run = useCallback(() => {
    if (key === null) return;
    const mine = ++seq.current;
    at.current = Date.now();
    fn.current().then(
      (data) => { if (mine === seq.current) setGot({ key, data, error: "" }); },
      (e: unknown) => { if (mine === seq.current && !isUnauthorized(e)) setGot((was) => ({ key, data: was.key === key ? was.data : null, error: errorText(e) })); },
    );
  }, [key]);
  useEffect(() => {
    if (shown.current !== key) { shown.current = key; run(); }
    else if (Date.now() - at.current >= everyMs) run();
  }, [key, tick, run, everyMs]);
  useEffect(() => () => { seq.current++; shown.current = null; }, []);
  const mine = got.key === key;
  return { data: mine ? got.data : null, error: mine ? got.error : "", loading: key !== null && !mine, reload: run };
}
