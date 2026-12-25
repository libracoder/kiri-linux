import type { MetricPoint } from "./types";

/* Every call to the controller goes through here. In the sample fleet the same calls are answered from memory and no request leaves the page. */

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = "ApiError";
  }
}
export const isUnauthorized = (e: unknown): boolean => e instanceof ApiError && e.status === 401;
export const errorText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

export type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
type DemoAnswer = (method: Method, path: string, body?: unknown) => unknown;

const TOKEN_KEY = "kiri_fleet_token";

let token = "";
let demo: DemoAnswer | null = null;
let onUnauthorized: (message: string) => void = () => {};

export const setDemo = (answer: DemoAnswer | null): void => { demo = answer; };
export const isDemo = (): boolean => demo !== null;
export const setUnauthorizedHandler = (fn: (message: string) => void): void => { onUnauthorized = fn; };
export const getToken = (): string => token;
export function setToken(next: string, keep = true): void {
  token = next;
  if (!keep) return;
  try {
    if (next) localStorage.setItem(TOKEN_KEY, next);
    else localStorage.removeItem(TOKEN_KEY);
  } catch { /* storage blocked */ }
}
export function savedToken(): string {
  try { return localStorage.getItem(TOKEN_KEY) ?? ""; } catch { return ""; }
}

/* With no token of its own the page still works when the browser holds a kiri_session cookie. */
function headers(json: boolean): HeadersInit {
  const h: Record<string, string> = {};
  if (token) h.Authorization = `Bearer ${token}`;
  if (json) h["Content-Type"] = "application/json";
  return h;
}

async function fail(res: Response): Promise<never> {
  const type = res.headers.get("content-type") ?? "";
  let message = `HTTP ${res.status}`;
  try {
    const text = await res.text();
    if (type.includes("json")) message = (JSON.parse(text) as { error?: string }).error ?? message;
    else if (text && !type.includes("html")) message = text;
  } catch { /* keep the status */ }
  if (res.status === 401) onUnauthorized("The controller did not accept this token. Check admin.token and try again.");
  throw new ApiError(message, res.status);
}

export async function api<T>(method: Method, path: string, body?: unknown): Promise<T> {
  if (demo) return structuredClone(demo(method, path, body)) as T;
  const res = await fetch(path, {
    method,
    headers: headers(body !== undefined),
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  if (!res.ok) return fail(res);
  if (res.status === 204) return undefined as T;
  return ((res.headers.get("content-type") ?? "").includes("application/json") ? res.json() : res.text()) as Promise<T>;
}

export const get = <T>(path: string): Promise<T> => api<T>("GET", path);
export const enc = encodeURIComponent;

export function query(params: Record<string, string | number | boolean | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "" && v !== false) q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}

/* Averages asked for with `step` keep the answer small on a big fleet; a controller that does not know the option sends raw samples, and the charts take either. */
export const metrics = async (p: { machine?: string; since: number; step?: number; limit?: number }): Promise<MetricPoint[]> =>
  (await get<{ points?: MetricPoint[] }>(`/api/v1/observe/metrics${query({ limit: 5000, ...p })}`)).points ?? [];

/* Server-sent events read with fetch, since EventSource cannot send an Authorization header. */
export async function stream(path: string, signal: AbortSignal, onEvent: (event: string, data: string) => void): Promise<void> {
  const res = await fetch(path, { headers: { ...headers(false), Accept: "text/event-stream" }, signal, credentials: "same-origin" });
  if (!res.ok || !res.body) return fail(res);
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buf += value.replace(/\r\n/g, "\n");
    let cut: number;
    while ((cut = buf.indexOf("\n\n")) >= 0) {
      const block = buf.slice(0, cut);
      buf = buf.slice(cut + 2);
      let event = "message";
      const data: string[] = [];
      for (const line of block.split("\n")) {
        if (line.startsWith("event:")) event = line.slice(6).trim();
        else if (line.startsWith("data:")) data.push(line.slice(5).trimStart());
      }
      if (data.length) onEvent(event, data.join("\n"));
    }
  }
}
