import { sameRegistry, type Registry, type RegistryEdit } from "./nodeConfig";

/* Where a container's image comes from: turns what was typed into the full image name, and into the registry entry the node needs to pull it. */

export type Source = "hub" | "ghcr" | "ecr" | "oci";
export interface Login { on?: boolean; user?: string; pass: string }
export interface RegistryForm {
  at: Source;
  /** Kept apart for each registry, so a password typed for one is never sent to another. */
  image: Record<Source, string>;
  login: Record<Source, Login>;
  /** The picked Docker Hub mirror: "" is direct. Left out until someone picks, so the node's own setting stays. */
  mirror?: string;
  mirrorUrl?: string;
  ociMirror?: string;
  /** The answer to "allow unencrypted HTTP". Left out until someone clicks, and again once an address changes. */
  allowInsecureHttp?: boolean;
  host: string;
  account: string;
  region: string;
  otherRegion: boolean;
}
export const emptyForm = (): RegistryForm => ({
  at: "hub", image: { hub: "", ghcr: "", ecr: "", oci: "" }, login: { hub: { pass: "" }, ghcr: { pass: "" }, ecr: { pass: "" }, oci: { pass: "" } }, host: "", account: "", region: "us-east-1", otherRegion: false,
});

export const MIRRORS: [string, string][] = [["", "Direct (docker.io)"], ["https://mirror.gcr.io", "Google Mirror (mirror.gcr.io)"], ["https://public.ecr.aws", "AWS Public ECR (public.ecr.aws)"], ["custom", "Custom mirror URL"]];
export const REGIONS = ["us-east-1", "us-east-2", "us-west-2", "eu-central-1", "eu-west-1", "eu-west-2", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "ap-south-1"];
const KIND: Record<Source, string> = { hub: "dockerhub", ghcr: "ghcr", ecr: "ecr", oci: "custom" };

const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/, HOST = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d{1,5})?$/, URL_ = /^https?:\/\/[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d{1,5})?(\/[\w./-]*)?$/i;
const IMAGE = /^[a-z0-9][a-z0-9._/-]*(:\w[\w.-]{0,127})?(@sha256:[0-9a-f]{64})?$/;
const bare = (u: string): string => u.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
const cleanUrl = (u: string): string => u.trim().replace(/\/+$/, "").replace(/^https?(?=:)/i, (s) => s.toLowerCase());
/** An http:// address on another machine. The node only uses one when its registry entry allows it, and knows itself by these three names only. */
export const isInsecure = (u: string): boolean => /^http:\/\//i.test(u.trim()) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/i.test(u.trim());
/** The registry named at the front of an image, when there is one. */
const namedHost = (image: string): string => { const i = image.indexOf("/"), first = i < 0 ? "" : image.slice(0, i); return /[.:]/.test(first) || first === "localhost" ? first : ""; };
export const regionOk = (r: string): boolean => REGION.test(r.trim());

/** Fills the ECR fields from a pasted image address, or returns null when it is not one. */
export function readEcr(v: string): { account: string; region: string; otherRegion: boolean; repo: string } | null {
  const m = /^(?:https?:\/\/)?(\d{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?(?:\/(.*))?$/.exec(v.trim());
  return m ? { account: m[1]!, region: m[2]!, otherRegion: !REGIONS.includes(m[2]!), repo: m[3] ?? "" } : null;
}

export interface Resolved { host: string; image: string; label: string; error: string; edit?: RegistryEdit; saved?: Registry; mirror: string; mirrorUrl: string; user: string; login: boolean;
  /** The plain HTTP addresses on other machines this would use, and whether someone agreed to that. */
  insecure: string[]; allowInsecure: boolean;
  /** `keep`: the saved password still counts. `again`: it was saved for other addresses, so it has to be typed once more. */
  keep: boolean; again: boolean }
export function resolve(f: RegistryForm, all: Registry[]): Resolved {
  const typed = f.image[f.at].trim().replace(/^https?:\/\//i, ""), named = namedHost(typed), region = f.region.trim(), scheme = /^https?(?=:\/\/)/i.exec(f.host.trim())?.[0].toLowerCase();
  const ownHost = bare(f.host.trim()).toLowerCase() || named.toLowerCase();
  const host = { hub: "docker.io", ghcr: "ghcr.io", ecr: `${f.account}.dkr.ecr.${region}.amazonaws.com${region.startsWith("cn-") ? ".cn" : ""}`, oci: ownHost }[f.at];
  const path = named && sameRegistry(named, host) ? typed.slice(named.length + 1) : typed, image = !path ? "" : f.at === "hub" ? path : f.at === "ecr" && !f.account ? "" : host ? `${host}/${path}` : path;
  const saved = all.find((r) => r.host && sameRegistry(r.host, host));
  const plain = f.at === "oci" && (scheme === "http" || (!scheme && !!saved?.mirrors.includes(`http://${ownHost}`))), self = plain && ownHost ? `http://${ownHost}` : "";

  // Mirrors: what was picked here, else what the node already uses. A registry without a certificate is reached through its own http address. Giving https:// instead drops that one.
  const kept = (saved?.mirrors ?? []).filter((m) => f.at !== "oci" || bare(m) !== host), known = MIRRORS.some(([u]) => u === kept[0]);
  const mirror = f.at !== "hub" ? "" : f.mirror ?? (kept[0] ? (known ? kept[0] : "custom") : ""), mirrorUrl = (f.at === "oci" ? f.ociMirror : f.mirrorUrl) ?? (f.at === "oci" || !known ? kept[0] ?? "" : "");
  const picked = f.at === "hub" ? (f.mirror === undefined && f.mirrorUrl === undefined ? undefined : mirror === "custom" ? cleanUrl(mirrorUrl) : mirror) : f.at === "oci" && f.ociMirror !== undefined ? cleanUrl(f.ociMirror) : undefined;
  const through = picked === undefined ? kept : picked ? [picked] : [], mirrors = self ? [...through, self] : picked === undefined ? (saved?.mirrors ?? []).filter((m) => m !== `http://${ownHost}`) : through;

  // The controller gives a saved password back only to the same addresses and the same kind of entry, so new addresses need it typed again.
  const moved = JSON.stringify(mirrors) !== JSON.stringify(saved?.mirrors ?? []), again = moved && !!saved?.password;
  const l = f.login[f.at], login = l.on ?? (again || (f.at === "ecr" && !saved?.username)), user = l.user ?? saved?.username ?? (f.at === "ecr" ? "AWS" : ""), keep = !l.pass && !!saved?.password && saved.username === user.trim() && !moved;
  const edit: RegistryEdit = { host, kind: saved ? saved.kind : KIND[f.at] };
  if (moved) edit.mirrors = mirrors;
  // Someone has to agree to plain HTTP. An earlier yes counts only for the addresses it was given for. Cleared along with the last address that needed it.
  const insecure = mirrors.filter(isInsecure), allowInsecure = insecure.length > 0 && (f.allowInsecureHttp ?? (!!saved?.allow_insecure_http && insecure.every((m) => saved.mirrors.includes(m))));
  const allow = allowInsecure !== !!saved?.allow_insecure_http && (allowInsecure || moved);
  if (allow) edit.allow_insecure_http = allowInsecure;
  if (login) { edit.username = user.trim(); if (!keep) edit.password = l.pass; }
  if (f.at === "ecr") edit.ecr_region = region;

  const as = login ? user.trim() : saved?.username, notes = [f.at === "ecr" && region, through.length > 0 && `via ${through.map(bare).join(", ")}`, (plain || insecure.length > 0) && "over plain HTTP", as && `signed in as ${as}`].filter(Boolean).join(", ");
  const name = { hub: "Docker Hub", ghcr: "GHCR", ecr: "AWS ECR", oci: host || "Custom registry" }[f.at], where = named.toLowerCase() === "ghcr.io" ? "GHCR" : readEcr(typed) ? "AWS ECR" : "Custom registry";
  const error = f.at === "ecr" && !/^\d{12}$/.test(f.account) ? "Give the 12-digit AWS account ID."
    : f.at === "ecr" && !regionOk(region) ? "Give an AWS region, such as eu-central-1."
    : f.at === "oci" && !host ? "Give the registry's address, such as registry.internal:5000."
    : f.at === "oci" && !HOST.test(host) ? "Write the registry's address as a name and an optional port, such as registry.internal:5000."
    : !typed ? "Give an image to run."
    : /\s/.test(typed) ? "An image name has no spaces in it."
    : named && !sameRegistry(named, host) ? (f.at === "oci" ? `That image is on ${named}, not ${host}.` : `That image is on ${named}. Pick ${sameRegistry(named, "docker.io") ? "Docker Hub" : where} as the registry.`)
    : f.at === "ghcr" && !path.includes("/") ? "Give the owner and the image, such as your-team/app:1.4.0."
    : !IMAGE.test(path) ? "Write the image in lowercase, with an optional tag, such as team/app:1.4.0."
    : (mirror === "custom" && !mirrorUrl.trim()) ? "Give the mirror's URL, or pick another mirror."
    : picked && !URL_.test(picked) ? "Start the mirror's URL with https:// or http://, such as https://mirror.example.com."
    : insecure.length && !allowInsecure ? "Confirm unencrypted HTTP below, or use https://."
    : again && !login ? "The registry's address or mirror changed. Turn the login on and enter its password again."
    : login && !user.trim() ? "Give a username to sign in with, or turn the login off."
    : login && !l.pass && again ? "The registry's address or mirror changed. Enter the password or token again."
    : login && !l.pass && !keep ? "Give a password or token to sign in with, or turn the login off." : "";
  return { host, image, label: notes ? `${name} (${notes})` : name, error, edit: moved || login || allow ? edit : undefined, saved, mirror, mirrorUrl, user, login, insecure, allowInsecure, keep, again };
}
