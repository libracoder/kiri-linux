import type { Machine } from "../api/types";

/* The systems a new VM can start from: the makers' own cloud images, one for each kind of processor. */

export type Arch = "amd64" | "arm64";
/** A node's processor in the words the image makers use. Nodes report the kernel's: x86_64 or aarch64. */
export const archOf = (m: Machine | undefined): Arch => (/^(aarch64|arm64)/i.test(m?.arch || m?.labels["kubernetes.io/arch"] || m?.labels.arch || "") ? "arm64" : "amd64");

export interface Guest { os: string; name: string; version: string; image: Record<Arch, string> }
export const GUESTS: [Guest, ...Guest[]] = [
  { os: "Ubuntu Server 24.04", name: "Ubuntu Server", version: "24.04 LTS", image: { amd64: "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img", arm64: "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-arm64.img" } },
  { os: "Debian 13", name: "Debian", version: "13", image: { amd64: "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2", arm64: "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-arm64.qcow2" } },
  { os: "Rocky Linux 10", name: "Rocky Linux", version: "10", image: { amd64: "https://dl.rockylinux.org/pub/rocky/10/images/x86_64/Rocky-10-GenericCloud-Base.latest.x86_64.qcow2", arm64: "https://dl.rockylinux.org/pub/rocky/10/images/aarch64/Rocky-10-GenericCloud-Base.latest.aarch64.qcow2" } },
  { os: "Alpine Linux 3.23", name: "Alpine Linux", version: "3.23", image: { amd64: "https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/cloud/generic_alpine-3.23.0-x86_64-bios-cloudinit-r0.qcow2", arm64: "https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/cloud/generic_alpine-3.23.0-aarch64-uefi-cloudinit-r0.qcow2" } },
];

/** One of the addresses above, for this processor. Any other address was typed by someone, so it comes back as it is. */
export function imageFor(url: string, arch: Arch): string {
  const u = url.trim();
  return GUESTS.find((g) => g.image.amd64 === u || g.image.arm64 === u)?.image[arch] ?? url;
}
/** arm64 machines have no BIOS. On amd64 only Alpine's image is made for it. `picked` is what someone chose, if they did. */
export const uefiFor = (os: string, arch: Arch, picked: boolean | null): boolean => arch === "arm64" || (picked ?? !os.startsWith("Alpine"));
