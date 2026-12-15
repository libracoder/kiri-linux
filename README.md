# Kiri Linux

**An immutable, API-driven Linux operating system written in Rust for containers, Kubernetes, and fleets. Zero SSH, zero systemd, zero configuration drift.**

[![Release](https://img.shields.io/github/v/release/libracoder/kiri-linux?include_prereleases&label=release)](https://github.com/libracoder/kiri-linux/releases/tag/v0.2.0-beta.3)
[![License](https://img.shields.io/badge/license-Apache--2.0-0D6EFD)](LICENSE)
[![Bundle Size](https://img.shields.io/badge/A%2FB%20bundle-89.4%20MiB-0D6EFD)](https://github.com/libracoder/kiri-linux/releases/tag/v0.2.0-beta.3)
[![Website](https://img.shields.io/badge/site-os.runkiri.com-0D6EFD)](https://os.runkiri.com)

> **Status: Public Beta (`v0.2.0-beta.3`).** Ready for staging, homelab, bare-metal labs, CI runners, and evaluation. See the [Production Roadmap](#production-roadmap-v10) before running mission-critical production workloads.

---

## Why Kiri Linux

Most container OSes force a trade-off: either run a full mutable distro with SSH and package drift, or lock yourself into Kubernetes just to boot a server. Kiri Linux gives you one `89.4 MiB` immutable OS that runs **standalone containers** (Kiri CRI + Docker Engine API, zero kubelet) or **3-node HA Kubernetes** (`k3s` + embedded etcd over encrypted WireGuard `wg0`), managed entirely over mTLS `:7443` and a built-in Fleet control plane.

- **Rust PID 1 (`kiri-initd`):** RAM-backed immutable rootfs, atomic A/B boot slots (`KIRI_BOOT`), pure-Rust `rtnetlink` / DHCPv4 / WireGuard, and a 90-second automatic rollback watchdog for OS upgrades and network changes.
- **Zero SSH by design:** No `sshd`, no shell logins, no mutable `/etc`. Emergency access uses audited, reason-logged `kirictl exec --reason "..."` over mTLS.
- **Built-in Fleet Control Plane (`kiri-fleetd`):** CA-fingerprint-pinned zero-PKI enrollment, 6-character pairing-code approval on `/dev/tty0`, encrypted `wg0` full mesh, Team RBAC (`viewer`, `operator`, `admin`), non-mutating config diffs, canary A/B rollouts, and an embedded web console.
- **Interactive Bare-Metal Boot Installer:** Boot the hybrid BIOS/UEFI ISO on bare metal or a VM, select **Install Kiri Linux to Disk (Interactive UI)** in GRUB (`kiri.install=1`), and partition + install right from `/dev/tty0` with zero X11 bloat.

---

## Packages & Releases (`v0.2.0-beta.3`)

Every release publishes SHA-256 verified artifacts on [GitHub Releases](https://github.com/libracoder/kiri-linux/releases/tag/v0.2.0-beta.3) and multi-arch container node images on GHCR.

### Install Tools

| Channel | Command |
| --- | --- |
| **One-line installer (macOS & Linux)** | `curl -fsSL https://os.runkiri.com/install.sh \| sh` |
| **Homebrew (macOS & Linux)** | `brew install libracoder/kiri/kirictl` |
| **Fleet Controller (Linux systemd)** | `curl -fsSL https://os.runkiri.com/install.sh \| sh -s -- controller` |
| **GHCR Local Cluster Node Image** | `ghcr.io/libracoder/kiri-linux:v0.2.0-beta.3` (`linux/amd64`, `linux/arm64`) |
| **Verify Checksums** | `sha256sum -c SHA256SUMS` |

### Release Artifacts (`v0.2.0-beta.3`)

| Artifact | Size | Purpose |
| --- | --- | --- |
| `kiri-linux-v0.2.0-beta.3-x86_64-bundle.tar.gz` | `89.4 MiB` | Complete atomic A/B OS upgrade bundle (`vmlinuz` + `initramfs` + `kiri-initd`) |
| `kiri-linux-v0.2.0-beta.3-x86_64.iso` | `104.5 MiB` | Bootable hybrid BIOS/UEFI bare-metal & VM ISO (includes Interactive Boot Installer) |
| `kiri-linux-v0.2.0-beta.3-x86_64-cloud.raw.gz` | `242.2 MiB` | Pre-partitioned GPT cloud raw image for Hetzner, KVM, and Rescue Mode flashing |
| `kirictl-v0.2.0-beta.3-{darwin,linux}-{amd64,arm64}.tar.gz` | `1.3 - 1.5 MiB` | Unified `kirictl` CLI for local clusters, direct mTLS node ops, and Fleet management |
| `kiri-fleetd-v0.2.0-beta.3-{darwin,linux}-{amd64,arm64}.tar.gz` | `1.1 - 1.4 MiB` | Self-hosted Fleet Controller binary + embedded Fleet Console web UI |
| `kiri-initd-v0.2.0-beta.3-linux-{amd64,arm64}.tar.gz` | `2.0 - 2.1 MiB` | Standalone static Rust PID 1 node daemon |
| `SHA256SUMS` | `1.5 KiB` | SHA-256 verification manifest for all release files |

---

## Quick Start

### 1. Try a Local Cluster on macOS or Linux (~5 seconds cached)

```sh
brew install libracoder/kiri/kirictl

# Boots a 2-node local Kiri Linux cluster using Kiri Runtime, Docker, OrbStack, or Podman
kirictl cluster create dev --runtime kiri
kubectl get nodes
```

### 2. Flash a Cloud or Bare-Metal Server (Rescue Mode / Live Linux)

```sh
# Flash /dev/sda with Kiri Linux GPT A/B layout and enroll automatically into Kiri Fleet
curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- disk /dev/sda \
  --fleet https://<controller-ip>:8443 \
  --ca-fp <64-hex-ca-sha256> \
  --join <kjt_token>
```

Or boot `kiri-linux-v0.2.0-beta.3-x86_64.iso` on any machine and pick **Install Kiri Linux to Disk (Interactive UI)** in GRUB (`kiri.install=1`).

### 3. Network Boot Any PC on Your LAN (PXE / iPXE / UEFI HTTP)

```sh
# Start Kiri Fleet with built-in ProxyDHCP (UDP 67/4011) + TFTP (UDP 69) + HTTP iPXE (:8080)
kiri-fleetd --netboot --releases-dir ./releases
```

Plug in any PC or server on Ethernet and select Network Boot (`F12` / PXE / UEFI HTTP). It pulls `vmlinuz` + `initramfs` (`89.4 MiB`) over HTTP and boots straight into either the **Graphical Framebuffer Installer UI** (`/dev/fb0` + mouse/keyboard + LAN `http://<ip>:8080` Web UI) or **Diskless RAM Fleet Mode** with zero USB sticks.

### 4. Deploy a 3-Node HA Cluster with Kiri Fleet

```sh
# Start the Fleet Controller (prints CA fingerprint, admin token, and web console URL)
kiri-fleetd --listen 0.0.0.0:8443 --public-url https://<controller-ip>:8443 --releases-dir ./releases

# Mint a short-lived, SHA-256 hashed join token
kirictl fleet token create --label prod-eu --ttl 900 --max-uses 3

# Approve booted machines using the pairing code shown on /dev/tty0
kirictl fleet machines
kirictl fleet approve <machine-id>

# Create a 3-node HA Kubernetes cluster on Kiri CRI + WireGuard wg0
kirictl fleet cluster create prod --control-plane <cp1>,<cp2>,<cp3> --runtime kiri

# Roll out a canary A/B OS upgrade (max_unavailable = 1, automatic drain & GRUB fallback)
kirictl fleet cluster upgrade prod "Kiri Linux v0.2.0-beta.3"
```

---

## Core Concepts (4 Terms, 1 CLI)

| Term | What It Is |
| --- | --- |
| **Kiri Linux** | Immutable Rust PID 1 OS (`kiri-initd`) with atomic A/B slots, pure-Rust `rtnetlink`/DHCPv4/WireGuard, interactive `/dev/tty0` boot installer, and 90s rollback watchdog. |
| **Kiri Machine** | Any bare-metal server, cloud VM, or local node booted from a single generic zero-PKI image. |
| **Kiri Config** | Typed, validated, diffable `kiri.node/v1` TOML declaring network, WireGuard mesh, container runtime (`kiri`, `containerd`, or custom CRI), and Kubernetes. |
| **Kiri Fleet** | Lightweight HTTPS control plane (`kiri-fleetd` + embedded Fleet Console UI) with CA-pinned zero-PKI join, pairing approval, `wg0` full mesh, Team RBAC, and canary A/B rollouts. |
| **`kirictl`** | One CLI for local clusters, direct per-machine mTLS operations, and fleet-wide management. |

---

## Verified Benchmark & Conformance Results

Verified live on Hetzner Cloud `x86_64` servers (`cx33` / `cx23`, zero QEMU) during the `v0.2.0-beta.1` verification suite via [scripts/test-hetzner-e2e.py](scripts/test-hetzner-e2e.py) plus full workspace unit/integration tests:

| Verification | Measured Result |
| --- | --- |
| **Native Cloud Boot & Zero-PKI Enrollment** | `4/4` servers flashed to `/dev/sda` (GPT + dual BIOS/UEFI GRUB), booted over `/32` DHCP, CA-pinned enrollment in `16.4s` |
| **3-Node HA Kubernetes (`k3s` etcd) + WireGuard `wg0`** | `3/3 Ready` (`control-plane,etcd,master`) on `kiri://0.0.0`, encrypted `wg0` mesh, `coredns` + `metrics-server` Running, cross-node pod HTTP in `85.4s` |
| **Canary A/B OS Upgrade** | SHA-256 bundle stream, atomic `slot-b` flash, GRUB switch, drain/uncordon, native reboot into `Slot B`, `3/3 Ready` (`max_unavailable=1`) in `146.1s` |
| **Official CNCF `critest v1.37.0` (Standalone Kiri CRI)** | **`108/108 Passed, 0 Failed`** (`142` total, `34` skipped) with zero `kubelet` + Docker Engine API `/_ping=OK, api=1.47` |
| **Kubernetes Conformance (`hydrophone v0.8.0`)** | `14/14 Passed, 0 Failed` focused `[Conformance]` specs on upgraded 3-node HA cluster |
| **10-Node / 800-Container Scale Test** | `10/10` joined in `3.6s`, `800/800` containers Running in `79.6s` (`0` failed, `508.9 MiB` avg worker RAM) |

See [docs/KIRI-LINUX-ARCHITECTURE-AND-BENCHMARKS.md](docs/KIRI-LINUX-ARCHITECTURE-AND-BENCHMARKS.md) and [DESIGN.md](DESIGN.md) for architecture internals and methodology.

---

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/kiri-node-config` | Versioned `kiri.node/v1` schema, validation, semantic diff engine, and secret redaction |
| `crates/kiri-node-proto` | Transport-agnostic mTLS/Unix control protocol, RBAC grid, and Fleet wire types |
| `crates/kiri-initd` | Rust PID 1 daemon: hardware/disk discovery, interactive `/dev/tty0` boot installer, `rtnetlink`/DHCPv4/WireGuard, A/B slot flashing, Kiri CRI & HA `k3s` supervisor |
| `crates/kiri-fleetd` | Fleet controller: CA-pinned enrollment, IPAM, WireGuard mesh sync, HA config compiler, release server, Team RBAC, `FleetExtension` hooks, and embedded Fleet Console UI |
| `crates/kiri-node-ctl` | Unified `kirictl` CLI (and `kiri-node` alias) for local clusters, direct mTLS node ops, and Fleet management |

---

## Production Roadmap (`v1.0`)

- Offline Ed25519 release bundle signing, LUKS2/TPM 2.0 `KIRI_STATE` sealing, and UEFI Secure Boot UKI / `dm-verity`
- `kiri-fleetd` SQLite/Postgres persistence, ACME TLS, and WireGuard NAT relay fallback
- Full ~400-spec CNCF Kubernetes conformance (`hydrophone`) + automated etcd snapshot/restore and graceful member removal
- Declarative host firewall (`[network.firewall]`), `[storage.disks]`, and signed hardware/GPU extensions (NVIDIA / AMD / Intel via CDI)

## License

Apache-2.0. See [LICENSE](LICENSE).
