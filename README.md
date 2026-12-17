# Kiri Linux

**An immutable, API-driven Linux operating system written in Rust for containers, Kubernetes, and fleets. Zero SSH, zero systemd, zero configuration drift.**

[![Release](https://img.shields.io/github/v/release/libracoder/kiri-linux?include_prereleases&label=release)](https://github.com/libracoder/kiri-linux/releases/tag/v0.2.0-beta.5)
[![License](https://img.shields.io/badge/license-Apache--2.0-0D6EFD)](LICENSE)
[![UEFI Secure Boot](https://img.shields.io/badge/UEFI%20Secure%20Boot-x86__64%20%2B%20ARM64-0D6EFD)](https://github.com/libracoder/kiri-linux/releases/tag/v0.2.0-beta.5)
[![Website](https://img.shields.io/badge/site-os.runkiri.com-0D6EFD)](https://os.runkiri.com)

> **Status: Public Beta (`v0.2.0-beta.5`).** Ready for staging, homelab, bare-metal labs, CI runners, and evaluation. See the [Production Roadmap](#production-roadmap-v10) before running mission-critical production workloads.

---

## Why Kiri Linux

Most container OSes force a trade-off: either run a full mutable distro with SSH and package drift, or lock yourself into Kubernetes just to boot a server. Kiri Linux gives you one tiny immutable OS that runs **standalone containers** (Kiri CRI + Docker Engine API, zero kubelet) or **3-node HA Kubernetes** (`k3s` + embedded etcd over encrypted WireGuard `wg0`), managed entirely over mTLS `:7443` and a built-in Fleet control plane.

- **Rust PID 1 (`kiri-initd`):** RAM-backed immutable rootfs, atomic A/B boot slots (`KIRI_BOOT`), pure-Rust `rtnetlink` / DHCPv4 / WireGuard, declarative host firewall (`[network.firewall]` via atomic `nftables` with `iptables-restore` fallback), declarative extra disks (`[storage.disks]`), and a 90-second automatic rollback watchdog for OS upgrades, network, and firewall changes.
- **Supply-Chain & At-Rest Security:** Microsoft-trusted UEFI Secure Boot ISOs (`x86_64` + `aarch64`), offline Ed25519 release bundle signing & verification (`kirictl release keygen|sign|verify` + pinned keys in `[security]` or `kiri.release_pubkey=`), and LUKS2 / TPM 2.0 `KIRI_STATE` encryption (`kiri.encrypt_state=1`, pure-Rust `/dev/tpmrm0` SRK + SHA-256 PCR sealing).
- **Zero SSH by design:** No `sshd`, no shell logins, no mutable `/etc`. Emergency access uses audited, reason-logged `kirictl exec --reason "..."` over mTLS.
- **Pure-Text DCUI + Bare-Metal Installer:** Boot the UEFI Secure Boot ISO on bare metal or VirtualBox/QEMU, install via the pure-text ANSI TUI on `/dev/tty0` or the LAN Web Installer (`http://<ip>:8080`), and manage local networking (`F2`) or power (`F12`) right from the console with zero framebuffer corruption.
- **Production-Ready Fleet Control Plane (`kiri-fleetd`):** Crash-safe SQLite WAL state (`fleet-state.db`), automatic ACME / Let's Encrypt TLS (`--acme-domain`), built-in PXE / iPXE Network Boot (`--netboot`), CA-pinned zero-PKI enrollment, 6-character pairing-code approval, encrypted `wg0` full mesh, Team RBAC (`viewer`, `operator`, `admin`), automated etcd snapshot/restore + graceful control-plane drain, and canary A/B rollouts.

---

## Packages & Releases (`v0.2.0-beta.5`)

Every release publishes SHA-256 verified artifacts on [GitHub Releases](https://github.com/libracoder/kiri-linux/releases/tag/v0.2.0-beta.5) and multi-arch container node images on GHCR.

### Install Tools

| Channel | Command |
| --- | --- |
| **One-line installer (macOS & Linux)** | `curl -fsSL https://os.runkiri.com/install.sh \| sh` |
| **Homebrew (macOS & Linux)** | `brew install libracoder/kiri/kirictl` |
| **Fleet Controller (Linux systemd)** | `curl -fsSL https://os.runkiri.com/install.sh \| sh -s -- controller` |
| **GHCR Local Cluster Node Image** | `ghcr.io/libracoder/kiri-linux:v0.2.0-beta.5` (`linux/amd64`, `linux/arm64`) |
| **Verify Checksums** | `sha256sum -c SHA256SUMS` |

### Release Artifacts (`v0.2.0-beta.5`)

| Artifact | Purpose |
| --- | --- |
| `kiri-linux-v0.2.0-beta.5-x86_64.iso` | Bootable `x86_64` UEFI Secure Boot ISO (~32 MiB, pure-text TUI + `:8080` Web Installer + `F2`/`F12` DCUI) |
| `kiri-linux-v0.2.0-beta.5-aarch64.iso` | Bootable `aarch64` / ARM64 UEFI Secure Boot ISO (~55 MiB, Apple Silicon / VirtualBox / QEMU / ARM servers) |
| `kiri-linux-v0.2.0-beta.5-{x86_64,aarch64}-bundle.tar.gz` | Atomic A/B OS upgrade payload (`vmlinuz` + `initramfs.cpio.gz` + `os-version`) + `-manifest.json` |
| `kiri-linux-v0.2.0-beta.5-{x86_64,aarch64}-cloud.raw.gz` | Pre-partitioned GPT cloud disk image (`BIOS_BOOT` + FAT32 `KIRI_BOOT` A/B + ext4 `KIRI_STATE`) |
| `kirictl-v0.2.0-beta.5-{darwin,linux}-{amd64,arm64}.tar.gz` | Unified `kirictl` CLI for local clusters, direct mTLS node ops, Ed25519 release signing, etcd backups, and Fleet management |
| `kiri-fleetd-v0.2.0-beta.5-{darwin,linux}-{amd64,arm64}.tar.gz` | Self-hosted Fleet Controller (SQLite WAL or active-active Postgres HA + OIDC SSO + ACME TLS + PXE `--netboot` + embedded Fleet Console) |
| `kiri-initd-v0.2.0-beta.5-linux-{amd64,arm64}.tar.gz` | Standalone static musl Rust PID 1 node daemon (`nftables`, LUKS2/TPM2, `dm-verity`, `fs.inotify` tuned) |
| `SHA256SUMS` | SHA-256 verification manifest for all release files |

---

## Quick Start

### 1. Try a Local Cluster on macOS or Linux (~5 seconds cached)

```sh
brew install libracoder/kiri/kirictl

# Boots a 2-node local Kiri Linux cluster using Kiri Runtime, Docker, OrbStack, or Podman
kirictl cluster create dev --runtime kiri
kubectl get nodes
```

### 2. Boot on Bare Metal, VirtualBox, or QEMU (UEFI Secure Boot ON)

Boot `kiri-linux-v0.2.0-beta.5-x86_64.iso` (or `aarch64.iso` on Apple Silicon / ARM64) with UEFI Secure Boot enabled:
- Pick **Install Kiri Linux to Disk** (`kiri.install=1`) to install via the pure-text ANSI TUI or open `http://<node-ip>:8080` from any browser on your LAN.
- After reboot, use `F2` (Static IP / Network with 90s rollback watchdog) or `F12` (Reboot / Shutdown) on `/dev/tty0`.
- Pass `kiri.encrypt_state=1` to automatically format `KIRI_STATE` with LUKS2 and seal the key to TPM 2.0 (`/dev/tpmrm0`, PCR 7).

### 3. Network Boot Any PC on Your LAN (PXE / iPXE / UEFI HTTP)

```sh
# Start Kiri Fleet with built-in ProxyDHCP (UDP 67/4011) + TFTP (UDP 69) + HTTP iPXE (:8080)
kiri-fleetd --netboot --releases-dir ./releases
```

Plug in any PC or server on Ethernet and select Network Boot (`F12` / PXE / UEFI HTTP). It pulls `vmlinuz` + `initramfs` over HTTP and boots straight into the pure-text Installer UI or Diskless RAM Fleet Mode with zero USB sticks.

### 4. Deploy a 3-Node HA Cluster with SQLite WAL, ACME TLS, Signed Upgrades, & etcd Backups

```sh
# Start the Fleet Controller with automatic Let's Encrypt TLS and SQLite WAL persistence
kiri-fleetd --listen 0.0.0.0:8443 --public-url https://fleet.example.com:8443 \
  --acme-domain fleet.example.com --acme-email ops@example.com --releases-dir ./releases

# Mint a short-lived, SHA-256 hashed join token
kirictl token create --label prod-eu --ttl 900 --max-uses 3

# Approve booted machines using the pairing code shown on /dev/tty0
kirictl node ls
kirictl node approve <machine-id>

# Create a 3-node HA Kubernetes cluster on Kiri CRI + WireGuard wg0
kirictl cluster create prod --cp <cp1>,<cp2>,<cp3> --runtime kiri

# Sign an A/B release bundle offline with Ed25519 and roll out with canary safety
kirictl release keygen --out ./release-keys
kirictl release sign --key ./release-keys/kiri-release.key \
  --bundle ./releases/0.2.4/x86_64/bundle.tar.gz --image "Kiri Linux 0.2.4" --arch x86_64
kirictl upgrade "Kiri Linux 0.2.4" -c prod

# Snapshot or restore embedded etcd on demand
kirictl cluster backup prod --name pre-release
kirictl cluster backup prod --ls
kirictl cluster restore prod --snapshot pre-release
```

---

## Core Concepts (4 Terms, 1 CLI)

| Term | What It Is |
| --- | --- |
| **Kiri Linux** | Immutable Rust PID 1 OS (`kiri-initd`) with atomic A/B slots, pure-Rust `rtnetlink`/DHCPv4/WireGuard, `nftables` host firewall, LUKS2/TPM2 state encryption, extra disks, interactive installer, and 90s rollback watchdog. |
| **Kiri Machine** | Any bare-metal server, cloud VM, or local node booted from a single generic zero-PKI UEFI Secure Boot image. |
| **Kiri Config** | Typed, validated, diffable `kiri.node/v1` TOML declaring network, firewall, WireGuard mesh, `[security]`, `[storage.disks]`, container runtime (`kiri`, `containerd`, or custom CRI), and Kubernetes. |
| **Kiri Fleet** | Lightweight HTTPS control plane (`kiri-fleetd` + SQLite WAL + ACME TLS + PXE netboot + embedded Fleet Console UI) with CA-pinned zero-PKI join, pairing approval, `wg0` full mesh, Team RBAC, etcd backups, and canary A/B rollouts. |
| **`kirictl`** | One CLI for local clusters, direct per-machine mTLS operations, Ed25519 release signing, etcd backups, and fleet-wide management. |

---

## Verified Benchmark & Conformance Results

Verified live on Hetzner Cloud `x86_64` servers (`cx33` / `cx23`, zero QEMU) via [scripts/test-hetzner-e2e.py](scripts/test-hetzner-e2e.py), QEMU OVMF / VirtualBox UEFI Secure Boot verification (`x86_64` + `aarch64`), and 343 automated workspace tests:

| Verification | Measured Result |
| --- | --- |
| **Native Cloud Boot & Zero-PKI Enrollment** | `4/4` servers flashed to `/dev/sda` (GPT + dual BIOS/UEFI GRUB), booted over `/32` DHCP, CA-pinned enrollment in `16.4s` |
| **3-Node HA Kubernetes (`k3s` etcd) + WireGuard `wg0`** | `3/3 Ready` (`control-plane,etcd,master`) on `kiri://0.0.0`, encrypted `wg0` mesh, `coredns` + `metrics-server` Running, cross-node pod HTTP in `85.4s` |
| **Canary A/B OS Upgrade** | SHA-256 + Ed25519 verified bundle stream, atomic `slot-b` flash, GRUB switch, drain/uncordon, native reboot into `Slot B`, `3/3 Ready` (`max_unavailable=1`) in `146.1s` |
| **Official CNCF `critest v1.37.0` (Standalone Kiri CRI)** | **`108/108 Passed, 0 Failed`** (`142` total, `34` skipped) with zero `kubelet` + Docker Engine API `/_ping=OK, api=1.47` |
| **Kubernetes Conformance (`hydrophone v0.8.0`)** | `14/14 Passed, 0 Failed` focused `[Conformance]` specs on upgraded 3-node HA cluster |
| **10-Node / 800-Container Scale Test** | `10/10` joined in `3.6s`, `800/800` containers Running in `79.6s` (`0` failed, `508.9 MiB` avg worker RAM) |

See [docs/KIRI-LINUX-ARCHITECTURE-AND-BENCHMARKS.md](docs/KIRI-LINUX-ARCHITECTURE-AND-BENCHMARKS.md) and [DESIGN.md](DESIGN.md) for architecture internals and methodology.

---

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/kiri-node-config` | Versioned `kiri.node/v1` schema (`[network.firewall]`, `[security]`, `[storage.disks]`, workloads), validation, semantic diff engine, and secret redaction |
| `crates/kiri-node-proto` | Transport-agnostic mTLS/Unix control protocol, RBAC grid, offline Ed25519 release signing, and Fleet wire types |
| `crates/kiri-initd` | Rust PID 1 daemon: hardware/disk discovery, pure-text TUI + `:8080` Web Installer, `F2`/`F12` DCUI, `rtnetlink`/DHCPv4/WireGuard, `nftables` firewall, LUKS2/TPM2 state unlock, extra disks, A/B slot flashing, Kiri CRI & HA `k3s` / etcd supervisor |
| `crates/kiri-fleetd` | Fleet controller: SQLite WAL store, ACME / Let's Encrypt TLS, PXE/iPXE `--netboot`, CA-pinned enrollment, IPAM, WireGuard mesh sync, HA config compiler, signed release server, Team RBAC, etcd backup/restore dispatch, and embedded Fleet Console UI |
| `crates/kiri-node-ctl` | Unified `kirictl` CLI (and `kiri-node` alias) for local clusters, direct mTLS node ops, Ed25519 release signing, etcd ops, and Fleet management |

---

## Production Roadmap (`v1.0`)

- Unified Kernel Image (UKI) signing + full `dm-verity` block-image build target
- WireGuard NAT relay fallback for symmetric-NAT edge sites
- Full ~400-spec CNCF Kubernetes conformance (`hydrophone`)
- Signed hardware/GPU extensions (NVIDIA / AMD / Intel via CDI)

## License

Apache-2.0. See [LICENSE](LICENSE).
