<div align="center">

<p align="center">
  <img src="assets/kiri-linux-logo.svg" alt="Kiri Linux" width="84">
</p>

<h1>Kiri Linux: immutable Linux for containers, Hive, Kubernetes, and KVM VMs</h1>

<p>Most servers run a full general-purpose distro with SSH, a package manager, and systemd to patch and babysit. Kiri Linux is a tiny, immutable OS written in Rust with a free self-hosted Fleet Console. Run plain containers, Compose-native Kiri Hive, HA Kubernetes, and KVM VMs side by side over an encrypted mTLS API, with atomic A/B upgrades and a 90-second automatic rollback watchdog.</p>

<p align="center">
  <a href="https://github.com/libracoder/kiri-linux/releases/tag/v0.4.0-alpha.3"><img src="https://img.shields.io/github/v/release/libracoder/kiri-linux?include_prereleases&style=for-the-badge&label=release&color=0D6EFD" alt="Release v0.4.0-alpha.3"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0D6EFD?style=for-the-badge" alt="Apache-2.0 License"></a>
  <a href="https://github.com/libracoder/kiri-linux/releases/tag/v0.4.0-alpha.3"><img src="https://img.shields.io/badge/UEFI%20Secure%20Boot-x86__64%20%2B%20ARM64-0D6EFD?style=for-the-badge" alt="UEFI Secure Boot"></a>
  <a href="https://os.runkiri.com"><img src="https://img.shields.io/badge/site-os.runkiri.com-0D6EFD?style=for-the-badge" alt="os.runkiri.com"></a>
</p>

<p align="center">
  <strong>
    <a href="#quick-start">Quickstart</a> ·
    <a href="https://docs.runkiri.com/kiri-linux/deploy/">Deploy (Hetzner / AWS / GCP / Proxmox)</a> ·
    <a href="https://docs.runkiri.com/kiri-linux/">Docs</a> ·
    <a href="https://github.com/libracoder/kiri-linux/releases/tag/v0.4.0-alpha.3">Releases</a> ·
    <a href="#verified-benchmarks">Benchmarks</a> ·
    <a href="#security">Security</a>
  </strong>
</p>

</div>

> **Status: Public Alpha (`v0.4.0-alpha.3`).** Ready for labs, homelabs, staging, CI runners, and early evaluation. See the [Roadmap to v1.0](#roadmap-to-v10) before running mission-critical production workloads.

---

## What is Kiri Linux?

Most server operating systems force a trade-off: run a mutable Linux distro with SSH and configuration drift (like traditional hypervisor hosts), or commit to Kubernetes-only nodes with a paywalled management UI. Kiri Linux gives you one small immutable OS and one free self-hosted Fleet Console that runs **standalone containers** (Kiri CRI + Docker Engine API, no kubelet required), **3-node HA Kubernetes** (`k3s` + embedded etcd over an encrypted WireGuard `wg0` mesh), and **multi-node fleet KVM VMs** (QEMU/KVM with pure-Rust cloud-init `seed.iso`, snapshots, disk resize, templates/clone, live QEMU backups with SHA-256 verification, and single-use console tickets).

- **No SSH, no package manager, no systemd:** PID 1 is `kiri-initd`, a static Rust binary. The root filesystem runs in memory from a single verified image, so a reboot always brings back a clean system.
- **Managed over encrypted mTLS:** Every host serves a mutual-TLS API on `:7443` with role-based client certificates (`viewer`, `operator`, `break-glass`, `admin`). Emergency debugging uses audited, reason-logged `kirictl exec --reason "..."` sessions.
- **Atomic A/B upgrades with automatic rollback:** New versions flash to the inactive slot (`KIRI_BOOT`) and verify SHA-256 and optional Ed25519 signatures before reboot. A 90-second watchdog rolls back bad OS upgrades, network changes, or firewall rules automatically.
- **Pure-text console & bare-metal installer:** Boot the UEFI Secure Boot ISO on bare metal, VirtualBox, or QEMU, install from the `/dev/tty0` ANSI TUI or the LAN Web Installer (`http://<ip>:8080`), and adjust networking (`F2`) or power (`F12`) directly from the console.
- **Kiri Hive (Compose-native multi-node orchestrator):** Deploy standard `compose.yaml` / Docker Swarm stacks across your fleet with deterministic placement, rolling updates, automatic rollback, encrypted write-only secrets mounted strictly in tmpfs (`0400`), static CDI GPU discovery, and an optional built-in L7 HTTP edge proxy (`kiri-edge`, `kiri.edge=1`). Manage hives from `kirictl hive` or the Fleet Console **Hive** view (`#hive`).
- **Built-in Fleet Console & Controller (`kiri-fleetd`):** Start with one server, or connect a fleet to a self-hosted controller backed by crash-safe SQLite WAL or active-active PostgreSQL HA, with an embedded React + TypeScript + Vite Fleet Console (`--web-dir` override, `?demo=1` offline preview), OIDC/JWKS SSO, automatic ACME / Let's Encrypt TLS, PXE / iPXE `--netboot`, 6-character pairing codes, encrypted `wg0` full mesh, Team RBAC, declarative config diff/push, zero-SSH live node logs, live Cockpit hardware telemetry (NICs, NVMe/SMART, thermals, watts, RTT, 30-day health & disk history), etcd snapshots, canary A/B rollouts, and **Kiri Observe & Runtime Security** (pure-Rust eBPF `cgroup_skb` flow telemetry, Falco-class runtime threat detection and optional enforcement, and Linux GPU metrics).

---

## Install & Releases (`v0.4.0-alpha.3`)

Every release publishes SHA-256 verified artifacts on [GitHub Releases](https://github.com/libracoder/kiri-linux/releases/tag/v0.4.0-alpha.3) and multi-arch local cluster node images on GHCR.

### Install Tools

| Channel | Command |
| --- | --- |
| **One-line installer (macOS & Linux)** | `curl -fsSL https://os.runkiri.com/install.sh \| sh` |
| **Homebrew (macOS & Linux)** | `brew install libracoder/kiri/kirictl` |
| **Fleet Controller (Linux systemd)** | `curl -fsSL https://os.runkiri.com/install.sh \| sh -s -- controller` |
| **GHCR Local Cluster Node Image** | `ghcr.io/libracoder/kiri-linux:v0.4.0-alpha.3` (`linux/amd64`, `linux/arm64`) |
| **Verify Checksums** | `sha256sum -c SHA256SUMS` |

### Release Artifacts (`v0.4.0-alpha.3`)

| Artifact | Purpose |
| --- | --- |
| `kiri-linux-v0.4.0-alpha.3-x86_64.iso` | Bootable `x86_64` hybrid Legacy BIOS (SeaBIOS) + UEFI Secure Boot ISO (~32 MiB, pure-text TUI + `:8080` Web Installer + `F2`/`F12` DCUI) |
| `kiri-linux-v0.4.0-alpha.3-aarch64.iso` | Bootable `aarch64` / ARM64 UEFI Secure Boot ISO (~55 MiB, Apple Silicon / VirtualBox / QEMU / ARM servers) |
| `kiri-linux-v0.4.0-alpha.3-{x86_64,aarch64}-bundle.tar.gz` | Atomic A/B OS upgrade payload (`vmlinuz` + `initramfs.cpio.gz` + `os-version`) + `-manifest.json` |
| `kiri-linux-v0.4.0-alpha.3-{x86_64,aarch64}-cloud.raw.gz` | Pre-partitioned GPT cloud disk image (`BIOS_BOOT` + FAT32 `KIRI_BOOT` A/B + ext4 `KIRI_STATE`; hybrid Legacy BIOS/SeaBIOS + UEFI on `x86_64`, UEFI on `aarch64`) |
| `kirictl-v0.4.0-alpha.3-{darwin,linux}-{amd64,arm64}.tar.gz` | Unified `kirictl` CLI for local clusters, direct mTLS node ops, Ed25519 release signing, etcd backups, Observe, and Fleet management |
| `kiri-fleetd-v0.4.0-alpha.3-{darwin,linux}-{amd64,arm64}.tar.gz` | Self-hosted Fleet Controller (SQLite WAL or active-active PostgreSQL HA, OIDC/JWKS SSO, ACME TLS, PXE `--netboot`, Observe & Security, embedded Fleet Console) |
| `kiri-initd-v0.4.0-alpha.3-linux-{amd64,arm64}.tar.gz` | Standalone static musl Rust PID 1 daemon (`rtnetlink`/DHCPv4/WireGuard, `nftables`, eBPF `cgroup_skb` flow telemetry, runtime security, LUKS2/TPM2, `dm-verity`) |
| `SHA256SUMS` | SHA-256 verification manifest for all release files |

### Component Versions & Upstream Channels

Every GitHub Release changelog includes a **Component Versions** table (and embeds the exact per-architecture package versions in each `kiri-linux-*-manifest.json` release asset):

| Component | Upstream Channel / Default |
| --- | --- |
| **Linux Kernel (`x86_64` / `aarch64`)** | Debian 12 (Bookworm) Secure Boot signed `linux-image-{amd64,arm64}` (exact `6.1.x` version listed in each release changelog and `*-manifest.json`) |
| **UEFI Secure Boot (`shim` / `GRUB`)** | Debian 12 (Bookworm) `shim-signed` and `grub-efi-{amd64,arm64}-signed` |
| **Initramfs Userspace & VM Runtime** | Alpine Linux 3.21 (`busybox-static`, `musl`, `qemu-system-{x86_64,aarch64}`, `ovmf` / `aavmf`) |
| **Kubernetes (`k3s` default)** | `v1.31.4+k3s1` (configurable per cluster / node) |
| **CNI Plugins (default)** | `v1.5.1` (`containernetworking/plugins`) |
| **Kiri Container Runtime (`kiri`)** | `v0.3.3` (`libracoder/kiri`) |

---

## Quick Start

### 1. Try a 4-node Fleet + Console in Docker (macOS, Windows, or Linux)

```sh
# Spins up kiri-fleetd (with the embedded React Fleet Console) + 4 real kiri-initd test nodes
docker compose -f docker/docker-compose.fleet-test.yml up --build

# Open the Fleet Console (Docker test nodes automatically show a "Docker" badge)
open "http://127.0.0.1:4396/?token=kiri-fleet-dev-2026"
```

### 2. Try a local Kubernetes cluster on macOS or Linux (~5 seconds cached)

```sh
brew install libracoder/kiri/kirictl

# Boots a 2-node local Kiri Linux cluster using Kiri Runtime, Docker, OrbStack, or Podman
kirictl cluster create dev --runtime kiri
kubectl get nodes
```

### 2. Boot on bare metal, VirtualBox, or QEMU (UEFI Secure Boot on)

Boot `kiri-linux-v0.4.0-alpha.3-x86_64.iso` (or `aarch64.iso` on Apple Silicon / ARM64) with UEFI Secure Boot enabled:

- Choose **Install Kiri Linux to Disk** (`kiri.install=1`) to install from the pure-text ANSI TUI, or open `http://<node-ip>:8080` from any browser on your LAN.
- After reboot, press `F2` (Static IP / Network with 90s rollback watchdog) or `F12` (Reboot / Shutdown) on `/dev/tty0`.
- Add `kiri.encrypt_state=1` to format `KIRI_STATE` with LUKS2 and seal the key in TPM 2.0 (`/dev/tpmrm0`, PCR 7).

### 3. Network boot any server on your LAN (PXE / iPXE / UEFI HTTP)

```sh
# Start Kiri Fleet with built-in ProxyDHCP (UDP 67/4011) + TFTP (UDP 69) + HTTP iPXE (:8080)
kiri-fleetd --netboot --releases-dir ./releases
```

Plug any PC or server into Ethernet and pick Network Boot (`F12` / PXE / UEFI HTTP). It fetches `vmlinuz` and `initramfs` over HTTP and boots straight into the Installer UI or diskless RAM Fleet mode without USB sticks.

### 4. Deploy a 3-node HA cluster

```sh
# Start the Fleet Controller with automatic Let's Encrypt TLS and SQLite WAL
# (pass --database-url postgres://... for active-active PostgreSQL HA and --oidc-issuer for OIDC/JWKS SSO)
kiri-fleetd --listen 0.0.0.0:8443 --public-url https://fleet.example.com:8443 \
  --acme-domain fleet.example.com --acme-email ops@example.com --releases-dir ./releases

# Mint a short-lived, SHA-256 hashed join token
kirictl token create --label prod-eu --ttl 900 --max-uses 3

# Approve booted machines using the 6-character pairing code shown on /dev/tty0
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

### 5. Deploy to Hetzner, AWS, GCP, DigitalOcean, Azure, or Proxmox

`kiri-initd` reads standard cloud user-data automatically on boot (AWS EC2 IMDSv2, Hetzner Cloud, GCP Metadata, DigitalOcean, Azure IMDS Base64, and Proxmox/KVM NoCloud `cidata`). Generate exact shell scripts, Terraform/OpenTofu HCL, or user-data with `kirictl deploy`:

```sh
# List supported cloud & bare-metal targets
kirictl deploy providers

# Generate a 3-node Hetzner, AWS, GCP, DigitalOcean, Azure, or Proxmox plan
kirictl deploy hetzner --name prod --nodes 3 --format shell
kirictl deploy aws --name prod --nodes 3 --format terraform --out main.tf
kirictl deploy userdata --fleet https://fleet.example.com:8443 --ca-fp <sha256> --join kjt_...
```

See the full provider guides: [Hetzner](https://docs.runkiri.com/kiri-linux/deploy/hetzner/), [AWS](https://docs.runkiri.com/kiri-linux/deploy/aws/), [GCP](https://docs.runkiri.com/kiri-linux/deploy/gcp/), [DigitalOcean](https://docs.runkiri.com/kiri-linux/deploy/digitalocean/), [Azure](https://docs.runkiri.com/kiri-linux/deploy/azure/), [Proxmox](https://docs.runkiri.com/kiri-linux/deploy/proxmox/), and [Bare Metal](https://docs.runkiri.com/kiri-linux/deploy/bare-metal/).

---

## Core Concepts

| Term | What it is |
| --- | --- |
| **Kiri Linux** | Immutable Rust PID 1 OS (`kiri-initd`) with atomic A/B slots, pure-Rust `rtnetlink`/DHCPv4/WireGuard, `nftables` host firewall, LUKS2/TPM2 state encryption, extra disks, interactive installer, and a 90s rollback watchdog. |
| **Kiri Machine** | Any bare-metal server, cloud VM, or local node booted from a single generic zero-PKI UEFI Secure Boot image. |
| **Kiri Config** | Typed, validated, diffable `kiri.node/v1` TOML declaring network, firewall, WireGuard mesh, `[security]`, `[storage.disks]`, container runtime (`kiri`, `containerd`, or custom CRI), and Kubernetes. |
| **Kiri Fleet** | Self-hosted HTTPS control plane (`kiri-fleetd`) with SQLite WAL or PostgreSQL HA, OIDC/JWKS SSO, ACME TLS, PXE `--netboot`, CA-pinned zero-PKI enrollment, `wg0` full mesh, Team RBAC, etcd backups, and an embedded web console. |
| **`kirictl`** | One CLI for local clusters, direct per-machine mTLS operations, Ed25519 release signing, etcd backups, and fleet management. |

---

## Security

Kiri Linux removes the parts of a traditional Linux server that create drift and attack surface:

- **Zero SSH and no shell login:** There is no `sshd`, no `/bin/login`, and no package manager on the host. Every change goes through the mTLS API on `:7443` with certificate-bound RBAC (`viewer`, `operator`, `break-glass`, `admin`).
- **Verified boot and signed upgrades:** Both `x86_64` and `aarch64` ISOs boot with Microsoft-trusted UEFI Secure Boot enabled. A/B upgrade bundles verify SHA-256 and optional offline Ed25519 signatures (`kirictl release sign`, pinned via `[security]` or `kiri.release_pubkey=`).
- **Optional at-rest encryption:** Enable `kiri.encrypt_state=1` to encrypt `KIRI_STATE` with LUKS2 and seal the key to the server's TPM 2.0 (`/dev/tpmrm0`, PCR 7).
- **Declarative host firewall:** Define `[network.firewall]` rules in `node.toml` (applied atomically via `nftables` with `iptables-restore` fallback), protected by the same 90-second rollback watchdog as OS upgrades.

---

## Verified Benchmarks

Measured live on Hetzner Cloud `x86_64` servers (`cx33` / `cx23`, no QEMU) via [scripts/test-hetzner-e2e.py](scripts/test-hetzner-e2e.py), QEMU OVMF / VirtualBox UEFI Secure Boot runs (`x86_64` + `aarch64`), and automated workspace tests:

| Verification | Measured Result |
| --- | --- |
| **Native Cloud Boot & Zero-PKI Enrollment** | `4/4` servers flashed to `/dev/sda` (GPT + dual BIOS/UEFI GRUB), booted over `/32` DHCP, CA-pinned enrollment in `16.4s` |
| **3-Node HA Kubernetes (`k3s` etcd) + WireGuard `wg0`** | `3/3 Ready` (`control-plane,etcd,master`) on `kiri://0.0.0`, encrypted `wg0` mesh, `coredns` + `metrics-server` Running, cross-node pod HTTP in `85.4s` |
| **Canary A/B OS Upgrade** | SHA-256 + Ed25519 verified bundle stream, atomic `slot-b` flash, GRUB switch, drain/uncordon, native reboot into `Slot B`, `3/3 Ready` (`max_unavailable=1`) in `146.1s` |
| **Official CNCF `critest v1.37.0` (Standalone Kiri CRI)** | **`108/108 Passed, 0 Failed`** (`142` total, `34` skipped) with zero `kubelet` + Docker Engine API `/_ping=OK, api=1.47` |
| **Kubernetes Conformance (`hydrophone v0.8.0`)** | `14/14 Passed, 0 Failed` focused `[Conformance]` specs on an upgraded 3-node HA cluster |
| **10-Node / 800-Container Scale Test** | `10/10` joined in `3.6s`, `800/800` containers Running in `79.6s` (`0` failed, `508.9 MiB` avg worker RAM) |

See [docs/KIRI-LINUX-ARCHITECTURE-AND-BENCHMARKS.md](docs/KIRI-LINUX-ARCHITECTURE-AND-BENCHMARKS.md) and [DESIGN.md](DESIGN.md) for architecture internals and test methodology.

---

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/kiri-node-config` | Versioned `kiri.node/v1` schema (`[network.firewall]`, `[security]`, `[storage.disks]`, workloads), validation, semantic diff engine, and secret redaction |
| `crates/kiri-node-proto` | Transport-agnostic mTLS/Unix control protocol, RBAC matrix, offline Ed25519 release signing, and Fleet wire types |
| `crates/kiri-initd` | Rust PID 1 daemon: hardware/disk/NIC/thermal/RTT discovery, pure-text TUI + `:8080` Web Installer, `F2`/`F12` DCUI, `rtnetlink`/DHCPv4/WireGuard, `nftables` firewall, LUKS2/TPM2 state unlock, extra disks, A/B slot flashing, drop-in service supervisor, Kiri CRI & HA `k3s` / etcd supervision, QEMU/KVM VM runner (`vm.rs`, cloud-init `seed.iso`, snapshots, resize, clone, live backups), and zero-SSH log shipping |
| `crates/kiri-fleetd` | Fleet controller: SQLite WAL or active-active PostgreSQL HA store, OIDC/JWKS SSO, ACME / Let's Encrypt TLS, PXE/iPXE `--netboot`, CA-pinned enrollment, IPAM, WireGuard mesh sync, HA config compiler, signed release server, Team RBAC, etcd backup/restore dispatch, durable `pending_commands` queue, 30-day health/disk rollups, and embedded React + TypeScript + Vite Fleet Console (`crates/kiri-fleetd/web/`) |
| `crates/kiri-node-ctl` | Unified `kirictl` CLI (and `kiri-node` alias) for local clusters, direct mTLS node ops, Ed25519 release signing, etcd ops, and Fleet management |

---

## Documentation

- [os.runkiri.com](https://os.runkiri.com): product overview, installer guides, and security summary
- [docs.runkiri.com/kiri-linux](https://docs.runkiri.com/kiri-linux/): step-by-step guides and CLI reference
- [DESIGN.md](DESIGN.md): system design and protocol specification
- [docs/KIRI-LINUX-ARCHITECTURE-AND-BENCHMARKS.md](docs/KIRI-LINUX-ARCHITECTURE-AND-BENCHMARKS.md): architecture deep dive and benchmark methodology
- [docs/HOW-WE-BUILT-KIRI-LINUX.md](docs/HOW-WE-BUILT-KIRI-LINUX.md): engineering story behind the OS

---

## Kiri Linux vs. Kiri Metal

- **Kiri Linux (this repo, Apache-2.0)**: Immutable A/B OS + free self-hosted Fleet Console running plain containers, Kubernetes, and multi-node fleet KVM VMs (local disks, host bridges, cloud-init, snapshots, resize, clone, live backups, console tickets) with built-in eBPF/GPU observability and 90-second anti-lockout rollback.
- **Kiri Metal (Enterprise Private Cloud)**: Drops onto existing Kiri Linux nodes with zero migration to add clustered HA/DRS with Redfish BMC fencing, zero-downtime live VM migration, vSAN + KiriFS distributed storage, VXLAN VPC overlays & distributed nftables security groups, CBT backups, and Kiri AI GPU pools / sandboxes.

---

## Roadmap to v1.0

- Unified Kernel Image (UKI) signing and a full `dm-verity` block-image build target (automated weekly LTS kernel builds in `.github/workflows/weekly-lts-kernel.yml`)
- WireGuard NAT relay fallback for symmetric-NAT edge sites
- Published full CNCF Kubernetes conformance results (`.github/workflows/conformance.yml`)
- Signed hardware and GPU driver extensions (`--with-gpu-drivers` for NVIDIA / AMD / Intel via CDI)

---

## License

Apache-2.0. See [LICENSE](LICENSE).
