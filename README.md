# Kiri Linux

An immutable, API-driven Linux OS and Fleet control plane written in Rust, built for running containers and Kubernetes without SSH, systemd, or configuration drift.

> **Status: Public Beta (`v0.2.0-beta.1`).** Ready for staging, homelab, CI runners, and evaluation. See [Production Roadmap](#production-roadmap-v10) before running mission-critical production workloads.

## Core Concepts (4 Terms, 1 CLI)

- **Kiri Linux:** Immutable Rust PID 1 OS (`kiri-initd`, ~4.1 MiB static binary) with atomic A/B slots, pure-Rust rtnetlink/DHCPv4/WireGuard, and automatic rollback watchdog.
- **Kiri Machine:** Any bare-metal server, cloud VM, or local VM booted from a single generic zero-PKI image.
- **Kiri Config:** Typed, validated, diffable `kiri.node/v1` TOML declaring network, WireGuard mesh, container runtime (`kiri`, `containerd`, or custom CRI), and Kubernetes.
- **Kiri Fleet:** Lightweight HTTPS control plane (`kiri-fleetd` + embedded Fleet Console UI) with CA-fingerprint-pinned zero-PKI join, pairing-code approval, encrypted kernel WireGuard `wg0` full mesh, Team RBAC, and canary A/B rollouts.
- **`kirictl`:** One CLI for both direct per-machine mTLS operations and fleet-wide cluster management.

## Quick Start

```sh
# 1. Start Kiri Fleet (prints CA fingerprint, admin token, and Fleet Console URL)
kiri-fleetd --listen 0.0.0.0:9443 --public-url https://<controller-ip>:9443 --releases-dir ./releases

# 2. Mint a short-lived, hashed join token
kirictl fleet token create --label lab --ttl 900 --max-uses 3

# 3. Boot Kiri Machines with the printed kernel args, approve, and deploy a 3-node HA cluster
kirictl fleet machines
kirictl fleet approve <machine-id>
kirictl fleet cluster create prod --control-plane <cp1>,<cp2>,<cp3> --runtime kiri

# 4. Run a canary A/B OS upgrade (max_unavailable = 1, automatic drain & rollback watchdog)
kirictl fleet cluster upgrade prod "Kiri Linux 0.2.1"
```

Install `kirictl` on macOS/Linux via Homebrew:

```sh
brew install libracoder/kiri/kirictl
```

## Live Verified Results (`v0.2.0-beta.1`)

Verified live on real Hetzner Cloud `x86_64` servers (`cx33` / `cx23`, zero QEMU) via [scripts/test-hetzner-e2e.py](scripts/test-hetzner-e2e.py) and `297` automated workspace tests:

| Verification | Result |
| --- | --- |
| **Native Hetzner Cloud Boot & Enrollment** | 4/4 servers flashed to `/dev/sda` (GPT + dual BIOS/UEFI GRUB), booted natively over `/32` DHCP, zero-PKI CA-pinned enrollment in `16.4s` |
| **3-Node HA Kubernetes (`k3s` embedded etcd) + WireGuard `wg0`** | `3/3 Ready` (`control-plane,etcd,master`) on **`kiri://0.0.0`**, live encrypted `wg0` mesh, `coredns` + `metrics-server` Running, cross-node pod HTTP verified in `85.4s` |
| **Real Canary A/B OS Upgrade (`0.2.0 -> 0.2.1`)** | SHA-256 bundle streaming, atomic `slot-b` flashing, GRUB switch, drain/uncordon, native reboot into `Slot B`, `3/3 Ready` (`max_unavailable=1`) in `146.1s` |
| **Official CNCF `critest v1.37.0` (Standalone Kiri CRI)** | **`108/108 Passed, 0 Failed`** (`142` total, `34` skipped) with zero `kubelet` + Docker Engine API `/_ping=OK, api=1.47` |
| **Official Kubernetes Conformance (`hydrophone v0.8.0`)** | `14/14 Passed, 0 Failed` focused `[Conformance]` specs on upgraded 3-node HA `Kiri Linux 0.2.1` |
| **10-Node / 800-Container Scale Test** | `10/10` joined in `3.6s`, `800/800` containers Running in `79.6s` (`0` failed, `508.9 MiB` avg worker RAM) |

See [docs/KIRI-LINUX-ARCHITECTURE-AND-BENCHMARKS.md](docs/KIRI-LINUX-ARCHITECTURE-AND-BENCHMARKS.md) and [DESIGN.md](DESIGN.md) for full architecture details.

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/kiri-node-config` | Versioned `kiri.node/v1` schema, validation, semantic diff engine, and secret redaction |
| `crates/kiri-node-proto` | Transport-agnostic mTLS/Unix control protocol, RBAC grid, and Fleet wire types |
| `crates/kiri-initd` | Rust PID 1 daemon: hardware/disk discovery, rtnetlink/DHCPv4/WireGuard, A/B slot flashing, Kiri CRI & HA `k3s` supervisor |
| `crates/kiri-fleetd` | Fleet controller: CA-pinned enrollment, IPAM, WireGuard mesh sync, HA config compiler, release artifact server, Team RBAC, and embedded Fleet Console UI |
| `crates/kiri-node-ctl` | Unified `kirictl` CLI (and `kiri-node` alias) for direct mTLS node ops and Fleet management |

## Production Roadmap (`v1.0`)

- Offline Ed25519 release bundle signing + LUKS2/TPM 2.0 `KIRI_STATE` encryption + UEFI Secure Boot UKI / `dm-verity`
- `kiri-fleetd` SQLite/Postgres storage, OIDC/SSO login, ACME TLS, and WireGuard NAT relay fallback
- Full ~400-spec CNCF Kubernetes conformance (`hydrophone`) + automated etcd snapshot/restore and graceful member removal
- Declarative host firewall (`[network.firewall]`), built-in NTP sync, `[storage.disks]`, and optional GPU extensions (NVIDIA / AMD / Intel via CDI)

## License

Apache-2.0. See [LICENSE](LICENSE).
