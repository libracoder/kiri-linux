# Kiri Linux - Product Architecture & Agent Context

This file is the shared source of truth for AI coding agents (Claude, Gemini, Codex) working in `kiri-linux`. `CLAUDE.md` symlinks here so all tools read the same instructions.

## Core Product Decision: Option A (Kiri Linux vs. Kiri Metal)

Kiri Linux is positioned as **the modern Proxmox + Talos alternative**: one immutable A/B Linux OS (`kiri-initd`) plus one free, self-hosted Fleet Console (`kiri-fleetd`) that runs **plain containers, Kubernetes, and multi-node fleet KVM VMs** side by side, with built-in eBPF/GPU observability, a 90-second anti-lockout rollback watchdog, and audited emergency break-glass.

**Do NOT remove VMs from Kiri Linux**, and **do NOT duplicate Kiri Metal's clustered datacenter features into this repo.**

### Why Option A
1. **Clear wedge nobody owns**: Talos does not support VMs, non-Kubernetes container hosts, or audited break-glass, and paywalls its console (Omni). Proxmox is still mutable Debian with a legacy UI and no native Kubernetes, eBPF observability, or immutable A/B upgrades. Combining plain containers, Kubernetes, and fleet KVM VMs in one free immutable OS + Fleet Console owns that intersection.
2. **Clean, zero-migration funnel into Kiri Metal**: Multi-node containers, Kubernetes, and KVM VMs hook homelabbers and SMB teams on day one (matching free Proxmox's multi-node feel without mutable Debian drift). When a team scales to datacenter private-cloud requirements, they already run Kiri Linux on every node and can upgrade in place to **Kiri Metal** for automated HA/DRS, Redfish fencing, live migration, distributed vSAN/KiriFS storage, VXLAN SDN overlays, CBT backups, and Kiri AI sandboxes.

### Scope Boundary

#### Belongs in Kiri Linux (this repo, OSS / free)
- **Immutable A/B OS (`kiri-initd`)**: read-only rootfs, dm-verity, atomic A/B slot upgrades, 90-second network/firewall/upgrade rollback watchdog, TPM/LUKS primitives, audited break-glass.
- **Workloads**:
  - Plain containers (Docker-compatible API, no kubelet required).
  - Kubernetes (embedded K3s / CNCF-conformant K8s, staged canary upgrades, etcd backup/restore, kubeconfig).
  - **Multi-node fleet KVM VMs**: create, start, stop, reboot, delete, snapshots, templates/clone, ISO & cloud-image + cloud-init, VM hardware editor (resize CPU/RAM/disk, UEFI/OVMF + vTPM, bridge/VLAN NIC, GPU passthrough), basic local/S3 VM backup & restore, and live VM console via `/console/{vm_id}` ticket + Kiri Viewer.
- **Built-in Fleet Console (`kiri-fleetd`)**: self-hosted web UI, 6-character pairing codes, PXE boot profiles, declarative TOML/YAML config diff and push, zero-SSH live node logs, mTLS cert inventory/rotation, and audit log (with `FleetExtension` hooks for Enterprise SSO/RBAC).
- **Built-in Observability**: eBPF L4 network flows, host hardware telemetry (CPU, RAM, NICs, NVMe/SMART, thermals, power, RTT), and GPU telemetry (`#observe/gpus`).

### Priority Parity Targets
- **Proxmox parity (Core)**:
  1. Cloud-image / ISO picker + cloud-init (SSH key, user, static IP) in VM Create.
  2. Live embedded VM console (Kiri Viewer WebRTC/VNC + serial).
  3. VM Hardware Editor (resize CPU/RAM/disk, attach ISO/disk, UEFI + vTPM, GPU passthrough).
  4. VM Templates/Clone + basic local/S3 VM backup & restore.
- **Talos parity (Core)**:
  1. `kiri-initd` `pending_commands` execution (`cordon`, `uncordon`, `drain`, `poweroff`, cert renewal, VM commands) + zero-SSH unit logs + full hardware telemetry.
  2. Published CNCF Sonobuoy Kubernetes conformance run.
  3. End-to-end signed boot chain (Secure Boot UKI + TPM 2.0 sealed LUKS) + automated weekly LTS kernel CI builds.
  4. Signed NVIDIA / AMD GPU + hardware extensions so `#observe/gpus` works out of the box.

#### Belongs in Kiri Metal (separate private-cloud platform, NOT this repo)
- **Clustered Hypervisor**: HA/DRS with Redfish fencing, placement/anti-affinity rules, live VM migration across hosts, CBT backups to S3/NFS, OVA/VMDK fleet image management.
- **Enterprise Identity & Runtime Security**: OIDC/JWKS SSO, multi-user Team RBAC (`kfu_` keys, `/api/v1/users*`), and runtime syscall threat detection/enforcement (`KIRI-SEC-001`..`007`, `/api/v1/observe/alerts*`).
- **Distributed Storage**: vSAN replicated block volumes and KiriFS distributed S3 storage.
- **Cluster SDN**: VXLAN VPC overlays, VLAN trunks, distributed nftables security groups.
- **Kiri AI Platform**: GPU passthrough pools, Inference Services, and AI Sandboxes with warm pools.

## Engineering & UI Guardrails
- **Real execution, no fake "applied" states**: Every control in `kiri-fleetd` must either execute end-to-end on `kiri-initd` or honestly report `queued` until confirmed via `command_results`. Never return fabricated sizes, checksums, or fingerprints.
- **Pure Rust & permissive licenses only**: Keep `kiri-fleetd` and `kiri-initd` pure Rust with permissive dependencies (MIT, Apache-2.0, BSD, ISC). No GPL/AGPL/LGPL dependencies.
- **Fleet Console UI direction**: Hairline-grid dark/light layout, official Phosphor icons, Fleet Rack + Selected Node Hardware Inspector cockpit, warm filled area charts, and tabbed views (no stacked tables in the same view). Keep `?demo=1` working offline alongside live API mode.
- **Regression ledger (`tests/regressions/*.tsv`)**: Every bug fix or security hardening PR must add a concrete executed test (`crates/.../<file>.rs::<test_fn>` or `crates/kiri-fleetd/web/tests/<file>.spec.ts::<test_title>`) to the matching file under `tests/regressions/` (`cli.tsv`, `fleetd.tsv`, `imgbuild.tsv`, `initd.tsv`, or `ui.tsv`) and pass `python3 tests/lib/check-regressions.py`.
- **Writing style**: Never use em dashes in UI copy, docs, comments, or commit messages.
