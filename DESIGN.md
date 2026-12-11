# Kiri Linux (Kiri Node OS) - Technical Design Document & Market Assessment

> [!NOTE]
> **Status:** Draft RFC / Architecture Design  
> **Scope:** Virtio & VM-first immutable Linux workload host built on Kiri's existing Rust crates (`kiri-init`, `kiri-proto`, `kiri-vmm`, `kiri-network`, `kiri-deck`, `kiri-cloud`).  
> **Core thesis:** Keep Talos Linux's best idea (immutable, API-driven Linux with zero SSH drift) and fix the 6 operational pain points Talos users actually hit in production.

---

## 1. Problem Statement & Core Philosophy

Talos Linux proved that production Linux hosts should not be snowflakes mutated over SSH. An immutable read-only rootfs, minimal PID 1, and declarative mTLS API eliminate an entire class of drift and security issues.

However, teams running Talos in production repeatedly hit six structural friction points:

1. **Kubernetes lock-in:** Talos is welded to Kubernetes. Running a handful of containers, a stateful database VM, or a single edge box forces Kubernetes overhead (and historically KubeVirt for VMs).
2. **Hosted Image Factory centralization:** Adding a NIC driver, ZFS, or Tailscale funnels users through `factory.talos.dev` and opaque schematic hashes instead of plain OCI registries.
3. **Remote brick risk on bad upgrades or network patches:** A kernel regression or mistyped VLAN/firewall rule on a remote box without IPMI/KVM can permanently sever `talosctl` access.
4. **Zero-shell dogma at 3 AM:** "No shell ever" is great for compliance, but painful during a live storage or networking outage when the API cannot diagnose what the kernel is doing.
5. **YAML patch spaghetti:** Large `machineconfig.yaml` documents combined with layered strategic-merge patches are brittle to diff, validate, and reason about.
6. **CLI-only unless you pay for Omni:** Local/homelab users only get `talosctl`; visual fleet management requires adopting Sidero's commercial control plane.

**Kiri Linux** keeps the immutable, API-driven foundation and solves all six from first principles, reusing the Rust components Kiri already ships.

---

## 2. System Architecture

```mermaid
flowchart TD
    subgraph Clients["Control & Management Plane"]
        Deck["Kiri Deck (Native GPUI Desktop)"]
        CLI["kiri CLI (kiri node ...)"]
        Cloud["Kiri Cloud (Optional Team Fleet / RBAC)"]
    end

    subgraph Transport["Transport Layer (kiri-proto)"]
        Local["vsock (Local Dev / macOS / Linux VMs)"]
        Remote["mTLS over TCP / WireGuard (kiri-network)"]
    end

    subgraph Node["Kiri Linux Node (Read-Only A/B EROFS)"]
        Init["kiri-init (Rust PID 1)"]
        Reconciler["Declarative State Reconciler"]
        Watchdog["A/B Rollback & Heartbeat Watchdog"]
        BreakGlass["Ephemeral Break-Glass Engine"]
        
        subgraph Workloads["First-Class Peer Workloads"]
            OCI["OCI Containers (kiri daemon / clone3)"]
            VMs["KVM Virtual Machines (kiri-vmm)"]
            K8s["Optional Kubernetes (k3s / kubeadm)"]
        end
    end

    subgraph Distribution["Open Image Distribution"]
        Registry["Any OCI Registry (GHCR / kiri-registry / Harbor)"]
    end

    Deck --> Remote
    CLI --> Local
    CLI --> Remote
    Cloud --> Remote
    Local --> Init
    Remote --> Init
    Init --> Reconciler
    Init --> Watchdog
    Init --> BreakGlass
    Reconciler --> OCI
    Reconciler --> VMs
    Reconciler --> K8s
    Registry -. "Signed OCI OS + Extension Images (cosign)" .-> Init
```

### Mapping to Existing Kiri Crates

| Component | Existing Crate / Repo | Role in Kiri Linux |
|---|---|---|
| **PID 1 & Reconciler** | [kiri-init](/Users/libracoder/www/personal/kiri/kiri/crates/kiri-init/src/main.rs) | Becomes the node's `machined` equivalent: mounts A/B `erofs`, serves `kiri-proto` over vsock or mTLS, supervises services, containers, VMs, and optional K8s. |
| **Control Protocol** | [kiri-proto](/Users/libracoder/www/personal/kiri/kiri/crates/kiri-proto/src/lib.rs) | Decoupled from local vsock via a transport trait (`Vsock`, `TlsTcp`, `WireGuard`). Adds typed `ApplyConfig`, `DiffConfig`, `UpgradeSlot`, `BreakGlassSession`, and telemetry streams. |
| **Native VM Layer** | [kiri-vmm](/Users/libracoder/www/personal/kiri/kiri/crates/kiri-vmm/src/lib.rs) | Adds `kvm.rs` alongside [apple.rs](/Users/libracoder/www/personal/kiri/kiri/crates/kiri-vmm/src/apple.rs) (Cloud Hypervisor or `kvm-ioctls` + virtio) so a Kiri Linux node runs KVM VMs natively without KubeVirt. |
| **Mesh & DNS** | `kiri-network` | Provides outbound WireGuard mesh (`wg0`) for NAT-behind edge/homelab nodes plus `.kiri.local` internal DNS across containers and VMs. |
| **Desktop UI** | `deck` (Kiri Deck) | Native GPUI client speaking mTLS directly to `kiri-init` for local/homelab nodes, or proxied through Kiri Cloud for teams. |
| **OCI Distribution** | `kiri-registry` / GHCR | Distributes signed kernel, initramfs, read-only `erofs` rootfs, and system extensions as standard OCI artifacts. |

---

## 3. Deep Dive: The 6 Core Differentiators

### 3.1 General Workload Host (Containers + VMs + Optional K8s)

`kiri-init` treats three workload classes as equal peers under one declarative state machine:

- **Containers:** Managed directly by Kiri's Rust container engine (`clone3` + namespaces + cgroups v2 + overlayfs, no `dockerd` or per-container shims).
- **Virtual Machines:** Managed by `kiri-vmm` (`kvm.rs`), sharing host bridges/TAPs and `.kiri.local` DNS with containers. Supports Linux and Windows guests directly from qcow2/raw/OCI-packaged disk images.
- **Kubernetes (opt-in):** Enabled as a declarative module (`kubernetes.enabled: true`, supporting `k3s` or standard `kubeadm` components) when a node joins a cluster. Single-node edge boxes pay zero Kubernetes tax.

### 3.2 Open OCI Image Distribution (No Image Factory)

Instead of a proprietary hosted builder, Kiri Linux images are standard OCI images verified with Sigstore/cosign:

```dockerfile
FROM ghcr.io/kiri/linux:1.0.0

# Add standard OCI extension layers (kernel modules, ZFS, GPU drivers, Tailscale)
COPY --from=ghcr.io/kiri/ext-zfs:1.0.0 / /
COPY --from=ghcr.io/kiri/ext-tailscale:1.78 / /
```

- **Build anywhere:** Standard `kiri build` / `kiri-forge` / `docker build` in GitHub Actions or locally.
- **Host anywhere:** GHCR, Docker Hub, `kiri-registry`, or an air-gapped Harbor instance.
- **Deterministic & auditable:** Every node boots an exact image digest (`sha256:...`), flattened into a read-only `erofs` partition at install/upgrade time.

### 3.3 Transactional A/B Rollback with Heartbeat Watchdog

To eliminate remote bricks, every OS upgrade and network configuration change is executed as a **two-phase transaction**:

```mermaid
stateDiagram-v2
    [*] --> SlotA_Healthy
    SlotA_Healthy --> Staging_SlotB: Upgrade(oci_digest) or ApplyNetworkConfig
    Staging_SlotB --> Booting_Trial: Write EROFS to Slot B + Set Trial Flag + Reboot
    Booting_Trial --> Watchdog_Armed: Boot Slot B (90s hardware/soft watchdog)
    Watchdog_Armed --> Committed_SlotB: Control-plane mTLS/WG heartbeat + health checks OK
    Watchdog_Armed --> Auto_Rollback: Watchdog expires (no heartbeat / crash)
    Auto_Rollback --> SlotA_Healthy: Bootloader falls back to Slot A + previous config
    Committed_SlotB --> [*]
```

- **Partition layout:**
  - `EFI` (bootloader + UKI / signed kernels for Slot A & Slot B)
  - `ROOT_A` (read-only `erofs`)
  - `ROOT_B` (read-only `erofs`)
  - `STATE` (encrypted persistent config revisions + rollback journal)
  - `DATA` (`/var/lib/kiri` for container layers, VM disks, and volumes)
- **Network-only changes** do not even require a reboot: `kiri-init` snapshots the current netlink/nftables state, applies the new network config, and reverts automatically if the client does not send `ConfirmTransaction` within 60 seconds.

### 3.4 Ephemeral, Audited "Break-Glass" Debugging

- **Default posture:** No `sshd`, no `/bin/sh` login, read-only rootfs.
- **Break-glass flow:**
  1. Authorized operator requests a debug session via `kiri node debug <node> --ttl 15m --reason "INC-412"`.
  2. Request must carry a short-lived client certificate with the `break-glass` role (optionally requiring 2-person approval in Kiri Cloud).
  3. `kiri-init` launches an ephemeral, unprivileged (or explicitly scoped `CAP_NET_ADMIN`/`CAP_SYS_PTRACE`) debug container attached to the host's read-only `/` at `/host` and streams PTY I/O over mTLS.
  4. Every keystroke/command and exit code is recorded to the tamper-evident audit stream.
  5. At TTL expiration (default 15 minutes), `kiri-init` kills the cgroup and deletes the ephemeral overlay. Zero persistent drift.

### 3.5 Typed, Schema-Validated, Diffable Config

Configuration is a concise, versioned TOML/YAML document validated by a Rust schema inside `kiri-init` before anything is written:

```toml
schema = "kiri.node/v1"

[node]
hostname = "prod-edge-01"
image = "ghcr.io/kiri/linux:1.0.0@sha256:..."

[network.interfaces.eth0]
dhcp = false
addresses = ["10.42.0.11/24"]
gateway = "10.42.0.1"

[network.wireguard]
enabled = true
endpoint = "hub.runkiri.com:51820"

[workloads.containers.ingress]
image = "ghcr.io/kiri/proxy:0.4.0"
ports = ["443:443/tcp"]

[workloads.vms.db-replica]
image = "ghcr.io/kiri/vm-debian:12"
vcpus = 4
memory_mib = 16384
disk_gib = 120

[workloads.kubernetes]
enabled = false
```

- **Server-side dry-run & semantic diff:** `kiri node apply --dry-run` returns an exact structured diff (`+ vm db-replica`, `~ network.eth0.addresses`, `reboot_required: false`, `rollback_armed: true`), rendered visually in Kiri Deck before the user clicks Apply.
- **Secret redaction:** Sensitive fields (WireGuard private keys, registry creds, TLS keys) are write-only and automatically redacted on read.

### 3.6 Native Desktop UX Out of the Box (Kiri Deck + Optional Kiri Cloud)

- **Direct mTLS mode (Free):** Kiri Deck connects directly to local, LAN, or VPN-reachable Kiri Linux nodes via `kiri-proto` over mTLS. No server-side Omni installation required.
- **Team Fleet mode (Kiri Cloud):** Nodes phone home outbound over `kiri-network` WireGuard + HTTPS to Kiri Cloud, unlocking NAT traversal, SSO/RBAC, multi-node rolling upgrades, and audit logs.

---

## 4. Phased Rollout (Virtio-First, Zero Bare-Metal Distraction)

| Phase | Target | Deliverable | Dual-Purpose Value Today |
|---|---|---|---|
| **Phase 1** | `kiri-proto` + `kiri-init` | Transport-agnostic `kiri-proto` (vsock + mTLS) and small declarative service reconciler inside `kiri-init`. | Immediately improves local `kiri` Mac/Windows/Linux VMs and lays the PID 1 API foundation. |
| **Phase 2** | OCI Guest Images + CI | Reproducible kernel + initramfs + read-only `erofs` published as signed OCI images; automated A/B upgrade + forced-failure rollback test in QEMU/KVM CI. | Makes Kiri's own guest VM image updates atomic, signed, and verifiable. |
| **Phase 3** | `kiri-vmm` (`kvm.rs`) | Native Linux KVM backend alongside `apple.rs` with shared bridge/TAP networking and `.kiri.local` DNS. | Gives Linux desktop/server users real `kiri machine` VMs and turns Kiri Linux into a native VM+container host. |
| **Phase 4** | Kiri Deck + `kiri-cloud` | Live `kiri-proto` mTLS client in Kiri Deck's Linux workspace + outbound WireGuard fleet mode in Kiri Cloud. | Delivers the OS-agnostic Omni alternative across Kiri Linux, Ubuntu/Debian, k3s, and Talos. |
| **Phase 5** | Bare Metal (Only After PMF) | Signed UEFI/UKI ISO, PXE/iPXE boot, TPM2 disk sealing, common Intel/AMD/Realtek/Mellanox driver extensions. | Expands from VMs/cloud (Hetzner, Proxmox, AWS, GCP) to physical racks once demand is proven. |

---

## 5. Candid Market Assessment: Will This Win the Market?

> [!IMPORTANT]
> **Short answer:** Kiri Linux alone will **not** beat Talos overnight in conservative bare-metal Kubernetes enterprises. **Kiri Linux + Kiri Deck + Kiri Cloud together** has a genuine shot at winning the **next wave of self-hosted, edge, SMB, and VMware/Talos-refugee infrastructure**, if you sequence it right.

### Why It Can Win (Your Unfair Advantages)
1. **Timing & market pull are real:** Broadcom's VMware pricing shock and Sidero's Yardi acquisition + per-core enterprise shift + Image Factory lock-in fears have created a loud, active market of engineers looking for an open, vendor-neutral, containers-plus-VMs host.
2. **Nobody combines a great native desktop UX with an immutable OS:** Talos/Omni, Proxmox, Rancher, and Harvester all have clunky web UIs or CLI-only free tiers. A fast, native GPUI app (Kiri Deck) that manages both Kubernetes and Linux/VMs out of the box is a massive bottom-up adoption hook.
3. **Containers + VMs without KubeVirt is the real wedge:** Most real-world teams below hyperscale run 80% containers and 20% "stubborn VMs" (Windows apps, legacy databases, appliances). Solving both cleanly in one Rust binary/OS beats bolting KubeVirt onto Kubernetes.
4. **Open OCI images (`bootc`-style) earn instant trust:** Engineers burned by vendor lock-in will trust an OS whose images live on GHCR and build with standard tooling.

### What Could Kill It (Honest Risks)
1. **Bare-metal hardware support is a black hole:** Trying to support every Dell/HPE RAID controller, Mellanox firmware quirk, and UEFI bug early will starve Kiri's core products. Staying **virtio/cloud/Proxmox-first** until Phase 4 is non-negotiable.
2. **Security & CVE maintenance:** Shipping a Linux distro means owning weekly kernel CVEs, reproducible builds, and SBOMs. Automating image builds in CI from day one is mandatory.
3. **Ecosystem gravity:** Talos has 6+ years of Terraform providers, Cluster API (CAPI) integration, and battle-tested bare-metal edge cases. Don't fight Talos head-on in Fortune 500 bare-metal K8s first; win where Talos is weak (**mixed container+VM workloads, edge/homelab/SMB, native desktop UX, and open OCI distribution**).

### The Winning Go-To-Market Sequence
1. **Win the management plane first (Kiri Deck + `kiri-agent`):** Capture users on *existing* Linux, k3s, Proxmox, and Talos fleets today. Zero OS migration required to adopt Kiri.
2. **Introduce Kiri Linux as the "best-in-class node" inside Kiri Deck:** Once teams already love Kiri Deck, deploying a Kiri Linux VM on Proxmox, Hetzner, or cloud takes one click and gives them A/B rollback, zero SSH drift, and native containers + VMs.
3. **Monetize the team fleet (Kiri Cloud):** Keep Kiri Linux and single-user Kiri Deck free and open; charge teams per-seat or flat per-node (never punitive per-core) for SSO, RBAC, NAT-behind WireGuard mesh, and fleet-wide rollouts.
