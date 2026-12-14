# RFC-0001: Extending Kiri Linux into an Enterprise Hypervisor

- **Status:** Draft (Architecture & Product Spec)
- **Date:** 2026-12-14
- **Target Repo:** `libracoder/kiri-linux`
- **Applies To:** `kiri-initd`, `kiri-node-config`, `kiri-node-proto`, `kiri-fleetd`, `kiri-node-ctl`, `scripts/build-hetzner-image.py`

---

## 1. Motivation

Kiri Linux (`v0.2.0-beta.3`) already ships three of the four layers required for a modern Type-1 enterprise hypervisor:

1. **Immutable, RAM-backed Host OS:** `89.4 MiB` A/B bundle, Rust PID 1 (`kiri-initd`), zero SSH, mTLS `:7443`, automatic GRUB A/B rollback.
2. **Central Control Plane (`kiri-fleetd`):** Embedded web console (`fleet-console.html`), zero-PKI `XXX-XXX` pairing, Team RBAC, audit logging, non-mutating config diff, canary rollouts.
3. **Encrypted Host Mesh:** Cluster-scoped WireGuard `wg0` (`100.88.0.0/16`).

Organizations migrating off VMware ESXi/vSphere face a painful split today: either run mutable general-purpose hypervisors (Proxmox / Debian + SSH) or adopt Kubernetes-first virtualization (OpenShift Virtualization / Harvester) that forces an entire Kubernetes stack just to host VMs.

Kiri Linux can unify **three workloads on one immutable, API-only OS**:

- **Standalone Containers:** Kiri CRI + Docker Engine API, no kubelet.
- **HA Kubernetes:** Bundled `k3s` + embedded etcd over WireGuard.
- **Enterprise VMs & AI MicroVMs:** Native KVM virtualization managed directly by `kiri-initd` and `kiri-fleetd`, with optional KubeVirt compatibility for Kubernetes-first teams.

---

## 2. Design Principles

1. **Keep the base OS bundle under `100 MiB`.** Hypervisor binaries (`cloud-hypervisor`, UEFI firmware `CLOUDHV.fd` / `OVMF.fd`, optional `firecracker`, `virtiofsd`) ship as signed **System Extensions** mounted read-only onto the RAM rootfs, never bloating container-only nodes.
2. **Rust-native VMM first.** Use **Cloud Hypervisor** (Rust, Apache-2.0) as the default VMM for Linux and Windows VMs, VFIO GPU passthrough, and live migration. Support **Firecracker** as an optional microVM runtime for dense, sub-second AI agent sandboxes. Avoid shipping QEMU in the default hypervisor extension.
3. **Zero SSH remains absolute.** VM serial consoles and VNC/framebuffer streams proxy through `kiri-initd` (mTLS `:7443`) and `kiri-fleetd` (RBAC + audit log), never host SSH.
4. **Declarative schema compatibility.** Extend `kiri.node/v1` in `crates/kiri-node-config/src/lib.rs` with optional `#[serde(default)]` sections so all existing `node.toml` configs remain valid.

---

## 3. System Extensions (`KIRI_BOOT` / `KIRI_STATE`)

Extend `crates/kiri-initd/src/ab.rs` and `scripts/build-hetzner-image.py` to support signed read-only system extensions:

```text
KIRI_BOOT/
  boot.json
  kiri/slot-a/          # Base 89.4 MiB OS bundle (kernel + initramfs)
  kiri/slot-b/
  kiri/extensions/      # Signed squashfs/erofs overlays verified before mount
    kvm-hypervisor-0.3.0.ext.zst    # kvm/vfio/vlan modules + cloud-hypervisor + firmware
    microvm-pool-0.3.0.ext.zst      # firecracker + minimal guest kernel
    gpu-nvidia-cdi-0.3.0.ext.zst    # optional NVIDIA driver + CDI / VFIO helpers
```

**Kernel modules added to the hypervisor profile (`scripts/build-hetzner-image.py`):**

| Subsystem | Kernel Modules | Purpose |
|---|---|---|
| Virtualization | `kvm`, `kvm_intel`, `kvm_amd`, `vhost`, `vhost_net`, `vhost_vsock` | Hardware-assisted VMs and fast virtio dataplane |
| Device Passthrough | `vfio`, `vfio_pci`, `vfio_iommu_type1` | Direct GPU, NVMe, and SR-IOV VF passthrough |
| Enterprise L2 Networking | `bridge`, `8021q`, `bonding`, `tun`, `tap`, `vxlan` | Datacenter VLAN trunks, LACP NIC bonds, VM tap interfaces |
| Enterprise Storage | `dm_thin_pool`, `iscsi_tcp`, `nvme_tcp`, `nbd`, `rbd` | Thin local volumes, iSCSI, NVMe-oF, Ceph RBD |

---

## 4. Declarative Configuration (`kiri.node/v1` Extension)

Extend `NodeConfig` in `crates/kiri-node-config/src/lib.rs`:

```toml
schema = "kiri.node/v1"

[network]
# Existing interface / DHCP / static settings remain unchanged.

[[network.bonds]]
name = "bond0"
mode = "802.3ad"              # LACP
members = ["eno1", "eno2"]

[[network.vlans]]
name = "bond0.120"
parent = "bond0"
id = 120

[[network.bridges]]
name = "br-prod"
ports = ["bond0.120"]

[storage]
[[storage.pools]]
name = "nvme-local"
kind = "lvmthin"              # lvmthin | dir | nvmeof | iscsi | ceph-rbd
device = "/dev/nvme1n1"

[hypervisor]
enabled = true
vmm = "cloud-hypervisor"      # cloud-hypervisor | firecracker
memory_overcommit = false
hugepages_2m = 0
vfio_pci_ids = ["10de:2684"]  # Optional PCI IDs bound to vfio-pci at boot

[hypervisor.microvm_pool]
enabled = true
warm_standby = 10             # Pre-booted microVMs for sub-second AI sandboxes
default_vcpus = 2
default_mem_mib = 512
```

All networking changes continue to run under `kiri-initd`'s existing `rollback_timeout_secs` (90 s default) watchdog so a bad VLAN or bridge config automatically reverts if the node loses Fleet reachability.

---

## 5. Host Node API (`kiri-initd` mTLS `:7443`)

Add `crates/kiri-initd/src/vm.rs` to supervise one `cloud-hypervisor` process per VM via its local UNIX HTTP API socket (`/run/kiri/vms/<vm-id>/api.sock`), isolated in its own cgroup v2 slice (`/sys/fs/cgroup/kiri-vms/<vm-id>`) and seccomp filter.

### Proto & HTTP Endpoints (`crates/kiri-node-proto` + `crates/kiri-initd`)

| Endpoint | Role Required | Description |
|---|---|---|
| `GET /v1/vms` | `viewer` | List VMs, vCPU/RAM usage, guest IP, state, host PID, VFIO devices |
| `POST /v1/vms` | `operator` | Create VM from OCI disk artifact, qcow2/raw URL, or ISO + cloud-init seed |
| `POST /v1/vms/:id/start` | `operator` | Boot VM (UEFI or direct kernel) |
| `POST /v1/vms/:id/stop` | `operator` | Graceful ACPI shutdown (`?force=true` for immediate power-off) |
| `POST /v1/vms/:id/snapshot` | `operator` | Quiesced disk + memory snapshot (for backup or instant microVM restore) |
| `POST /v1/vms/:id/migrate` | `operator` | Live memory pre-copy migration to a target Kiri node over `wg0` or migration VLAN |
| `POST /v1/vms/:id/console` | `operator` | Audited serial/PTY stream (`--reason` required; written to `KIRI_STATE/audit/break-glass.log`) |
| `DELETE /v1/vms/:id` | `operator` | Stop VM and optionally reclaim local volumes |

### CLI UX (`crates/kiri-node-ctl`, `kirictl`)

Consistent with `kirictl`'s flat command design:

```sh
# Create and boot a Linux VM on a Kiri node or Fleet cluster
kirictl vm create app-db-01 \
  --image ghcr.io/kiri/ubuntu-24.04-cloud:latest \
  --cpus 4 --mem 8Gi --disk 50Gi \
  --net br-prod --cloud-init ./init.yaml

# Attach to serial console with mandatory audit reason (zero host SSH)
kirictl vm console app-db-01 --reason "INC-482 inspect kernel boot"

# Live migrate across hosts before A/B OS maintenance
kirictl vm migrate app-db-01 --to hv-eu-02

# Import a VMware OVA/VMDK into Kiri storage with virtio drivers
kirictl vm import ./legacy-erp.ova --pool nvme-local --name erp-01

# Spawn a hardware-isolated AI agent microVM from the warm pool (<200ms)
kirictl sandbox create --vcpus 2 --mem 512Mi --ttl 30m
```

---

## 6. Fleet Control Plane (`kiri-fleetd` + `fleet-console.html`)

Extend `crates/kiri-fleetd/src/state.rs`, `http.rs`, and `assets/fleet-console.html`:

1. **Virtual Machines Tab:** Unified inventory of Full VMs (Cloud Hypervisor) and MicroVM Pools (Firecracker/Cloud Hypervisor) alongside `Machines` and `Clusters`. Supports creation wizard, live migration target picker, snapshot history, and in-browser audited serial console.
2. **Maintenance Mode & Live Drain:** Before staging an A/B OS upgrade on a hypervisor node, `kiri-fleetd` automatically live-migrates all running VMs off the host (using shared storage), upgrades and reboots the node into the inactive slot, verifies health, and rebalances.
3. **Out-of-Band Hardware Control (Redfish / IPMI):** Optional BMC credentials stored encrypted in `kiri-fleetd` allow:
   - Automated **fencing (STONITH)** before HA failover restarts a VM on a surviving host.
   - Zero-touch PXE / virtual-media ISO boot of new bare-metal racks directly from `Install images`.
4. **Enterprise Identity & Audit:**
   - OIDC / SAML 2.0 SSO (Okta, Microsoft Entra ID, Keycloak) mapping IdP groups to `viewer`, `operator`, and `admin` roles.
   - Multi-tenant **Projects** with vCPU, RAM, storage, and GPU quotas.
   - Streaming audit export (JSON / syslog / OTLP) covering logins, node approvals, `kirictl exec --reason`, VM console sessions, and A/B rollouts.
5. **Air-Gapped Bundle Mirror:** `kiri-fleetd` serves signed OS bundles, system extensions, container images (via Kiri Registry), and VM base images on an internal HTTPS endpoint with zero outbound internet access.

---

## 7. Hardware Security & Compliance

| Capability | Implementation |
|---|---|
| **UEFI Secure Boot** | Signed UKI (Unified Kernel Image) + signed GRUB / systemd-stub chain on `KIRI_BOOT` |
| **TPM2 Measured Boot + LUKS2** | `kiri-initd` early init seals `KIRI_STATE` LUKS2 key to TPM2 PCRs `0,2,4,7` with recovery key escrowed in `kiri-fleetd` |
| **Per-VM Isolation** | Separate `cloud-hypervisor` process, dedicated `kiri-vm` UID/GID, cgroup v2 CPU/RAM/IO limits, strict seccomp profile, `vhost-user` isolation |
| **FIPS Cryptography** | Optional FIPS-validated TLS/crypto build profile (`aws-lc-rs` FIPS module) for regulated government/finance deployments |

---

## 8. Open-Core Single-Binary Packaging

Kiri Enterprise is **not a separate program**. Every deployment runs the same `kiri-linux` OS image, the same `kiri-fleetd` binary, and the same `kirictl` CLI:

- **Modular System Extensions:** Base `89.4 MiB` OS remains Apache-2.0 for all users. Hypervisor (`kvm-hypervisor`) and GPU drivers (`gpu-nvidia-cdi`) attach as signed read-only extensions.
- **Offline Signed License (`kiri-license.jwt` / Ed25519):** Community features run with no license. Dropping a signed offline license file into `kiri-fleetd` unlocks Enterprise capabilities in place with zero phone-home (compatible with air-gapped environments).
- **Compliance Release Channels:** LTS kernel backports and FIPS-140-3 crypto builds are delivered as subscribed release feeds built from the same repository, not a separate product fork.

| Tier | Included |
|---|---|
| **Community (Apache-2.0)** | Kiri Linux OS, `kirictl`, standalone Kiri CRI/Docker, HA `k3s`, `kvm-hypervisor` extension (Cloud Hypervisor + Firecracker), single-host & manual VM migration, core `kiri-fleetd` Console (local users, pairing, RBAC, audit log) |
| **Enterprise (Per-Host / Per-Socket License)** | Automated HA VM failover + Redfish/IPMI fencing, orchestrated live-migration maintenance waves, multi-tenant Projects & quotas, OIDC/SAML SSO, SIEM audit export, VMware `.ova`/`.vmdk` migration assistant, air-gapped mirror server, FIPS & LTS release channels, SLA |

---

## 9. Phased Implementation Plan

### Phase 1: KVM Foundation & Single-Host VMs (Target: `v0.3.0`)
- [ ] Add `--profile hypervisor` / signed `kvm-hypervisor` extension build in `scripts/build-hetzner-image.py` (`kvm`, `vhost_net`, `vfio_pci`, `bridge`, `8021q`, `bonding`, `cloud-hypervisor`, `CLOUDHV.fd`).
- [ ] Add `NetworkConfig` bridge/VLAN/bond reconciliation in `crates/kiri-initd/src/netlink.rs` behind the existing 90s rollback watchdog.
- [ ] Implement `crates/kiri-initd/src/vm.rs` supervising `cloud-hypervisor` over local UNIX API sockets with cgroup v2 limits.
- [ ] Add `/v1/vms` mTLS routes in `crates/kiri-initd` and `kirictl vm {create,ls,start,stop,console,rm}` in `crates/kiri-node-ctl`.
- [ ] End-to-end test on bare-metal KVM host (boot Alpine + Ubuntu cloud image, verify networking, audited serial console, clean teardown).

### Phase 2: Fleet Console VMs UI & AI MicroVM Pools (Target: `v0.4.0`)
- [ ] Add `VirtualMachine` and `MicroVmPool` state & proxy routes in `crates/kiri-fleetd`.
- [ ] Ship the **Virtual machines** view in `crates/kiri-fleetd/assets/fleet-console.html` (inventory, create wizard, in-browser audited serial console, VFIO GPU assignment).
- [ ] Add warm Firecracker/Cloud Hypervisor microVM pools (`kirictl sandbox`) for sub-second AI agent isolation.
- [ ] Add `kirictl vm import` for `.ova` / `.vmdk` conversion.

### Phase 3: Enterprise HA, Storage & Hardware Trust (Target: `v1.0.0`)
- [ ] Live migration orchestration (`kirictl vm migrate`) integrated with Fleet A/B maintenance waves.
- [ ] Shared storage pool drivers (`nvme-tcp`, `iscsi`, Ceph RBD) + Redfish/IPMI host fencing for automated HA failover.
- [ ] UEFI Secure Boot + TPM2-sealed LUKS2 `KIRI_STATE` encryption.
- [ ] OIDC/SAML SSO, multi-tenant Projects, SIEM audit export, and air-gapped mirror mode in `kiri-fleetd`.
