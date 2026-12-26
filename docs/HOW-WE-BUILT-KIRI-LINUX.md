# How We Built Kiri Linux

> **An engineering monograph on building a from-scratch, immutable, zero-`systemd`, zero-SSH, Rust PID 1 Linux operating system for ARM64 and bare-metal x86_64 hardware.**

- **Repository:** `kiri-linux`
- **Core Baseline Commit:** `ec18110` (`main`), with archived desktop profile work preserved on `archive/desktop-profile` (`a11ccf7`)
- **Codebase Size (Core):** `12,960` lines across 4 Rust crates, 2 pure-Python disk image builders, 2 QEMU boot scripts, 4 example configs, and 2 SVG brand assets
- **Verification Baseline:** `193/193` unit tests passing, `cargo clippy --all-targets -- -D warnings` clean, live-verified on Linux `6.18.58` ARM64 QEMU, Linux `6.12.120` x86_64 OVMF UEFI QEMU, and a physical ThinkPad booting from an external USB-C SSD

---

## 1. Executive Summary & Design Thesis

Kiri Linux started from a simple architectural bet: **Talos Linux got the most important idea in modern infrastructure right**, and got six practical operational details wrong.

Talos proved that production Linux hosts should never be snowflakes mutated over SSH. Stripping away `systemd`, `sshd`, interactive shells, and mutable package managers in favor of a read-only root filesystem, a minimal PID 1 daemon, and a mutually authenticated API eliminates entire classes of configuration drift and post-compromise persistence.

At the same time, real teams operating Talos repeatedly run into six friction points:

1. **Kubernetes lock-in:** Talos is welded to Kubernetes. Even running a single container, an edge appliance, or a stateful VM forces Kubernetes control-plane overhead.
2. **Centralized Image Factory:** Adding a NIC driver or kernel extension funnels builds through a proprietary hosted service instead of plain OCI registries and standard build pipelines.
3. **Remote brick risk:** A broken OS upgrade or misconfigured network rule on a remote box without IPMI can permanently sever API access.
4. **Zero-shell dogma at 3 AM:** "No shell ever" is great for compliance until a live kernel, storage, or routing failure cannot be diagnosed through existing RPCs.
5. **YAML patch spaghetti:** Deep strategic-merge patches over large machine configs are brittle to diff, validate, and audit.
6. **No built-in visual fleet workflow without a commercial SaaS control plane.**

**Kiri Linux** keeps the immutable, API-driven, zero-SSH, zero-`systemd` core and redesigns the operating system around six principles in Rust:

- **Static Rust PID 1 (`kiri-initd`):** One statically linked `musl` binary boots the kernel, mounts virtual filesystems, loads hardware drivers, acquires DHCPv4 leases via raw sockets, configures links via `rtnetlink`, attaches pure-Rust eBPF cgroup firewalls, manages A/B GPT boot slots, serves a role-enforced mTLS control API, and supervises workloads.
- **Zero forced workloads (100% offline-first):** A stock Kiri Linux boot requires zero internet and pulls zero containers. OCI containers, opt-in `k3s` Kubernetes, and future KVM microVMs are peer workloads enabled declaratively only when requested.
- **Typed, diffable `kiri.node/v1` TOML:** Schema-validated configuration with secret redaction, server-side dry-run, and semantic diffs before apply.
- **Transactional A/B rollback:** Upgrades and risky network changes arm a deadline watchdog and persist atomic `boot.json` metadata. Unconfirmed trial boots automatically roll back to the last committed slot.
- **Audited, time-boxed break-glass:** No persistent SSH; emergency debugging requires a dedicated `break-glass` or `admin` mTLS role, enforces a strict TTL, and records every invocation to an fsynced audit log.
- **Zero-dependency bare-metal image builders:** Pure Python stdlib scripts build valid protective-MBR + GPT + VFAT LFN FAT32 ESP + ext4 A/B disk images on macOS or Linux without `root`, loopback mounts, or proprietary image factories.

---

## 2. System Architecture

```mermaid
flowchart TD
    subgraph Operator["Operator Plane (macOS / Linux / CI)"]
        CTL["kiri-node CLI (kiri-node-ctl)"]
        PKI["Operator PKI (ca.key + role-tagged client certs)"]
        KUBECTL["kubectl (via mTLS-fetched kubeconfig)"]
    end

    subgraph Node["Kiri Linux Node (PID 1 = kiri-initd, Zero systemd / Zero SSH)"]
        BOOT["pid1.rs + hw.rs (mounts, /dev/shm, .ko loader, GPT PARTNAME discovery)"]
        NET["netlink.rs + dhcp.rs + ebpf.rs (rtnetlink, RFC 2131 DHCPv4, WireGuard, cgroup_skb BPF)"]
        API["mTLS Server (rustls + DER X.509 RBAC + LiveServerTls hot-swap)"]
        ENGINE["NodeEngine (TOML config, diff/apply, watchdog, fsynced audit log)"]
        AB["ab.rs (KIRI_BOOT boot.json, ROOT_A / ROOT_B, trial boot auto-rollback)"]
        HUD["console.rs (Visor Bot /dev/tty0 live ANSI HUD)"]

        subgraph Workloads["Opt-In Peer Workloads"]
            OCI["oci.rs + container.rs + cgroup.rs + seccomp.rs (pure-Rust OCI + namespaces + seccomp)"]
            K3S["k3s.rs (SHA-256 verified k3s supervisor + kubeconfig export)"]
            VM["KVM microVMs (kiri-vmm roadmap)"]
        end
    end

    subgraph Disk["5-Partition UEFI GPT Disk (ThinkPad / QEMU)"]
        P1["Part 1: EFI (FAT32 ESP, Limine BOOTX64.EFI, vmlinuz, initramfs.cpio)"]
        P2["Part 2: KIRI_BOOT (ext4, atomic boot.json)"]
        P3["Part 3: ROOT_A (ext4 read-only slot A)"]
        P4["Part 4: ROOT_B (ext4 read-only slot B)"]
        P5["Part 5: KIRI_STATE (ext4 rw: /var/lib/kiri state, PKI, audit, OCI store)"]
    end

    CTL -- "mTLS :7443 (length-prefixed JSON)" --> API
    PKI -. "issues viewer/operator/break-glass/admin certs" .-> CTL
    KUBECTL -- "TLS :6443" --> K3S
    BOOT --> NET
    BOOT --> AB
    API --> ENGINE
    ENGINE --> AB
    ENGINE --> OCI
    ENGINE --> K3S
    ENGINE --> HUD
    AB --> Disk
    NET --> OCI
```

---

## 3. Codebase Map & Ground-Truth Inventory

Every component in `kiri-linux` is organized into four Rust workspace crates (Rust 2024 edition, `lto = "fat"`, `panic = "abort"`, `unsafe_op_in_unsafe_fn = "deny"`, `clippy::all = "warn"` enforced as `-D warnings`), plus two standalone Python image builders and QEMU harnesses.

| Path | Lines | Responsibility |
|---|---:|---|
| [crates/kiri-node-config/src/lib.rs](../crates/kiri-node-config/src/lib.rs) | 588 | `kiri.node/v1` TOML schema, validation, secret redaction, semantic diffing, container resource & eBPF network policy structs |
| [crates/kiri-node-proto/src/lib.rs](../crates/kiri-node-proto/src/lib.rs) | 227 | Transport-agnostic 4-byte length-prefixed JSON wire protocol (`Request` / `Response`, `NodeStatus`, `BootState`, `Slot`, `HostTelemetry`) |
| [crates/kiri-node-proto/src/rbac.rs](../crates/kiri-node-proto/src/rbac.rs) | 317 | 4-role `ClientRole` (`viewer`, `operator`, `break-glass`, `admin`), exhaustive `op_name(&Request)` match, deny-by-default authorization |
| [crates/kiri-node-proto/src/tls.rs](../crates/kiri-node-proto/src/tls.rs) | 976 | PKI generation, role-tagged X.509 certs, zero-dependency strict DER parser, Ed25519/ECDSA-P256 rotation verification, `LiveServerTls`, atomic `0600` key persistence |
| [crates/kiri-node-ctl/src/main.rs](../crates/kiri-node-ctl/src/main.rs) | 329 | `kiri-node` operator CLI (`pki init`, `pki issue --role`, `pki rotate`, `status`, `config`, `diff`, `apply`, `confirm`, `logs`, `debug`, `stage-upgrade`, `rollback`, `reboot`, `kubeconfig`) |
| [crates/kiri-initd/src/main.rs](../crates/kiri-initd/src/main.rs) | 784 | PID 1 entrypoint, `NodeEngine`, mTLS accept loop with peer cert role extraction, audit log, background boot/SNTP/reconciler supervisor |
| [crates/kiri-initd/src/pid1.rs](../crates/kiri-initd/src/pid1.rs) | 336 | Early Linux mounts (`/proc`, `/sys`, `/dev`, `/dev/shm`, `/run`, `/tmp`, `/sys/fs/cgroup`, `/dev/pts`), GPT disk wait/mount, `rtnetlink` + DHCPv4 + WireGuard apply, SNTP clock sync, zombie reaper |
| [crates/kiri-initd/src/hw.rs](../crates/kiri-initd/src/hw.rs) | 436 | Dynamic GPT partition discovery via `/sys/class/block/*/uevent` (`PARTNAME=`), physical Ethernet NIC selection, `.ko`/`.ko.gz` module loader (`finit_module`/`init_module`) |
| [crates/kiri-initd/src/ebpf.rs](../crates/kiri-initd/src/ebpf.rs) | 1,287 | Pure-Rust `bpf(2)` loader, BPF instruction encoder, `BPF_PROG_TYPE_CGROUP_SKB` ingress/egress firewall, live `rx`/`tx`/`drop` array maps, static safety checks & unit-test BPF interpreter |
| [crates/kiri-initd/src/netlink.rs](../crates/kiri-initd/src/netlink.rs) | 789 | Pure-Rust `AF_NETLINK` `NETLINK_ROUTE` link/IPv4/route configuration and `NETLINK_GENERIC` WireGuard device/peer configuration |
| [crates/kiri-initd/src/dhcp.rs](../crates/kiri-initd/src/dhcp.rs) | 846 | Pure-Rust RFC 2131 DHCPv4 client (`DISCOVER` -> `OFFER` -> `REQUEST` -> `ACK`) over raw packet sockets with lease parsing |
| [crates/kiri-initd/src/ab.rs](../crates/kiri-initd/src/ab.rs) | 630 | `AbManager`, atomic `boot.json` state machine, slot staging & SHA-256 verification, boot-attempt counter, automatic rollback, read-only slot mount & `reboot(2)` |
| [crates/kiri-initd/src/k3s.rs](../crates/kiri-initd/src/k3s.rs) | 822 | Off-mutex versioned `k3s` download & GitHub `sha256sum-*.txt` verification, supervised child with capped backoff, kubeconfig server-URL rewriter |
| [crates/kiri-initd/src/container.rs](../crates/kiri-initd/src/container.rs) | 805 | Native Rust container runtime (`clone`/unshare PID+UTS+NS+IPC, `sethostname`, `pivot_root` with chroot fallback, gate-pipe cgroup join, log capture, restart policy supervisor) |
| [crates/kiri-initd/src/oci.rs](../crates/kiri-initd/src/oci.rs) | 468 | Pure-Rust OCI Distribution v2 client (anonymous Bearer token auth, multi-arch manifest index selection, streaming `ring` SHA-256 verification, atomic layer extraction) |
| [crates/kiri-initd/src/seccomp.rs](../crates/kiri-initd/src/seccomp.rs) | 389 | Fail-closed Linux capability bounding/ambient/inheritable drop (removing `CAP_SYS_CHROOT` etc.), `PR_SET_NO_NEW_PRIVS`, 22-syscall BPF seccomp filter |
| [crates/kiri-initd/src/cgroup.rs](../crates/kiri-initd/src/cgroup.rs) | 228 | Per-container cgroup v2 directory creation under `/sys/fs/cgroup/kiri/<name>`, `memory.max`, `cpu.max`, `pids.max` enforcement |
| [crates/kiri-initd/src/console.rs](../crates/kiri-initd/src/console.rs) | 185 | Live Visor Bot `/dev/tty0` ANSI HUD and pure-Rust `/proc/net/fib_trie` primary IPv4 parser |
| [crates/kiri-initd/src/telemetry.rs](../crates/kiri-initd/src/telemetry.rs) | 112 | Zero-dependency `/proc` and `/sys` reader (kernel version, arch, uptime, load average, CPU cores, memory, NIC operstate/MAC) |
| [crates/kiri-imgbuild/src/cmd/ab_disk.rs](../crates/kiri-imgbuild/src/cmd/ab_disk.rs) | - | Pure-Rust 4-partition A/B GPT disk builder (`kiri-imgbuild ab-disk`) + `--verify` CRC32/ext4/`debugfs` validator |
| [crates/kiri-imgbuild/src/cmd/thinkpad_usb.rs](../crates/kiri-imgbuild/src/cmd/thinkpad_usb.rs) | - | Pure-Rust 5-partition UEFI GPT USB builder (`kiri-imgbuild thinkpad-usb`: FAT32 VFAT LFN writer, pinned Limine `BOOTX64.EFI`, Alpine `linux-lts` APK extractor, initramfs cpio writer, PKI key isolation, `--verify`) |
| [scripts/boot-qemu.sh](../scripts/boot-qemu.sh) & [scripts/boot-uefi-x86_64.sh](../scripts/boot-uefi-x86_64.sh) | 186 | ARM64 and x86_64 OVMF UEFI QEMU boot harnesses |
| `examples/*.toml` & `assets/*.svg` | 144 | Sample node configs (`edge-node`, `qemu-node`, `qemu-k3s`, `thinkpad-node`) and Visor Bot brand SVGs |

---

## 4. Phase-by-Phase Engineering Chronology

We built Kiri Linux incrementally from a tested userspace state machine all the way to a physical ThinkPad booting from an external USB-C SSD. Every stage ended with real execution on a real Linux kernel before moving on.

### Stage 0: Workspace, Typed Config, Framed Protocol, and CLI (`f57fbc1`)

Before touching a kernel or initramfs, we locked down the contract between operator and node:

- `kiri-node-config` defined `kiri.node/v1` in TOML with explicit validation (non-empty hostname/image, minimum 15s rollback timeout, CIDR syntax checks, workload bounds), secret redaction (replacing WireGuard private keys and secret/token/password/key env vars with `<redacted>`), and a semantic diff engine (`ConfigDiff`) that automatically flags `reboot_required` on OS image changes and `rollback_armed` on image or network changes.
- `kiri-node-proto` defined a simple, zero-bloat framed RPC transport: a 4-byte big-endian length prefix (capped to prevent OOM DoS) followed by JSON-encoded `Request`/`Response` enums.
- `kiri-initd` ran first over a local Unix socket on macOS so the entire reconciler, transaction watchdog, and CLI (`kiri-node`) could be tested deterministically without booting a VM.

### Stage 1: Mutual TLS Transport & PKI (`1fbadb7`)

We eliminated unauthenticated network control from day one:

- Added `rcgen` and `rustls` (with `ring` crypto, zero OpenSSL C dependency) to `kiri-node-proto`.
- Built `kiri-node pki init` to mint a root CA, node server certificate (with configurable SANs for hostname, `localhost`, `127.0.0.1`, etc.), and client certificate.
- Enforced strict client certificate verification (`WebPkiClientVerifier`) on `kiri-initd --listen 0.0.0.0:7443`. Untrusted clients are rejected at the TLS handshake before a single protocol byte is read.

### Stage 2: First Real Linux Boot as PID 1 (`ae9ce57`)

This was the moment Kiri Linux became an actual operating system:

- Added `crates/kiri-initd/src/pid1.rs` to detect `std::process::id() == 1`, mount `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, `/dev/pts`, and `/sys/fs/cgroup`, bring up loopback and Ethernet, set hostname via `sethostname(2)`, and reap orphaned child processes with `waitpid(-1, WNOHANG)`.
- Cross-compiled `kiri-initd` from Apple Silicon macOS to a single statically linked `aarch64-unknown-linux-musl` binary using `cargo-zigbuild`.
- Packed `kiri-initd` as `/init` inside a tiny `newc` cpio initramfs alongside `/etc/kiri/node.toml` and `/etc/kiri/pki/*`, and booted it in `qemu-system-aarch64` against our custom Linux `6.18.58` kernel.
- From macOS, `kiri-node status --addr 127.0.0.1:17443` connected over mTLS directly to PID 1 inside the VM.

### Stage 3: Live Telemetry, Persistent State, Pure-Rust OCI Runtime, & Break-Glass (`0a3da35` - `f1e57c8`)

Next, we made the node genuinely useful without importing `dockerd`, `containerd`, or `runc`:

- **Live `/proc` + `/sys` telemetry (`0a3da35`):** Replaced hardcoded placeholders with real kernel reads (`telemetry.rs`) and mounted `/dev/vda` ext4 at `/var/lib/kiri` so config revisions, PKI, and audit logs survived reboot.
- **Pure-Rust OCI puller & container runtime (`9dd7f09`):** Implemented OCI Distribution v2 (`oci.rs`) over `ureq` + `rustls` + `flate2` + `tar` to pull multi-arch images (selecting `linux/arm64` or `linux/amd64` automatically), plus a minimal SNTP client (`time.cloudflare.com:123` -> `clock_settime`) because TLS certificate validation fails if a VM or board boots at epoch 1970. Built `container.rs` to unpack layers and run containers with captured logs exposed over mTLS (`kiri-node logs`).
- **Supervisor & audited break-glass (`d8b7fc0`):** Added restart policy enforcement (`always`, `on-failure`, `never`) and an audited, time-boxed `BreakGlassExec` RPC gated by `debug.break_glass_enabled` and `debug.max_ttl_secs`.
- **Non-blocking boot (`f1e57c8`):** Moved SNTP sync and container reconciliation into a background boot thread so the mTLS control listener binds immediately on boot, even when the machine is completely offline.

### Stage 4: The Four Production Hardening Pillars (`edb9147`)

At this point we had a working prototype, so we ran a structured parallel hardening pass across four pillars, reviewing every line and verifying each pillar live in QEMU:

#### Pillar 1: Container Hardening & Strict OCI SHA-256
- **`oci.rs`:** Added `HashingReader` using `ring::digest::SHA256`. Pinned manifests (`@sha256:...`), sub-manifests, config blobs, and every layer tar stream are cryptographically verified on the fly. A digest mismatch deletes `rootfs.tmp` and aborts before extraction completes.
- **`cgroup.rs`:** Creates `/sys/fs/cgroup/kiri/<name>` and writes `memory.max`, `cpu.max`, and `pids.max` *before* the container process executes, synchronized through a parent-to-child gate pipe so a fork bomb can never escape limits before being placed in its cgroup.
- **`seccomp.rs`:** Drops all unnecessary Linux capabilities across bounding, permitted, effective, inheritable, and ambient sets (explicitly failing closed without `CAP_SYS_CHROOT`), sets `PR_SET_NO_NEW_PRIVS`, and installs a 22-syscall BPF seccomp deny filter (`kexec_load`, `init_module`, `finit_module`, `bpf`, `mount`, `umount2`, `pivot_root`, `swapon`, `swapoff`, `reboot`, `ptrace`, `process_vm_readv/writev`, `userfaultfd`, `perf_event_open`, etc.).
- **`container.rs`:** Isolates every container in `CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWNS | CLONE_NEWIPC`, sets container hostname, and performs `pivot_root` with clean fallback, plus optional `read_only_rootfs`.

#### Pillar 2: mTLS RBAC & Zero-Downtime Certificate Rotation
- **`rbac.rs`:** Enforces a strict 4-role hierarchy (`viewer`, `operator`, `break-glass`, `admin`) with an exhaustive `match` over every `Request` variant so adding a future RPC forces an explicit authorization decision at compile time.
- **`tls.rs`:** Implemented a zero-dependency strict X.509 DER walker to extract client `CN` and role tags (`OU=kiri-role:<role>`) directly from the verified TLS peer certificate. Built `LiveServerTls` using an atomic `RwLock<Arc<ServerConfig>>` so `RotateNodeCert` verifies the new cert's Ed25519 or ECDSA-P256 cryptographic signature against the active CA, atomically writes the new key (`0600`) and cert with `fsync` on both temp file and parent directory, and hot-swaps the live TLS listener without dropping connections or restarting PID 1.

#### Pillar 3: Real A/B Immutable GPT Disk & Automatic Rollback
- **`ab.rs` & `kiri-imgbuild ab-disk` (`crates/kiri-imgbuild`):** Built a pure-Rust GPT image generator creating 4 aligned partitions (`KIRI_BOOT`, `ROOT_A`, `ROOT_B`, `KIRI_STATE`) with protective MBR, primary and backup GPT headers, CRC32 checksums, and `boot.json` holding `slot_a_sha256`.
- **Live 3-boot power-cut verification:** We verified automatic rollback end-to-end in ARM64 QEMU:
  1. **Boot 1:** Staged an upgrade to Slot B (`kiri-node stage-upgrade`) and rebooted.
  2. **Boot 2:** Booted Slot B as an unconfirmed trial (`attempts = 1/1`), then killed QEMU abruptly with `SIGTERM` (simulating a broken update / sudden power loss without confirming).
  3. **Boot 3:** `AbManager::on_boot()` detected the exhausted trial attempt, automatically rolled back to committed Slot A, persisted the rollback atomically to `boot.json`, and wrote an `AB_BOOT_ROLLBACK` entry to the audit log.

#### Pillar 4: Opt-In `k3s` Supervisor & Remote `kubeconfig`
- **`k3s.rs`:** When `[workloads.kubernetes] enabled = true`, downloads the exact versioned `k3s` binary (`arm64` or `amd64`) off the `NodeEngine` mutex so mTLS RPCs remain responsive during the download, verifies its SHA-256 against GitHub's official `sha256sum-*.txt`, runs `k3s server` / `agent` under a capped restart backoff (`1s` to `60s`), and exposes `GetKubeconfig` (rewriting `127.0.0.1` to the node's reachable address while preserving YAML formatting).
- Verified live in ARM64 QEMU: `v1.31.4+k3s1` downloaded, verified, booted `kube-apiserver`, exported `kubeconfig` over mTLS, and authenticated `kubectl get nodes` directly from macOS.

### Stage 5: Pure-Rust Modern Linux Networking (`8f1b2bf`)

Rather than shelling out to `ip`, `iptables`, `dhclient`, or `wg`, we built Kiri Linux's entire networking plane natively in Rust directly over Linux kernel APIs:

- **`ebpf.rs` (1,287 lines):** Raw `bpf(2)` syscall wrapper, BPF bytecode encoder, and `BPF_PROG_TYPE_CGROUP_SKB` ingress/egress program generator with per-cgroup `BPF_MAP_TYPE_ARRAY` counters (`rx_packets`, `rx_bytes`, `tx_packets`, `tx_bytes`, `drop_packets`). Includes static safety checks (forward-only jumps, no frame-pointer clobbering, null check after every map lookup) and a built-in Rust BPF interpreter that unit-tests ALLOW and DENY verdicts on macOS before touching Linux. Verified live on both Linux `6.18.58` ARM64 (`ebpf(rx=20p/1128B tx=16p/1912B drop=0)`) and Linux `6.12.120` x86_64 (`ebpf(rx=14p/724B tx=10p/1068B drop=0)`).
- **`netlink.rs` (789 lines):** Pure-Rust `NETLINK_ROUTE` client to resolve interface indices, bring links `UP`, assign IPv4 CIDR addresses, and install default routes, plus `NETLINK_GENERIC` (`wireguard` family) to create and configure `wg0` interfaces and peers.
- **`dhcp.rs` (846 lines):** Pure-Rust RFC 2131 DHCPv4 state machine (`DISCOVER` -> `OFFER` -> `REQUEST` -> `ACK`) parsing subnet mask, gateway, DNS servers, and lease time without any external DHCP client binary.

### Stage 6: Bare-Metal ThinkPad x86_64 UEFI Boot & Visor Bot Console HUD (`8f1b2bf`, `db41e96`, `23f7a38`)

To move Kiri Linux off VMs onto real laptop hardware:

- **`hw.rs` (436 lines):** Eliminated hardcoded `/dev/vda*` paths. Scans `/sys/class/block/*/uevent` for `PARTNAME=` (`KIRI_BOOT`, `ROOT_A`, `ROOT_B`, `KIRI_STATE`) so one binary boots identically from virtio (`vda`), NVMe (`nvme0n1p*`), SATA/USB (`sda*`), or eMMC (`mmcblk0p*`). Discovers the primary physical Ethernet NIC (`eth*` / `en*`, preferring active carrier and ignoring virtual/tunnel prefixes) and loads `.ko` / `.ko.gz` modules in dependency order via `finit_module(2)` / `init_module(2)`.
- **`kiri-imgbuild thinkpad-usb` (`crates/kiri-imgbuild`):** A self-contained, zero-root pure-Rust builder that downloads and verifies Alpine `linux-lts 6.12.120` + Limine `BOOTX64.EFI`, extracts 55 ThinkPad/USB-C/QEMU modules with full `modules.dep` dependency resolution (`nvme`, `ahci`, `uas`, `usb-storage`, `xhci-pci`, `ext4`, `overlay`, `e1000e`, `igb`, `igc`, `r8169`, `r8152`, `cdc_ether`, `ax88179_178a`, `simpledrm`, `usbhid`), writes a valid FAT32 filesystem with VFAT Long File Names (LFN) purely in Rust, builds the 5-partition GPT image (`EFI`, `KIRI_BOOT`, `ROOT_A`, `ROOT_B`, `KIRI_STATE`), isolates operator keys strictly to `dist/pki-thinkpad/` on the build host (never packing `ca.key` or `client.key` into the boot image), and validates every header, CRC32, FAT copy, cpio entry, and `boot.json` digest under `--verify`.
- **`console.rs` (185 lines):** Renders the live Visor Bot (Emblem G) ANSI console HUD to `/dev/tty0` every 2 seconds, reading the host's active non-loopback IPv4 directly from `/proc/net/fib_trie`.
- **Real physical ThinkPad boot:** We flashed `dist/kiri-thinkpad-x86_64.img` (`2048 MiB`) to a 1 TB SanDisk Extreme USB-C SSD (`348.8 MB/s`, byte-for-byte SHA-256 verified), disabled Secure Boot on the ThinkPad, selected the SSD in `F12`, and booted Kiri Linux straight onto the physical ThinkPad display on the first try.
- **Critical product correction from physical boot:** Booting the ThinkPad offline immediately exposed an architectural UX flaw in our sample config: `examples/thinkpad-node.toml` still carried `image = "ghcr.io/kiri/linux:0.1.0"` and a demo `hello-web` (`busybox:latest`) container that tried to pull from `registry-1.docker.io` on an offline machine. We immediately cleaned up `thinkpad-node.toml` and `console.rs` so a stock boot displays `Kiri Linux 0.2.0`, runs zero containers by default, requires zero internet, and hides the workloads section until the user opts in.

### Stage 7: The Desktop Profile Experiment (Archived on `archive/desktop-profile`)

We also prototyped a full immutable Wayland Desktop Profile (`1405f8e` - `a11ccf7`) directly on top of `kiri-initd` (zero `systemd`):

- Built `kiri-desktop` (10 curated themes, custom `.toml` theme loader, pure-Rust SDF Visor Bot PNG wallpaper renderer, and single-source-of-truth config compiler generating `niri`, `sway`, `fuzzel`, `foot`, `ghostty`, and GTK configs).
- Built `kiri-shell` (`1.14 MB` static pure-Rust Wayland Layer-Shell UI using `tiny-skia`, `fontdue`, and `wayland-client` rendering the wallpaper, floating top pill bar, interactive Control Center, Visor Bot toast, and bottom pill dock).
- Built both an x86_64 Arch-based Niri image (156 ThinkPad drivers, tested on physical ThinkPad) and a native Apple Silicon `aarch64` HVF Debian-based image (`sway` + Chromium + Thunar + Fuzzel + Foot) that booted to a live interactive 1280x800 macOS window in ~3 seconds.
- **Why we archived it (`ec18110`):** That experiment proved the core OS could drive a full graphical workstation, and it surfaced a critical core OS bug (`/dev/shm` missing in `pid1.rs`). However, keeping Kiri Linux focused on an unbreakable, Talos-class server and workload OS core first is the stronger engineering sequence. All desktop code remains cleanly preserved on `archive/desktop-profile` (`a11ccf7`) while `main` stays lean (`193/193` tests, zero GUI dependencies).

---

## 5. Real-World Bugs & Systems Engineering Postmortems

Every non-trivial bug we encountered came from testing against real Linux kernels and real hardware rather than mocks. These eight fixes hardened Kiri Linux significantly:

| # | Symptom Observed | Root Cause | Permanent Fix |
|---|---|---|---|
| 1 | Killing QEMU with `SIGTERM` during the A/B power-cut test left a 0-byte `node.toml`, causing PID 1 exit and kernel panic on next boot. | Ext4 delayed allocation flushed the directory entry before file data hit disk after `rename(2)`. | Added `sync_all()` on temp files *and* parent directories in `persist_config()`, `append_audit()`, `tls::write_atomic()`, and PKI seeding, plus automatic fallback to `/etc/kiri/node.toml` and `/etc/kiri/pki` on parse/load errors. |
| 2 | `BPF_PROG_DETACH` returned `EINVAL` when detaching cgroup eBPF programs on container stop. | `BPF_F_ALLOW_MULTI` attachments require `attach_bpf_fd` set to the exact program fd during detach. | Updated `ebpf::sys::detach` to pass `attach_bpf_fd: prog_fd as u32`, and fast-pathed `BPF_PROG_LOAD` with `log_level: 0` (retrying `log_level: 1` only on verifier failure). |
| 3 | Early ThinkPad image builder packed `ca.key` and `client.key` into initramfs. | Copying the whole PKI directory leaked CA and operator signing keys onto boot media. | Split host operator PKI (`dist/pki-thinkpad/`) from node boot bundle (`ca.crt`, `node.crt`, `node.key` only) and added negative assertions in `--verify` failing the build if `ca.key` or `client.key` appear in the cpio archive. |
| 4 | Booting Alpine `linux-lts 6.12` in x86_64 QEMU TCG with `-cpu max` hit a kernel `int3` Oops in `sched_clock`. | TCG emulation of newer CPUID/TSC features advertised by `-cpu max` triggered a guest kernel trap. | Switched x86_64 QEMU harness to `-cpu qemu64`. |
| 5 | External USB-C SSD enumeration risked losing the race against internal ThinkPad NVMe at boot. | `wait_for_disks()` originally bailed after `400ms` if any unpartitioned fallback disk (`/dev/nvme0n1`) existed, before USB 3.x (`xhci-pci` -> `uas` -> `sd_mod`) finished probing. | Extended `PARTITION_WAIT_MAX` to `6000ms` (returning immediately on the first 50ms tick once `KIRI_STATE` appears) and disabled early legacy fallback when `/lib/modules` is present. |
| 6 | Wayland compositors logged `Failed to allocate shm file for keymap` and ignored keyboard input. | `pid1.rs` mounted `/dev`, `/run`, and `/tmp`, but never mounted a `tmpfs` at `/dev/shm` (`01777`), causing POSIX `shm_open(3)` to fail. | Mounted `tmpfs` at `/dev/shm` and set explicit `01777` permissions on `/dev/shm` and `/tmp` in `pid1::bootstrap_early()`. |
| 7 | `systemd-udevd` exited silently when started inside `/sysroot` chroot, leaving `/run/udev/data` empty. | `systemd` 256+ compares `/` inode against `/proc/1/root` and skips execution inside chroot unless overridden. | Passed `SYSTEMD_IGNORE_CHROOT=1` to `udevd`/`udevadm` (immediately populating `168`-`184` udev entries). |
| 8 | Bare-metal GPU/Wi-Fi drivers (`i915`, `iwlwifi`) could miss firmware blobs if loaded from early initramfs. | Kernel firmware loading checks `/lib/firmware` synchronously during module init, before `ROOT_A` is mounted. | Documented and implemented the two-stage module split: early storage/USB/Ethernet in `/lib/modules`, firmware-backed drivers loaded after `/lib/firmware` is bound. |
| 9 | Live 3-boot A/B rollback chaos test rolled back Slot B to Slot A `0.5s` after boot instead of waiting `90s`. | PID 1 computed the trial watchdog deadline from wall-clock `SystemTime::now()` at epoch `0`; half a second later SNTP jumped `CLOCK_REALTIME` to `2026`, making the watchdog believe 56 years had elapsed. | Switched both the trial watchdog (`trial_deadline`) and break-glass session TTLs (`expires_at`) in `kiri-initd` to monotonic `std::time::Instant` (`CLOCK_MONOTONIC`) and added regression test `watchdog_ignores_wall_clock_sntp_jump`. |

---

## 6. Security Model & Defense in Depth

Kiri Linux treats every layer as a distinct security boundary:

| Boundary | Mechanism | Implementation |
|---|---|---|
| **Attack surface** | No `systemd`, no `sshd`, no interactive login shell, no `dockerd`, no runtime package manager | Static `musl` `kiri-initd` PID 1 ([pid1.rs](../crates/kiri-initd/src/pid1.rs)) |
| **Transport & auth** | Mandatory mutual TLS 1.2/1.3 (`rustls` + `ring`), CA-verified client certs, zero-downtime rotation with Ed25519/ECDSA-P256 signature verification | [tls.rs](../crates/kiri-node-proto/src/tls.rs) |
| **Authorization** | 4-role RBAC (`viewer`, `operator`, `break-glass`, `admin`) extracted from verified X.509 DER, exhaustive deny-by-default match per RPC | [rbac.rs](../crates/kiri-node-proto/src/rbac.rs) |
| **Accountability** | Every mutation, RBAC denial, cert rotation, upgrade, rollback, and break-glass exec appended and fsynced to the persistent audit log | [main.rs](../crates/kiri-initd/src/main.rs) |
| **Supply chain** | Streaming `ring` SHA-256 verification of OCI manifests, configs, layers, `k3s` binaries, Alpine `APKINDEX` SHA-1, and `ROOT_A` slot digests | [oci.rs](../crates/kiri-initd/src/oci.rs), [k3s.rs](../crates/kiri-initd/src/k3s.rs), [ab.rs](../crates/kiri-initd/src/ab.rs) |
| **Workload isolation** | PID/UTS/NS/IPC namespaces, `pivot_root`, cgroups v2 (`memory.max`/`cpu.max`/`pids.max`) via gate pipe, fail-closed cap drop, `NO_NEW_PRIVS`, 22-syscall seccomp BPF | [container.rs](../crates/kiri-initd/src/container.rs), [cgroup.rs](../crates/kiri-initd/src/cgroup.rs), [seccomp.rs](../crates/kiri-initd/src/seccomp.rs) |
| **Network enforcement** | Per-container `BPF_PROG_TYPE_CGROUP_SKB` ingress/egress firewall & live telemetry counters directly in kernel space | [ebpf.rs](../crates/kiri-initd/src/ebpf.rs) |
| **Upgrade resilience** | Atomic `boot.json`, dual `ROOT_A`/`ROOT_B` GPT partitions, trial-boot attempt limit, automatic rollback to last committed slot | [ab.rs](../crates/kiri-initd/src/ab.rs) |

---

## 7. Build, Verification, & Multi-Agent Workflow

Developing a bare-metal Linux OS from an Apple Silicon Mac required a disciplined cross-build and verification pipeline:

1. **Cross-compilation without Linux build VMs:** `cargo-zigbuild` compiles static `aarch64-unknown-linux-musl` and `x86_64-unknown-linux-musl` binaries natively on macOS in seconds, with `cargo test` and `cargo clippy --all-targets -- -D warnings` verifying pure logic (DER parsing, RBAC matrices, BPF instruction encoding/interpretation, DHCP packet codecs, Netlink message builders, A/B rollback state machine, HUD rendering) on the host.
2. **Rootless disk image construction:** Both `kiri-imgbuild ab-disk` and `kiri-imgbuild thinkpad-usb` in [crates/kiri-imgbuild](../crates/kiri-imgbuild) construct protective MBR, primary/backup GPT tables with CRC32, VFAT LFN FAT32 ESPs, `newc` cpio initramfs archives, and ext4 partitions (`mkfs.ext4 -d`) completely unprivileged, followed by automated `--verify` read-back checks.
3. **Parallel builder + independent review + live kernel verification:** Large orthogonal pillars (Container hardening, mTLS RBAC, A/B GPT rollback, `k3s`, eBPF/Netlink/DHCP, ThinkPad UEFI) were built in parallel with strictly disjoint file ownership, reviewed line-by-line for security and edge cases, integrated into `main.rs`, and proven live inside QEMU ARM64, QEMU x86_64 OVMF UEFI, and physical ThinkPad hardware before committing.

---

## 8. Current Baseline & Core OS Roadmap

On `main`, Kiri Linux Core is clean, verified (`196/196` Rust unit tests, `0` warnings, and `8/8` automated live-kernel conformance and chaos suites in [test-conformance.py](../scripts/test-conformance.py)), and boots both ARM64 VMs and bare-metal x86_64 UEFI hardware. The next five core OS pillars build directly on this foundation:

1. **Multi-view interactive `/dev/tty0` Console Dashboard (Talos-style TUI):** Upgrade [console.rs](../crates/kiri-initd/src/console.rs) with keyboard-navigable views (`F1` System Overview with live CPU/RAM/NIC/eBPF meters, `F2` Live Logs & Audit Stream, `F3` Network/DHCP/Static IP Configuration, `F4` Disk & A/B Slot Inspector) directly from Rust PID 1.
2. **Cryptographic `erofs` + `dm-verity` rootfs & real OTA A/B upgrades:** Replace plain ext4 slot images with read-only `erofs` + `dm-verity` Merkle trees, and wire `StageUpgrade` to pull, verify, and stream signed OS slot images into the standby partition with automatic rollback.
3. **Bare-metal disk installer (`kiri-node install --disk /dev/nvme0n1`):** Install Kiri Linux from USB directly onto internal NVMe/SATA storage and auto-expand `KIRI_STATE` to claim the full disk.
4. **Per-container `CLONE_NEWNET` + L4 port eBPF firewall + live WireGuard mesh:** Give each container an isolated network namespace + `veth` bridge via `netlink.rs`, enforce `deny_egress_ports` / `allow_ingress_ports` at L4 in `ebpf.rs`, and bring up live encrypted WireGuard node-to-node meshes.
5. **Native KVM microVMs (`[workloads.vms.*]`):** Execute KVM microVMs natively via `kiri-vmm` alongside OCI containers and optional `k3s`, fulfilling Kiri Linux's vision as a unified immutable workload host.
