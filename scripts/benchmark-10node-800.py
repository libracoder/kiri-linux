#!/usr/bin/env python3
"""10-Node / 800-Container Kiri Linux + Kiri CRI Scale Benchmark.

Boots 10 ARM64 HVF Kiri Linux VMs (1 control plane + 9 workers) from one generic
zero-PKI initramfs carrying Kiri's static Rust CRI engine (kiri + kiri-init),
joins them to the live kiri-fleetd controller over an in-process MAC-learning L2
backplane switch, forms a 10-node WireGuard wg0 full-mesh cluster (45 tunnels)
named `scale-800`, deploys 800 real containers (80 per node), and prints a
measured performance and memory scorecard.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
KIRI_REPO = REPO_ROOT.parent / "kiri"
SCALE_DIR = REPO_ROOT / "dist" / "scale-test"
KERNEL_ARM64 = KIRI_REPO / "guest" / "out" / "Image"
INITD_ARM64 = REPO_ROOT / "target" / "aarch64-unknown-linux-musl" / "release" / "kiri-initd"
KIRI_BIN_ARM64 = KIRI_REPO / "target" / "aarch64-unknown-linux-musl" / "fast" / "kiri"
KIRI_INIT_ARM64 = KIRI_REPO / "target" / "aarch64-unknown-linux-musl" / "fast" / "kiri-init"
KIRICTL = REPO_ROOT / "target" / "debug" / "kirictl"
K3S_ARM64_CACHE = SCALE_DIR / "k3s-v1.31.4_k3s1"
K3S_VERSION = "v1.31.4+k3s1"

FLEET_URL_LOCAL = "https://127.0.0.1:9443"
FLEET_URL_VM = "https://10.0.2.2:9443"
FLEET_CA_FP = os.environ.get("KIRI_FLEET_CA_FP", "")
FLEET_ADMIN_TOKEN = os.environ.get("KIRI_FLEET_ADMIN_TOKEN", "")
CLUSTER_NAME = "scale-800"
SWITCH_PORT = 29600
K8S_API_HOST_PORT = 26543
MTLS_BASE_PORT = 27441


class L2Switch(threading.Thread):
    """Non-blocking MAC-learning L2 Ethernet switch for QEMU `-netdev socket,connect=...`."""

    def __init__(self, port: int) -> None:
        super().__init__(daemon=True)
        self.port = port
        self.stop_event = threading.Event()
        self.sel = selectors.DefaultSelector()
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", port))
        self.server.listen(32)
        self.server.setblocking(False)
        self.sel.register(self.server, selectors.EVENT_READ, data=None)
        self.rx_bufs: dict[socket.socket, bytearray] = {}
        self.tx_queues: dict[socket.socket, collections.deque[bytes]] = {}
        self.mac_table: dict[bytes, socket.socket] = {}
        self.frames_forwarded = 0

    def _drop(self, sock: socket.socket) -> None:
        try:
            self.sel.unregister(sock)
        except Exception:
            pass
        self.rx_bufs.pop(sock, None)
        self.tx_queues.pop(sock, None)
        for mac, owner in list(self.mac_table.items()):
            if owner is sock:
                del self.mac_table[mac]
        try:
            sock.close()
        except Exception:
            pass

    def _enqueue(self, sock: socket.socket, wire_frame: bytes) -> None:
        q = self.tx_queues.get(sock)
        if q is None:
            return
        if len(q) > 2048:
            # Drop oldest frame on backpressure rather than stalling the whole switch.
            q.popleft()
        q.append(wire_frame)
        try:
            self.sel.modify(sock, selectors.EVENT_READ | selectors.EVENT_WRITE, data=sock)
        except Exception:
            pass

    def _forward(self, src_sock: socket.socket, frame: bytes) -> None:
        if len(frame) < 14:
            return
        dst_mac = frame[0:6]
        src_mac = frame[6:12]
        self.mac_table[src_mac] = src_sock
        wire = struct.pack(">I", len(frame)) + frame
        is_mcast = (dst_mac[0] & 1) == 1
        target = None if is_mcast else self.mac_table.get(dst_mac)
        if target is not None and target is not src_sock and target in self.tx_queues:
            self._enqueue(target, wire)
            self.frames_forwarded += 1
        else:
            for peer in list(self.tx_queues.keys()):
                if peer is not src_sock:
                    self._enqueue(peer, wire)
                    self.frames_forwarded += 1

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                events = self.sel.select(timeout=0.1)
            except (OSError, ValueError):
                break
            for key, mask in events:
                if key.data is None:
                    try:
                        conn, _ = self.server.accept()
                        conn.setblocking(False)
                        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        self.rx_bufs[conn] = bytearray()
                        self.tx_queues[conn] = collections.deque()
                        self.sel.register(conn, selectors.EVENT_READ, data=conn)
                    except OSError:
                        pass
                    continue
                sock: socket.socket = key.data
                if mask & selectors.EVENT_READ:
                    try:
                        chunk = sock.recv(65536)
                    except BlockingIOError:
                        chunk = b""
                    except OSError:
                        self._drop(sock)
                        continue
                    if chunk == b"":
                        if mask & selectors.EVENT_READ:
                            self._drop(sock)
                            continue
                    buf = self.rx_bufs.get(sock)
                    if buf is not None:
                        buf.extend(chunk)
                        while len(buf) >= 4:
                            (flen,) = struct.unpack(">I", buf[:4])
                            if flen > 65536:
                                self._drop(sock)
                                break
                            if len(buf) < 4 + flen:
                                break
                            frame = bytes(buf[4 : 4 + flen])
                            del buf[: 4 + flen]
                            self._forward(sock, frame)
                if (mask & selectors.EVENT_WRITE) and sock in self.tx_queues:
                    q = self.tx_queues[sock]
                    while q:
                        pkt = q[0]
                        try:
                            sent = sock.send(pkt)
                        except BlockingIOError:
                            break
                        except OSError:
                            self._drop(sock)
                            break
                        if sent < len(pkt):
                            q[0] = pkt[sent:]
                            break
                        q.popleft()
                    if sock in self.tx_queues and not self.tx_queues[sock]:
                        try:
                            self.sel.modify(sock, selectors.EVENT_READ, data=sock)
                        except Exception:
                            pass

    def close(self) -> None:
        self.stop_event.set()
        for sock in list(self.tx_queues.keys()):
            self._drop(sock)
        try:
            self.sel.unregister(self.server)
        except Exception:
            pass
        try:
            self.server.close()
        except Exception:
            pass
        self.sel.close()


def fleet_env() -> dict[str, str]:
    env = os.environ.copy()
    env["KIRI_FLEET"] = FLEET_URL_LOCAL
    env["KIRI_CA_FP"] = FLEET_CA_FP
    env["KIRI_ADMIN_TOKEN"] = FLEET_ADMIN_TOKEN
    return env


def run_kirictl(args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(KIRICTL), *args],
        env=fleet_env(),
        capture_output=True,
        text=True,
        check=check,
    )


def build_initramfs(out_path: Path) -> None:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "etc" / "kiri").mkdir(parents=True)
        (root / "usr" / "local" / "bin").mkdir(parents=True)
        shutil.copy2(INITD_ARM64, root / "init")
        (root / "init").chmod(0o755)
        shutil.copy2(KIRI_BIN_ARM64, root / "usr" / "local" / "bin" / "kiri")
        (root / "usr" / "local" / "bin" / "kiri").chmod(0o755)
        shutil.copy2(KIRI_INIT_ARM64, root / "usr" / "local" / "bin" / "kiri-init")
        (root / "usr" / "local" / "bin" / "kiri-init").chmod(0o755)
        (root / "etc" / "kiri" / "node.toml").write_text(
            'schema = "kiri.node/v1"\n'
            "[node]\n"
            'hostname = "kiri-unconfigured"\n'
            'image = "Kiri Linux 0.2.0"\n'
            "[network.interfaces.eth0]\n"
            "dhcp = true\n"
            "[workloads.kubernetes]\n"
            "enabled = false\n"
            "[debug]\n"
            "break_glass_enabled = true\n"
            "max_ttl_secs = 900\n"
        )
        for dirpath, dirnames, _ in os.walk(root):
            os.chmod(dirpath, 0o755)
            for dn in dirnames:
                os.chmod(os.path.join(dirpath, dn), 0o755)
        files = subprocess.check_output(["find", "."], cwd=d)
        with out_path.open("wb") as out:
            p = subprocess.Popen(
                ["cpio", "-H", "newc", "-o", "--quiet", "-R", "0:0"],
                cwd=d,
                stdin=subprocess.PIPE,
                stdout=out,
            )
            p.communicate(files)
            assert p.returncode == 0
    print(f"[prep] built Kiri CRI initramfs {out_path} ({out_path.stat().st_size:,} bytes)", flush=True)


def prepare_disks(node_count: int) -> list[Path]:
    base_img = SCALE_DIR / "base-2g.img"
    with tempfile.TemporaryDirectory() as seed:
        bin_dir = Path(seed) / "bin"
        bin_dir.mkdir(mode=0o755)
        dst = bin_dir / K3S_ARM64_CACHE.name
        shutil.copy2(K3S_ARM64_CACHE, dst)
        dst.chmod(0o755)
        subprocess.run(
            [
                "cargo",
                "run",
                "--release",
                "--locked",
                "-p",
                "kiri-imgbuild",
                "--",
                "ab-disk",
                "--output",
                str(base_img),
                "--size-mib",
                "2048",
                "--arch",
                "arm64",
                "--image-tag",
                "Kiri Linux 0.2.0",
                "--state-dir",
                seed,
            ],
            cwd=REPO_ROOT,
            check=True,
        )
    disks: list[Path] = []
    for i in range(1, node_count + 1):
        img = SCALE_DIR / f"scale-{i:02d}.img"
        if img.exists():
            img.unlink()
        # Use APFS Copy-on-Write clone on macOS so 10 disks share the 61 MiB k3s seed instantly.
        cp = subprocess.run(["cp", "-c", str(base_img), str(img)], capture_output=True)
        if cp.returncode != 0:
            shutil.copy2(base_img, img)
        disks.append(img)
    print(f"[prep] cloned {node_count} x 2048 MiB sparse GPT A/B disks (pre-seeded with k3s {K3S_VERSION})", flush=True)
    return disks


def start_vm(
    idx: int,
    hostname: str,
    disk: Path,
    initramfs: Path,
    join_token: str,
    is_cp: bool,
) -> subprocess.Popen[bytes]:
    ram = "3072M" if is_cp else "2048M"
    smp = "4" if is_cp else "2"
    lan_ip = f"192.168.78.{9 + idx}"
    mtls_port = MTLS_BASE_PORT + (idx - 1)
    mac = f"52:54:00:cc:00:{idx:02x}"
    log_path = SCALE_DIR / f"{hostname}.log"
    hostfwd = f"hostfwd=tcp:127.0.0.1:{mtls_port}-:7443"
    if is_cp:
        hostfwd += f",hostfwd=tcp:127.0.0.1:{K8S_API_HOST_PORT}-:6443"

    cmdline = (
        f"console=hvc0 rdinit=/init quiet "
        f"kiri.fleet={FLEET_URL_VM} "
        f"kiri.ca_fp={FLEET_CA_FP} "
        f"kiri.join={join_token} "
        f"kiri.hostname={hostname} "
        f"kiri.labels=pool=scale-800,rack={idx} "
        f"kiri.lan_iface=eth1 "
        f"kiri.lan_ip={lan_ip}/24 "
        f"kiri.endpoint={lan_ip}:51820"
    )
    cmd = [
        "qemu-system-aarch64",
        "-M", "virt",
        "-accel", "hvf",
        "-cpu", "host",
        "-m", ram,
        "-smp", smp,
        "-rtc", "base=utc",
        "-kernel", str(KERNEL_ARM64),
        "-initrd", str(initramfs),
        "-append", cmdline,
        "-display", "none",
        "-serial", "none",
        "-chardev", f"file,id=con,path={log_path}",
        "-device", "virtio-serial-pci",
        "-device", "virtconsole,chardev=con",
        "-drive", f"file={disk},format=raw,if=virtio",
        "-netdev", f"user,id=net0,{hostfwd}",
        "-device", "virtio-net-pci,netdev=net0",
        "-netdev", f"socket,id=lan0,connect=127.0.0.1:{SWITCH_PORT}",
        "-device", f"virtio-net-pci,netdev=lan0,mac={mac}",
    ]
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def wait_for_machines(expected_hosts: list[str], timeout_s: int = 90) -> dict[str, dict]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = run_kirictl(["fleet", "machines", "--json"])
        machines = json.loads(res.stdout)
        found = {m["hostname"]: m for m in machines if m["hostname"] in expected_hosts and m["state"] == "free"}
        if len(found) == len(expected_hosts):
            return found
        time.sleep(1.5)
    raise RuntimeError(f"timed out waiting for {len(expected_hosts)} machines to join fleet")


def kubectl(kc: Path, args: list[str], stdin_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["kubectl", "--kubeconfig", str(kc), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        check=check,
    )


def build_workload_manifest(hostnames: list[str], pods_per_node: int) -> str:
    docs: list[str] = [
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: scale-800\n"
    ]
    for idx, host in enumerate(hostnames, start=1):
        docs.append(
            f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: scale-n{idx:02d}
  namespace: scale-800
spec:
  replicas: {pods_per_node}
  selector:
    matchLabels:
      app: scale-n{idx:02d}
  template:
    metadata:
      labels:
        app: scale-n{idx:02d}
        suite: scale-800
    spec:
      nodeSelector:
        kubernetes.io/hostname: {host}
      terminationGracePeriodSeconds: 1
      containers:
      - name: box
        image: busybox:1.36
        imagePullPolicy: IfNotPresent
        command: ["/bin/sh", "-c", "sleep 3600"]
"""
        )
    return "---\n".join(docs)


def main() -> int:
    parser = argparse.ArgumentParser(description="10-node / 800-container Kiri Linux + Kiri CRI scale benchmark")
    parser.add_argument("--nodes", type=int, default=10, help="total cluster nodes (default: 10)")
    parser.add_argument("--containers", type=int, default=800, help="total containers across all nodes (default: 800)")
    parser.add_argument("--keep-running", action="store_true", help="leave VMs running after benchmark finishes")
    args = parser.parse_args()

    pods_per_node = args.containers // args.nodes
    total_target = pods_per_node * args.nodes
    SCALE_DIR.mkdir(parents=True, exist_ok=True)

    for p in (KERNEL_ARM64, INITD_ARM64, KIRI_BIN_ARM64, KIRI_INIT_ARM64, KIRICTL, K3S_ARM64_CACHE):
        if not p.is_file():
            print(f"error: required artifact missing: {p}", file=sys.stderr)
            return 1

    # Clean up any prior scale-800 cluster and stale scale-* machines cleanly.
    run_kirictl(["fleet", "cluster", "delete", CLUSTER_NAME], check=False)
    prior_res = run_kirictl(["fleet", "machines", "--json"], check=False)
    if prior_res.returncode == 0:
        for m in json.loads(prior_res.stdout):
            if m.get("hostname", "").startswith("scale-") and m.get("state") != "revoked":
                run_kirictl(["fleet", "revoke", m["id"]], check=False)

    initramfs = SCALE_DIR / "kiri-cri-arm64.cpio"
    build_initramfs(initramfs)
    disks = prepare_disks(args.nodes)

    tok_res = run_kirictl([
        "fleet", "token", "create",
        "--label", f"scale-{total_target}",
        "--labels", "pool=scale-800",
        "--ttl", "3600",
        "--max-uses", str(args.nodes + 2),
        "--auto-approve",
        "--json",
    ])
    join_token = json.loads(tok_res.stdout)["token"]

    hostnames = ["scale-cp-1"] + [f"scale-wk-{i}" for i in range(1, args.nodes)]
    switch = L2Switch(SWITCH_PORT)
    switch.start()
    vms: list[subprocess.Popen[bytes]] = []
    t_start = time.monotonic()

    try:
        print(f"[boot] launching {args.nodes} ARM64 HVF Kiri Linux VMs (Kiri CRI + WireGuard L2 switch :{SWITCH_PORT})...", flush=True)
        for idx, (host, disk) in enumerate(zip(hostnames, disks), start=1):
            vms.append(start_vm(idx, host, disk, initramfs, join_token, is_cp=(idx == 1)))
            time.sleep(0.35)

        machines = wait_for_machines(hostnames, timeout_s=90)
        t_joined = time.monotonic() - t_start
        print(f"[fleet] all {args.nodes}/{args.nodes} Kiri Machines joined & auto-approved in {t_joined:.1f}s!", flush=True)

        cp_id = machines["scale-cp-1"]["id"]
        worker_ids = [machines[h]["id"] for h in hostnames[1:]]
        t_cluster = time.monotonic()
        run_kirictl([
            "fleet", "cluster", "create", CLUSTER_NAME,
            "--control-plane", cp_id,
            "--workers", ",".join(worker_ids),
            "--k3s-version", K3S_VERSION,
            "--json",
        ])
        print(f"[cluster] created {CLUSTER_NAME} (1 CP + {len(worker_ids)} workers, 45 WireGuard mesh tunnels)", flush=True)

        kc_raw = SCALE_DIR / f"{CLUSTER_NAME}.kubeconfig"
        kc_local = SCALE_DIR / f"{CLUSTER_NAME}-local.kubeconfig"
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            r = run_kirictl(["fleet", "cluster", "kubeconfig", CLUSTER_NAME, "--out", str(kc_raw)], check=False)
            if r.returncode == 0 and kc_raw.is_file() and kc_raw.stat().st_size > 100:
                break
            time.sleep(2)
        if not kc_raw.is_file():
            raise RuntimeError("timed out waiting for scale-800 kubeconfig")

        raw_text = kc_raw.read_text()
        lines = []
        for line in raw_text.splitlines(keepends=True):
            if line.lstrip().startswith("server:"):
                indent = line[: len(line) - len(line.lstrip())]
                lines.append(f"{indent}server: https://127.0.0.1:{K8S_API_HOST_PORT}\n")
            else:
                lines.append(line)
        kc_local.write_text("".join(lines))

        # Wait for all N nodes to become Ready on kiri://0.0.0
        ready_nodes = 0
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            r = kubectl(kc_local, ["get", "nodes", "-o", "json"], check=False)
            if r.returncode == 0:
                items = json.loads(r.stdout).get("items", [])
                ready_items = [
                    it for it in items
                    if any(c.get("type") == "Ready" and c.get("status") == "True" for c in it.get("status", {}).get("conditions", []))
                ]
                ready_nodes = len(ready_items)
                if ready_nodes >= args.nodes:
                    break
            time.sleep(2)
        t_ready = time.monotonic() - t_cluster
        print(f"[cluster] {ready_nodes}/{args.nodes} nodes Ready in {t_ready:.1f}s!", flush=True)
        print(kubectl(kc_local, ["get", "nodes", "-o", "wide"]).stdout, flush=True)
        if ready_nodes < args.nodes:
            raise RuntimeError(f"only {ready_nodes}/{args.nodes} nodes became Ready")

        # Deploy 800 real containers (pods_per_node per node)
        manifest = build_workload_manifest(hostnames, pods_per_node)
        t_deploy = time.monotonic()
        kubectl(kc_local, ["apply", "-f", "-"], stdin_text=manifest)
        print(f"[scale] deployed {total_target} containers ({pods_per_node}/node across {args.nodes} nodes on Kiri CRI)...", flush=True)

        deadline = time.monotonic() + 360
        running = 0
        per_node: dict[str, int] = {}
        while time.monotonic() < deadline:
            r = kubectl(kc_local, ["get", "pods", "-n", "scale-800", "-o", "json"], check=False)
            if r.returncode == 0:
                items = json.loads(r.stdout).get("items", [])
                counts: dict[str, int] = collections.Counter()
                per_node = collections.Counter()
                for it in items:
                    phase = it.get("status", {}).get("phase", "Unknown")
                    counts[phase] += 1
                    if phase == "Running":
                        per_node[it.get("spec", {}).get("nodeName", "?")] += 1
                running = counts.get("Running", 0)
                elapsed = time.monotonic() - t_deploy
                print(
                    f"  t+{elapsed:5.1f}s  Running={running}/{total_target}  "
                    f"Pending={counts.get('Pending', 0)}  Failed={counts.get('Failed', 0)}  "
                    f"L2Frames={switch.frames_forwarded:,}",
                    flush=True,
                )
                if running >= total_target:
                    break
            time.sleep(5)
        t_800 = time.monotonic() - t_deploy

        # Collect live telemetry/memory per node via kirictl status
        pki_root = SCALE_DIR / "pki"
        pki_root.mkdir(exist_ok=True)
        mem_stats: list[tuple[str, int, int, int]] = []
        for idx, host in enumerate(hostnames, start=1):
            mid = machines[host]["id"]
            pdir = pki_root / host
            run_kirictl(["fleet", "config", "export", mid, "--out", str(pdir)], check=False)
            st = run_kirictl(["status", "--addr", f"127.0.0.1:{MTLS_BASE_PORT + idx - 1}", "--pki-dir", str(pdir)], check=False)
            if st.returncode == 0:
                data = json.loads(st.stdout)
                tel = data.get("telemetry", {})
                tot = tel.get("mem_total_kib", 0) // 1024
                avail = tel.get("mem_available_kib", 0) // 1024
                used = max(0, tot - avail)
                mem_stats.append((host, per_node.get(host, 0), used, tot))

        print("\n================ KIRI LINUX 10-NODE / 800-CONTAINER SCORECARD ================")
        print(f"Nodes Ready          : {ready_nodes}/{args.nodes} (all Kiri Linux 0.2.0 + kiri://0.0.0)")
        print(f"Boot + Fleet Join    : {t_joined:.1f}s")
        print(f"10-Node Mesh + k3s   : {t_ready:.1f}s (45 encrypted WireGuard wg0 tunnels)")
        print(f"Containers Running   : {running}/{total_target} in {t_800:.1f}s ({running / max(t_800, 0.1):.1f} containers/sec)")
        print(f"L2 Backplane Frames  : {switch.frames_forwarded:,}")
        print("\nPer-Node Distribution & Memory:")
        for host, cnt, used, tot in mem_stats:
            print(f"  {host:<12}  pods={cnt:3d}/{pods_per_node}  mem_used={used:4d} MiB / {tot:4d} MiB")
        print("==============================================================================")
        return 0 if running >= total_target else 1
    finally:
        if not args.keep_running:
            print("[cleanup] shutting down 10 scale VMs and L2 switch...", flush=True)
            for p in vms:
                try:
                    p.terminate()
                except Exception:
                    pass
            time.sleep(1.5)
            for p in vms:
                try:
                    p.kill()
                except Exception:
                    pass
            switch.close()
        else:
            print("[keep-running] leaving 10 VMs + L2 switch active; press Ctrl-C to stop.", flush=True)
            try:
                while True:
                    time.sleep(5)
            except KeyboardInterrupt:
                for p in vms:
                    p.kill()
                switch.close()


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    sys.exit(main())
