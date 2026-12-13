#!/bin/sh
set -eu

mkdir -p /etc/kiri /var/lib/kiri /var/log /run/kiri /tmp/kiri/k3s /etc/rancher/k3s
ln -sf /etc/rancher/k3s/k3s.yaml /tmp/kiri/k3s/k3s.yaml

# Cgroup v2 nesting: move PID 1 out of root cgroup so kubelet can enable controllers
# (+cpu +cpuset +memory +pids) on /sys/fs/cgroup/kubepods under --cgroupns=private.
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
    mkdir -p /sys/fs/cgroup/init
    for pid in $(cat /sys/fs/cgroup/cgroup.procs 2>/dev/null || true); do
        echo "$pid" >/sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
    done
    for ctrl in $(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null || true); do
        echo "+$ctrl" >/sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
    done
fi

# Start Kiri Linux mTLS :7443 API daemon when node config and PKI are mounted.
if [ -x /usr/local/bin/kiri-initd ] && [ -f /etc/kiri/node.toml ] && [ -d /etc/kiri/pki ]; then
    /usr/local/bin/kiri-initd \
        --config /etc/kiri/node.toml \
        --listen 0.0.0.0:7443 \
        --pki-dir /etc/kiri/pki \
        >/var/log/kiri-initd.log 2>&1 &
fi

# Optionally start Kiri CRI (CNCF CRI v1) when KIRI_RUNTIME=kiri or auto.
RUNTIME="${KIRI_RUNTIME:-auto}"
CRI_FLAG=""

start_kiri_cri() {
    if [ ! -x /usr/local/bin/kiri ] || [ ! -x /usr/local/bin/kiri-init ]; then
        return 1
    fi
    mkdir -p /var/lib/rancher/k3s/agent/etc/cni/net.d /var/lib/rancher/k3s/data/current/bin /opt/cni/bin
    cat >/etc/kiri/cri.toml <<'EOF'
node = true
cni_conf_dir = "/var/lib/rancher/k3s/agent/etc/cni/net.d"
cni_bin_dirs = "/bin:/var/lib/rancher/k3s/data/current/bin:/opt/cni/bin"
EOF
    rm -f /run/kiri/cri.sock /run/kiri/docker.sock

    (
        if [ -d /sys/fs/cgroup ] && [ -f /sys/fs/cgroup/cgroup.controllers ]; then
            mkdir -p /sys/fs/cgroup/node-cri 2>/dev/null || true
            echo $$ >/sys/fs/cgroup/node-cri/cgroup.procs 2>/dev/null || true
        fi
        export KIRI_SOCKET=/run/kiri/docker.sock
        export KIRI_CGROUP_DRIVER=cgroupfs
        export KIRI_AGENT=/usr/local/bin/kiri-init
        export HOME=/var/lib/kiri
        export PATH="/usr/local/bin:/bin:/usr/bin:/sbin:/usr/sbin"
        exec /usr/local/bin/kiri daemon
    ) >/var/log/kiri-cri.log 2>&1 &
    CRI_PID=$!

    i=0
    while [ "$i" -lt 80 ]; do
        if [ -S /run/kiri/cri.sock ]; then
            return 0
        fi
        if ! kill -0 "$CRI_PID" 2>/dev/null; then
            return 1
        fi
        i=$((i + 1))
        sleep 0.15
    done
    return 1
}

if [ "$RUNTIME" = "kiri" ] || [ "$RUNTIME" = "auto" ]; then
    if start_kiri_cri; then
        CRI_FLAG="--container-runtime-endpoint=unix:///run/kiri/cri.sock"
    elif [ "$RUNTIME" = "kiri" ]; then
        echo "kiri-node-entrypoint: Kiri CRI failed to start (see /var/log/kiri-cri.log)" >&2
        cat /var/log/kiri-cri.log >&2 || true
        exit 1
    else
        echo "kiri-node-entrypoint: Kiri CRI unavailable in this container host, falling back to containerd" >&2
    fi
fi

# Inject --container-runtime-endpoint right after the k3s subcommand (server/agent).
if [ -n "$CRI_FLAG" ] && [ "$#" -ge 1 ]; then
    SUBCMD="$1"
    shift
    exec /bin/k3s "$SUBCMD" "$CRI_FLAG" "$@"
fi

exec /bin/k3s "$@"
