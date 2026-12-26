#!/bin/sh
set -eu

export KIRI_NODE_RUNTIME="${KIRI_NODE_RUNTIME:-docker}"

FLEET_HTTP_URL="${FLEET_HTTP_URL:-http://fleet-controller:4396}"
FLEET_URL="${FLEET_URL:-https://fleet-controller:8443}"
KIRI_ADMIN_TOKEN="${KIRI_ADMIN_TOKEN:-kiri-fleet-dev-2026}"
KIRI_AUTO_APPROVE="${KIRI_AUTO_APPROVE:-true}"
NODE_HOSTNAME="${KIRI_HOSTNAME:-$(hostname)}"
NODE_ROLE="${KIRI_NODE_ROLE:-worker}"
NODE_RACK="${KIRI_NODE_RACK:-docker-a1}"
NODE_REGION="${KIRI_NODE_REGION:-local-docker}"
NODE_IMAGE="${KIRI_NODE_IMAGE:-ghcr.io/libracoder/kiri-linux:docker-test}"
SHARED_DIR="${KIRI_SHARED_DIR:-/shared}"

mkdir -p /etc/kiri/pki /var/lib/kiri /tmp/kiri/fleet /tmp/kiri/logs

log() {
    printf '[kiri-test-node:%s] %s\n' "${NODE_HOSTNAME}" "$*"
}

wait_for_controller() {
    attempts=0
    max_attempts=60
    log "waiting for fleet controller at ${FLEET_HTTP_URL}/healthz"
    while [ "${attempts}" -lt "${max_attempts}" ]; do
        if curl -fsS --max-time 2 "${FLEET_HTTP_URL}/healthz" >/dev/null 2>&1; then
            log "fleet controller is healthy"
            return 0
        fi
        attempts=$((attempts + 1))
        sleep 1
    done
    log "error: timed out waiting for fleet controller at ${FLEET_HTTP_URL}/healthz" >&2
    return 1
}

resolve_enrollment() {
    if [ -s "${SHARED_DIR}/join.token" ] && [ -s "${SHARED_DIR}/ca.fp" ]; then
        JOIN_TOKEN="$(tr -d '\r\n' < "${SHARED_DIR}/join.token")"
        CA_FP="$(tr -d '\r\n' < "${SHARED_DIR}/ca.fp")"
        log "loaded shared join token and CA fingerprint from ${SHARED_DIR}"
        return 0
    fi

    if [ -n "${KIRI_JOIN_TOKEN:-}" ] && [ -n "${KIRI_CA_FP:-}" ]; then
        JOIN_TOKEN="${KIRI_JOIN_TOKEN}"
        CA_FP="${KIRI_CA_FP}"
        log "using join token and CA fingerprint from environment"
        return 0
    fi

    log "minting join token via ${FLEET_HTTP_URL}/api/v1/tokens (auto_approve=${KIRI_AUTO_APPROVE})"
    auto_approve_json="true"
    if [ "${KIRI_AUTO_APPROVE}" = "false" ] || [ "${KIRI_AUTO_APPROVE}" = "0" ]; then
        auto_approve_json="false"
    fi

    payload="$(printf '{"label":"docker-%s","labels":{"environment":"docker","role":"%s","rack":"%s","region":"%s"},"ttl_secs":86400,"max_uses":4,"auto_approve":%s}' \
        "${NODE_HOSTNAME}" "${NODE_ROLE}" "${NODE_RACK}" "${NODE_REGION}" "${auto_approve_json}")"

    resp="$(curl -fsS --max-time 10 \
        -X POST \
        -H "Authorization: Bearer ${KIRI_ADMIN_TOKEN}" \
        -H "Content-Type: application/json" \
        -d "${payload}" \
        "${FLEET_HTTP_URL}/api/v1/tokens")"

    JOIN_TOKEN="$(printf '%s' "${resp}" | jq -er '.token')"
    CA_FP="$(printf '%s' "${resp}" | jq -er '.ca_fingerprint')"
    log "minted join token for ${NODE_HOSTNAME}"
}

ensure_machine_id() {
    id_file="/tmp/kiri/fleet/machine-id"
    if [ ! -s "${id_file}" ]; then
        hash_prefix="$(printf '%s' "${NODE_HOSTNAME}" | sha256sum | cut -c1-12)"
        printf 'km-%s' "${hash_prefix}" > "${id_file}"
        log "initialized unique machine-id: km-${hash_prefix}"
    fi
}

write_node_config() {
    cat >/etc/kiri/node.toml <<EOF
schema = "kiri.node/v1"

[node]
hostname = "${NODE_HOSTNAME}"
image = "${NODE_IMAGE}"
rollback_timeout_secs = 90

[fleet]
controller = "${FLEET_URL}"
ca_fingerprint = "${CA_FP}"
join_token = "${JOIN_TOKEN}"
mesh_port = 51820

[fleet.labels]
environment = "docker"
role = "${NODE_ROLE}"
rack = "${NODE_RACK}"
region = "${NODE_REGION}"
EOF
}

record_hypervisor_capabilities() {
    qemu_bin="$(command -v qemu-system-x86_64 2>/dev/null || command -v qemu-system-aarch64 2>/dev/null || echo 'none')"
    if [ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
        kvm_mode="kvm (/dev/kvm)"
    else
        kvm_mode="tcg (software fallback; /dev/kvm unavailable)"
    fi
    msg="runtime=${KIRI_NODE_RUNTIME} hostname=${NODE_HOSTNAME} qemu=${qemu_bin} accel=${kvm_mode}"
    log "${msg}"
    printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${msg}" >> /tmp/kiri/logs/hypervisor.log
}

wait_for_controller
resolve_enrollment
ensure_machine_id
write_node_config
record_hypervisor_capabilities

# Run kiri-initd as a supervised child process (not PID 1) so it skips bare-metal
# mount/DHCP bootstrap while running the full Fleet agent, telemetry push, and mTLS API.
/usr/local/bin/kiri-initd \
    --config /etc/kiri/node.toml \
    --listen 0.0.0.0:7443 \
    --pki-dir /etc/kiri/pki &
INITD_PID=$!

cleanup() {
    log "shutting down kiri-initd (pid=${INITD_PID})"
    kill -TERM "${INITD_PID}" 2>/dev/null || true
    wait "${INITD_PID}" 2>/dev/null || true
}
trap cleanup TERM INT

wait "${INITD_PID}"
