#!/bin/sh
# Kiri Linux one-line installer (POSIX sh, macOS and Linux).
#
# 1. Install kirictl CLI on your laptop (default):
#    curl -fsSL https://os.runkiri.com/install.sh | sh
#
# 2. Install & start a Fleet Controller on a Linux server (systemd):
#    curl -fsSL https://os.runkiri.com/install.sh | sh -s -- controller
#
# 3. Join an existing Linux server (Ubuntu/Debian/Rocky/Fedora) in place (zero disk wipe):
#    curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- join \
#      --fleet https://<IP>:8443 --ca-fp <SHA256> --join <kjt_...>
#
# 4. Flash a cloud or Rescue Mode server disk with Kiri OS and enroll it automatically:
#    curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- install-disk \
#      --disk /dev/sda --fleet https://<IP>:8443 --ca-fp <SHA256> --join <kjt_...> --reboot
#
# 5. Download SHA-256 verified bare-metal ISO, cloud image, or A/B bundle:
#    curl -fsSL https://os.runkiri.com/install.sh | sh -s -- iso
#    curl -fsSL https://os.runkiri.com/install.sh | sh -s -- cloud
#    curl -fsSL https://os.runkiri.com/install.sh | sh -s -- bundle

set -eu

REPO="${KIRI_LINUX_REPO:-libracoder/kiri-linux}"
CDN_BASE="${KIRI_LINUX_CDN:-https://download.runkiri.com/kiri-linux}"
FALLBACK_VERSION="v0.4.0-alpha.4"
VERSION="${KIRI_LINUX_VERSION:-}"
BIN_DIR="${KIRI_BIN_DIR:-}"
OUT_DIR="${KIRI_OUT_DIR:-.}"
MODE="kirictl"
START_SERVICE="${INSTALL_KIRI_FLEET_START:-0}"
STAGE_BUNDLE="${INSTALL_KIRI_STAGE_BUNDLE:-0}"
PUBLIC_URL="${KIRI_PUBLIC_URL:-}"
LISTEN_ADDR="${KIRI_LISTEN_ADDR:-0.0.0.0:8443}"
DATA_DIR="${KIRI_DATA_DIR:-/var/lib/kiri-fleet}"
RELEASES_DIR="${KIRI_RELEASES_DIR:-/var/lib/kiri-fleet/releases}"
FLEET_NAME="${KIRI_FLEET_NAME:-Kiri Fleet}"
EXTRA_SANS=""

# join (in-place host node) options
NODE_STATE_DIR="${KIRI_NODE_STATE_DIR:-/var/lib/kiri}"
NODE_LISTEN_ADDR="${KIRI_NODE_LISTEN_ADDR:-0.0.0.0:7443}"
NODE_MESH_PORT="${KIRI_NODE_MESH_PORT:-51821}"
NODE_HOSTNAME=""

# install-disk / disk options
TARGET_DISK=""
FLEET_URL=""
CA_FP=""
JOIN_TOKEN=""
NODE_LABELS=""
CONFIG_FILE=""
PKI_DIR=""
ENABLE_K8S=0
ENABLE_K8S_HA=0
ENABLE_DOCKER=0
RUNTIME_ENGINE=""
K8S_ROLE=""
K8S_VERSION=""
K8S_SERVER=""
K8S_TOKEN=""
REBOOT_AFTER=0
FORCE_DISK=0

say() { printf '%s\n' "$*"; }
fail() { printf 'kiri-linux install: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  curl -fsSL https://os.runkiri.com/install.sh | sh
  curl -fsSL https://os.runkiri.com/install.sh | sh -s -- [MODE] [OPTIONS]

Modes:
  kirictl       Install kirictl CLI (default, macOS and Linux)
  controller    Install kiri-fleetd + kirictl, stage the A/B bundle, start systemd service,
                and print ready-to-paste CLI and machine join commands
  fleet         Install kiri-fleetd + kirictl binaries (add --start on Linux for systemd)
  all           Install both kirictl and kiri-fleetd binaries
  join          Join an existing Linux server in place (installs kiri-initd + systemd service, zero disk wipe)
  disk <dev>    Short alias for `install-disk --disk <dev> --reboot` (pass --no-reboot to stay)
  install-disk  Flash a whole disk in Rescue Mode or live Linux and inject config or join args
  iso           Download and SHA-256 verify the bootable hybrid BIOS/UEFI x86_64 ISO
  cloud         Download and SHA-256 verify the Hetzner/KVM GPT cloud disk image (.raw.gz)
  bundle        Download and stage the A/B release bundle under <releases-dir>/<ver>/x86_64/

Common options:
  --version <tag>       Pin release tag (default: latest release, fallback v0.4.0-alpha.4)
  --bin-dir <dir>       Install binaries to this directory (default: /usr/local/bin or ~/.local/bin)
  --out-dir <dir>       Output directory for iso/cloud downloads (default: current directory)
  -h, --help            Show this help message

Controller / fleet options:
  --start               Linux systemd: create, enable and start kiri-fleetd.service
  --stage-bundle        Also stage the A/B release bundle in --releases-dir
  --public-url <url>    Public controller URL (auto-detected from host IP if omitted in controller mode)
  --listen <addr>       TLS listen address (default: 0.0.0.0:8443)
  --san <ip-or-dns>     Extra TLS SAN (repeatable)
  --data-dir <dir>      Data directory (default: /var/lib/kiri-fleet)
  --releases-dir <dir>  Releases directory (default: /var/lib/kiri-fleet/releases)
  --fleet-name <name>   Fleet display name (default: Kiri Fleet)

join options (existing Linux server, zero disk wipe):
  --fleet <url>         Fleet controller URL (https://...)
  --ca-fp <sha256>      64-hex SHA-256 fingerprint of the Fleet root CA
  --join <token>        Join token minted by kiri hive join-cmd / kiri fleet join-cmd (kjt_...)
  --labels <k=v,...>    Optional machine labels (e.g. region=eu,tier=web)
  --hostname <name>     Override node hostname reported to Fleet (defaults to host's hostname)
  --state-dir <dir>     Persistent node state directory (default: /var/lib/kiri)
  --node-listen <addr>  Node mTLS listen address (default: 0.0.0.0:7443)
  --mesh-port <port>    WireGuard kiri-wg0 UDP listen port (default: 51821, avoids wg0:51820)

install-disk options:
  --disk <dev>          Whole disk to wipe and flash (e.g. /dev/sda, /dev/vda, /dev/nvme0n1)
  --config <file.toml>  Write a declarative Kiri Config (kiri.node/v1) onto KIRI_STATE before first boot
  --pki-dir <dir>       Seed KIRI_STATE/pki/{ca.crt,node.crt,node.key} for direct mTLS without Fleet
  --k8s                 Boot directly into Kubernetes on Kiri CRI (no controller required)
  --k8s-role <role>     Kubernetes role: server or agent (defaults to agent when --k8s-server is set)
  --k8s-ha              Initialize embedded etcd HA control plane (implies --k8s)
  --k8s-version <ver>   Kubernetes k3s version (default: v1.31.4+k3s1)
  --k8s-server <url>    Join an existing Kubernetes control plane (https://<ip>:6443)
  --k8s-token <secret>  Cluster join secret when using --k8s-server
  --docker              Boot directly into standalone Kiri CRI + Docker Engine API
  --runtime <engine>    Container runtime: kiri (default), containerd, or auto
  --fleet <url>         Fleet controller URL (https://...)
  --ca-fp <sha256>      64-hex SHA-256 fingerprint of the Fleet root CA
  --join <token>        Join token minted by kirictl token create (kjt_...)
  --labels <k=v,...>    Optional machine labels (e.g. role=cp,site=eu)
  --reboot / --no-reboot Reboot after flashing (`disk <dev>` defaults to reboot)
  --force               Allow flashing even if partitions on --disk appear mounted
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    disk)
      MODE="install-disk"
      REBOOT_AFTER=1
      if [ $# -ge 2 ] && [ "${2#-}" = "$2" ]; then
        TARGET_DISK="$2"
        shift 2
      else
        shift
      fi
      ;;
    kirictl|controller|fleet|all|join|install-disk|iso|cloud|bundle)
      MODE="$1"
      if [ "$MODE" = "controller" ]; then
        START_SERVICE=1
        STAGE_BUNDLE=1
      fi
      shift
      ;;
    --version)
      [ $# -ge 2 ] || fail "--version requires a value"
      VERSION="$2"
      shift 2
      ;;
    --bin-dir)
      [ $# -ge 2 ] || fail "--bin-dir requires a value"
      BIN_DIR="$2"
      shift 2
      ;;
    --out-dir)
      [ $# -ge 2 ] || fail "--out-dir requires a value"
      OUT_DIR="$2"
      shift 2
      ;;
    --start)
      START_SERVICE=1
      shift
      ;;
    --stage-bundle)
      STAGE_BUNDLE=1
      shift
      ;;
    --public-url)
      [ $# -ge 2 ] || fail "--public-url requires a value"
      PUBLIC_URL="$2"
      shift 2
      ;;
    --listen)
      [ $# -ge 2 ] || fail "--listen requires a value"
      LISTEN_ADDR="$2"
      shift 2
      ;;
    --san)
      [ $# -ge 2 ] || fail "--san requires a value"
      if [ -n "$EXTRA_SANS" ]; then
        EXTRA_SANS="$EXTRA_SANS $2"
      else
        EXTRA_SANS="$2"
      fi
      shift 2
      ;;
    --data-dir)
      [ $# -ge 2 ] || fail "--data-dir requires a value"
      DATA_DIR="$2"
      shift 2
      ;;
    --releases-dir)
      [ $# -ge 2 ] || fail "--releases-dir requires a value"
      RELEASES_DIR="$2"
      shift 2
      ;;
    --fleet-name)
      [ $# -ge 2 ] || fail "--fleet-name requires a value"
      FLEET_NAME="$2"
      shift 2
      ;;
    --disk)
      [ $# -ge 2 ] || fail "--disk requires a value"
      TARGET_DISK="$2"
      shift 2
      ;;
    --fleet)
      [ $# -ge 2 ] || fail "--fleet requires a value"
      FLEET_URL="$2"
      shift 2
      ;;
    --ca-fp)
      [ $# -ge 2 ] || fail "--ca-fp requires a value"
      CA_FP="$2"
      shift 2
      ;;
    --join)
      [ $# -ge 2 ] || fail "--join requires a value"
      JOIN_TOKEN="$2"
      shift 2
      ;;
    --labels)
      [ $# -ge 2 ] || fail "--labels requires a value"
      NODE_LABELS="$2"
      shift 2
      ;;
    --hostname)
      [ $# -ge 2 ] || fail "--hostname requires a value"
      NODE_HOSTNAME="$2"
      shift 2
      ;;
    --state-dir)
      [ $# -ge 2 ] || fail "--state-dir requires a value"
      NODE_STATE_DIR="$2"
      shift 2
      ;;
    --node-listen)
      [ $# -ge 2 ] || fail "--node-listen requires a value"
      NODE_LISTEN_ADDR="$2"
      shift 2
      ;;
    --mesh-port)
      [ $# -ge 2 ] || fail "--mesh-port requires a value"
      NODE_MESH_PORT="$2"
      shift 2
      ;;
    --config)
      [ $# -ge 2 ] || fail "--config requires a file path"
      CONFIG_FILE="$2"
      shift 2
      ;;
    --pki-dir)
      [ $# -ge 2 ] || fail "--pki-dir requires a directory path"
      PKI_DIR="$2"
      shift 2
      ;;
    --k8s)
      ENABLE_K8S=1
      shift
      ;;
    --k8s-role)
      [ $# -ge 2 ] || fail "--k8s-role requires server or agent"
      K8S_ROLE="$2"
      ENABLE_K8S=1
      shift 2
      ;;
    --k8s-ha)
      ENABLE_K8S=1
      ENABLE_K8S_HA=1
      shift
      ;;
    --k8s-version)
      [ $# -ge 2 ] || fail "--k8s-version requires a value"
      K8S_VERSION="$2"
      shift 2
      ;;
    --k8s-server)
      [ $# -ge 2 ] || fail "--k8s-server requires a value"
      K8S_SERVER="$2"
      ENABLE_K8S=1
      shift 2
      ;;
    --k8s-token)
      [ $# -ge 2 ] || fail "--k8s-token requires a value"
      K8S_TOKEN="$2"
      shift 2
      ;;
    --docker)
      ENABLE_DOCKER=1
      shift
      ;;
    --runtime)
      [ $# -ge 2 ] || fail "--runtime requires a value (kiri|containerd|auto)"
      RUNTIME_ENGINE="$2"
      shift 2
      ;;
    --reboot)
      REBOOT_AFTER=1
      shift
      ;;
    --no-reboot)
      REBOOT_AFTER=0
      shift
      ;;
    --force)
      FORCE_DISK=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "unknown argument: $1 (run with --help)"
      ;;
  esac
done

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

need_cmd curl
need_cmd tar

detect_os() {
  case "$(uname -s)" in
    Darwin) printf '%s' "darwin" ;;
    Linux)  printf '%s' "linux" ;;
    *)      fail "unsupported operating system: $(uname -s) (macOS and Linux are supported)" ;;
  esac
}

detect_arch() {
  os="$1"
  if [ "$os" = "darwin" ]; then
    # Detect Apple silicon even when running inside a Rosetta shell.
    if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = "1" ]; then
      printf '%s' "arm64"
      return
    fi
  fi
  case "$(uname -m)" in
    x86_64|amd64)  printf '%s' "amd64" ;;
    aarch64|arm64) printf '%s' "arm64" ;;
    *)             fail "unsupported CPU architecture: $(uname -m) (amd64 and arm64 are supported)" ;;
  esac
}

resolve_version() {
  if [ -n "$VERSION" ]; then
    case "$VERSION" in
      v*) printf '%s' "$VERSION" ;;
      *)  printf 'v%s' "$VERSION" ;;
    esac
    return
  fi
  # Prefer first-party download.runkiri.com feed when available.
  cdn_tag="$(curl -fsSL --max-time 5 "${CDN_BASE}/latest.json" 2>/dev/null \
    | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1 || true)"
  if [ -n "$cdn_tag" ]; then
    case "$cdn_tag" in
      v*) printf '%s' "$cdn_tag" ;;
      *)  printf 'v%s' "$cdn_tag" ;;
    esac
    return
  fi
  # Fall back to GitHub Releases API (includes prereleases via /releases?per_page=1).
  tag="$(curl -fsSL --max-time 8 "https://api.github.com/repos/${REPO}/releases?per_page=1" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1 || true)"
  if [ -n "$tag" ]; then
    printf '%s' "$tag"
  else
    printf '%s' "$FALLBACK_VERSION"
  fi
}

resolve_base_url() {
  tag="$1"
  # Prefer download.runkiri.com/kiri-linux/<tag> if SHA256SUMS is live there.
  if curl -fsSL --max-time 5 "${CDN_BASE}/${tag}/SHA256SUMS" -o "$TMP/SHA256SUMS" 2>/dev/null; then
    printf '%s' "${CDN_BASE}/${tag}"
    return
  fi
  gh_base="https://github.com/${REPO}/releases/download/${tag}"
  curl -fsSL "${gh_base}/SHA256SUMS" -o "$TMP/SHA256SUMS" \
    || fail "could not download SHA256SUMS from ${CDN_BASE}/${tag} or ${gh_base}"
  printf '%s' "$gh_base"
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    fail "neither sha256sum nor shasum found to verify downloads"
  fi
}

verify_checksum() {
  sums_file="$1"
  asset="$2"
  downloaded="$3"
  expected="$(awk -v f="$asset" '$2 == f { print $1; exit }' "$sums_file")"
  [ -n "$expected" ] || fail "no checksum entry for $asset in SHA256SUMS"
  got="$(sha256_file "$downloaded")"
  [ "$got" = "$expected" ] || fail "checksum mismatch for $asset (expected $expected, got $got)"
}

choose_bin_dir() {
  if [ -n "$BIN_DIR" ]; then
    printf '%s' "$BIN_DIR"
    return
  fi
  if [ "$(id -u)" = "0" ] || [ -w "/usr/local/bin" ]; then
    printf '%s' "/usr/local/bin"
  elif command -v sudo >/dev/null 2>&1; then
    printf '%s' "/usr/local/bin"
  else
    printf '%s' "$HOME/.local/bin"
  fi
}

run_root() {
  if [ "$(id -u)" = "0" ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    fail "root permissions required for: $* (re-run with sudo or set --bin-dir \$HOME/.local/bin)"
  fi
}

detect_host_ip() {
  ip=""
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
  fi
  if [ -z "$ip" ] && command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  printf '%s' "$ip"
}

install_binary() {
  name="$1"
  asset="${name}-${TAG}-${OS}-${ARCH}.tar.gz"
  url="${BASE_URL}/${asset}"
  say "Downloading ${asset}..."
  curl -fL --progress-bar "$url" -o "$TMP/${asset}" || fail "download failed: $url"
  verify_checksum "$TMP/SHA256SUMS" "$asset" "$TMP/${asset}"
  mkdir -p "$TMP/unpack-${name}"
  tar -xzf "$TMP/${asset}" -C "$TMP/unpack-${name}"
  [ -f "$TMP/unpack-${name}/${name}" ] || fail "archive ${asset} did not contain ${name}"
  chmod 0755 "$TMP/unpack-${name}/${name}"

  if [ -w "$TARGET_BIN_DIR" ] 2>/dev/null || { [ ! -e "$TARGET_BIN_DIR" ] && mkdir -p "$TARGET_BIN_DIR" 2>/dev/null; }; then
    # Use `install` (not `mv`) so SELinux contexts in /usr/local/bin are inherited on Rocky/Fedora.
    install -m 0755 "$TMP/unpack-${name}/${name}" "$TARGET_BIN_DIR/${name}"
  else
    run_root mkdir -p "$TARGET_BIN_DIR"
    run_root install -m 0755 "$TMP/unpack-${name}/${name}" "$TARGET_BIN_DIR/${name}"
  fi
  say "Installed ${TARGET_BIN_DIR}/${name} (${TAG}, SHA-256 verified)"
}

download_asset() {
  asset="$1"
  dest="$2"
  url="${BASE_URL}/${asset}"
  say "Downloading ${asset}..."
  curl -fL --progress-bar "$url" -o "$TMP/${asset}" || fail "download failed: $url"
  verify_checksum "$TMP/SHA256SUMS" "$asset" "$TMP/${asset}"
  mkdir -p "$(dirname "$dest")"
  mv "$TMP/${asset}" "$dest"
  say "Saved ${dest} (SHA-256 verified)"
}

stage_release_bundle() {
  dest_dir="$1"
  ver_clean="$(printf '%s' "$TAG" | sed 's/^v//; s/-.*$//')"
  slot_dir="${dest_dir}/${ver_clean}/x86_64"
  bundle_asset="kiri-linux-${TAG}-x86_64-bundle.tar.gz"
  manifest_asset="kiri-linux-${TAG}-x86_64-manifest.json"

  say "Staging A/B release bundle (${ver_clean}/x86_64)..."
  curl -fL --progress-bar "${BASE_URL}/${bundle_asset}" -o "$TMP/bundle.tar.gz" || fail "download failed: ${bundle_asset}"
  verify_checksum "$TMP/SHA256SUMS" "$bundle_asset" "$TMP/bundle.tar.gz"
  curl -fsSL "${BASE_URL}/${manifest_asset}" -o "$TMP/manifest.json" || fail "download failed: ${manifest_asset}"
  verify_checksum "$TMP/SHA256SUMS" "$manifest_asset" "$TMP/manifest.json"

  if [ -w "$dest_dir" ] 2>/dev/null || mkdir -p "$slot_dir" 2>/dev/null; then
    mkdir -p "$slot_dir"
    mv "$TMP/bundle.tar.gz" "$slot_dir/bundle.tar.gz"
    mv "$TMP/manifest.json" "$slot_dir/manifest.json"
  else
    run_root mkdir -p "$slot_dir"
    run_root install -m 0644 "$TMP/bundle.tar.gz" "$slot_dir/bundle.tar.gz"
    run_root install -m 0644 "$TMP/manifest.json" "$slot_dir/manifest.json"
  fi
  say "Staged A/B release bundle in ${slot_dir}/"
}

setup_systemd_fleetd() {
  [ "$OS" = "linux" ] || fail "controller / --start requires Linux with systemd (on macOS, run kiri-fleetd directly)"
  [ -d /run/systemd/system ] || fail "systemd not detected; run kiri-fleetd directly instead"

  run_root mkdir -p "$DATA_DIR" "$RELEASES_DIR"

  if [ -z "$PUBLIC_URL" ]; then
    detected_ip="$(detect_host_ip)"
    listen_port="$(printf '%s' "$LISTEN_ADDR" | awk -F: '{print $NF}')"
    [ -n "$listen_port" ] || listen_port="8443"
    if [ -n "$detected_ip" ]; then
      PUBLIC_URL="https://${detected_ip}:${listen_port}"
    fi
  fi

  exec_args="--listen ${LISTEN_ADDR} --data-dir ${DATA_DIR} --releases-dir ${RELEASES_DIR} --fleet-name \"${FLEET_NAME}\""
  if [ -n "$PUBLIC_URL" ]; then
    exec_args="${exec_args} --public-url ${PUBLIC_URL}"
    host="$(printf '%s' "$PUBLIC_URL" | sed -E 's#^https?://([^/:]+).*#\1#')"
    if [ -n "$host" ]; then
      exec_args="${exec_args} --san ${host}"
    fi
  fi
  for s in $EXTRA_SANS; do
    exec_args="${exec_args} --san ${s}"
  done

  cat >"$TMP/kiri-fleetd.service" <<EOF
[Unit]
Description=Kiri Fleet Control Plane and Web Console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${TARGET_BIN_DIR}/kiri-fleetd ${exec_args}
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

  run_root install -m 0644 "$TMP/kiri-fleetd.service" /etc/systemd/system/kiri-fleetd.service
  run_root systemctl daemon-reload
  run_root systemctl enable --now kiri-fleetd.service

  # Wait briefly for first-boot PKI and admin.token generation
  waited=0
  ca_cert_path=""
  while [ "$waited" -lt 10 ]; do
    if run_root test -f "${DATA_DIR}/pki/ca.crt"; then
      ca_cert_path="${DATA_DIR}/pki/ca.crt"
    elif run_root test -f "${DATA_DIR}/ca.crt"; then
      ca_cert_path="${DATA_DIR}/ca.crt"
    fi
    if run_root test -f "${DATA_DIR}/admin.token" && [ -n "$ca_cert_path" ]; then
      break
    fi
    sleep 1
    waited=$((waited + 1))
  done

  display_url="${PUBLIC_URL:-https://${LISTEN_ADDR}}"
  say ""
  say "Kiri Fleet controller is running (systemctl status kiri-fleetd)."
  say "Fleet Console: ${display_url}/"

  if run_root test -f "${DATA_DIR}/admin.token" && [ -n "$ca_cert_path" ]; then
    admin_tok="$(run_root cat "${DATA_DIR}/admin.token" | tr -d '[:space:]')"
    ca_fp=""
    if command -v openssl >/dev/null 2>&1; then
      ca_fp="$(run_root openssl x509 -in "$ca_cert_path" -noout -fingerprint -sha256 2>/dev/null \
        | sed 's/^.*=//; s/://g' | tr '[:upper:]' '[:lower:]' || true)"
    fi
    if [ -n "$ca_fp" ] && [ -n "$admin_tok" ]; then
      say ""
      say "1. Connect your laptop CLI (kiri or kirictl):"
      say "   kiri hive login ${display_url} --ca-fp ${ca_fp} --token ${admin_tok}"
      say ""
      say "2. Generate a 1-line in-place Linux server join command (zero disk wipe):"
      say "   kiri hive join-cmd"
      say ""
      say "3. Or generate a whole-disk Kiri OS flash command for bare metal / Rescue Mode:"
      say "   kiri fleet install-cmd --disk /dev/sda"
      return
    fi
  fi

  say "View CA fingerprint and join details:"
  say "  journalctl -u kiri-fleetd -n 30 --no-pager"
  say "Admin token file: ${DATA_DIR}/admin.token"
}

toml_escape_basic() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

validate_toml_string() {
  val="$1"
  name="$2"
  nl='
'
  cr="$(printf '\r')"
  case "$val" in
    *"$nl"*|*"$cr"*)
      fail "${name} must not contain newline characters"
      ;;
  esac
  # Reject ASCII control characters (0x00-0x1F, 0x7F) that are invalid unescaped in TOML strings.
  cleaned="$(printf '%s' "$val" | LC_ALL=C tr -d '\000-\037\177')"
  [ "$cleaned" = "$val" ] || fail "${name} must not contain control characters"
}

validate_systemd_arg() {
  val="$1"
  name="$2"
  [ -n "$val" ] || fail "${name} must not be empty"
  validate_toml_string "$val" "$name"
  case "$val" in
    *[[:space:]]*|*\"*|*\'*|*\\*|*%*|*\$*)
      fail "${name} must not contain whitespace, quotes, backslashes, %, or $ characters"
      ;;
  esac
}

validate_port() {
  val="$1"
  name="$2"
  case "$val" in
    ""|0*|*[!0-9]*) fail "${name} must be an integer between 1 and 65535" ;;
  esac
  if [ "${#val}" -gt 5 ] || [ "$val" -lt 1 ] || [ "$val" -gt 65535 ]; then
    fail "${name} must be an integer between 1 and 65535"
  fi
}

read_existing_fleet_field() {
  file="$1"
  key="$2"
  [ -f "$file" ] || return 0
  awk -v k="$key" '
    /^\[/ { in_fleet = ($0 == "[fleet]"); next }
    in_fleet && index($0, k " = ") == 1 {
      sub("^[^=]*= ", "")
      print
      exit
    }
  ' "$file"
}

run_join_host() {
  [ "$OS" = "linux" ] || fail "join must run on a Linux server"
  [ "$(id -u)" = "0" ] || fail "join requires root (re-run with sudo)"
  [ -d /run/systemd/system ] || fail "systemd not detected; start kiri-initd --host directly instead"
  [ -n "$FLEET_URL" ] || fail "join requires --fleet <https://host:8443>"
  [ -n "$CA_FP" ] || fail "join requires --ca-fp <64-hex-sha256>"
  [ -n "$JOIN_TOKEN" ] || fail "join requires --join <kjt_...>"

  validate_systemd_arg "$FLEET_URL" "--fleet"
  case "$FLEET_URL" in
    https://*) ;;
    *) fail "--fleet must start with https://" ;;
  esac
  validate_toml_string "$CA_FP" "--ca-fp"
  validate_toml_string "$JOIN_TOKEN" "--join"
  validate_systemd_arg "$NODE_STATE_DIR" "--state-dir"
  case "$NODE_STATE_DIR" in
    /) fail "--state-dir must not be /" ;;
    /*) ;;
    *) fail "--state-dir must be an absolute path" ;;
  esac
  validate_systemd_arg "$NODE_LISTEN_ADDR" "--node-listen"
  validate_port "$NODE_MESH_PORT" "--mesh-port"
  if [ -n "$NODE_HOSTNAME" ]; then
    validate_toml_string "$NODE_HOSTNAME" "--hostname"
  fi

  ca_fp_norm="$(printf '%s' "$CA_FP" | tr '[:upper:]' '[:lower:]')"
  case "$ca_fp_norm" in
    *[!0-9a-f]*) fail "--ca-fp must be 64 hexadecimal characters" ;;
  esac
  [ "${#ca_fp_norm}" -eq 64 ] || fail "--ca-fp must be 64 hexadecimal characters"

  if [ -n "$BIN_DIR" ]; then
    validate_systemd_arg "$BIN_DIR" "--bin-dir"
    case "$BIN_DIR" in
      /*) ;;
      *) fail "--bin-dir must be an absolute path" ;;
    esac
  fi
  TARGET_BIN_DIR="$(choose_bin_dir)"
  validate_systemd_arg "$TARGET_BIN_DIR" "--bin-dir"
  case "$TARGET_BIN_DIR" in
    /*) ;;
    *) fail "--bin-dir must be an absolute path" ;;
  esac
  install_binary kiri-initd

  host_name="$NODE_HOSTNAME"
  if [ -z "$host_name" ]; then
    host_name="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo "kiri-host")"
  fi
  host_name="$(printf '%s' "$host_name" | tr -d '\r\n' | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9.-]/-/g; s/^-*//; s/-*$//')"
  [ -n "$host_name" ] || host_name="kiri-host"

  mkdir -p /etc/kiri "${NODE_STATE_DIR}/state" "${NODE_STATE_DIR}/pki"
  chmod 0700 "${NODE_STATE_DIR}/state" "${NODE_STATE_DIR}/pki"

  fleet_ctrl_toml="\"$(toml_escape_basic "$FLEET_URL")\""
  fleet_ca_toml="\"${ca_fp_norm}\""
  fleet_tok_toml="\"$(toml_escape_basic "$JOIN_TOKEN")\""

  same_enrollment=0
  if [ -f /etc/kiri/node.toml ]; then
    prev_ctrl="$(read_existing_fleet_field /etc/kiri/node.toml controller)"
    prev_ca="$(read_existing_fleet_field /etc/kiri/node.toml ca_fingerprint)"
    prev_tok="$(read_existing_fleet_field /etc/kiri/node.toml join_token)"
    if [ "$prev_ctrl" = "$fleet_ctrl_toml" ] \
      && [ "$prev_ca" = "$fleet_ca_toml" ] \
      && [ "$prev_tok" = "$fleet_tok_toml" ]; then
      same_enrollment=1
    fi
  fi

  {
    printf 'schema = "kiri.node/v1"\n\n'
    printf '[node]\n'
    printf 'hostname = "%s"\n' "$(toml_escape_basic "$host_name")"
    printf 'image = "host-linux"\n'
    printf 'rollback_timeout_secs = 90\n\n'
    printf '[fleet]\n'
    printf 'controller = %s\n' "$fleet_ctrl_toml"
    printf 'ca_fingerprint = %s\n' "$fleet_ca_toml"
    printf 'join_token = %s\n' "$fleet_tok_toml"
    printf 'mesh_port = %s\n' "$NODE_MESH_PORT"
    if [ -n "$NODE_LABELS" ]; then
      validate_toml_string "$NODE_LABELS" "--labels"
      printf '\n[fleet.labels]\n'
      seen_keys=","
      rest="${NODE_LABELS},"
      while [ -n "$rest" ]; do
        pair="${rest%%,*}"
        rest="${rest#*,}"
        [ -n "$pair" ] || continue
        case "$pair" in
          *=*)
            lk="${pair%%=*}"
            lv="${pair#*=}"
            case "$lk" in
              ""|*[!A-Za-z0-9._/-]*) fail "invalid label key '${lk}'" ;;
            esac
            case "$seen_keys" in
              *,"${lk}",*) fail "duplicate --labels key '${lk}'" ;;
            esac
            seen_keys="${seen_keys}${lk},"
            validate_toml_string "$lv" "--labels"
            printf '"%s" = "%s"\n' "$lk" "$(toml_escape_basic "$lv")"
            ;;
          *) fail "invalid --labels entry '${pair}' (expected k=v)" ;;
        esac
      done
    fi
  } >"$TMP/node.toml"
  # Stop any existing kiri-node.service before modifying persisted state so the old agent cannot
  # race and overwrite cleared state/node.toml or keep running if stop fails.
  if [ -f /etc/systemd/system/kiri-node.service ] || systemctl is-active --quiet kiri-node.service 2>/dev/null; then
    systemctl stop kiri-node.service || fail "failed to stop existing kiri-node.service"
  fi
  install -m 0600 "$TMP/node.toml" /etc/kiri/node.toml
  # Clear persisted node.toml AND applied-rev together so the controller always re-pushes desired
  # config after restart instead of thinking the host is already up to date.
  rm -f "${NODE_STATE_DIR}/state/node.toml" "${NODE_STATE_DIR}/fleet/applied-rev"
  # When joining a different fleet/CA or with a fresh join token, clear prior enrollment credentials
  # so kiri-initd cleanly re-enrolls instead of syncing with stale credentials.
  if [ "$same_enrollment" != "1" ]; then
    rm -f \
      "${NODE_STATE_DIR}/fleet/machine.token" \
      "${NODE_STATE_DIR}/fleet/mesh-ip" \
      "${NODE_STATE_DIR}/pki/ca.crt" \
      "${NODE_STATE_DIR}/pki/node.crt" \
      "${NODE_STATE_DIR}/pki/node.key"
  fi

  cat >"$TMP/kiri-node.service" <<EOF
[Unit]
Description=Kiri Linux Fleet Node Agent (in-place host mode)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
UMask=0027
ExecStart=${TARGET_BIN_DIR}/kiri-initd --host --config /etc/kiri/node.toml --state-dir ${NODE_STATE_DIR} --listen ${NODE_LISTEN_ADDR} --pki-dir ${NODE_STATE_DIR}/pki
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

  install -m 0644 "$TMP/kiri-node.service" /etc/systemd/system/kiri-node.service
  systemctl daemon-reload
  systemctl enable kiri-node.service
  systemctl reset-failed kiri-node.service 2>/dev/null || true
  before_restarts="$(systemctl show -p NRestarts --value kiri-node.service)" \
    || fail "could not read kiri-node.service restart count from systemd (inspect with: systemctl status kiri-node)"
  case "$before_restarts" in
    ""|*[!0-9]*)
      fail "could not read kiri-node.service restart count from systemd (inspect with: systemctl status kiri-node)"
      ;;
  esac
  systemctl start kiri-node.service
  # Poll briefly after start so a fast-crashing Type=simple process (e.g. bad config or an
  # older kiri-initd binary without --host) is caught instead of slipping past an immediate check.
  checks=0
  while [ "$checks" -lt 2 ]; do
    sleep 1
    if ! systemctl is-active --quiet kiri-node.service; then
      fail "kiri-node.service failed to stay active (inspect with: journalctl -u kiri-node -n 50 --no-pager)"
    fi
    n_restarts="$(systemctl show -p NRestarts --value kiri-node.service)" \
      || fail "could not read kiri-node.service restart count from systemd (inspect with: systemctl status kiri-node)"
    case "$n_restarts" in
      ""|*[!0-9]*)
        fail "could not read kiri-node.service restart count from systemd (inspect with: systemctl status kiri-node)"
        ;;
    esac
    if [ "$n_restarts" -gt "$before_restarts" ]; then
      fail "kiri-node.service crash-looped after start (NRestarts=${n_restarts}; inspect with: journalctl -u kiri-node -n 50 --no-pager)"
    fi
    checks=$((checks + 1))
  done

  say ""
  say "Joined this Linux host (${host_name}) to Kiri Fleet (in-place, no disk changes)."
  say "Service status: systemctl status kiri-node"
  say "Approve from your laptop (if token was not --auto-approve):"
  say "  kiri hive approve"
  say "  kiri hive nodes"
}

run_install_disk() {
  [ "$OS" = "linux" ] || fail "install-disk must run on a Linux host (such as Rescue Mode or a live USB)"
  [ "$(id -u)" = "0" ] || fail "install-disk requires root (re-run with sudo)"
  [ -n "$TARGET_DISK" ] || fail "install-disk requires --disk <dev> (e.g. --disk /dev/sda or --disk /dev/nvme0n1)"
  [ -b "$TARGET_DISK" ] || fail "not a block device: ${TARGET_DISK}"

  case "$TARGET_DISK" in
    /dev/sd[a-z]|/dev/vd[a-z]|/dev/xvd[a-z]|/dev/nvme[0-9]n[0-9]|/dev/nvme[0-9]n[0-9][0-9]) ;;
    *) fail "refusing non-whole-disk path '${TARGET_DISK}' (expected /dev/sdX, /dev/vdX, /dev/xvdX, or /dev/nvmeXnY)" ;;
  esac

  if [ "$FORCE_DISK" != "1" ]; then
    if grep -q "^${TARGET_DISK}" /proc/mounts 2>/dev/null; then
      fail "${TARGET_DISK} has mounted partitions; unmount them first or pass --force"
    fi
  fi

  need_cmd dd
  need_cmd gunzip
  need_cmd mount
  need_cmd umount

  asset="kiri-linux-${TAG}-x86_64-cloud.raw.gz"
  say "Downloading ${asset}..."
  curl -fL --progress-bar "${BASE_URL}/${asset}" -o "$TMP/${asset}" || fail "download failed: ${asset}"
  verify_checksum "$TMP/SHA256SUMS" "$asset" "$TMP/${asset}"

  say "Flashing ${TARGET_DISK} (wiping existing partitions)..."
  gunzip -c "$TMP/${asset}" | dd of="$TARGET_DISK" bs=4M conv=fsync status=progress
  sync

  if command -v partprobe >/dev/null 2>&1; then
    partprobe "$TARGET_DISK" || true
  elif command -v blockdev >/dev/null 2>&1; then
    blockdev --rereadpt "$TARGET_DISK" || true
  fi
  sleep 2

  case "$TARGET_DISK" in
    /dev/nvme*)
      boot_part="${TARGET_DISK}p2"
      state_part="${TARGET_DISK}p3"
      ;;
    *)
      boot_part="${TARGET_DISK}2"
      state_part="${TARGET_DISK}3"
      ;;
  esac
  [ -b "$boot_part" ] || fail "expected KIRI_BOOT partition ${boot_part} did not appear after flashing"

  if [ -n "$CONFIG_FILE" ] || [ -n "$PKI_DIR" ]; then
    [ -b "$state_part" ] || fail "expected KIRI_STATE partition ${state_part} did not appear after flashing"
    mkdir -p "$TMP/state"
    mount "$state_part" "$TMP/state"
    if [ -n "$CONFIG_FILE" ]; then
      [ -f "$CONFIG_FILE" ] || { umount "$TMP/state" || true; fail "config file not found: ${CONFIG_FILE}"; }
      mkdir -p "$TMP/state/state"
      cp "$CONFIG_FILE" "$TMP/state/state/node.toml"
      chmod 0600 "$TMP/state/state/node.toml"
      say "Wrote declarative Kiri Config (${CONFIG_FILE}) to KIRI_STATE (/var/lib/kiri/state/node.toml)."
    fi
    if [ -n "$PKI_DIR" ]; then
      for f in ca.crt node.crt node.key; do
        [ -f "${PKI_DIR}/${f}" ] || { umount "$TMP/state" || true; fail "missing ${PKI_DIR}/${f}"; }
      done
      mkdir -p "$TMP/state/pki"
      chmod 0700 "$TMP/state/pki"
      cp "${PKI_DIR}/ca.crt" "$TMP/state/pki/ca.crt"
      cp "${PKI_DIR}/node.crt" "$TMP/state/pki/node.crt"
      cp "${PKI_DIR}/node.key" "$TMP/state/pki/node.key"
      chmod 0644 "$TMP/state/pki/ca.crt" "$TMP/state/pki/node.crt"
      chmod 0600 "$TMP/state/pki/node.key"
      say "Seeded direct mTLS PKI into KIRI_STATE (/var/lib/kiri/pki)."
    fi
    sync
    umount "$TMP/state"
  fi

  extra_args=""
  if [ -n "$FLEET_URL" ]; then
    [ -n "$CA_FP" ] || fail "--fleet also requires --ca-fp <64-hex-sha256>"
    [ -n "$JOIN_TOKEN" ] || fail "--fleet also requires --join <kjt_...>"
    extra_args="kiri.fleet=${FLEET_URL} kiri.ca_fp=${CA_FP} kiri.join=${JOIN_TOKEN}"
  fi
  if [ -n "$NODE_LABELS" ]; then
    extra_args="${extra_args:+${extra_args} }kiri.labels=${NODE_LABELS}"
  fi
  if [ "$ENABLE_K8S" = "1" ]; then
    extra_args="${extra_args:+${extra_args} }kiri.k8s=1"
  fi
  effective_k8s_role="$K8S_ROLE"
  if [ -z "$effective_k8s_role" ] && [ -n "$K8S_SERVER" ]; then
    effective_k8s_role="agent"
  fi
  if [ -n "$effective_k8s_role" ]; then
    case "$effective_k8s_role" in
      server|cp|control-plane) effective_k8s_role="server" ;;
      agent|worker)            effective_k8s_role="agent" ;;
      *) fail "invalid --k8s-role '${effective_k8s_role}' (expected server or agent)" ;;
    esac
    extra_args="${extra_args:+${extra_args} }kiri.k8s_role=${effective_k8s_role}"
  fi
  if [ "$ENABLE_K8S_HA" = "1" ]; then
    extra_args="${extra_args:+${extra_args} }kiri.k8s_ha=1"
  fi
  if [ -n "$K8S_VERSION" ]; then
    extra_args="${extra_args:+${extra_args} }kiri.k8s_version=${K8S_VERSION}"
  fi
  if [ -n "$K8S_SERVER" ]; then
    extra_args="${extra_args:+${extra_args} }kiri.k8s_server=${K8S_SERVER}"
  fi
  if [ -n "$K8S_TOKEN" ]; then
    extra_args="${extra_args:+${extra_args} }kiri.k8s_token=${K8S_TOKEN}"
  fi
  if [ "$ENABLE_DOCKER" = "1" ]; then
    extra_args="${extra_args:+${extra_args} }kiri.docker=1"
  fi
  if [ -n "$RUNTIME_ENGINE" ]; then
    extra_args="${extra_args:+${extra_args} }kiri.runtime=${RUNTIME_ENGINE}"
  fi

  if [ -n "$extra_args" ]; then
    mkdir -p "$TMP/boot"
    mount "$boot_part" "$TMP/boot"
    patched=0
    for cfg in "$TMP/boot/EFI/BOOT/grub.cfg" "$TMP/boot/boot/grub/grub.cfg"; do
      if [ -f "$cfg" ]; then
        awk -v extra="$extra_args" '
          /^[[:space:]]*linux[[:space:]]/ { print $0 " " extra; next }
          { print }
        ' "$cfg" >"${cfg}.new"
        mv "${cfg}.new" "$cfg"
        patched=$((patched + 1))
      fi
    done
    sync
    umount "$TMP/boot"
    [ "$patched" -gt 0 ] || fail "no grub.cfg found on ${boot_part} to inject boot parameters"
    say "Injected boot parameters into ${patched} GRUB config(s): ${extra_args}"
  fi

  say "Kiri Linux ${TAG} installed to ${TARGET_DISK}."
  if [ "$REBOOT_AFTER" = "1" ]; then
    say "Rebooting into Kiri Linux now..."
    reboot
  else
    say "Run 'reboot' to boot into Kiri Linux."
  fi
}

OS="$(detect_os)"
ARCH="$(detect_arch "$OS")"
TAG="$(resolve_version)"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

say "Kiri Linux ${TAG} (${OS}/${ARCH})"
BASE_URL="$(resolve_base_url "$TAG")"

case "$MODE" in
  kirictl)
    TARGET_BIN_DIR="$(choose_bin_dir)"
    install_binary kirictl
    say ""
    say "Try: kirictl --help"
    say "Docs: https://docs.runkiri.com/kiri-linux/"
    ;;
  all)
    TARGET_BIN_DIR="$(choose_bin_dir)"
    install_binary kirictl
    install_binary kiri-fleetd
    say ""
    say "Try: kiri-fleetd --help  |  kirictl --help"
    say "Docs: https://docs.runkiri.com/kiri-linux/quick-start/"
    ;;
  controller|fleet)
    TARGET_BIN_DIR="$(choose_bin_dir)"
    install_binary kirictl
    install_binary kiri-fleetd
    if [ "$STAGE_BUNDLE" = "1" ]; then
      stage_release_bundle "$RELEASES_DIR"
    fi
    if [ "$START_SERVICE" = "1" ]; then
      setup_systemd_fleetd
    else
      say ""
      say "Start the controller:"
      say "  kiri-fleetd --listen 0.0.0.0:8443 --public-url https://<CONTROLLER_IP>:8443 --san <CONTROLLER_IP> --data-dir /var/lib/kiri-fleet"
      say "Or install and start as a systemd service on Linux:"
      say "  curl -fsSL https://os.runkiri.com/install.sh | sh -s -- controller"
    fi
    ;;
  join)
    run_join_host
    ;;
  install-disk)
    run_install_disk
    ;;
  iso)
    asset="kiri-linux-${TAG}-x86_64.iso"
    download_asset "$asset" "${OUT_DIR}/${asset}"
    say "Write to USB: sudo dd if=${OUT_DIR}/${asset} of=/dev/sdX bs=4M status=progress conv=fsync"
    ;;
  cloud)
    asset="kiri-linux-${TAG}-x86_64-cloud.raw.gz"
    download_asset "$asset" "${OUT_DIR}/${asset}"
    say "Flash a disk with fleet enrollment in one command:"
    say "  curl -fsSL https://os.runkiri.com/install.sh | sudo sh -s -- install-disk --disk /dev/sda --fleet https://<IP>:8443 --ca-fp <SHA256> --join <kjt_...> --reboot"
    ;;
  bundle)
    stage_release_bundle "$RELEASES_DIR"
    ;;
esac
