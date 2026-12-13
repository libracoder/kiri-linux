#!/bin/sh
# Kiri Linux one-line installer (POSIX sh, macOS and Linux).
#
# Install kirictl (default):
#   curl -fsSL https://runkiri.com/kiri-linux/install.sh | sh
#
# Install kirictl + kiri-fleetd:
#   curl -fsSL https://runkiri.com/kiri-linux/install.sh | sh -s -- fleet
#
# Install and start kiri-fleetd as a systemd service on Linux:
#   curl -fsSL https://runkiri.com/kiri-linux/install.sh | sh -s -- fleet --start --public-url https://<IP>:8443
#
# Download SHA-256 verified OS images:
#   curl -fsSL https://runkiri.com/kiri-linux/install.sh | sh -s -- iso
#   curl -fsSL https://runkiri.com/kiri-linux/install.sh | sh -s -- cloud
#   curl -fsSL https://runkiri.com/kiri-linux/install.sh | sh -s -- bundle

set -eu

REPO="${KIRI_LINUX_REPO:-libracoder/kiri-linux}"
FALLBACK_VERSION="v0.2.0-beta.1"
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

say() { printf '%s\n' "$*"; }
fail() { printf 'kiri-linux install: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  curl -fsSL https://runkiri.com/kiri-linux/install.sh | sh
  curl -fsSL https://runkiri.com/kiri-linux/install.sh | sh -s -- [MODE] [OPTIONS]

Modes:
  kirictl   Install kirictl CLI (default)
  fleet     Install kiri-fleetd and kirictl (add --start on Linux for systemd)
  all       Install both kirictl and kiri-fleetd binaries
  iso       Download and verify the bootable hybrid BIOS/UEFI x86_64 ISO
  cloud     Download and verify the Hetzner/KVM cloud GPT disk image (.raw.gz)
  bundle    Download and stage the A/B release bundle under <releases-dir>/<ver>/x86_64/

Options:
  --version <tag>       Pin release tag (default: latest release, fallback v0.2.0-beta.1)
  --bin-dir <dir>       Install binaries to this directory (default: /usr/local/bin or ~/.local/bin)
  --out-dir <dir>       Output directory for iso/cloud downloads (default: current directory)
  --start               Linux systemd: create, enable and start kiri-fleetd.service (fleet mode)
  --stage-bundle        Also stage the A/B release bundle in --releases-dir (fleet mode)
  --public-url <url>    Public controller URL for kiri-fleetd (implies --san host extraction)
  --listen <addr>       TLS listen address for kiri-fleetd (default: 0.0.0.0:8443)
  --san <ip-or-dns>     Extra TLS SAN for kiri-fleetd (repeatable)
  --data-dir <dir>      kiri-fleetd data directory (default: /var/lib/kiri-fleet)
  --releases-dir <dir>  kiri-fleetd releases directory (default: /var/lib/kiri-fleet/releases)
  --fleet-name <name>   Fleet display name (default: Kiri Fleet)
  -h, --help            Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    kirictl|fleet|all|iso|cloud|bundle)
      MODE="$1"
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
  # Prefer GitHub API latest release (includes prereleases via /releases?per_page=1).
  tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases?per_page=1" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1 || true)"
  if [ -n "$tag" ]; then
    printf '%s' "$tag"
  else
    printf '%s' "$FALLBACK_VERSION"
  fi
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
    mv "$TMP/unpack-${name}/${name}" "$TARGET_BIN_DIR/${name}"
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
  # Strip leading 'v' and any prerelease suffix for slot version folder (v0.2.0-beta.1 -> 0.2.0)
  ver_clean="$(printf '%s' "$TAG" | sed 's/^v//; s/-.*$//')"
  slot_dir="${dest_dir}/${ver_clean}/x86_64"
  bundle_asset="kiri-linux-${TAG}-x86_64-bundle.tar.gz"
  manifest_asset="kiri-linux-${TAG}-x86_64-manifest.json"

  say "Downloading ${bundle_asset} and ${manifest_asset}..."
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
  [ "$OS" = "linux" ] || fail "--start requires Linux with systemd (on macOS, run kiri-fleetd directly)"
  [ -d /run/systemd/system ] || fail "systemd not detected; run kiri-fleetd directly instead"

  run_root mkdir -p "$DATA_DIR" "$RELEASES_DIR"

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

  say ""
  say "kiri-fleetd is running (systemctl status kiri-fleetd)."
  if [ -n "$PUBLIC_URL" ]; then
    say "Fleet Console: ${PUBLIC_URL}/"
  else
    say "Fleet Console: https://${LISTEN_ADDR}/"
  fi
  say "View generated CA fingerprint and join details:"
  say "  journalctl -u kiri-fleetd -n 30 --no-pager"
  say "Admin token file:"
  say "  ${DATA_DIR}/admin.token"
}

OS="$(detect_os)"
ARCH="$(detect_arch "$OS")"
TAG="$(resolve_version)"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

say "Kiri Linux ${TAG} (${OS}/${ARCH})"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "$TMP/SHA256SUMS" || fail "could not download ${BASE_URL}/SHA256SUMS"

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
  fleet)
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
      say "  curl -fsSL https://runkiri.com/kiri-linux/install.sh | sh -s -- fleet --start --public-url https://<CONTROLLER_IP>:8443"
    fi
    ;;
  iso)
    asset="kiri-linux-${TAG}-x86_64.iso"
    download_asset "$asset" "${OUT_DIR}/${asset}"
    say "Write to USB: sudo dd if=${OUT_DIR}/${asset} of=/dev/sdX bs=4M status=progress conv=fsync"
    ;;
  cloud)
    asset="kiri-linux-${TAG}-x86_64-cloud.raw.gz"
    download_asset "$asset" "${OUT_DIR}/${asset}"
    say "Flash in Rescue Mode: gunzip -c ${OUT_DIR}/${asset} | dd of=/dev/sda bs=4M status=progress conv=fsync"
    ;;
  bundle)
    stage_release_bundle "$RELEASES_DIR"
    ;;
esac
