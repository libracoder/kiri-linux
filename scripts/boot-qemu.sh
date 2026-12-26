#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
STAGE="$DIST/initramfs-root"
PKI="$DIST/pki"
KERNEL="${KIRI_KERNEL:-$ROOT/../kiri/guest/out/Image}"
PORT="${KIRI_PORT:-7443}"
HTTP_PORT="${KIRI_HTTP_PORT:-8080}"
K8S_PORT="${KIRI_K8S_PORT:-6443}"
RAM="${KIRI_RAM:-1024M}"
AB_DISK="${KIRI_AB_DISK:-1}"
CONFIG="${KIRI_CONFIG:-$ROOT/examples/qemu-node.toml}"

if [[ ! -f "$KERNEL" ]]; then
  echo "Kernel not found at $KERNEL (set KIRI_KERNEL=/path/to/Image)" >&2
  exit 1
fi

mkdir -p "$DIST"

echo "==> Building host kiri-node CLI"
cargo build --manifest-path "$ROOT/Cargo.toml" --bin kiri-node --quiet

if [[ ! -f "$PKI/ca.crt" || ! -f "$PKI/viewer.crt" ]]; then
  echo "==> Generating RBAC mTLS PKI in $PKI"
  "$ROOT/target/debug/kiri-node" pki init --dir "$PKI" --node kiri-qemu-01 --san 10.0.2.15 --san 127.0.0.1
fi

echo "==> Cross-compiling static aarch64-unknown-linux-musl kiri-initd (PID 1)"
cargo zigbuild --manifest-path "$ROOT/Cargo.toml" --target aarch64-unknown-linux-musl --bin kiri-initd --release

echo "==> Assembling minimal initramfs (PID 1 = kiri-initd, zero systemd/ssh/shell)"
rm -rf "$STAGE"
mkdir -p "$STAGE"/{proc,sys,dev,run,tmp,etc/kiri/pki}
cp "$ROOT/target/aarch64-unknown-linux-musl/release/kiri-initd" "$STAGE/init"
chmod 0755 "$STAGE/init"
cp "$CONFIG" "$STAGE/etc/kiri/node.toml"
cp "$PKI/ca.crt" "$PKI/node.crt" "$PKI/node.key" "$STAGE/etc/kiri/pki/"
chmod 0600 "$STAGE/etc/kiri/pki/node.key"

(cd "$STAGE" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null > "$DIST/initramfs.cpio")
SIZE=$(du -h "$DIST/initramfs.cpio" | awk '{print $1}')
echo "==> Built $DIST/initramfs.cpio ($SIZE)"

DRIVE_ARGS=()
if [[ "$AB_DISK" == "1" ]]; then
  DISK_IMG="${KIRI_DISK_IMG:-$DIST/ab-disk.img}"
  if [[ ! -f "$DISK_IMG" ]]; then
    echo "==> Building 2048 MiB GPT A/B immutable disk ($DISK_IMG)"
    cargo run --manifest-path "$ROOT/Cargo.toml" --release --locked -p kiri-imgbuild -- ab-disk \
      --output "$DISK_IMG" \
      --size-mib 2048 \
      --arch arm64 \
      --init-bin "$ROOT/target/aarch64-unknown-linux-musl/release/kiri-initd" \
      --verify
  fi
  DRIVE_ARGS=(-drive "file=$DISK_IMG,format=raw,if=virtio")
else
  STATE_IMG="$DIST/state.img"
  MKFS_EXT4="$(command -v mkfs.ext4 || echo /opt/homebrew/opt/e2fsprogs/sbin/mkfs.ext4)"
  if [[ ! -f "$STATE_IMG" && -x "$MKFS_EXT4" ]]; then
    echo "==> Creating 256 MiB persistent ext4 state disk ($STATE_IMG)"
    truncate -s 256M "$STATE_IMG"
    "$MKFS_EXT4" -q -L kiri-state "$STATE_IMG"
  fi
  if [[ -f "$STATE_IMG" ]]; then
    DRIVE_ARGS=(-drive "file=$STATE_IMG,format=raw,if=virtio")
  fi
fi

if [[ "${BUILD_ONLY:-0}" == "1" ]]; then
  exit 0
fi

echo "==> Booting Kiri Linux in QEMU (mTLS=127.0.0.1:$PORT, HTTP=127.0.0.1:$HTTP_PORT, k8s=127.0.0.1:$K8S_PORT)"
echo "    Test from another terminal:"
echo "    $ROOT/target/debug/kiri-node status --addr 127.0.0.1:$PORT --pki-dir $PKI"
exec qemu-system-aarch64 \
  -M virt -accel hvf -cpu host -m "$RAM" -smp 2 \
  -rtc base=utc \
  -kernel "$KERNEL" \
  -initrd "$DIST/initramfs.cpio" \
  -append "console=hvc0 rdinit=/init quiet" \
  -display none -serial none \
  -chardev stdio,id=con \
  -device virtio-serial-pci -device virtconsole,chardev=con \
  "${DRIVE_ARGS[@]}" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${PORT}-:7443,hostfwd=tcp:127.0.0.1:${HTTP_PORT}-:8080,hostfwd=tcp:127.0.0.1:${K8S_PORT}-:6443" \
  -device virtio-net-pci,netdev=net0
