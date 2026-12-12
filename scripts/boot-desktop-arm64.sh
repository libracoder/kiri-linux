#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="$REPO_ROOT/dist/arm64-vmlinuz"
INITRD="$REPO_ROOT/dist/arm64-initramfs.cpio"
DISK="$REPO_ROOT/dist/kiri-desktop-aarch64.img"

if [[ ! -f "$KERNEL" || ! -f "$INITRD" || ! -f "$DISK" ]]; then
  echo "Missing ARM64 desktop artifacts. Build them first:" >&2
  echo "  python3 scripts/build-desktop-arm64.py" >&2
  exit 1
fi

echo "Launching Kiri Desktop (ARM64 native HVF) in a macOS window..."
echo "Shortcuts inside Kiri Desktop:"
echo "  Super+Enter -> Foot Terminal    Super+Space -> App Launcher (Fuzzel)"
echo "  Super+B     -> Chromium Browser Super+F     -> Thunar Files"
echo "  Super+Shift+T -> Cycle all 10 Kiri themes live"
echo "  Click Dock icons or Control Center tiles/sliders directly with your mouse!"

exec qemu-system-aarch64 \
  -M virt,accel=hvf,highmem=on \
  -cpu host \
  -smp 4 \
  -m 2048 \
  -kernel "$KERNEL" \
  -initrd "$INITRD" \
  -append "console=ttyAMA0,115200 rdinit=/init quiet loglevel=2" \
  -drive "file=$DISK,format=raw,if=virtio" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:17443-:7443" \
  -device virtio-net-pci,netdev=net0 \
  -device virtio-gpu-pci,xres=1280,yres=800 \
  -device virtio-keyboard-pci \
  -device virtio-tablet-pci \
  -display cocoa \
  -serial stdio
