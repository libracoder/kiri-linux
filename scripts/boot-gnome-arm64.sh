#!/usr/bin/env bash
# Boot Kiri Linux Desktop (GNOME 48, ARM64) in a native macOS window via QEMU HVF.
# Supports live exploration AND full disk installation onto a persistent 20 GiB QCOW2 disk.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ISO="${1:-$REPO_ROOT/dist/desktop/arm64/kiri-linux-desktop-aarch64.iso}"
STATE_DIR="${KIRI_GNOME_STATE_DIR:-$REPO_ROOT/dist/desktop/arm64/vm-gnome}"
VARS="$STATE_DIR/edk2-arm-vars.fd"
DISK="$STATE_DIR/disk.qcow2"
FW="/opt/homebrew/share/qemu/edk2-aarch64-code.fd"

if [ ! -f "$ISO" ]; then
    echo "ISO not found: $ISO"
    echo "Build it first with: python3 scripts/build-desktop-iso.py --edition gnome --arch arm64 --build"
    exit 1
fi
if ! command -v qemu-system-aarch64 >/dev/null 2>&1; then
    echo "qemu-system-aarch64 not found. Install via: brew install qemu"
    exit 1
fi

mkdir -p "$STATE_DIR"
if [ ! -f "$VARS" ]; then
    if [ -f /opt/homebrew/share/qemu/edk2-arm-vars.fd ]; then
        cp /opt/homebrew/share/qemu/edk2-arm-vars.fd "$VARS"
    else
        dd if=/dev/zero of="$VARS" bs=1m count=64 status=none
    fi
fi
if [ ! -f "$DISK" ]; then
    qemu-img create -f qcow2 "$DISK" 20G >/dev/null
fi

echo "Launching Kiri Linux Desktop (GNOME 48 ARM64)..."
echo "  Web Installer    : http://127.0.0.1:18081/desktop"

exec qemu-system-aarch64 \
    -machine virt,accel=hvf,highmem=on \
    -cpu host -smp 4 -m 4096 \
    -drive if=pflash,format=raw,readonly=on,file="$FW" \
    -drive if=pflash,format=raw,file="$VARS" \
    -device virtio-gpu-pci,xres=1440,yres=900 \
    -audiodev coreaudio,id=snd0 \
    -device qemu-xhci -device usb-kbd -device usb-tablet -device usb-audio,audiodev=snd0 \
    -device virtio-net-pci,netdev=net0 \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:18081-:8080 \
    -device virtio-scsi-pci \
    -drive id=hd0,if=none,format=qcow2,file="$DISK" \
    -device scsi-hd,drive=hd0 \
    -drive id=cd0,if=none,format=raw,readonly=on,file="$ISO" \
    -device scsi-cd,drive=cd0 \
    -display cocoa,show-cursor=on
