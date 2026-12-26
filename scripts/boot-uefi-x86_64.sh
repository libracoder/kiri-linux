#!/usr/bin/env bash
# Boot the ThinkPad x86_64 Kiri image in qemu-system-x86_64 with OVMF UEFI firmware.
#
# Builds dist/kiri-thinkpad-x86_64.img when it is missing (or when REBUILD=1), then boots it
# with the disk on virtio-blk and the NIC on virtio-net. Host ports forward to the node:
#   7443  mTLS control API      8080  hello-web container      6443  Kubernetes API (when enabled)
#
# Usage:
#   scripts/boot-uefi-x86_64.sh              boot (build first if needed)
#   REBUILD=1 scripts/boot-uefi-x86_64.sh    rebuild the image, then boot it
#   MEM=4096 SMP=4 scripts/boot-uefi-x86_64.sh
#
# Under TCG the default CPU is qemu64: with -cpu max this kernel hit an int3 Oops in
# sched_clock during early boot. Leave with Ctrl-A then X (serial console, -nographic).
#
# Overrides: IMG, OVMF_CODE, OVMF_VARS_TEMPLATE, QEMU, MEM, SMP, ACCEL, CPU, NET_FORWARDS.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMG="${IMG:-$ROOT/dist/kiri-thinkpad-x86_64.img}"
CACHE="$ROOT/dist/x86_64-cache"
QEMU="${QEMU:-qemu-system-x86_64}"
MEM="${MEM:-2048}"
SMP="${SMP:-2}"
NET_FORWARDS="${NET_FORWARDS:-hostfwd=tcp::7443-:7443,hostfwd=tcp::8080-:8080,hostfwd=tcp::6443-:6443}"

case "$(uname -s)" in
    Darwin)
        OVMF_CODE="${OVMF_CODE:-/opt/homebrew/share/qemu/edk2-x86_64-code.fd}"
        OVMF_VARS_TEMPLATE="${OVMF_VARS_TEMPLATE:-/opt/homebrew/share/qemu/edk2-i386-vars.fd}"
        if [ "$(uname -m)" = "x86_64" ]; then
            ACCEL="${ACCEL:-hvf}"
            CPU="${CPU:-host}"
        else
            # Apple silicon cannot accelerate x86_64 guests, so QEMU translates them (slow but correct).
            ACCEL="${ACCEL:-tcg}"
            CPU="${CPU:-qemu64}"
        fi
        ;;
    Linux)
        OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE.fd}"
        OVMF_VARS_TEMPLATE="${OVMF_VARS_TEMPLATE:-/usr/share/OVMF/OVMF_VARS.fd}"
        if [ -r /dev/kvm ]; then
            ACCEL="${ACCEL:-kvm}"
            CPU="${CPU:-host}"
        else
            ACCEL="${ACCEL:-tcg}"
            CPU="${CPU:-qemu64}"
        fi
        ;;
    *)
        echo "error: unsupported host $(uname -s)" >&2
        exit 1
        ;;
esac

if [ ! -f "$OVMF_CODE" ]; then
    echo "error: OVMF firmware not found at $OVMF_CODE (brew install qemu, or apt install ovmf)" >&2
    exit 1
fi
if [ ! -f "$OVMF_VARS_TEMPLATE" ]; then
    echo "error: OVMF variable store template not found at $OVMF_VARS_TEMPLATE" >&2
    exit 1
fi
if ! command -v "$QEMU" >/dev/null 2>&1; then
    echo "error: $QEMU not found (install QEMU, or set QEMU=/path/to/qemu-system-x86_64)" >&2
    exit 1
fi

if [ ! -f "$IMG" ] || [ "${REBUILD:-0}" = "1" ]; then
    echo "building $IMG"
    cargo run --manifest-path "$ROOT/Cargo.toml" --release --locked -p kiri-imgbuild -- thinkpad-usb --output "$IMG" --verify
fi

# OVMF keeps UEFI variables in a writable copy, so each run starts from the template.
mkdir -p "$CACHE"
OVMF_VARS="$CACHE/OVMF_VARS-x86_64.fd"
if [ ! -f "$OVMF_VARS" ]; then
    cp "$OVMF_VARS_TEMPLATE" "$OVMF_VARS"
fi

echo "booting $IMG with $QEMU (accel=$ACCEL cpu=$CPU mem=${MEM}M smp=$SMP)"
echo "forwards: $NET_FORWARDS"
exec "$QEMU" \
    -machine "q35,accel=$ACCEL" \
    -cpu "$CPU" \
    -smp "$SMP" \
    -m "$MEM" \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$OVMF_CODE" \
    -drive "if=pflash,format=raw,unit=1,file=$OVMF_VARS" \
    -drive "if=none,id=kiridisk,format=raw,file=$IMG" \
    -device "virtio-blk-pci,drive=kiridisk" \
    -netdev "user,id=net0,$NET_FORWARDS" \
    -device "virtio-net-pci,netdev=net0" \
    -nographic
