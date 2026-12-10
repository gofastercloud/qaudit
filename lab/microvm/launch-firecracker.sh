#!/usr/bin/env bash
set -euo pipefail

# Manage the qaudit-lab Firecracker microVM on Linux KVM hosts.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CONFIG_TEMPLATE="$SCRIPT_DIR/firecracker-config.json"
BUILD_DIR="$REPO_ROOT/build/lab-microvm"
BIN_PATH="$BUILD_DIR/qaudit-lab-linux"
ROOTFS_PATH="$BUILD_DIR/rootfs.ext4"
RUNTIME_CONFIG="$BUILD_DIR/firecracker-runtime.json"
PID_FILE="$BUILD_DIR/firecracker.pid"
LOG_FILE="$BUILD_DIR/firecracker.log"
TAP_DEV="tap-qaudit-lab"
HOST_IP="172.28.1.1/30"
GUEST_IP="172.28.1.2"
PORT_BASE=18440

usage() {
  cat <<EOF
Usage: $(basename "$0") <command>

Commands:
  build-rootfs  Compile static qaudit-lab and pack a minimal ext4 rootfs image
  start         Launch the Firecracker microVM using KERNEL_IMAGE and rootfs.ext4
  stop          Stop the running Firecracker microVM
  status        Show Firecracker microVM status and scan commands

Environment:
  KERNEL_IMAGE  Path to an uncompressed Linux vmlinux kernel for Firecracker
EOF
}

print_kernel_help() {
  cat >&2 <<'EOF'
Error: KERNEL_IMAGE is not set or does not exist.

Obtain a standard Firecracker vmlinux kernel locally (do not commit binaries to git),
for example from the official Firecracker CI artifacts for your architecture, then run:
  export KERNEL_IMAGE=/path/to/vmlinux
EOF
}

cmd_build_rootfs() {
  if ! command -v mke2fs >/dev/null 2>&1; then
    echo "Error: mke2fs (e2fsprogs) is required to pack $ROOTFS_PATH" >&2
    exit 1
  fi

  mkdir -p "$BUILD_DIR"
  echo "Compiling static Linux qaudit-lab..."
  (
    cd "$REPO_ROOT"
    GOOS=linux CGO_ENABLED=0 \
      go build -trimpath -ldflags="-s -w" -o "$BIN_PATH" ./lab/cmd/qaudit-lab
  )

  local root_dir
  root_dir="$(mktemp -d)"
  trap 'rm -rf "$root_dir"' EXIT

  mkdir -p "$root_dir/bin" "$root_dir/sbin" "$root_dir/etc" "$root_dir/proc" "$root_dir/sys" "$root_dir/dev"
  cp "$BIN_PATH" "$root_dir/bin/qaudit-lab"

  cat > "$root_dir/sbin/init" <<EOF
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
ip link set lo up
ip link set eth0 up
ip addr add ${GUEST_IP}/30 dev eth0
ip route add default via 172.28.1.1
exec /bin/qaudit-lab --bind 0.0.0.0 --port-base ${PORT_BASE}
EOF
  chmod +x "$root_dir/sbin/init"

  mke2fs -t ext4 -d "$root_dir" -r 1 -N 0 -m 5 "$ROOTFS_PATH" 32M >/dev/null
  echo "Built ext4 rootfs -> $ROOTFS_PATH"
}

check_kvm_host() {
  if [ ! -e /dev/kvm ]; then
    echo "Error: /dev/kvm not found. Firecracker requires a Linux host with KVM enabled." >&2
    exit 1
  fi
  if ! command -v firecracker >/dev/null 2>&1; then
    echo "Error: firecracker binary not found in PATH." >&2
    exit 1
  fi
  if [ -z "${KERNEL_IMAGE:-}" ] || [ ! -f "${KERNEL_IMAGE:-}" ]; then
    print_kernel_help
    exit 1
  fi
}

setup_tap() {
  if command -v ip >/dev/null 2>&1; then
    if ! ip link show "$TAP_DEV" >/dev/null 2>&1; then
      ip tuntap add dev "$TAP_DEV" mode tap 2>/dev/null || {
        echo "Warning: failed to create $TAP_DEV (try running with sudo or pre-creating the TAP device)." >&2
        return 0
      }
      ip addr add "$HOST_IP" dev "$TAP_DEV" 2>/dev/null || true
      ip link set "$TAP_DEV" up 2>/dev/null || true
    fi
  fi
}

render_config() {
  python3 - "$CONFIG_TEMPLATE" "$RUNTIME_CONFIG" "$KERNEL_IMAGE" "$ROOTFS_PATH" <<'PY'
import json
import sys

tmpl, out, kernel, rootfs = sys.argv[1:5]
with open(tmpl, "r", encoding="utf-8") as fh:
    cfg = json.load(fh)
cfg["boot-source"]["kernel_image_path"] = kernel
cfg["drives"][0]["path_on_host"] = rootfs
with open(out, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
PY
}

is_running() {
  [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null
}

cmd_start() {
  check_kvm_host
  if [ ! -f "$ROOTFS_PATH" ]; then
    cmd_build_rootfs
  fi

  if is_running; then
    echo "Firecracker microVM is already running (PID $(cat "$PID_FILE"))."
    exit 0
  fi

  setup_tap
  render_config

  nohup firecracker --no-api --config-file "$RUNTIME_CONFIG" >"$LOG_FILE" 2>&1 &
  echo $! > "$PID_FILE"
  echo "Started Firecracker microVM (PID $(cat "$PID_FILE"))"
  echo "Guest IP: $GUEST_IP (port base $PORT_BASE)"
  echo "Scan with: qaudit scan --discover $GUEST_IP"
}

cmd_stop() {
  if is_running; then
    local pid
    pid="$(cat "$PID_FILE")"
    kill "$pid"
    rm -f "$PID_FILE"
    echo "Stopped Firecracker microVM (PID $pid)."
  else
    rm -f "$PID_FILE"
    echo "Firecracker microVM is not running."
  fi
}

cmd_status() {
  if is_running; then
    echo "Firecracker microVM is running (PID $(cat "$PID_FILE"))."
    echo "Guest IP: $GUEST_IP (port base $PORT_BASE)"
    echo "Scan with: qaudit scan --discover $GUEST_IP"
  else
    echo "Firecracker microVM is not running."
  fi
}

case "${1:-}" in
  build-rootfs) cmd_build_rootfs ;;
  start)        cmd_start ;;
  stop)         cmd_stop ;;
  status)       cmd_status ;;
  *)
    usage
    exit 1
    ;;
esac
