#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

MODE="local"
NETEM_PRESET="${NETEM_PRESET:-clean-lan}"
TAP_DEV="${TAP_DEV:-tap-forge0}"
MICROVM_BRIDGE="${QAUDIT_MICROVM_BRIDGE:-10.254.0.1}"
FC_SOCK="${FC_SOCK:-/tmp/qaudit-forge-int.sock}"
FC_KERNEL="${FC_KERNEL:-test/forge/vmlinux}"
FC_ROOTFS="${FC_ROOTFS:-test/forge/rootfs.ext4}"

usage() {
  cat <<'EOF'
Usage: test/integrations/run_range_integrations.sh [--mode=local|container|microvm] [--netem=clean-lan|wan-lossy|pmtud-blackhole]

Modes:
  --mode=local      Default unprivileged loopback live Forge + qauditd integration suite
  --mode=container  Docker Compose multi-container range (forge-range + qauditd + integration-runner)
  --mode=microvm    Firecracker v1.18 KVM microVM boot + netem + live integration suite
EOF
}

for arg in "$@"; do
  case "$arg" in
    --mode=*)
      MODE="${arg#--mode=}"
      ;;
    --netem=*)
      NETEM_PRESET="${arg#--netem=}"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      usage >&2
      exit 2
      ;;
  esac
done

resolve_go_bin() {
  local preferred="/home/pi/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-arm64/bin/go"
  if [[ -x "$preferred" ]]; then
    echo "$preferred"
    return
  fi
  command -v go
}

GO_BIN="$(resolve_go_bin)"
if [[ -z "${GO_BIN:-}" ]]; then
  echo "ERROR: Go toolchain not found" >&2
  exit 1
fi

case "$MODE" in
  local)
    echo "[qaudit-integrations] mode=local go=$GO_BIN"
    if command -v luac >/dev/null 2>&1; then
      luac -p integrations/nmap/qaudit.nse
    fi
    "$GO_BIN" test -v ./test/integrations/...
    ;;

  container)
    echo "[qaudit-integrations] mode=container"
    COMPOSE_FILE="$REPO_ROOT/test/integrations/compose.integrations.yml"
    cleanup_container() {
      docker compose -f "$COMPOSE_FILE" down -v --remove-orphans >/dev/null 2>&1 || true
    }
    trap cleanup_container EXIT
    docker compose -f "$COMPOSE_FILE" up --build --abort-on-container-exit --exit-code-from integration-runner
    ;;

  microvm)
    echo "[qaudit-integrations] mode=microvm netem=$NETEM_PRESET tap=$TAP_DEV bridge=$MICROVM_BRIDGE"
    FORGE_BIN="$REPO_ROOT/build/qaudit-forge"
    mkdir -p "$REPO_ROOT/build"
    CGO_ENABLED=0 "$GO_BIN" build -trimpath -o "$FORGE_BIN" ./cmd/qaudit-forge

    "$FORGE_BIN" caps
    if [[ ! -e /dev/kvm ]] || ! command -v firecracker >/dev/null 2>&1; then
      echo "ERROR: --mode=microvm requires /dev/kvm and firecracker v1.18+ in PATH (use --mode=local or --mode=container on hosts without KVM)" >&2
      exit 1
    fi
    if [[ ! -f "$FC_ROOTFS" && -f "build/forge/rootfs.ext4" ]]; then
      FC_ROOTFS="build/forge/rootfs.ext4"
    fi
    if [[ ! -f "$FC_KERNEL" || ! -f "$FC_ROOTFS" ]]; then
      echo "ERROR: missing Firecracker kernel ($FC_KERNEL) or rootfs ($FC_ROOTFS); build rootfs via test/forge/build_snapshot.sh" >&2
      exit 1
    fi

    rm -f "$FC_SOCK"
    firecracker --api-sock "$FC_SOCK" >/tmp/qaudit-firecracker-int.log 2>&1 &
    FC_PID=$!
    cleanup_microvm() {
      kill "$FC_PID" >/dev/null 2>&1 || true
      wait "$FC_PID" >/dev/null 2>&1 || true
      rm -f "$FC_SOCK"
    }
    trap cleanup_microvm EXIT

    for _ in $(seq 1 30); do
      if [[ -S "$FC_SOCK" ]]; then
        break
      fi
      sleep 0.1
    done

    "$FORGE_BIN" boot \
      --sock "$FC_SOCK" \
      --kernel "$FC_KERNEL" \
      --rootfs "$FC_ROOTFS" \
      --tap "$TAP_DEV"

    NETEM_CMD="$("$FORGE_BIN" netem --iface "$TAP_DEV" --preset "$NETEM_PRESET")"
    echo "[qaudit-integrations] netem command: $NETEM_CMD"
    if [[ "$(id -u)" -eq 0 ]] && ip link show "$TAP_DEV" >/dev/null 2>&1; then
      # shellcheck disable=SC2086
      $NETEM_CMD
    fi

    QAUDIT_FORGE_HOST="$MICROVM_BRIDGE" "$GO_BIN" test -v ./test/integrations/...
    ;;

  *)
    echo "ERROR: invalid --mode=$MODE (expected local, container, or microvm)" >&2
    usage >&2
    exit 2
    ;;
esac
