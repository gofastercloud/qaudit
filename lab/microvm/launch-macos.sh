#!/usr/bin/env bash
set -euo pipefail

# Manage the qaudit-lab Lima (Apple Virtualisation / vz) microVM on macOS.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TEMPLATE="$SCRIPT_DIR/lima-qaudit-lab.yaml"
INSTANCE_NAME="qaudit-lab"
BUILD_DIR="$REPO_ROOT/build/lab-microvm"
BIN_PATH="$BUILD_DIR/qaudit-lab-linux"
PORT_BASE=18440

usage() {
  cat <<EOF
Usage: $(basename "$0") <command>

Commands:
  start    Cross-compile static Linux qaudit-lab and start the Lima vz microVM
  stop     Stop the running Lima microVM
  status   Show Lima microVM and qaudit-lab service status
  targets  Print target addresses and ready-to-run qaudit scan commands
  clean    Delete the Lima microVM instance and local build artefacts
EOF
}

require_lima() {
  if ! command -v limactl >/dev/null 2>&1; then
    echo "Error: limactl is not installed." >&2
    echo "Install Lima on macOS with Homebrew: brew install lima" >&2
    exit 1
  fi
}

detect_goarch() {
  case "$(uname -m)" in
    arm64|aarch64) echo "arm64" ;;
    x86_64|amd64)  echo "amd64" ;;
    *)
      echo "Error: unsupported host architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
}

build_binary() {
  local goarch
  goarch="$(detect_goarch)"
  mkdir -p "$BUILD_DIR"
  echo "Cross-compiling static Linux qaudit-lab (GOARCH=$goarch)..."
  (
    cd "$REPO_ROOT"
    GOOS=linux GOARCH="$goarch" CGO_ENABLED=0 \
      go build -trimpath -ldflags="-s -w" -o "$BIN_PATH" ./lab/cmd/qaudit-lab
  )
  echo "Built $BIN_PATH"
}

instance_exists() {
  limactl list --format '{{.Name}}' 2>/dev/null | grep -qx "$INSTANCE_NAME"
}

instance_status() {
  limactl list --format '{{.Name}} {{.Status}}' 2>/dev/null | awk -v n="$INSTANCE_NAME" '$1 == n {print $2}'
}

print_targets() {
  echo "qaudit-lab microVM endpoints (forwarded to 127.0.0.1, base port $PORT_BASE):"
  if instance_exists && [ "$(instance_status)" = "Running" ]; then
    if limactl shell "$INSTANCE_NAME" test -f /run/qaudit-lab/targets.txt 2>/dev/null; then
      limactl shell "$INSTANCE_NAME" cat /run/qaudit-lab/targets.txt
    else
      echo "Targets file not yet written; service may still be initialising."
    fi
  else
    echo "MicroVM '$INSTANCE_NAME' is not running."
  fi
  echo ""
  echo "Ready-to-run scan commands:"
  echo "  qaudit scan 127.0.0.1:$PORT_BASE"
  echo "  qaudit scan --discover 127.0.0.1"
}

cmd_start() {
  require_lima
  build_binary

  if instance_exists; then
    local st
    st="$(instance_status)"
    if [ "$st" = "Running" ]; then
      echo "Lima instance '$INSTANCE_NAME' is already running."
    else
      echo "Starting existing Lima instance '$INSTANCE_NAME'..."
      limactl start "$INSTANCE_NAME"
    fi
  else
    echo "Creating and starting Lima vz instance '$INSTANCE_NAME'..."
    limactl start --name="$INSTANCE_NAME" --tty=false \
      --set ".Param.repoDir=\"$REPO_ROOT\"" \
      "$TEMPLATE"
  fi

  print_targets
}

cmd_stop() {
  require_lima
  if instance_exists; then
    limactl stop "$INSTANCE_NAME"
  else
    echo "Lima instance '$INSTANCE_NAME' does not exist."
  fi
}

cmd_status() {
  require_lima
  if ! instance_exists; then
    echo "Lima instance '$INSTANCE_NAME' does not exist."
    exit 0
  fi
  limactl list "$INSTANCE_NAME"
  if [ "$(instance_status)" = "Running" ]; then
    limactl shell "$INSTANCE_NAME" systemctl status qaudit-lab.service --no-pager || true
  fi
}

cmd_targets() {
  require_lima
  print_targets
}

cmd_clean() {
  require_lima
  if instance_exists; then
    limactl delete --force "$INSTANCE_NAME"
  fi
  rm -rf "$BUILD_DIR"
  echo "Cleaned Lima instance '$INSTANCE_NAME' and $BUILD_DIR"
}

case "${1:-}" in
  start)   cmd_start ;;
  stop)    cmd_stop ;;
  status)  cmd_status ;;
  targets) cmd_targets ;;
  clean)   cmd_clean ;;
  *)
    usage
    exit 1
    ;;
esac
