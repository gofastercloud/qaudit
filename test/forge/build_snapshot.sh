#!/usr/bin/env bash
set -euo pipefail
# Build minimal qaudit-forge ext4 rootfs image containing static qaudit-forge binary
# for Firecracker v1.18+ / vfkit v0.6.4 MAP_PRIVATE CoW snapshots.

OUT_DIR="${1:-build/forge}"
mkdir -p "$OUT_DIR"

CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$OUT_DIR/qaudit-forge" ./cmd/qaudit-forge
echo "Built static qaudit-forge -> $OUT_DIR/qaudit-forge"

if command -v mke2fs >/dev/null 2>&1; then
  ROOT_DIR="$(mktemp -d)"
  trap 'rm -rf "$ROOT_DIR"' EXIT
  mkdir -p "$ROOT_DIR/bin" "$ROOT_DIR/sbin" "$ROOT_DIR/etc" "$ROOT_DIR/proc" "$ROOT_DIR/sys"
  cp "$OUT_DIR/qaudit-forge" "$ROOT_DIR/bin/qaudit-forge"
  cat > "$ROOT_DIR/sbin/init" <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
ip link set lo up
exec /bin/qaudit-forge serve --bind 10.254.0.1 --manifest /etc/manifest.truth.json
EOF
  chmod +x "$ROOT_DIR/sbin/init"
  mke2fs -t ext4 -d "$ROOT_DIR" -r 1 -N 0 -m 5 "$OUT_DIR/rootfs.ext4" 32M >/dev/null
  echo "Built ext4 rootfs -> $OUT_DIR/rootfs.ext4"
else
  echo "mke2fs not installed; skipping ext4 packing (use loopback mode: qaudit-forge serve)"
fi
