#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v go >/dev/null 2>&1; then
  printf 'ERROR: go is required to run ./lab/demo.sh\n' >&2
  exit 1
fi

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
CBOM_OUT="${QAUDIT_DEMO_CBOM:-$TMP_BASE/qaudit-challenge-cbom.cdx.json}"
DEMO_TMP="$(mktemp -d "$TMP_BASE/qaudit-demo.XXXXXX")"
BIN="$DEMO_TMP/qaudit-lab"

cleanup() {
  rm -rf "$DEMO_TMP"
}
trap cleanup EXIT INT TERM

go build -o "$BIN" ./lab/cmd/qaudit-lab
"$BIN" --challenge --cbom-out "$CBOM_OUT"
