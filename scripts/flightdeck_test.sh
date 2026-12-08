#!/usr/bin/env bash
set -euo pipefail

GO_TOOLCHAIN="/home/pi/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-arm64/bin/go"
if [[ -x "${GO_TOOLCHAIN}" ]]; then
  GO_BIN="${GO_TOOLCHAIN}"
else
  GO_BIN="$(command -v go)"
fi

if [[ -z "${GO_BIN:-}" ]]; then
  echo "error: go binary not found" >&2
  exit 1
fi

echo "==> Using Go binary: ${GO_BIN} ($(${GO_BIN} version))"

echo "==> Running go vet ./..."
"${GO_BIN}" vet ./...

echo "==> Running go test ./..."
"${GO_BIN}" test ./...

echo "==> Running FIPS 140-only test suite (GOFIPS140=latest GODEBUG=fips140=only)..."
GOFIPS140=latest GODEBUG=fips140=only "${GO_BIN}" test ./...

echo "==> Running JA4+ non-commercial build-tag tests (./pkg/fingerprint)..."
"${GO_BIN}" test -tags ja4plus_noncommercial ./pkg/fingerprint
