# macOS Development & Runtime Quirks

`qaudit`, `qauditd`, `qaudit-forge`, and the full verification suite run natively on macOS (`darwin/arm64` and `darwin/amd64`) using Go 1.27.5+. Because several high-throughput data-plane features rely on Linux kernel interfaces, keep the following platform-specific behaviours in mind when developing or testing on macOS.

## 1. Go Toolchain
- `go.mod` pins `go 1.27.5`. If Homebrew's `go` is older, Go's toolchain auto-download (`GOTOOLCHAIN=auto`) automatically fetches `go1.27.5` for `darwin/arm64` on first invocation.
- Both `Makefile` and `scripts/flightdeck_test.sh` fall back to `go` on `PATH` when the Linux Pi toolchain path is absent.

## 2. Standard Socket Fallback (`AF_XDP`, `io_uring`, Kernel Socket Options)
- Linux-only accelerators (`AF_XDP` via `go-afxdp`, `io_uring` via `gouring`) and Linux-only socket options (`IP_BIND_ADDRESS_NO_PORT`, `TCP_QUICKACK`) are compile-gated out on `!linux` builds.
- `./build/qaudit preflight` on macOS intentionally reports `io_uring: false`, `CAP_NET_RAW: false`, `RLIMIT_NOFILE: 0 (ok=false)`, and emits:
  `WARN: non-Linux OS: AF_XDP and io_uring disabled; using standard socket fallback`
- Pure-Go packet builders (`pkg/transport/afxdp/packet.go`) remain available cross-platform for unit testing.

## 3. UDP Batch Writes (No `sendmmsg`)
- macOS does not implement Linux's `sendmmsg(2)` syscall, so `golang.org/x/net/ipv4.PacketConn.WriteBatch` sends **one datagram per call** and returns `(1, nil)`.
- `transport.UDPBatchConn.WriteBatch` loops over remaining slices until all payloads are transmitted (falling back to `WriteTo` on error). Any new batch-UDP callers must not assume a single `ipv4.PacketConn.WriteBatch` call drains the entire slice.

## 4. Unix Domain Socket 104-Byte `sun_path` Limit
- macOS enforces a 104-byte limit on `sockaddr_un.sun_path` (including the NUL terminator), and `t.TempDir()` expands under `/var/folders/<hash>/<hash>/T/<TestName>...`, which frequently exceeds 104 bytes and fails `bind`/`connect` with `invalid argument`.
- Always place Unix domain sockets (for `qauditd`, JSON-RPC sidecars, and tests) in short paths such as `/tmp/qaudit-*.sock` with explicit cleanup.

## 5. `qaudit-forge` Backend & MicroVMs
- `./build/qaudit-forge caps` reports `selected_backend: "loopback"` unless `vfkit` is installed on `PATH`.
- The `loopback` backend boots all core, delta, extended (SMTP STARTTLS, DTLS 1.2, legacy TLS 1.0/CBC), and perf-bank personas on `127.0.0.1:0` with full Ed25519 oracle verification:
  ```bash
  ./build/qaudit-forge verify
  ./build/qaudit-forge verify -perf-bank 55
  ```
- Linux `tc netem` profiles (`qaudit-forge netem`) print Linux `tc`/`ip` commands and are not applied on macOS.

## 6. C-ABI Shared Library (`make ffi`)
- `make ffi` builds `build/libqaudit.so` with `CGO_ENABLED=1 -buildmode=c-shared`. On macOS this produces a Mach-O dynamic library (despite the `.so` extension) that loads cleanly via `dlopen` in `test/integrations` (`TestIntegrationsLiveRangeAndDaemon/CABIFFI`).

## 7. Real OpenSSL Interop Testing
- `test/interop/openssl_interop_test.go` automatically runs against `openssl s_server` if `openssl` is on `PATH`.
- macOS's built-in `/usr/bin/openssl` is LibreSSL; installing Homebrew OpenSSL 3.5+ (`/opt/homebrew/bin/openssl` ahead of `/usr/bin` on `PATH`) enables real wire-level PQC negotiation (`X25519MLKEM768` and `SecP256r1MLKEM768`) in `go test ./test/interop`.
