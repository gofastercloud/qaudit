# qaudit architecture

`qaudit` follows a layered package architecture enforced at test time by [`pkg/arch_test.go`](../pkg/arch_test.go) and in lint by [`.golangci.yml`](../.golangci.yml) (`depguard`).

## Boundary rules

1. **Public core (`pkg/`):** All reusable domain models, zero-alloc I/O buffers, transport primitives, protocol probers, PKI validators, fingerprinting, vulnerability correlation, and scanning orchestration live under `pkg/`.
   - `pkg/` must never import `cmd/*`, `internal/*`, `github.com/spf13/cobra`, or `github.com/modelcontextprotocol/go-sdk`.
   - Default Apache-2.0 builds never compile or import non-commercial JA4+ logic (`JA4PlusEnabled == false` in `pkg/fingerprint/ja4plus_stub.go`; the implementation is gated behind `//go:build ja4plus_noncommercial`).
2. **Internal control planes (`internal/`):** Local `bbolt` storage (including the `spki_index` bucket for cross-endpoint SPKI key reuse), HTTP/2 REST and SSE server (`internal/api`), embedded self-hosted web UI (`internal/ui`), optional AI assistant with OpenAI-compatible local LLM support (`internal/ai`), JSON-RPC 2.0 and gRPC transport adapters (`internal/rpc`), MCP server and guardrails (`internal/mcp`), Linux/OS preflight checks (`internal/preflight`), and `qaudit-forge` synthetic test personas (`internal/forge`) reside under `internal/`.
3. **Entrypoints (`cmd/`):** Thin CLI (`cmd/qaudit`), daemon (`cmd/qauditd`), test-fixture orchestrator (`cmd/qaudit-forge`), and C-ABI shared library (`cmd/libqaudit`) wire `pkg/` and `internal/` together.

## Package DAG (`pkg/`)

```text
pkg/model        pkg/iobuf        pkg/vuln/identity/vercmp
   │                │                        │
   ├────────────────┼────────────────────────┴──────────────┐
   │                ▼                                       ▼
   │         pkg/transport (afxdp, uring, starttls)   pkg/vuln/identity
   │                │                                       │
   ▼                ▼                                       ▼
pkg/pki ◄── pkg/probers/* (tlsraw, quicdtls, sshraw,   pkg/vuln/compiler
   │         ikev2, dnscrypto, httpdowngrade, appframing)   │
   │                │                                       ▼
   ▼                ▼                                 pkg/vuln/engine
pkg/fingerprint ◄───┘                                       │
   │                                                        │
   └────────────────────────┬───────────────────────────────┘
                            ▼
                      pkg/governance
                            │
                            ▼
                       pkg/engine
```

## Hot-path execution pipeline

0. **Opt-in service discovery (`pkg/engine/discover.go`, `--discover`):** When enabled, `DiscoverServices` runs bounded single-RTT probes (default `750ms` per probe, capped by `IPLimiter` / `--gentle` and `ScopePolicy`) across a curated port list (TCP `443, 8443, 9443, 4443, 22, 5432, 3306, 1433, 1521, 2484, 27017, 25, 587, 389`; UDP `443, 500, 4500`) and honours DNS `HTTPS`/`SVCB` `port=` hints. It deliberately excludes UDP `51820` (WireGuard) and full-range port scanning. Empty or zero-resolved target runs short-circuit before worker pool allocation (`<50 ms`).
1. **Buffer, wire framing, and ephemeral key reuse (`pkg/iobuf`):** `SlabPool` provides tiered `sync.Pool` byte slabs (`4 KiB`, `16 KiB`, `64 KiB`) and `16 KiB` wire framing buffers with optional explicit `clear()` wiping on release. `KeyRing` pre-computes and rotates ephemeral X25519 and ML-KEM key shares to avoid per-connection key generation overhead.
2. **Socket and packet transport (`pkg/transport`):** `UltraFastDialer` enforces per-IP concurrency caps (`IPLimiter`), `SetMultipathTCP(false)`, Linux low-latency sockopts (`IP_BIND_ADDRESS_NO_PORT`, `TCP_NODELAY`, `TCP_QUICKACK`, `TCP_SYNCNT=1`), optional SOCKS5 or HTTP CONNECT tunnelling, and PROXY protocol v2 headers. Optional `AF_XDP` (`pkg/transport/afxdp`) and batched `io_uring` (`pkg/transport/uring`) fall back automatically to standard unprivileged sockets when kernel support or capabilities are absent.
3. **Two-stage equivalence-class coalescing (`pkg/engine/coalesce.go`, `--coalesce` / `--no-coalesce`):** Enabled automatically for 10 or more targets. Stage 1 computes a lightweight TLS equivalence key (IP, negotiated version, cipher, ALPN, leaf certificate fingerprint), and Stage 2 runs full multi-wave probing only on unique anchors before cloning results to siblings tagged with `qaudit:scan:coalesced_from`.
4. **2-wave parallel RTT collapse (`pkg/engine/scanner.go`):** Runs concurrent probing across TLS (`tlsraw` template patching, O(K) batch-rejection cipher enumeration of up to `64` suites per ClientHello, 1-flight cipher preference check, HRR PQC downgrade checks, jumbo ClientHello `QAUDIT-PQC-MTU-001` drop detection, `DEPRECATED_DRAFT_PQC`, RFC 8879 certificate compression, RFC 9345 delegated credentials, ECH/HPKE, and safe pre-auth Heartbleed/CCS/ROBOT/Ticketbleed checks gated by `--gentle` and `--skip-vulns`), QUIC v1/v2 + Alt-Svc `h3` UDP blackhole (`QAUDIT-QUIC-BLACKHOLE-001`) and fragmented PQC DTLS (`quicdtls`), SSH (`sshraw`, RFC 10042/9941 PQ-Strict vs Hybrid-Permissive, composite host keys, Terrapin), IKEv2 (`ikev2`, UDP/500, UDP/4500, RFC 9329 TCP/4500, RFC 9370 ML-KEM ADDKE, RFC 8784 PPK), DNSSEC/CAA/TLSA/HTTPS (`dnscrypto`), and application framing (`appframing`: MSSQL TDS 7/8, Oracle TCPS, MongoDB, OpenVPN, NTS-KE, RadSec, SNMP TLSTM).
5. **Zero-I/O service classification, fingerprinting, and vulnerability correlation:** `ClassifyService` (`pkg/engine/classify.go`) inspects transcripts and fingerprints with zero extra packets to assign a `ServiceRole` (`web-public`, `vpn-ssl`, `vpn-ikev2`, `ssh`, `database`, `mail`, `internal-tls`, `unknown`). `pkg/fingerprint` computes JARM (BSD-3-Clause), PQ-JARM, native `sh1:` ServerHello structural hashes, SSH HASSH (BSD-3-Clause), and alert differential vectors against embedded `signatures.db.json`. Local primorial ROCA (`CVE-2017-15361`, `PKI_ROCA_WEAK_RSA_KEY`) runs with zero network I/O. `pkg/vuln/engine` evaluates wire-confirmed CVEs (such as Terrapin `CVE-2023-48795`, DROWN `CVE-2016-0800`, Logjam `CVE-2015-4000`, `CVE-2009-3555`, OpenSSL HRR PQC downgrade `CVE-2026-2673`) and correlates banners and CPEs against compiled `vulndb.qdb` unless `--skip-vulns` is set.
6. **CBOM 1.7.2 generation, PKI governance, and key-reuse indexing (`pkg/governance`, `pkg/pki`):** Evaluates CA/B Forum SC-081v3 WebPKI certificate lifetimes (`CAB-SC081V3-LIFETIME-GT-200D`, `CAB-SC081V3-LIFETIME-GT-100D`, `CAB-SC081V3-LIFETIME-GT-47D`), RFC 10073 Composite ML-DSA decomposition (`combiner` + `dependsOn`), IEEE 2030.5 / CSIP-AUS device certificates (`0xC0AE` CCM-8), `PQC_CLASSICAL_FALLBACK_SURFACE`, `CRYPTO_AGILITY_47D_NOT_READY`, and `PQCReadinessSummary` (Mosca HNDL scoring). Detects TLS-terminating interception proxies (`DetectTLSProxyInterception`), indexes leaf SPKI hashes in `bbolt` `spki_index`, records `qaudit:telemetry:*` timing properties, and emits CycloneDX v1.6/v1.7.2 (ECMA-424 2nd Edition), SARIF v2.1.0, OpenVEX, and NDJSON (with optional stateless `--push-cbom` delivery).

## FIPS 140-3 compatibility

`qaudit` passes `GOFIPS140=latest GODEBUG=fips140=only` and `GOFIPS140=v1.0.0 GODEBUG=fips140=only`. Target-inspection operations that require non-FIPS algorithms when inspecting remote servers (such as MD5 SSH HASSH, ZLint legacy X.509 parsing, SSLv2/TLS 1.0 wire parsing, or QUIC Initial packet decryption) are wrapped inside scoped `fips140.WithoutEnforcement(...)` closures so control-plane TLS and cryptography remain FIPS-enforced.
