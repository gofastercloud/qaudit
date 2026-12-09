# qaudit Architecture

`qaudit` follows a strict hexagonal / layered package architecture enforced at test time by [`pkg/arch_test.go`](../pkg/arch_test.go) and in lint by [`.golangci.yml`](../.golangci.yml) (`depguard`).

## Boundary Rules

1. **Public Core (`pkg/`)**: All reusable domain models, zero-alloc I/O buffers, transport primitives, protocol probers, PKI validators, fingerprinting, policy evaluators, vulnerability correlation, and scanning orchestration live under `pkg/`.
   - `pkg/` **must never** import `cmd/*`, `internal/*`, `github.com/spf13/cobra`, or `github.com/modelcontextprotocol/go-sdk`.
   - Default Apache-2.0 builds **must never** compile or import non-commercial JA4+ logic (`JA4PlusEnabled == false` in `pkg/fingerprint/ja4plus_stub.go`; active implementation is gated behind `//go:build ja4plus_noncommercial`).
2. **Internal Control Planes (`internal/`)**: Storage (`bbolt`, including the `spki_index` bucket for cross-endpoint SPKI key reuse), HTTP/2 REST + SSE server (`internal/api`), embedded self-hosted web UI (`internal/ui`), optional multi-provider AI assistant with OpenAI-compatible local LLM support (Ollama / LM Studio) & local encrypted credential store (`internal/ai`), JSON-RPC 2.0 / gRPC transport adapters (`internal/rpc`), MCP server & guardrails (`internal/mcp`), Linux/OS preflight checks (`internal/preflight`), and `qaudit-forge` synthetic personas (`internal/forge`) reside under `internal/`.
3. **Entrypoints (`cmd/`)**: Thin CLI (`cmd/qaudit`), daemon (`cmd/qauditd`), cyber-range orchestrator (`cmd/qaudit-forge`), and C-ABI shared library (`cmd/libqaudit`) wire `pkg/` and `internal/` together.

## Package DAG (`pkg/`)

```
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
pkg/policy ◄──── pkg/fingerprint                            │
   │                │                                       │
   └────────┬───────┴───────────────┬───────────────────────┘
            ▼                       ▼
      pkg/governance           pkg/intel
            │                       │
            └───────────┬───────────┘
                        ▼
                   pkg/engine
```

## Hot-Path Execution Pipeline

0. **Opt-In Lightweight Discovery (`pkg/engine/discover.go`, `--discover`)**:
   - When explicitly enabled, `DiscoverServices` runs bounded single-RTT probes (default `750ms` per probe, capped by `IPLimiter` / `--gentle` and `ScopePolicy`) across a curated port list (TCP `443, 8443, 22, 5432, 3306, 1433, 1521, 2484, 27017, 25, 587`; UDP `443, 500, 4500`). Deliberately excludes UDP `51820` (WireGuard) and full-range port scanning.
1. **Buffer & Ephemeral Key Reuse (`pkg/iobuf`)**:
   - `SlabPool` provides tiered `sync.Pool` byte slabs (`4 KiB`, `16 KiB`, `64 KiB`) with optional explicit `clear()` wiping on release.
   - `KeyRing` pre-computes and rotates ephemeral X25519 / ML-KEM key shares to eliminate per-connection key generation overhead.
2. **Socket & Packet Transport (`pkg/transport`)**:
   - `UltraFastDialer` enforces per-IP concurrency caps (`IPLimiter`), `SetMultipathTCP(false)`, Linux low-latency sockopts (`IP_BIND_ADDRESS_NO_PORT`, `TCP_NODELAY`, `TCP_QUICKACK`, `TCP_SYNCNT=1`), optional SOCKS5 / HTTP CONNECT tunneling, and PROXY protocol v2 headers.
   - Optional Tier-0 `AF_XDP` (`pkg/transport/afxdp`) and batched `io_uring` (`pkg/transport/uring`) automatically fall back to standard unprivileged sockets when kernel/capabilities are absent.
3. **2-Wave Parallel RTT Collapse & Wave 0c RDAP (`pkg/engine/scanner.go`)**:
   - Wave 0c performs a cached IANA-bootstrapped RDAP lookup per eTLD+1 (`DOMAIN_NEWLY_REGISTERED_30D`, skipped in `--offline` mode and for IPs/reserved suffixes).
   - Concurrent probing across TLS (`tlsraw` template patching, HRR PQC downgrade checks, jumbo ClientHello middlebox drop detection, RFC 8879 certificate compression, RFC 9345 delegated credentials, ECH/HPKE), QUIC v1/v2 & DTLS (`quicdtls`), SSH (`sshraw`, Terrapin & host certs), IKEv2 (`ikev2`), DNSSEC/CAA/TLSA/HTTPS (`dnscrypto`), and application framing (`appframing`: MSSQL TDS 7/8, Oracle TCPS, MongoDB, OpenVPN, NTS-KE, RadSec, SNMP TLSTM).
4. **Zero-I/O Service Classification, Fingerprinting & Offline Intel**:
   - `ClassifyService` (`pkg/engine/classify.go`) inspects Wave 1 transcripts and fingerprints with zero extra packets to assign a `ServiceRole` (`web-public`, `vpn-ssl`, `vpn-ikev2`, `ssh`, `database`, `mail`, `internal-tls`, `unknown`).
   - `pkg/fingerprint` computes JARM (BSD-3-Clause), PQ-JARM, native `sh1:` ServerHello structural hashes, SSH HASSH (BSD-3-Clause), and alert differential vectors against embedded `signatures.db.json`.
   - Local primorial ROCA (`CVE-2017-15361`, `PKI_ROCA_WEAK_RSA_KEY`) and offline O(1) abuse.ch SSLBL SHA-1 lookup (FIPS-scoped via `crypto/fips140.WithoutEnforcement`, `INTEL_SSLBL_MALICIOUS_CERT`) run with zero network I/O.
   - `pkg/vuln/engine` evaluates zero-network-IO wire-confirmed CVEs (e.g., Terrapin `CVE-2023-48795`, DROWN `CVE-2016-0800`, Logjam `CVE-2015-4000`, `CVE-2009-3555`, OpenSSL HRR PQC downgrade `CVE-2026-2673`) and correlates banners/CPEs against compiled `vulndb.qdb` with `pkg/policy/sla` clocks.
5. **Governance, PQC Triage & Persistent Key-Reuse Indexing (`pkg/policy`, `pkg/governance`, `internal/store`)**:
   - Resolves `--policy auto` (scoping WebPKI browser packs to `web-public` while preserving explicit jurisdictions), evaluates `PQC_CLASSICAL_FALLBACK_SURFACE`, `CRYPTO_AGILITY_47D_NOT_READY`, and `PQCReadinessSummary` (Mosca/HNDL triage), detects TLS-terminating SWG/SASE interception proxies (`DetectTLSProxyInterception`), indexes leaf SPKI hashes in `bbolt` `spki_index`, and emits CycloneDX v1.6/v1.7 (ECMA-424 2nd Edition), SARIF v2.1.0, OpenVEX, and NDJSON.

## FIPS 140-3 Compatibility

`qaudit` passes `GOFIPS140=latest GODEBUG=fips140=only` and `GOFIPS140=v1.0.0 GODEBUG=fips140=only`. Target-inspection operations that inherently require non-FIPS algorithms when inspecting *remote servers* (e.g., MD5 SSH HASSH, ZLint legacy X.509 parsing, SSLv2/TLS 1.0 wire parsing, or QUIC Initial packet decryption) are wrapped inside scoped `fips140.WithoutEnforcement(...)` closures so control-plane TLS/crypto remains strictly FIPS-enforced.
