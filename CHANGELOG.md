# Changelog

All notable changes to `qaudit` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.1] - 2026-12-11

### Added
- **200-target high-concurrency speed and coalescing challenge:** Benchmarks `150` CDN/anycast equivalence siblings plus `50` distinct protocol and adversarial listeners (tarpit, TCP RST, PQC MTU dropper) on loopback. With `--coalesce`, wall time drops from `2753 ms` (`--no-coalesce`) to `1562 ms` (`1.76x` speedup, `149/150` siblings coalesced), per-target latency drops from `460 ms` / `500 ms` to `29 ms` / `403 ms` (`p50` / `p95`), and heap allocations drop from `1,074,857` allocs (`127.3 MiB`) to `346,302` allocs (`47.9 MiB`). `runtime/pprof` goroutine checks confirm `0` leaked goroutines (`baseline=56`, `after_tarpit=56`, `after_cancel=56`), and `BenchmarkChallenge200Targets` measures `4.84s/op` (`4,842,231,500 ns/op`, `208.1 MB/op`, `1,468,941 allocs/op`).
- **28-persona adversarial ground-truth accuracy matrix in CI:** Evaluates `28` protocol and PKI personas with `28/28` passing (`TP=40`, `FP=0`, `FN=0`, `Precision=100.0%`, `Recall=100.0%`), covering RFC 10024/9954 hybrids, pure ML-KEM, deprecated PQC drafts (`0x6399`/`0x639A`), PQC MTU middlebox drop (`QAUDIT-PQC-MTU-001`), `CVE-2026-2673` HRR, TLS 1.3 `post_handshake_auth` (`0x0031`) mTLS vs mandatory `CertificateRequest` mTLS vs non-mTLS baseline, SSLv2 DROWN, SSLv3 POODLE, TLS 1.0/1.1, safe CCS injection, safe Heartbleed, RC4, Sweet32, Logjam, RFC 10073 Composite ML-DSA decomposition (`combiner` + `dependsOn`), CA/B SC-081v3 vs IEEE 2030.5 (`99991231235959Z`), QUIC `Alt-Svc` UDP blackhole (`QAUDIT-QUIC-BLACKHOLE-001`), SSH Hybrid-Permissive vs PQ-Strict + composite host keys + Terrapin (`CVE-2023-48795`), IKEv2 ADDKE ML-KEM 35/36/37 + TCP/4500 + IKEv1 Aggressive, and cleartext HTTP / rejected STARTTLS. Schema-validated CycloneDX 1.7.2 CBOM output emits `88` components with RFC 10073 composite ML-DSA decomposition (`PASS`).
- **One-command reproducible demo (`./lab/demo.sh` and `qaudit-lab --challenge`):** Runs in `6.53s` end-to-end including Go build (`6061 ms` challenge wall time) with zero external dependencies beyond Go, a live auto-TTY progress bar (clean plain output when piped), and schema-validated CycloneDX 1.7.2 CBOM output.

### Fixed
- **Wire-level TLS 1.3 `post_handshake_auth` (`0x0031`) probe:** Distinguishes servers supporting post-handshake client authentication from mandatory `CertificateRequest` mTLS and non-mTLS baselines.
- **`Alt-Svc` HTTPS cross-check wiring:** Connects HTTPS `Alt-Svc: h3` advertisement observation to QUIC UDP reachability probing so UDP blackholes (`QAUDIT-QUIC-BLACKHOLE-001`) are reliably flagged.
- **`trackedConn.Close()` atomic race fix:** Eliminated a concurrent close race in tracked connections under tarpit timeouts and mid-scan context cancellation.

## [0.4.0] - 2026-12-11

### Added
- **Two-stage equivalence-class coalescing (`--coalesce`, `--no-coalesce`):** Stage 1 computes a lightweight equivalence key (IP, TLS version, cipher, ALPN, leaf certificate fingerprint), and Stage 2 runs full multi-wave probing only on unique anchors before cloning results to siblings tagged with `qaudit:scan:coalesced_from`. Enabled automatically for 10 or more targets.
- **Stateless CBOM push CLI (`--push-cbom`, `--push-token-env`, `--push-header`):** POSTs generated CycloneDX 1.7.2 CBOM documents directly to an `https://` endpoint with bearer token injection from an environment variable and repeatable custom HTTP headers.
- **Fast cryptographic-only scan mode (`--skip-vulns`) and progress controls (`--quiet` / `-q`):** Skips CVE/KEV vulnerability correlation when only wire posture and CBOM generation are required, and suppresses the auto-TTY progress bar (alongside `NO_COLOR`).
- **Telemetry and extended CycloneDX 1.7.2 CBOM properties:** Emits `qaudit:telemetry:*` phase timings (`resolve_ms`, `coalesce_ms`, `probe_ms`, `cbom_emit_ms`, `total_ms`, `p50_handshake_ms`, `p95_handshake_ms`, `coalesced_hits`), `qaudit:scan:coalesced_from`, `qaudit:pqc:mlkem1024_ready`, `qaudit:pqc:mldsa87_ready`, `qaudit:pqc:hybrid_kex_negotiated`, `qaudit:mtls:*`, `qaudit:transport:legacy_or_cleartext`, `qaudit:http:quic_blackhole`, `qaudit:csip_aus:tls_ccm8_supported`, `qaudit:ieee2030_5:*`, and `qaudit:cert:indefinite_validity`.
- **RFC 10073 Composite ML-DSA and CA/B Forum SC-081v3 PKI checks:** Decomposes composite ML-DSA algorithms into CycloneDX `combiner` components with `dependsOn` edges, and evaluates WebPKI certificate lifetimes (`CAB-SC081V3-LIFETIME-GT-200D`, `CAB-SC081V3-LIFETIME-GT-100D`, `CAB-SC081V3-LIFETIME-GT-47D`) alongside OCSP Must-Staple, SCTs, AIA chasing, SPKI key reuse, and IEEE 2030.5 / CSIP-AUS device certificate inspection (`0xC0AE` CCM-8).
- **QUIC, DTLS, SSH, IKEv2, and HTTP downgrade prober uplifts:** Added Alt-Svc `h3` UDP blackhole detection (`QAUDIT-QUIC-BLACKHOLE-001`), fragmented PQC handshake probing over DTLS 1.2/1.3, SSH RFC 10042/9941 PQ-Strict vs Hybrid-Permissive posture and composite host key detection, and IKEv2 RFC 9329 TCP/4500 encapsulation, RFC 9370 ML-KEM ADDKE, and RFC 8784 PPK probing.
- **TLS 1.3 PQC and safe pre-auth vulnerability parity:** Added obsolete draft Kyber-only detection (`DEPRECATED_DRAFT_PQC`), jumbo ClientHello MTU middlebox drop detection (`QAUDIT-PQC-MTU-001`), and safe pre-auth Heartbleed, CCS Injection, ROBOT, and Ticketbleed checks gated by `--gentle` and `--skip-vulns`.
- **Discovery port and DNS hint expansion:** `--discover` now probes web TLS ports `443, 8443, 9443, 4443` and honours DNS `HTTPS`/`SVCB` `port=` hints.

### Changed
- **O(K) batch-rejection cipher enumeration and 1-flight preference check:** `tlsraw` now enumerates up to `64` cipher suites per ClientHello instead of one TCP handshake per suite, and checks server cipher preference in a single flight.
- **Lossless CycloneDX 1.7.2 CBOM graph:** Hybrid combiners (`combiner` primitive) link to classical and ML-KEM child components via `dependsOn`, and protocol components separate negotiated `dependsOn` references from advertised `provides` references.
- **Scanner short-circuiting:** Empty or zero-resolved target lists now short-circuit before worker pool allocation.

### Fixed
- **STARTTLS and cleartext listener attribution:** Properly flags unencrypted or legacy cleartext transports with `qaudit:transport:legacy_or_cleartext` across STARTTLS-capable and legacy ports.
- **Private PKI vs WebPKI SC-081v3 scoping:** Exempts private PKI and RPK certificates from CA/B Forum SC-081v3 lifetime violations.

### Performance & Security
- **Zero-target short-circuit:** Measured `5.37 ms` median wall time (`<50 ms` budget).
- **Two-stage coalescing speedup:** Measured `11.29x` wall speedup (`377.8 ms` down to `33.5 ms`) and `20x` probe reduction (`19` coalesced hits) across 20 equivalent endpoints.
- **11-persona multi-protocol lab scan:** Measured `633.7 ms` total wall time (`p50=13 ms` handshake latency, `48` CycloneDX 1.7.2 CBOM components).
- **Zero-alloc wire framing:** Added `sync.Pool` `16 KiB` wire framing buffers to reduce heap allocations during concurrent probing.
- **Static binary footprint and FIPS 140-3:** Verified `12.57 MiB` `CGO_ENABLED=0` static binary with `GOFIPS140=v1.0.0` compatibility.

## [0.3.1] - 2026-11-28

### Added
- Strict OWASP CycloneDX 1.7 (ECMA-424 2nd Edition) JSON and XML schema compliance with offline schema validation tests (`pkg/governance`).
- Automated local multi-protocol lab verification script (`lab/verify.sh`) and updated Metasploit external module naming (`qaudit_posture`).

### Changed
- Overhauled project website (`site/`) for CycloneDX 1.7 CBOM output and editorial consistency.
- Ran `go mod tidy` for release hygiene.

## [0.3.0] - 2026-11-20

### Added
- Pure-Go multi-protocol test lab (`lab/cmd/qaudit-lab`), Docker Compose subnet topology (`172.28.0.0/28`), and Lima/Firecracker microVM launchers (`lab/`).
- Security tooling integrations under `integrations/`: Nmap NSE (`qaudit.nse`), Metasploit external module (`qaudit_posture.go`), and isolated Java 21 Burp Suite extension (`integrations/burpsuite/`).
- `--targets-file` (`-f`) batch target input, `CBOMSummary`, and LDAP StartTLS (`389`) discovery support.
- Restored pure cryptographic findings and default wire-confirmed CVE evaluation in the scan engine.

### Changed
- Decoupled standalone OSS CLI, MCP server, and documentation from private dependencies.

### Fixed
- Preserved `bufio` read-ahead bytes after HTTP `CONNECT` proxy handshakes (`pkg/transport`).
- Skipped macOS `/usr/bin/javac` stub when no Java Runtime is installed in integration tests.

[0.4.1]: https://github.com/gofastercloud/qaudit/releases/tag/v0.4.1
[0.4.0]: https://github.com/gofastercloud/qaudit/releases/tag/v0.4.0
[0.3.1]: https://github.com/gofastercloud/qaudit/releases/tag/v0.3.1
[0.3.0]: https://github.com/gofastercloud/qaudit/releases/tag/v0.3.0
