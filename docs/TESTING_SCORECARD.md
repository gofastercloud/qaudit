# FR & NFR Testing Scorecard and Verification Summary

This document summarizes the automated test suite, `make verify` verification gates, live `qaudit-forge` cyber-range scans, hot-path benchmarks, fuzzing coverage, FR/NFR status, and tracked follow-up gaps for **qaudit** (`github.com/gofastercloud/qaudit`).

---

## 1. Verification Environment & Inventory

- **Toolchain**: Go `1.27.5` (`linux/arm64` Raspberry Pi 4 verification host)
- **Built Artifacts (`build/`)**: `qaudit` (`21M`, built with `-pgo=cmd/qaudit/default.pgo`), `qauditd` (`25M`), `qaudit-forge` (`14M`), `libqaudit.so` (`21M`) + `libqaudit.h` (`2.1K`), `msf_qaudit_compliance` (`14M`)
- **Automated Test Inventory**:
  - **47** `*_test.go` files
  - **118** top-level `Test*` functions
  - **14** native Go `Fuzz*` targets
  - **10** `Benchmark*` functions

### Test Files by Layer

| Layer | Files | `Test*` | `Fuzz*` | `Benchmark*` |
|---|---|---:|---:|---:|
| Architecture & Go 1.27 Hygiene | `pkg/arch_test.go` | 2 | 0 | 0 |
| Wire Probers (`tlsraw`, `quicdtls`, `sshraw`, `ikev2`, `appframing`, `dnscrypto`, `httpdowngrade`) | 10 files | 16 | 8 | 1 |
| Transport, Slab Buffers & Engine | 8 files | 15 | 0 | 4 |
| PKI, Policy, Governance, Intel, Fingerprint & Model | 12 files | 29 | 3 | 3 |
| Vulnerability Correlation (`compiler`, `engine`, `vercmp`) | 3 files | 3 | 3 | 2 |
| CLI, Preflight, HTTP/SSE API, Embedded UI, AI Assistant, gRPC/JSON-RPC & MCP | 10 files | 50 | 0 | 0 |
| Ground-Truth Range, OpenSSL Interop & Live Tool Integrations (`test/forge`, `test/interop`, `test/integrations`) | 3 files | 3 | 0 | 0 |
| **Total** | **47 files** | **118** | **14** | **10** |

---

## 2. Verification Gate Run (`make verify`)

The full local and CI verification suite is run via [`Makefile`](../Makefile):

```bash
make verify
```

- **Observed Result**: **`PASS`**
- **Gates Executed**:
  1. `go vet ./...`
  2. `go test ./...` (all 35 test packages, including `test/forge` and `test/integrations`)
  3. `GOFIPS140=latest GODEBUG=fips140=only go test ./...` (strict Go 1.27 FIPS 140-3 enforcement gate)
  4. `go test -tags ja4plus_noncommercial ./pkg/fingerprint` (optional FoxIO JA4+ build tag gate)

---

## 3. Live Cyber-Range (`qaudit-forge`) & Multi-Tool Integration Runs

### Signed Oracle Recall & Zero-FP Check
- **Command**: `./build/qaudit-forge verify -perf-bank 55`
- **Result**: `signature_valid: true`, `persona_count: 73` (`9` core + `55` perf-bank + `6` delta + `3` extended: SMTP STARTTLS, DTLS 1.2 cookie exchange, legacy TLS 1.0/CBC), `expected_checks: 17`, `matched_checks: 17`, `false_positives: 0`, **`recall_pct: 100`**, **`false_positive_pct: 0`**, **`passed: true`**.
- **Automated Suite (`test/forge/forge_test.go`)**: Verifies Ed25519 manifest signing + tamper rejection, QUIC v2 (`0x6b3343cf`) out-of-order CRYPTO frame decoding, `SSH_MSG_SERVICE_REQUEST` absence on delta persona `10.254.0.67`, inbound HAProxy PROXY v2 header detection on `10.254.0.68`, RPKI loose `maxLength` detection (`RPKI_LOOSE_MAXLENGTH_HIJACK_SURFACE`), live SMTP STARTTLS upgrade (`ext-starttls-smtp`), DTLS 1.2 `HelloVerifyRequest` cookie exchange (`ext-dtls12-cookie`), and deprecated TLS 1.0 + weak CBC detection (`ext-legacy-tls10-cbc`).
- **Real OpenSSL Interop (`test/interop/openssl_interop_test.go`)**: Boots local `openssl s_server` on loopback and verifies TLS 1.3 + live PQC negotiation (`X25519MLKEM768`, `SecP256r1MLKEM768`) and certificate extraction.

### Live End-to-End Range Scan (`qaudit` CLI)
- Booted `./build/qaudit-forge serve --bind 127.0.0.1 --manifest /tmp/forge.manifest.json --perf-bank 2`.
- Scanned live endpoints (`webpki-2027-timebomb`, `ssh-vendor-terrapin`, `delta-cve2673-ext50`, `delta-ssh-extinfo`) using `./build/qaudit scan --offline` in both table and CycloneDX 1.7 CBOM modes (`specVersion=1.7`, `components=9`), plus verified `./build/qaudit version` and `./build/qaudit preflight`.

### Live Integration Tests (`test/integrations/integrations_test.go`) — 5/5 PASS
1. `NmapNSE`: Lua syntax check (`luac`) + live JSON-RPC execution matching `integrations/nmap/qaudit.nse` against Forge endpoints.
2. `BurpMontoyaREST`: Live REST `/api/v1/scan` workflow matching `QAuditMontoyaExtension.java` against `qauditd` + Forge endpoints.
3. `MetasploitExternalModule`: Runs `integrations/metasploit/qaudit_compliance.go` against the live JSON-RPC socket and Forge endpoints.
4. `CABIFFI`: Compiles a C harness via `gcc`, dynamically loads `build/libqaudit.so` with `dlopen`, and runs C-ABI scan + memory-free calls against a live Forge target.
5. `GRPCAndMCPStreamableHTTP`: Calls the gRPC sidecar (`internal/rpc`) and stateless MCP `2026-07-28` Streamable HTTP endpoint (`internal/mcp`) against live Forge targets.

---

## 4. Functional Requirements (FR) Scorecard

| Spec Group | IDs | Status | Evidence & Notes |
|---|---|---|---|
| **Core Intelligence** | `FR-INTEL-01..06` | **Verified** | Target expansion (`pkg/engine/expand.go`), `bart` cloud/CDN trie (`pkg/intel/cloud.go`), zero-alloc `maxminddb/v2` cursor (`pkg/intel/mmdb.go`), Team Cymru/RDAP fallback (`pkg/intel/fallback.go`), `crt.sh`/CertSpotter/bbolt baseline (`pkg/intel/ct_discover.go`), dual-protocol CT tailer (`pkg/intel/ct_tailer.go`). Covered by `pkg/intel/intel_test.go`. |
| **Protocol Probers** | `FR-PROTO-01..05` | **Verified** | Direct TLS 1.0–1.3 PQC & hygiene (`pkg/probers/tlsraw/`), QUIC/DTLS (`pkg/probers/quicdtls/`), SSH-1/2 + Terrapin (`pkg/probers/sshraw/`), IKEv1/IKEv2 PQC (`pkg/probers/ikev2/`), STARTTLS upgraders (`pkg/transport/starttls/`). Tested in unit tests + live Forge range. |
| **Fingerprinting** | `FR-FP-01..02` | **Verified** | JARM, PQ-JARM, AlertVector, HASSH, embedded `signatures.db.json`, and JA4+ gated behind `//go:build ja4plus_noncommercial` (`pkg/fingerprint/`). Tag isolation verified by `pkg/arch_test.go` + `make test` JA4+ tag check. |
| **Policy & Reports** | `FR-POL-01..02` | **Verified** | `cabf-2026`, `chrome-164`, `nist-ir-8547`, `nsa-cnsa-2.0`, `asd-ism-2026`, Five Eyes (`pkg/policy/`); CycloneDX 1.7/1.6 CBOM, SARIF 2.1.0, OpenVEX, `encoding/json/v2` NDJSON, and terminal tables (`pkg/model/`). |
| **Phase 7 Vuln & SLA** | `FR-VULN-01..06` | **Verified** | Multi-feed QDB compiler (`NVD + cvelistV5/CISA-ADP + OSV/CSAF + KEV + EPSS`), dpkg/rpm/apk backport version comparator, 3-tier VEX attribution, wire-confirmed non-exploitative CVEs, CISA BOD 26-04 & ASD ISM SLA clocks (`pkg/vuln/`, `pkg/policy/sla/`). |
| **Phase 8 PKI & Governance** | `FR-ADV-01..17` | **Verified** | RFC 10073 composite & pure ML-DSA/SLH-DSA/ML-KEM X.509, ECH/PQ-HPKE, bounded RFC 8879 cert compression, RPK, 4-store CCADB root simulation, Chrome v1.8 EKU, ACME ARI, resumption/STEK/mTLS/PMTUD, DB/VPN/time/DNS/SSH-cert/HTTP-downgrade framers, CycloneDX 1.7, MITM proxy detector, `qaudit diff` (`pkg/pki/`, `pkg/probers/appframing/`, `pkg/governance/`). |
| **Phase 9 MCP Server** | `FR-MCP-01..06` | **Verified (`7/7`)** | Stateless MCP `2026-07-28` (`stdio` + Streamable HTTP `/mcp` with `Mcp-Method`/`Mcp-Name`), async tasks with `input_required` & caller isolation, SSRF/DNS-rebinding blocklist, MCP-06 bidi/control sanitization, HTTP abort cancellation, `qaudit_generate_policy` + `policy_generator` prompt, and `discover` + `auto` policy support (`internal/mcp/mcp_test.go`). |
| **Phase 9 Forge Range** | `FR-FORGE-01..03` | **Loopback Verified; KVM Tracked** | Loopback responder + Ed25519 oracle (`100%` recall / `0%` FP) and `default.pgo` verified; KVM Firecracker v1.18 snapshot/restore and macOS `vfkit` tracked in [#4](https://github.com/gofastercloud/qaudit/issues/4). |
| **Delta Patch** | `FR-DELTA-01..09` | **Verified** | CVE-2026-2673 HRR downgrade, ext `0x0032` ML-DSA DPI drop, `DOWNGRD` sentinel, RFC 9345 DCs, QUIC v2 + interval CRYPTO reassembly, pre-auth `SSH_MSG_EXT_INFO`, incomplete chain + SSRF-safe 64 KiB AIA + SPIFFE + IDNA2008, RPKI VRP `maxLength` + SC-085v2/SC-067v3, zero-alloc `--send-proxy-v2` + IPv6 `%zone`. |
| **Threat Intel, PQC Triage & Autodetection** | `FR-AUTODETECT-01..07` | **Verified** | Wave 0c IANA-bootstrapped RDAP `<30d` flag (`DOMAIN_NEWLY_REGISTERED_30D`), local primorial ROCA (`PKI_ROCA_WEAK_RSA_KEY`), offline O(1) SSLBL (`INTEL_SSLBL_MALICIOUS_CERT`), PQC downgrade surface & 47-day crypto-agility (`PQC_CLASSICAL_FALLBACK_SURFACE`, `CRYPTO_AGILITY_47D_NOT_READY`, `PQCReadinessSummary`), `bbolt` `spki_index` key reuse (`GET /api/v1/keys/reuse`), Ollama/LM Studio local LLM support (`internal/ai`), zero-I/O `ClassifyService` + `--policy auto`, and opt-in `--discover`. |

---

## 5. Non-Functional Requirements (NFR) Scorecard

| NFR | Target | Status | Observed Evidence & Caveats |
|---|---|---|---|
| **NFR-PERF-01** | Single-IP audit `p50 <= 220 ms`, `p99 <= 650 ms` (`wan-40ms`, 6 open ports) | **Architected; WAN netem unmeasured** | 2-wave parallel RTT collapse implemented (`pkg/engine/scanner.go`) with zero extra RTTs on default delta path; requires `tc netem` `wan-40ms` benchmark ([issue #3](https://github.com/gofastercloud/qaudit/issues/3)). |
| **NFR-PERF-02** | Tier-0 `>= 10 Mpps` (10GbE `CAP_NET_RAW`) / `>= 1.5 Mpps` unprivileged | **Implemented; NIC unbenchmarked** | `go-afxdp` UMEM ring + SipHash SYN-cookie + BlackRock permutation (`pkg/transport/afxdp/`); unprivileged fallback tested. Requires 10GbE hardware benchmark ([issue #3](https://github.com/gofastercloud/qaudit/issues/3)). |
| **NFR-PERF-03** | `<= 1` write syscall per `1,024` L7 probes (`io_uring` on Linux `>= 5.11`) | **Implemented; syscall ratio unmeasured** | `gouring` 1,024-socket registered batch sender + automatic fallback tested in `pkg/transport/uring/`; needs high-FD Linux kernel `strace`/perf check ([issue #3](https://github.com/gofastercloud/qaudit/issues/3)). |
| **NFR-PERF-04** | Zero ephemeral port starvation, `TIME_WAIT` buildup, or 40 ms Delayed-ACK stalls | **Verified** | `IP_BIND_ADDRESS_NO_PORT`, `TCP_NODELAY`, `TCP_QUICKACK`, `SO_LINGER=0` (with `--gentle` FIN override) tested in `pkg/transport/`. |
| **NFR-PERF-05** | ClientHello `<= 100 ns` (`0 allocs`), BART `<= 15 ns` (`0 allocs`), Cert memo `<= 25 ns` | **0 allocs MET; Pi 4 `ns/op` > x86_64** | Zero-allocation invariant verified across all 5 hot-path benchmarks below; raw `ns/op` reflects Raspberry Pi 4 ARM64 and needs `GOAMD64=v3` timing verification ([issue #3](https://github.com/gofastercloud/qaudit/issues/3)). |
| **NFR-PERF-06** | `0 ms` extra network I/O; `<= 5 us` CPU & `0 allocs/op` per component lookup | **Memo MET; cold CPU MET (4 allocs)** | `0 ms` network I/O verified. Apple M5 `BenchmarkVulnCorrelateMemoHit-10`: **`17.19 ns/op` (`0.017 us`), `0 B/op`, `0 allocs/op`**. Cold `BenchmarkVulnCorrelateSingleHost-10`: **`488.6 ns/op` (`0.49 us`), `1088 B/op`, `4 allocs/op`** (down from `825.9 ns/op`, `25 allocs/op`; remaining slice/string allocs tracked in [issue #2](https://github.com/gofastercloud/qaudit/issues/2)). |
| **NFR-SAFE-01** | Zero target DoS; zero goroutine/memory leaks | **Verified locally; CI gates ready** | Per-IP token bucket + `--gentle` mode verified (`pkg/transport/ratelimit.go`); `goroutineleak` pprof gate and `-race` wired in `.github/workflows/ci.yml` ([issue #6](https://github.com/gofastercloud/qaudit/issues/6)). |
| **NFR-SAFE-02** | Strictly non-authenticating, non-exploitative discovery | **Verified** | Immediate teardown after negotiation; Forge asserts zero `SSH_MSG_SERVICE_REQUEST` transmission on persona `.67` and zero exploit payloads on wire CVE checks. |
| **NFR-DELTA-01** | Go `1.27.5+`, `crypto/mldsa`, `encoding/json/v2`, no removed `GODEBUG` tokens | **Verified** | Built on `go1.27.5`; `pkg/arch_test.go` asserts absence of removed `GODEBUG` tokens across the tree. |
| **NFR-DELTA-02** | `crypto/fips140.WithoutEnforcement` scoped strictly to target wire inspection | **Verified** | Full suite passes under `GOFIPS140=latest GODEBUG=fips140=only`; `internal/api/api_test.go` asserts `/healthz` reports `fips_enforced == true`. |
| **NFR-DELTA-03** | `SetMultipathTCP(false)` on listeners + kernel CVE-2026-98432/97524 preflight | **Verified** | Verified via `internal/preflight/preflight_test.go`, live `./build/qaudit preflight`, and daemon/RPC listeners. |

### Measured Hot-Path Benchmarks (`darwin/arm64` Apple M5 vs `linux/arm64` Pi 4, Go `1.27.5`)

| Benchmark | Apple M5 (`darwin/arm64`) | Pi 4 (`linux/arm64`) | B/op | Allocs/op |
|---|---:|---:|---:|---:|
| `BenchmarkClientHelloPatch` | `19.85 ns/op` | `169.3 ns/op` | `0` | `0` |
| `BenchmarkBARTLookupIPv4` | `16.56 ns/op` | `138.0 ns/op` | `0` | `0` |
| `BenchmarkMMDBCursorLookup` | `72.67 ns/op` | `740.8 ns/op` | `0` | `0` |
| `BenchmarkProxyV2Encode` | `5.12 ns/op` | `46.82 ns/op` | `0` | `0` |
| `BenchmarkCertMemoCacheHit` | `7.55 ns/op` | `104.3 ns/op` | `0` | `0` |
| `BenchmarkVulnCorrelateMemoHit` | `17.19 ns/op` | `163.2 ns/op` | `0` | `0` |
| `BenchmarkVulnCorrelateSingleHost` (cold) | `488.6 ns/op` | `10,343 ns/op` (pre-opt) | `1,088` | `4` |
| `BenchmarkSlabCheckoutRelease` | `7.19 ns/op` | — | `0` | `0` |
| `BenchmarkKeyRingNext` | `1.63 ns/op` | — | `0` | `0` |
| `BenchmarkEngineLocalScan` | `782.1 us/op` | — | `486,657` | `3,671` |

---

## 6. Fuzzing Coverage (14 Targets)

| Target | Package | Verification Status |
|---|---|---|
| `FuzzRFC10073CompositeASN1` | `pkg/pki` | Local fuzz smoke PASS (`9,857` execs, `0` crashes) |
| `FuzzRFC8879CompressedCert` | `pkg/probers/tlsraw` | Local fuzz smoke PASS (`17,105` execs, `0` crashes) |
| `FuzzTDS7PreloginTLSStream` | `pkg/probers/appframing` | Local fuzz smoke PASS (`6,719` execs, `0` crashes) |
| `FuzzOpenVPNControlChannel` | `pkg/probers/appframing` | Local fuzz smoke PASS (`20,047` execs, `0` crashes) |
| `FuzzSSHCertV01Parser` | `pkg/probers/sshraw` | Local fuzz smoke PASS (`21,457` execs, `0` crashes) |
| `FuzzTLSServerHelloParser` | `pkg/probers/tlsraw` | Seed corpus via `go test`; 5s fuzz smoke wired in CI |
| `FuzzQUICCryptoFrameReassembler` | `pkg/probers/quicdtls` | Seed corpus via `go test`; 5s fuzz smoke wired in CI |
| `FuzzSSHKexInitParser` | `pkg/probers/sshraw` | Seed corpus via `go test`; 5s fuzz smoke wired in CI |
| `FuzzIKEv2TransformParser` | `pkg/probers/ikev2` | Seed corpus via `go test`; 5s fuzz smoke wired in CI |
| `FuzzCymruTXTParser` | `pkg/intel` | Seed corpus via `go test`; 5s fuzz smoke wired in CI |
| `FuzzStaticCTTileReader` | `pkg/intel` | Seed corpus via `go test`; 5s fuzz smoke wired in CI |
| `FuzzDpkgRpmApkVerCmp` | `pkg/vuln/identity/vercmp` | Seed corpus via `go test`; 5s fuzz smoke wired in CI |
| `FuzzDistroBannerParser` | `pkg/vuln/engine` | Seed corpus via `go test`; 5s fuzz smoke wired in CI |
| `FuzzQDBReader` | `pkg/vuln/engine` | Seed corpus via `go test`; 5s fuzz smoke wired in CI |

---

## 7. Tracked Gaps & GitHub Issues

| Issue | Scope | Status / Remaining Work |
|---|---|---|
| [#2 — Optimize cold `VulnCorrelateSingleHost`](https://github.com/gofastercloud/qaudit/issues/2) | `NFR-PERF-06` (`pkg/vuln/engine`) | Improved from `10.34 us/op` (`25 allocs/op`) on Pi 4 to `488.6 ns/op` (`4 allocs/op`) on Apple M5; memo hit is `17.19 ns/op` (`0 allocs/op`). Remaining 4 cold-path slice/string allocs tracked. |
| [#3 — Run x86_64 `GOAMD64=v3`, `wan-40ms` `tc netem`, 10GbE AF_XDP & `io_uring` benchmarks](https://github.com/gofastercloud/qaudit/issues/3) | `NFR-PERF-01..03, 05` | Needs `x86_64` `GOAMD64=v3` hardware, `CAP_NET_RAW`/`CAP_NET_ADMIN`, and 10GbE NIC. |
| [#4 — Validate Firecracker v1.18 KVM microVM & macOS `vfkit` runners](https://github.com/gofastercloud/qaudit/issues/4) | `FR-FORGE-01..03` | KVM/Firecracker and macOS `vfkit` runners still to be validated (loopback oracle verified `100%` recall / `0%` FP). |
| [#5 — Run containerized Nmap binary & Java/Gradle Burp Montoya build tests](https://github.com/gofastercloud/qaudit/issues/5) | `test/integrations`, `integrations/` | Burp Montoya `GradleCompileJava` now runs in GitHub Actions CI (with Gradle dependency caching); containerized `nmap` binary run remains optional. |
| [#6 — Push GitHub Actions workflows & verify `-race`, `goroutineleak`, FIPS `v1.0.0`, 14 fuzzers](https://github.com/gofastercloud/qaudit/issues/6) | `.github/workflows/` | **Completed in CI**: `.github/workflows/ci.yml`, `pages.yml`, and `release.yml` are active on `main` covering `-race`, `goroutineleak`, FIPS `v1.0.0`, and all 14 fuzz targets. |
