# qaudit

**High-throughput, FIPS 140-3 compatible Post-Quantum Cryptography (PQC), WebPKI, and non-authenticating cryptographic vulnerability auditor written in Go 1.27.**

## Key Capabilities

- **Multi-Protocol Wire Probing (`pkg/probers/*`)**:
  - **TLS 1.0–1.3**: Template-patched ClientHellos, RFC 10024 `X25519MLKEM768` (`0x11EC`) & `SecP384r1MLKEM1024` (`0x11ED`), obsolete Draft Kyber (`0x6399`) fallback detection, HelloRetryRequest (`CVE-2026-2673`) downgrade checks, jumbo ClientHello middlebox drop probes, RFC 8879 cert compression, RFC 9345 delegated credentials, ECH/HPKE.
  - **QUIC v1/v2 & DTLS**: Concurrent v1/v2 Initial probing and CRYPTO frame reassembly.
  - **SSH, IKEv2, DNS & App Framing**: SSH KEX/host certs + Terrapin (`CVE-2023-48795`) detection, IKEv2 RFC 9370, DNSSEC/CAA/TLSA/HTTPS/SVCB, and MSSQL TDS 7/8, Oracle TCPS, MongoDB, OpenVPN, NTS-KE, RadSec, SNMP TLSTM.
- **Compliance & Governance (`pkg/policy`, `pkg/governance`)**:
  - Built-in policy packs: `cabf-2026` (SC-081v3 / SC-098v2 / ZLint v3), `chrome-164` (P-256 CA distrust), `nist-ir-8547`, `nsa-cnsa-2.0`, `asd-ism-2030`, `uk-ncsc-2035`, `canada-itsm-40-001`, `nzism-pqc`.
  - ECMA-424 2nd Edition **CycloneDX v1.7** (and v1.6) CBOM, **OASIS SARIF v2.1.0**, **OpenVEX**, NDJSON, CBOM drift + Mosca HNDL scoring, and transparent SWG/SASE TLS proxy interception detection.
- **Vulnerability Correlation & Regulatory SLAs (`pkg/vuln`, `pkg/policy/sla`)**:
  - Zero-network-IO `vulndb.qdb` correlation + wire-confirmed CVEs, CISA BOD 26-04 (72h + forensic hold), and Australia ASD ISM-2185/2186 clocks.
- **Multiple Interfaces (`cmd/`, `internal/`, `integrations/`)**:
  - CLI (`qaudit`), long-running daemon (`qauditd`), cyber-range verifier (`qaudit-forge`), C-ABI shared library (`libqaudit.so`), HTTP/2 REST+SSE, gRPC, JSON-RPC 2.0, MCP (`stdio` + Streamable HTTP), Nmap NSE, Burp Suite Montoya, and Metasploit external module.
- **Optional AI Assistant (`internal/ai`, `qaudit ui`)**:
  - Optional AI settings and scan-aware SSE chat drawer supporting Anthropic, OpenAI, Gemini, AWS Bedrock, Antigravity, Claude Code, and Codex with redacted credential views.

## Quick Start

Requires **Go 1.27.5+**.

```bash
# Build static CLI and daemon binaries
make build

# Run full test suite (vet + unit + ja4plus_noncommercial tag check)
make test

# Run under strict FIPS 140-3 enforcement
make test-fips

# Inspect local Linux host readiness
./build/qaudit preflight

# Scan an endpoint with Five Eyes PQC + WebPKI policies and emit CycloneDX 1.7 CBOM
./build/qaudit scan example.com --policy cabf-2026,chrome-164,nist-ir-8547 --format cbom17

# Launch the self-hosted web interface and local API (or use `qaudit --ui`)
./build/qaudit ui
```

Or run the FlightDeck verification script directly:

```bash
./scripts/flightdeck_test.sh
```

## Documentation

- [Architecture & Package DAG](docs/ARCHITECTURE.md)
- [Compliance Policy & SLA Matrix](docs/POLICY_MATRIX.md)
- [FR/NFR Testing Scorecard & Verification Summary](docs/TESTING_SCORECARD.md)
- [Linux Tuning & Kernel Preflight](docs/LINUX_TUNING.md)
- [macOS Development & Runtime Quirks](docs/MACOS_DEV.md)
- [Daemon, MCP, RPC, FFI & External Integrations](docs/INTEGRATIONS.md)
- [Security Policy & Guardrails](SECURITY.md)
- [Third-Party Notices & Attributions](THIRD_PARTY_NOTICES.md)

## Licensing

Apache License, Version 2.0 ([`LICENSE`](LICENSE)). Optional non-commercial FoxIO JA4+ support is compile-time gated behind `-tags ja4plus_noncommercial` and excluded from default builds; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
