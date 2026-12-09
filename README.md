<p><img src="docs/assets/qaudit-logo.svg" alt="QAudit — Cryptographic Assurance" width="260"></p>

# qaudit

**High-throughput, FIPS 140-3 compatible Post-Quantum Cryptography (PQC), WebPKI, and non-authenticating cryptographic vulnerability auditor written in Go 1.27.**

> New to `qaudit`? Follow the step-by-step **[Quickstart Guide](docs/QUICKSTART.md)** covering CLI autodetection, self-hosted Web UI, offline databases, local Ollama/LM Studio AI setup, and MCP.

## Key Capabilities

- **Multi-Protocol Wire Probing (`pkg/probers/*`)**:
  - **TLS 1.0–1.3**: Template-patched ClientHellos, RFC 10024 `X25519MLKEM768` (`0x11EC`) & `SecP384r1MLKEM1024` (`0x11ED`), obsolete Draft Kyber (`0x6399`) fallback detection, HelloRetryRequest (`CVE-2026-2673`) downgrade checks, jumbo ClientHello middlebox drop probes, RFC 8879 cert compression, RFC 9345 delegated credentials, ECH/HPKE.
  - **QUIC v1/v2 & DTLS**: Concurrent v1/v2 Initial probing and CRYPTO frame reassembly.
  - **SSH, IKEv2, DNS & App Framing**: SSH KEX/host certs + Terrapin (`CVE-2023-48795`) detection, IKEv2 RFC 9370, DNSSEC/CAA/TLSA/HTTPS/SVCB, and MSSQL TDS 7/8, Oracle TCPS, MongoDB, OpenVPN, NTS-KE, RadSec, SNMP TLSTM.
- **Lightweight Service Autodetection & `--policy auto` (`pkg/engine`, `pkg/policy`)**:
  - Zero-extra-packet `ClassifyService` classifies endpoints (`web-public`, `vpn-ssl`, `vpn-ikev2`, `ssh`, `database`, `mail`, `internal-tls`, `unknown`) and scopes WebPKI browser packs via `--policy auto` (composable with jurisdictions such as `auto,asd-ism-2030` without ever guessing regulatory jurisdiction).
  - Opt-in `--discover` (`--discover-timeout 750ms`) probes a curated TCP/UDP port list (deliberately excluding WireGuard UDP/51820 and full-range port scanning).
- **Threat Intelligence, PQC Triage & Key Reuse (`pkg/intel`, `pkg/policy`, `internal/store`)**:
  - Wave 0c IANA-bootstrapped RDAP `<30d` newly registered domain flagging (`DOMAIN_NEWLY_REGISTERED_30D`, skipped under `--offline`).
  - Local primorial ROCA (`CVE-2017-15361`, `PKI_ROCA_WEAK_RSA_KEY`) and offline O(1) abuse.ch SSLBL SHA-1 matching (`INTEL_SSLBL_MALICIOUS_CERT` via `--sslbl`).
  - PQC downgrade surface (`PQC_CLASSICAL_FALLBACK_SURFACE`), 47-day crypto-agility readiness (`CRYPTO_AGILITY_47D_NOT_READY`), and Mosca/HNDL triage (`hndl_priority`, `hndl_score`, `crypto_agility_tier`).
  - Persistent `bbolt` `spki_index` cross-endpoint SPKI key reuse & blast-radius detection (`GET /api/v1/keys/reuse`).
- **Compliance & Governance (`pkg/policy`, `pkg/governance`)**:
  - Built-in policy packs: `cabf-2026` (SC-081v3 / SC-098v2 / ZLint v3), `chrome-164` (P-256 CA distrust), `nist-ir-8547`, `nsa-cnsa-2.0`, `asd-ism-2030`, `uk-ncsc-2035`, `canada-itsm-40-001`, `nzism-pqc`.
  - ECMA-424 2nd Edition **CycloneDX v1.7** (and v1.6) CBOM, **OASIS SARIF v2.1.0**, **OpenVEX**, NDJSON, CBOM drift + Mosca HNDL scoring, and transparent SWG/SASE TLS proxy interception detection.
  - **Big-4-Grade PDF Executive Audit Reports** (`qaudit ui` **Export report → PDF document**): White-paper editorial layout with QAudit branding, an executive **Key Facts** posture grid, print-paginated remediation tables, and clickable primary-source links to official compliance profiles (ASD ISM, NIST IR 8547, NSA CNSA 2.0, UK NCSC, CCCS, NZISM, CA/B Forum, Chrome Root Program, and CISA KEV).
- **Vulnerability Correlation & Regulatory SLAs (`pkg/vuln`, `pkg/policy/sla`)**:
  - Zero-network-IO `vulndb.qdb` correlation + wire-confirmed CVEs, CISA BOD 26-04 (72h + forensic hold), and Australia ASD ISM-2185/2186 clocks.
- **Multiple Interfaces (`cmd/`, `internal/`, `integrations/`)**:
  - CLI (`qaudit`), long-running daemon (`qauditd`), cyber-range verifier (`qaudit-forge`), C-ABI shared library (`libqaudit.so`), HTTP/2 REST+SSE, gRPC, JSON-RPC 2.0, MCP (`stdio` + Streamable HTTP with `qaudit_generate_policy` / `policy_generator` skill), Nmap NSE, Burp Suite Montoya, and Metasploit external module.
- **Optional AI Assistant (`internal/ai`, `qaudit ui`)**:
  - Scan-aware SSE chat drawer supporting cloud providers (Anthropic, OpenAI, Google Gemini, AWS Bedrock), local CLI/ACP (Antigravity, Claude Code, Codex), and locally-hosted OpenAI-compatible LLM servers (**Ollama** `http://127.0.0.1:11434` and **LM Studio** `http://127.0.0.1:1234`) with zero cloud telemetry and redacted credential views.

## Quick Start

Requires **Go 1.27.5+**.

```bash
# Build static CLI and daemon binaries
make build

# Run full test suite (vet + unit + ja4plus_noncommercial tag check)
make test

# Run under strict FIPS 140-3 enforcement
make test-fips

# Run the full verification suite (test + test-fips)
make verify

# Inspect local Linux host readiness
./build/qaudit preflight

# Scan an endpoint with Five Eyes PQC + WebPKI policies and emit CycloneDX 1.7 CBOM
./build/qaudit scan example.com --policy cabf-2026,chrome-164,nist-ir-8547 --format cbom17

# Opt-in service autodetection + automatic technical policy scoping (composable with jurisdiction)
./build/qaudit scan vpn.example.com --discover --policy auto,asd-ism-2030

# Update offline vulnerability, trust, VRP, and abuse.ch SSLBL datasets
./build/qaudit db update --vulns --trust --vrp --sslbl

# Launch the self-hosted web interface and local API (or use `qaudit --ui`)
./build/qaudit ui
```

## Documentation

- [Quickstart Guide](docs/QUICKSTART.md)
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
