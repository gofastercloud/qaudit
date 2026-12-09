# qaudit Quickstart Guide

Get up and running with `qaudit` for non-authenticating Post-Quantum Cryptography (PQC), WebPKI, and cryptographic vulnerability auditing across CLI, self-hosted Web UI, offline threat intelligence databases, and Model Context Protocol (MCP) agents.

---

## 1. Prerequisites & Build

Requires **Go 1.27.5+** (with FIPS 140-3 module support).

```bash
git clone https://github.com/gofastercloud/qaudit.git
cd qaudit

# Build static CLI (qaudit) and daemon (qauditd) binaries
make build

# Optional: build the local cyber-range oracle (qaudit-forge)
make forge

# Run the full verification suite (go vet, unit tests, JA4+ tag gate, and strict FIPS 140-3 tests)
make verify

# Optional: inspect local Linux kernel/MPTCP readiness
./build/qaudit preflight
```

---

## 2. First CLI Scans

### Deterministic Default Scan (Port 443)

By default, `qaudit scan <host>` probes only **port 443** and evaluates `cabf-2026,chrome-164,nist-ir-8547` so CI pipelines and `qaudit diff` baselines remain fast, quiet, and deterministic:

```bash
./build/qaudit scan example.com
```

Emit a CycloneDX v1.7 CBOM or OASIS SARIF v2.1.0 report:

```bash
./build/qaudit scan example.com --format cbom17
./build/qaudit scan example.com --format sarif
```

### Opt-In Service Autodetection (`--discover`) & `--policy auto`

When auditing a bare hostname whose services may include SSH, SSL/IKEv2 VPNs, databases, mail servers, or internal TLS, enable `--discover`:

```bash
# Discover services on curated ports and automatically select technical policy packs
./build/qaudit scan vpn.example.com --discover

# Tune per-probe discovery timeout (default: 750ms)
./build/qaudit scan app.example.com --discover --discover-timeout 500ms

# Combine automatic technical WebPKI scoping with an explicit regulatory jurisdiction pack
./build/qaudit scan api.example.com --discover --policy auto,asd-ism-2030
```

**How `--discover` and `--policy auto` behave:**
- **`--discover` (opt-in)** runs bounded, single-RTT probes across a small curated port list:
  - **TCP**: `443`, `8443` (HTTPS / SSL-VPN), `22` (SSH), `5432` (PostgreSQL), `3306` (MySQL), `1433` (MSSQL), `1521`, `2484` (Oracle), `27017` (MongoDB), `25`, `587` (SMTP).
  - **UDP**: `443` (QUIC / DTLS), `500`, `4500` (IKEv2).
- **`ClassifyService`** consumes Wave 1 observations with zero extra packets to classify each endpoint as `web-public`, `vpn-ssl`, `vpn-ikev2`, `ssh`, `database`, `mail`, `internal-tls`, or `unknown`.
- **`--policy auto`** applies WebPKI browser packs (`cabf-2026`, `chrome-164`) only to `web-public` endpoints and omits them for VPNs, SSH, databases, mail, and internal TLS—while **never guessing regulatory jurisdiction** (explicit packs such as `auto,asd-ism-2030` are preserved, or `nist-ir-8547` is used as the default PQC baseline).
- **Deliberate exclusions**:
  - **No WireGuard detection**: UDP/51820 (`Noise_IKpsk2`) is cryptographically silent to unauthenticated packets and indistinguishable from a closed or firewalled UDP port.
  - **No full-range port scanning**: Broad port discovery belongs in [`integrations/nmap/qaudit.nse`](../integrations/nmap/qaudit.nse).

### Threat Intelligence, PQC Triage & Offline Mode

- **abuse.ch SSLBL (`--sslbl`) & ROCA (`CVE-2017-15361`)**: Pass `--sslbl` to enable O(1) local SHA-1 certificate matching (`INTEL_SSLBL_MALICIOUS_CERT`), alongside built-in local primorial ROCA checks (`PKI_ROCA_WEAK_RSA_KEY`):
  ```bash
  ./build/qaudit scan example.com --sslbl ~/.local/share/qaudit/sslblacklist.csv
  ```
- **PQC Downgrade, 47-Day Crypto-Agility & Mosca/HNDL Triage**: Every scan automatically evaluates `PQC_CLASSICAL_FALLBACK_SURFACE`, `CRYPTO_AGILITY_47D_NOT_READY`, and `PQCReadinessSummary` (`hndl_priority`, `hndl_score`, `hndl_rationale`, `downgrade_surface`, `crypto_agility_score`, `crypto_agility_tier`).
- **RDAP `<30d` Newly Registered Domain Flag**: Wave 0c performs a cached IANA-bootstrapped RDAP lookup per eTLD+1 (`DOMAIN_NEWLY_REGISTERED_30D`, escalating to `HIGH` when DNSSEC and CAA are absent). Pass `--offline` to skip all outbound RDAP lookups in air-gapped environments.

---

## 3. Offline Database Updates (`qaudit db update`)

Pre-stage vulnerability, trust-store, RPKI VRP, and abuse.ch SSLBL datasets for air-gapped or offline scanning:

```bash
# Download and verify all offline datasets atomically
./build/qaudit db update --vulns --trust --vrp --sslbl

# Or update only the abuse.ch SSLBL feed
./build/qaudit db update --sslbl
```

---

## 4. Self-Hosted Web UI (`qaudit ui`) & Ask AI

Launch the embedded dark observatory Web UI and local HTTP/2 API (default `http://127.0.0.1:8080`):

```bash
./build/qaudit ui --sslbl ~/.local/share/qaudit/sslblacklist.csv
```

In the Web UI:
1. Enter a target hostname and toggle **Auto-detect services** to preview discovered ports/roles (`POST /api/v1/discover`) or launch a scan with `discover: true`.
2. Choose **Auto (by service)** in the policy selector (optionally paired with a jurisdiction pack such as `asd-ism-2030`) to inspect the detected-service badge and evaluated-policy chips.
3. Open **Ask AI** to analyse scan findings with full PQC/HNDL context:
   - **Cloud providers**: Anthropic, OpenAI, Google Gemini, AWS Bedrock.
   - **Local CLI / ACP**: Antigravity, Claude Code, Codex.
   - **Locally-Hosted LLM Servers (zero cloud telemetry)**:
     - **Ollama**: default `base_url` `http://127.0.0.1:11434` (optional `OLLAMA_API_KEY`).
     - **LM Studio**: default `base_url` `http://127.0.0.1:1234` (optional `LMSTUDIO_API_KEY`).
     - Both support `/v1/models` discovery and streaming `/v1/chat/completions` SSE directly from **Settings → AI Assistant**.
4. Export a **Big-4-Grade PDF Executive Audit Report** via **Export report → PDF document**:
   - **White-paper editorial layout & QAudit branding**: Clean print-optimised A4/Letter typography with QAudit header/footer lockup and page numbering.
   - **Executive Key Facts summary grid**: At-a-glance posture cards covering overall verdict, PQC key exchange, Mosca/HNDL & crypto-agility tier, negotiated cipher suite, leaf certificate validity, and domain age / threat intelligence.
   - **Print-paginated findings remediation table**: Cleanly broken tables with repeating headers and severity-ordered remediation guidance.
   - **Clickable authoritative standards links**: Every evaluated compliance profile links directly to its primary-source specification (ASD ISM, NIST IR 8547, NSA CNSA 2.0, UK NCSC, CCCS, NZISM, CA/B Forum, Chrome Root Program, and CISA KEV).

### Cross-Endpoint SPKI Key Reuse

When running `qaudit ui` or `qauditd` with persistent `bbolt` storage, `qaudit` indexes leaf SubjectPublicKeyInfo (SPKI) hashes in the `spki_index` bucket. Query cross-endpoint blast radius at any time:

```bash
curl -s "http://127.0.0.1:8080/api/v1/keys/reuse?min_endpoints=2" | jq .
```

---

## 5. MCP Server & Natural-Language Policy Generator

Connect `qaudit` to MCP-compatible AI clients over `stdio` or authenticated Streamable HTTP:

```bash
# Stdio transport (stdout is strictly clean JSON-RPC; diagnostics go to stderr)
./build/qaudit mcp --stdio
```

Key MCP capabilities (`internal/mcp`):
- **`qaudit_generate_policy` tool & `policy_generator` prompt skill**: Translates plain-English compliance, PQC, WebPKI, and SLA requirements into validated `--policy` strings, recommended flags, copy-pasteable CLI commands, and normative rationale.
- **`qaudit_scan_target` tool**: Supports optional `discover: true` and `policies: ["auto"]` while strictly enforcing `ScopePolicy.ResolveAndPin` post-DNS SSRF protection.

For full REST, gRPC, JSON-RPC 2.0, C-ABI FFI, Nmap NSE, Burp Suite, and Metasploit usage, see [Integrations & Control Planes](INTEGRATIONS.md).
