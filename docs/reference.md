# qaudit Reference

This document covers the `qaudit` CLI subcommands and flags, the `qauditd` daemon flags, target specification formats, CycloneDX CBOM schema mappings, exit codes, MCP tools and resources, and the Go library API.

## 1. CLI subcommands and flags (`qaudit`)

Global flag on the root `qaudit` command:

| Flag | Default | Description |
| --- | --- | --- |
| `--ui` | `false` | Launch the self-hosted web interface and local API |

### `qaudit scan [flags] [target...]`

Probes live endpoints across TLS, QUIC, DTLS, SSH, IKEv2, DNS, and STARTTLS application framing for post-quantum readiness, cryptographic weaknesses, certificate hygiene, and known vulnerability exposure.

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--targets-file` | `-f` | `""` | Path to a newline-delimited file of target hosts, IPs, CIDRs, or URIs |
| `--ports` | | `443` | Comma-separated default ports when omitted from a target specification |
| `--format` | | `table` | Output format: `table`, `json`, `ndjson`, `cbom`, `cbom17`, `cbom-xml`, `sarif`, or `openvex` |
| `--output` | `-o` | `""` | Write output to a file path instead of stdout |
| `--tlp` | | `""` | Traffic Light Protocol classification for CycloneDX 1.7 CBOM: `CLEAR`, `GREEN`, `AMBER`, or `RED` |
| `--qdb` | | `""` | Path to a compiled `vulndb.qdb` offline vulnerability database |
| `--concurrency` | | `32` | Maximum concurrent target scans |
| `--timeout` | | `3s` | Per-probe network timeout |
| `--gentle` | | `false` | Throttle per-IP concurrency to 2 connections |
| `--offline` | | `false` | Disable live DNS and fallback enrichment queries |
| `--discover` | | `false` | Probe a curated port list for active services (TCP: 22, 25, 389, 443, 587, 1433, 1521, 2484, 4443, 8443, 9443, 27017, 3306, 5432; UDP: 443, 500, 4500) and DNS `HTTPS`/`SVCB` `port=` hints |
| `--discover-timeout` | | `750ms` | Per-probe timeout when `--discover` is enabled |
| `--coalesce` | | `false` | Enable two-stage equivalence-class coalescing (enabled automatically for 10 or more targets) |
| `--no-coalesce` | | `false` | Force-disable two-stage equivalence-class coalescing |
| `--skip-vulns` | | `false` | Skip CVE/KEV vulnerability correlation for fast cryptographic-only scans |
| `--quiet` | `-q` | `false` | Suppress the interactive TTY progress bar (also respects `NO_COLOR`) |
| `--push-cbom` | | `""` | Statelessly POST the CycloneDX 1.7.2 CBOM to an `https://` endpoint |
| `--push-token-env` | | `QAUDIT_PUSH_TOKEN` | Environment variable containing the Bearer token for `--push-cbom` |
| `--push-header` | | `nil` | Additional HTTP header for `--push-cbom` (`Key: Value`, repeatable) |
| `--proxy` | | `""` | SOCKS5 or HTTP CONNECT proxy URL |
| `--send-proxy-v2` | | `false` | Prepend HAProxy PROXY protocol v2 header |
| `--send-proxy-v2-local` | | `false` | Prepend HAProxy PROXY protocol v2 LOCAL header (mutually exclusive with `--send-proxy-v2`) |
| `--quic-chaos-probe` | | `false` | Enable QUIC out-of-order Initial CRYPTO framing probe |
| `--aia-chase` | | `false` | Follow X.509 Authority Information Access `caIssuers` URLs with SSRF guardrails |
| `--fail-on-kev` | | `false` | Exit with code `3` if any matched vulnerability appears in the CISA KEV catalog |
| `--fail-on-severity` | | `""` | Exit with code `1` if the highest finding severity meets or exceeds `INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |

### `qaudit diff [flags]`

Compares two CycloneDX CBOM JSON files for cryptographic drift regressions (PQC fallback, STEK rotation stalls, weak cipher re-enablement, new plaintext listeners, new KEV exposure) and calculates a Mosca HNDL priority score (0 to 100).

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--baseline` | | `""` | Path to the baseline CycloneDX CBOM JSON file (required) |
| `--current` | | `""` | Path to the current CycloneDX CBOM JSON file (required) |
| `--shelf-life` | | `5.0` | Data confidentiality shelf life in years for Mosca HNDL risk calculation |
| `--format` | | `json` | Output format: `json` or `table` |
| `--output` | `-o` | `""` | Write output to a file path instead of stdout |

### `qaudit mcp [flags]`

Runs the Model Context Protocol (MCP) server over stdin/stdout so AI coding assistants and automation clients can invoke live scans and inspect CBOM outputs.

| Flag | Default | Description |
| --- | --- | --- |
| `--stdio` | `false` | Serve MCP JSON-RPC over stdin/stdout with logs written to stderr (required) |
| `--qdb` | `""` | Optional path to a compiled `vulndb.qdb` database |
| `--allow-private` | `false` | Allow private or RFC 1918 targets in the MCP scope guardrails |

### `qaudit ui [flags]`

Launches the local self-hosted web interface and REST API (alias: `qaudit interface`).

| Flag | Default | Description |
| --- | --- | --- |
| `--listen` | `127.0.0.1:8080` | Local HTTP bind address for the UI and API |
| `--db` | User cache dir | Path to the bbolt scan history database (pass `memory` for ephemeral storage) |
| `--qdb` | `""` | Optional path to a compiled `vulndb.qdb` database |
| `--timeout` | `3s` | Per-probe network timeout |
| `--gentle` | `false` | Throttle per-IP concurrency to 2 connections |
| `--offline` | `false` | Disable live DNS and fallback enrichment queries |
| `--no-open` | `false` | Do not open the web interface automatically in a browser |

### `qaudit db update [flags]`

Downloads or verifies offline vulnerability (`vulndb.qdb`) and WebPKI truststore datasets. When neither `--vulns` nor `--trust` is set, both are updated.

| Flag | Default | Description |
| --- | --- | --- |
| `--vulns` | `false` | Update CISA KEV and FIRST EPSS `vulndb.qdb` |
| `--trust` | `false` | Update CCADB, Mozilla OneCRL, and Chrome CRLSet truststore artifacts |
| `--offline` | `false` | Verify local database artifacts without network I/O |
| `--data-dir` | User cache dir | Directory to store or verify local databases |
| `--kev-url` | CISA KEV feed | Override CISA KEV JSON feed URL |
| `--epss-url` | FIRST EPSS feed | Override FIRST/Empirical Security EPSS CSV.gz URL |
| `--ccadb-url` | `""` | Override CCADB v5 CSV URL |
| `--onecrl-url` | `""` | Override Mozilla OneCRL JSON URL |
| `--crlset-url` | `""` | Override Chrome CRLSet JSON URL |

### `qaudit preflight [flags]`

Checks kernel capabilities, file descriptor limits (`RLIMIT_NOFILE`), `io_uring`, `CAP_NET_RAW`, and MPTCP sysctls for high-concurrency scanning.

| Flag | Default | Description |
| --- | --- | --- |
| `--format` | `text` | Output format: `text` or `json` |

### `qaudit version [flags]`

Prints the `qaudit` version, Go runtime version, OS/architecture, and FIPS 140-3 enforcement status.

| Flag | Default | Description |
| --- | --- | --- |
| `--json` | `false` | Output version metadata as JSON |

## 2. Daemon flags (`qauditd`)

`qauditd` runs the persistent scan API, optional MCP Streamable HTTP endpoint, gRPC/JSON-RPC interfaces, scheduled daily vulnerability database sync (13:45 UTC), and embedded web UI.

| Flag | Default | Description |
| --- | --- | --- |
| `--listen` | `127.0.0.1:8443` | REST and SSE HTTP/2 bind address |
| `--mcp-http` | `""` | Optional MCP Streamable HTTP bind address (for example `127.0.0.1:8090`) |
| `--mcp-bearer-token` | `""` | Static bearer token required when `--mcp-http` is enabled |
| `--allow-unauthenticated` | `false` | Allow unauthenticated non-loopback `--mcp-http` access (unsafe) |
| `--grpc-addr` | `""` | Optional gRPC bind address |
| `--rpc-unix` | `""` | Optional JSON-RPC 2.0 Unix domain socket path |
| `--rpc-stdio` | `false` | Serve JSON-RPC 2.0 over stdin/stdout |
| `--db` | `qauditd.db` | bbolt historical scan database path |
| `--qdb` | `""` | Path to compiled `vulndb.qdb` |
| `--timeout` | `3s` | Per-probe network timeout |
| `--concurrency` | `32` | Maximum concurrent target probes |
| `--offline` | `false` | Disable live DNS/fallback enrichment and remote daily vulnerability sync |
| `--gentle` | `false` | Enable gentle per-IP concurrency throttling |
| `--kev-url` | CISA KEV feed | CISA KEV feed URL for daily 13:45 UTC sync |
| `--epss-url` | FIRST EPSS feed | EPSS CSV.gz URL for daily 13:45 UTC sync |
| `--no-ui` | `false` | Disable the embedded self-hosted web interface on `--listen` |

## 3. Target specification formats

`qaudit scan` accepts targets as positional arguments or via `-f` / `--targets-file`:

| Format | Example | Notes |
| --- | --- | --- |
| Bare FQDN | `example.com` | Scans default `--ports` (443) over TLS |
| Host and port | `example.com:8443` | Overrides default `--ports` |
| IPv4 address | `192.0.2.10` | Scans default `--ports` |
| IPv6 address | `[2001:db8::1]:443` | Brackets required when specifying a port |
| CIDR range | `192.0.2.0/28` | Expands all host addresses in the block |
| URI scheme | `ssh://bastion.example.com:22`, `quic://edge.example.com:443`, `dtls://vpn.example.com:443`, `ikev2://gw.example.com:500` | Selects the protocol prober and default scheme port (`tls://`, `https://`, `quic://`, `dtls://`, `ssh://`, `ikev2://`, `smtp://`, `postgres://`, `mysql://`) |
| Target file | `--targets-file targets.txt` | Newline-delimited entries in any of the formats above; blank lines and `#` comments are ignored |

## 4. Output formats and CycloneDX CBOM schema mappings

### Supported output formats (`--format`)

| Format | Description |
| --- | --- |
| `table` | Aligned terminal summary (`TARGET`, `PROTO`, `SERVICE`, `NEGOTIATED`, `FINDINGS`, `VULNS`, `MAX_SEV`) |
| `json` | Full structured scan result array |
| `ndjson` | Newline-delimited JSON stream, one result per line |
| `cbom` | CycloneDX 1.6 JSON CBOM |
| `cbom17` | Strict ECMA-424 2nd Edition / CycloneDX 1.7.2 JSON CBOM |
| `cbom-xml` | Strict ECMA-424 2nd Edition / CycloneDX 1.7.2 XML CBOM |
| `sarif` | SARIF 2.1.0 static/scan findings report for code-scanning integrations |
| `openvex` | OpenVEX JSON vulnerability exploitability document |

### CycloneDX CBOM field mappings

When emitting `cbom17` or `cbom-xml`, `qaudit` maps live wire observations to standard CycloneDX `cryptographic-asset` components, root `citations`, and `qaudit:*` component properties:

| Wire observation | CycloneDX component / field | Notes |
| --- | --- | --- |
| Negotiated protocol (TLS, QUIC, DTLS, SSH, IKEv2) | `cryptoProperties.assetType = "protocol"`, `protocolProperties.type`, `protocolProperties.version` | `bom-ref` formatted as `protocol:<proto>:<host>:<port>` |
| Negotiated cipher suites | `protocolProperties.cipherSuites[]` + linked `algorithm` component | Extracts AEAD/stream algorithm primitive (`AES-256-GCM`, `AES-128-GCM`, `CHACHA20-POLY1305`) |
| PQC and hybrid key exchange groups | `cryptoProperties.assetType = "algorithm"`, `algorithmProperties.primitive` (`combiner`, `key-agree`, `kem`), `algorithmFamily`, `ellipticCurve`, `nistQuantumSecurityLevel` | Hybrid combiners (such as `X25519MLKEM768`) and RFC 10073 Composite ML-DSA link to classical and PQC child components via BOM `dependencies` (`dependsOn`) |
| X.509 leaf and chain certificates | `cryptoProperties.assetType = "certificate"`, `certificateProperties` (subject, issuer, validity, fingerprint) | Links to `related-crypto-material` for public keys and `algorithm` for key/signature algorithms; includes `qaudit:ieee2030_5:hw_type`, `qaudit:ieee2030_5:hw_serial_num`, `qaudit:ieee2030_5:lfdi`, `qaudit:ieee2030_5:sfdi`, and `qaudit:cert:indefinite_validity` when present |
| Public keys and session ticket keys | `cryptoProperties.assetType = "related-crypto-material"`, `relatedCryptoMaterialProperties` | Captures key size, state, and cross-endpoint key reuse references |
| Probe provenance | Root `citations[]` (`cite:wire-prober`, `cite:vulndb`, `cite:truststore`) | Records observation timestamp and non-authenticating prober source |
| Scan telemetry and coalescing | `properties[]`: `qaudit:telemetry:resolve_ms`, `qaudit:telemetry:coalesce_ms`, `qaudit:telemetry:probe_ms`, `qaudit:telemetry:cbom_emit_ms`, `qaudit:telemetry:total_ms`, `qaudit:telemetry:p50_handshake_ms`, `qaudit:telemetry:p95_handshake_ms`, `qaudit:telemetry:coalesced_hits`, `qaudit:scan:coalesced_from` | Records phase durations, handshake latency percentiles, and equivalence-class coalescing provenance |
| PQC wire properties | `properties[]`: `qaudit:pqc:negotiated_group`, `qaudit:pqc:supported_groups`, `qaudit:pqc:mlkem1024_ready`, `qaudit:pqc:mldsa87_ready`, `qaudit:pqc:hybrid_kex_negotiated`, `qaudit:pqc:obsolete_draft_kyber_only`, `qaudit:pqc:middlebox_clienthello_drop`, `qaudit:pqc:ssh_kex`, `qaudit:pqc:ssh_host_keys`, `qaudit:pqc:ikev2_addke` | Used by `qaudit diff` to detect PQC regressions and readiness milestones |
| TLS, mTLS, and transport properties | `properties[]`: `qaudit:tls:supported_versions`, `qaudit:mtls:client_cert_requested`, `qaudit:mtls:client_cert_required`, `qaudit:mtls:acceptable_ca_dns`, `qaudit:mtls:client_sig_algs`, `qaudit:tls:mtls_post_handshake_auth`, `qaudit:tls:stek_key_name`, `qaudit:transport:legacy_or_cleartext`, `qaudit:http:quic_blackhole`, `qaudit:csip_aus:tls_ccm8_supported` | Records supported TLS versions, mTLS posture, STEK rotation state, cleartext listeners, QUIC blackholes, and CSIP-AUS CCM-8 support |
| SSH and IKEv2 properties | `properties[]`: `qaudit:ssh:terrapin`, `qaudit:ssh:strict_kex`, `qaudit:ssh:kex_posture`, `qaudit:ssh:ssh1_supported`, `qaudit:ikev2:ppk_supported`, `qaudit:ikev2:tcp_4500`, `qaudit:ikev2:fragmentation` | Records Terrapin (`CVE-2023-48795`) exposure, strict-KEX / PQ-Strict posture, RFC 8784 PPK, and RFC 9329 TCP/4500 support |
| Vulnerability enrichment | `vulnerabilities[].properties[]`: `qaudit:kev:dateAdded`, `qaudit:kev:dueDate`, `qaudit:kev:ransomware`, `qaudit:epss:score`, `qaudit:epss:percentile`, `qaudit:ssvc:vector` | Populated when `--qdb` is provided (omitted when `--skip-vulns` is set) |

### Key finding rule IDs

| Rule ID | Protocol / Domain | Meaning |
| --- | --- | --- |
| `QAUDIT-PQC-MTU-001` | TLS | Jumbo ClientHello with PQC key shares dropped or timed out by middlebox |
| `DEPRECATED_DRAFT_PQC` | TLS | Server negotiates obsolete draft Kyber-only group instead of standard ML-KEM |
| `QAUDIT-QUIC-BLACKHOLE-001` | QUIC / HTTP | `Alt-Svc: h3` advertised over TCP while UDP QUIC port silently blackholes Initial packets |
| `CAB-SC081V3-LIFETIME-GT-200D` | X.509 / WebPKI | WebPKI leaf certificate validity exceeds 200 days (CA/B Forum SC-081v3 violation) |
| `CAB-SC081V3-LIFETIME-GT-100D` | X.509 / WebPKI | WebPKI leaf certificate validity exceeds 100 days (SC-081v3 advisory) |
| `CAB-SC081V3-LIFETIME-GT-47D` | X.509 / WebPKI | WebPKI leaf certificate validity exceeds 47 days (SC-081v3 horizon) |
| `TLS-DEPRECATED-PROTOCOL`, `TLS-WEAK-CIPHER`, `TLS-HRR-PQC-DOWNGRADE` | TLS | Deprecated TLS/SSL versions, weak or non-AEAD ciphers, or HRR PQC downgrade |
| `TERRAPIN-CVE-2023-48795`, `SSH-PQC-NON-INTERSECTION`, `SSH-OBSOLETE-OPENSSH-PQ` | SSH | Terrapin prefix truncation exposure, PQ-Strict non-intersection, or obsolete OpenSSH PQ KEX |
| `IKE-AGGRESSIVE-MODE`, `IKEV2-WEAK-ALGORITHMS` | IKEv1 / IKEv2 | IKEv1 Aggressive Mode or weak classical DH/cipher negotiation |

## 5. Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed cleanly or all findings are below `--fail-on-severity` |
| `1` | Maximum finding severity met or exceeded `--fail-on-severity` |
| `2` | Invalid CLI flags, missing required arguments, or invalid target specification |
| `3` | Runtime error (network/file/database failure) or `--fail-on-kev` matched an active CISA KEV vulnerability |

## 6. MCP tools and resources reference

When launched via `qaudit mcp --stdio` or `qauditd --mcp-http <addr>`, the MCP server exposes the following tools and read-only resource templates.

### Tools

| Tool | Description | Key arguments |
| --- | --- | --- |
| `scan_endpoint` | Runs a non-authenticating live cryptographic scan of a single endpoint with SSRF scope checks and returns a summary, findings, `scan_id`, and resource links | `target` (required), `port`, `offline`, `gentle`, `discover`, `discover_timeout_ms` |
| `summarize_cbom` | Summarises a CycloneDX 1.7 CBOM JSON payload or an existing `scan_id` into negotiated protocols, PQC readiness, and weakness counts | `cbom_json` or `scan_id` |

### Resource URI templates

| URI template | MIME type | Contents |
| --- | --- | --- |
| `qaudit://scans/{scan_id}/cbom` | `application/vnd.cyclonedx+json` | Strict CycloneDX 1.7 CBOM JSON for the scan |
| `qaudit://scans/{scan_id}/sarif` | `application/sarif+json` | SARIF 2.1.0 findings report for the scan |
| `qaudit://scans/{scan_id}/findings` | `application/json` | Raw JSON findings and protocol observations |

## 7. Go library API overview

The public Go API is split across three packages:

- `github.com/gofastercloud/qaudit/pkg/engine`: Exposes `NewScanner(cfg Config) (*Scanner, error)` and `(*Scanner).ScanTarget(ctx, target)` / `(*Scanner).ScanAll(ctx, targets)` for concurrent non-authenticating endpoint probing. Always call `defer scanner.Close()` to release worker pools and buffers.
- `github.com/gofastercloud/qaudit/pkg/governance`: Exposes `BuildCycloneDX17(opts CBOMOptions, results...)`, `WriteCycloneDX17(w, opts, results...)`, `WriteCycloneDX17XML(w, opts, results...)`, `SummarizeCBOM(cbomJSON)`, and `DiffCBOMs(baselineJSON, currentJSON, shelfLifeYears)` for strict CycloneDX 1.7 generation, summarisation, and drift scoring.
- `github.com/gofastercloud/qaudit/pkg/model`: Defines `Target`, `ScanResult`, `Finding`, `ProtocolTranscript`, and `BuildCycloneDX`.

## 8. Security tooling integrations

Standalone adapters in `integrations/` connect `qaudit` to network scanners and web proxies without modifying core Go packages.

### Nmap NSE (`integrations/nmap/qaudit.nse`)

Queries a local `qauditd` UNIX domain socket (`/run/qaudit.sock`) over JSON-RPC 2.0 or falls back to `qaudit scan --format json` for each matching open port.

Usage:

```sh
nmap -sV -p 22,443,500,8443 --script integrations/nmap/qaudit.nse <target>
```

Script arguments:

| Argument | Default | Description |
| --- | --- | --- |
| `qaudit.sock` | `/run/qaudit.sock` | Path to the `qauditd` JSON-RPC UNIX socket |
| `qaudit.bin` | `qaudit` | Path to the `qaudit` CLI binary for fallback scans |
| `qaudit.offline` | `"false"` | Set to `"true"` to pass `offline=true` in JSON-RPC or `--offline` to the CLI |

Sample output:

```text
PORT    STATE SERVICE
443/tcp open  https
| qaudit:
|   Target: 192.0.2.10:443 (tls)
|   Handshake: TLS 1.3 | Cipher: TLS_AES_256_GCM_SHA384 | Group: X25519MLKEM768
|   PQC Readiness: groups=[X25519MLKEM768] pure_mlkem=[] mldsa_sigs=[]
|   CISA KEV & Vulnerabilities: none
|_  Summary: findings=0 max_severity=INFO kev=0
```

### Metasploit External Module (`integrations/metasploit/qaudit_posture.go`)

Standalone Metasploit External JSON-RPC 2.0 auxiliary module backed by `pkg/engine`. It performs strictly read-only cryptographic handshakes and never attempts authentication or exploitation.

Build the binary:

```sh
make msf
```

Capabilities:

- `describe`: returns module metadata, supported transports, and option definitions.
- `check`: verifies target reachability and basic cryptographic posture.
- `run`: executes a full non-exploitative posture scan and emits structured findings.

Module options:

| Option | Default | Description |
| --- | --- | --- |
| `RHOSTS` | `""` | Target host(s), CIDR, or hostname to probe (required) |
| `RPORT` | `443` | Target network port to probe (required) |
| `TRANSPORT` | `auto` | Transport protocol hint: `auto`, `tls`, `quic`, `dtls`, `ssh`, or `ikev2` |
| `TIMEOUT` | `3` | Per-probe network timeout in seconds |
| `GENTLE` | `false` | Throttle per-IP concurrency to 2 connections |
| `OFFLINE` | `true` | Disable live DNS fallback enrichment |

### Burp Suite Extension (`integrations/burpsuite/`)

Isolated Java 21 Gradle project targeting `net.portswigger.burp.extensions:montoya-api:2025.8`. Its build is decoupled from the core Go build and release pipeline and lives entirely inside `integrations/burpsuite/`.

Build the extension JAR:

```sh
gradle -p integrations/burpsuite jar
```

Configuration properties and environment variables:

| System property | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `qaudit.http.url` | `QAUDITD_URL` | `http://127.0.0.1:8080` | Base URL for the `qauditd` HTTP REST API (`/api/v1/scans`) |
| `qaudit.sock` | `QAUDIT_SOCK` | `/run/qaudit.sock` | Path to the `qauditd` JSON-RPC UNIX socket |

Behaviour:

- Registers a passive scan check that evaluates host TLS and PQC posture via `qauditd` when inspecting HTTP traffic.
- Registers a context-menu action to trigger an on-demand `qauditd` scan for the selected host.

## 9. Performance regression thresholds (NFR-PERF-06)

The cold uncached vulnerability correlation path (`(*Matcher).LookupCoordUncachedInto` in `pkg/vuln/engine`) is governed by the following benchmark regression thresholds:

| Benchmark | Path | Latency threshold | Allocation threshold | Command |
| --- | --- | --- | --- | --- |
| `BenchmarkVulnCorrelateSingleHost` | Cold uncached QDB lookup | `<= 5 us/op` | `0 B/op`, `0 allocs/op` | `go test -bench=BenchmarkVulnCorrelateSingleHost -benchmem -count=3 ./pkg/vuln/engine` |
| `BenchmarkVulnCorrelateMemoHit` | Warm memoised banner hit | `<= 100 ns/op` | `0 B/op`, `0 allocs/op` | `go test -bench=BenchmarkVulnCorrelateMemoHit -benchmem -count=3 ./pkg/vuln/engine` |
