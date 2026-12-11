<p><img src="docs/assets/qaudit-logo.svg" alt="QAudit" width="240"></p>

# qaudit

`qaudit` (`v0.4.1`) is an ultra-fast, lightweight, single-binary (`CGO_ENABLED=0`, `12.57 MiB` static binary, `GOFIPS140=v1.0.0` compatible) multi-protocol post-quantum (PQC) and traditional cryptographic wire analyser and lossless OWASP CycloneDX 1.7.2 CBOM producer. It also exports OASIS SARIF 2.1.0, OpenVEX, NDJSON, and terminal tables, and runs as a CLI, embeddable Go library, local self-hosted web UI, daemon API, or MCP server.

Documentation and release overview: [https://gofastercloud.github.io/qaudit/](https://gofastercloud.github.io/qaudit/)

## The problem

Attackers can record encrypted traffic today and decrypt it later once quantum computers mature, a threat known as Harvest Now, Decrypt Later (HNDL). Data with a multi-year confidentiality shelf life is exposed if the key exchange protecting it in transit relies only on classical algorithms.

Software Bills of Materials (SBOMs) and configuration spreadsheets show which cryptographic libraries are installed on a host, never what a load balancer, reverse proxy, or TLS terminator actually negotiates with clients. Middleboxes can strip post-quantum key shares, legacy fallback listeners can stay open, and certificates can share keys across endpoints without appearing in static inventories. `qaudit` measures live endpoints directly so security teams work from observed wire behaviour.

## Speed and orchestration (`v0.4.1`)

`qaudit` sends minimal, purpose-built protocol handshakes instead of spinning up full client stacks or browser engines. Every probe is non-authenticating and non-intrusive, keeping scans safe against production infrastructure without credentials or exploitation.

- **Zero-target short-circuit:** Empty or zero-resolved target runs short-circuit in `<50 ms` (`5.37 ms` measured median).
- **Two-stage equivalence-class coalescing (`--coalesce` / `--no-coalesce`):** Enabled automatically for 10 or more targets (or forced on/off explicitly). Stage 1 probes a lightweight equivalence key (IP, TLS version, cipher, ALPN, leaf certificate fingerprint) and Stage 2 runs full multi-wave probing only on unique anchors, cloning results and tagging `qaudit:scan:coalesced_from` on siblings. On the 200-target challenge (`150` CDN/anycast siblings + `50` distinct protocol and adversarial listeners), coalescing hits `149/150` siblings and delivers a `1.76x` wall-clock speedup (`1562 ms` vs `2753 ms`).
- **O(K) batch-rejection cipher enumeration:** Enumerates up to `64` cipher suites per ClientHello instead of one TCP handshake per suite (`7` handshakes for `6` cipher suites vs `180` naive single-cipher probes), paired with a 1-flight cipher preference check.
- **Zero-alloc wire framing and TTY feedback:** `sync.Pool` `16 KiB` wire buffers eliminate per-connection heap churn, an auto-TTY progress bar reports live progress (disabled with `--quiet` / `-q` or `NO_COLOR`), and `qaudit:telemetry:*` CBOM properties record exact phase timings (`resolve_ms`, `coalesce_ms`, `probe_ms`, `cbom_emit_ms`, `total_ms`, `p50_handshake_ms`, `p95_handshake_ms`, `coalesced_hits`).

## Full 7-protocol coverage

- **TLS 1.3 (RFC 9846) and PQC:** Hybrid and pure ML-KEM key agreement, obsolete draft Kyber detection (`DEPRECATED_DRAFT_PQC`), jumbo ClientHello MTU middlebox drop detection (`QAUDIT-PQC-MTU-001`), HelloRetryRequest (HRR) PQC downgrade checks, `compress_certificate` (RFC 8879), and Encrypted Client Hello (ECH).
- **Traditional SSL/TLS parity:** SSLv2/v3 through TLS 1.2 enumeration with safe pre-auth checks for Heartbleed, CCS Injection, ROBOT, and Ticketbleed, gated by `--gentle` and `--skip-vulns`.
- **Modern X.509 and PKI:** RFC 10073 Composite ML-DSA decomposition (`combiner` + `dependsOn`), CA/B Forum SC-081v3 certificate lifetime checks (`CAB-SC081V3-LIFETIME-GT-200D`, `CAB-SC081V3-LIFETIME-GT-100D`, `CAB-SC081V3-LIFETIME-GT-47D`), OCSP Must-Staple, SCTs, SSRF-guarded AIA chasing (`--aia-chase`), cross-endpoint SPKI key reuse, and IEEE 2030.5 / CSIP-AUS device certificate inspection (`0xC0AE` CCM-8).
- **QUIC and DTLS:** QUIC v1/v2 with Alt-Svc `h3` UDP blackhole detection (`QAUDIT-QUIC-BLACKHOLE-001`), plus DTLS 1.2/1.3 fragmented PQC handshake probing.
- **SSH:** RFC 10042 and RFC 9941 PQ-Strict vs Hybrid-Permissive KEX posture, composite host keys, SSH-1 fallback, and Terrapin (`CVE-2023-48795`) detection.
- **IKEv2 and IKEv1:** UDP/500, UDP/4500, RFC 9329 TCP/4500 encapsulation, RFC 9370 ML-KEM ADDKE negotiation, RFC 8784 Post-quantum Preshared Keys (PPK), and IKEv1 Aggressive Mode / weak DH group checks.
- **STARTTLS and legacy cleartext:** PostgreSQL, MySQL, SMTP, IMAP, POP3, FTP, and LDAP STARTTLS upgrades plus unencrypted cleartext listener flagging (`qaudit:transport:legacy_or_cleartext`).

## Speed challenge and accuracy scorecard (`v0.4.1`)

Verified locally with `./lab/demo.sh` (`ea074ba`, Go `1.26`/`1.27` Darwin arm64, `6.53s` end-to-end including Go build, `6061 ms` challenge wall time):

### 200-target high-concurrency speed & coalescing challenge

Topology: `200` loopback targets (`150` CDN/anycast equivalence siblings + `50` distinct protocol and adversarial listeners including tarpit, TCP RST, and PQC MTU dropper).

| Metric | `--coalesce` | `--no-coalesce` | Notes |
| --- | --- | --- | --- |
| Wall time | `1562 ms` | `2753 ms` | `1.76x` wall-clock speedup |
| Coalesced hits | `149/150` siblings | `0` | Stage 1 equivalence key deduplication |
| Per-target latency (`p50` / `p95`) | `29 ms` / `403 ms` | `460 ms` / `500 ms` | Measured across all 200 targets |
| O(K) batch cipher enumeration | `7` handshakes (`6` suites) | `180` naive probes | Single-flight cipher preference check |
| Heap allocations | `346,302` (`47.9 MiB`) | `1,074,857` (`127.3 MiB`) | `runtime.MemStats` |
| Goroutine hygiene | `0` leaked goroutines | `0` leaked goroutines | `baseline=56`, `after_tarpit=56`, `after_cancel=56` (`runtime/pprof`) |
| `BenchmarkChallenge200Targets` | `4.84s/op` (`4,842,231,500 ns/op`) | `208.1 MB/op`, `1,468,941 allocs/op` | Go `testing.B` benchmark |

### 28-persona adversarial ground-truth accuracy matrix

- **CI accuracy scorecard:** `28/28` personas passed, `TP=40`, `FP=0`, `FN=0`, `Precision=100.0%`, `Recall=100.0%`.
- **CycloneDX 1.7.2 CBOM verification:** Schema validation `PASS`, `88` components, RFC 10073 composite ML-DSA decomposition (`combiner` + `dependsOn`) `PASS`.
- **Coverage:** RFC 10024/9954 hybrids, pure ML-KEM, deprecated PQC drafts (`0x6399`/`0x639A`), PQC MTU middlebox drop (`QAUDIT-PQC-MTU-001`), `CVE-2026-2673` HRR, TLS 1.3 `post_handshake_auth` (`0x0031`) mTLS vs mandatory `CertificateRequest` mTLS vs non-mTLS baseline, SSLv2 DROWN, SSLv3 POODLE, TLS 1.0/1.1, safe CCS injection, safe Heartbleed, RC4, Sweet32, Logjam, RFC 10073 Composite ML-DSA, CA/B SC-081v3 (`>200d` WebPKI flagged) vs IEEE 2030.5 (`99991231235959Z` exempted), QUIC `Alt-Svc` UDP blackhole (`QAUDIT-QUIC-BLACKHOLE-001`), SSH Hybrid-Permissive vs PQ-Strict + composite host keys + Terrapin (`CVE-2023-48795`), IKEv2 ADDKE ML-KEM 35/36/37 + TCP/4500 + IKEv1 Aggressive, and cleartext HTTP / rejected STARTTLS.
- **Head-to-head scanner benchmarks:** See [docs/benchmarks.md](docs/benchmarks.md) for reproducible 5-run comparisons against `testssl.sh`, `sslyze`, `sslscan`, `tlsx`, and `nmap`.

## Install

Install the latest CLI with Go:

```sh
go install github.com/gofastercloud/qaudit/cmd/qaudit@latest
```

Prebuilt binaries for Linux and macOS are available on the [GitHub Releases](https://github.com/gofastercloud/qaudit/releases) page.

To build from source:

```sh
git clone https://github.com/gofastercloud/qaudit.git
cd qaudit
make build
```

## Usage

### 1. Single endpoint and service discovery

Scan a single HTTPS endpoint on port 443 and print a terminal summary:

```sh
qaudit scan example.com
```

Sample output:

```text
TARGET           PROTO  SERVICE  NEGOTIATED               FINDINGS  VULNS  MAX_SEV
example.com:443  tls    https    TLS 1.3 X25519MLKEM768   0         0      INFO
```

Enable `--discover` to probe a curated port list (including web TLS ports `443, 8443, 9443, 4443` and DNS `HTTPS`/`SVCB` `port=` hints, SSH `22`, databases, mail, LDAP, QUIC, and IKEv2):

```sh
qaudit scan --discover example.com
```

### 2. Batch target list and coalescing

Scan a newline-delimited file of hostnames, IPs, CIDRs, or URIs with two-stage coalescing and fast cryptographic-only mode (`--skip-vulns`):

```sh
qaudit scan --targets-file targets.txt --concurrency 64 --coalesce --skip-vulns
```

Force-disable coalescing when every target must be probed independently:

```sh
qaudit scan --targets-file targets.txt --no-coalesce
```

You can also pass multiple targets or CIDR ranges directly as positional arguments:

```sh
qaudit scan 192.0.2.0/28 ssh://bastion.example.com:22 quic://edge.example.com:443
```

### 3. CycloneDX 1.7.2 CBOM export and stateless push

Generate a lossless OWASP CycloneDX 1.7.2 CBOM in JSON or XML:

```sh
qaudit scan example.com --format cbom17 -o cbom.json
qaudit scan example.com --format cbom-xml -o cbom.xml
```

Push the generated CycloneDX 1.7.2 CBOM statelessly to an HTTPS ingestion endpoint using a bearer token from an environment variable and optional custom headers:

```sh
export QAUDIT_PUSH_TOKEN="your-bearer-token"
qaudit scan example.com --format cbom17 \
  --push-cbom https://ingest.example.com/v1/cbom \
  --push-token-env QAUDIT_PUSH_TOKEN \
  --push-header "X-Environment: production"
```

Sample JSON CBOM excerpt:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "components": [
    {
      "bom-ref": "protocol:tls:example.com:443",
      "type": "cryptographic-asset",
      "name": "TLS 1.3",
      "cryptoProperties": {
        "assetType": "protocol",
        "protocolProperties": {
          "type": "tls",
          "version": "1.3"
        }
      },
      "properties": [
        { "name": "qaudit:pqc:negotiated_group", "value": "X25519MLKEM768" },
        { "name": "qaudit:pqc:hybrid_kex_negotiated", "value": "true" }
      ]
    }
  ]
}
```

### 4. MCP server and Go library

Run `qaudit` as a local MCP server over stdio for AI coding assistants:

```json
{
  "mcpServers": {
    "qaudit": {
      "command": "qaudit",
      "args": ["mcp", "--stdio"]
    }
  }
}
```

Embed the scanner and CycloneDX CBOM exporter directly in Go:

```go
package main

import (
	"context"
	"os"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/governance"
)

func main() {
	ctx := context.Background()
	scanner, err := engine.NewScanner(engine.Config{Timeout: 3 * time.Second})
	if err != nil {
		panic(err)
	}
	defer scanner.Close()

	targets, _ := engine.ExpandTargets(ctx, []string{"example.com"}, []uint16{443}, nil)
	for res := range scanner.ScanAll(ctx, targets) {
		_ = governance.WriteCycloneDX17(os.Stdout, governance.CBOMOptions{ToolVersion: "0.4.1"}, res)
	}
}
```

## Try the local test lab

Run the one-command reproducible challenge demo (requires only Go; prints a live auto-TTY progress bar or clean plain output when piped, and emits a schema-validated CycloneDX 1.7.2 CBOM):

```sh
./lab/demo.sh
```

Or run the challenge directly with `go run`:

```sh
go run ./lab/cmd/qaudit-lab --challenge
```

You can also spin up 12 live TLS, QUIC, DTLS, SSH, IKEv2, and STARTTLS endpoints on `127.0.0.1` and scan them directly:

```sh
go run ./lab/cmd/qaudit-lab --port-base 18440 --write-targets /tmp/lab-targets.txt
qaudit scan --offline -f /tmp/lab-targets.txt
```

Captured output:

```text
TARGET           PROTO  SERVICE                  NEGOTIATED                                                       FINDINGS  VULNS  MAX_SEV
127.0.0.1:18442  dtls   unknown                  DTLS 1.2 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (cookie)          1         0      LOW
127.0.0.1:18441  ikev2  vpn-ikev2                IKEv2 ECP-256(DH19) [IKEv1-Aggr]                                 3         0      HIGH
127.0.0.1:18447  ssh    ssh (OpenSSH)            SSH-2.0-OpenSSH_8.9p1 (diffie-hellman-group14-sha256)            3         1      HIGH
127.0.0.1:18446  ssh    ssh (OpenSSH)            SSH-2.0-OpenSSH_9.9p1 (mlkem768x25519-sha256)                    0         0      INFO
127.0.0.1:18448  quic   unknown                  QUICv1 X25519MLKEM768                                            0         0      INFO
127.0.0.1:18444  tls    unknown                  TLS 1.3 secp256r1 [mTLS]                                         1         0      LOW
127.0.0.1:18445  tls    unknown (Go crypto/tls)  TLS 1.3 X25519MLKEM768                                           0         0      INFO
127.0.0.1:18450  tls    unknown                  TLS 1.2 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (STARTTLS:ldap)  1         0      LOW
127.0.0.1:18451  tls    internal-tls             TLS 1.0 TLS_RSA_WITH_AES_128_CBC_SHA                             4         1      HIGH
127.0.0.1:18449  tls    mail (Go crypto/tls)     TLS 1.3 X25519MLKEM768 (STARTTLS:smtp)                           0         0      INFO
127.0.0.1:18440  ikev2  vpn-ikev2                IKEv2 ECP-384(DH20) + ADDKE-ML-KEM-1024                          0         0      INFO
```

Docker Compose (`172.28.0.0/28` subnet) and microVM launchers (Lima on macOS, Firecracker on Linux KVM) are also included. See [lab/README.md](lab/README.md) for the full topology, endpoint table, and CycloneDX 1.7.2 CBOM walk-through.

## Integrations

`qaudit` integrates with existing security toolchains through standalone adapters in `integrations/`:

- **Nmap NSE ([integrations/nmap/qaudit.nse](integrations/nmap/qaudit.nse))**: Runs non-authenticating post-quantum cryptography and cryptographic posture checks per open port via a local `qauditd` UNIX socket (`/run/qaudit.sock`) or direct CLI fallback:

  ```sh
  nmap -sV -p 22,443,500,8443 --script integrations/nmap/qaudit.nse <target>
  ```

- **Metasploit External Module ([integrations/metasploit/qaudit_posture.go](integrations/metasploit/qaudit_posture.go))**: Standalone auxiliary module (`make msf`) performing non-exploitative `check` and `run` posture scans over TLS, SSH, QUIC, and IKEv2 without authentication or exploitation.
- **Burp Suite Extension ([integrations/burpsuite/](integrations/burpsuite/))**: Isolated Java 21 Gradle extension (`gradle -p integrations/burpsuite jar`, decoupled from core Go builds and releases) registering passive host TLS and PQC checks and a context-menu action backed by `qauditd` (`/api/v1/scans` or `/run/qaudit.sock`).

See [Security tooling integrations](docs/reference.md#8-security-tooling-integrations) and [Integrations and control planes](docs/INTEGRATIONS.md) for options, configuration properties, and sample output.

## Documentation

- [Changelog](CHANGELOG.md)
- [Local multi-protocol test lab](lab/README.md)
- [Head-to-head scanner benchmarks](docs/benchmarks.md)
- [CLI, daemon, CBOM schema, and API reference](docs/reference.md)
- [Architecture overview](docs/ARCHITECTURE.md)
- [Integrations and MCP setup](docs/INTEGRATIONS.md)
- [Linux host tuning](docs/LINUX_TUNING.md)
- [macOS development setup](docs/MACOS_DEV.md)
- [Security policy](SECURITY.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)
- [Project website](https://gofastercloud.github.io/qaudit/)

## Licence

`qaudit` is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.

Optional FoxIO JA4+ fingerprinting is disabled in default builds to preserve Apache 2.0 compliance and can be enabled for non-commercial evaluation with the `ja4plus_noncommercial` build tag; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
