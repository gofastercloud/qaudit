<p><img src="docs/assets/qaudit-logo.svg" alt="QAudit" width="240"></p>

# qaudit

`qaudit` is an open-source network scanner that tests live endpoints to see what cryptography they actually negotiate on the wire, including post-quantum key exchange. It produces terminal summaries and standardised OWASP CycloneDX Cryptography Bills of Materials (CBOM) from a single static binary, Go library, or MCP server.

## The problem

Attackers can record encrypted traffic today and decrypt it later once quantum computers mature, a threat known as Harvest Now, Decrypt Later (HNDL). Data with a multi-year confidentiality shelf life is exposed if the key exchange protecting it in transit relies only on classical algorithms.

Software Bills of Materials (SBOMs) and configuration spreadsheets show which cryptographic libraries are installed on a host, never what a load balancer, reverse proxy, or TLS terminator actually negotiates with clients. Middleboxes can strip post-quantum key shares, legacy fallback listeners can stay open, and certificates can share keys across endpoints without appearing in static inventories. `qaudit` measures live endpoints directly so security teams work from observed wire behaviour.

## What qaudit does

- Detects hybrid and pure post-quantum key agreement across TLS, QUIC, DTLS, SSH, and IKEv2, alongside classical fallback behaviour and middlebox downgrade or drop issues.
- Flags deprecated protocol versions, weak or non-AEAD ciphers, certificate expiry, broken chains, and cross-endpoint key reuse across network services including DNS cryptographic records and STARTTLS framing.
- Generates OWASP CycloneDX CBOM in JSON and XML, SARIF, OpenVEX, NDJSON, and terminal tables, plus CBOM diffing to catch cryptographic drift between snapshots.
- Runs as a single CLI binary, an embeddable Go library, a local self-hosted web interface, a daemon API, or an MCP server for AI assistants.

`qaudit` is continuously verified against an automated suite of real-world server configurations.

## Why it is fast

`qaudit` sends minimal, purpose-built protocol handshakes instead of spinning up full client stacks or browser engines. High Go concurrency keeps memory usage low across large target lists, and every probe is non-authenticating and non-intrusive so scans remain safe against production infrastructure without credentials or exploitation.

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

### 1. Single endpoint

Scan a single HTTPS endpoint on port 443 and print a terminal summary:

```sh
qaudit scan example.com
```

Sample output:

```text
TARGET           PROTO  SERVICE  NEGOTIATED               FINDINGS  VULNS  MAX_SEV
example.com:443  tls    https    TLS 1.3 X25519MLKEM768   0         0      INFO
```

### 2. Batch target list

Scan a newline-delimited file of hostnames, IPs, CIDRs, or URIs with higher concurrency:

```sh
qaudit scan --targets-file targets.txt --concurrency 64
```

You can also pass multiple targets or CIDR ranges directly as positional arguments:

```sh
qaudit scan 192.0.2.0/28 ssh://bastion.example.com:22 quic://edge.example.com:443
```

### 3. CycloneDX CBOM export

Generate an OWASP CycloneDX 1.7 CBOM in JSON or XML:

```sh
qaudit scan example.com --format cbom17 -o cbom.json
qaudit scan example.com --format cbom-xml -o cbom.xml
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
        { "name": "qaudit:pqc:negotiated_group", "value": "X25519MLKEM768" }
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
		_ = governance.WriteCycloneDX17(os.Stdout, governance.CBOMOptions{ToolVersion: "1.0.0"}, res)
	}
}
```

## Try the local test lab

Spin up 12 live TLS, QUIC, DTLS, SSH, IKEv2, and STARTTLS endpoints on `127.0.0.1` and scan them in seconds:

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

Docker Compose (`172.28.0.0/28` subnet) and microVM launchers (Lima on macOS, Firecracker on Linux KVM) are also included. See [lab/README.md](lab/README.md) for the full topology, endpoint table, and CycloneDX 1.7 CBOM walk-through.

## Integrations

`qaudit` integrates with existing security toolchains through standalone adapters in `integrations/`:

- **Nmap NSE ([integrations/nmap/qaudit.nse](integrations/nmap/qaudit.nse))**: Runs non-authenticating post-quantum cryptography and cryptographic posture checks per open port via a local `qauditd` UNIX socket (`/run/qaudit.sock`) or direct CLI fallback:

  ```sh
  nmap -sV -p 22,443,500,8443 --script integrations/nmap/qaudit.nse <target>
  ```

- **Metasploit External Module ([integrations/metasploit/qaudit_compliance.go](integrations/metasploit/qaudit_compliance.go))**: Standalone JSON-RPC 2.0 auxiliary module (`make msf`) performing non-exploitative `check` and `run` posture scans over TLS, SSH, QUIC, and IKEv2 without authentication or exploitation.
- **Burp Suite Montoya Extension ([integrations/burpsuite/](integrations/burpsuite/))**: Isolated Java 21 Gradle extension (`cd integrations/burpsuite && ./gradlew jar`, decoupled from core Go builds and releases) registering passive host TLS and PQC checks and a context-menu action backed by `qauditd` (`/api/v1/scans` or `/run/qaudit.sock`).

See [Security tooling integrations](docs/reference.md#8-security-tooling-integrations) and [Integrations and control planes](docs/INTEGRATIONS.md) for options, configuration properties, and sample output.

## Documentation

- [Local multi-protocol test lab](lab/README.md)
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
