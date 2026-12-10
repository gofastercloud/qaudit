<p><img src="docs/assets/qaudit-logo.svg" alt="QAudit" width="240"></p>

# qaudit

`qaudit` is an open-source network scanner that tests live endpoints to see what cryptography they actually negotiate on the wire, including post-quantum key exchange. It produces terminal summaries and standardised OWASP CycloneDX Cryptography Bills of Materials (CBOM) from a single static binary, Go library, or MCP server.

## The problem

Attackers can record encrypted traffic today and decrypt it later once quantum computers mature, a threat known as Harvest Now, Decrypt Later (HNDL). Data with a multi-year confidentiality shelf life is exposed if the key exchange protecting it in transit relies only on classical algorithms.

Software Bills of Materials (SBOMs) and configuration spreadsheets show which cryptographic libraries are installed on a host, never what a load balancer, reverse proxy, or TLS terminator actually negotiates with clients. Middleboxes can strip post-quantum key shares, legacy fallback listeners can stay open, and certificates can share keys across endpoints without appearing in static inventories. `qaudit` measures live endpoints directly so security teams work from observed wire behaviour.

## What qaudit does

- **Post-quantum readiness auditing:** Detects hybrid and pure post-quantum key agreement across TLS, QUIC, DTLS, SSH, and IKEv2, alongside classical fallback behaviour and middlebox downgrade or drop issues.
- **Cryptographic weakness and certificate hygiene:** Flags deprecated protocol versions, weak or non-AEAD ciphers, certificate expiry, broken chains, and cross-endpoint key reuse across network services including DNS cryptographic records and STARTTLS framing.
- **Standardised outputs:** Generates OWASP CycloneDX CBOM in JSON and XML, SARIF, OpenVEX, NDJSON, and terminal tables, plus CBOM diffing to catch cryptographic drift between snapshots.
- **Flexible deployment:** Runs as a single CLI binary, an embeddable Go library, a local self-hosted web interface, a daemon API, or an MCP server for AI assistants.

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
TARGET              PROTO   SERVICE  NEGOTIATED                  FINDINGS  VULNS  MAX_SEV
example.com:443     TLS1.3  https    X25519MLKEM768 / AES_256_GCM 0         0      INFO
legacy.example.com  TLS1.2  https    ECDHE_RSA / AES_128_CBC     2         1      HIGH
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
	"github.com/gofastercloud/qaudit/pkg/model"
)

func main() {
	scanner, err := engine.NewScanner(engine.Config{Timeout: 3 * time.Second})
	if err != nil {
		panic(err)
	}
	defer scanner.Close()

	res := scanner.ScanTarget(context.Background(), model.Target{Host: "example.com", Port: 443})
	_ = governance.WriteCycloneDX17(os.Stdout, governance.CBOMOptions{ToolVersion: "1.0.0"}, res)
}
```

## Documentation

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
