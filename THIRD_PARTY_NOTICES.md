# Third-Party Notices & Attributions

## Core License

`qaudit` core packages, CLI, daemon, and libraries are licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE)).

## Mandatory Data & Algorithmic Attributions

### 1. IPinfo Geolocation & ASN Data (CC-BY-SA 4.0)

When IPinfo MMDB enrichment is active (`NetworkContext.IPInfoLoaded == true`), `qaudit` emits the mandatory attribution notice (`model.IPInfoAttribution`):

> `IP address data powered by IPinfo (https://ipinfo.io)`

### 2. FIRST.org EPSS Scores

When Exploit Prediction Scoring System (EPSS) scores are emitted in vulnerability reports, CBOMs, or MCP responses, `qaudit` emits the mandatory attribution notice (`vuln/engine.FIRSTEPSSAttribution` / `model.FIRSTEPSSAttribution`):

> `Exploitability data includes EPSS scores by FIRST.org — see https://www.first.org/epss`

### 3. FoxIO JA4+ Fingerprinting (`-tags ja4plus_noncommercial`)

- FoxIO JA4+ (JA4S/JA4X) computation in [`pkg/fingerprint/ja4plus.go`](pkg/fingerprint/ja4plus.go) is governed by **FoxIO License 1.1 (non-commercial use only)**.
- To preserve strict Apache-2.0 compliance for default builds and release binaries, JA4+ is **disabled at compile time** via [`pkg/fingerprint/ja4plus_stub.go`](pkg/fingerprint/ja4plus_stub.go) (`JA4PlusEnabled = false`).
- It is compiled **only** when explicitly opted in via `-tags ja4plus_noncommercial` for non-commercial evaluation.

### 4. Salesforce JARM & HASSH (BSD-3-Clause)

- **JARM** ([`pkg/fingerprint/jarm.go`](pkg/fingerprint/jarm.go)) and **SSH HASSH** ([`pkg/fingerprint/hassh.go`](pkg/fingerprint/hassh.go)) implement Salesforce's JARM and HASSH algorithms, licensed under the **BSD 3-Clause License**.

### 5. Nmap NSE Integration Separation

- [`integrations/nmap/qaudit.nse`](integrations/nmap/qaudit.nse) is an independent, standalone Lua NSE script that interacts with `qauditd` / `qaudit` at runtime via `/run/qaudit.sock` or CLI invocation.
- Zero Nmap source code, C/C++ headers, or GPL-licensed Nmap components are copied into or linked with this repository.

## Selected Third-Party Go Dependencies (`go.mod`)

- `github.com/cloudflare/circl` (BSD-3-Clause) — ML-DSA / Ed448 verification primitives
- `github.com/zmap/zcrypto` & `github.com/zmap/zlint/v3` (Apache-2.0) — X.509 baseline requirement linting
- `github.com/CycloneDX/cyclonedx-go` (Apache-2.0) — ECMA-424 / CycloneDX v1.7 & v1.6 serialization
- `github.com/modelcontextprotocol/go-sdk` (MIT) — official Go MCP SDK
- `filippo.io/sunlight` (ISC / BSD) — Static CT tile log verification
- `github.com/atoonk/go-afxdp` & `github.com/v3danth/gouring` — Linux AF_XDP and `io_uring` transport bindings
- `go.etcd.io/bbolt` (MIT) — embedded daemon state persistence
- `github.com/miekg/dns`, `github.com/oschwald/maxminddb-golang/v2`, `github.com/gaissmai/bart`, `github.com/spf13/cobra`, `google.golang.org/grpc`
