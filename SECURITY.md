# Security Policy & Guardrails

## Non-Authenticating & Non-Exploitative Boundary

`qaudit` is strictly a cryptographic posture, certificate, and passive/non-authenticating wire-capability auditor:

- **Zero authentication attempts**: Probers inspect TLS/QUIC/DTLS/IKEv2/SSH/DNS/application-framing handshakes and public metadata only. No credentials, tokens, or brute-force attempts are ever sent.
- **Zero exploitation**: Vulnerability findings (`pkg/vuln/engine`) rely exclusively on non-destructive wire observations (e.g., Terrapin KEXINT absence, DROWN SSLv2 ServerHello, Logjam `<2048`-bit FFDHE, RFC 5746 renegotiation omission, OpenSSL `CVE-2026-2673` HRR group downgrade) and zero-network-IO version/banner correlation against `vulndb.qdb`.
- **Zero-network-IO threat intelligence hot path**: Local primorial ROCA (`CVE-2017-15361`) and offline O(1) abuse.ch SSLBL SHA-1 lookups (`--sslbl`, FIPS-scoped via `crypto/fips140.WithoutEnforcement`) execute with zero outbound network I/O during scanning.
- **RDAP `--offline` guarantee**: Wave 0c IANA-bootstrapped RDAP `<30d` domain-age lookups are cached per eTLD+1, automatically skipped for IP literals and reserved suffixes, and completely disabled when `--offline` is set.
- **Metasploit module**: `integrations/metasploit/qaudit_compliance.go` enforces the same strictly non-exploitative boundary.

### Opt-In Service Autodetection (`--discover`) Guardrails

- **Explicitly opt-in**: Without `--discover`, `qaudit scan` probes only port `443` so default scans remain quiet and deterministic.
- **Curated port list (not a port scanner)**: `--discover` probes only TCP `443, 8443, 22, 5432, 3306, 1433, 1521, 2484, 27017, 25, 587` and UDP `443, 500, 4500`, bounded by `--discover-timeout` (default `750ms`), `IPLimiter` / `--gentle` concurrency caps, and `ScopePolicy.ResolveAndPin` when invoked via MCP or `qauditd`. Broad port discovery belongs in `integrations/nmap/qaudit.nse`.
- **No WireGuard detection**: UDP/51820 (`Noise_IKpsk2`) is cryptographically silent to unauthenticated packets and indistinguishable from a closed or firewalled UDP port; `qaudit` never probes UDP/51820.

## SSRF & MCP06 Guardrails

### Post-DNS SSRF Scope Policy (`internal/mcp/guardrails.go`)

`ScopePolicy.ResolveAndPin` resolves hostnames once and validates **every** returned IP before any socket is dialed, pinning the permitted `netip.Addr` to prevent DNS rebinding:

- **Always denied by default**: unspecified/multicast addresses, cloud metadata (`169.254.169.254`, `fd00:ec2::/32`), loopback, RFC 1918 private ranges, CGNAT (`100.64.0.0/10`), and link-local (`169.254.0.0/16`) unless explicitly overridden via `AllowPrivate` / `AllowCIDRs` (metadata requires explicit `AllowMetadata`).
- **Domain allowlisting**: `AllowDomains` supports exact and `*.example.com` wildcard matching.

### AIA `caIssuers` Chasing Guardrails (`pkg/pki/aia_safe.go`)

`FetchAIAChain` mitigates `TRA-2026-28` / `CVE-2026-21945` by enforcing:
- Strict `http://` scheme only (no `file://`, `ldap://`, `https://` recursion loops)
- `MaxAIAChainDepth = 3` hops
- `MaxAIAResponseBytes = 64 KiB` response cap and `2s` per-hop timeout
- ASN.1 DER `0x30` magic + `x509.ParseCertificate` validation
- Post-DNS SSRF filtering blocking private, loopback, CGNAT, and metadata IPs

### MCP06 Prompt-Injection & Auth Guardrails (`internal/mcp`)

- Untrusted remote wire strings (X.509 Subjects, Issuers, SANs, SSH banners) are sanitized in MCP tool outputs (`SanitizedBanner`) to strip control characters and delimit untrusted fields.
- `--mcp-http` refuses unauthenticated remote binding unless an explicit `--mcp-bearer-token` / OAuth verifier is configured or `--allow-unauthenticated` is intentionally set.
- Multi-target sweeps exceeding 64 targets require HMAC-signed `requestState` human-in-the-loop confirmation (`io.modelcontextprotocol/tasks`).

### Optional AI Assistant Credential & Prompt-Injection Guardrails (`internal/ai`)

- **Local secret storage**: Provider API keys and AWS Bedrock credentials are stored in the OS keychain (`security` on macOS, `secret-tool` on Linux) when available, falling back to an AES-256-GCM encrypted file (`ai-secrets.enc`) protected by a `0600` 32-byte master key (`.master.key`) in a `0700` config directory.
- **Air-gapped / local-only LLM option**: Operators can point Ask AI at locally-hosted OpenAI-compatible servers—**Ollama** (default `http://127.0.0.1:11434`) or **LM Studio** (default `http://127.0.0.1:1234`)—for full privacy with zero cloud telemetry.
- **Redacted API responses**: `GET /api/v1/ai/settings` and `PUT /api/v1/ai/settings` return only redacted credential hints and never expose raw secrets back to the browser or API clients.
- **Scan-context isolation**: When `POST /api/v1/ai/chat` attaches a stored `ScanResult`, `BuildScanContext` bounds the summary to `8 KiB` and wraps all remote wire metadata inside `<scan_context>` delimiters with an explicit system rule treating target hostnames, X.509 subjects/SANs, SSH banners, HTTP headers, and DNS records as untrusted data.

## Transport & MPTCP Hardening

- **MPTCP disabled everywhere**: All client `net.Dialer` instances (`pkg/transport/dialer.go`) and daemon `net.ListenConfig` listeners (`NewHardenedListenConfig`) call `SetMultipathTCP(false)`.
- **Kernel CVE preflight**: `internal/preflight/kernel_mptcp.go` checks Linux kernel baseline (`>= 6.18.70` / `6.19+`) and `/proc/sys/net/mptcp/*` against `CVE-2026-98432` and `CVE-2026-97524`.
- **Go 1.27 `GODEBUG` scrubbing**: `preflight.ScrubRemovedGODEBUG` removes obsolete `GODEBUG` tokens (`asynctimerchan`, `tlsunsafeekm`, `tlsrsakex`, `tls3des`, `tls10server`, `x509keypairleaf`) before child execution.

## Reporting a Vulnerability

Please report suspected security issues in `qaudit` privately via the repository security advisory channel rather than opening a public issue. Include reproduction steps, affected version/commit, and impact assessment.
