# Security Policy & Guardrails

## Non-Authenticating & Non-Exploitative Boundary

`qaudit` is strictly a cryptographic posture, certificate, and passive/non-authenticating wire-capability auditor:

- **Zero authentication attempts**: Probers inspect TLS/QUIC/DTLS/IKEv2/SSH/DNS/application-framing handshakes and public metadata only. No credentials, tokens, or brute-force attempts are ever sent.
- **Zero exploitation**: Vulnerability findings (`pkg/vuln/engine`) rely exclusively on non-destructive wire observations (e.g., Terrapin KEXINT absence, DROWN SSLv2 ServerHello, Logjam `<2048`-bit FFDHE, RFC 5746 renegotiation omission, OpenSSL `CVE-2026-2673` HRR group downgrade) and zero-network-IO version/banner correlation against `vulndb.qdb`.
- **Metasploit module**: `integrations/metasploit/qaudit_compliance.go` enforces the same strictly non-exploitative boundary.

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
- **Redacted API responses**: `GET /api/v1/ai/settings` and `PUT /api/v1/ai/settings` return only redacted credential hints and never expose raw secrets back to the browser or API clients.
- **Scan-context isolation**: When `POST /api/v1/ai/chat` attaches a stored `ScanResult`, `BuildScanContext` bounds the summary to `8 KiB` and wraps all remote wire metadata inside `<scan_context>` delimiters with an explicit system rule treating target hostnames, X.509 subjects/SANs, SSH banners, HTTP headers, and DNS records as untrusted data.

## Transport & MPTCP Hardening

- **MPTCP disabled everywhere**: All client `net.Dialer` instances (`pkg/transport/dialer.go`) and daemon `net.ListenConfig` listeners (`NewHardenedListenConfig`) call `SetMultipathTCP(false)`.
- **Kernel CVE preflight**: `internal/preflight/kernel_mptcp.go` checks Linux kernel baseline (`>= 6.18.70` / `6.19+`) and `/proc/sys/net/mptcp/*` against `CVE-2026-98432` and `CVE-2026-97524`.
- **Go 1.27 `GODEBUG` scrubbing**: `preflight.ScrubRemovedGODEBUG` removes obsolete `GODEBUG` tokens (`asynctimerchan`, `tlsunsafeekm`, `tlsrsakex`, `tls3des`, `tls10server`, `x509keypairleaf`) before child execution.

## Reporting a Vulnerability

Please report suspected security issues in `qaudit` privately via the repository security advisory channel rather than opening a public issue. Include reproduction steps, affected version/commit, and impact assessment.
