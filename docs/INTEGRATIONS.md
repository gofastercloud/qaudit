# Integrations & Control Planes

`qaudit` exposes multiple machine-readable interfaces for CI/CD, security toolchains, AI agents, and native FFI consumers.

## 1. `qauditd` Daemon (HTTP/2 REST + SSE, MCP, gRPC, JSON-RPC)

Start the daemon with hardened non-MPTCP listeners (the embedded self-hosted web UI is served on `--listen` by default; pass `--no-ui` to disable it):

```bash
qauditd --listen 127.0.0.1:8443 \
  --db /var/lib/qaudit/scans.db \
  --qdb /var/lib/qaudit/vulndb.qdb \
  --rpc-unix /run/qaudit.sock \
  --grpc-addr 127.0.0.1:9443 \
  --mcp-http 127.0.0.1:8444 \
  --mcp-bearer-token "$QAUDIT_MCP_TOKEN"
```

For local interactive use, launch the self-hosted web UI directly from the CLI via `qaudit ui` (or `qaudit --ui`, default `127.0.0.1:8080`, `--no-open` to skip opening a browser).

### HTTP/2 REST + SSE Endpoints (`internal/api`)

- `GET /healthz` — returns `{"status":"ok","version":...,"fips_enforced":...}`
- `POST /api/v1/scans` — runs a scan (`targets`, `ports`, `proxy_proto`) and persists results to bbolt
- `GET /api/v1/scans` — lists stored scans
- `GET /api/v1/scans/{id}` — retrieves a `ScanResult` (supports `?download=1` for `.json` attachment)
- `GET /api/v1/scans/{id}/cbom` — exports CycloneDX v1.7 CBOM (supports `?download=1` for `.cdx.json` attachment)
- `GET /api/v1/scans/{id}/sarif` — exports OASIS SARIF v2.1.0 (supports `?download=1` for `.sarif.json` attachment)
- `GET /api/v1/scans/{id}/markdown` — exports a structured Markdown audit report (supports `?download=1` for `.md` attachment)
- `GET /api/v1/scans/{id}/events` — SSE event stream
- `POST /api/v1/queue` — enqueues a single-target scan job (`{"target":"...","port":443}`)
- `GET /api/v1/queue` — lists queued, running, and recent jobs (`jobs`, `queued_count`, `running_count`)
- `GET /api/v1/queue/events` — SSE stream emitting initial `queue_snapshot` and live `job_updated` events
- `GET /api/v1/queue/{id}` — retrieves a queued/completed job status and summary
- `DELETE /api/v1/queue/{id}` — cancels a pending queued job and updates remaining queue positions
- `POST /api/v1/cbom/diff` — diffs two CycloneDX CBOMs with Mosca HNDL scoring
- `POST /api/v1/vulns/reevaluate` — retroactively re-evaluates stored scans against updated KEV/QDB data
- `GET /api/v1/ai/settings` — returns configured AI providers and redacted credential hints (never raw secrets)
- `PUT /api/v1/ai/settings` — updates active AI provider, model, endpoint, or credentials and returns redacted settings
- `POST /api/v1/ai/test` — tests connectivity for the specified (`{"provider": "..."}`) or active AI provider
- `POST /api/v1/ai/chat` — streams scan-aware AI chat responses over SSE (`delta`, `done`, and `error` events; attaches stored `ScanResult` when `scan_id` is provided)
- `/mcp` & `/.well-known/oauth-protected-resource` — optional mounted Streamable HTTP MCP handler
- `/` — embedded self-hosted web UI (unless `--no-ui` is set; unknown `/api/*` routes return JSON `404`)

## 2. Model Context Protocol (`internal/mcp`)

- **Stdio transport**: `qaudit mcp --stdio` keeps `stdout` strictly clean JSON-RPC and writes diagnostics to `stderr`.
- **Streamable HTTP**: `--mcp-http` requires bearer token / OAuth verification unless `--allow-unauthenticated` is explicitly passed.
- **Tools**:
  - `qaudit_scan_target`: single-target audit returning structured findings, MCP06-sanitized wire metadata, and resource URIs.
  - `qaudit_sweep_estate`: async multi-target sweep under `io.modelcontextprotocol/tasks` with HMAC-signed human-in-the-loop confirmation for sweeps exceeding 64 targets.
- **Resource Templates**:
  - `qaudit://scans/{scan_id}/cbom`
  - `qaudit://scans/{scan_id}/sarif`
  - `qaudit://scans/{scan_id}/findings`
  - `qaudit://policies/{profile_id}`
- **Prompts**: `five_eyes_pqc_readiness_audit`, `bod_26_04_kev_triage`.

## 3. JSON-RPC 2.0 & gRPC (`internal/rpc`)

- **UNIX Socket / Stdio JSON-RPC 2.0**: Newline-delimited JSON-RPC (`health`, `scan`) over `--rpc-unix /run/qaudit.sock` or `--rpc-stdio`.
- **gRPC**: `qaudit.v1.QAuditService` (`Health`, `Scan`) defined in [`internal/rpc/proto/qaudit.proto`](../internal/rpc/proto/qaudit.proto).

## 4. C-ABI Shared Library (`cmd/libqaudit`)

Build `build/libqaudit.so` via `make ffi`:
- `char* QAuditScanJSON(const char* reqJSON)` — executes a scan request and returns heap-allocated JSON.
- `void QAuditFree(char* ptr)` — frees memory returned by `QAuditScanJSON`.

## 5. External Tooling (`integrations/`)

- **Nmap NSE (`integrations/nmap/qaudit.nse`)**: Standalone Lua NSE script (zero Nmap code/headers bundled) querying `/run/qaudit.sock` over UNIX socket JSON-RPC 2.0 (or falling back to `qaudit scan --format json`) per `portrule`.
- **Burp Suite Montoya (`integrations/burpsuite/`)**: Java 21 Gradle project targeting `net.portswigger.burp.extensions:montoya-api:2025.8`, registering a passive scan check and context-menu action backed by `qauditd` REST (`/api/v1/scans`) or `/run/qaudit.sock`.
- **Metasploit External Module (`integrations/metasploit/qaudit_compliance.go`)**: Standalone Go external module (`make msf`) speaking newline JSON-RPC 2.0 (`describe`, `run`, `check`) over stdin/stdout, performing strictly non-authenticating, non-exploitative compliance checks via `pkg/engine` and `pkg/policy`.
- **Docker Interop Matrix (`test/interop/compose.yml`)**: Multi-target container suite (OpenSSL 3.5+, BoringSSL PQC, OpenSSH 10+ `mlkem768x25519-sha256`, strongSwan IKEv2 RFC 9370) paired with a `qaudit` runner service.
