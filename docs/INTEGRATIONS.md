# Integrations and control planes

`qaudit` exposes machine-readable interfaces for CI/CD pipelines, security toolchains, AI agents, and native FFI consumers.

## 1. `qauditd` daemon (HTTP/2 REST + SSE, MCP, gRPC, JSON-RPC)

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

### HTTP/2 REST and SSE endpoints (`internal/api`)

- `GET /healthz`: returns `{"status":"ok","version":...,"fips_enforced":...}`
- `POST /api/v1/discover`: opt-in lightweight service discovery (`{"target":"...","timeout_ms":750}`) returning discovered targets and detected `ServiceRole` values
- `POST /api/v1/scans`: runs a scan (`targets`, `ports`, `proxy_proto`, optional `discover: bool`) and persists results to `bbolt` while indexing leaf SPKI hashes into `spki_index`
- `GET /api/v1/scans`: lists stored scans
- `GET /api/v1/scans/{id}`: retrieves a `ScanResult` (supports `?download=1` for `.json` attachment)
- `GET /api/v1/scans/{id}/cbom`: exports CycloneDX v1.7 CBOM (supports `?download=1` for `.cdx.json` attachment)
- `GET /api/v1/scans/{id}/sarif`: exports OASIS SARIF v2.1.0 (supports `?download=1` for `.sarif.json` attachment)
- `GET /api/v1/scans/{id}/markdown`: exports a structured Markdown audit report including detected service and `PQCReadinessSummary` (supports `?download=1` for `.md` attachment)
- `GET /api/v1/scans/{id}/events`: SSE event stream
- `POST /api/v1/queue`: enqueues a single-target scan job (`{"target":"...","port":443,"discover":false}`)
- `GET /api/v1/queue`: lists queued, running, and recent jobs (`jobs`, `queued_count`, `running_count`)
- `GET /api/v1/queue/events`: SSE stream emitting initial `queue_snapshot` and live `job_updated` events
- `GET /api/v1/queue/{id}`: retrieves a queued or completed job status and summary
- `DELETE /api/v1/queue/{id}`: cancels a pending queued job and updates remaining queue positions
- `GET /api/v1/keys/reuse`: detects cross-endpoint SPKI key reuse and blast-radius severity (`MEDIUM`, `HIGH`, or `CRITICAL`) from the `bbolt` `spki_index` bucket (supports `?min_endpoints=2`)
- `POST /api/v1/cbom/diff`: diffs two CycloneDX CBOMs with Mosca HNDL scoring
- `POST /api/v1/vulns/reevaluate`: retroactively re-evaluates stored scans against updated KEV/QDB data
- `GET /api/v1/ai/settings`: returns configured AI providers (Anthropic, OpenAI, Gemini, AWS Bedrock, Ollama at `http://127.0.0.1:11434`, LM Studio at `http://127.0.0.1:1234`) and redacted credential hints (never raw secrets)
- `PUT /api/v1/ai/settings`: updates active AI provider, model, `base_url`, or credentials and returns redacted settings
- `POST /api/v1/ai/test`: tests connectivity (including `/v1/models` discovery for Ollama and LM Studio) for the specified or active AI provider
- `POST /api/v1/ai/chat`: streams scan-aware AI chat responses over SSE (`delta`, `done`, and `error` events)
- `/mcp` and `/.well-known/oauth-protected-resource`: optional mounted Streamable HTTP MCP handler
- `/`: embedded self-hosted web UI (unless `--no-ui` is set; unknown `/api/*` routes return JSON `404`)

## 2. Model Context Protocol (`internal/mcp`)

- **Stdio transport:** `qaudit mcp --stdio` keeps `stdout` strictly clean JSON-RPC and writes diagnostics to `stderr`.
- **Streamable HTTP:** `--mcp-http` requires bearer token or OAuth verification unless `--allow-unauthenticated` is explicitly passed.
- **Tools:**
  - `scan_endpoint`: runs a non-authenticating live cryptographic scan of a single endpoint with SSRF `ScopePolicy.ResolveAndPin` validation, returning a structured summary, findings, `scan_id`, and resource links. Supports optional `port`, `offline`, `gentle`, `discover`, and `discover_timeout_ms`.
  - `summarize_cbom`: summarises a CycloneDX 1.7 CBOM JSON payload (`cbom_json`) or a completed `scan_id` into negotiated protocols, PQC readiness, and weakness counts.
- **Resource templates:**
  - `qaudit://scans/{scan_id}/cbom`
  - `qaudit://scans/{scan_id}/sarif`
  - `qaudit://scans/{scan_id}/findings`

## 3. JSON-RPC 2.0 and gRPC (`internal/rpc`)

- **UNIX socket / stdio JSON-RPC 2.0:** Newline-delimited JSON-RPC (`health`, `scan`) over `--rpc-unix /run/qaudit.sock` or `--rpc-stdio`.
- **gRPC:** `qaudit.v1.QAuditService` (`Health`, `Scan`) defined in [`internal/rpc/proto/qaudit.proto`](../internal/rpc/proto/qaudit.proto).

## 4. C-ABI shared library (`cmd/libqaudit`)

Build `build/libqaudit.so` via `make ffi`:
- `char* QAuditScanJSON(const char* reqJSON)`: executes a scan request and returns heap-allocated JSON.
- `void QAuditFree(char* ptr)`: frees memory returned by `QAuditScanJSON`.

## 5. External tooling (`integrations/`)

- **Nmap NSE (`integrations/nmap/qaudit.nse`):** Standalone Lua NSE script (zero Nmap code or headers bundled) querying `/run/qaudit.sock` over UNIX socket JSON-RPC 2.0 (or falling back to `qaudit scan --format json`) per `portrule`.
- **Metasploit external module (`integrations/metasploit/qaudit_posture.go`):** Standalone JSON-RPC 2.0 auxiliary module built with `make msf`, exposing `describe`, `check`, and `run` capabilities for non-exploitative TLS, SSH, QUIC, and IKEv2 posture scans without authentication or exploitation.
- **Burp Suite Extension (`integrations/burpsuite/`):** Isolated Java 21 Gradle project (`gradle -p integrations/burpsuite jar`, decoupled from core Go builds and releases) targeting `net.portswigger.burp.extensions:montoya-api:2025.8`, registering a passive scan check and context-menu action backed by `qauditd` REST (`/api/v1/scans`) or `/run/qaudit.sock`.
- **Docker interop matrix (`test/interop/compose.yml`):** Multi-target container suite (OpenSSL 3.5+, BoringSSL PQC, OpenSSH 10+ `mlkem768x25519-sha256`, strongSwan IKEv2 RFC 9370) paired with a `qaudit` runner service.

## 6. Stateless CBOM push (`--push-cbom`)

For CI/CD pipelines and ephemeral runners that do not run a local `qauditd` daemon, `qaudit scan` can POST the generated CycloneDX 1.7.2 CBOM directly to any HTTPS ingestion endpoint:

```bash
export QAUDIT_PUSH_TOKEN="your-bearer-token"
qaudit scan --targets-file targets.txt --format cbom17 --coalesce --skip-vulns \
  --push-cbom https://ingest.example.com/v1/cbom \
  --push-token-env QAUDIT_PUSH_TOKEN \
  --push-header "X-Pipeline: release"
```

- `--push-cbom` requires an `https://` URL.
- `--push-token-env` defaults to `QAUDIT_PUSH_TOKEN` and injects an `Authorization: Bearer <token>` header when the environment variable is non-empty.
- `--push-header` is repeatable (`Key: Value`) for tenant, environment, or routing metadata.
- Emitted CycloneDX 1.7.2 documents include `qaudit:telemetry:*` phase timings and `qaudit:scan:coalesced_from` provenance properties when coalescing is active.
