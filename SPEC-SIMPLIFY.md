# SPEC-QAUDIT-SIMPLIFY: Sensor Refocus, CBOM 1.7.2 Strictness & Contract Bridge

## 1. Mission & Architectural Reset
Refocus `qaudit` strictly on **high-speed active wire probing (TLS, QUIC, SSH, PKI, PQC)** and **lossless CycloneDX 1.7.2 CBOM emission**.

All passive OSINT/CT/RDAP/ASN discovery now lives upstream in `entityprobe`, and all normative compliance/regulatory grading (ASD ISM, SOCI ECIRMP, AESCSF v2, CSIP-AUS policy rulings) now lives downstream in `gridmap`.

### Hard Non-Goals (Protect Existing Wire Engine!)
- **DO NOT rewrite or regress** existing two-wave PQC probes (`RFC 10024` hybrid groups `0x11EC` `X25519MLKEM768`, `0x11EB` `SecP256r1MLKEM768`, `0x11ED` `SecP384r1MLKEM1024`; obsoleted draft Kyber `0x6399`/`0x639A` detection), OpenSSL `CVE-2026-2673` `DEFAULT`-tuple missing-HRR probe, `ML-DSA` (`0x0904`, `0x0905`, `0x0906`) `signature_algorithms_cert` checks, TLS 1.3 `DOWNGRD` sentinel checks, QUIC v2, SSH `EXT_INFO`, or `qaudit-forge`.
- **DO NOT add** new compliance frameworks, risk scores, or external discovery scrapers.
- **Zero `CGO`:** `CGO_ENABLED=0` must hold across all packages (`darwin/arm64`, `linux/amd64`, `linux/arm64`).

---

## 2. Technical Baseline
- **Go:** `1.27.5+` (includes native `crypto/mldsa` FIPS 204, `encoding/json/v2`, and Dec 8, 2026 `crypto/tls` / `encoding/json` / `net/http` fixes).
- **Contracts:** `github.com/gofastercloud/secgraph-contracts@v0.1.0`
- **CBOM Model:** `github.com/CycloneDX/cyclonedx-go@v0.12.0` targeting CycloneDX `1.7` (`1.7.2` JSON + XML schema alignment).
- **MCP SDK:** `github.com/modelcontextprotocol/go-sdk@v1.9.1` (`StreamableHTTPOptions{Stateless: true}` so MCP `2026-07-28` negotiates cleanly alongside `2025-11-25`, plus the `v1.9.1` integer tool-argument unmarshaling fix).

---

## 3. Scope of Changes (4 Surgical Targets)

### Target A: Remove Compliance Grading & Discovery Sprawl (Builder 1)
1. **Excise Hardcoded Compliance Grading (`ASD ISM-2026-12` & Framework Verdicts):**
   - Remove the buggy in-scanner `ASD ISM-2026-12` evaluator and any pass/fail regulatory grading packages. (ASD's December 2026 ISM—e.g., `ISM-1990` FIPS 203/204 preferences, `ML-DSA-65`/`ML-DSA-87` approval vs `ML-DSA-44`, SHA-3/XOF exclusivity inside `ML-KEM`/`ML-DSA`, and TLS 1.3 vs CSIP-AUS TLS 1.2 exceptions—belongs exclusively in `gridmap`).
   - If CLI flags like `--compliance` or `--ism` exist, mark them deprecated no-ops returning a clear stderr hint pointing to `gridmap assess`, or remove them cleanly if pre-1.0.
2. **Excise Redundant Discovery Sprawl:**
   - Remove passive Certificate Transparency (`crt.sh` / CT log tailing), subdomain enumeration, GeoIP/ASN database lookups, and RPKI VRP enrichment from `qaudit`.
   - Replace ad-hoc target ingestion with two clean inputs:
     - Standard CLI targets (`host:port`, CIDR, URL, newline file).
     - `--entity-profile <path.json>`: consumes a validated `contracts.EntityProfile` from `secgraph-contracts@v0.1.0` and scans `digital_footprint.endpoints` directly.

### Target B: Strict CycloneDX 1.7.2 CBOM Modernization (Builder 1)
Audit and fix the CBOM emitter (`cyclonedx-go@v0.12.0`) so ZERO deprecated CycloneDX `1.6` fields are emitted:
1. **Ban Deprecated 1.6 Fields:**
   - `AlgorithmProperties.Curve` -> **MUST be empty**; populate `AlgorithmProperties.AlgorithmFamily` and `AlgorithmProperties.EllipticCurve` using CycloneDX 1.7 cryptography-defs registry values.
   - `CertificateProperties.SignatureAlgorithmRef` & `SubjectPublicKeyRef` -> **MUST be empty**; link via `CertificateProperties.RelatedCryptographicAssets` (`[]cdx.RelatedCryptographicAsset{{Type: ..., Ref: ...}}`).
   - `CertificateProperties.CertificateExtension` -> **MUST be empty**; use `CertificateFileExtension` and 1.7 `CertificateExtensions`.
   - `ProtocolProperties.CryptoRefArray` & `RelatedCryptoMaterialProperties.AlgorithmRef` -> **MUST be empty**; use `RelatedCryptographicAssets` everywhere (valid in both JSON and XML as of CycloneDX `1.7.2`).
2. **Mandatory `NistQuantumSecurityLevel` & Hybrid Modelling:**
   - Every `cryptographic-asset` of `assetType: "algorithm"` MUST explicitly set `NistQuantumSecurityLevel *int` (never `nil`): `0` for RSA, DH, ECDH, ECDSA, Ed25519, X25519; `1`, `3`, or `5` for `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, and `AES-128/192/256`.
   - Model `RFC 10024` TLS 1.3 hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) using `primitive: "combiner"` with `dependsOn` edges to both the classical ECDHE and `ML-KEM` algorithm components.
   - Use `dependsOn` strictly for negotiated/active cryptography and `provides` strictly for advertised/supported suites.

### Target C: `secgraph-contracts@v0.1.0` Bridge & CSIP-AUS / IEEE 2030.5 Wire Tolerance (Builder 2)
1. **Deterministic `CryptoPostureFacts` Emitter (`pkg/cbombridge`):**
   - Implement `DeriveCryptoPostureFacts(bom *cdx.BOM) (contracts.CryptoPostureFacts, error)` and CLI flag `--emit-crypto-facts <out.json>` (plus `--emit-fact-bundle` when `--entity-profile` is supplied).
   - Derive `cbom_serial_number`, `min_tls_version`, `pqc_key_exchange_hybrid`, `quantum_vulnerable_kex_count`, `quantum_vulnerable_sig_count`, `csip_aus_tls_ccm8_compliant`, and `expiring_certs_30d` purely from the emitted CycloneDX 1.7 BOM—guaranteeing `gridmap` and `qaudit` share one lossless mapping.
2. **Non-Aborting IEEE 2030.5 / CSIP-AUS v1.2 (`SA TS 5573:2025`) Probe & X.509 Parser Support:**
   - Ensure raw TLS 1.2 cipher enumeration includes `0xC0AE` (`TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8`, RFC 7251) without requiring `MaxVersion: TLS 1.3` servers to fail or misreport when a CSIP-AUS utility edge explicitly caps `MaxVersion` at TLS 1.2 to negotiate `0xC0AE`.
   - Ensure X.509 parsing **never aborts** on IEEE 2030.5 / NEPKI device or utility certificates carrying:
     - Critical `subjectAltName` `otherName` `id-on-hardwareModuleName` (`RFC 4108`, OID `1.3.6.1.5.5.7.8.4` containing `hwType` PEN OID + `hwSerialNum` OCTET STRING)—strip from `UnhandledCriticalExtensions` after recording `hwType` and `hwSerialNum` into CBOM `certificateExtensions` / properties.
     - Indefinite validity `notAfter = 99991231235959Z` (RFC 5280 §4.1.2.5 GeneralizedTime)—do not count as malformed or expiring.
     - Derive and record IEEE 2030.5 `LFDI` (leftmost 160 bits / 40 hex chars of leaf cert DER SHA-256) and `SFDI` (leftmost 36 bits + check digit) as CBOM certificate properties whenever `0xC0AE` or `id-on-hardwareModuleName` is present.
3. **MCP Server Cleanup (`internal/mcp`):**
   - Upgrade to `modelcontextprotocol/go-sdk@v1.9.1`, enable `Stateless: true` on Streamable HTTP, keep SSRF/private-IP & prompt-injection guardrails intact, and expose only focused sensor tools: `scan_endpoint`, `scan_entity_profile`, and `summarize_cbom_facts` (remove any deprecated compliance-opinion MCP tools).

---

## 4. Workstream Split (2 Builders + 1 QA)
- **Builder 1 (De-Sprawl & CBOM 1.7.2):** Delete compliance grading (`ISM-2026-12` etc.) & CT/GeoIP/ASN/RPKI discovery packages; wire `--entity-profile` input; refactor CBOM builder to strict CycloneDX 1.7.2 (`RelatedCryptographicAssets`, registry `AlgorithmFamily`/`EllipticCurve`, mandatory `NistQuantumSecurityLevel`).
- **Builder 2 (CSIP-AUS Wire/X.509 Tolerance, Contract Bridge & MCP v1.9.1):** Implement `0xC0AE` + RFC 4108 `1.3.6.1.5.5.7.8.4` critical SAN parser + `99991231235959Z` + `LFDI`/`SFDI` metadata, `pkg/cbombridge` -> `contracts.CryptoPostureFacts`, and `go-sdk@v1.9.1` stateless MCP alignment.
- **QA Builder:**
  1. **AST / Deprecation Guard Test:** Reflect/marshal test failing CI if *any* emitted CBOM JSON or XML contains `"curve"`, `"signatureAlgorithmRef"`, `"subjectPublicKeyRef"`, `"cryptoRefArray"`, or a missing `"nistQuantumSecurityLevel"` on an algorithm asset, or if deleted compliance/CT packages remain imported.
  2. **Golden Contract Parity Test:** Feed synthetic CBOMs (including `GF-01` hybrid `X25519MLKEM768` and `GF-08` CSIP-AUS `0xC0AE` + `nistQuantumSecurityLevel: 0` admin plane) through `pkg/cbombridge` and validate against `secgraph-contracts@v0.1.0` `pkg/validate`.
  3. **Wire & `qaudit-forge` Regression:** Verify `CVE-2026-2673` missing-HRR detection, `RFC 10024` two-wave PQC probes, `ML-DSA` (`0x0904..0x0906`) checks, `CGO_ENABLED=0 go test -count=1 -v ./...`, and `ubuntu-latest` `go test -race -count=1 -v ./...` all pass green.

## 5. Definition of Done
- Net **negative** lines of production code (sprawl removed > bridge added).
- 100% CycloneDX 1.7.2 JSON + XML round-trip clean with zero 1.6 deprecated fields.
- `FactBundle` / `CryptoPostureFacts` output validates cleanly against `secgraph-contracts@v0.1.0`.
- Tagged `v0.2.0` (or next minor tag) ready for `gridmap` and the SaaS worker to import.
