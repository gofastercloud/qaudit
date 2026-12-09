# Policy & Remediation SLA Matrix

`qaudit` evaluates every probed `ProtocolTranscript` and certificate chain against selectable compliance packs (`pkg/policy`) and vulnerability SLA clocks (`pkg/policy/sla`).

## Built-in Policy Profiles

Default evaluated profiles (`pkg/policy/engine.go`): `cabf-2026`, `chrome-164`, `nist-ir-8547`.
All `DefaultPolicies`: `cabf-2026`, `chrome-164`, `nist-ir-8547`, `nsa-cnsa-2.0`, `asd-ism-2030`, `uk-ncsc-2035`, `canada-itsm-40-001`, `nzism-pqc`.

| Profile ID | Authority / Standard | Key Rules & Thresholds | Sunset / Enforcement Dates |
| :--- | :--- | :--- | :--- |
| `cabf-2026` | [CA/B Forum Ballot SC-081v3, SC-098v2, TLS BR](https://cabforum.org/working-groups/server/baseline-requirements/requirements/) / ZLint v3 | Max leaf validity & SAN DCV reuse caps (`notAfter - notBefore <= maxDays * 24h`): `398d` (pre-gate) -> `200d` -> `100d` -> `47d` (`10d` DCV). ZLint v3 error/fatal check (`CABF-ZLINT-ERRORS`). CAA `accounturi` readiness (`CABF-SC098-CAA-ACCOUNTURI`). SPIFFE X.509-SVID (`spiffe-svid`) suppresses WebPKI lints and checks SVID constraints. | SC-081: `2026-03-15` (200d), `2027-03-15` (100d), `2029-03-15` (47d/10d). SC-098v2: `2027-03-15`. |
| `chrome-164` | [Chrome Root Program Policy](https://www.chromium.org/Home/chromium-security/root-ca-policy/) (Dec 3, 2026) | Flags any Root, Subordinate CA, or Cross-Certificate (`index >= 1` or `IsCA`) using an ECDSA P-256 key (`CHROME-P256-CA`, no grandfathering). Leaf subscriber P-256 keys remain permitted. | `2027-03-15` (escalates `HIGH` -> `CRITICAL`). |
| `nist-ir-8547` | [US NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd) / EO 14412 / OMB M-26-15 | Flags endpoints lacking PQ/T hybrid or pure ML-KEM key agreement (`NIST-IR8547-KEM`) and classical certificate signatures (`NIST-IR8547-SIG`). PQ/T hybrids (e.g., `X25519MLKEM768` `0x11EC`) remain allowed post-2035. | `2030-12-31` (deprecation / HVA KEM), `2031-12-31` (HVA sig), `2035-12-31` (disallow). |
| `nsa-cnsa-2.0` | [US NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) FAQ v2.2 / CSA PP-26-4956 | Requires `ML-KEM-1024` / `SecP384r1MLKEM1024` (`0x11ED`) (`CNSA2-MLKEM-1024`) and AES-256 / SHA-384+ floor (`CNSA2-SYMMETRIC-STRENGTH`). | Acquisition gate `2027-01-01`; sunset `2030-12-31` (full transition `2031`). |
| `asd-ism-2030` | [Australian ASD ISM](https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism) (ISM-1917, 1991, 1995, 1996, 2073) | Rejects unapproved PQC (`SLH-DSA`, `LMS`, `XMSS`) immediately (`CRITICAL`). Disallows `ML-KEM-768`, `ML-DSA-44/65`, classical RSA/ECDH/ECDSA, and AES-128/192 / SHA-256 after `2030-12-31`; requires `ML-KEM-1024` + `ML-DSA-87`. | `2026-12-03` (unapproved PQC), `2030-12-31` (classical/768/DSA65 sunset). |
| `uk-ncsc-2035` | [UK NCSC PQC Migration Timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) | Flags absence of PQC hybrid/pure key agreement for staged UK migration milestones (`2028`/`2031`/`2035`). | `2035-12-31` |
| `canada-itsm-40-001` | [CCCS ITSM.40.001 / ITSAP.00.017](https://www.cyber.gc.ca/en/guidance/preparing-your-organization-quantum-threat-cryptography-itsap00017) & TBS SPIN | Flags absence of PQC key agreement against Canadian migration milestones (`2026`/`2031`/`2035`). | `2035-12-31` |
| `nzism-pqc` | [NZ NCSC NZISM](https://www.nzism.gcsb.govt.nz/) PQC Readiness | Flags absence of PQC key agreement for New Zealand ISM readiness. | `2030-12-31` |

## `--policy auto` Service-Role Mapping & Jurisdiction Composability

Passing `--policy auto` (or selecting **Auto (by service)** in the Web UI / MCP `policies: ["auto"]`) scopes technical WebPKI browser packs based on the zero-extra-packet `ClassifyService` role while **never guessing regulatory jurisdiction**:

| `ServiceRole` | Detection Signals (Zero Extra Packets) | Evaluated Technical Packs (`--policy auto`) | Jurisdiction Composability (`auto,<jurisdiction>`) |
| :--- | :--- | :--- | :--- |
| `web-public` | TLS/QUIC with HTTP ALPN (`h2`, `http/1.1`, `h3`) or port `443` + `ScopeWebPKI` (not `vpn-ssl`) | `cabf-2026`, `chrome-164`, `nist-ir-8547` | Replaces default `nist-ir-8547` with explicit packs (e.g. `auto,asd-ism-2030` → `cabf-2026`, `chrome-164`, `asd-ism-2030`). |
| `vpn-ssl` | TLS/DTLS with SSL-VPN headers/paths (e.g. Cisco AnyConnect `/+CSCOE+/` / `webvpn` / `X-Aggregate-Auth`, FortiGate, GlobalProtect, Ivanti) | Protocol hygiene + `nist-ir-8547` (omits WebPKI browser packs) | Evaluates protocol hygiene + explicit jurisdiction (e.g. `auto,asd-ism-2030` → `asd-ism-2030`). |
| `vpn-ikev2` | `TransportIKEv2` / `tx.IKEv2 != nil` (UDP `500`/`4500`) | Protocol hygiene + `nist-ir-8547` (omits WebPKI browser packs) | Evaluates protocol hygiene + explicit jurisdiction. |
| `ssh` | `TransportSSH` / `tx.SSH != nil` (banner/HASSH) | Protocol hygiene + `nist-ir-8547` (omits WebPKI browser packs) | Evaluates protocol hygiene + explicit jurisdiction. |
| `database` | `StartTLS` or app-framing/port match (`postgres`, `mysql`, `mssql`, `oracle`, `mongodb`) | Protocol hygiene + `nist-ir-8547` (omits WebPKI browser packs) | Evaluates protocol hygiene + explicit jurisdiction. |
| `mail` | `StartTLS` in `{smtp, imap, pop3}` or implicit-TLS mail ports (`465`, `993`, `995`) | Protocol hygiene + `nist-ir-8547` (omits WebPKI browser packs) | Evaluates protocol hygiene + explicit jurisdiction. |
| `internal-tls` | TLS/QUIC with `ScopePrivatePKI`, `PKIScopeSPIFFESVID`, or self-signed leaf | Protocol hygiene + `nist-ir-8547` (omits WebPKI browser packs) | Evaluates protocol hygiene + explicit jurisdiction. |
| `unknown` | Insufficient classification signals | Protocol hygiene + `nist-ir-8547` (omits WebPKI browser packs) | Evaluates protocol hygiene + explicit jurisdiction. |

## Protocol, Threat-Intel & PQC Hygiene Rules

| Rule ID | Severity | Condition |
| :--- | :--- | :--- |
| `OBSOLETE_DRAFT_KYBER_ONLY` | `MEDIUM` | Server negotiates `0x6399` (`X25519Kyber768Draft00`) without RFC 10024 `0x11EC` (`X25519MLKEM768`). |
| `MIDDLEBOX_PQC_CLIENTHELLO_DROP` | `HIGH` | 350 B classical ClientHello succeeds while ~1,450 B / 1,850 B PQC ClientHello times out or receives TCP RST. |
| `TLS-DEPRECATED-PROTOCOL-*` | `HIGH` / `CRITICAL` | Accepts `TLS 1.0` / `TLS 1.1` (`HIGH`) or `SSL 2.0` / `SSL 3.0` (`CRITICAL`). |
| `TLS-WEAK-CIPHER-SUITES` | `HIGH` | Offers RC4, 3DES, NULL, EXPORT, or DES cipher suites. |
| `DOMAIN_NEWLY_REGISTERED_30D` | `MEDIUM` / `HIGH` | Wave 0c cached IANA-bootstrapped RDAP lookup shows eTLD+1 registered `<30d` ago; escalates to `HIGH` when DNSSEC and CAA are absent (skipped in `--offline` mode and for IPs/reserved suffixes). |
| `PKI_ROCA_WEAK_RSA_KEY` | `CRITICAL` | Pure local primorial check detects Infineon ROCA (`CVE-2017-15361`) weak RSA modulus. |
| `INTEL_SSLBL_MALICIOUS_CERT` | `CRITICAL` | Offline O(1) SHA-1 lookup (via `--sslbl` `sslblacklist.csv`, FIPS-scoped) matches an abuse.ch SSLBL malicious certificate. |
| `PQC_CLASSICAL_FALLBACK_SURFACE` | `MEDIUM` / `HIGH` | Endpoint advertises PQC key exchange alongside classical fallback groups, exposing a Mosca/HNDL downgrade surface. |
| `CRYPTO_AGILITY_47D_NOT_READY` | `MEDIUM` / `HIGH` | Leaf certificate validity/automation posture fails the 47-day crypto-agility readiness threshold (`PQCReadinessSummary` also reports `hndl_priority`, `hndl_score`, `hndl_rationale`, `downgrade_surface`, `crypto_agility_score`, and `crypto_agility_tier`). |

## Regulatory Vulnerability SLA Clocks (`pkg/policy/sla`)

Evaluated per non-suppressed `VulnFinding` in `sla.EvaluateSLAs(targetIP, finding)`:

| Framework | Control ID | Scope / Eligibility | Mitigation Window | Permanent Fix Window |
| :--- | :--- | :--- | :--- | :--- |
| `CISA-BOD-26-04` | `BOD-26-04` | Publicly exposed IP + CISA KEV + SSVC `Automatable=yes` (or unset) + `TechnicalImpact=total` (or unset). Prepends `[BOD-26-04 FORENSIC HOLD]: Capture volatile artifacts within 2–24h BEFORE patching` if `ForensicTriageRequired`. | — | `72h` |
| `ASD-ISM-2026-12` | `ISM-2185` | Known working exploit (KEV or SSVC `Exploitation` in `{active, poc}`) on **internet-facing** IP. | `4h` | `24h` |
| `ASD-ISM-2026-12` | `ISM-2185` | Known working exploit (KEV or SSVC `Exploitation` in `{active, poc}`) on **non-internet-facing** IP. | `24h` | `48h` |
| `ASD-ISM-2026-12` | `ISM-2186` | No known working exploit; `CVSS >= 9.0`. | — | `7d` |
| `ASD-ISM-2026-12` | `ISM-2186` | No known working exploit; `CVSS < 9.0`. | — | `14d` |

## Authoritative Primary-Source References

Every built-in compliance profile and regulatory SLA clock in `qaudit` maps directly to its official primary-source specification (also embedded as clickable links in Web UI badges and Big-4 PDF executive audit reports):

- **Australian Signals Directorate (ASD) Information Security Manual (`asd-ism-2030`)**: [ASD Information Security Manual (ISM)](https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism)
- **US NIST IR 8547 (`nist-ir-8547`)**: [Transition to Post-Quantum Cryptography Standards (NIST IR 8547 ipd)](https://csrc.nist.gov/pubs/ir/8547/ipd)
- **US NSA CNSA 2.0 (`nsa-cnsa-2.0`)**: [NSA Post-Quantum Cybersecurity Resources & CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/)
- **UK NCSC (`uk-ncsc-2035`)**: [UK NCSC PQC Migration Timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)
- **Canada CCCS (`canada-itsm-40-001`)**: [CCCS Preparing Your Organization for the Quantum Threat to Cryptography (ITSAP.00.017 / ITSM.40.001)](https://www.cyber.gc.ca/en/guidance/preparing-your-organization-quantum-threat-cryptography-itsap00017)
- **New Zealand GCSB / NCSC (`nzism-pqc`)**: [New Zealand Information Security Manual (NZISM)](https://www.nzism.gcsb.govt.nz/)
- **CA/Browser Forum (`cabf-2026`)**: [CA/Browser Forum TLS Server Certificate Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/requirements/)
- **Google Chrome Root Program (`chrome-164`)**: [Chrome Root Program Policy](https://www.chromium.org/Home/chromium-security/root-ca-policy/)
- **CISA KEV & BOD 26-04 (`CISA-BOD-26-04`)**: [CISA Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- **IETF TLS 1.3 & PQ/T Hybrid Key Exchange (`ietf-tls13`)**: [IETF RFC 8446 (The Transport Layer Security (TLS) Protocol Version 1.3)](https://datatracker.ietf.org/doc/rfc8446/) and RFC 10024 (`X25519MLKEM768` / `SecP384r1MLKEM1024`)
