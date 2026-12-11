# Head-to-Head TLS & PQC Scanner Benchmarks

This document reports reproducible, head-to-head loopback benchmarks comparing `qaudit` (native and Linux-containerised) against `testssl.sh`, `sslyze`, `sslscan`, `tlsx`, and `nmap` (`ssl-enum-ciphers`). All measurements were produced by [`test/benchmarks/run.sh`](../test/benchmarks/run.sh) using 1 untimed warmup run followed by 5 timed runs per scenario (`failed_runs = 0` across every tool and scenario).

## Headline Performance & Footprint (Median of 5 Runs)

Measured on an Apple Silicon (`arm64`) macOS host with Linux `arm64` Docker containers (`Go 1.27.5`):

| Tool | Mode / Arch | Version | 1-Host Exec (ms) | 10-Host Exec (ms) | 1-Host Docker Wall (ms) | 10-Host Docker Wall (ms) | Peak RSS (MB) | Footprint (MB) | PQC (`+0` / `+1` negctrl) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `qaudit` | native (`Darwin/arm64`) | `2026.12.0-dev` (`go1.27.5`) | `66.59` | `142.38` | — | — | `25.71` | `12.66` (binary) | `+0: YES, +1: NO` |
| `qaudit-container` | docker (`linux/arm64`) | `2026.12.0-dev` (`go1.27.5`) | `41.42` | `195.29` | `302.13` | `504.63` | `21.63` | `22.79` (image) | `+0: YES, +1: NO` |
| `testssl.sh` | docker (`linux/arm64`) | `3.2.1` | `3667.07` | `38256.56` | `3923.98` | `38509.89` | `18.81` | `126.10` (image) | `+0: YES, +1: NO` |
| `sslyze` | docker (`linux/arm64`) | `7.0.1` | `846.07` | `3059.92` | `1406.25` | `3582.34` | `79.62` | `200.16` (image) | `+0: YES, +1: NO` |
| `sslscan` | docker (`linux/arm64`) | `2.1.5` (`OpenSSL 3.5.10`) | `20.60` | `1358.11` | `398.62` | `1758.66` | `8.89` | `107.32` (image) | `+0: NO, +1: NO` |
| `tlsx` | docker (`linux/arm64`) | `v1.5.0` | `974.18` | `967.98` | `1280.00` | `1331.69` | `47.66` | `39.10` (image) | `+0: YES, +1: NO` |
| `nmap` | docker (`linux/arm64`) | `7.98` (`ssl-enum-ciphers`) | `122.08` | `215.04` | `402.42` | `536.31` | `18.61` | `42.49` (image) | `+0: YES, +1: NO` |

### Min / Max Latency & RSS Spread (5 Runs)

| Tool | 1-Host Exec min–max (ms) | 10-Host Exec min–max (ms) | Peak RSS min–max (MB) |
| --- | --- | --- | --- |
| `qaudit` (native) | `53.58 – 82.36` | `121.19 – 153.54` | `22.89 – 28.52` |
| `qaudit-container` | `29.25 – 47.40` | `164.35 – 201.92` | `18.90 – 27.83` |
| `testssl.sh` | `2731.43 – 5004.49` | `36244.28 – 43241.22` | `18.52 – 18.93` |
| `sslyze` | `652.74 – 1702.21` | `1944.42 – 3517.57` | `69.83 – 90.42` |
| `sslscan` | `17.67 – 37.34` | `741.41 – 1812.65` | `8.59 – 9.17` |
| `tlsx` | `957.36 – 1028.69` | `959.45 – 989.08` | `45.56 – 51.59` |
| `nmap` | `77.80 – 280.50` | `127.21 – 417.60` | `18.52 – 18.99` |

Key observations from the measured run:

- **Fastest 10-host scan:** `qaudit` completes 10 endpoints in `142.38 ms` natively (`195.29 ms` in-container), compared with `215.04 ms` for `nmap`, `967.98 ms` for `tlsx`, `1358.11 ms` for `sslscan`, `3059.92 ms` for `sslyze`, and `38256.56 ms` for `testssl.sh`.
- **Small footprint:** `qaudit` ships as a `12.66 MB` static binary (`22.79 MB` Alpine container image), roughly `5–9x` smaller than `testssl.sh` (`126.10 MB`), `sslscan` (`107.32 MB`), and `sslyze` (`200.16 MB`).
- **Empirical PQC verification:** `qaudit`, `testssl.sh`, `sslyze`, `tlsx`, and `nmap` all detected `X25519MLKEM768` on the positive control (`+0`) and stayed clean on the classical negative control (`+1`). `sslscan 2.1.5` (even built against OpenSSL `3.5.10` with `--show-groups`) did not report `X25519MLKEM768` on `+0`.

## PQC & Compliance Capability Matrix

| Capability | `qaudit` | `testssl.sh` | `sslyze` | `sslscan` | `tlsx` | `nmap` (`ssl-enum-ciphers`) |
| --- | --- | --- | --- | --- | --- | --- |
| TLS 1.3 `X25519MLKEM768` (`0x11ec`) | Yes | Yes | Yes | No (v2.1.5) | Yes | Yes |
| Pure ML-KEM (`0x0200..0x0202`) | Yes | Partial (OpenSSL-dependent) | No | No | No | No |
| ML-DSA / SLH-DSA X.509 OIDs | Yes | No | No | No | No | No |
| SSH PQC KEX (`mlkem768x25519`, `sntrup761`) | Yes | No | No | No | No | No (requires `ssh2-enum-algos`) |
| IKEv2 RFC 9370 ADDKE ML-KEM | Yes | No | No | No | No | No |
| CycloneDX 1.7 CBOM | Yes | No | No | No | No | No |
| Compliance policy evaluation (CNSA 2.0 / PQC) | Yes | No | No | No | No | No |

### Where Each Tool Shines

- **`qaudit`**: Built specifically for multi-protocol PQC readiness (TLS 1.3, QUIC, DTLS, SSH, IKEv2, STARTTLS), RFC 10073 / ML-DSA X.509 inspection, compliance policy evaluation (CNSA 2.0, CA/B SC-081v3), and lossless CycloneDX 1.7 CBOM generation in a single static binary.
- **`testssl.sh`**: Deep, battle-tested legacy TLS/SSLv2/SSLv3 vulnerability coverage (Heartbleed, POODLE, DROWN, ROBOT, BREACH, Renegotiation, HTTP security headers) with zero binary compilation required.
- **`sslyze`**: Clean Python API and structured JSON output for TLS cipher/group/certificate/resumption auditing in Python automation pipelines.
- **`sslscan`**: Ultra-lightweight (`8.89 MB` RSS, `20.60 ms` single-host exec) C scanner for rapid ad-hoc TLS cipher suite and protocol checks from the terminal.
- **`tlsx`**: Purpose-built Go scanner optimised for high-volume reconnaissance, banner/JARM/JA3/certificate extraction, and integration with ProjectDiscovery pipelines (`nuclei`, `httpx`).
- **`nmap` (`ssl-enum-ciphers`)**: Ubiquitous network discovery paired with fast NSE cipher-suite enumeration and grading across arbitrary ports and hosts.

## Methodology, Versions & Invocations

### Loopback Target Topology

[`test/benchmarks/targetserver/main.go`](../test/benchmarks/targetserver/main.go) starts 12 deterministic local TLS endpoints on a configurable `--port-base`:

- **`+0` (`tls13-x25519mlkem768`)**: Positive PQC control — TLS 1.3 only, `CurvePreferences: [X25519MLKEM768]`.
- **`+1` (`classical-tls12-13`)**: Negative PQC control — TLS 1.2–1.3, `CurvePreferences: [X25519, CurveP256]` (must not trigger PQC detection).
- **`+2..+11`**: 10-endpoint batch alternating `tls13-x25519mlkem768` (even offsets) and `classical-tls12-13` (odd offsets).

### Measurement Protocol

- **Warmup & repetitions:** 1 untimed warmup run + 1 negative control verification (`+1`), followed by 5 timed runs per scenario (`1-host` against `+0`, `10-host` against `+2..+11`). Reported values are medians across the 5 runs.
- **Latency:**
  - **Native (`qaudit`):** Outer process wall-clock (`ns` → `ms`).
  - **Dockerised tools (`qaudit-container`, `testssl.sh`, `sslyze`, `sslscan`, `tlsx`, `nmap`):** Both in-container execution wall-clock (`date +%s%N` → `ms`, excluding `docker run` startup) and outer `docker run` wall-clock are recorded separately.
- **Peak RSS:** `/usr/bin/time -l` on macOS (bytes → MB) and `/usr/bin/time -v` inside Linux containers (kbytes → MB).
- **Footprint:** Stripped `CGO_ENABLED=0` binary size for native `qaudit`; `docker image inspect` size for containerised tools.
- **Host environment (anonymised):** Apple Silicon `arm64`, macOS (`Darwin/arm64`) host running Linux `arm64` Docker containers, Go `1.27.5`.

### Exact Tool Versions, Images & CLI Invocations

| Tool | Docker Base / Image | Exact Version String | 1-Host & 10-Host Invocations |
| --- | --- | --- | --- |
| `qaudit` (native) | — (`CGO_ENABLED=0` static binary) | `qaudit 2026.12.0-dev (go=go1.27.5 os=darwin/arm64 fips_enforced=false)` | `qaudit scan <host>:<p0> --format json --quiet --offline`<br>`qaudit scan -f targets_10.txt --format json --quiet --offline` |
| `qaudit-container` | `alpine:3.22.1` | `qaudit 2026.12.0-dev (go=go1.27.5 os=linux/arm64 fips_enforced=false)` | `qaudit scan <host>:<p0> --format json --quiet --offline`<br>`qaudit scan -f targets_10.txt --format json --quiet --offline` |
| `testssl.sh` | `debian:13-slim` | `testssl version 3.2.1 from https://testssl.sh/` | `testssl --quiet --fast --fs --color 0 <host>:<p0>`<br>`testssl --quiet --fast --fs --color 0 --file targets_10.txt` |
| `sslyze` | `nablac0d3/sslyze:latest` | `sslyze 7.0.1` | `sslyze --tlsv1_2 --tlsv1_3 --supported_groups --certinfo --json_out - <host>:<p0>`<br>`sslyze --tlsv1_2 --tlsv1_3 --supported_groups --certinfo --json_out - --targets_in targets_10.txt` |
| `sslscan` | `debian:13-slim` | `2.1.5 OpenSSL 3.5.10 1 Dec 2026` | `sslscan --no-colour --show-groups <host>:<p0>`<br>`sslscan --no-colour --show-groups --targets=targets_10.txt` |
| `tlsx` | `projectdiscovery/tlsx:latest` | `tlsx v1.5.0` | `tlsx -u <host>:<p0> -silent -json -tls-version -cipher`<br>`tlsx -l targets_10.txt -silent -json -tls-version -cipher` |
| `nmap` | `instrumentisto/nmap:latest` | `Nmap version 7.98 ( https://nmap.org )` | `nmap -Pn -n --script ssl-enum-ciphers -p <p0> <host>`<br>`nmap -Pn -n --script ssl-enum-ciphers -p <p2..p11> <host>` |

## Fair Caveats

- **Native vs containerised execution:** On macOS, containers run inside a Linux VM and reach `targetserver` via `host.docker.internal`, whereas native `qaudit` connects over `127.0.0.1`. Including `qaudit-container` provides an apples-to-apples Linux container baseline alongside native `qaudit`.
- **Container startup overhead:** Outer `docker run` wall-clock adds ~`260–560 ms` of container lifecycle overhead per invocation. Both in-container `exec` latency and outer `docker run` wall-clock are reported above so neither is hidden.
- **1-host vs 10-host concurrency:** `qaudit` and `tlsx` fan out concurrently across all 10 targets, and `nmap` probes all 10 ports on the loopback host in parallel NSE threads. By contrast, `testssl.sh --file` processes targets sequentially (~`3.7s` × 10 ≈ `38.3s`).
- **Probe scope differences:** These tools do different amounts of work per target. `testssl.sh` still runs broad protocol and cipher/vulnerability checks even with `--fast --fs`; `nmap --script ssl-enum-ciphers` enumerates cipher suites and grades; `tlsx` captures TLS version, cipher, and metadata; `sslyze` runs Python/OpenSSL plugin checks; `sslscan` enumerates ciphers and groups via OpenSSL; and `qaudit` performs PQC and classical TLS probing with structured JSON/CBOM output.

## How to Reproduce

Run the full 5-run benchmark suite (including containerised `qaudit`) from the repository root:

```sh
./test/benchmarks/run.sh --runs 5 --include-container-qaudit
```

Pass `--port-base <port>` if the default `18443..18454` range is occupied, and `--out-dir <dir>` to save `results.json`, `summary.md`, and raw logs to a chosen directory.
