# Multi-Protocol PQC Test Lab

`qaudit/lab` spins up 12 live non-HTTPS and HTTPS protocol endpoints locally, plus the `v0.4.1` 200-target speed challenge and 28-persona adversarial ground-truth accuracy matrix, so you can test `qaudit` against real wire handshakes, CIDR discovery, and OWASP CycloneDX 1.7.2 CBOM output without touching production infrastructure.

## One-command challenge demo (`v0.4.1`)

Run the self-contained challenge and accuracy scorecard in one command with zero external dependencies beyond Go:

```sh
./lab/demo.sh
# or directly:
go run ./lab/cmd/qaudit-lab --challenge
```

`./lab/demo.sh` completes in `6.53s` end-to-end including Go build (`6061 ms` challenge wall time), renders a live auto-TTY progress bar (clean plain output when piped), and emits a schema-validated CycloneDX 1.7.2 CBOM.

### Measured 200-target speed & coalescing challenge

Topology: `200` loopback targets (`150` CDN/anycast equivalence siblings + `50` distinct protocol and adversarial listeners including tarpit, TCP RST, and PQC MTU dropper).

| Metric | `--coalesce` | `--no-coalesce` | Notes |
| :--- | :--- | :--- | :--- |
| Wall time | `1562 ms` | `2753 ms` | `1.76x` wall-clock speedup |
| Coalesced hits | `149/150` siblings | `0` | Stage 1 equivalence key deduplication |
| Per-target latency (`p50` / `p95`) | `29 ms` / `403 ms` | `460 ms` / `500 ms` | Measured across all 200 targets |
| O(K) batch cipher enumeration | `7` handshakes (`6` suites) | `180` naive probes | Single-flight cipher preference check |
| Heap allocations | `346,302` (`47.9 MiB`) | `1,074,857` (`127.3 MiB`) | `runtime.MemStats` |
| Goroutine hygiene | `0` leaked goroutines | `0` leaked goroutines | `baseline=56`, `after_tarpit=56`, `after_cancel=56` (`runtime/pprof`) |
| `BenchmarkChallenge200Targets` | `4.84s/op` (`4,842,231,500 ns/op`) | `208.1 MB/op`, `1,468,941 allocs/op` | Go `testing.B` benchmark |

### 28-persona adversarial ground-truth accuracy matrix

- **Summary:** `28/28` personas passed, `TP=40`, `FP=0`, `FN=0`, `Precision=100.0%`, `Recall=100.0%`.
- **CycloneDX 1.7.2 CBOM:** Schema validation `PASS`, `88` components, RFC 10073 composite ML-DSA decomposition (`combiner` + `dependsOn`) `PASS`.
- **Covered scenarios:** RFC 10024/9954 hybrids, pure ML-KEM, deprecated PQC drafts (`0x6399`/`0x639A`), PQC MTU middlebox drop (`QAUDIT-PQC-MTU-001`), `CVE-2026-2673` HRR, TLS 1.3 `post_handshake_auth` (`0x0031`) mTLS vs mandatory `CertificateRequest` mTLS vs non-mTLS baseline, SSLv2 DROWN, SSLv3 POODLE, TLS 1.0/1.1, safe CCS injection, safe Heartbleed, RC4, Sweet32, Logjam, RFC 10073 Composite ML-DSA, CA/B SC-081v3 (`>200d` WebPKI flagged) vs IEEE 2030.5 (`99991231235959Z` exempted), QUIC `Alt-Svc` UDP blackhole (`QAUDIT-QUIC-BLACKHOLE-001`), SSH Hybrid-Permissive vs PQ-Strict + composite host keys + Terrapin (`CVE-2023-48795`), IKEv2 ADDKE ML-KEM 35/36/37 + TCP/4500 + IKEv1 Aggressive, and cleartext HTTP / rejected STARTTLS.

## What the lab provides

Static configuration files and port checks do not show what a listener actually negotiates on the wire. The lab runs 12 deterministic endpoints across 6 groups so you can observe hybrid post-quantum key exchange, classical fallbacks, STARTTLS upgrades, certificate properties, and silent-drop UDP behaviour side by side:

| Group | Endpoint | Protocol | Default Port | Wire behaviour |
| :--- | :--- | :--- | :--- | :--- |
| `ipsec` | `ipsec-ikev2-pqc` | IKEv2 | 18440 (`500` standard) | IKEv2 RFC 9370 ADDKE1 ML-KEM-1024 + ECP-384 + RFC 7383 fragmentation |
| `ipsec` | `ipsec-ikev2-classical` | IKEv2 | 18441 (`4500` standard) | Classical IKEv2 (MODP-1024/3DES/SHA1) + IKEv1 Aggressive Mode + NAT-T 4500 |
| `ipsec` | `vpn-dtls` | DTLS | 18442 (`443` standard) | DTLS 1.2 responder enforcing HelloVerifyRequest cookie exchange |
| `wireguard` | `wireguard-stealth` | UDP | 18443 (`51820` standard) | Unauthenticated UDP packets are silently dropped by design |
| `ieee20305` | `ieee20305-der-mtls` | TLS (mTLS) | 18444 (`443` standard) | IEEE 2030.5 mTLS ECDSA P-256 with RFC 4108 `hardwareModuleName` SAN |
| `gateway` | `gateway-pqc-tls13` | TLS 1.3 | 18445 (`443` standard) | Modern TLS 1.3 gateway preferring `X25519MLKEM768` with a 30-day P-384 cert |
| `ssh` | `ssh-bastion-pqc` | SSH | 18446 (`22` standard) | OpenSSH 9.9p1 with `mlkem768x25519-sha256`, `sntrup761`, and strict KEX |
| `ssh` | `ssh-bastion-classical` | SSH | 18447 (`22` standard) | OpenSSH 8.9p1 classical-only KEX, deprecated SHA-1, Terrapin vulnerable |
| `quic` | `edge-quic-pqc` | QUIC | 18448 (`443` standard) | Pure-Go QUIC v1/v2 Initial responder with `X25519MLKEM768` key share |
| `starttls` | `mail-starttls-smtp` | SMTP STARTTLS | 18449 (`587` standard) | ESMTP STARTTLS upgrading to TLS 1.3 `X25519MLKEM768` |
| `starttls` | `dir-starttls-ldap` | LDAP StartTLS | 18450 (`389` standard) | RFC 4511 LDAP StartTLS upgrading to TLS 1.2 classical ECDHE-ECDSA |
| `legacy` | `legacy-tls10-expiring` | TLS 1.0 | 18451 (`443` standard) | Legacy TLS 1.0 static RSA CBC responder with a 5-day expiring cert |

Two contrasts are built into the topology:

- **Silent-drop vs responding VPNs**: `wireguard-stealth` drops unauthenticated UDP packets by design, so it produces no probe response, while `ipsec-ikev2-pqc`, `ipsec-ikev2-classical`, and `vpn-dtls` respond directly to IKEv2 and DTLS handshakes.
- **DER mTLS vs hybrid PQC TLS**: `ieee20305-der-mtls` models an IEEE 2030.5 mutual-TLS ECDSA P-256 endpoint with an RFC 4108 `hardwareModuleName` SAN, paired alongside `gateway-pqc-tls13` negotiating TLS 1.3 `X25519MLKEM768`.

## Three layered runtimes

Choose the runtime that matches what you want to test:

1. **Native Go harness** for instant local scans on `127.0.0.1` with no containers or VMs.
2. **Docker Compose subnet** for multi-host CIDR scanning on `172.28.0.0/28` with canonical ports.
3. **MicroVM launchers** for full guest-kernel isolation via Lima (`vz` on macOS) or Firecracker (Linux KVM).

### 1. Instant Native Go Harness

Start all 12 endpoints in-process on `127.0.0.1` and write a target list for `qaudit`:

```sh
go run ./lab/cmd/qaudit-lab --port-base 18440 --write-targets /tmp/lab-targets.txt
```

Startup output:

```text
qaudit-lab ready in 36ms (12 endpoints on 127.0.0.1)

NAME                   GROUP      PROTO  URI                      NOTES
ipsec-ikev2-pqc        ipsec      ikev2  ikev2://127.0.0.1:18440  IKEv2 RFC 9370 ADDKE1 ML-KEM-1024 + ECP-384 + RFC 7383 fragmentation
ipsec-ikev2-classical  ipsec      ikev2  ikev2://127.0.0.1:18441  Classical IKEv2 (MODP-1024/3DES/SHA1) + IKEv1 Aggressive Mode + NAT-T 4500
vpn-dtls               ipsec      dtls   dtls://127.0.0.1:18442   DTLS 1.2 responder enforcing HelloVerifyRequest cookie exchange
wireguard-stealth      wireguard  udp    udp://127.0.0.1:18443    Unauthenticated UDP packets are silently dropped by design
ieee20305-der-mtls     ieee20305  tls    https://127.0.0.1:18444  IEEE 2030.5 mTLS ECDSA P-256 with RFC 4108 hardwareModuleName SAN
gateway-pqc-tls13      gateway    tls    https://127.0.0.1:18445  Modern TLS 1.3 gateway preferring X25519MLKEM768 with 30-day P-384 cert
ssh-bastion-pqc        ssh        ssh    ssh://127.0.0.1:18446    OpenSSH 9.9p1 with mlkem768x25519-sha256, sntrup761, and strict KEX
ssh-bastion-classical  ssh        ssh    ssh://127.0.0.1:18447    OpenSSH 8.9p1 classical-only KEX, deprecated SHA-1, Terrapin vulnerable
edge-quic-pqc          quic       quic   quic://127.0.0.1:18448   Pure-Go QUIC v1/v2 Initial responder with X25519MLKEM768 key share
mail-starttls-smtp     starttls   smtp   smtp://127.0.0.1:18449   ESMTP STARTTLS upgrading to TLS 1.3 X25519MLKEM768
dir-starttls-ldap      starttls   ldap   ldap://127.0.0.1:18450   RFC 4511 LDAP StartTLS upgrading to TLS 1.2 classical ECDHE-ECDSA
legacy-tls10-expiring  legacy     tls    https://127.0.0.1:18451  Legacy TLS 1.0 static RSA CBC responder with 5-day expiring cert
```

In a second terminal, scan the generated targets and export a CycloneDX 1.7 CBOM:

```sh
qaudit scan --offline -f /tmp/lab-targets.txt
qaudit scan --offline -f /tmp/lab-targets.txt --format cbom17 -o lab-cbom.json
```

Captured `qaudit scan --offline -f /tmp/lab-targets.txt` output:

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

The CycloneDX 1.7 CBOM (`lab-cbom.json`) reports `bomFormat`: `CycloneDX`, `specVersion`: `1.7`, and 43 cryptographic asset components (11 protocols across TLS, QUIC, DTLS, SSH, and IKEv2; 16 algorithms; 9 certificates; 7 related crypto materials).

Run the lab unit and race-detector test suite:

```sh
go test -race ./lab/...
```

### 2. Docker Compose Real-Subnet Lab

[lab/docker-compose.yml](docker-compose.yml) assigns each of the 12 endpoints its own IP on `172.28.0.0/28` (`172.28.0.2` through `172.28.0.13`) listening on canonical ports, plus an on-demand `scanner` container (`172.28.0.14`) for CIDR scans inside the bridge network:

```sh
docker compose -f lab/docker-compose.yml up -d --build
docker compose -f lab/docker-compose.yml run --rm scanner scan 172.28.0.0/28
docker compose -f lab/docker-compose.yml run --rm scanner scan --discover 172.28.0.0/28
docker compose -f lab/docker-compose.yml down
```

### 3. MicroVM Launchers

For VM-level kernel isolation, use the launcher for your host OS. Binary VM images and rootfs files are built locally under `build/lab-microvm` and are never committed to git.

- **macOS (Apple Virtualisation via Lima `vz`)**: requires `limactl` (`brew install lima`). Cross-compiles a static Linux binary and boots [lima-qaudit-lab.yaml](microvm/lima-qaudit-lab.yaml) with ports forwarded from `127.0.0.1` starting at `18440`:

  ```sh
  ./lab/microvm/launch-macos.sh start
  ./lab/microvm/launch-macos.sh targets
  ./lab/microvm/launch-macos.sh stop
  ```

- **Linux KVM (Firecracker)**: requires `/dev/kvm`, `firecracker`, `mke2fs` (`e2fsprogs`), and a local uncompressed Linux `vmlinux` kernel image pointed to by `KERNEL_IMAGE`:

  ```sh
  KERNEL_IMAGE=/path/to/vmlinux ./lab/microvm/launch-firecracker.sh start
  ./lab/microvm/launch-firecracker.sh status
  ./lab/microvm/launch-firecracker.sh stop
  ```

### Automated runtime verification

Run [`lab/verify.sh`](verify.sh) to verify all three lab runtimes in one command (in-process `qaudit-lab` harness, Docker Compose `172.28.0.0/28` subnet with CIDR `--discover` and explicit URIs, and Lima microVM start/probe/stop when `limactl` is installed or YAML and script syntax validation when absent):

```sh
./lab/verify.sh
```
