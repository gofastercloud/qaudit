# Linux Host Tuning & Preflight Guide

`qaudit` is engineered for high-concurrency cryptographic scanning on Linux. Use `qaudit preflight` to inspect host readiness against the thresholds in [`internal/preflight`](../internal/preflight/preflight_linux.go).

## Recommended Kernel & Resource Limits

1. **Open File Descriptors (`RLIMIT_NOFILE`)**:
   - Recommended minimum (`preflight.MinRecommendedNoFile`): `1048576`.
   ```bash
   ulimit -n 1048576
   ```
2. **Locked Memory (`RLIMIT_MEMLOCK`)**:
   - Required for `io_uring` socket registration (`pkg/transport/uring`) and `AF_XDP` UMEM rings (`pkg/transport/afxdp`). Increase `memlock` in `/etc/security/limits.conf` (`* soft memlock unlimited`, `* hard memlock unlimited`).
3. **Kernel Version & Capabilities**:
   - **Linux `>= 5.11`**: Enables batched L7 socket writes via `io_uring` (`gouring`). On older kernels or restricted container seccomp profiles (`ErrUnsupported` / `ErrOldKernel`), `qaudit` falls back transparently to standard `net.Conn.Write`.
   - **`CAP_NET_RAW`**: Required only for Tier-0 zero-copy `AF_XDP` stateless SYN discovery (`pkg/transport/afxdp`). Without `CAP_NET_RAW`, `qaudit` falls back automatically to unprivileged sockets.

## Sysctl Tuning for High-Throughput Scanners

```ini
# /etc/sysctl.d/99-qaudit.conf
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_tw_reuse = 1
net.core.rmem_max = 16777216
```

Apply with:
```bash
sudo sysctl --system
```

In addition, `pkg/transport/sockopt_linux.go` configures per-socket `IP_BIND_ADDRESS_NO_PORT=1`, `TCP_NODELAY=1`, `TCP_QUICKACK=1` (with `RearmQuickACK` to avoid 40 ms delayed-ACK stalls on multi-segment reads), and `TCP_SYNCNT=1`.

## `nftables` Raw `notrack` Rule

High-PPS scanning can saturate Linux `nf_conntrack` tables. Add an `nftables` priority `-300` `raw` `notrack` rule for scanner probe traffic:

```nft
table inet qaudit_raw {
    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        notrack
    }
    chain output {
        type filter hook output priority raw; policy accept;
        notrack
    }
}
```

## MPTCP Hardening (`CVE-2026-98432` / `CVE-2026-97524`)

All `qaudit` dialers and `qauditd` listeners explicitly invoke `SetMultipathTCP(false)`. On dedicated scanner hosts, additionally:

1. Run a patched Linux kernel (`>= 6.18.70` or `>= 6.19`).
2. Disable MPTCP at the host sysctl level:
   ```ini
   net.mptcp.enabled = 0
   net.mptcp.add_addr_accepted = 0
   ```
3. Drop inbound IPv4 packets carrying IP options (`ihl > 5`) at the host firewall if running an unpatched kernel.

## Go 1.27 `GODEBUG` Hygiene

Go 1.27.5 aborts before `main()` if removed `GODEBUG` tokens (`asynctimerchan`, `tlsunsafeekm`, `tlsrsakex`, `tls3des`, `tls10server`, `x509keypairleaf`) are inherited in the environment. `preflight.ScrubRemovedGODEBUG` strips these tokens prior to child process execution.
