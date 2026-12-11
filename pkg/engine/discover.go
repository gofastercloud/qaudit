package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/dnscrypto"
	"github.com/gofastercloud/qaudit/pkg/probers/ikev2"
	"github.com/gofastercloud/qaudit/pkg/probers/quicdtls"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

const (
	// DefaultDiscoverTimeout is the per-probe timeout used by DiscoverServices.
	DefaultDiscoverTimeout = 750 * time.Millisecond

	defaultDiscoverConcurrency = 6
	maxHTTPPeekBytes           = 4096
)

// DiscoverPort describes a single curated port/transport entry to probe during discovery.
type DiscoverPort struct {
	Port      uint16
	Transport model.TransportKind
	StartTLS  string
	Hint      string
}

// DiscoverOptions configures bounded parallel service discovery.
type DiscoverOptions struct {
	Timeout     time.Duration
	Gentle      bool
	Limiter     *transport.IPLimiter
	PinnedIP    string
	Ports       []DiscoverPort
	DNSResolver *dnscrypto.Resolver
}

// DefaultDiscoverPorts is the curated, deterministic port list probed when --discover is enabled.
// UDP/51820 (WireGuard) is deliberately excluded because Noise_IKpsk2 is cryptographically silent
// to unauthenticated packets and indistinguishable from a closed or firewalled UDP port.
var DefaultDiscoverPorts = []DiscoverPort{
	// TCP
	{Port: 443, Transport: model.TransportTLS, Hint: "web-public"},
	{Port: 8443, Transport: model.TransportTLS, Hint: "web-public"},
	{Port: 9443, Transport: model.TransportTLS, Hint: "web-public"},
	{Port: 4443, Transport: model.TransportTLS, Hint: "web-public"},
	{Port: 22, Transport: model.TransportSSH, Hint: "ssh"},
	{Port: 5432, Transport: model.TransportTLS, StartTLS: "postgres", Hint: "postgres"},
	{Port: 3306, Transport: model.TransportTLS, StartTLS: "mysql", Hint: "mysql"},
	{Port: 1433, Transport: model.TransportTLS, Hint: "mssql"},
	{Port: 1521, Transport: model.TransportTLS, Hint: "oracle"},
	{Port: 2484, Transport: model.TransportTLS, Hint: "oracle"},
	{Port: 27017, Transport: model.TransportTLS, Hint: "mongodb"},
	{Port: 25, Transport: model.TransportTLS, StartTLS: "smtp", Hint: "smtp"},
	{Port: 465, Transport: model.TransportTLS, Hint: "smtps"},
	{Port: 587, Transport: model.TransportTLS, StartTLS: "smtp", Hint: "smtp"},
	{Port: 389, Transport: model.TransportTLS, StartTLS: "ldap", Hint: "ldap"},
	// UDP
	{Port: 443, Transport: model.TransportQUIC, Hint: "quic"},
	{Port: 500, Transport: model.TransportIKEv2, Hint: "vpn-ikev2"},
	{Port: 4500, Transport: model.TransportIKEv2, Hint: "vpn-ikev2"},
}

// DiscoverServices performs opt-in, bounded-parallel, non-authenticating service discovery
// across a curated port list and returns deterministic sorted targets ready for Scanner.ScanTarget.
func DiscoverServices(ctx context.Context, dialer transport.Dialer, host string, opts DiscoverOptions) ([]model.Target, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("discover host must not be empty")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultDiscoverTimeout
	}

	if dialer == nil {
		var err error
		dialer, err = transport.NewUltraFastDialer(transport.DialOptions{
			Timeout: timeout,
			Gentle:  opts.Gentle,
		})
		if err != nil {
			return nil, fmt.Errorf("create discover dialer: %w", err)
		}
	}

	resolvedIP, fqdn, err := resolveDiscoverHost(ctx, host, opts.PinnedIP)
	if err != nil {
		return nil, err
	}

	ports := opts.Ports
	if len(ports) == 0 {
		ports = append([]DiscoverPort(nil), DefaultDiscoverPorts...)
		if opts.DNSResolver != nil && fqdn != "" {
			ports = appendSVCBPortHints(ctx, opts.DNSResolver, fqdn, ports)
		}
	}

	maxWorkers := defaultDiscoverConcurrency
	limiter := opts.Limiter
	if opts.Gentle {
		maxWorkers = transport.GentleMaxConnsPerIP
		if limiter == nil {
			limiter = transport.NewIPLimiter(transport.GentleMaxConnsPerIP)
		}
	}
	if maxWorkers > len(ports) {
		maxWorkers = len(ports)
	}
	if maxWorkers < 1 {
		maxWorkers = 1
	}

	jobs := make(chan DiscoverPort, len(ports))
	for _, p := range ports {
		jobs <- p
	}
	close(jobs)

	var (
		mu      sync.Mutex
		results []model.Target
		wg      sync.WaitGroup
	)

	for range maxWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for dp := range jobs {
				if ctx.Err() != nil {
					return
				}
				probeCtx, cancel := context.WithTimeout(ctx, timeout)
				var release func()
				if limiter != nil {
					var err error
					release, err = limiter.Acquire(probeCtx, resolvedIP)
					if err != nil {
						cancel()
						continue
					}
				}
				tgts := probeDiscoverPort(probeCtx, dialer, resolvedIP, fqdn, dp, timeout, opts.Gentle, len(opts.Ports) == 0)
				if release != nil {
					release()
				}
				cancel()

				if len(tgts) > 0 {
					mu.Lock()
					results = append(results, tgts...)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	slices.SortFunc(results, func(a, b model.Target) int {
		if a.Port < b.Port {
			return -1
		}
		if a.Port > b.Port {
			return 1
		}
		return strings.Compare(string(a.Transport), string(b.Transport))
	})

	return results, nil
}

func resolveDiscoverHost(ctx context.Context, host, pinnedIP string) (resolvedIP string, fqdn string, err error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		resolvedIP = addr.String()
		return resolvedIP, "", nil
	}
	fqdn = host
	if pinnedIP != "" {
		addr, err := netip.ParseAddr(strings.TrimSpace(pinnedIP))
		if err != nil {
			return "", "", fmt.Errorf("invalid pinned IP %q: %w", pinnedIP, err)
		}
		return addr.String(), fqdn, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return "", "", fmt.Errorf("resolve %s: %w", host, err)
	}
	return ips[0].IP.String(), fqdn, nil
}

func probeDiscoverPort(
	ctx context.Context,
	dialer transport.Dialer,
	ip, fqdn string,
	dp DiscoverPort,
	timeout time.Duration,
	gentle bool,
	allowUDPFallbackDTLS bool,
) []model.Target {
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", dp.Port))
	baseTarget := func(tr model.TransportKind, startTLS, hint string) model.Target {
		t := model.Target{
			IP:        ip,
			FQDN:      fqdn,
			SNI:       fqdn,
			Port:      dp.Port,
			Transport: tr,
			StartTLS:  startTLS,
		}
		if hint != "" {
			t.Tags = map[string]string{"discovered_hint": hint}
		}
		return t
	}

	switch dp.Transport {
	case model.TransportSSH:
		if probeSSHBanner(ctx, dialer, addr, timeout, gentle) {
			hint := dp.Hint
			if hint == "" {
				hint = "ssh"
			}
			return []model.Target{baseTarget(model.TransportSSH, "", hint)}
		}
	case model.TransportIKEv2:
		if probeIKEv2Port(ctx, dialer, addr, dp.Port == 4500, timeout) {
			hint := dp.Hint
			if hint == "" {
				hint = "vpn-ikev2"
			}
			return []model.Target{baseTarget(model.TransportIKEv2, "", hint)}
		}
	case model.TransportQUIC:
		if probeQUICPort(ctx, dialer, addr, fqdn, timeout) {
			hint := dp.Hint
			if hint == "" {
				hint = "quic"
			}
			return []model.Target{baseTarget(model.TransportQUIC, "", hint)}
		}
		if allowUDPFallbackDTLS && dp.Port == 443 {
			if probeDTLSPort(ctx, dialer, addr, timeout) {
				return []model.Target{baseTarget(model.TransportDTLS, "", "vpn-ssl:dtls")}
			}
		}
	case model.TransportDTLS:
		if probeDTLSPort(ctx, dialer, addr, timeout) {
			hint := dp.Hint
			if hint == "" {
				hint = "vpn-ssl:dtls"
			}
			return []model.Target{baseTarget(model.TransportDTLS, "", hint)}
		}
	default: // TransportTLS
		if ok, hint := probeTCPService(ctx, dialer, addr, fqdn, dp, timeout, gentle); ok {
			return []model.Target{baseTarget(model.TransportTLS, dp.StartTLS, hint)}
		}
	}
	return nil
}

func probeSSHBanner(ctx context.Context, dialer transport.Dialer, addr string, timeout time.Duration, gentle bool) bool {
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer func() { _ = dialer.CloseConn(conn, gentle) }()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	return n >= 4 && bytes.HasPrefix(bytes.TrimSpace(buf[:n]), []byte("SSH-"))
}

func probeTCPService(
	ctx context.Context,
	dialer transport.Dialer,
	addr, fqdn string,
	dp DiscoverPort,
	timeout time.Duration,
	gentle bool,
) (bool, string) {
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, ""
	}
	defer func() { _ = dialer.CloseConn(conn, gentle) }()

	switch {
	case dp.StartTLS == "smtp" || dp.Port == 25 || dp.Port == 587:
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		if n >= 3 && bytes.HasPrefix(bytes.TrimSpace(buf[:n]), []byte("220")) {
			return true, "smtp"
		}
		return false, ""
	case dp.StartTLS == "mysql" || dp.Port == 3306:
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		buf := make([]byte, 256)
		n, _ := conn.Read(buf)
		if n >= 5 && buf[3] == 0x00 && (buf[4] == 0x0a || buf[4] == 0xff) {
			return true, "mysql"
		}
		return false, ""
	case dp.Port == 443 || dp.Port == 8443 || (dp.StartTLS == "" && (dp.Hint == "" || dp.Hint == "web-public")):
		hint := peekHTTPSOrSSLVPN(ctx, conn, fqdn, timeout)
		if hint == "" {
			hint = dp.Hint
		}
		return true, hint
	default:
		// Database or custom TCP TLS/StartTLS port: TCP connect succeeded.
		return true, dp.Hint
	}
}

func peekHTTPSOrSSLVPN(ctx context.Context, conn net.Conn, fqdn string, timeout time.Duration) string {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	tlsCfg := &tls.Config{
		ServerName:         fqdn,
		InsecureSkipVerify: true, //nolint:gosec // Non-authenticating discovery peek; certificate validation runs in Wave 1/PKI phase.
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
	}
	tconn := tls.Client(conn, tlsCfg)
	if err := tconn.HandshakeContext(ctx); err != nil {
		return "web-public"
	}
	hostHeader := fqdn
	if hostHeader == "" {
		hostHeader = "localhost"
	}
	req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: qaudit-discover/1.0\r\n\r\n", hostHeader)
	if _, err := io.WriteString(tconn, req); err != nil {
		return "web-public"
	}
	buf := make([]byte, maxHTTPPeekBytes)
	total := 0
	for total < len(buf) {
		n, err := tconn.Read(buf[total:])
		total += n
		if err != nil || bytes.Contains(buf[:total], []byte("\r\n\r\n")) {
			break
		}
	}
	if total == 0 {
		return "web-public"
	}
	respLower := strings.ToLower(string(buf[:total]))
	for _, p := range sslVPNPatterns {
		if strings.Contains(respLower, p.needle) {
			return "vpn-ssl:" + p.product
		}
	}
	return "web-public"
}

func probeIKEv2Port(ctx context.Context, dialer transport.Dialer, addr string, natt bool, timeout time.Duration) bool {
	pc, raddr, err := dialer.DialUDP(ctx, addr)
	if err != nil {
		return false
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(timeout))

	pkt := ikev2.BuildIKESAInitPacket(natt, false)
	if _, err := pc.WriteTo(pkt, raddr); err != nil {
		return false
	}
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || n < 28 {
		return false
	}
	_, err = ikev2.ParseIKEv2Response(buf[:n], natt)
	return err == nil
}

func probeQUICPort(ctx context.Context, dialer transport.Dialer, addr, sni string, timeout time.Duration) bool {
	pc, raddr, err := dialer.DialUDP(ctx, addr)
	if err != nil {
		return false
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(timeout))

	var dcid, scid [8]byte
	var random [32]byte
	keyShare := make([]byte, 1216)
	_, _ = rand.Read(dcid[:])
	_, _ = rand.Read(scid[:])
	_, _ = rand.Read(random[:])
	_, _ = rand.Read(keyShare)

	recBuf := make([]byte, 4096)
	n, err := tlsraw.TemplateX25519MLKEM768.PatchClientHello(recBuf, random, sni, keyShare)
	if err != nil || n <= 5 {
		return false
	}
	dgrams, err := quicdtls.BuildVersionedInitialDatagrams(quicdtls.QUICVersion1, dcid[:], scid[:], recBuf[5:n], 1200, false)
	if err != nil || len(dgrams) == 0 {
		return false
	}
	if _, err := pc.WriteTo(dgrams[0], raddr); err != nil {
		return false
	}
	buf := make([]byte, 2048)
	rn, _, err := pc.ReadFrom(buf)
	if err != nil || rn < 5 {
		return false
	}
	// QUIC long header has the fixed form bit (0x80) set.
	return buf[0]&0x80 != 0
}

func probeDTLSPort(ctx context.Context, dialer transport.Dialer, addr string, timeout time.Duration) bool {
	pc, raddr, err := dialer.DialUDP(ctx, addr)
	if err != nil {
		return false
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(timeout))

	pkt := quicdtls.BuildDTLSClientHello(nil)
	if _, err := pc.WriteTo(pkt, raddr); err != nil {
		return false
	}
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || n < 13 {
		return false
	}
	// DTLS Handshake record (22) with DTLS 1.0/1.2/1.3 major version 0xfe.
	return buf[0] == 22 && buf[1] == 0xfe
}

func appendSVCBPortHints(ctx context.Context, resolver *dnscrypto.Resolver, fqdn string, base []DiscoverPort) []DiscoverPort {
	recs := resolver.LookupHTTPS(ctx, fqdn)
	if len(recs) == 0 {
		return base
	}
	type portKey struct {
		port      uint16
		transport model.TransportKind
	}
	seen := make(map[portKey]bool, len(base))
	for _, dp := range base {
		seen[portKey{port: dp.Port, transport: dp.Transport}] = true
	}
	out := base
	for _, rec := range recs {
		if rec.Port == 0 {
			continue
		}
		if !seen[portKey{port: rec.Port, transport: model.TransportTLS}] {
			seen[portKey{port: rec.Port, transport: model.TransportTLS}] = true
			out = append(out, DiscoverPort{
				Port:      rec.Port,
				Transport: model.TransportTLS,
				Hint:      "dns-svcb",
			})
		}
		for _, alpn := range rec.ALPN {
			if strings.HasPrefix(strings.ToLower(alpn), "h3") {
				if !seen[portKey{port: rec.Port, transport: model.TransportQUIC}] {
					seen[portKey{port: rec.Port, transport: model.TransportQUIC}] = true
					out = append(out, DiscoverPort{
						Port:      rec.Port,
						Transport: model.TransportQUIC,
						Hint:      "dns-svcb",
					})
				}
				break
			}
		}
	}
	return out
}
