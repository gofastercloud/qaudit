// Package lab provides a pure-Go multi-protocol test harness that boots live
// wire listeners for TLS 1.3 PQC, IEEE 2030.5 mTLS, legacy TLS 1.0, QUIC v1/v2,
// DTLS 1.2, SSH, IKEv2/IKEv1, WireGuard stealth, and STARTTLS endpoints.
package lab

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// EndpointSpec describes a named endpoint in the lab catalogue.
type EndpointSpec struct {
	Name         string
	Group        string
	Protocol     string
	Scheme       string
	StandardPort uint16
	IsUDP        bool
	Scannable    bool
	Notes        string
}

// EndpointInfo describes a running lab endpoint instance.
type EndpointInfo struct {
	Name         string `json:"name"`
	Group        string `json:"group"`
	Protocol     string `json:"protocol"`
	Address      string `json:"address"`
	Port         uint16 `json:"port"`
	URI          string `json:"uri"`
	StandardPort uint16 `json:"standard_port"`
	Scannable    bool   `json:"scannable"`
	Notes        string `json:"notes"`
}

// Config configures how lab endpoints are bound and filtered.
type Config struct {
	BindIP        string
	PortBase      int
	StandardPorts bool
	Only          []string
}

var catalog = []EndpointSpec{
	{
		Name:         "ipsec-ikev2-pqc",
		Group:        "ipsec",
		Protocol:     "ikev2",
		Scheme:       "ikev2",
		StandardPort: 500,
		IsUDP:        true,
		Scannable:    true,
		Notes:        "IKEv2 RFC 9370 ADDKE1 ML-KEM-1024 + ECP-384 + RFC 7383 fragmentation",
	},
	{
		Name:         "ipsec-ikev2-classical",
		Group:        "ipsec",
		Protocol:     "ikev2",
		Scheme:       "ikev2",
		StandardPort: 4500,
		IsUDP:        true,
		Scannable:    true,
		Notes:        "Classical IKEv2 (MODP-1024/3DES/SHA1) + IKEv1 Aggressive Mode + NAT-T 4500",
	},
	{
		Name:         "vpn-dtls",
		Group:        "ipsec",
		Protocol:     "dtls",
		Scheme:       "dtls",
		StandardPort: 443,
		IsUDP:        true,
		Scannable:    true,
		Notes:        "DTLS 1.2 responder enforcing HelloVerifyRequest cookie exchange",
	},
	{
		Name:         "wireguard-stealth",
		Group:        "wireguard",
		Protocol:     "udp",
		Scheme:       "udp",
		StandardPort: 51820,
		IsUDP:        true,
		Scannable:    false,
		Notes:        "Unauthenticated UDP packets are silently dropped by design",
	},
	{
		Name:         "ieee20305-der-mtls",
		Group:        "ieee20305",
		Protocol:     "tls",
		Scheme:       "https",
		StandardPort: 443,
		IsUDP:        false,
		Scannable:    true,
		Notes:        "IEEE 2030.5 mTLS ECDSA P-256 with RFC 4108 hardwareModuleName SAN",
	},
	{
		Name:         "gateway-pqc-tls13",
		Group:        "gateway",
		Protocol:     "tls",
		Scheme:       "https",
		StandardPort: 443,
		IsUDP:        false,
		Scannable:    true,
		Notes:        "Modern TLS 1.3 gateway preferring X25519MLKEM768 with 30-day P-384 cert",
	},
	{
		Name:         "ssh-bastion-pqc",
		Group:        "ssh",
		Protocol:     "ssh",
		Scheme:       "ssh",
		StandardPort: 22,
		IsUDP:        false,
		Scannable:    true,
		Notes:        "OpenSSH 9.9p1 with mlkem768x25519-sha256, sntrup761, and strict KEX",
	},
	{
		Name:         "ssh-bastion-classical",
		Group:        "ssh",
		Protocol:     "ssh",
		Scheme:       "ssh",
		StandardPort: 22,
		IsUDP:        false,
		Scannable:    true,
		Notes:        "OpenSSH 8.9p1 classical-only KEX, deprecated SHA-1, Terrapin vulnerable",
	},
	{
		Name:         "edge-quic-pqc",
		Group:        "quic",
		Protocol:     "quic",
		Scheme:       "quic",
		StandardPort: 443,
		IsUDP:        true,
		Scannable:    true,
		Notes:        "Pure-Go QUIC v1/v2 Initial responder with X25519MLKEM768 key share",
	},
	{
		Name:         "mail-starttls-smtp",
		Group:        "starttls",
		Protocol:     "smtp",
		Scheme:       "smtp",
		StandardPort: 587,
		IsUDP:        false,
		Scannable:    true,
		Notes:        "ESMTP STARTTLS upgrading to TLS 1.3 X25519MLKEM768",
	},
	{
		Name:         "dir-starttls-ldap",
		Group:        "starttls",
		Protocol:     "ldap",
		Scheme:       "ldap",
		StandardPort: 389,
		IsUDP:        false,
		Scannable:    true,
		Notes:        "RFC 4511 LDAP StartTLS upgrading to TLS 1.2 classical ECDHE-ECDSA",
	},
	{
		Name:         "legacy-tls10-expiring",
		Group:        "legacy",
		Protocol:     "tls",
		Scheme:       "https",
		StandardPort: 443,
		IsUDP:        false,
		Scannable:    true,
		Notes:        "Legacy TLS 1.0 static RSA CBC responder with 5-day expiring cert",
	},
}

// Catalog returns a copy of the 12 canonical endpoint specifications.
func Catalog() []EndpointSpec {
	out := make([]EndpointSpec, len(catalog))
	copy(out, catalog)
	return out
}

// Lab manages the lifecycle of all started test endpoints.
type Lab struct {
	mu             sync.Mutex
	closed         bool
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	closers        []io.Closer
	endpoints      []EndpointInfo
	droppedPackets atomic.Uint64
}

// Start boots the requested lab endpoints and returns a running Lab handle.
func Start(ctx context.Context, cfg Config) (*Lab, error) {
	bindIP := strings.TrimSpace(cfg.BindIP)
	if bindIP == "" {
		bindIP = "127.0.0.1"
	}
	if net.ParseIP(bindIP) == nil {
		return nil, fmt.Errorf("lab: invalid bind IP %q", bindIP)
	}

	selected, err := selectSpecs(cfg.Only)
	if err != nil {
		return nil, err
	}

	certs, err := generateLabCerts()
	if err != nil {
		return nil, fmt.Errorf("lab: generate certs: %w", err)
	}

	labCtx, cancel := context.WithCancel(ctx)
	l := &Lab{
		cancel:    cancel,
		endpoints: make([]EndpointInfo, 0, len(selected)),
	}

	cleanupOnErr := func(startErr error) (*Lab, error) {
		_ = l.Close()
		return nil, startErr
	}

	for i, spec := range selected {
		port := 0
		if cfg.StandardPorts {
			port = int(spec.StandardPort)
		} else if cfg.PortBase > 0 {
			port = cfg.PortBase + i
		}
		bindAddr := net.JoinHostPort(bindIP, fmt.Sprintf("%d", port))

		info, err := l.startEndpoint(labCtx, spec, bindAddr, bindIP, certs)
		if err != nil {
			return cleanupOnErr(fmt.Errorf("lab: start %s on %s: %w", spec.Name, bindAddr, err))
		}
		l.endpoints = append(l.endpoints, info)
	}

	return l, nil
}

func selectSpecs(only []string) ([]EndpointSpec, error) {
	if len(only) == 0 {
		return Catalog(), nil
	}
	want := make(map[string]bool, len(only))
	for _, raw := range only {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		known := false
		for _, spec := range catalog {
			if spec.Name == name {
				known = true
				break
			}
		}
		if !known {
			return nil, fmt.Errorf("lab: unknown endpoint %q", name)
		}
		want[name] = true
	}
	if len(want) == 0 {
		return Catalog(), nil
	}
	var out []EndpointSpec
	for _, spec := range catalog {
		if want[spec.Name] {
			out = append(out, spec)
		}
	}
	return out, nil
}

func (l *Lab) startEndpoint(ctx context.Context, spec EndpointSpec, bindAddr, bindIP string, certs *labCerts) (EndpointInfo, error) {
	var actualPort uint16

	switch spec.Name {
	case "ipsec-ikev2-pqc":
		p, err := l.startIKEv2PQC(ctx, bindAddr)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "ipsec-ikev2-classical":
		p, err := l.startIKEv2Classical(ctx, bindAddr)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "vpn-dtls":
		p, err := l.startDTLS(ctx, bindAddr)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "wireguard-stealth":
		p, err := l.startWireGuardStealth(ctx, bindAddr)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "edge-quic-pqc":
		p, err := l.startQUICPQC(ctx, bindAddr)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "ieee20305-der-mtls":
		p, err := l.startIEEE20305MTLS(ctx, bindAddr, certs)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "gateway-pqc-tls13":
		p, err := l.startGatewayPQCTLS13(ctx, bindAddr, certs)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "legacy-tls10-expiring":
		p, err := l.startLegacyTLS10Expiring(ctx, bindAddr, certs)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "ssh-bastion-pqc":
		p, err := l.startSSHBastionPQC(ctx, bindAddr)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "ssh-bastion-classical":
		p, err := l.startSSHBastionClassical(ctx, bindAddr)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "mail-starttls-smtp":
		p, err := l.startSMTPStartTLS(ctx, bindAddr, certs)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	case "dir-starttls-ldap":
		p, err := l.startLDAPStartTLS(ctx, bindAddr, certs)
		if err != nil {
			return EndpointInfo{}, err
		}
		actualPort = p
	default:
		return EndpointInfo{}, fmt.Errorf("unhandled endpoint %q", spec.Name)
	}

	hostPort := net.JoinHostPort(bindIP, fmt.Sprintf("%d", actualPort))
	return EndpointInfo{
		Name:         spec.Name,
		Group:        spec.Group,
		Protocol:     spec.Protocol,
		Address:      hostPort,
		Port:         actualPort,
		URI:          fmt.Sprintf("%s://%s", spec.Scheme, hostPort),
		StandardPort: spec.StandardPort,
		Scannable:    spec.Scannable,
		Notes:        spec.Notes,
	}, nil
}

// Endpoints returns a copy of all running endpoint records.
func (l *Lab) Endpoints() []EndpointInfo {
	out := make([]EndpointInfo, len(l.endpoints))
	copy(out, l.endpoints)
	return out
}

// Endpoint returns the running EndpointInfo for name if present.
func (l *Lab) Endpoint(name string) (EndpointInfo, bool) {
	for _, ep := range l.endpoints {
		if ep.Name == name {
			return ep, true
		}
	}
	return EndpointInfo{}, false
}

// TargetURIs returns the scannable qaudit target URIs (excluding wireguard-stealth).
func (l *Lab) TargetURIs() []string {
	out := make([]string, 0, len(l.endpoints))
	for _, ep := range l.endpoints {
		if ep.Scannable {
			out = append(out, ep.URI)
		}
	}
	return out
}

// WriteTargets writes scannable target URIs to path for `qaudit scan -f <path>`.
func (l *Lab) WriteTargets(path string) error {
	var b strings.Builder
	b.WriteString("# qaudit-lab targets\n")
	for _, ep := range l.endpoints {
		if !ep.Scannable {
			fmt.Fprintf(&b, "# %s (%s): silent-drop stealth behaviour, excluded from active scans\n", ep.Name, ep.URI)
			continue
		}
		fmt.Fprintf(&b, "%s\n", ep.URI)
	}
	return os.WriteFile(path, []byte(b.String()), 0o600)
}

// DroppedPackets returns the total unauthenticated UDP datagrams silently dropped by wireguard-stealth.
func (l *Lab) DroppedPackets() uint64 {
	return l.droppedPackets.Load()
}

// Close shuts down all listeners and waits for all endpoint goroutines to exit.
func (l *Lab) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		l.wg.Wait()
		return nil
	}
	l.closed = true
	closers := slices.Clone(l.closers)
	l.mu.Unlock()

	if l.cancel != nil {
		l.cancel()
	}
	var firstErr error
	for _, c := range closers {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	l.wg.Wait()
	return firstErr
}

func (l *Lab) addCloser(c io.Closer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closers = append(l.closers, c)
}

func (l *Lab) serveTCP(ctx context.Context, bindAddr string, handle func(net.Conn)) (uint16, error) {
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return 0, err
	}
	l.addCloser(ln)

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return 0, err
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		return 0, err
	}

	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			l.wg.Add(1)
			go func(c net.Conn) {
				defer l.wg.Done()
				defer c.Close()
				select {
				case <-ctx.Done():
					return
				default:
				}
				handle(c)
			}(conn)
		}
	}()

	return uint16(port), nil
}

func (l *Lab) listenUDP(ctx context.Context, bindAddr string, handle func(net.PacketConn, net.Addr, []byte)) (uint16, error) {
	pc, err := net.ListenPacket("udp", bindAddr)
	if err != nil {
		return 0, err
	}
	l.addCloser(pc)

	_, portStr, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		return 0, err
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		return 0, err
	}

	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		buf := make([]byte, 8192)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			handle(pc, addr, pkt)
		}
	}()

	return uint16(port), nil
}
