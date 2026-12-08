package pki

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	// MaxAIAChainDepth bounds recursive caIssuers HTTP chasing per FR-DELTA-07.
	MaxAIAChainDepth = 3
	// MaxAIAResponseBytes mitigates TRA-2026-28 unbounded AIA size DoS (64 KiB cap).
	MaxAIAResponseBytes = 64 * 1024
)

var (
	// ErrAIABlockedBySSRF indicates an id-ad-caIssuers URI resolved to a disallowed IP range.
	ErrAIABlockedBySSRF = errors.New("pki: AIA caIssuers URI blocked by post-DNS SSRF policy")
	prefixCGNATAIA      = netip.MustParsePrefix("100.64.0.0/10")
)

// AIAChaseOptions configures guarded HTTP AIA caIssuers fetching.
type AIAChaseOptions struct {
	AllowPrivateForTest bool
	Timeout             time.Duration
	Resolver            *net.Resolver
}

// FetchAIAChain chases id-ad-caIssuers HTTP URLs up to MaxAIAChainDepth (3) with strict
// http:// scheme restriction, 64 KiB read limit, DER validation, 2s timeout, and post-DNS
// SSRF IP filtering against private/loopback/metadata addresses (TRA-2026-28 / CVE-2026-21945).
func FetchAIAChain(ctx context.Context, leaf *x509.Certificate, opts AIAChaseOptions) ([]*x509.Certificate, []string) {
	if leaf == nil {
		return nil, nil
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	client := guardedAIAClient(timeout, opts.AllowPrivateForTest, opts.Resolver)

	var chain []*x509.Certificate
	var warnings []string
	cur := leaf
	seen := make(map[string]bool)

	for depth := 0; depth < MaxAIAChainDepth && cur != nil; depth++ {
		if isSelfSignedCert(cur) || len(cur.IssuingCertificateURL) == 0 {
			break
		}
		var fetched *x509.Certificate
		for _, rawURL := range cur.IssuingCertificateURL {
			u, err := url.Parse(strings.TrimSpace(rawURL))
			if err != nil || !strings.EqualFold(u.Scheme, "http") || u.Hostname() == "" {
				warnings = append(warnings, fmt.Sprintf("aia skipped non-http URI %q", rawURL))
				continue
			}
			if seen[u.String()] {
				continue
			}
			seen[u.String()] = true

			reqCtx, cancel := context.WithTimeout(ctx, timeout)
			req, rerr := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
			if rerr != nil {
				cancel()
				continue
			}
			resp, derr := client.Do(req)
			if derr != nil {
				cancel()
				warnings = append(warnings, fmt.Sprintf("aia fetch blocked/failed (%s): %v", u.String(), derr))
				continue
			}
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, MaxAIAResponseBytes+1))
			_ = resp.Body.Close()
			cancel()
			if rerr != nil || len(body) > MaxAIAResponseBytes || len(body) < 16 {
				warnings = append(warnings, fmt.Sprintf("aia payload rejected for %s (size=%d)", u.String(), len(body)))
				continue
			}
			// DER magic check (ASN.1 SEQUENCE 0x30)
			if body[0] != 0x30 {
				warnings = append(warnings, fmt.Sprintf("aia non-DER payload from %s", u.String()))
				continue
			}
			cert, perr := x509.ParseCertificate(body)
			if perr != nil {
				warnings = append(warnings, fmt.Sprintf("aia corrupt X.509 from %s: %v", u.String(), perr))
				continue
			}
			fetched = cert
			break
		}
		if fetched == nil {
			break
		}
		chain = append(chain, fetched)
		cur = fetched
	}
	return chain, warnings
}

func isSelfSignedCert(c *x509.Certificate) bool {
	if c == nil || string(c.RawIssuer) != string(c.RawSubject) {
		return false
	}
	return c.CheckSignatureFrom(c) == nil
}

func guardedAIAClient(timeout time.Duration, allowPrivate bool, resolver *net.Resolver) *http.Client {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	d := &net.Dialer{Timeout: timeout}
	d.SetMultipathTCP(false)

	pinAndCheck := func(ctx context.Context, host string) (netip.Addr, error) {
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if ip, err := netip.ParseAddr(host); err == nil {
			if !isAIAPermittedIP(ip, allowPrivate) {
				return netip.Addr{}, fmt.Errorf("%w: %s", ErrAIABlockedBySSRF, ip.Unmap())
			}
			return ip.Unmap(), nil
		}
		ips, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return netip.Addr{}, fmt.Errorf("%w: dns failed for %s", ErrAIABlockedBySSRF, host)
		}
		var chosen netip.Addr
		for _, ip := range ips {
			ip = ip.Unmap()
			if !isAIAPermittedIP(ip, allowPrivate) {
				return netip.Addr{}, fmt.Errorf("%w: %s resolved to blocked IP %s", ErrAIABlockedBySSRF, host, ip)
			}
			if !chosen.IsValid() {
				chosen = ip
			}
		}
		return chosen, nil
	}

	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: timeout,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				pinned, err := pinAndCheck(ctx, host)
				if err != nil {
					return nil, err
				}
				return d.DialContext(ctx, network, net.JoinHostPort(pinned.String(), port))
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 || !strings.EqualFold(req.URL.Scheme, "http") {
				return errors.New("aia redirect disallowed")
			}
			_, err := pinAndCheck(req.Context(), req.URL.Hostname())
			return err
		},
	}
}

func isAIAPermittedIP(addr netip.Addr, allowPrivate bool) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	// Cloud metadata IP is ALWAYS denied in AIA fetches.
	if addr == netip.MustParseAddr("169.254.169.254") || strings.HasPrefix(addr.String(), "fd00:ec2:") {
		return false
	}
	if !allowPrivate {
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
			return false
		}
		if addr.Is4() && prefixCGNATAIA.Contains(addr) {
			return false
		}
	}
	return true
}
