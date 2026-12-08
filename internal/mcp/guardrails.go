package mcp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ErrSSRFBlocked indicates a target IP or hostname resolved to a disallowed network range.
var ErrSSRFBlocked = errors.New("target blocked by SSRF scope policy")

// ScopePolicy enforces OWASP MCP SSRF & target-allowlisting guardrails post-DNS resolution.
type ScopePolicy struct {
	// AllowPrivate permits loopback, RFC 1918, CGNAT, ULA, and link-local (except metadata unless matched by AllowCIDRs).
	// Should stay false in remote multi-tenant --mcp-http mode unless explicitly configured.
	AllowPrivate bool
	// AllowMetadata permits 169.254.169.254 / fd00:ec2::254 only if explicitly true (never default).
	AllowMetadata bool
	// AllowCIDRs explicitly permits specific CIDRs even when AllowPrivate is false.
	AllowCIDRs []netip.Prefix
	// AllowDomains permits exact or wildcard (*.example.com) domains. When non-empty, non-matching hostnames are denied.
	AllowDomains []string
	// Resolver overrides net.DefaultResolver for deterministic DNS tests.
	Resolver *net.Resolver
}

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixLinkLocal4 = netip.MustParsePrefix("169.254.0.0/16")
	prefixMetadataV6 = netip.MustParsePrefix("fd00:ec2::/32")
)

// IsBlockedIP checks whether addr violates the policy's SSRF rules.
func (p *ScopePolicy) IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()

	// Check explicit CIDR allowlist first (except explicit cloud metadata block unless AllowMetadata).
	for _, pfx := range p.AllowCIDRs {
		if pfx.Contains(addr) {
			if isCloudMetadataAddr(addr) && !p.AllowMetadata {
				return true
			}
			return false
		}
	}

	if addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	if isCloudMetadataAddr(addr) && !p.AllowMetadata {
		return true
	}
	if !p.AllowPrivate {
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
			return true
		}
		if addr.Is4() && prefixCGNAT.Contains(addr) {
			return true
		}
	}
	return false
}

func isCloudMetadataAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.Is4() {
		return prefixLinkLocal4.Contains(addr) && addr == netip.MustParseAddr("169.254.169.254")
	}
	return prefixMetadataV6.Contains(addr)
}

// IsAllowedDomain validates hostname against AllowDomains if AllowDomains is configured.
func (p *ScopePolicy) IsAllowedDomain(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if len(p.AllowDomains) == 0 {
		return true
	}
	for _, pat := range p.AllowDomains {
		pat = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pat)), ".")
		if pat == host {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// ResolveAndPin parses an IP literal or resolves host via DNS once, checks EVERY returned IP against
// ScopePolicy, and returns the first permitted pinned netip.Addr so scanners never re-resolve hostnames.
func (p *ScopePolicy) ResolveAndPin(ctx context.Context, host string) (netip.Addr, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return netip.Addr{}, fmt.Errorf("%w: empty host", ErrSSRFBlocked)
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")

	if ip, err := netip.ParseAddr(host); err == nil {
		if p.IsBlockedIP(ip) {
			return netip.Addr{}, fmt.Errorf("%w: IP %s denied", ErrSSRFBlocked, ip.Unmap())
		}
		return ip.Unmap(), nil
	}

	if !p.IsAllowedDomain(host) {
		return netip.Addr{}, fmt.Errorf("%w: domain %q not in allowlist", ErrSSRFBlocked, host)
	}

	res := p.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	ips, err := res.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("dns lookup failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: host %q resolved to zero addresses", ErrSSRFBlocked, host)
	}

	// Reject if ANY returned IP is blocked (prevents dual-A-record SSRF / DNS rebinding tricks).
	var chosen netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if p.IsBlockedIP(ip) {
			return netip.Addr{}, fmt.Errorf("%w: host %q resolved to disallowed IP %s", ErrSSRFBlocked, host, ip)
		}
		if !chosen.IsValid() {
			chosen = ip
		}
	}
	return chosen, nil
}

// GuardedDialContext resolves via ScopePolicy and connects directly to the pinned IP (preventing TOCTOU DNS rebinding).
func (p *ScopePolicy) GuardedDialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	d := &net.Dialer{Timeout: timeout}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid address %q: %v", ErrSSRFBlocked, addr, err)
		}
		pinned, err := p.ResolveAndPin(ctx, host)
		if err != nil {
			return nil, err
		}
		return d.DialContext(ctx, network, net.JoinHostPort(pinned.String(), port))
	}
}

// GuardedHTTPClient returns an http.Client whose outbound dials are pinned and filtered by ScopePolicy.
func (p *ScopePolicy) GuardedHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	tr := &http.Transport{
		DialContext:           p.GuardedDialContext(timeout),
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("stopped after 3 redirects")
			}
			_, err := p.ResolveAndPin(req.Context(), req.URL.Hostname())
			return err
		},
	}
}

// SanitizeUntrustedWireString enforces OWASP MCP06 defenses on untrusted network banners, X.509 subjects,
// SANs, and server names: strips ASCII control characters (\x00-\x1f, \x7f), Unicode bidi overrides,
// zero-width formatting characters, truncates cleanly to maxBytes (default 256), and wraps non-empty text
// in <untrusted_wire_data>...</untrusted_wire_data> tags.
func SanitizeUntrustedWireString(raw string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = 256
	}
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))

	written := 0
	for _, r := range raw {
		if r == utf8.RuneError {
			continue
		}
		if isUnsafeWireRune(r) {
			continue
		}
		// Avoid angle-bracket tag breakout inside the wrapper.
		if r == '<' || r == '>' {
			r = '_'
		}
		rLen := utf8.RuneLen(r)
		if rLen < 0 {
			continue
		}
		if written+rLen > maxBytes {
			break
		}
		b.WriteRune(r)
		written += rLen
	}
	clean := strings.TrimSpace(b.String())
	if clean == "" {
		return ""
	}
	return "<untrusted_wire_data>" + clean + "</untrusted_wire_data>"
}

func isUnsafeWireRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	// Bidi overrides & isolates + zero-width / BOM chars.
	switch r {
	case '\u200b', '\u200c', '\u200d', '\u200e', '\u200f',
		'\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
		'\u2066', '\u2067', '\u2068', '\u2069', '\ufeff':
		return true
	}
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cc, r)
}
