// Package engine implements multi-format target expansion and the 2-Wave
// concurrent DAG cryptographic audit scheduler.
package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/dnscrypto"
	"github.com/gofastercloud/qaudit/pkg/transport/starttls"
)

// ExpandTargets parses IPs, CIDRs, FQDNs, host:port, and scheme://host:port URIs.
// For FQDNs, it resolves A/AAAA and HTTPS/SVCB hints and emits one Target per backing IP
// with ParentFQDN and SNI preserved for load-balancer drift detection.
func ExpandTargets(ctx context.Context, inputs []string, defaultPorts []uint16, resolver *dnscrypto.Resolver) ([]model.Target, error) {
	if len(defaultPorts) == 0 {
		defaultPorts = []uint16{443}
	}

	var out []model.Target
	for _, raw := range inputs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}

		// 1. CIDR range
		if strings.Contains(raw, "/") && !strings.Contains(raw, "://") {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", raw, err)
			}
			pfx = pfx.Masked()
			for addr := pfx.Addr(); pfx.Contains(addr); addr = addr.Next() {
				for _, p := range defaultPorts {
					out = append(out, targetForIPPort(addr.String(), p, "", ""))
				}
				if addr.Is4() && pfx.Bits() <= 16 && len(out) > 65536 {
					break
				}
			}
			continue
		}

		// 2. URI with scheme://
		if strings.Contains(raw, "://") {
			u, err := url.Parse(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid URI %q: %w", raw, err)
			}
			host := u.Hostname()
			port := uint16(0)
			if ps := u.Port(); ps != "" {
				pn, err := strconv.Atoi(ps)
				if err != nil || pn < 1 || pn > 65535 {
					return nil, fmt.Errorf("invalid port in %q", raw)
				}
				port = uint16(pn)
			}
			tk, stls, defPort := schemeMapping(u.Scheme)
			if port == 0 {
				port = defPort
			}
			out = append(out, expandHostPort(ctx, host, port, tk, stls, resolver)...)
			continue
		}

		// 3. Single IP (v4 or v6 without port)
		if addr, err := netip.ParseAddr(raw); err == nil {
			for _, p := range defaultPorts {
				out = append(out, targetForIPPort(addr.Unmap().String(), p, "", ""))
			}
			continue
		}

		// 4. host:port
		if host, portStr, err := net.SplitHostPort(raw); err == nil {
			pn, perr := strconv.Atoi(portStr)
			if perr != nil || pn < 1 || pn > 65535 {
				return nil, fmt.Errorf("invalid port in %q", raw)
			}
			port := uint16(pn)
			if addr, aerr := netip.ParseAddr(host); aerr == nil {
				out = append(out, targetForIPPort(addr.Unmap().String(), port, "", ""))
			} else {
				tk, stls := inferTransportByPort(port)
				out = append(out, expandHostPort(ctx, host, port, tk, stls, resolver)...)
			}
			continue
		}

		// 5. Bare FQDN
		for _, p := range defaultPorts {
			tk, stls := inferTransportByPort(p)
			out = append(out, expandHostPort(ctx, raw, p, tk, stls, resolver)...)
		}
	}

	return out, nil
}

func expandHostPort(ctx context.Context, host string, port uint16, tk model.TransportKind, stls string, resolver *dnscrypto.Resolver) []model.Target {
	if addr, err := netip.ParseAddr(host); err == nil {
		t := targetForIPPort(addr.Unmap().String(), port, "", "")
		if tk != "" {
			t.Transport = tk
		}
		if stls != "" {
			t.StartTLS = stls
		}
		return []model.Target{t}
	}

	seen := make(map[string]bool)
	var ips []string
	addIP := func(s string) {
		if a, err := netip.ParseAddr(s); err == nil {
			u := a.Unmap().String()
			if !seen[u] {
				seen[u] = true
				ips = append(ips, u)
			}
		}
	}

	if resolver != nil {
		dnsRes := resolver.LookupAll(ctx, host, port)
		for _, ip := range dnsRes.ARecords {
			addIP(ip)
		}
		for _, ip := range dnsRes.AAAARecords {
			addIP(ip)
		}
		for _, h := range dnsRes.HTTPS {
			for _, ip := range h.IPv4Hints {
				addIP(ip)
			}
			for _, ip := range h.IPv6Hints {
				addIP(ip)
			}
		}
	}
	if len(ips) == 0 {
		if resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host); err == nil {
			for _, r := range resolved {
				addIP(r.IP.String())
			}
		}
	}

	if len(ips) == 0 {
		// Still schedule FQDN target so offline/proxy dials can resolve or report error.
		return []model.Target{{
			FQDN:       host,
			ParentFQDN: host,
			Port:       port,
			Transport:  tk,
			SNI:        host,
			StartTLS:   stls,
		}}
	}

	targets := make([]model.Target, 0, len(ips))
	for _, ip := range ips {
		targets = append(targets, model.Target{
			IP:         ip,
			FQDN:       host,
			ParentFQDN: host,
			Port:       port,
			Transport:  tk,
			SNI:        host,
			StartTLS:   stls,
		})
	}
	return targets
}

func targetForIPPort(ip string, port uint16, fqdn, sni string) model.Target {
	tk, stls := inferTransportByPort(port)
	return model.Target{
		IP:        ip,
		FQDN:      fqdn,
		Port:      port,
		Transport: tk,
		SNI:       sni,
		StartTLS:  stls,
	}
}

func inferTransportByPort(port uint16) (model.TransportKind, string) {
	if stls := starttls.InferProtocol(port); stls != "" {
		return model.TransportTLS, stls
	}
	switch port {
	case 22:
		return model.TransportSSH, ""
	case 500, 4500:
		return model.TransportIKEv2, ""
	default:
		return model.TransportTLS, ""
	}
}

func schemeMapping(scheme string) (model.TransportKind, string, uint16) {
	switch strings.ToLower(scheme) {
	case "https", "tls":
		return model.TransportTLS, "", 443
	case "quic", "h3", "doq":
		if strings.ToLower(scheme) == "doq" {
			return model.TransportQUIC, "", 853
		}
		return model.TransportQUIC, "", 443
	case "dtls":
		return model.TransportDTLS, "", 443
	case "ssh":
		return model.TransportSSH, "", 22
	case "ikev2", "ipsec":
		return model.TransportIKEv2, "", 500
	case "smtps":
		return model.TransportTLS, "", 465
	case "submission":
		return model.TransportTLS, "smtp", 587
	case "smtp", "imap", "pop3", "ftp", "ldap", "xmpp", "postgres", "mysql", "rdp":
		return model.TransportTLS, strings.ToLower(scheme), starttls.DefaultPort(scheme)
	default:
		return model.TransportTLS, "", 443
	}
}
