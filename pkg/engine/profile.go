package engine

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// EntityProfile describes an organisation's external perimeter hosts grouped by
// protocol role for deterministic expansion into scan targets.
type EntityProfile struct {
	Domain        string         `json:"domain,omitempty"`
	WebHosts      []string       `json:"web_hosts,omitempty"`
	SSHHosts      []string       `json:"ssh_hosts,omitempty"`
	MXHosts       []string       `json:"mx_hosts,omitempty"`
	IKEv2Hosts    []string       `json:"ikev2_hosts,omitempty"`
	IncludePort25 bool           `json:"include_port_25,omitempty"`
	ExtraTargets  []model.Target `json:"extra_targets,omitempty"`
}

type profileTargetKey struct {
	host      string
	port      uint16
	transport model.TransportKind
	startTLS  string
}

// TargetsFromEntityProfile expands an EntityProfile into deduplicated,
// ordered model.Target values ready for Scanner.ScanAll or Scanner.RunScan.
func TargetsFromEntityProfile(profile EntityProfile) []model.Target {
	domain := strings.TrimSpace(profile.Domain)
	var rawTargets []model.Target

	for _, raw := range profile.WebHosts {
		host, isIP, port, hasPort := parseProfileHostPort(raw)
		if host == "" {
			continue
		}
		if !hasPort {
			port = 443
		}
		rawTargets = append(rawTargets, buildProfileTarget(host, isIP, port, model.TransportTLS, "", domain, ""))
	}

	for _, raw := range profile.SSHHosts {
		host, isIP, port, hasPort := parseProfileHostPort(raw)
		if host == "" {
			continue
		}
		if !hasPort {
			port = 22
		}
		rawTargets = append(rawTargets, buildProfileTarget(host, isIP, port, model.TransportSSH, "", domain, "ssh"))
	}

	for _, raw := range profile.MXHosts {
		host, isIP, port, hasPort := parseProfileHostPort(raw)
		if host == "" {
			continue
		}
		if hasPort {
			startTLS := ""
			role := "smtps"
			if port == 25 || port == 587 {
				startTLS = "smtp"
				role = "smtp"
			}
			rawTargets = append(rawTargets, buildProfileTarget(host, isIP, port, model.TransportTLS, startTLS, domain, role))
			continue
		}
		rawTargets = append(rawTargets,
			buildProfileTarget(host, isIP, 587, model.TransportTLS, "smtp", domain, "smtp"),
			buildProfileTarget(host, isIP, 465, model.TransportTLS, "", domain, "smtps"),
		)
		if profile.IncludePort25 {
			rawTargets = append(rawTargets, buildProfileTarget(host, isIP, 25, model.TransportTLS, "smtp", domain, "smtp"))
		}
	}

	for _, raw := range profile.IKEv2Hosts {
		host, isIP, port, hasPort := parseProfileHostPort(raw)
		if host == "" {
			continue
		}
		if hasPort {
			rawTargets = append(rawTargets, buildProfileTarget(host, isIP, port, model.TransportIKEv2, "", domain, "ikev2"))
			continue
		}
		rawTargets = append(rawTargets,
			buildProfileTarget(host, isIP, 500, model.TransportIKEv2, "", domain, "ikev2"),
			buildProfileTarget(host, isIP, 4500, model.TransportIKEv2, "", domain, "ikev2"),
		)
	}

	rawTargets = append(rawTargets, profile.ExtraTargets...)

	if len(rawTargets) == 0 {
		return nil
	}

	seen := make(map[profileTargetKey]bool, len(rawTargets))
	out := make([]model.Target, 0, len(rawTargets))
	for _, t := range rawTargets {
		host := strings.ToLower(strings.TrimSpace(t.FQDN))
		if host == "" {
			host = strings.TrimSpace(t.IP)
		}
		key := profileTargetKey{
			host:      host,
			port:      t.Port,
			transport: t.Transport,
			startTLS:  t.StartTLS,
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, t)
	}
	return out
}

func parseProfileHostPort(raw string) (host string, isIP bool, port uint16, hasPort bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, 0, false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String(), true, 0, false
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		pn, perr := strconv.Atoi(pStr)
		if perr == nil && pn >= 1 && pn <= 65535 {
			h = strings.TrimSpace(h)
			if addr, aerr := netip.ParseAddr(h); aerr == nil {
				return addr.Unmap().String(), true, uint16(pn), true
			}
			if ip := net.ParseIP(h); ip != nil {
				return ip.String(), true, uint16(pn), true
			}
			return h, false, uint16(pn), true
		}
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), true, 0, false
	}
	return s, false, 0, false
}

func buildProfileTarget(host string, isIP bool, port uint16, tr model.TransportKind, startTLS, domain, role string) model.Target {
	t := model.Target{
		Port:      port,
		Transport: tr,
		StartTLS:  startTLS,
	}
	if isIP {
		t.IP = host
	} else {
		t.FQDN = host
		if tr == model.TransportTLS {
			t.SNI = host
		}
	}
	if domain != "" {
		t.ParentFQDN = domain
	}
	if role != "" {
		t.Tags = map[string]string{"service_role": role}
	}
	return t
}
