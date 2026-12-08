package intel

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/miekg/dns"
	"github.com/openrdap/rdap"
)

// LiveFallback queries Team Cymru DNS TXT and IANA-bootstrapped RDAP when
// no local .mmdb database is present and offline mode is disabled.
type LiveFallback struct {
	dnsServers []string
	timeout    time.Duration
	rdapClient *rdap.Client
}

// NewLiveFallback constructs a LiveFallback enricher.
func NewLiveFallback(dnsServers []string, timeout time.Duration) *LiveFallback {
	if len(dnsServers) == 0 {
		dnsServers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &LiveFallback{
		dnsServers: dnsServers,
		timeout:    timeout,
		rdapClient: &rdap.Client{},
	}
}

// Enrich queries Team Cymru ASN DNS TXT (origin/origin6 + AS<num>) and falls
// back to RDAP if needed. Never uses legacy port-43 WHOIS.
func (lf *LiveFallback) Enrich(ctx context.Context, addr netip.Addr, nc *model.NetworkContext) error {
	if !addr.IsValid() || addr.IsPrivate() || addr.IsLoopback() {
		return nil
	}
	addr = addr.Unmap()

	qname := CymruOriginQueryName(addr)
	txt, err := lf.queryTXT(ctx, qname)
	if err == nil && txt != "" {
		asn, _, cc, _ := ParseCymruOriginTXT(txt)
		if asn != 0 {
			nc.ASN = asn
		}
		if cc != "" {
			nc.CountryCode = cc
		}
		nc.Source = "cymru-dns"
		if asn != 0 {
			asTXT, err := lf.queryTXT(ctx, fmt.Sprintf("AS%d.asn.cymru.com.", asn))
			if err == nil && asTXT != "" {
				if name := ParseCymruASTXT(asTXT); name != "" {
					nc.ASName = name
				}
			}
		}
		return nil
	}

	// Fallback to IANA-bootstrapped RDAP
	req := rdap.NewIPRequest(addr.AsSlice()).WithContext(ctx)
	req.Timeout = lf.timeout
	resp, rerr := lf.rdapClient.Do(req)
	if rerr != nil {
		return rerr
	}
	if ipNet, ok := resp.Object.(*rdap.IPNetwork); ok {
		if nc.ASName == "" {
			nc.ASName = ipNet.Name
		}
		if nc.CountryCode == "" {
			nc.CountryCode = ipNet.Country
		}
		nc.Source = "rdap"
	}
	return nil
}

// CymruOriginQueryName builds the reversed DNS name for Team Cymru origin lookup.
func CymruOriginQueryName(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com.", b[3], b[2], b[1], b[0])
	}
	b := addr.As16()
	var parts []string
	for i := 15; i >= 0; i-- {
		parts = append(parts, fmt.Sprintf("%x", b[i]&0x0f))
		parts = append(parts, fmt.Sprintf("%x", b[i]>>4))
	}
	return strings.Join(parts, ".") + ".origin6.asn.cymru.com."
}

// ParseCymruOriginTXT parses `"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"`.
// Exported for FuzzCymruTXTParser.
func ParseCymruOriginTXT(txt string) (asn uint32, prefix string, country string, registry string) {
	fields := strings.Split(txt, "|")
	if len(fields) < 3 {
		return 0, "", "", ""
	}
	asnField := strings.Fields(strings.TrimSpace(fields[0]))
	if len(asnField) > 0 {
		v, _ := strconv.ParseUint(asnField[0], 10, 32)
		asn = uint32(v)
	}
	prefix = strings.TrimSpace(fields[1])
	country = strings.TrimSpace(fields[2])
	if len(fields) >= 4 {
		registry = strings.TrimSpace(fields[3])
	}
	return asn, prefix, country, registry
}

// ParseCymruASTXT parses `"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"`.
func ParseCymruASTXT(txt string) string {
	fields := strings.Split(txt, "|")
	if len(fields) < 5 {
		return ""
	}
	return strings.TrimSpace(fields[4])
}

func (lf *LiveFallback) queryTXT(ctx context.Context, qname string) (string, error) {
	c := &dns.Client{Net: "udp", Timeout: lf.timeout}
	m := new(dns.Msg)
	m.SetQuestion(qname, dns.TypeTXT)
	m.RecursionDesired = true

	var lastErr error
	for _, srv := range lf.dnsServers {
		qCtx, cancel := context.WithTimeout(ctx, lf.timeout)
		resp, _, err := c.ExchangeContext(qCtx, m, srv)
		cancel()
		if err == nil && resp != nil {
			for _, ans := range resp.Answer {
				if t, ok := ans.(*dns.TXT); ok && len(t.Txt) > 0 {
					return strings.Join(t.Txt, ""), nil
				}
			}
		}
		lastErr = err
	}
	return "", lastErr
}
