// Package dnscrypto implements a pooled UDP DNS resolver (ZDNS pattern)
// querying A/AAAA, CAA (including accounturi), TLSA/DANE, MTA-STS, and HTTPS/SVCB (ECH),
// with cyclic CNAME loop protection.
package dnscrypto

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/miekg/dns"
)

const maxCNAMEDepth = 10

// Resolver is a pooled UDP DNS resolver for cryptographic DNS records.
type Resolver struct {
	servers []string
	timeout time.Duration
	client  *dns.Client
}

// NewResolver constructs a Resolver targeting servers (e.g. "1.1.1.1:53").
// If servers is empty, /etc/resolv.conf is consulted with 1.1.1.1:53 fallback.
func NewResolver(servers []string, timeout time.Duration) *Resolver {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if len(servers) == 0 {
		if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(cfg.Servers) > 0 {
			for _, s := range cfg.Servers {
				servers = append(servers, net.JoinHostPort(s, cfg.Port))
			}
		}
	}
	if len(servers) == 0 {
		servers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return &Resolver{
		servers: servers,
		timeout: timeout,
		client: &dns.Client{
			Net:     "udp",
			Timeout: timeout,
			UDPSize: 4096,
		},
	}
}

// LookupAll concurrently queries A, AAAA, CAA, TLSA, MTA-STS, and HTTPS records for fqdn
// and follows CNAMEs up to maxCNAMEDepth with cycle detection.
func (r *Resolver) LookupAll(ctx context.Context, fqdn string, port uint16) *model.DNSCryptoResult {
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	res := &model.DNSCryptoResult{FQDN: fqdn}
	if fqdn == "" {
		return res
	}
	if port == 0 {
		port = 443
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	// 1. A + AAAA with cyclic CNAME detection
	wg.Add(1)
	go func() {
		defer wg.Done()
		aRecs, chain, loop, err := r.resolveAddrWithCNAME(ctx, fqdn, dns.TypeA)
		mu.Lock()
		res.ARecords = aRecs
		if len(chain) > len(res.CNAMEChain) {
			res.CNAMEChain = chain
		}
		if loop {
			res.CyclicCNAMELoop = true
		}
		if err != nil {
			res.Errors = append(res.Errors, "A: "+err.Error())
		}
		mu.Unlock()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		aaaaRecs, chain, loop, err := r.resolveAddrWithCNAME(ctx, fqdn, dns.TypeAAAA)
		mu.Lock()
		res.AAAARecords = aaaaRecs
		if len(chain) > len(res.CNAMEChain) {
			res.CNAMEChain = chain
		}
		if loop {
			res.CyclicCNAMELoop = true
		}
		if err != nil {
			res.Errors = append(res.Errors, "AAAA: "+err.Error())
		}
		mu.Unlock()
	}()

	// 2. CAA (walk up labels if empty on subdomain)
	wg.Add(1)
	go func() {
		defer wg.Done()
		caaRecs, hasAcct := r.lookupCAA(ctx, fqdn)
		mu.Lock()
		res.CAA = caaRecs
		res.CAAHasAccountURI = hasAcct
		mu.Unlock()
	}()

	// 3. TLSA (_<port>._tcp.<fqdn>)
	wg.Add(1)
	go func() {
		defer wg.Done()
		qname := fmt.Sprintf("_%d._tcp.%s.", port, fqdn)
		msg, err := r.exchange(ctx, qname, dns.TypeTLSA)
		if err != nil || msg == nil {
			return
		}
		var out []model.TLSARecord
		for _, rr := range msg.Answer {
			if t, ok := rr.(*dns.TLSA); ok {
				out = append(out, model.TLSARecord{
					Usage:        t.Usage,
					Selector:     t.Selector,
					MatchingType: t.MatchingType,
					CertDataHex:  t.Certificate,
				})
			}
		}
		mu.Lock()
		res.TLSA = out
		mu.Unlock()
	}()

	// 4. MTA-STS (_mta-sts.<fqdn>)
	wg.Add(1)
	go func() {
		defer wg.Done()
		qname := fmt.Sprintf("_mta-sts.%s.", fqdn)
		msg, err := r.exchange(ctx, qname, dns.TypeTXT)
		if err != nil || msg == nil {
			return
		}
		for _, rr := range msg.Answer {
			if txt, ok := rr.(*dns.TXT); ok {
				joined := strings.Join(txt.Txt, "")
				if strings.HasPrefix(joined, "v=STSv1") {
					mu.Lock()
					res.MTASTS = joined
					mu.Unlock()
					return
				}
			}
		}
	}()

	// 5. HTTPS/SVCB (ECH, ALPN, IP hints)
	wg.Add(1)
	go func() {
		defer wg.Done()
		msg, err := r.exchange(ctx, dns.Fqdn(fqdn), dns.TypeHTTPS)
		if err != nil || msg == nil {
			return
		}
		var out []model.HTTPSRecord
		for _, rr := range msg.Answer {
			if h, ok := rr.(*dns.HTTPS); ok {
				out = append(out, parseHTTPSRecord(h.SVCB))
			} else if s, ok := rr.(*dns.SVCB); ok {
				out = append(out, parseHTTPSRecord(*s))
			}
		}
		mu.Lock()
		res.HTTPS = out
		mu.Unlock()
	}()

	// 6. TLS-RPT (_smtp._tls.<fqdn>, RFC 8460)
	wg.Add(1)
	go func() {
		defer wg.Done()
		qname := fmt.Sprintf("_smtp._tls.%s.", fqdn)
		msg, err := r.exchange(ctx, qname, dns.TypeTXT)
		if err != nil || msg == nil {
			return
		}
		for _, rr := range msg.Answer {
			if txt, ok := rr.(*dns.TXT); ok {
				joined := strings.Join(txt.Txt, "")
				if strings.HasPrefix(joined, "v=TLSRPTv1") {
					mu.Lock()
					res.TLSRPT = joined
					mu.Unlock()
					return
				}
			}
		}
	}()

	// 7. DNSKEY / DS DNSSEC algorithm hygiene
	wg.Add(1)
	go func() {
		defer wg.Done()
		msg, err := r.exchange(ctx, dns.Fqdn(fqdn), dns.TypeDNSKEY)
		if err != nil || msg == nil {
			return
		}
		var algs, weak []string
		for _, rr := range msg.Answer {
			if dk, ok := rr.(*dns.DNSKEY); ok {
				name, isWeak := describeDNSSECAlg(dk.Algorithm)
				algs = append(algs, name)
				if isWeak {
					weak = append(weak, name)
				}
			}
		}
		if len(algs) > 0 {
			mu.Lock()
			res.DNSSECAlgorithms = algs
			res.DNSSECWeakAlgorithms = weak
			mu.Unlock()
		}
	}()

	wg.Wait()
	return res
}

func describeDNSSECAlg(alg uint8) (string, bool) {
	switch alg {
	case dns.RSAMD5:
		return "RSAMD5", true
	case dns.DSA, dns.DSANSEC3SHA1:
		return "DSA", true
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1:
		return "RSASHA1", true
	case dns.ECCGOST:
		return "ECC-GOST", true
	case dns.RSASHA256:
		return "RSASHA256", false
	case dns.RSASHA512:
		return "RSASHA512", false
	case dns.ECDSAP256SHA256:
		return "ECDSAP256SHA256", false
	case dns.ECDSAP384SHA384:
		return "ECDSAP384SHA384", false
	case dns.ED25519:
		return "ED25519", false
	case dns.ED448:
		return "ED448", false
	default:
		return fmt.Sprintf("ALG_%d", alg), false
	}
}

func (r *Resolver) resolveAddrWithCNAME(ctx context.Context, fqdn string, qtype uint16) (addrs []string, chain []string, loop bool, err error) {
	visited := map[string]bool{fqdn: true}
	cur := fqdn

	for step := 0; step < maxCNAMEDepth; step++ {
		msg, err := r.exchange(ctx, dns.Fqdn(cur), qtype)
		if err != nil {
			return addrs, chain, loop, err
		}
		if msg == nil {
			return addrs, chain, loop, nil
		}

		var nextCNAME string
		for _, rr := range msg.Answer {
			switch v := rr.(type) {
			case *dns.A:
				if qtype == dns.TypeA {
					addrs = append(addrs, v.A.String())
				}
			case *dns.AAAA:
				if qtype == dns.TypeAAAA {
					addrs = append(addrs, v.AAAA.String())
				}
			case *dns.CNAME:
				nextCNAME = strings.TrimSuffix(strings.ToLower(v.Target), ".")
			}
		}
		if len(addrs) > 0 || nextCNAME == "" {
			return addrs, chain, false, nil
		}
		chain = append(chain, nextCNAME)
		if visited[nextCNAME] {
			return addrs, chain, true, fmt.Errorf("cyclic CNAME loop detected at %s", nextCNAME)
		}
		visited[nextCNAME] = true
		cur = nextCNAME
	}
	return addrs, chain, true, fmt.Errorf("CNAME depth exceeded %d", maxCNAMEDepth)
}

func (r *Resolver) lookupCAA(ctx context.Context, fqdn string) ([]model.CAARecord, bool) {
	labels := strings.Split(fqdn, ".")
	for i := 0; i < len(labels)-1; i++ {
		domain := strings.Join(labels[i:], ".")
		msg, err := r.exchange(ctx, dns.Fqdn(domain), dns.TypeCAA)
		if err != nil || msg == nil {
			continue
		}
		var out []model.CAARecord
		hasAcct := false
		for _, rr := range msg.Answer {
			if c, ok := rr.(*dns.CAA); ok {
				rec := model.CAARecord{
					Flag:  c.Flag,
					Tag:   strings.ToLower(c.Tag),
					Value: c.Value,
				}
				if acct := extractCAAAccountURI(c.Value); acct != "" {
					rec.AccountURI = acct
					hasAcct = true
				}
				out = append(out, rec)
			}
		}
		if len(out) > 0 {
			return out, hasAcct
		}
	}
	return nil, false
}

func extractCAAAccountURI(val string) string {
	for _, part := range strings.Split(val, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "accounturi") {
			return strings.TrimSpace(kv[1])
		}
	}
	return ""
}

// LookupHTTPS queries DNS HTTPS and SVCB records for fqdn without running unrelated DNS lookups.
func (r *Resolver) LookupHTTPS(ctx context.Context, fqdn string) []model.HTTPSRecord {
	fqdn = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	if fqdn == "" {
		return nil
	}
	var out []model.HTTPSRecord
	for _, qtype := range []uint16{dns.TypeHTTPS, dns.TypeSVCB} {
		msg, err := r.exchange(ctx, dns.Fqdn(fqdn), qtype)
		if err != nil || msg == nil {
			continue
		}
		for _, rr := range msg.Answer {
			if h, ok := rr.(*dns.HTTPS); ok {
				out = append(out, parseHTTPSRecord(h.SVCB))
			} else if s, ok := rr.(*dns.SVCB); ok {
				out = append(out, parseHTTPSRecord(*s))
			}
		}
		if len(out) > 0 {
			break
		}
	}
	return out
}

func parseHTTPSRecord(s dns.SVCB) model.HTTPSRecord {
	rec := model.HTTPSRecord{
		Priority: s.Priority,
		Target:   strings.TrimSuffix(s.Target, "."),
	}
	for _, kv := range s.Value {
		switch v := kv.(type) {
		case *dns.SVCBPort:
			rec.Port = v.Port
		case *dns.SVCBAlpn:
			rec.ALPN = append(rec.ALPN, v.Alpn...)
		case *dns.SVCBIPv4Hint:
			for _, ip := range v.Hint {
				rec.IPv4Hints = append(rec.IPv4Hints, ip.String())
			}
		case *dns.SVCBIPv6Hint:
			for _, ip := range v.Hint {
				rec.IPv6Hints = append(rec.IPv6Hints, ip.String())
			}
		case *dns.SVCBECHConfig:
			rec.HasECH = true
			rec.ECHConfig = base64.StdEncoding.EncodeToString(v.ECH)
		}
	}
	return rec
}

func (r *Resolver) exchange(ctx context.Context, qname string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(qname, qtype)
	m.RecursionDesired = true
	m.SetEdns0(4096, false)

	var lastErr error
	for _, srv := range r.servers {
		qCtx, cancel := context.WithTimeout(ctx, r.timeout)
		resp, _, err := r.client.ExchangeContext(qCtx, m, srv)
		cancel()
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
