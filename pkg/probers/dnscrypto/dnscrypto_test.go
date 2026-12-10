package dnscrypto

import (
	"context"
	"encoding/base64"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDNSCryptoResolverRecordsAndLoopDetection(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		switch {
		case q.Name == "api.example.com." && q.Qtype == dns.TypeA:
			rr, _ := dns.NewRR("api.example.com. 60 IN A 203.0.113.10")
			m.Answer = append(m.Answer, rr)
		case q.Name == "api.example.com." && q.Qtype == dns.TypeAAAA:
			rr, _ := dns.NewRR("api.example.com. 60 IN AAAA 2001:db8::10")
			m.Answer = append(m.Answer, rr)
		case q.Name == "example.com." && q.Qtype == dns.TypeCAA:
			m.Answer = append(m.Answer, &dns.CAA{
				Hdr:   dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60},
				Flag:  0,
				Tag:   "issue",
				Value: "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123",
			})
		case q.Name == "_443._tcp.api.example.com." && q.Qtype == dns.TypeTLSA:
			m.Answer = append(m.Answer, &dns.TLSA{
				Hdr:          dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTLSA, Class: dns.ClassINET, Ttl: 60},
				Usage:        3,
				Selector:     1,
				MatchingType: 1,
				Certificate:  "deadbeef",
			})
		case q.Name == "_mta-sts.api.example.com." && q.Qtype == dns.TypeTXT:
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{"v=STSv1; id=20261209"},
			})
		case q.Name == "api.example.com." && q.Qtype == dns.TypeHTTPS:
			m.Answer = append(m.Answer, &dns.HTTPS{
				SVCB: dns.SVCB{
					Hdr:      dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
					Priority: 1,
					Target:   ".",
					Value: []dns.SVCBKeyValue{
						&dns.SVCBPort{Port: 8443},
						&dns.SVCBAlpn{Alpn: []string{"h2", "h3"}},
						&dns.SVCBECHConfig{ECH: []byte("ech-test")},
					},
				},
			})
		case q.Name == "loop1.example.com.":
			rr, _ := dns.NewRR("loop1.example.com. 60 IN CNAME loop2.example.com.")
			m.Answer = append(m.Answer, rr)
		case q.Name == "loop2.example.com.":
			rr, _ := dns.NewRR("loop2.example.com. 60 IN CNAME loop1.example.com.")
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})

	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	res := NewResolver([]string{pc.LocalAddr().String()}, time.Second)
	out := res.LookupAll(context.Background(), "api.example.com", 443)

	if len(out.ARecords) != 1 || out.ARecords[0] != "203.0.113.10" {
		t.Fatalf("unexpected A records: %v", out.ARecords)
	}
	if len(out.AAAARecords) != 1 || out.AAAARecords[0] != "2001:db8::10" {
		t.Fatalf("unexpected AAAA records: %v", out.AAAARecords)
	}
	if !out.CAAHasAccountURI || len(out.CAA) != 1 {
		t.Fatalf("expected CAA accounturi, got %+v", out.CAA)
	}
	if len(out.TLSA) != 1 || out.TLSA[0].Usage != 3 {
		t.Fatalf("expected TLSA record, got %+v", out.TLSA)
	}
	if out.MTASTS == "" {
		t.Fatalf("expected MTA-STS record")
	}
	if len(out.HTTPS) != 1 || !out.HTTPS[0].HasECH || out.HTTPS[0].ECHConfig != base64.StdEncoding.EncodeToString([]byte("ech-test")) {
		t.Fatalf("expected HTTPS ECH config, got %+v", out.HTTPS)
	}
	if out.HTTPS[0].Port != 8443 {
		t.Fatalf("expected HTTPS port=8443, got %d", out.HTTPS[0].Port)
	}
	httpsOnly := res.LookupHTTPS(context.Background(), "api.example.com")
	if len(httpsOnly) != 1 || httpsOnly[0].Port != 8443 {
		t.Fatalf("expected LookupHTTPS port=8443, got %+v", httpsOnly)
	}

	loopOut := res.LookupAll(context.Background(), "loop1.example.com", 443)
	if !loopOut.CyclicCNAMELoop {
		t.Fatalf("expected CyclicCNAMELoop=true, got %+v", loopOut)
	}
}
