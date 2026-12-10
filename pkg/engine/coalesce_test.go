package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/dnscrypto"
	"github.com/miekg/dns"
)

func TestRunScan_ZeroTargetsShortCircuit(t *testing.T) {
	scanner, err := NewScanner(Config{Timeout: time.Second, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()

	start := time.Now()
	summary, results := scanner.RunScan(context.Background(), nil)
	elapsed := time.Since(start)

	if elapsed >= 50*time.Millisecond {
		t.Fatalf("zero-target short-circuit took %v, want <50ms", elapsed)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results, got %d", len(results))
	}
	if len(summary.Warnings) == 0 {
		t.Fatalf("expected typed ZeroTargetsWarning in ScanSummary.Warnings")
	}
	var found bool
	for _, w := range summary.Warnings {
		if zw, ok := w.(model.ZeroTargetsWarning); ok && zw.WarningCode() == "ZERO_TARGETS" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected model.ZeroTargetsWarning, got %+v", summary.Warnings)
	}
}

func startCountedTLSServer(t *testing.T) (string, uint16, *atomic.Int64, func()) {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "coalesce.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"a.coalesce.local", "b.coalesce.local", "c.coalesce.local"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				fips140.WithoutEnforcement(func() {
					_ = conn.(*tls.Conn).Handshake()
				})
			}(c)
		}
	}()
	h, ps, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(ps)
	return h, uint16(p), &conns, func() { _ = ln.Close() }
}

func TestRunScan_TwoStageCoalescingAndTelemetry(t *testing.T) {
	ip, port, conns, stop := startCountedTLSServer(t)
	defer stop()

	// Measure single-target full probe connection count for comparison.
	singleScanner, err := NewScanner(Config{
		Timeout:     2 * time.Second,
		Offline:     true,
		Concurrency: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer singleScanner.Close()

	singleTarget := model.Target{IP: ip, FQDN: "a.coalesce.local", Port: port, Transport: model.TransportTLS}
	_ = singleScanner.ScanTarget(context.Background(), singleTarget)
	singleConns := conns.Swap(0)
	if singleConns < 5 {
		t.Fatalf("expected >=5 connections for full single probe, got %d", singleConns)
	}

	var mu sync.Mutex
	var phases []model.ProgressPhase
	coalesceOn := true
	scanner, err := NewScanner(Config{
		Timeout:     2 * time.Second,
		Offline:     true,
		Concurrency: 4,
		Coalesce:    &coalesceOn,
		ProgressFunc: func(ev model.ProgressEvent) {
			mu.Lock()
			phases = append(phases, ev.Phase)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()

	targets := []model.Target{
		{IP: ip, FQDN: "a.coalesce.local", Port: port, Transport: model.TransportTLS},
		{IP: ip, FQDN: "b.coalesce.local", Port: port, Transport: model.TransportTLS},
		{IP: ip, FQDN: "c.coalesce.local", Port: port, Transport: model.TransportTLS},
	}

	summary, results := scanner.RunScan(context.Background(), targets)
	coalescedConns := conns.Load()
	if summary.Telemetry.CoalescedHits == 0 {
		for _, tgt := range targets {
			k, kerr := scanner.computeEquivKeyDetail(context.Background(), tgt)
			t.Logf("diag %s: key=%q err=%v", tgt.FQDN, k, kerr)
		}
	}
	t.Logf("singleConns=%d coalescedConns=%d coalescedHits=%d", singleConns, coalescedConns, summary.Telemetry.CoalescedHits)

	// With coalescing, Stage 1 does ~2 conns per target (6) + Stage 2 does 1 full probe (singleConns),
	// which is strictly less than 3 * singleConns.
	if coalescedConns >= 3*singleConns {
		t.Fatalf("expected coalesced connection count (%d) < 3x single probe (%d)", coalescedConns, 3*singleConns)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	if summary.Telemetry == nil || summary.Telemetry.CoalescedHits != 2 {
		t.Fatalf("expected CoalescedHits=2, got %+v", summary.Telemetry)
	}
	if results[0].CoalescedFrom != "" {
		t.Fatalf("expected anchor target not to have CoalescedFrom, got %q", results[0].CoalescedFrom)
	}
	for _, idx := range []int{1, 2} {
		if results[idx].CoalescedFrom == "" {
			t.Fatalf("expected target %d to have CoalescedFrom set", idx)
		}
		if results[idx].Transcript.TLS == nil {
			t.Fatalf("expected target %d to inherit TLS transcript", idx)
		}
	}

	mu.Lock()
	hasResolve := slices.Contains(phases, model.PhaseResolve)
	hasCoalesce := slices.Contains(phases, model.PhaseCoalesce)
	hasProbe := slices.Contains(phases, model.PhaseProbe)
	mu.Unlock()
	if !hasResolve || !hasCoalesce || !hasProbe {
		t.Fatalf("expected RESOLVE, COALESCE, and PROBE progress phases, got %v", phases)
	}

	bom := model.BuildCycloneDX("0.4.0-test", results...)
	var foundCoalescedProp bool
	for _, c := range *bom.Components {
		if c.BOMRef == "protocol:tls:b.coalesce.local:"+strconv.Itoa(int(port)) && c.Properties != nil {
			for _, p := range *c.Properties {
				if p.Name == "qaudit:scan:coalesced_from" && p.Value != "" {
					foundCoalescedProp = true
				}
			}
		}
	}
	if !foundCoalescedProp {
		t.Fatalf("expected qaudit:scan:coalesced_from property in CBOM")
	}
}

type mockVulnCorrelator struct {
	called atomic.Bool
}

func (m *mockVulnCorrelator) CorrelateResult(_ netip.Addr, _ uint16, _ string, _ *model.ProtocolTranscript, _ *model.FingerprintResult) ([]model.VulnFinding, string, error) {
	m.called.Store(true)
	return nil, "", nil
}

func TestScanTarget_SkipVulns(t *testing.T) {
	ip, port, _, stop := startCountedTLSServer(t)
	defer stop()

	corr := &mockVulnCorrelator{}
	scanner, err := NewScanner(Config{
		Timeout:         2 * time.Second,
		Offline:         true,
		SkipClassical:   true,
		SkipFingerprint: true,
		SkipVulns:       true,
		VulnCorrelator:  corr,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()

	_ = scanner.ScanTarget(context.Background(), model.Target{
		IP: ip, FQDN: "a.coalesce.local", Port: port, Transport: model.TransportTLS,
	})
	if corr.called.Load() {
		t.Fatalf("expected VulnCorrelator not to be called when SkipVulns=true")
	}
}

func TestDiscoverServices_DefaultPortsAndSVCBHint(t *testing.T) {
	var has443, has8443, has9443, has4443 bool
	for _, dp := range DefaultDiscoverPorts {
		if dp.Transport == model.TransportTLS {
			switch dp.Port {
			case 443:
				has443 = true
			case 8443:
				has8443 = true
			case 9443:
				has9443 = true
			case 4443:
				has4443 = true
			}
		}
	}
	if !has443 || !has8443 || !has9443 || !has4443 {
		t.Fatalf("expected 443, 8443, 9443, 4443 in DefaultDiscoverPorts")
	}

	// Start a local TLS server on an ephemeral port and advertise it via DNS HTTPS port= hint.
	ip, port, _, stop := startCountedTLSServer(t)
	defer stop()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Name == "svcb.example.local." && q.Qtype == dns.TypeHTTPS {
			m.Answer = append(m.Answer, &dns.HTTPS{
				SVCB: dns.SVCB{
					Hdr:      dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60},
					Priority: 1,
					Target:   ".",
					Value: []dns.SVCBKeyValue{
						&dns.SVCBPort{Port: port},
					},
				},
			})
		}
		_ = w.WriteMsg(m)
	})
	dnsSrv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = dnsSrv.ActivateAndServe() }()
	defer func() { _ = dnsSrv.Shutdown() }()

	res := dnscrypto.NewResolver([]string{pc.LocalAddr().String()}, time.Second)
	discovered, err := DiscoverServices(context.Background(), nil, "svcb.example.local", DiscoverOptions{
		Timeout:     time.Second,
		PinnedIP:    ip,
		DNSResolver: res,
	})
	if err != nil {
		t.Fatal(err)
	}
	var foundHintPort bool
	for _, tgt := range discovered {
		if tgt.Port == port && tgt.Transport == model.TransportTLS {
			foundHintPort = true
		}
	}
	if !foundHintPort {
		t.Fatalf("expected DiscoverServices to follow DNS HTTPS port=%d hint, got %+v", port, discovered)
	}
}
