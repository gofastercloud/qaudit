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
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

func TestExpandTargetsFormats(t *testing.T) {
	targets, err := ExpandTargets(context.Background(), []string{
		"192.0.2.0/30",
		"https://127.0.0.1:8443",
		"ssh://127.0.0.1:2222",
		"[::1]:443",
	}, []uint16{443}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 7 {
		t.Fatalf("expected 7 expanded targets (4 from /30 + 3 explicit), got %d", len(targets))
	}
	if targets[4].Transport != model.TransportTLS || targets[4].Port != 8443 {
		t.Fatalf("unexpected https target: %+v", targets[4])
	}
	if targets[5].Transport != model.TransportSSH || targets[5].Port != 2222 {
		t.Fatalf("unexpected ssh target: %+v", targets[5])
	}
	if targets[6].IP != "::1" || targets[6].Port != 443 {
		t.Fatalf("unexpected ipv6 target: %+v", targets[6])
	}
}

func startTestTLSServer(t testing.TB) (string, uint16, func()) {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10),
		Subject:      pkix.Name{CommonName: "engine.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"engine.local"},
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
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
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
	return h, uint16(p), func() { _ = ln.Close() }
}

func startTestSSHServer(t testing.TB) (string, uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_10.6\r\n")
				var payload []byte
				payload = append(payload, 20)
				payload = append(payload, make([]byte, 16)...)
				wl := func(s string) {
					payload = binary.BigEndian.AppendUint32(payload, uint32(len(s)))
					payload = append(payload, s...)
				}
				wl("mlkem768x25519-sha256,kex-strict-s-v00@openssh.com")
				wl("ssh-ed25519")
				wl("chacha20-poly1305@openssh.com")
				wl("chacha20-poly1305@openssh.com")
				wl("hmac-sha2-256-etm@openssh.com")
				wl("hmac-sha2-256-etm@openssh.com")
				wl("none")
				wl("none")
				wl("")
				wl("")
				payload = append(payload, 0, 0, 0, 0, 0)
				pad := 6
				pkt := make([]byte, 0, 5+len(payload)+pad)
				pkt = binary.BigEndian.AppendUint32(pkt, uint32(1+len(payload)+pad))
				pkt = append(pkt, byte(pad))
				pkt = append(pkt, payload...)
				pkt = append(pkt, make([]byte, pad)...)
				_, _ = conn.Write(pkt)
			}(c)
		}
	}()
	h, ps, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(ps)
	return h, uint16(p), func() { _ = ln.Close() }
}

func TestScannerTwoWaveAndGoroutineLeakCheck(t *testing.T) {
	tlsHost, tlsPort, closeTLS := startTestTLSServer(t)
	defer closeTLS()
	sshHost, sshPort, closeSSH := startTestSSHServer(t)
	defer closeSSH()

	sc, err := NewScanner(Config{
		Timeout:  2 * time.Second,
		Offline:  true,
		Policies: []string{"cabf-2026", "chrome-164", "nist-ir-8547"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	// Warm up before counting baseline goroutines
	ch := sc.ScanAll(context.Background(), []model.Target{
		{IP: tlsHost, FQDN: "engine.local", Port: tlsPort, Transport: model.TransportTLS, SNI: "engine.local"},
		{IP: sshHost, Port: sshPort, Transport: model.TransportSSH},
	})
	var results []model.ScanResult
	for r := range ch {
		results = append(results, r)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	// Run 50 rapid scan iterations (using SkipClassical+SkipFingerprint for fast churn) to ensure 0 leaked goroutines.
	scFast, err := NewScanner(Config{
		Timeout:         time.Second,
		Offline:         true,
		SkipClassical:   true,
		SkipFingerprint: true,
		KeyRing:         sc.cfg.KeyRing,
		Policies:        []string{"cabf-2026"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		_ = scFast.ScanTarget(context.Background(), model.Target{
			IP: tlsHost, FQDN: "engine.local", Port: tlsPort, Transport: model.TransportTLS,
		})
	}
	scFast.Close()

	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+4 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
}

func BenchmarkEngineLocalScan(b *testing.B) {
	tlsHost, tlsPort, closeTLS := startTestTLSServer(b)
	defer closeTLS()

	sc, err := NewScanner(Config{
		Timeout:         2 * time.Second,
		Offline:         true,
		SkipClassical:   true,
		SkipFingerprint: true,
		Policies:        []string{"cabf-2026", "nist-ir-8547"},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer sc.Close()

	tgt := model.Target{IP: tlsHost, FQDN: "engine.local", Port: tlsPort, Transport: model.TransportTLS}
	b.ResetTimer()
	for b.Loop() {
		res := sc.ScanTarget(context.Background(), tgt)
		if res.Transcript.TLS == nil {
			b.Fatal("nil TLS transcript")
		}
	}
}
