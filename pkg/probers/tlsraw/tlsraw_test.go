package tlsraw

import (
	"bytes"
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

	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

func selfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestLiveGoTLS13X25519MLKEM768(t *testing.T) {
	cert := selfSignedCert(t, "pqc.example.com")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		NextProtos:       []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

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

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	kr, err := iobuf.NewKeyRing(64, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Close()

	dialer, err := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	if err != nil {
		t.Fatal(err)
	}

	prober := NewProber(dialer, ProbeOptions{
		Timeout: 2 * time.Second,
		KeyRing: kr,
	})

	tx, err := prober.Probe(context.Background(), model.Target{
		IP:        host,
		FQDN:      "pqc.example.com",
		Port:      uint16(port),
		Transport: model.TransportTLS,
		SNI:       "pqc.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	if tx.NegotiatedGroupID != GroupX25519MLKEM768 {
		t.Fatalf("expected 0x11EC X25519MLKEM768, got 0x%04X (%s)", tx.NegotiatedGroupID, tx.NegotiatedGroup)
	}
	if len(tx.PQCSupportedGroups) == 0 || tx.PQCSupportedGroups[0] != "X25519MLKEM768" {
		t.Fatalf("expected PQCSupportedGroups to contain X25519MLKEM768, got %v", tx.PQCSupportedGroups)
	}
	if tx.ObsoleteDraftKyberOnly {
		t.Fatalf("should not flag ObsoleteDraftKyberOnly when 0x11EC works")
	}
	if tx.MiddleboxPQCClientDrop {
		t.Fatalf("should not flag MiddleboxPQCClientDrop on live Go server")
	}
	if len(tx.Certificates) != 1 || tx.Certificates[0].Curve != "P-384" {
		t.Fatalf("expected captured P-384 leaf certificate, got %+v", tx.Certificates)
	}
}

func buildRawServerHelloRecord(ver uint16, cipher uint16, ksGroup uint16, ksLen int) []byte {
	var exts []byte
	exts = appendExtHeader(exts, ExtSupportedVersions, 2)
	exts = binary.BigEndian.AppendUint16(exts, ver)
	if ksGroup != 0 {
		exts = appendExtHeader(exts, ExtKeyShare, 4+ksLen)
		exts = binary.BigEndian.AppendUint16(exts, ksGroup)
		exts = binary.BigEndian.AppendUint16(exts, uint16(ksLen))
		exts = append(exts, make([]byte, ksLen)...)
	}

	var body []byte
	body = binary.BigEndian.AppendUint16(body, VersionTLS12)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // sid len
	body = binary.BigEndian.AppendUint16(body, cipher)
	body = append(body, 0x00) // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var rec []byte
	rec = append(rec, RecordHandshake, 0x03, 0x03)
	rec = binary.BigEndian.AppendUint16(rec, uint16(4+len(body)))
	rec = append(rec, HandshakeServerHello, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	rec = append(rec, body...)
	return rec
}

func TestDraftKyberOnlyAndMiddleboxDropDetection(t *testing.T) {
	// Mock 1: Draft Kyber only server (accepts 0x6399, falls back to X25519 on 0x11EC)
	lnDraft, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnDraft.Close()

	go func() {
		for {
			c, err := lnDraft.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n < 5 {
					return
				}
				if bytes.Contains(buf[:n], []byte{0x63, 0x99}) {
					_, _ = conn.Write(buildRawServerHelloRecord(VersionTLS13, 0x1302, GroupX25519Kyber768Draft00, 1088))
				} else {
					_, _ = conn.Write(buildRawServerHelloRecord(VersionTLS13, 0x1302, GroupX25519, 32))
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(lnDraft.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	prober := NewProber(dialer, ProbeOptions{
		Timeout:       500 * time.Millisecond,
		SkipClassical: true,
		SkipSNICheck:  true,
	})

	tx, err := prober.Probe(context.Background(), model.Target{
		IP: host, FQDN: "draft.local", Port: uint16(port), Transport: model.TransportTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !tx.DraftKyberSupported || !tx.ObsoleteDraftKyberOnly {
		t.Fatalf("expected DraftKyberSupported & ObsoleteDraftKyberOnly, got %+v", tx)
	}

	// Mock 2: Middlebox dropping TCP payloads > 1200 bytes
	lnMB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnMB.Close()

	go func() {
		for {
			c, err := lnMB.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				if n > 1200 {
					// Simulate middlebox RST drop
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetLinger(0)
					}
					return
				}
				_, _ = conn.Write(buildRawServerHelloRecord(VersionTLS13, 0x1302, GroupX25519, 32))
			}(c)
		}
	}()

	host2, portStr2, _ := net.SplitHostPort(lnMB.Addr().String())
	port2, _ := strconv.Atoi(portStr2)
	tx2, err := prober.Probe(context.Background(), model.Target{
		IP: host2, FQDN: "mb.local", Port: uint16(port2), Transport: model.TransportTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !tx2.MiddleboxProbe350BOK || !tx2.MiddleboxPQCClientDrop {
		t.Fatalf("expected MiddleboxPQCClientDrop=true when >1200B drops, got %+v", tx2)
	}
}

func TestTarpitAndMalformedResilience(t *testing.T) {
	// 1. Truncated record header + 1 byte/sec drip
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte{RecordHandshake, 0x03, 0x03})
				time.Sleep(300 * time.Millisecond)
			}(c)
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	_, err = ReadServerHandshake(c, time.Now().Add(60*time.Millisecond))
	if err == nil {
		t.Fatalf("expected error on truncated tarpit")
	}

	// 2. Oversized ASN.1 certificate chain (> 256 KiB bound)
	lnBig, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnBig.Close()
	go func() {
		c, err := lnBig.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Handshake type Certificate (11) claiming 512 KiB length
		hdr := []byte{RecordHandshake, 0x03, 0x03, 0x40, 0x00, HandshakeCertificate, 0x08, 0x00, 0x00}
		_, _ = c.Write(hdr)
		_, _ = io.Copy(c, io.LimitReader(bytes.NewReader(make([]byte, 300000)), 300000))
	}()

	c2, err := net.Dial("tcp", lnBig.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := ReadServerHandshake(c2, time.Now().Add(500*time.Millisecond)); err == nil {
		t.Fatalf("expected ErrLimitExceeded on oversized cert chain")
	}
}

func TestRFC9846AllZeroX25519Rejection(t *testing.T) {
	zeros := make([]byte, 32)
	if ValidateX25519SharedSecret(zeros) {
		t.Fatalf("RFC 9846 requires rejecting all-zero X25519 shared secret")
	}
	nonZero := make([]byte, 32)
	nonZero[31] = 1
	if !ValidateX25519SharedSecret(nonZero) {
		t.Fatalf("expected non-zero X25519 shared secret to validate")
	}
}

func BenchmarkClientHelloPatch(b *testing.B) {
	dst := make([]byte, 4096)
	var rnd [32]byte
	share := make([]byte, 1216)
	sni := "api.example.com"

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		n, err := TemplateX25519MLKEM768.PatchClientHello(dst, rnd, sni, share)
		if err != nil {
			b.Fatal(err)
		}
		runtime.KeepAlive(n)
	}
}

func FuzzTLSServerHelloParser(f *testing.F) {
	seed := buildRawServerHelloRecord(VersionTLS13, 0x1302, GroupX25519MLKEM768, 1120)
	// Seed just the ServerHello body (strip 5B record + 4B handshake header)
	f.Add(seed[9:])
	f.Add([]byte{0x03, 0x03, 0x00, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		var sr ServerResponse
		sr.ExtensionData = make(map[uint16][]byte)
		_ = ParseServerHelloBody(data, &sr)
	})
}
