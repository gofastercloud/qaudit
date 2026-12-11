package tlsraw

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

type stubTimeoutErr struct{}

func (stubTimeoutErr) Error() string   { return "i/o timeout" }
func (stubTimeoutErr) Timeout() bool   { return true }
func (stubTimeoutErr) Temporary() bool { return true }

type failingDialer struct {
	err error
}

func (d *failingDialer) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return nil, d.err
}

func (d *failingDialer) DialUDP(_ context.Context, _ string) (net.PacketConn, net.Addr, error) {
	return nil, nil, d.err
}

func (d *failingDialer) CloseConn(conn net.Conn, _ bool) error {
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func generateTestCertChainECDSA(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
}

func generateTestCertChainRSA(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()

	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Test RSA Intermediate CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
}

func newTestProber(t *testing.T, dialer transport.Dialer) *Prober {
	t.Helper()
	kr, err := iobuf.NewKeyRing(32, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { kr.Close() })

	return NewProber(dialer, ProbeOptions{
		Timeout:       2 * time.Second,
		SkipClassical: true,
		SkipMiddlebox: true,
		SkipSNICheck:  true,
		SkipVulns:     true,
		KeyRing:       kr,
	})
}

func TestClassifyDialError(t *testing.T) {
	port25 := model.Target{IP: "192.0.2.1", Port: 25, StartTLS: "smtp"}
	port587 := model.Target{IP: "192.0.2.1", Port: 587, StartTLS: "smtp"}
	port465 := model.Target{IP: "192.0.2.1", Port: 465}

	if got := ClassifyDialError(port25, nil); got != model.ProbeStatusOK {
		t.Fatalf("nil err: got %q, want %q", got, model.ProbeStatusOK)
	}

	egressErrs := []struct {
		name string
		err  error
	}{
		{"DeadlineExceeded", context.DeadlineExceeded},
		{"NetTimeout", stubTimeoutErr{}},
		{"ENETUNREACH", syscall.ENETUNREACH},
		{"EHOSTUNREACH", syscall.EHOSTUNREACH},
		{"EACCES", syscall.EACCES},
		{"EPERM", syscall.EPERM},
		{"ECONNREFUSED", syscall.ECONNREFUSED},
		{"ECONNRESET", syscall.ECONNRESET},
		{"WrappedOpError", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}},
	}

	for _, tc := range egressErrs {
		t.Run("port25_"+tc.name, func(t *testing.T) {
			if got := ClassifyDialError(port25, tc.err); got != model.ProbeStatusEgressBlocked {
				t.Fatalf("ClassifyDialError(port25, %s) = %q, want %q", tc.name, got, model.ProbeStatusEgressBlocked)
			}
			if got := ClassifyDialError(port587, tc.err); got != model.ProbeStatusUnreachable {
				t.Fatalf("ClassifyDialError(port587, %s) = %q, want %q", tc.name, got, model.ProbeStatusUnreachable)
			}
			if got := ClassifyDialError(port465, tc.err); got != model.ProbeStatusUnreachable {
				t.Fatalf("ClassifyDialError(port465, %s) = %q, want %q", tc.name, got, model.ProbeStatusUnreachable)
			}
		})
	}

	if got := ClassifyDialError(port25, errors.New("dns lookup failed")); got != model.ProbeStatusUnreachable {
		t.Fatalf("non-egress error on port 25: got %q, want %q", got, model.ProbeStatusUnreachable)
	}
}

func TestSMTPSTARTTLSLoopback(t *testing.T) {
	cert := generateTestCertChainECDSA(t, "mail.example.com")
	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}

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
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				br := bufio.NewReader(conn)
				if _, err := io.WriteString(conn, "220 mail.example.com ESMTP\r\n"); err != nil {
					return
				}
				line, err := br.ReadString('\n')
				if err != nil || !strings.HasPrefix(strings.ToUpper(line), "EHLO") {
					return
				}
				if _, err := io.WriteString(conn, "250-mail.example.com\r\n250-STARTTLS\r\n250 SIZE 10485760\r\n"); err != nil {
					return
				}
				line, err = br.ReadString('\n')
				if err != nil || !strings.HasPrefix(strings.ToUpper(line), "STARTTLS") {
					return
				}
				if _, err := io.WriteString(conn, "220 Ready to start TLS\r\n"); err != nil {
					return
				}
				tconn := tls.Server(conn, tlsCfg)
				fips140.WithoutEnforcement(func() {
					_ = tconn.Handshake()
				})
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	dialer, err := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	if err != nil {
		t.Fatal(err)
	}
	prober := newTestProber(t, dialer)

	ext, err := prober.ProbeExtended(context.Background(), model.Target{
		IP:       host,
		Port:     uint16(port),
		FQDN:     "mail.example.com",
		StartTLS: "smtp",
	})
	if err != nil {
		t.Fatalf("ProbeExtended failed: %v", err)
	}
	tx := ext.Transcript
	if !tx.StartTLSSucceeded {
		t.Fatalf("expected StartTLSSucceeded=true, got false")
	}
	if tx.StartTLSProtocol != "smtp" {
		t.Fatalf("expected StartTLSProtocol=smtp, got %q", tx.StartTLSProtocol)
	}
	if tx.ProbeStatus != model.ProbeStatusOK {
		t.Fatalf("expected ProbeStatus=%q, got %q", model.ProbeStatusOK, tx.ProbeStatus)
	}
	if tx.NegotiatedVersion != "TLS 1.3" {
		t.Fatalf("expected NegotiatedVersion=TLS 1.3, got %q", tx.NegotiatedVersion)
	}
	if tx.NegotiatedCipherID == 0 || tx.NegotiatedCipher == "" {
		t.Fatalf("expected negotiated cipher suite, got id=%#x name=%q", tx.NegotiatedCipherID, tx.NegotiatedCipher)
	}
	if tx.NegotiatedGroupID == 0 || tx.NegotiatedGroup == "" {
		t.Fatalf("expected negotiated KEX group, got id=%#x name=%q", tx.NegotiatedGroupID, tx.NegotiatedGroup)
	}
	if len(tx.Certificates) != 2 {
		t.Fatalf("expected 2 certificates (leaf + intermediate), got %d", len(tx.Certificates))
	}
	if !strings.Contains(tx.Certificates[0].Subject, "mail.example.com") {
		t.Fatalf("expected leaf cert for mail.example.com, got %q", tx.Certificates[0].Subject)
	}
}

func TestImplicitSMTPSLoopback(t *testing.T) {
	cert := generateTestCertChainRSA(t, "smtps.example.com")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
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

	dialer, err := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	if err != nil {
		t.Fatal(err)
	}
	prober := newTestProber(t, dialer)

	ext, err := prober.ProbeExtended(context.Background(), model.Target{
		IP:   host,
		Port: uint16(port),
		FQDN: "smtps.example.com",
	})
	if err != nil {
		t.Fatalf("ProbeExtended failed: %v", err)
	}
	tx := ext.Transcript
	if tx.ProbeStatus != model.ProbeStatusOK {
		t.Fatalf("expected ProbeStatus=%q, got %q", model.ProbeStatusOK, tx.ProbeStatus)
	}
	if tx.StartTLSSucceeded {
		t.Fatalf("expected StartTLSSucceeded=false for implicit SMTPS")
	}
	if tx.NegotiatedVersion != "TLS 1.3" {
		t.Fatalf("expected NegotiatedVersion=TLS 1.3, got %q", tx.NegotiatedVersion)
	}
	if tx.NegotiatedCipherID == 0 || tx.NegotiatedCipher == "" {
		t.Fatalf("expected negotiated cipher suite, got id=%#x name=%q", tx.NegotiatedCipherID, tx.NegotiatedCipher)
	}
	if tx.NegotiatedGroupID == 0 || tx.NegotiatedGroup == "" {
		t.Fatalf("expected negotiated KEX group, got id=%#x name=%q", tx.NegotiatedGroupID, tx.NegotiatedGroup)
	}
	if len(tx.Certificates) != 2 {
		t.Fatalf("expected 2 certificates (leaf + intermediate), got %d", len(tx.Certificates))
	}
}

func TestSMTPSTARTTLSUnavailableLoopback(t *testing.T) {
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
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				br := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "220 plain.example.com ESMTP\r\n")
				_, _ = br.ReadString('\n')
				_, _ = io.WriteString(conn, "250-plain.example.com\r\n250 SIZE 10485760\r\n")
				_, _ = br.ReadString('\n')
				_, _ = io.WriteString(conn, "502 Command not implemented\r\n")
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	dialer, err := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	if err != nil {
		t.Fatal(err)
	}
	prober := newTestProber(t, dialer)

	ext, err := prober.ProbeExtended(context.Background(), model.Target{
		IP:       host,
		Port:     uint16(port),
		FQDN:     "plain.example.com",
		StartTLS: "smtp",
	})
	if err != nil {
		t.Fatalf("ProbeExtended failed: %v", err)
	}
	tx := ext.Transcript
	if tx.StartTLSSucceeded {
		t.Fatalf("expected StartTLSSucceeded=false")
	}
	if tx.ProbeStatus != model.ProbeStatusStartTLSUnavailable {
		t.Fatalf("expected ProbeStatus=%q, got %q", model.ProbeStatusStartTLSUnavailable, tx.ProbeStatus)
	}
}

func TestPort25EgressBlocked(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"Timeout", context.DeadlineExceeded},
		{"ENETUNREACH", syscall.ENETUNREACH},
		{"EACCES", syscall.EACCES},
		{"ECONNREFUSED", syscall.ECONNREFUSED},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prober := newTestProber(t, &failingDialer{err: tc.err})
			ext, err := prober.ProbeExtended(context.Background(), model.Target{
				IP:       "192.0.2.1",
				Port:     25,
				FQDN:     "mx.example.com",
				StartTLS: "smtp",
			})
			if err != nil {
				t.Fatalf("expected non-fatal nil error for port 25 egress_blocked, got %v", err)
			}
			if ext == nil || ext.Transcript == nil {
				t.Fatalf("expected non-nil ExtendedResult and Transcript")
			}
			if ext.Transcript.ProbeStatus != model.ProbeStatusEgressBlocked {
				t.Fatalf("expected ProbeStatus=%q, got %q", model.ProbeStatusEgressBlocked, ext.Transcript.ProbeStatus)
			}
			if len(ext.Transcript.Errors) != 0 {
				t.Fatalf("expected no misleading tx.Errors on egress_blocked, got %v", ext.Transcript.Errors)
			}
		})
	}

	// Non-port-25 dial failure should classify as unreachable.
	prober := newTestProber(t, &failingDialer{err: syscall.ECONNREFUSED})
	ext, err := prober.ProbeExtended(context.Background(), model.Target{
		IP:       "192.0.2.1",
		Port:     587,
		FQDN:     "mx.example.com",
		StartTLS: "smtp",
	})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if ext.Transcript.ProbeStatus != model.ProbeStatusUnreachable {
		t.Fatalf("expected ProbeStatus=%q, got %q", model.ProbeStatusUnreachable, ext.Transcript.ProbeStatus)
	}
}
