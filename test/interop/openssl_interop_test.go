package interop_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/policy"
)

// TestOpenSSLSServerInterop verifies qaudit's wire TLS prober and policy engine
// against a real local `openssl s_server` process when OpenSSL is installed.
func TestOpenSSLSServerInterop(t *testing.T) {
	opensslBin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl binary not found on PATH; skipping real OpenSSL interop test")
	}

	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "server.key")
	certPath := filepath.Join(tmp, "server.crt")

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "openssl-interop.local"},
		DNSNames:     []string{"openssl-interop.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	// Reserve a free loopback port, then immediately release it for openssl s_server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portStr)
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := exec.CommandContext(ctx, opensslBin, "s_server",
		"-accept", "127.0.0.1:"+portStr,
		"-cert", certPath,
		"-key", keyPath,
		"-www",
		"-quiet",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed starting openssl s_server: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	// Wait for openssl s_server to bind and accept TCP connections.
	ready := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", "127.0.0.1:"+portStr, 100*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("openssl s_server did not listen on 127.0.0.1:%s in time", portStr)
	}

	sc, err := engine.NewScanner(engine.Config{
		Timeout:         2 * time.Second,
		Offline:         true,
		SkipFingerprint: true,
		Policies:        policy.DefaultPolicies,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	res := sc.ScanTarget(ctx, model.Target{
		IP:        "127.0.0.1",
		FQDN:      "openssl-interop.local",
		Port:      uint16(portNum),
		Transport: model.TransportTLS,
		SNI:       "openssl-interop.local",
	})
	if res.Transcript.TLS == nil {
		t.Fatalf("expected non-nil TLS transcript from openssl s_server")
	}
	if res.Transcript.TLS.NegotiatedVersion != "TLS 1.3" {
		t.Fatalf("expected TLS 1.3 negotiated with openssl s_server, got %q (errors=%v)",
			res.Transcript.TLS.NegotiatedVersion, res.Transcript.TLS.Errors)
	}
	if len(res.Transcript.TLS.Certificates) == 0 || res.Transcript.TLS.Certificates[0].Subject != "CN=openssl-interop.local" {
		t.Fatalf("expected leaf cert CN=openssl-interop.local, got %+v", res.Transcript.TLS.Certificates)
	}
	t.Logf("OpenSSL s_server interop OK: version=%s cipher=%s group=%s pqc_groups=%v",
		res.Transcript.TLS.NegotiatedVersion,
		res.Transcript.TLS.NegotiatedCipher,
		res.Transcript.TLS.NegotiatedGroup,
		res.Transcript.TLS.PQCSupportedGroups,
	)
}
