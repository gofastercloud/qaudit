package interop_test

import (
	"bytes"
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
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
)

// resolveOpenSSLBinary scans PATH in order for an openssl executable, preferring
// a real OpenSSL binary over LibreSSL (e.g. macOS /usr/bin/openssl when
// Homebrew OpenSSL appears later in PATH). If only LibreSSL is available, it
// returns it with isLibreSSL=true so callers can adapt CLI flags accordingly.
func resolveOpenSSLBinary(ctx context.Context) (bin string, isLibreSSL bool, ok bool) {
	var candidates []string
	seen := make(map[string]struct{})

	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		if looked, err := exec.LookPath("openssl"); err == nil {
			candidates = append(candidates, looked)
		}
	} else {
		for _, dir := range filepath.SplitList(pathEnv) {
			if dir == "" {
				dir = "."
			}
			candidate := filepath.Clean(filepath.Join(dir, "openssl"))
			if _, dup := seen[candidate]; dup {
				continue
			}
			seen[candidate] = struct{}{}
			info, err := os.Stat(candidate)
			if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
				continue
			}
			candidates = append(candidates, candidate)
		}
	}

	var libreFallback string
	for _, candidate := range candidates {
		ver, err := probeOpenSSLVersion(ctx, candidate)
		if err != nil {
			continue
		}
		if strings.Contains(ver, "LibreSSL") {
			if libreFallback == "" {
				libreFallback = candidate
			}
			continue
		}
		return candidate, false, true
	}

	if libreFallback != "" {
		return libreFallback, true, true
	}
	return "", false, false
}

func probeOpenSSLVersion(ctx context.Context, candidate string) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(probeCtx, candidate, "version").Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// TestResolveOpenSSLBinary verifies that resolveOpenSSLBinary prefers real
// OpenSSL over an earlier LibreSSL on PATH and falls back cleanly.
func TestResolveOpenSSLBinary(t *testing.T) {
	libreDir := t.TempDir()
	osslDir := t.TempDir()
	emptyDir := t.TempDir()

	writeStub := func(dir, versionLine string) string {
		p := filepath.Join(dir, "openssl")
		script := "#!/bin/sh\necho " + strconv.Quote(versionLine) + "\n"
		if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}

	libreBin := writeStub(libreDir, "LibreSSL 3.3.6")
	osslBin := writeStub(osslDir, "OpenSSL 3.0.13 30 Jan 2024")

	t.Run("prefers_real_openssl_after_libressl", func(t *testing.T) {
		t.Setenv("PATH", libreDir+string(os.PathListSeparator)+libreDir+string(os.PathListSeparator)+osslDir)
		bin, isLibre, ok := resolveOpenSSLBinary(context.Background())
		if !ok || isLibre || bin != osslBin {
			t.Fatalf("got (%q, isLibre=%v, ok=%v), want (%q, isLibre=false, ok=true)", bin, isLibre, ok, osslBin)
		}
	})

	t.Run("falls_back_to_libressl_when_only_libressl", func(t *testing.T) {
		t.Setenv("PATH", libreDir)
		bin, isLibre, ok := resolveOpenSSLBinary(context.Background())
		if !ok || !isLibre || bin != libreBin {
			t.Fatalf("got (%q, isLibre=%v, ok=%v), want (%q, isLibre=true, ok=true)", bin, isLibre, ok, libreBin)
		}
	})

	t.Run("returns_not_ok_when_missing", func(t *testing.T) {
		t.Setenv("PATH", emptyDir)
		bin, isLibre, ok := resolveOpenSSLBinary(context.Background())
		if ok || isLibre || bin != "" {
			t.Fatalf("got (%q, isLibre=%v, ok=%v), want (\"\", isLibre=false, ok=false)", bin, isLibre, ok)
		}
	})
}

// TestOpenSSLSServerInterop verifies qaudit's wire TLS prober and policy engine
// against a real local `openssl s_server` process when OpenSSL is installed.
func TestOpenSSLSServerInterop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	opensslBin, isLibreSSL, ok := resolveOpenSSLBinary(ctx)
	if !ok {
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

	acceptArg := "127.0.0.1:" + portStr
	if isLibreSSL {
		// LibreSSL s_server rejects host:port in -accept and only accepts a bare port.
		acceptArg = portStr
	}

	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, opensslBin, "s_server",
		"-accept", acceptArg,
		"-cert", certPath,
		"-key", keyPath,
		"-www",
		"-quiet",
	)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed starting openssl s_server: %v", err)
	}

	waitDone := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(waitDone)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-waitDone:
		default:
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitDone
		}
	})

	// Wait for openssl s_server to bind and accept TCP connections, failing fast
	// if the process exits early so captured stderr is surfaced immediately.
	ready := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-waitDone:
			t.Fatalf("openssl s_server (%s) exited early (%v); stderr: %s",
				opensslBin, waitErr, strings.TrimSpace(stderr.String()))
		default:
		}
		c, derr := net.DialTimeout("tcp", "127.0.0.1:"+portStr, 100*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !ready {
		cancel()
		select {
		case <-waitDone:
		default:
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitDone
		}
		t.Fatalf("openssl s_server (%s) did not listen on 127.0.0.1:%s in time; stderr: %s",
			opensslBin, portStr, strings.TrimSpace(stderr.String()))
	}

	sc, err := engine.NewScanner(engine.Config{
		Timeout:         2 * time.Second,
		Offline:         true,
		SkipFingerprint: true,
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
