package fingerprint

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
	"strconv"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

func TestJARM_PQJARM_AlertVec_LiveServer(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fp.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		DNSNames:     []string{"fp.example.com"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCfg := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		NextProtos:       []string{"h2", "http/1.1"},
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
					_ = tls.Server(conn, srvCfg).Handshake()
				})
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	target := model.Target{IP: host, FQDN: "fp.example.com", Port: uint16(port), Transport: model.TransportTLS}
	dialer, _ := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	kr, err := iobuf.NewKeyRing(64, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer kr.Close()

	jarm, err := ComputeJARM(context.Background(), dialer, target, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(jarm) != 62 || jarm == "00000000000000000000000000000000000000000000000000000000000000" {
		t.Fatalf("unexpected JARM: %q", jarm)
	}

	pqj := ComputePQJARM(context.Background(), dialer, target, kr, 2*time.Second)
	if len(pqj) != 32 {
		t.Fatalf("unexpected PQJARM len: %q", pqj)
	}

	avs := ProbeAlertVectors(context.Background(), dialer, target, 2*time.Second)
	if len(avs) == 0 {
		t.Fatalf("expected non-empty AlertVectors on malformed key_share")
	}
}

func TestHASSHAndLibraryAttributionAccuracy(t *testing.T) {
	matcher, err := NewDefaultMatcher()
	if err != nil {
		t.Fatal(err)
	}

	sshTx := &model.SSHTranscript{
		Banner:         "SSH-2.0-OpenSSH_10.6",
		KexAlgorithms:  []string{"mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com"},
		EncryptionS2C:  []string{"chacha20-poly1305@openssh.com"},
		MACS2C:         []string{"hmac-sha2-256-etm@openssh.com"},
		CompressionS2C: []string{"none"},
		PQCKex:         []string{"mlkem768x25519-sha256"},
		PQCHostKeys:    []string{"ssh-mldsa44-ed25519"},
	}
	hassh := ComputeHASSH(sshTx)
	if len(hassh) != 32 {
		t.Fatalf("expected 32-char MD5 HASSH, got %q", hassh)
	}

	fixtures := []struct {
		name        string
		fp          model.FingerprintResult
		tx          model.ProtocolTranscript
		wantProduct string
	}{
		{"openssl-3.5", model.FingerprintResult{JARM: "29d29d00029d29d21c41d42d29d29d00000000000000000000000000000000"}, model.ProtocolTranscript{TLS: &model.TLSTranscript{PQCSupportedGroups: []string{"X25519MLKEM768", "SecP384r1MLKEM1024"}}}, "OpenSSL"},
		{"openssl-1.1.1", model.FingerprintResult{JARM: "2ad2ad0002ad2ad22c42d42d2ad2ad00000000000000000000000000000000"}, model.ProtocolTranscript{TLS: &model.TLSTranscript{}}, "OpenSSL"},
		{"openssl-1.0.2", model.FingerprintResult{JARM: "27d40d40d29d40d1dc42d43d00041d00000000000000000000000000000000"}, model.ProtocolTranscript{TLS: &model.TLSTranscript{}}, "OpenSSL"},
		{"boringssl", model.FingerprintResult{JARM: "29d29d00029d29d00041d42d29d29d00000000000000000000000000000000"}, model.ProtocolTranscript{TLS: &model.TLSTranscript{PQCSupportedGroups: []string{"X25519MLKEM768"}}}, "BoringSSL"},
		{"aws-lc", model.FingerprintResult{JARM: "2ad2ad16d2ad2ad00042d42d2ad2ad00000000000000000000000000000000"}, model.ProtocolTranscript{TLS: &model.TLSTranscript{PQCSupportedGroups: []string{"X25519MLKEM768"}}}, "AWS-LC/s2n-tls"},
		{"go-1.24", model.FingerprintResult{JARM: "29d29d00029d29d21d00000000000000000000000000000000000000000000"}, model.ProtocolTranscript{TLS: &model.TLSTranscript{PQCSupportedGroups: []string{"X25519MLKEM768"}, ServerExtensions: []uint16{43, 51}}}, "Go crypto/tls"},
		{"go-1.23", model.FingerprintResult{JARM: "29d21b20d29d29d21c00000000000000000000000000000000000000000000"}, model.ProtocolTranscript{TLS: &model.TLSTranscript{ObsoleteDraftKyberOnly: true}}, "Go crypto/tls"},
		{"rustls", model.FingerprintResult{JARM: "29d29d00000000021c00000000000000000000000000000000000000000000"}, model.ProtocolTranscript{TLS: &model.TLSTranscript{PQCSupportedGroups: []string{"X25519MLKEM768"}}}, "Rustls"},
		{"schannel", model.FingerprintResult{JARM: "1dd40d40d00040d1dc00000000000000000000000000000000000000000000"}, model.ProtocolTranscript{TLS: &model.TLSTranscript{}}, "Microsoft Schannel"},
		{"java-jsse", model.FingerprintResult{JARM: "29d29d00029d29d07c00000000000000000000000000000000000000000000"}, model.ProtocolTranscript{TLS: &model.TLSTranscript{}}, "Java JSSE"},
		{"openssh-10.6", model.FingerprintResult{HASSH: hassh}, model.ProtocolTranscript{SSH: sshTx}, "OpenSSH"},
		{"openssh-9.5", model.FingerprintResult{}, model.ProtocolTranscript{SSH: &model.SSHTranscript{Banner: "SSH-2.0-OpenSSH_9.5"}}, "OpenSSH"},
		{"cisco-iosxe", model.FingerprintResult{}, model.ProtocolTranscript{SSH: &model.SSHTranscript{Banner: "SSH-2.0-Cisco-1.25", PQCKex: []string{"mlkem1024nistp384-sha384"}}}, "Cisco IOS XE"},
		{"dropbear", model.FingerprintResult{}, model.ProtocolTranscript{SSH: &model.SSHTranscript{Banner: "SSH-2.0-dropbear_2024.85"}}, "Dropbear"},
		{"libssh", model.FingerprintResult{}, model.ProtocolTranscript{SSH: &model.SSHTranscript{Banner: "SSH-2.0-libssh_0.10.6"}}, "libssh"},
		{"go-ssh", model.FingerprintResult{}, model.ProtocolTranscript{SSH: &model.SSHTranscript{Banner: "SSH-2.0-Go"}}, "Go x/crypto/ssh"},
	}

	hits := 0
	for _, fx := range fixtures {
		attr := matcher.Attribute(&fx.fp, &fx.tx)
		if attr != nil && attr.Product == fx.wantProduct {
			hits++
		} else {
			t.Errorf("fixture %s: got %+v, want %s", fx.name, attr, fx.wantProduct)
		}
	}
	if float64(hits)/float64(len(fixtures)) < 0.95 {
		t.Fatalf("accuracy %d/%d < 95%%", hits, len(fixtures))
	}

	sh := ComputeServerHelloHash(&model.TLSTranscript{
		NegotiatedVersion:  "TLS 1.3",
		NegotiatedCipherID: 0x1302,
		NegotiatedGroupID:  tlsraw.GroupX25519MLKEM768,
		ServerExtensions:   []uint16{43, 51},
	})
	if sh == "" {
		t.Fatalf("expected non-empty ServerHelloHash")
	}
}

func TestJA4PlusBuildTagIsolation(t *testing.T) {
	tx := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			NegotiatedVersion:  "TLS 1.3",
			NegotiatedCipherID: 0x1302,
			ALPN:               "h2",
			ServerExtensions:   []uint16{43, 51},
			Certificates:       []model.CertInfo{{Subject: "CN=a", Issuer: "CN=b", SANs: []string{"a"}}},
		},
	}
	res := ComputeJA4Plus(tx)
	if JA4PlusEnabled {
		if res["ja4s"] == "" || res["ja4x"] == "" {
			t.Fatalf("expected JA4S and JA4X under ja4plus_noncommercial tag, got %+v", res)
		}
	} else {
		if res != nil {
			t.Fatalf("expected nil JA4Plus in default Apache-2.0 build, got %+v", res)
		}
	}
}
