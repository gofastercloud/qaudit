package tlsraw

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
	"math/big"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

func testCACert(t *testing.T, name pkix.Name) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               name,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func buildTestTLS13CertReq(ctx []byte, sigSchemes []uint16, rawDNs [][]byte) []byte {
	var exts []byte
	if len(sigSchemes) > 0 {
		var sigExt []byte
		sigExt = binary.BigEndian.AppendUint16(sigExt, uint16(len(sigSchemes)*2))
		for _, s := range sigSchemes {
			sigExt = binary.BigEndian.AppendUint16(sigExt, s)
		}
		exts = binary.BigEndian.AppendUint16(exts, ExtSignatureAlgorithms)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(sigExt)))
		exts = append(exts, sigExt...)
	}
	if len(rawDNs) > 0 {
		var dnList []byte
		for _, dn := range rawDNs {
			dnList = binary.BigEndian.AppendUint16(dnList, uint16(len(dn)))
			dnList = append(dnList, dn...)
		}
		var caExt []byte
		caExt = binary.BigEndian.AppendUint16(caExt, uint16(len(dnList)))
		caExt = append(caExt, dnList...)

		exts = binary.BigEndian.AppendUint16(exts, ExtCertificateAuthorities)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(caExt)))
		exts = append(exts, caExt...)
	}

	var body []byte
	body = append(body, byte(len(ctx)))
	body = append(body, ctx...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	return body
}

func buildTestTLS12CertReq(certTypes []byte, sigSchemes []uint16, rawDNs [][]byte) []byte {
	var body []byte
	body = append(body, byte(len(certTypes)))
	body = append(body, certTypes...)

	body = binary.BigEndian.AppendUint16(body, uint16(len(sigSchemes)*2))
	for _, s := range sigSchemes {
		body = binary.BigEndian.AppendUint16(body, s)
	}

	var dnList []byte
	for _, dn := range rawDNs {
		dnList = binary.BigEndian.AppendUint16(dnList, uint16(len(dn)))
		dnList = append(dnList, dn...)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(dnList)))
	body = append(body, dnList...)
	return body
}

func TestParseCertificateRequest_TLS13HandshakeAndPHA(t *testing.T) {
	ca1 := testCACert(t, pkix.Name{CommonName: "AEMO B2B Root CA", Organization: []string{"AEMO"}, Country: []string{"AU"}})
	caInternal := testCACert(t, pkix.Name{CommonName: "adcs.corp.internal Issuing CA"})

	// Handshake CertificateRequest (ctxLen == 0)
	hsBody := buildTestTLS13CertReq(nil, []uint16{SigECDSASecp256r1SHA256, SigMLDSA87}, [][]byte{ca1.RawIssuer, caInternal.RawIssuer})
	aud, err := ParseCertificateRequest(hsBody)
	if err != nil {
		t.Fatalf("ParseCertificateRequest(hs) error = %v", err)
	}
	if aud.PostHandshakeAuth {
		t.Fatalf("expected PostHandshakeAuth=false for ctxLen==0")
	}
	if !aud.PQCSigAccepted {
		t.Fatalf("expected PQCSigAccepted=true for SigMLDSA87")
	}
	if !aud.InternalCADisclosed {
		t.Fatalf("expected InternalCADisclosed=true for .internal CA")
	}
	if len(aud.AuthorityDNs) != 2 || aud.AuthorityDNs[0] != ca1.Subject.String() {
		t.Fatalf("unexpected AuthorityDNs: %v", aud.AuthorityDNs)
	}

	// Post-Handshake Auth CertificateRequest (ctxLen > 0)
	phaBody := buildTestTLS13CertReq([]byte{0x01, 0x02, 0x03, 0x04}, []uint16{SigECDSASecp384r1SHA384}, [][]byte{ca1.RawIssuer})
	phaAud, err := ParseCertificateRequest(phaBody)
	if err != nil {
		t.Fatalf("ParseCertificateRequest(pha) error = %v", err)
	}
	if !phaAud.PostHandshakeAuth {
		t.Fatalf("expected PostHandshakeAuth=true when ctxLen>0")
	}
}

func TestParseTLS12CertificateRequest(t *testing.T) {
	ca1 := testCACert(t, pkix.Name{CommonName: "NPP FMI Root CA", Organization: []string{"NPPA"}, Country: []string{"AU"}})
	caCorp := testCACert(t, pkix.Name{CommonName: "corp-ca.local"})

	body := buildTestTLS12CertReq(
		[]byte{1, 64},
		[]uint16{SigECDSASecp256r1SHA256, 0x0401, SigMLDSA87},
		[][]byte{ca1.RawIssuer, caCorp.RawIssuer},
	)
	aud, err := ParseTLS12CertificateRequest(body)
	if err != nil {
		t.Fatalf("ParseTLS12CertificateRequest error = %v", err)
	}
	if len(aud.SignatureSchemes) != 3 {
		t.Fatalf("expected 3 signature schemes, got %d", len(aud.SignatureSchemes))
	}
	if !aud.WeakSigAccepted {
		t.Fatalf("expected WeakSigAccepted=true for rsa_pkcs1_sha256 (0x0401)")
	}
	if !aud.PQCSigAccepted {
		t.Fatalf("expected PQCSigAccepted=true for SigMLDSA87")
	}
	if !aud.InternalCADisclosed {
		t.Fatalf("expected InternalCADisclosed=true for .local CA")
	}
	if !slices.Contains(aud.AuthorityDNs, ca1.Subject.String()) {
		t.Fatalf("expected CA DN %q in %v", ca1.Subject.String(), aud.AuthorityDNs)
	}
}

func TestSignatureSchemeNameStandardSchemes(t *testing.T) {
	cases := map[uint16]string{
		0x0403: "ecdsa_secp256r1_sha256",
		0x0503: "ecdsa_secp384r1_sha384",
		0x0603: "ecdsa_secp521r1_sha512",
		0x0804: "rsa_pss_rsae_sha256",
		0x0805: "rsa_pss_rsae_sha384",
		0x0806: "rsa_pss_rsae_sha512",
		0x0809: "rsa_pss_pss_sha256",
		0x080A: "rsa_pss_pss_sha384",
		0x080B: "rsa_pss_pss_sha512",
		0x0401: "rsa_pkcs1_sha256",
		0x0501: "rsa_pkcs1_sha384",
		0x0601: "rsa_pkcs1_sha512",
		0x0201: "rsa_pkcs1_sha1",
		0x0203: "ecdsa_sha1",
		0x0807: "ed25519",
		0x0808: "ed448",
		0x0904: "mldsa44",
		0x0905: "mldsa65",
		0x0906: "mldsa87",
	}
	for id, want := range cases {
		if got := SignatureSchemeName(id); got != want {
			t.Errorf("SignatureSchemeName(0x%04X) = %q, want %q", id, got, want)
		}
	}
}

func TestLiveLoopbackMTLS_TLS12AndTLS13(t *testing.T) {
	serverCert := selfSignedCert(t, "b2b.aemo.example.au")
	ca1 := testCACert(t, pkix.Name{CommonName: "AEMO B2B Root CA", Organization: []string{"AEMO"}, Country: []string{"AU"}})
	ca2 := testCACert(t, pkix.Name{CommonName: "NPP FMI Root CA", Organization: []string{"NPPA"}, Country: []string{"AU"}})

	pool := x509.NewCertPool()
	pool.AddCert(ca1)
	pool.AddCert(ca2)

	tests := []struct {
		name         string
		minVer       uint16
		maxVer       uint16
		clientAuth   tls.ClientAuthType
		wantReq      bool
		wantRequired bool
		wantCADNs    bool
	}{
		{
			name:         "TLS13_RequireAndVerifyClientCert",
			minVer:       tls.VersionTLS13,
			maxVer:       tls.VersionTLS13,
			clientAuth:   tls.RequireAndVerifyClientCert,
			wantReq:      true,
			wantRequired: true,
			wantCADNs:    true,
		},
		{
			name:         "TLS13_RequestClientCert",
			minVer:       tls.VersionTLS13,
			maxVer:       tls.VersionTLS13,
			clientAuth:   tls.RequestClientCert,
			wantReq:      true,
			wantRequired: false,
			wantCADNs:    true,
		},
		{
			name:         "TLS13_NoClientCert",
			minVer:       tls.VersionTLS13,
			maxVer:       tls.VersionTLS13,
			clientAuth:   tls.NoClientCert,
			wantReq:      false,
			wantRequired: false,
			wantCADNs:    false,
		},
		{
			name:         "TLS12_RequireAndVerifyClientCert",
			minVer:       tls.VersionTLS12,
			maxVer:       tls.VersionTLS12,
			clientAuth:   tls.RequireAndVerifyClientCert,
			wantReq:      true,
			wantRequired: true,
			wantCADNs:    true,
		},
		{
			name:         "TLS12_RequestClientCert",
			minVer:       tls.VersionTLS12,
			maxVer:       tls.VersionTLS12,
			clientAuth:   tls.RequestClientCert,
			wantReq:      true,
			wantRequired: false,
			wantCADNs:    true,
		},
		{
			name:         "TLS12_NoClientCert",
			minVer:       tls.VersionTLS12,
			maxVer:       tls.VersionTLS12,
			clientAuth:   tls.NoClientCert,
			wantReq:      false,
			wantRequired: false,
			wantCADNs:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tls.Config{
				Certificates: []tls.Certificate{serverCert},
				MinVersion:   tc.minVer,
				MaxVersion:   tc.maxVer,
				ClientAuth:   tc.clientAuth,
			}
			if tc.wantCADNs {
				cfg.ClientCAs = pool
			}

			ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
				Timeout:       2 * time.Second,
				SkipMiddlebox: true,
				SkipSNICheck:  true,
				KeyRing:       kr,
				Slabs:         iobuf.NewSlabPool(),
			})

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			tx, err := prober.Probe(ctx, model.Target{
				IP:        host,
				FQDN:      "b2b.aemo.example.au",
				Port:      uint16(port),
				Transport: model.TransportTLS,
				SNI:       "b2b.aemo.example.au",
			})
			if err != nil {
				t.Fatalf("Probe() error = %v", err)
			}
			if len(tx.Errors) > 0 {
				t.Fatalf("unexpected tx.Errors: %v", tx.Errors)
			}
			if len(tx.Certificates) == 0 {
				t.Fatalf("expected server certificates to be captured even when mTLS rejects unauthenticated client")
			}
			if tx.MTLSClientCertRequested != tc.wantReq {
				t.Fatalf("MTLSClientCertRequested = %v, want %v", tx.MTLSClientCertRequested, tc.wantReq)
			}
			if tx.MTLSClientCertRequired != tc.wantRequired {
				t.Fatalf("MTLSClientCertRequired = %v, want %v", tx.MTLSClientCertRequired, tc.wantRequired)
			}
			if tc.wantCADNs {
				if !slices.Contains(tx.MTLSAcceptableCADNs, ca1.Subject.String()) || !slices.Contains(tx.MTLSAcceptableCADNs, ca2.Subject.String()) {
					t.Fatalf("expected CA DNs %q and %q in %v", ca1.Subject.String(), ca2.Subject.String(), tx.MTLSAcceptableCADNs)
				}
				if len(tx.MTLSClientSigAlgs) == 0 {
					t.Fatalf("expected non-empty MTLSClientSigAlgs")
				}
			} else if len(tx.MTLSAcceptableCADNs) != 0 {
				t.Fatalf("expected empty MTLSAcceptableCADNs, got %v", tx.MTLSAcceptableCADNs)
			}
		})
	}
}

func TestProbeTLS13PostHandshakeAuth_NegativeControl(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "no-pha.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		ClientAuth:       tls.NoClientCert,
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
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

	dialer, err := transport.NewUltraFastDialer(transport.DefaultDialOptions())
	if err != nil {
		t.Fatal(err)
	}
	prober := NewProber(dialer, ProbeOptions{Timeout: 500 * time.Millisecond})
	aud, err := prober.ProbeTLS13PostHandshakeAuth(context.Background(), ln.Addr().String(), "", "no-pha.local")
	if err != nil {
		t.Fatalf("ProbeTLS13PostHandshakeAuth: %v", err)
	}
	if aud != nil {
		t.Fatalf("expected nil CertificateRequestAudit for NoClientCert server, got %+v", aud)
	}
}
