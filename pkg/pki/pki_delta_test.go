package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func TestSafeAIABlocksMetadata_SPIFFESVID_IDNA2008(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spiffeURI, _ := url.Parse("spiffe://prod.mesh/ns/payments/sa/api")
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "spiffe-workload"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{spiffeURI},
		IssuingCertificateURL: []string{"http://169.254.169.254/ca.crt", "http://127.0.0.1:9/ca.crt"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)

	ok, uri := IsSPIFFESVID(cert)
	if !ok || uri != "spiffe://prod.mesh/ns/payments/sa/api" {
		t.Fatalf("expected SPIFFE SVID detection, got ok=%v uri=%q", ok, uri)
	}
	if v := ValidateSPIFFESVIDLeaf(cert); len(v) != 0 {
		t.Fatalf("expected zero SPIFFE violations, got %v", v)
	}

	chain, warns := FetchAIAChain(context.Background(), cert, AIAChaseOptions{Timeout: 500 * time.Millisecond})
	if len(chain) != 0 || len(warns) == 0 {
		t.Fatalf("expected metadata/loopback AIA URLs to be blocked by SSRF policy, chain=%d warns=%v", len(chain), warns)
	}

	// Non-transitional UTS #46 IDNA2008: preserves Eszett ß instead of flattening to "ss"
	ascii, err := NormalizeIDNA2008("straße.example")
	if err != nil || ascii != "xn--strae-oqa.example" {
		t.Fatalf("expected non-transitional punycode xn--strae-oqa.example, got %q err=%v", ascii, err)
	}
}
