package governance_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/lab"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
)

func TestValidateCycloneDX17JSON_Comprehensive(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	results := buildComprehensiveScanResults(now)

	var buf bytes.Buffer
	opts := governance.CBOMOptions{
		ToolVersion: "0.3.1-test",
		TLP:         cdx.TLPClassificationClear,
	}
	if err := governance.WriteCycloneDX17(&buf, opts, results...); err != nil {
		t.Fatalf("WriteCycloneDX17() error = %v", err)
	}
	if err := governance.ValidateCycloneDX17JSON(buf.Bytes()); err != nil {
		t.Fatalf("ValidateCycloneDX17JSON() failed:\n%v", err)
	}
}

func TestValidateCycloneDX17_LabEndToEndAndXMLRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	harness, err := lab.Start(ctx, lab.Config{})
	if err != nil {
		t.Fatalf("lab.Start: %v", err)
	}
	defer harness.Close()

	if eps := harness.Endpoints(); len(eps) != 12 {
		t.Fatalf("expected 12 lab endpoints, got %d", len(eps))
	}

	targets, err := engine.ExpandTargets(ctx, harness.TargetURIs(), nil, nil)
	if err != nil {
		t.Fatalf("ExpandTargets: %v", err)
	}

	scanner, err := engine.NewScanner(engine.Config{
		Timeout: 2 * time.Second,
		Offline: true,
	})
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}
	defer scanner.Close()

	results := make([]model.ScanResult, 0, len(targets))
	for _, tgt := range targets {
		results = append(results, scanner.ScanTarget(ctx, tgt))
	}

	opts := governance.CBOMOptions{
		ToolVersion: "0.3.1-test",
		TLP:         cdx.TLPClassificationClear,
	}

	var jsonBuf bytes.Buffer
	if err := governance.WriteCycloneDX17(&jsonBuf, opts, results...); err != nil {
		t.Fatalf("WriteCycloneDX17: %v", err)
	}
	if err := governance.ValidateCycloneDX17JSON(jsonBuf.Bytes()); err != nil {
		t.Fatalf("ValidateCycloneDX17JSON(lab) failed:\n%v", err)
	}

	var xmlBuf bytes.Buffer
	if err := governance.WriteCycloneDX17XML(&xmlBuf, opts, results...); err != nil {
		t.Fatalf("WriteCycloneDX17XML: %v", err)
	}
	assertNoDeprecatedXMLTags(t, xmlBuf.Bytes())

	decoded := decodeBOM(t, cdx.BOMFileFormatXML, xmlBuf.Bytes())
	assertLabXMLInvariants(t, decoded)
}

func assertLabXMLInvariants(t *testing.T, bom *cdx.BOM) {
	t.Helper()
	if bom.Components == nil || len(*bom.Components) == 0 {
		t.Fatal("decoded XML BOM has no components")
	}

	curvesSeen := make(map[string]bool)
	var tlsVersions []string
	var octetIdentifiers []string
	var combiners []string

	for _, c := range *bom.Components {
		if c.CryptoProperties == nil {
			continue
		}
		if ap := c.CryptoProperties.AlgorithmProperties; ap != nil {
			if ap.EllipticCurve != "" {
				curvesSeen[ap.EllipticCurve] = true
			}
			if ap.Primitive == cdx.CryptoPrimitiveCombiner {
				combiners = append(combiners, c.BOMRef)
				if ap.AlgorithmFamily == "Hybrid-KEM" || ap.AlgorithmFamily != "" {
					t.Errorf("combiner %q has unexpected algorithmFamily %q", c.BOMRef, ap.AlgorithmFamily)
				}
			}
		}
		if pp := c.CryptoProperties.ProtocolProperties; pp != nil {
			if pp.Type == cdx.CryptoProtocolTypeTLS && pp.Version != "" {
				tlsVersions = append(tlsVersions, pp.Version)
				if strings.HasPrefix(pp.Version, "TLS ") || strings.HasPrefix(pp.Version, "TLSv") {
					t.Errorf("TLS protocol %q has non-bare version %q", c.BOMRef, pp.Version)
				}
			}
			if pp.CipherSuites != nil {
				for _, cs := range *pp.CipherSuites {
					if cs.Identifiers != nil {
						for _, id := range *cs.Identifiers {
							octetIdentifiers = append(octetIdentifiers, id)
							if len(id) != 4 || !strings.HasPrefix(id, "0x") {
								t.Errorf("cipherSuite %q identifier %q is not a two-hex-digit 0xXX octet", cs.Name, id)
							}
						}
					}
				}
			}
		}
	}

	for _, wantCurve := range []string{"other/Curve25519", "nist/P-256"} {
		if !curvesSeen[wantCurve] {
			t.Errorf("expected ellipticCurve %q in lab XML CBOM; got %v", wantCurve, curvesSeen)
		}
	}
	if len(combiners) == 0 {
		t.Error("expected at least one combiner component in lab XML CBOM")
	}
	if len(tlsVersions) == 0 {
		t.Error("expected at least one TLS version in lab XML CBOM")
	}
	if len(octetIdentifiers) == 0 {
		t.Error("expected at least one hex octet cipher suite identifier in lab XML CBOM")
	}
}

func TestCycloneDX17_RegistryEnumsAndCombiners(t *testing.T) {
	curveCases := []struct {
		in   string
		want string
	}{
		{"P-256", "nist/P-256"},
		{"secp256r1", "nist/P-256"},
		{"P-384", "nist/P-384"},
		{"secp384r1", "nist/P-384"},
		{"P-521", "nist/P-521"},
		{"secp521r1", "nist/P-521"},
		{"X25519", "other/Curve25519"},
		{"Curve25519", "other/Curve25519"},
		{"Ed25519", "other/Ed25519"},
		{"X448", "other/Curve448"},
		{"Curve448", "other/Curve448"},
		{"Ed448", "other/Ed448"},
		{"X25519MLKEM768", ""},
	}
	for _, tc := range curveCases {
		if got := model.ClosedEllipticCurveEnum(tc.in); got != tc.want {
			t.Errorf("ClosedEllipticCurveEnum(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	familyCases := []struct {
		in   string
		want string
	}{
		{"X25519MLKEM768", ""},
		{"SecP256r1MLKEM768", ""},
		{"SecP384r1MLKEM1024", ""},
		{"mlkem768x25519-sha256", ""},
		{"ML-KEM-768", "ML-KEM"},
		{"ML-DSA-65", "ML-DSA"},
		{"SLH-DSA-SHA2-128s", "SLH-DSA"},
		{"ECDSA", "ECDSA"},
		{"Ed25519", "EdDSA"},
		{"X25519", "ECDH"},
		{"AES-256-GCM", "AES"},
		{"ChaCha20-Poly1305", "ChaCha20"},
		{"3DES", "3DES"},
		{"RC4", "RC4"},
		{"ffdhe2048", "FFDH"},
		{"SHA-256", "SHA-2"},
		{"SHA-384", "SHA-2"},
		{"SHA-512", "SHA-2"},
		{"SHA-1", "SHA-1"},
		{"RSA-PSS", "RSASSA-PSS"},
		{"SHA256WithRSA", "RSASSA-PKCS1"},
		{"RSA-OAEP", "RSAES-OAEP"},
		{"RSA", ""},
		{"sntrup761", ""},
		{"Kyber768", ""},
	}
	for _, tc := range familyCases {
		if got := model.InferAlgorithmFamily(tc.in); got != tc.want {
			t.Errorf("InferAlgorithmFamily(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Verify SSH mlkem768x25519-sha256 combiner + dependencies + TLS cipher suite hash/octets.
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	results := buildComprehensiveScanResults(now)
	var buf bytes.Buffer
	if err := governance.WriteCycloneDX17(&buf, governance.CBOMOptions{ToolVersion: "0.3.1-test"}, results...); err != nil {
		t.Fatalf("WriteCycloneDX17: %v", err)
	}
	if err := governance.ValidateCycloneDX17JSON(buf.Bytes()); err != nil {
		t.Fatalf("ValidateCycloneDX17JSON: %v", err)
	}
	bom := decodeBOM(t, cdx.BOMFileFormatJSON, buf.Bytes())
	depByRef := make(map[string]cdx.Dependency)
	for _, d := range *bom.Dependencies {
		depByRef[d.Ref] = d
	}
	sshComb := depByRef["alg:mlkem768x25519-sha256"]
	if sshComb.Dependencies == nil || !slices.Contains(*sshComb.Dependencies, "alg:X25519") || !slices.Contains(*sshComb.Dependencies, "alg:ML-KEM-768") {
		t.Errorf("SSH hybrid combiner dependencies = %v, want alg:X25519 and alg:ML-KEM-768", sshComb.Dependencies)
	}

	// Verify XML round-trip of comprehensive results includes nist/P-384, nist/P-256, and other/Curve25519.
	var xmlBuf bytes.Buffer
	if err := governance.WriteCycloneDX17XML(&xmlBuf, governance.CBOMOptions{ToolVersion: "0.3.1-test"}, results...); err != nil {
		t.Fatalf("WriteCycloneDX17XML: %v", err)
	}
	xmlBOM := decodeBOM(t, cdx.BOMFileFormatXML, xmlBuf.Bytes())
	xmlCurves := make(map[string]bool)
	for _, c := range *xmlBOM.Components {
		if c.CryptoProperties != nil && c.CryptoProperties.AlgorithmProperties != nil && c.CryptoProperties.AlgorithmProperties.EllipticCurve != "" {
			xmlCurves[c.CryptoProperties.AlgorithmProperties.EllipticCurve] = true
		}
	}
	for _, wantCurve := range []string{"other/Curve25519", "nist/P-256", "nist/P-384"} {
		if !xmlCurves[wantCurve] {
			t.Errorf("expected ellipticCurve %q in comprehensive XML CBOM; got %v", wantCurve, xmlCurves)
		}
	}
}
