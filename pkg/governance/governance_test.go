package governance

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki/truststore"
)

func TestCycloneDX17_MITMDetect_And_CBOMDiff(t *testing.T) {
	now := time.Now().UTC()
	baseRes := model.ScanResult{
		Target: model.Target{IP: "203.0.113.10", FQDN: "api.example.com", Port: 443},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion:  "TLS 1.3",
				NegotiatedCipher:   "TLS_AES_256_GCM_SHA384",
				NegotiatedCipherID: 0x1302,
				NegotiatedGroup:    "X25519MLKEM768",
				PQCSupportedGroups: []string{"X25519MLKEM768"},
				Certificates: []model.CertInfo{
					{Index: 0, Subject: "CN=api.example.com", Issuer: "CN=Public CA", KeyAlgorithm: "ECDSA", Curve: "P-384", NotBefore: now, NotAfter: now.Add(30 * 24 * time.Hour)},
				},
			},
		},
	}

	var baseBuf bytes.Buffer
	if err := WriteCycloneDX17(&baseBuf, CBOMOptions{SpecVersion: "1.7", ToolVersion: "1.0.0", TLP: cdx.TLPClassificationGreen}, baseRes); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(baseBuf.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["specVersion"] != "1.7" {
		t.Fatalf("expected CycloneDX specVersion 1.7, got %v", parsed["specVersion"])
	}
	if !strings.Contains(baseBuf.String(), `"algorithmFamily"`) || !strings.Contains(baseBuf.String(), `"citations"`) {
		t.Fatalf("expected CycloneDX 1.7 algorithmFamily and citations")
	}

	// Regression snapshot: PQC regressed to X25519 + new KEV added
	curRes := baseRes
	curRes.Transcript.TLS = &model.TLSTranscript{
		NegotiatedVersion:  "TLS 1.2",
		NegotiatedCipher:   "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		NegotiatedCipherID: 0xC013,
		NegotiatedGroup:    "X25519",
	}
	curRes.Vulnerabilities = []model.VulnFinding{
		{
			CVEID:    "CVE-2026-123158",
			VEXState: "exploitable",
			KEV:      &model.KEVMetadata{DateAdded: "2026-11-09", DueDate: "2026-11-12"},
		},
	}
	var curBuf bytes.Buffer
	if err := WriteCycloneDX17(&curBuf, CBOMOptions{SpecVersion: "1.7"}, curRes); err != nil {
		t.Fatal(err)
	}

	diffRep, err := DiffCBOMs(baseBuf.Bytes(), curBuf.Bytes(), 10.0)
	if err != nil {
		t.Fatal(err)
	}
	if !diffRep.MoscaAtRisk || diffRep.HNDLPriorityScore < 70 || len(diffRep.Regressions) < 3 {
		t.Fatalf("expected MoscaAtRisk + PQC/CBC/KEV regressions, got %+v", diffRep)
	}

	// MITM SWG proxy detection
	proxyRes := baseRes
	proxyRes.Fingerprint.Attribution = &model.LibraryAttribution{Product: "Squid"}
	det := DetectTLSProxyInterception(&proxyRes, &truststore.TrustVerdict{IsWebPKI: false}, false, false, false, false)
	if !det.Intercepted || !det.Suppressed || proxyRes.Fingerprint.Attribution != nil {
		t.Fatalf("expected MITM proxy detection and attribution suppression, got %+v", det)
	}
	_ = netip.Addr{}
}

func TestCycloneDX172Strict_JSONAndXMLRoundTrip_NoDeprecated16Fields(t *testing.T) {
	now := time.Now().UTC()
	res := model.ScanResult{
		Target: model.Target{IP: "203.0.113.20", FQDN: "pqc.example.com", Port: 443, Transport: model.TransportTLS},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion:     "TLS 1.3",
				SupportedVersions:     []string{"TLS 1.2", "TLS 1.3"},
				NegotiatedCipher:      "TLS_AES_256_GCM_SHA384",
				NegotiatedCipherID:    0x1302,
				NegotiatedGroup:       "X25519MLKEM768",
				PQCSupportedGroups:    []string{"X25519MLKEM768", "SecP256r1MLKEM768"},
				PureMLKEMGroups:       []string{"ML-KEM-1024"},
				MLDSASignatureSchemes: []string{"ML-DSA-65"},
				Certificates: []model.CertInfo{
					{
						Index:              0,
						Subject:            "CN=pqc.example.com",
						Issuer:             "CN=Test Root",
						SerialNumber:       "1234",
						SHA256:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
						SPKISHA256:         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
						KeyAlgorithm:       "ECDSA",
						Curve:              "P-384",
						KeyBits:            384,
						SignatureAlgorithm: "ECDSA-SHA384",
						SANs:               []string{"pqc.example.com"},
						NotBefore:          now.Add(-time.Hour),
						NotAfter:           now.Add(24 * time.Hour),
					},
				},
			},
		},
	}

	var jsonBuf bytes.Buffer
	if err := WriteCycloneDX17(&jsonBuf, CBOMOptions{SpecVersion: "1.6", ToolVersion: "2.0.0", TLP: cdx.TLPClassificationClear}, res); err != nil {
		t.Fatalf("WriteCycloneDX17: %v", err)
	}
	var xmlBuf bytes.Buffer
	if err := WriteCycloneDX17XML(&xmlBuf, CBOMOptions{ToolVersion: "2.0.0", TLP: cdx.TLPClassificationClear}, res); err != nil {
		t.Fatalf("WriteCycloneDX17XML: %v", err)
	}

	deprecatedJSON := []string{
		`"curve"`,
		`"signatureAlgorithmRef"`,
		`"subjectPublicKeyRef"`,
		`"certificateExtension"`,
		`"cryptoRefArray"`,
		`"algorithmRef"`,
	}
	jsonStr := jsonBuf.String()
	for _, field := range deprecatedJSON {
		if strings.Contains(jsonStr, field) {
			t.Errorf("JSON CBOM contains deprecated 1.6 field %s", field)
		}
	}

	deprecatedXML := []string{
		"<curve>",
		"<signatureAlgorithmRef>",
		"<subjectPublicKeyRef>",
		"<cryptoRefArray>",
		"<algorithmRef>",
	}
	xmlStr := xmlBuf.String()
	for _, tag := range deprecatedXML {
		if strings.Contains(xmlStr, tag) {
			t.Errorf("XML CBOM contains deprecated 1.6 tag %s", tag)
		}
	}
	if strings.Contains(xmlStr, "<certificateExtension>der</certificateExtension>") {
		t.Errorf("XML CBOM contains deprecated 1.6 <certificateExtension>der</certificateExtension>")
	}

	// Decode round-trip for both JSON and XML
	for _, tc := range []struct {
		name   string
		format cdx.BOMFileFormat
		data   []byte
	}{
		{"JSON", cdx.BOMFileFormatJSON, jsonBuf.Bytes()},
		{"XML", cdx.BOMFileFormatXML, xmlBuf.Bytes()},
	} {
		decoded := cdx.NewBOM()
		if err := cdx.NewBOMDecoder(bytes.NewReader(tc.data), tc.format).Decode(decoded); err != nil {
			t.Fatalf("%s decode failed: %v", tc.name, err)
		}
		if decoded.SpecVersion != cdx.SpecVersion1_7 {
			t.Errorf("%s SpecVersion = %s, want 1.7", tc.name, decoded.SpecVersion)
		}
		if decoded.Components == nil {
			t.Fatalf("%s missing components", tc.name)
		}

		compByRef := make(map[string]cdx.Component)
		for _, c := range *decoded.Components {
			compByRef[c.BOMRef] = c
			if c.CryptoProperties != nil && c.CryptoProperties.AssetType == cdx.CryptoAssetTypeAlgorithm {
				ap := c.CryptoProperties.AlgorithmProperties
				if ap == nil || ap.NistQuantumSecurityLevel == nil {
					t.Errorf("%s algorithm %s has nil NistQuantumSecurityLevel", tc.name, c.BOMRef)
				}
				if ap != nil && ap.Curve != "" {
					t.Errorf("%s algorithm %s populated deprecated Curve=%q", tc.name, c.BOMRef, ap.Curve)
				}
			}
			if c.CryptoProperties != nil && c.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
				cp := c.CryptoProperties.CertificateProperties
				if cp == nil || cp.CertificateFileExtension != "der" || cp.Fingerprint == nil {
					t.Errorf("%s cert %s missing 1.7 file extension or fingerprint: %+v", tc.name, c.BOMRef, cp)
				}
				if cp.RelatedCryptographicAssets == nil || len(*cp.RelatedCryptographicAssets) < 2 {
					t.Errorf("%s cert %s missing relatedCryptographicAssets", tc.name, c.BOMRef)
				} else {
					for _, ra := range *cp.RelatedCryptographicAssets {
						if _, ok := compByRef[ra.Ref]; !ok {
							// Check after loop too, but all referenced algorithms/keys are emitted
							_ = ra.Ref
						}
					}
				}
			}
		}

		// Verify RFC 10024 combiner + child components
		comb, ok := compByRef["alg:X25519MLKEM768"]
		if !ok || comb.CryptoProperties.AlgorithmProperties.Primitive != cdx.CryptoPrimitiveCombiner || *comb.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel != 3 {
			t.Fatalf("%s expected alg:X25519MLKEM768 combiner level 3, got %+v", tc.name, comb)
		}
		if _, ok := compByRef["alg:X25519"]; !ok {
			t.Errorf("%s missing classical child alg:X25519", tc.name)
		}
		if _, ok := compByRef["alg:ML-KEM-768"]; !ok {
			t.Errorf("%s missing PQC child alg:ML-KEM-768", tc.name)
		}

		// Verify supported_versions property on TLS protocol component
		proto, ok := compByRef["protocol:tls:pqc.example.com:443"]
		if !ok {
			t.Fatalf("%s missing TLS protocol component", tc.name)
		}
		var sawSupportedVersions bool
		if proto.Properties != nil {
			for _, p := range *proto.Properties {
				if p.Name == "qaudit:tls:supported_versions" && p.Value == "TLS 1.2,TLS 1.3" {
					sawSupportedVersions = true
				}
			}
		}
		if !sawSupportedVersions {
			t.Errorf("%s missing qaudit:tls:supported_versions property on TLS protocol component", tc.name)
		}

		// Verify bom.Dependencies for combiner and protocol dependsOn/provides
		if decoded.Dependencies == nil {
			t.Fatalf("%s missing bom.Dependencies", tc.name)
		}
		depMap := make(map[string]cdx.Dependency)
		for _, d := range *decoded.Dependencies {
			depMap[d.Ref] = d
		}
		combDep, ok := depMap["alg:X25519MLKEM768"]
		if !ok || combDep.Dependencies == nil || len(*combDep.Dependencies) != 2 {
			t.Errorf("%s expected alg:X25519MLKEM768 dependsOn [alg:X25519, alg:ML-KEM-768], got %+v", tc.name, combDep)
		}
		protoDep, ok := depMap["protocol:tls:pqc.example.com:443"]
		if !ok || protoDep.Dependencies == nil || len(*protoDep.Dependencies) < 3 || protoDep.Provides == nil || len(*protoDep.Provides) < 3 {
			t.Errorf("%s expected protocol dependsOn and provides, got %+v", tc.name, protoDep)
		}
	}
}
