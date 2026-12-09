package governance_test

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
)

func buildComprehensiveScanResults(now time.Time) []model.ScanResult {
	tlsHybrid := model.ScanResult{
		Target: model.Target{
			FQDN:      "pqc-hybrid.example.com",
			IP:        "198.51.100.10",
			Port:      443,
			Transport: model.TransportTLS,
		},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion:     "TLS 1.3",
				SupportedVersions:     []string{"TLS 1.3"},
				NegotiatedCipher:      "TLS_AES_256_GCM_SHA384",
				NegotiatedCipherID:    0x1302,
				NegotiatedGroup:       "X25519MLKEM768",
				PQCSupportedGroups:    []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"},
				MLDSASignatureSchemes: []string{"ML-DSA-65", "ML-DSA-87"},
				Certificates: []model.CertInfo{
					{
						Index:              0,
						SHA256:             "1111111111111111111111111111111111111111111111111111111111111111",
						SPKISHA256:         "2222222222222222222222222222222222222222222222222222222222222222",
						Subject:            "CN=pqc-hybrid.example.com",
						Issuer:             "CN=Test Classical Root",
						SerialNumber:       "1001",
						KeyAlgorithm:       "ECDSA",
						Curve:              "P-256",
						KeyBits:            256,
						SignatureAlgorithm: "ECDSA-SHA256",
						SANs:               []string{"pqc-hybrid.example.com"},
						NotBefore:          now.Add(-24 * time.Hour),
						NotAfter:           now.Add(180 * 24 * time.Hour),
					},
				},
			},
		},
		Vulnerabilities: []model.VulnFinding{
			{
				CVEID:            "CVE-2024-0001",
				ComponentName:    "openssl",
				MatchedPURL:      "pkg:generic/openssl@3.0.12",
				SourceName:       "NVD",
				SourceURL:        "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
				VEXState:         "not_affected",
				VEXJustification: "code_not_reachable",
				VEXDetail:        "Vulnerable TLS 1.0 code path disabled",
				CVSSv3:           7.5,
			},
		},
	}

	tlsCSIPAUS := model.ScanResult{
		Target: model.Target{
			FQDN:      "csip-aus.utility.example",
			IP:        "203.0.113.20",
			Port:      443,
			Transport: model.TransportTLS,
		},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion:       "TLS 1.2",
				SupportedVersions:       []string{"TLS 1.2"},
				NegotiatedCipher:        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
				NegotiatedCipherID:      0xC0AE,
				NegotiatedGroup:         "secp256r1",
				CSIPAUSTLSCCM8Supported: true,
				Certificates: []model.CertInfo{
					{
						Index:                0,
						SHA256:               "3333333333333333333333333333333333333333333333333333333333333333",
						SPKISHA256:           "4444444444444444444444444444444444444444444444444444444444444444",
						Subject:              "CN=csip-aus.utility.example",
						Issuer:               "CN=CSIP-AUS Root",
						SerialNumber:         "2002",
						KeyAlgorithm:         "ECDSA",
						Curve:                "P-256",
						KeyBits:              256,
						SignatureAlgorithm:   "ECDSA-SHA256",
						NotBefore:            time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
						NotAfter:             time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
						HardwareModuleType:   "1.3.6.1.4.1.55555.1.2",
						HardwareModuleSerial: "INV-2025-0001",
						IndefiniteValidity:   true,
						LFDI:                 "3E4F45AB31EDFE5B67E343E5E4562E31984E23E5",
						SFDI:                 "167261211391",
					},
				},
			},
		},
	}

	quicRes := model.ScanResult{
		Target: model.Target{
			FQDN:      "quic.example.com",
			IP:        "198.51.100.30",
			Port:      443,
			Transport: model.TransportQUIC,
		},
		Transcript: model.ProtocolTranscript{
			QUIC: &model.QUICTranscript{
				Version:            "QUICv1",
				NegotiatedCipher:   "TLS_AES_128_GCM_SHA256",
				NegotiatedGroup:    "SecP256r1MLKEM768",
				PQCSupportedGroups: []string{"SecP256r1MLKEM768", "X25519"},
				ALPN:               "h3",
				QUICv2Supported:    true,
				Certificates: []model.CertInfo{
					{
						Index:              0,
						SHA256:             "5555555555555555555555555555555555555555555555555555555555555555",
						SPKISHA256:         "6666666666666666666666666666666666666666666666666666666666666666",
						Subject:            "CN=quic.example.com",
						Issuer:             "CN=Test Root",
						SerialNumber:       "3003",
						KeyAlgorithm:       "ECDSA",
						Curve:              "P-256",
						KeyBits:            256,
						SignatureAlgorithm: "ECDSA-SHA256",
						NotBefore:          now.Add(-24 * time.Hour),
						NotAfter:           now.Add(90 * 24 * time.Hour),
					},
				},
			},
		},
	}

	dtlsRes := model.ScanResult{
		Target: model.Target{
			FQDN:      "dtls.example.com",
			IP:        "198.51.100.40",
			Port:      4433,
			Transport: model.TransportDTLS,
		},
		Transcript: model.ProtocolTranscript{
			DTLS: &model.DTLSTranscript{
				NegotiatedVersion: "DTLS 1.2",
				NegotiatedCipher:  "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
				CookieExchange:    true,
				Certificates: []model.CertInfo{
					{
						Index:              0,
						SHA256:             "7777777777777777777777777777777777777777777777777777777777777777",
						SPKISHA256:         "8888888888888888888888888888888888888888888888888888888888888888",
						Subject:            "CN=dtls.example.com",
						Issuer:             "CN=Test Root",
						SerialNumber:       "4004",
						KeyAlgorithm:       "RSA",
						KeyBits:            2048,
						SignatureAlgorithm: "SHA256WithRSA",
						NotBefore:          now.Add(-24 * time.Hour),
						NotAfter:           now.Add(90 * 24 * time.Hour),
					},
				},
			},
		},
	}

	sshRes := model.ScanResult{
		Target: model.Target{
			FQDN:      "ssh.example.com",
			IP:        "198.51.100.50",
			Port:      22,
			Transport: model.TransportSSH,
		},
		Transcript: model.ProtocolTranscript{
			SSH: &model.SSHTranscript{
				Banner:             "SSH-2.0-OpenSSH_9.9",
				KexAlgorithms:      []string{"mlkem768x25519-sha256", "curve25519-sha256"},
				HostKeyAlgorithms:  []string{"ssh-ed25519"},
				EncryptionC2S:      []string{"chacha20-poly1305@openssh.com"},
				PQCKex:             []string{"mlkem768x25519-sha256"},
				StrictKexSupported: true,
			},
		},
	}

	ikeRes := model.ScanResult{
		Target: model.Target{
			FQDN:      "ike.example.com",
			IP:        "198.51.100.60",
			Port:      500,
			Transport: model.TransportIKEv2,
		},
		Transcript: model.ProtocolTranscript{
			IKEv2: &model.IKEv2Transcript{
				ResponderSPI:            "0123456789abcdef",
				ClassicalAcceptedGroups: []string{"ecp256"},
				ADDKEMLKEMSupported:     []string{"ML-KEM-768"},
				SelectedProposal:        "IKE_AES_GCM_16_256/PRF_HMAC_SHA2_256/MODP_2048",
			},
		},
	}

	tlsMTLS := model.ScanResult{
		Target: model.Target{
			FQDN:      "b2b.aemo.example.au",
			IP:        "198.51.100.70",
			Port:      443,
			Transport: model.TransportTLS,
			Tags:      map[string]string{"service_role": "AEMO_MARKET_B2B_GATEWAY"},
		},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion:       "TLS 1.3",
				SupportedVersions:       []string{"TLS 1.3", "TLS 1.2"},
				NegotiatedCipher:        "TLS_AES_256_GCM_SHA384",
				NegotiatedCipherID:      0x1302,
				NegotiatedGroup:         "X25519MLKEM768",
				PQCSupportedGroups:      []string{"X25519MLKEM768"},
				MTLSClientCertRequested: true,
				MTLSClientCertRequired:  true,
				MTLSPostHandshakeAuth:   true,
				MTLSAcceptableCADNs:     []string{"CN=AEMO B2B Root CA,O=AEMO,C=AU", "CN=NPP FMI Root CA,O=NPPA,C=AU"},
				MTLSClientSigAlgs:       []string{"ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"},
				MTLSInternalCADisclosed: false,
				Certificates: []model.CertInfo{
					{
						Index:              0,
						SHA256:             "9999999999999999999999999999999999999999999999999999999999999999",
						SPKISHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
						Subject:            "CN=b2b.aemo.example.au",
						Issuer:             "CN=AEMO B2B Root CA,O=AEMO,C=AU",
						SerialNumber:       "5005",
						KeyAlgorithm:       "ECDSA",
						Curve:              "P-256",
						KeyBits:            256,
						SignatureAlgorithm: "ECDSA-SHA256",
						NotBefore:          now.Add(-24 * time.Hour),
						NotAfter:           now.Add(90 * 24 * time.Hour),
					},
				},
			},
		},
	}

	return []model.ScanResult{tlsHybrid, tlsCSIPAUS, tlsMTLS, quicRes, dtlsRes, sshRes, ikeRes}
}

func TestCBOM172_DeprecationGuard_AllTransportsAndFormats(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	results := buildComprehensiveScanResults(now)

	var govJSONBuf, modelJSONBuf, govXMLBuf bytes.Buffer
	opts := governance.CBOMOptions{
		SpecVersion: "1.6", // must be ignored; always emits 1.7
		ToolVersion: "0.2.0-qa",
		TLP:         cdx.TLPClassificationClear,
	}
	if err := governance.WriteCycloneDX17(&govJSONBuf, opts, results...); err != nil {
		t.Fatalf("governance.WriteCycloneDX17() error = %v", err)
	}
	if err := model.WriteCycloneDX(&modelJSONBuf, "0.2.0-qa", results...); err != nil {
		t.Fatalf("model.WriteCycloneDX() error = %v", err)
	}
	if err := governance.WriteCycloneDX17XML(&govXMLBuf, opts, results...); err != nil {
		t.Fatalf("governance.WriteCycloneDX17XML() error = %v", err)
	}

	// 1. Strict zero-1.6-deprecated-field JSON recursive key walk on BOTH JSON emitters.
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"governance.WriteCycloneDX17", govJSONBuf.Bytes()},
		{"model.WriteCycloneDX", modelJSONBuf.Bytes()},
	} {
		t.Run("JSON/"+tc.name, func(t *testing.T) {
			var rawDoc map[string]any
			if err := json.Unmarshal(tc.data, &rawDoc); err != nil {
				t.Fatalf("json.Unmarshal error = %v", err)
			}
			assertNoDeprecatedJSONKeys(t, "$", rawDoc)
			assertRawJSONAlgorithmQuantumLevels(t, rawDoc)

			decoded := decodeBOM(t, cdx.BOMFileFormatJSON, tc.data)
			assertDecodedBOMInvariants(t, decoded)
		})
	}

	// 2. Strict zero-1.6-deprecated-tag XML inspection + XML decoder round-trip.
	t.Run("XML/governance.WriteCycloneDX17XML", func(t *testing.T) {
		assertNoDeprecatedXMLTags(t, govXMLBuf.Bytes())
		decoded := decodeBOM(t, cdx.BOMFileFormatXML, govXMLBuf.Bytes())
		assertDecodedBOMInvariants(t, decoded)
	})
}

func decodeBOM(t *testing.T, format cdx.BOMFileFormat, data []byte) *cdx.BOM {
	t.Helper()
	var bom cdx.BOM
	dec := cdx.NewBOMDecoder(bytes.NewReader(data), format)
	if err := dec.Decode(&bom); err != nil {
		t.Fatalf("cdx.NewBOMDecoder(%v) error = %v", format, err)
	}
	if bom.SpecVersion != cdx.SpecVersion1_7 {
		t.Errorf("SpecVersion = %q, want %q", bom.SpecVersion, cdx.SpecVersion1_7)
	}
	return &bom
}

func assertNoDeprecatedJSONKeys(t *testing.T, path string, node any) {
	t.Helper()
	forbidden := map[string]bool{
		"curve":                 true,
		"signatureAlgorithmRef": true,
		"subjectPublicKeyRef":   true,
		"cryptoRefArray":        true,
		"certificateExtension":  true,
		"algorithmRef":          true,
	}

	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			childPath := path + "." + k
			if forbidden[k] {
				t.Errorf("forbidden CycloneDX 1.6 key %q found at %s", k, childPath)
			}
			assertNoDeprecatedJSONKeys(t, childPath, child)
		}
	case []any:
		for i, elem := range v {
			assertNoDeprecatedJSONKeys(t, path+"[]", elem)
			_ = i
		}
	}
}

func assertRawJSONAlgorithmQuantumLevels(t *testing.T, rawDoc map[string]any) {
	t.Helper()
	compsRaw, ok := rawDoc["components"].([]any)
	if !ok || len(compsRaw) == 0 {
		t.Fatalf("expected non-empty components array in raw JSON")
	}
	algCount := 0
	for _, item := range compsRaw {
		comp, ok := item.(map[string]any)
		if !ok {
			continue
		}
		cp, ok := comp["cryptoProperties"].(map[string]any)
		if !ok {
			continue
		}
		if cp["assetType"] != "algorithm" {
			continue
		}
		algCount++
		ap, ok := cp["algorithmProperties"].(map[string]any)
		if !ok {
			t.Errorf("algorithm component %v missing algorithmProperties", comp["bom-ref"])
			continue
		}
		if _, exists := ap["nistQuantumSecurityLevel"]; !exists {
			t.Errorf("algorithm component %v missing explicit nistQuantumSecurityLevel key in raw JSON (even if 0)", comp["bom-ref"])
		}
	}
	if algCount == 0 {
		t.Fatalf("expected at least one algorithm component in raw JSON")
	}
}

func assertNoDeprecatedXMLTags(t *testing.T, xmlBytes []byte) {
	t.Helper()
	forbiddenTags := map[string]bool{
		"curve":                 true,
		"signatureAlgorithmRef": true,
		"subjectPublicKeyRef":   true,
		"cryptoRefArray":        true,
		"algorithmRef":          true,
	}

	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	var stack []string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("xml.Decoder error = %v", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			name := el.Name.Local
			if forbiddenTags[name] {
				t.Errorf("forbidden CycloneDX 1.6 XML tag <%s> found (path: %s)", name, strings.Join(stack, "/"))
			}
			if name == "certificateExtension" {
				parent := ""
				if len(stack) > 0 {
					parent = stack[len(stack)-1]
				}
				if parent != "certificateExtensions" {
					t.Errorf("singular <certificateExtension> found outside <certificateExtensions> (parent=%q)", parent)
				}
			}
			stack = append(stack, name)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func assertDecodedBOMInvariants(t *testing.T, bom *cdx.BOM) {
	t.Helper()
	if bom.Components == nil || len(*bom.Components) == 0 {
		t.Fatalf("expected non-empty Components")
	}
	if bom.Vulnerabilities == nil || len(*bom.Vulnerabilities) == 0 {
		t.Fatalf("expected non-empty Vulnerabilities (VEX records)")
	}

	compByRef := make(map[string]cdx.Component)
	var protocolRefs []string
	var hybridRefs []string

	rfc10024Hybrids := map[string]bool{
		"X25519MLKEM768":    true,
		"SecP256r1MLKEM768": true,
		"SecP384r1MLKEM1024": true,
	}

	for _, c := range *bom.Components {
		if c.BOMRef != "" {
			compByRef[c.BOMRef] = c
		}
		if c.CryptoProperties == nil {
			continue
		}
		switch c.CryptoProperties.AssetType {
		case cdx.CryptoAssetTypeAlgorithm:
			ap := c.CryptoProperties.AlgorithmProperties
			if ap == nil {
				t.Errorf("algorithm %q has nil AlgorithmProperties", c.BOMRef)
				continue
			}
			if ap.NistQuantumSecurityLevel == nil {
				t.Errorf("algorithm %q has nil NistQuantumSecurityLevel", c.BOMRef)
			}
			if rfc10024Hybrids[c.Name] {
				if ap.Primitive != cdx.CryptoPrimitiveCombiner {
					t.Errorf("RFC 10024 hybrid %q (%s) primitive = %q, want %q", c.BOMRef, c.Name, ap.Primitive, cdx.CryptoPrimitiveCombiner)
				}
				hybridRefs = append(hybridRefs, c.BOMRef)
			}
		case cdx.CryptoAssetTypeProtocol:
			protocolRefs = append(protocolRefs, c.BOMRef)
		}
	}

	if len(hybridRefs) != 3 {
		t.Fatalf("expected 3 RFC 10024 hybrid combiner components, got %d (%v)", len(hybridRefs), hybridRefs)
	}
	if len(protocolRefs) < 5 {
		t.Fatalf("expected at least 5 protocol components (TLSx2, QUIC, DTLS, SSH, IKEv2), got %d", len(protocolRefs))
	}

	if bom.Dependencies == nil {
		t.Fatalf("expected non-nil bom.Dependencies")
	}
	depByRef := make(map[string]cdx.Dependency)
	for _, d := range *bom.Dependencies {
		depByRef[d.Ref] = d
	}

	// Verify each RFC 10024 combiner has dependsOn edges to both a classical ECDHE/key-agree and an ML-KEM child.
	for _, href := range hybridRefs {
		dep, ok := depByRef[href]
		if !ok || dep.Dependencies == nil || len(*dep.Dependencies) < 2 {
			t.Errorf("hybrid combiner %q missing dependsOn edges to classical + ML-KEM children: %+v", href, dep)
			continue
		}
		var hasClassical, hasMLKEM bool
		for _, childRef := range *dep.Dependencies {
			child, exists := compByRef[childRef]
			if !exists || child.CryptoProperties == nil || child.CryptoProperties.AlgorithmProperties == nil {
				continue
			}
			prim := child.CryptoProperties.AlgorithmProperties.Primitive
			if prim == cdx.CryptoPrimitiveKEM && strings.Contains(strings.ToUpper(child.Name), "ML-KEM") {
				hasMLKEM = true
			}
			if prim == cdx.CryptoPrimitiveKeyAgree {
				hasClassical = true
			}
		}
		if !hasClassical || !hasMLKEM {
			t.Errorf("hybrid combiner %q children = %v: hasClassical=%v hasMLKEM=%v", href, *dep.Dependencies, hasClassical, hasMLKEM)
		}
	}

	// Verify TLS hybrid protocol component separates dependsOn (negotiated) from provides (advertised).
	tlsProtoDep, ok := depByRef["protocol:tls:pqc-hybrid.example.com:443"]
	if !ok {
		t.Fatalf("missing dependency entry for TLS hybrid protocol component")
	}
	if tlsProtoDep.Dependencies == nil || len(*tlsProtoDep.Dependencies) == 0 {
		t.Errorf("TLS hybrid protocol missing dependsOn (negotiated) refs")
	}
	if tlsProtoDep.Provides == nil || len(*tlsProtoDep.Provides) == 0 {
		t.Errorf("TLS hybrid protocol missing provides (advertised) refs")
	} else {
		depSet := make(map[string]bool)
		if tlsProtoDep.Dependencies != nil {
			for _, r := range *tlsProtoDep.Dependencies {
				depSet[r] = true
			}
		}
		for _, p := range *tlsProtoDep.Provides {
			if depSet[p] {
				t.Errorf("protocol ref %q appears in both dependsOn and provides", p)
			}
		}
	}
}
