package cbombridge

import (
	"encoding/json"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/secgraph-contracts/pkg/contracts"
	"github.com/gofastercloud/secgraph-contracts/pkg/validate"
)

func testEntityProfile() contracts.EntityProfile {
	return contracts.EntityProfile{
		SchemaVersion: contracts.SchemaVersion,
		EntityID:      "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		SanctionsAndFOCI: contracts.SanctionsAndFOCI{
			FOCIRiskTier: "LOW",
		},
	}
}

func assertValidFactBundle(t *testing.T, v *validate.Validator, bundle contracts.FactBundle) {
	t.Helper()
	if err := bundle.ValidateSemantic(); err != nil {
		t.Fatalf("bundle.ValidateSemantic() error = %v", err)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("json.Marshal(bundle) error = %v", err)
	}
	if _, err := v.ValidateFactBundle(raw); err != nil {
		t.Fatalf("ValidateFactBundle() error = %v (pointers: %v)", err, validate.JSONPointers(err))
	}
	if err := v.RoundTrip(validate.KindFactBundle, raw); err != nil {
		t.Fatalf("RoundTrip(KindFactBundle) error = %v (pointers: %v)", err, validate.JSONPointers(err))
	}
}

func TestGoldenParity_GF01_HybridTLS13PQC(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	v, err := validate.New()
	if err != nil {
		t.Fatalf("validate.New() error = %v", err)
	}

	bom := &cdx.BOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  cdx.SpecVersion1_7,
		SerialNumber: "urn:uuid:0195f3c8-7a2b-7000-8000-000000000101",
		Version:      1,
		Components: &[]cdx.Component{
			{
				BOMRef: "protocol:tls:gf01.example.com:443",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "TLS 1.3",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.3",
						RelatedCryptographicAssets: &[]cdx.RelatedCryptographicAsset{
							{Type: "algorithm", Ref: "alg:X25519MLKEM768"},
							{Type: "algorithm", Ref: "alg:ML-DSA-65"},
							{Type: "certificate", Ref: "cert:gf01"},
						},
					},
				},
			},
			{
				BOMRef: "alg:X25519MLKEM768",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "X25519MLKEM768",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveCombiner,
						NistQuantumSecurityLevel: intPtr(3),
					},
				},
			},
			{
				BOMRef: "alg:X25519",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "X25519",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveKeyAgree,
						NistQuantumSecurityLevel: intPtr(0),
					},
				},
			},
			{
				BOMRef: "alg:ML-KEM-768",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "ML-KEM-768",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveKEM,
						NistQuantumSecurityLevel: intPtr(3),
					},
				},
			},
			{
				BOMRef: "alg:ML-DSA-65",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "ML-DSA-65",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveSignature,
						NistQuantumSecurityLevel: intPtr(3),
					},
				},
			},
			{
				BOMRef: "cert:gf01",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "gf01.example.com",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeCertificate,
					CertificateProperties: &cdx.CertificateProperties{
						NotValidBefore: now.Add(-24 * time.Hour).Format(time.RFC3339),
						NotValidAfter:  now.Add(180 * 24 * time.Hour).Format(time.RFC3339),
					},
				},
			},
		},
		Dependencies: &[]cdx.Dependency{
			{
				Ref:          "protocol:tls:gf01.example.com:443",
				Dependencies: &[]string{"alg:X25519MLKEM768", "alg:ML-DSA-65", "cert:gf01"},
			},
			{
				Ref:          "alg:X25519MLKEM768",
				Dependencies: &[]string{"alg:X25519", "alg:ML-KEM-768"},
			},
		},
	}

	facts, err := DeriveCryptoPostureFactsAt(bom, now)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
	}
	if facts.MinTLSVersion != "1.3" {
		t.Errorf("MinTLSVersion = %q, want 1.3", facts.MinTLSVersion)
	}
	if !facts.PQCKeyExchangeHybrid {
		t.Errorf("PQCKeyExchangeHybrid = false, want true")
	}
	if facts.QuantumVulnerableKEXCount != 0 {
		t.Errorf("QuantumVulnerableKEXCount = %d, want 0", facts.QuantumVulnerableKEXCount)
	}
	if facts.QuantumVulnerableSigCount != 0 {
		t.Errorf("QuantumVulnerableSigCount = %d, want 0", facts.QuantumVulnerableSigCount)
	}
	if facts.CSIPAUSTLSCCM8Compliant != nil {
		t.Errorf("CSIPAUSTLSCCM8Compliant = %v, want nil", facts.CSIPAUSTLSCCM8Compliant)
	}
	if facts.ExpiringCerts30D != 0 {
		t.Errorf("ExpiringCerts30D = %d, want 0", facts.ExpiringCerts30D)
	}

	bundle, err := BuildFactBundleAt(testEntityProfile(), bom, "0195f3c8-7a2b-7000-8000-000000000101", now)
	if err != nil {
		t.Fatalf("BuildFactBundleAt() error = %v", err)
	}
	assertValidFactBundle(t, v, bundle)
}

func TestGoldenParity_GF08_CSIPAUSAndClassicalAdminPlane(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	v, err := validate.New()
	if err != nil {
		t.Fatalf("validate.New() error = %v", err)
	}

	bom := &cdx.BOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  cdx.SpecVersion1_7,
		SerialNumber: "urn:uuid:0195f3c8-7a2b-7000-8000-000000000808",
		Version:      1,
		Components: &[]cdx.Component{
			{
				BOMRef: "protocol:tls:csip.gf08.example:443",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "TLS 1.2 CSIP-AUS",
				Properties: &[]cdx.Property{
					{Name: "qaudit:csip_aus:tls_ccm8_supported", Value: "true"},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.2",
						CipherSuites: &[]cdx.CipherSuite{
							{
								Name:        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
								Identifiers: &[]string{"0xC0AE"},
								Algorithms:  &[]cdx.BOMReference{"alg:kex:ecdhe-p256", "alg:sig:ecdsa-p256"},
							},
						},
					},
				},
			},
			{
				BOMRef: "protocol:tls:admin.gf08.example:8443",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "TLS 1.2 Admin",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.2",
					},
				},
			},
			{
				BOMRef: "alg:kex:ecdhe-p256",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "ECDHE-P256",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveKeyAgree,
						NistQuantumSecurityLevel: intPtr(0),
					},
				},
			},
			{
				BOMRef: "alg:kex:x25519-admin",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "X25519",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveKeyAgree,
						NistQuantumSecurityLevel: intPtr(0),
					},
				},
			},
			{
				BOMRef: "alg:sig:ecdsa-p256",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "ECDSA-P256",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveSignature,
						NistQuantumSecurityLevel: intPtr(0),
					},
				},
			},
			{
				BOMRef: "alg:sig:rsa-2048",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "RSA-2048",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveSignature,
						NistQuantumSecurityLevel: intPtr(0),
					},
				},
			},
			{
				BOMRef: "alg:sig:ed25519",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "Ed25519",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveSignature,
						NistQuantumSecurityLevel: intPtr(0),
					},
				},
			},
			{
				BOMRef: "cert:csip-device",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "csip.gf08.example",
				Properties: &[]cdx.Property{
					{Name: "qaudit:cert:indefinite_validity", Value: "true"},
					{Name: "qaudit:ieee2030_5:lfdi", Value: "3E4F45AB31EDFE5B67E343E5E4562E31984E23E5"},
					{Name: "qaudit:ieee2030_5:sfdi", Value: "167261211391"},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeCertificate,
					CertificateProperties: &cdx.CertificateProperties{
						NotValidBefore: "2025-01-01T00:00:00Z",
						NotValidAfter:  "9999-12-31T23:59:59Z",
						CertificateExtensions: &[]cdx.CertificateExtension{
							{
								Custom: &cdx.CustomCertificateExtension{
									Name:  "1.3.6.1.5.5.7.8.4",
									Value: "hwType=1.3.6.1.4.1.55555.1.2;hwSerialNum=INV-2025-0001",
								},
							},
						},
					},
				},
			},
		},
		Dependencies: &[]cdx.Dependency{
			{
				Ref:          "protocol:tls:csip.gf08.example:443",
				Dependencies: &[]string{"alg:kex:ecdhe-p256", "alg:sig:ecdsa-p256", "cert:csip-device"},
			},
			{
				Ref:          "protocol:tls:admin.gf08.example:8443",
				Dependencies: &[]string{"alg:kex:x25519-admin", "alg:sig:rsa-2048", "alg:sig:ed25519"},
			},
		},
	}

	facts, err := DeriveCryptoPostureFactsAt(bom, now)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
	}
	if facts.MinTLSVersion != "1.2" {
		t.Errorf("MinTLSVersion = %q, want 1.2", facts.MinTLSVersion)
	}
	if facts.PQCKeyExchangeHybrid {
		t.Errorf("PQCKeyExchangeHybrid = true, want false")
	}
	if facts.QuantumVulnerableKEXCount != 2 {
		t.Errorf("QuantumVulnerableKEXCount = %d, want 2", facts.QuantumVulnerableKEXCount)
	}
	if facts.QuantumVulnerableSigCount != 3 {
		t.Errorf("QuantumVulnerableSigCount = %d, want 3", facts.QuantumVulnerableSigCount)
	}
	if facts.CSIPAUSTLSCCM8Compliant == nil || !*facts.CSIPAUSTLSCCM8Compliant {
		t.Errorf("CSIPAUSTLSCCM8Compliant = %v, want true", facts.CSIPAUSTLSCCM8Compliant)
	}
	if facts.ExpiringCerts30D != 0 {
		t.Errorf("ExpiringCerts30D = %d, want 0", facts.ExpiringCerts30D)
	}

	bundle, err := BuildFactBundleAt(testEntityProfile(), bom, "0195f3c8-7a2b-7000-8000-000000000808", now)
	if err != nil {
		t.Fatalf("BuildFactBundleAt() error = %v", err)
	}
	assertValidFactBundle(t, v, bundle)
}

func TestEndToEndPipelineParity_ScanResultToFactBundleRoundTrip(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	v, err := validate.New()
	if err != nil {
		t.Fatalf("validate.New() error = %v", err)
	}

	res := model.ScanResult{
		Target: model.Target{
			FQDN:      "e2e.example.com",
			IP:        "198.51.100.77",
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
				PQCSupportedGroups:    []string{"X25519MLKEM768"},
				MLDSASignatureSchemes: []string{"ML-DSA-65"},
				Certificates: []model.CertInfo{
					{
						Index:              0,
						SHA256:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
						SPKISHA256:         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
						Subject:            "CN=e2e.example.com",
						Issuer:             "CN=Test Root",
						SerialNumber:       "9001",
						KeyAlgorithm:       "ECDSA",
						Curve:              "P-256",
						KeyBits:            256,
						SignatureAlgorithm: "ECDSA-SHA256",
						NotBefore:          now.Add(-24 * time.Hour),
						NotAfter:           now.Add(15 * 24 * time.Hour), // expiring within 30d
					},
				},
			},
		},
	}

	bom := governance.BuildCycloneDX17(governance.CBOMOptions{
		ToolVersion: "0.2.0-qa",
		TLP:         cdx.TLPClassificationClear,
	}, res)

	facts, err := DeriveCryptoPostureFactsAt(bom, now)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
	}
	if facts.MinTLSVersion != "1.3" {
		t.Errorf("MinTLSVersion = %q, want 1.3", facts.MinTLSVersion)
	}
	if !facts.PQCKeyExchangeHybrid {
		t.Errorf("PQCKeyExchangeHybrid = false, want true")
	}
	if facts.QuantumVulnerableKEXCount != 0 {
		t.Errorf("QuantumVulnerableKEXCount = %d, want 0 (X25519 only child of safe combiner)", facts.QuantumVulnerableKEXCount)
	}
	if facts.ExpiringCerts30D != 1 {
		t.Errorf("ExpiringCerts30D = %d, want 1", facts.ExpiringCerts30D)
	}

	bundle, err := BuildFactBundleAt(testEntityProfile(), bom, "0195f3c8-7a2b-7000-8000-000000000999", now)
	if err != nil {
		t.Fatalf("BuildFactBundleAt() error = %v", err)
	}
	assertValidFactBundle(t, v, bundle)
}

func TestGoldenParity_GF11_Level5MLKEM1024AndMLDSA87(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	v, err := validate.New()
	if err != nil {
		t.Fatalf("validate.New() error = %v", err)
	}

	bom := &cdx.BOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  cdx.SpecVersion1_7,
		SerialNumber: "urn:uuid:0195f3c8-7a2b-7000-8000-000000001111",
		Version:      1,
		Components: &[]cdx.Component{
			{
				BOMRef: "protocol:tls:gf11.example.com:443",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "TLS 1.3",
				Properties: &[]cdx.Property{
					{Name: "qaudit:pqc:negotiated_group", Value: "SecP384r1MLKEM1024"},
					{Name: "qaudit:pqc:signature_schemes", Value: "ML-DSA-87"},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.3",
					},
				},
			},
			{
				BOMRef: "alg:SecP384r1MLKEM1024",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "SecP384r1MLKEM1024",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveCombiner,
						ParameterSetIdentifier:   "0x11ED",
						NistQuantumSecurityLevel: intPtr(5),
					},
				},
			},
			{
				BOMRef: "alg:ML-DSA-87",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "ML-DSA-87",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveSignature,
						ParameterSetIdentifier:   "0x0906",
						NistQuantumSecurityLevel: intPtr(5),
					},
				},
			},
		},
	}

	facts, err := DeriveCryptoPostureFactsAt(bom, now)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
	}
	if facts.FIPSPQCKEMMLKEM1024Ready == nil || !*facts.FIPSPQCKEMMLKEM1024Ready {
		t.Errorf("FIPSPQCKEMMLKEM1024Ready = %v, want true", facts.FIPSPQCKEMMLKEM1024Ready)
	}
	if facts.FIPSPQCSigMLDSA87Ready == nil || !*facts.FIPSPQCSigMLDSA87Ready {
		t.Errorf("FIPSPQCSigMLDSA87Ready = %v, want true", facts.FIPSPQCSigMLDSA87Ready)
	}
	if facts.LegacyOutboundUnrestrictedProtocols == nil || *facts.LegacyOutboundUnrestrictedProtocols != 0 {
		t.Errorf("LegacyOutboundUnrestrictedProtocols = %v, want 0", facts.LegacyOutboundUnrestrictedProtocols)
	}

	bundle, err := BuildFactBundleAt(testEntityProfile(), bom, "0195f3c8-7a2b-7000-8000-000000001111", now)
	if err != nil {
		t.Fatalf("BuildFactBundleAt() error = %v", err)
	}
	assertValidFactBundle(t, v, bundle)
}

func TestGoldenParity_GF12_TransitionalMLKEM768AndMLDSA65(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	v, err := validate.New()
	if err != nil {
		t.Fatalf("validate.New() error = %v", err)
	}

	bom := &cdx.BOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  cdx.SpecVersion1_7,
		SerialNumber: "urn:uuid:0195f3c8-7a2b-7000-8000-000000001212",
		Version:      1,
		Components: &[]cdx.Component{
			{
				BOMRef: "protocol:tls:gf12.example.com:443",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "TLS 1.3",
				Properties: &[]cdx.Property{
					{Name: "qaudit:pqc:negotiated_group", Value: "X25519MLKEM768"},
					{Name: "qaudit:pqc:signature_schemes", Value: "ML-DSA-65"},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.3",
					},
				},
			},
			{
				BOMRef: "alg:X25519MLKEM768",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "X25519MLKEM768",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveCombiner,
						NistQuantumSecurityLevel: intPtr(3),
					},
				},
			},
			{
				BOMRef: "alg:ML-DSA-65",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "ML-DSA-65",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveSignature,
						NistQuantumSecurityLevel: intPtr(3),
					},
				},
			},
		},
	}

	facts, err := DeriveCryptoPostureFactsAt(bom, now)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
	}
	if facts.FIPSPQCKEMMLKEM1024Ready == nil || *facts.FIPSPQCKEMMLKEM1024Ready {
		t.Errorf("FIPSPQCKEMMLKEM1024Ready = %v, want false", facts.FIPSPQCKEMMLKEM1024Ready)
	}
	if facts.FIPSPQCSigMLDSA87Ready == nil || *facts.FIPSPQCSigMLDSA87Ready {
		t.Errorf("FIPSPQCSigMLDSA87Ready = %v, want false", facts.FIPSPQCSigMLDSA87Ready)
	}
	if facts.LegacyOutboundUnrestrictedProtocols == nil || *facts.LegacyOutboundUnrestrictedProtocols != 0 {
		t.Errorf("LegacyOutboundUnrestrictedProtocols = %v, want 0", facts.LegacyOutboundUnrestrictedProtocols)
	}

	bundle, err := BuildFactBundleAt(testEntityProfile(), bom, "0195f3c8-7a2b-7000-8000-000000001212", now)
	if err != nil {
		t.Fatalf("BuildFactBundleAt() error = %v", err)
	}
	assertValidFactBundle(t, v, bundle)
}

func TestGoldenParity_GF13_LegacyAndCleartextListeners(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	v, err := validate.New()
	if err != nil {
		t.Fatalf("validate.New() error = %v", err)
	}

	bom := &cdx.BOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  cdx.SpecVersion1_7,
		SerialNumber: "urn:uuid:0195f3c8-7a2b-7000-8000-000000001313",
		Version:      1,
		Components: &[]cdx.Component{
			{
				BOMRef: "protocol:tls:gf13-modern.example.com:443",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "TLS 1.3",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.3",
					},
				},
			},
			{
				BOMRef: "protocol:tls:gf13-tls10.example.com:443",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "TLS 1.0",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.0",
					},
				},
			},
			{
				BOMRef: "protocol:ssh:gf13-ssh1.example.com:22",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "SSHv1",
				Properties: &[]cdx.Property{
					{Name: "qaudit:ssh:ssh1_supported", Value: "true"},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolType("ssh"),
						Version: "SSH-1.99",
					},
				},
			},
			{
				BOMRef: "protocol:other:gf13-smpp.example.com:2775",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "SMPP",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type: cdx.CryptoProtocolTypeOther,
					},
				},
			},
			{
				BOMRef: "protocol:other:gf13-modbus.example.com:502",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "Modbus",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type: cdx.CryptoProtocolTypeOther,
					},
				},
			},
		},
	}

	facts, err := DeriveCryptoPostureFactsAt(bom, now)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
	}
	if facts.LegacyOutboundUnrestrictedProtocols == nil || *facts.LegacyOutboundUnrestrictedProtocols != 4 {
		t.Errorf("LegacyOutboundUnrestrictedProtocols = %v, want 4", facts.LegacyOutboundUnrestrictedProtocols)
	}

	bundle, err := BuildFactBundleAt(testEntityProfile(), bom, "0195f3c8-7a2b-7000-8000-000000001313", now)
	if err != nil {
		t.Fatalf("BuildFactBundleAt() error = %v", err)
	}
	assertValidFactBundle(t, v, bundle)
}
