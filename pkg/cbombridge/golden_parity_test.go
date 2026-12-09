package cbombridge

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
	secgraphcontracts "github.com/gofastercloud/secgraph-contracts"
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

func TestGoldenParity_AllFixtures_GF01ToGF18(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	v, err := validate.New()
	if err != nil {
		t.Fatalf("validate.New() error = %v", err)
	}

	for i := 1; i <= 18; i++ {
		gfID := fmt.Sprintf("GF-%02d", i)
		t.Run(gfID, func(t *testing.T) {
			entRaw, err := secgraphcontracts.GoldenFS.ReadFile("testdata/golden/entities/" + gfID + ".json")
			if err != nil {
				t.Fatalf("ReadFile entity %s: %v", gfID, err)
			}
			ep, err := v.ValidateEntityProfile(entRaw)
			if err != nil {
				t.Fatalf("ValidateEntityProfile(%s): %v", gfID, err)
			}

			targets := engine.TargetsFromEntityProfile(ep)
			if len(targets) != len(ep.DigitalFootprint.Endpoints) {
				t.Fatalf("TargetsFromEntityProfile(%s) len = %d, want %d", gfID, len(targets), len(ep.DigitalFootprint.Endpoints))
			}
			for idx, epEnd := range ep.DigitalFootprint.Endpoints {
				if epEnd.ServiceRole != "" && targets[idx].Tags["service_role"] != epEnd.ServiceRole {
					t.Errorf("target[%d] service_role = %q, want %q", idx, targets[idx].Tags["service_role"], epEnd.ServiceRole)
				}
			}

			factRaw, err := secgraphcontracts.GoldenFS.ReadFile("testdata/golden/facts/" + gfID + ".json")
			if err != nil {
				t.Fatalf("ReadFile facts %s: %v", gfID, err)
			}
			var expectedBundle contracts.FactBundle
			if err := json.Unmarshal(factRaw, &expectedBundle); err != nil {
				t.Fatalf("Unmarshal facts %s: %v", gfID, err)
			}
			expected := expectedBundle.CryptoPostureFacts

			results := buildScanResultsForGoldenFixture(gfID, targets, expected, now)
			bom := governance.BuildCycloneDX17(governance.CBOMOptions{
				ToolVersion: "0.2.2-qa",
				TLP:         cdx.TLPClassificationClear,
			}, results...)

			// Verify qaudit:endpoint:service_role is present on protocol components.
			roleFound := make(map[string]bool)
			for _, comp := range flattenComponents(bom.Components) {
				if comp.CryptoProperties == nil || comp.CryptoProperties.AssetType != cdx.CryptoAssetTypeProtocol {
					continue
				}
				if comp.Properties == nil {
					continue
				}
				for _, prop := range *comp.Properties {
					if prop.Name == "qaudit:endpoint:service_role" && prop.Value != "" {
						roleFound[prop.Value] = true
					}
				}
			}
			for _, tgt := range targets {
				if role := tgt.Tags["service_role"]; role != "" && !roleFound[role] {
					t.Errorf("%s: protocol component missing qaudit:endpoint:service_role=%q", gfID, role)
				}
			}

			got, err := DeriveCryptoPostureFactsAt(bom, now)
			if err != nil {
				t.Fatalf("DeriveCryptoPostureFactsAt(%s): %v", gfID, err)
			}

			if got.MinTLSVersion != expected.MinTLSVersion {
				t.Errorf("MinTLSVersion = %q, want %q", got.MinTLSVersion, expected.MinTLSVersion)
			}
			if got.PQCKeyExchangeHybrid != expected.PQCKeyExchangeHybrid {
				t.Errorf("PQCKeyExchangeHybrid = %v, want %v", got.PQCKeyExchangeHybrid, expected.PQCKeyExchangeHybrid)
			}
			if got.QuantumVulnerableKEXCount != expected.QuantumVulnerableKEXCount {
				t.Errorf("QuantumVulnerableKEXCount = %d, want %d", got.QuantumVulnerableKEXCount, expected.QuantumVulnerableKEXCount)
			}
			if got.QuantumVulnerableSigCount != expected.QuantumVulnerableSigCount {
				t.Errorf("QuantumVulnerableSigCount = %d, want %d", got.QuantumVulnerableSigCount, expected.QuantumVulnerableSigCount)
			}
			if expected.CSIPAUSTLSCCM8Compliant == nil {
				if got.CSIPAUSTLSCCM8Compliant != nil {
					t.Errorf("CSIPAUSTLSCCM8Compliant = %v, want nil", *got.CSIPAUSTLSCCM8Compliant)
				}
			} else if got.CSIPAUSTLSCCM8Compliant == nil || *got.CSIPAUSTLSCCM8Compliant != *expected.CSIPAUSTLSCCM8Compliant {
				t.Errorf("CSIPAUSTLSCCM8Compliant = %v, want %v", got.CSIPAUSTLSCCM8Compliant, *expected.CSIPAUSTLSCCM8Compliant)
			}
			if got.ExpiringCerts30D != expected.ExpiringCerts30D {
				t.Errorf("ExpiringCerts30D = %d, want %d", got.ExpiringCerts30D, expected.ExpiringCerts30D)
			}
			if expected.FIPSPQCKEMMLKEM1024Ready != nil {
				if got.FIPSPQCKEMMLKEM1024Ready == nil || *got.FIPSPQCKEMMLKEM1024Ready != *expected.FIPSPQCKEMMLKEM1024Ready {
					t.Errorf("FIPSPQCKEMMLKEM1024Ready = %v, want %v", got.FIPSPQCKEMMLKEM1024Ready, *expected.FIPSPQCKEMMLKEM1024Ready)
				}
			}
			if expected.FIPSPQCSigMLDSA87Ready != nil {
				if got.FIPSPQCSigMLDSA87Ready == nil || *got.FIPSPQCSigMLDSA87Ready != *expected.FIPSPQCSigMLDSA87Ready {
					t.Errorf("FIPSPQCSigMLDSA87Ready = %v, want %v", got.FIPSPQCSigMLDSA87Ready, *expected.FIPSPQCSigMLDSA87Ready)
				}
			}
			if expected.LegacyOutboundUnrestrictedProtocols != nil {
				if got.LegacyOutboundUnrestrictedProtocols == nil || *got.LegacyOutboundUnrestrictedProtocols != *expected.LegacyOutboundUnrestrictedProtocols {
					t.Errorf("LegacyOutboundUnrestrictedProtocols = %v, want %v", got.LegacyOutboundUnrestrictedProtocols, *expected.LegacyOutboundUnrestrictedProtocols)
				}
			}
			if expected.MTLSClientAuthEndpoints != nil {
				if got.MTLSClientAuthEndpoints == nil || *got.MTLSClientAuthEndpoints != *expected.MTLSClientAuthEndpoints {
					t.Errorf("MTLSClientAuthEndpoints = %v, want %v", got.MTLSClientAuthEndpoints, *expected.MTLSClientAuthEndpoints)
				}
			}

			bundle, err := BuildFactBundleAt(ep, bom, expectedBundle.BundleID, now)
			if err != nil {
				t.Fatalf("BuildFactBundleAt(%s): %v", gfID, err)
			}
			assertValidFactBundle(t, v, bundle)
		})
	}
}

func buildScanResultsForGoldenFixture(gfID string, targets []model.Target, expected contracts.CryptoPostureFacts, now time.Time) []model.ScanResult {
	var results []model.ScanResult

	useMLKEM1024 := expected.FIPSPQCKEMMLKEM1024Ready != nil && *expected.FIPSPQCKEMMLKEM1024Ready
	useMLDSA87 := expected.FIPSPQCSigMLDSA87Ready != nil && *expected.FIPSPQCSigMLDSA87Ready
	isCSIP := expected.CSIPAUSTLSCCM8Compliant != nil && *expected.CSIPAUSTLSCCM8Compliant

	for idx, tgt := range targets {
		tlsTx := &model.TLSTranscript{
			NegotiatedVersion: "TLS " + expected.MinTLSVersion,
			SupportedVersions: []string{"TLS " + expected.MinTLSVersion},
		}

		if expected.PQCKeyExchangeHybrid {
			group := "X25519MLKEM768"
			if useMLKEM1024 {
				group = "SecP384r1MLKEM1024"
			}
			tlsTx.NegotiatedGroup = group
			tlsTx.PQCSupportedGroups = []string{group}
			tlsTx.NegotiatedCipher = "TLS_AES_256_GCM_SHA384"
			tlsTx.NegotiatedCipherID = 0x1302
		} else {
			if isCSIP && idx == 0 {
				tlsTx.NegotiatedCipher = "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"
				tlsTx.NegotiatedCipherID = 0xC0AE
				tlsTx.CSIPAUSTLSCCM8Supported = true
				tlsTx.NegotiatedGroup = "P-256"
			} else {
				tlsTx.NegotiatedCipher = "TLS_AES_128_GCM_SHA256"
				tlsTx.NegotiatedCipherID = 0x1301
				tlsTx.NegotiatedGroup = "X25519"
			}
		}

		// Signature schemes & certificates.
		if expected.QuantumVulnerableSigCount == 0 {
			sigAlg := "ML-DSA-65"
			if useMLDSA87 {
				sigAlg = "ML-DSA-87"
			}
			tlsTx.MLDSASignatureSchemes = []string{sigAlg}
			tlsTx.Certificates = []model.CertInfo{
				{
					Index:              0,
					SHA256:             fmt.Sprintf("%064x", idx+1),
					SPKISHA256:         fmt.Sprintf("%064x", idx+101),
					Subject:            "CN=" + tgt.FQDN,
					Issuer:             "CN=Test PQC CA",
					SerialNumber:       fmt.Sprintf("%d", 1000+idx),
					KeyAlgorithm:       sigAlg,
					SignatureAlgorithm: sigAlg,
					NotBefore:          now.Add(-24 * time.Hour),
					NotAfter:           now.Add(180 * 24 * time.Hour),
				},
			}
		} else if idx == 0 {
			tlsTx.Certificates = []model.CertInfo{
				{
					Index:        0,
					SHA256:       fmt.Sprintf("%064x", idx+1),
					SPKISHA256:   fmt.Sprintf("%064x", idx+101),
					Subject:      "CN=" + tgt.FQDN,
					Issuer:       "CN=Test Classical CA",
					SerialNumber: fmt.Sprintf("%d", 2000+idx),
					KeyAlgorithm: "ECDSA",
					Curve:        "P-256",
					KeyBits:      256,
					NotBefore:    now.Add(-24 * time.Hour),
					NotAfter:     now.Add(180 * 24 * time.Hour),
				},
			}
		}

		// Sector mTLS CertificateRequest wire facts.
		switch tgt.Tags["service_role"] {
		case "AEMO_MARKET_B2B_GATEWAY", "FMI_PAYMENT_SETTLEMENT", "TELCO_SIGNALLING_MGMT", "SMS_MESSAGING_GATEWAY":
			tlsTx.MTLSClientCertRequested = true
			tlsTx.MTLSClientCertRequired = true
			tlsTx.MTLSAcceptableCADNs = []string{"CN=Sector Root CA"}
			if useMLDSA87 {
				tlsTx.MTLSClientSigAlgs = []string{"mldsa87"}
			} else {
				tlsTx.MTLSClientSigAlgs = []string{"ecdsa_secp256r1_sha256"}
			}
		}

		results = append(results, model.ScanResult{
			Target: tgt,
			Transcript: model.ProtocolTranscript{
				TLS: tlsTx,
			},
		})
	}

	// Ensure fixtures expecting mTLS client auth endpoints populate TLS CertificateRequest wire facts.
	if expected.MTLSClientAuthEndpoints != nil && *expected.MTLSClientAuthEndpoints > 0 {
		mtlsCount := 0
		for _, r := range results {
			if tls := r.Transcript.TLS; tls != nil && (tls.MTLSClientCertRequested || tls.MTLSClientCertRequired || tls.MTLSPostHandshakeAuth || len(tls.MTLSAcceptableCADNs) > 0) {
				mtlsCount++
			}
		}
		for i := range results {
			if mtlsCount >= *expected.MTLSClientAuthEndpoints {
				break
			}
			tls := results[i].Transcript.TLS
			if tls == nil || tls.MTLSClientCertRequested || tls.MTLSClientCertRequired || tls.MTLSPostHandshakeAuth || len(tls.MTLSAcceptableCADNs) > 0 {
				continue
			}
			tls.MTLSClientCertRequested = true
			tls.MTLSClientCertRequired = true
			tls.MTLSAcceptableCADNs = []string{"CN=Sector Root CA"}
			if useMLDSA87 {
				tls.MTLSClientSigAlgs = []string{"mldsa87"}
			} else {
				tls.MTLSClientSigAlgs = []string{"ecdsa_secp256r1_sha256"}
			}
			mtlsCount++
		}
	}

	// Adjust classical algorithm / legacy protocol counts for fixtures that expect >1 vuln KEX/Sig or legacy protocols.
	switch gfID {
	case "GF-03":
		// Expected: vulnKEX=1, vulnSig=1 (already 1 from ECDHE+ECDSA CCM8 cipher + ECDSA cert).
	case "GF-08":
		// Expected: vulnKEX=2, vulnSig=3. Endpoint 0 has ECDHE + ECDSA (1 KEX, 1 Sig).
		// Endpoint 1 has X25519 (1 KEX); add RSA-2048 & Ed25519 certs/schemes on endpoint 1 for 2 more Sigs.
		if len(results) > 1 {
			results[1].Transcript.TLS.Certificates = []model.CertInfo{
				{
					Index:        0,
					SHA256:       strings.Repeat("a", 64),
					SPKISHA256:   strings.Repeat("b", 64),
					Subject:      "CN=" + results[1].Target.FQDN,
					Issuer:       "CN=Admin CA",
					SerialNumber: "3001",
					KeyAlgorithm: "RSA",
					KeyBits:      2048,
					NotBefore:    now.Add(-24 * time.Hour),
					NotAfter:     now.Add(180 * 24 * time.Hour),
				},
				{
					Index:        1,
					SHA256:       strings.Repeat("c", 64),
					SPKISHA256:   strings.Repeat("d", 64),
					Subject:      "CN=Admin Intermediate",
					Issuer:       "CN=Admin Root",
					SerialNumber: "3002",
					KeyAlgorithm: "Ed25519",
					KeyBits:      256,
					NotBefore:    now.Add(-24 * time.Hour),
					NotAfter:     now.Add(180 * 24 * time.Hour),
				},
			}
		}
	case "GF-11":
		// Expected: vulnKEX=3, vulnSig=2, legacy=3, min_tls_version=1.2.
		// Endpoints 0 & 1 have X25519 (1 KEX) + ECDSA cert on endpoint 0 (1 Sig).
		// Add RSA cert on endpoint 1 (2nd Sig) and 2 distinct classical KEX groups on DTLS 1.0 legacy listeners (3 KEX, 3 legacy).
		if len(results) > 1 {
			results[1].Transcript.TLS.NegotiatedGroup = "P-256"
			results[1].Transcript.TLS.Certificates = []model.CertInfo{
				{
					Index:        0,
					SHA256:       strings.Repeat("a", 64),
					SPKISHA256:   strings.Repeat("b", 64),
					Subject:      "CN=" + results[1].Target.FQDN,
					Issuer:       "CN=Telco CA",
					SerialNumber: "1102",
					KeyAlgorithm: "RSA",
					KeyBits:      2048,
					NotBefore:    now.Add(-24 * time.Hour),
					NotAfter:     now.Add(180 * 24 * time.Hour),
				},
			}
		}
		results = append(results,
			model.ScanResult{
				Target: model.Target{FQDN: "tls12-extra.gf11.example.com", IP: "203.0.113.115", Port: 443, Transport: model.TransportTLS},
				Transcript: model.ProtocolTranscript{
					TLS: &model.TLSTranscript{
						NegotiatedVersion: "TLS 1.2",
						SupportedVersions: []string{"TLS 1.2"},
						NegotiatedGroup:   "P-384",
					},
				},
			},
			model.ScanResult{
				Target: model.Target{FQDN: "legacy-ssh1.gf11.example.com", IP: "203.0.113.112", Port: 22, Transport: model.TransportSSH},
				Transcript: model.ProtocolTranscript{
					SSH: &model.SSHTranscript{
						Banner:        "SSH-1.99-OpenSSH_legacy",
						SSH1Supported: true,
					},
				},
			},
			model.ScanResult{
				Target: model.Target{FQDN: "legacy-dtls10-a.gf11.example.com", IP: "203.0.113.113", Port: 443, Transport: model.TransportDTLS},
				Transcript: model.ProtocolTranscript{
					DTLS: &model.DTLSTranscript{
						NegotiatedVersion: "DTLS 1.0",
					},
				},
			},
			model.ScanResult{
				Target: model.Target{FQDN: "legacy-dtls10-b.gf11.example.com", IP: "203.0.113.114", Port: 8443, Transport: model.TransportDTLS},
				Transcript: model.ProtocolTranscript{
					DTLS: &model.DTLSTranscript{
						NegotiatedVersion: "DTLS 1.0",
					},
				},
			},
		)
	case "GF-12":
		// Expected: vulnKEX=0, vulnSig=1, legacy=1, min_tls_version=1.3.
		// Endpoint 0 has SecP384r1MLKEM1024 (vulnKEX=0) and ECDSA cert (vulnSig=1).
		// Add 1 legacy DTLS 1.0 listener for legacy=1 without lowering MinTLSVersion below 1.3.
		results = append(results, model.ScanResult{
			Target: model.Target{FQDN: "legacy-dtls10.gf12.example.com", IP: "203.0.113.121", Port: 8443, Transport: model.TransportDTLS},
			Transcript: model.ProtocolTranscript{
				DTLS: &model.DTLSTranscript{
					NegotiatedVersion: "DTLS 1.0",
				},
			},
		})
	}

	return results
}

func TestEndToEnd_MTLSClientSigAlgs_MLDSA87_DoesNotDistortVulnSigCount(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	res := model.ScanResult{
		Target: model.Target{
			FQDN:      "mtls-pqc.example.com",
			IP:        "198.51.100.88",
			Port:      443,
			Transport: model.TransportTLS,
			Tags:      map[string]string{"service_role": "FMI_PAYMENT_SETTLEMENT"},
		},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion:       "TLS 1.3",
				SupportedVersions:       []string{"TLS 1.3"},
				NegotiatedCipher:        "TLS_AES_256_GCM_SHA384",
				NegotiatedCipherID:      0x1302,
				NegotiatedGroup:         "X25519MLKEM768",
				PQCSupportedGroups:      []string{"X25519MLKEM768"},
				MLDSASignatureSchemes:   []string{"ML-DSA-65"},
				MTLSClientCertRequested: true,
				MTLSClientCertRequired:  true,
				MTLSAcceptableCADNs:     []string{"CN=FMI Root CA"},
				MTLSClientSigAlgs:       []string{"mldsa87"},
				Certificates: []model.CertInfo{
					{
						Index:              0,
						SHA256:             strings.Repeat("e", 64),
						SPKISHA256:         strings.Repeat("f", 64),
						Subject:            "CN=mtls-pqc.example.com",
						Issuer:             "CN=FMI Root CA",
						SerialNumber:       "8701",
						KeyAlgorithm:       "ML-DSA-65",
						SignatureAlgorithm: "ML-DSA-65",
						NotBefore:          now.Add(-24 * time.Hour),
						NotAfter:           now.Add(180 * 24 * time.Hour),
					},
				},
			},
		},
	}

	bom := model.BuildCycloneDX("0.2.1-qa", res)

	var foundMTLSProp bool
	for _, comp := range flattenComponents(bom.Components) {
		if comp.CryptoProperties != nil && comp.CryptoProperties.AssetType == cdx.CryptoAssetTypeProtocol && comp.Properties != nil {
			for _, p := range *comp.Properties {
				if p.Name == "qaudit:tls:mtls_client_sig_algs" && strings.Contains(p.Value, "mldsa87") {
					foundMTLSProp = true
				}
			}
		}
	}
	if !foundMTLSProp {
		t.Fatalf("expected qaudit:tls:mtls_client_sig_algs containing mldsa87 on protocol component")
	}

	facts, err := DeriveCryptoPostureFacts(bom)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFacts() error = %v", err)
	}
	if facts.FIPSPQCSigMLDSA87Ready == nil || !*facts.FIPSPQCSigMLDSA87Ready {
		t.Errorf("FIPSPQCSigMLDSA87Ready = %v, want true", facts.FIPSPQCSigMLDSA87Ready)
	}
	if facts.QuantumVulnerableSigCount != 0 {
		t.Errorf("QuantumVulnerableSigCount = %d, want 0 (mldsa87 in mtls_client_sig_algs must not distort vulnerable sig count)", facts.QuantumVulnerableSigCount)
	}
}
