package cbombridge

import (
	"encoding/json"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/secgraph-contracts/pkg/contracts"
	"github.com/gofastercloud/secgraph-contracts/pkg/validate"
)

func intPtr(v int) *int { return &v }

func TestDeriveCryptoPostureFactsAt_HybridPQCBOM(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	bom := &cdx.BOM{
		SerialNumber: "urn:uuid:11111111-1111-1111-1111-111111111111",
		Components: &[]cdx.Component{
			{
				BOMRef: "proto:tls:443",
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
				BOMRef: "alg:ECDSA-P256",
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
				BOMRef: "cert:leaf",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "leaf.example.com",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeCertificate,
					CertificateProperties: &cdx.CertificateProperties{
						NotValidAfter: now.Add(90 * 24 * time.Hour).Format(time.RFC3339),
					},
				},
			},
		},
		Dependencies: &[]cdx.Dependency{
			{
				Ref:          "proto:tls:443",
				Dependencies: &[]string{"alg:X25519MLKEM768", "alg:ECDSA-P256"},
			},
			{
				Ref:          "alg:X25519MLKEM768",
				Dependencies: &[]string{"alg:X25519"},
			},
		},
	}

	facts, err := DeriveCryptoPostureFactsAt(bom, now)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
	}
	if facts.CBOMSerialNumber != bom.SerialNumber {
		t.Fatalf("CBOMSerialNumber = %q, want %q", facts.CBOMSerialNumber, bom.SerialNumber)
	}
	if facts.MinTLSVersion != "1.3" {
		t.Fatalf("MinTLSVersion = %q, want 1.3", facts.MinTLSVersion)
	}
	if !facts.PQCKeyExchangeHybrid {
		t.Fatalf("expected PQCKeyExchangeHybrid = true")
	}
	if facts.QuantumVulnerableKEXCount != 0 {
		t.Fatalf("QuantumVulnerableKEXCount = %d, want 0 (X25519 is child of safe combiner only)", facts.QuantumVulnerableKEXCount)
	}
	if facts.QuantumVulnerableSigCount != 1 {
		t.Fatalf("QuantumVulnerableSigCount = %d, want 1", facts.QuantumVulnerableSigCount)
	}
	if facts.CSIPAUSTLSCCM8Compliant != nil {
		t.Fatalf("expected CSIPAUSTLSCCM8Compliant = nil when no CSIP-AUS markers exist")
	}
	if facts.ExpiringCerts30D != 0 {
		t.Fatalf("ExpiringCerts30D = %d, want 0", facts.ExpiringCerts30D)
	}
}

func TestDeriveCryptoPostureFactsAt_CSIPAUSAndExpiryAndClassical(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	bom := &cdx.BOM{
		SerialNumber: "urn:uuid:22222222-2222-2222-2222-222222222222",
		Components: &[]cdx.Component{
			{
				BOMRef: "proto:tls:443",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "TLS 1.2 CSIP-AUS",
				Properties: &[]cdx.Property{
					{Name: "qaudit:tls:supported_versions", Value: "TLS 1.2, TLS 1.3"},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.2",
						CipherSuites: &[]cdx.CipherSuite{
							{
								Name:        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
								Identifiers: &[]string{"0xC0,0xAE"},
								Algorithms:  &[]cdx.BOMReference{"alg:ECDHE"},
							},
						},
					},
				},
			},
			{
				BOMRef: "alg:ECDHE",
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
				BOMRef: "cert:indefinite",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "csip-device",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeCertificate,
					CertificateProperties: &cdx.CertificateProperties{
						NotValidAfter: indefiniteNotAfterRFC3339,
						CertificateExtensions: &[]cdx.CertificateExtension{
							{
								Custom: &cdx.CustomCertificateExtension{
									Name:  "1.3.6.1.5.5.7.8.4",
									Value: "1.3.6.1.4.1.55555.1.2:DER-998877",
								},
							},
						},
					},
				},
			},
			{
				BOMRef: "cert:expiring",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "expiring.example.com",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeCertificate,
					CertificateProperties: &cdx.CertificateProperties{
						NotValidAfter: now.Add(10 * 24 * time.Hour).Format(time.RFC3339),
					},
				},
			},
		},
	}

	facts, err := DeriveCryptoPostureFactsAt(bom, now)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
	}
	if facts.MinTLSVersion != "1.2" {
		t.Fatalf("MinTLSVersion = %q, want 1.2", facts.MinTLSVersion)
	}
	if facts.PQCKeyExchangeHybrid {
		t.Fatalf("expected PQCKeyExchangeHybrid = false")
	}
	if facts.QuantumVulnerableKEXCount != 1 {
		t.Fatalf("QuantumVulnerableKEXCount = %d, want 1", facts.QuantumVulnerableKEXCount)
	}
	if facts.CSIPAUSTLSCCM8Compliant == nil || !*facts.CSIPAUSTLSCCM8Compliant {
		t.Fatalf("expected CSIPAUSTLSCCM8Compliant = true, got %v", facts.CSIPAUSTLSCCM8Compliant)
	}
	if facts.ExpiringCerts30D != 1 {
		t.Fatalf("ExpiringCerts30D = %d, want 1 (indefinite cert must be excluded)", facts.ExpiringCerts30D)
	}
}

func TestBuildFactBundleAt_ValidatesAgainstContractsSchema(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	bom := &cdx.BOM{
		SerialNumber: "urn:uuid:33333333-3333-3333-3333-333333333333",
	}
	profile := contracts.EntityProfile{
		SchemaVersion: contracts.SchemaVersion,
		EntityID:      "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		SanctionsAndFOCI: contracts.SanctionsAndFOCI{
			FOCIRiskTier: "LOW",
		},
	}

	bundle, err := BuildFactBundleAt(profile, bom, "0195f3c8-7a2b-7000-8000-000000000001", now)
	if err != nil {
		t.Fatalf("BuildFactBundleAt() error = %v", err)
	}
	if err := bundle.ValidateSemantic(); err != nil {
		t.Fatalf("bundle.ValidateSemantic() error = %v", err)
	}

	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("json.Marshal(bundle) error = %v", err)
	}
	v, err := validate.New()
	if err != nil {
		t.Fatalf("validate.New() error = %v", err)
	}
	if _, err := v.ValidateFactBundle(raw); err != nil {
		t.Fatalf("schema validation failed: %v (pointers: %v)", err, validate.JSONPointers(err))
	}
}

func TestDeriveCryptoPostureFactsAt_CSIPAUSNonCompliant(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	bom := &cdx.BOM{
		SerialNumber: "urn:uuid:44444444-4444-4444-4444-444444444444",
		Components: &[]cdx.Component{
			{
				BOMRef: "proto:tls:443",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "TLS 1.2",
				Properties: &[]cdx.Property{
					{Name: "qaudit:csip_aus", Value: "true"},
				},
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.2",
					},
				},
			},
		},
	}

	facts, err := DeriveCryptoPostureFactsAt(bom, now)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
	}
	if facts.CSIPAUSTLSCCM8Compliant == nil || *facts.CSIPAUSTLSCCM8Compliant {
		t.Fatalf("expected CSIPAUSTLSCCM8Compliant = false, got %v", facts.CSIPAUSTLSCCM8Compliant)
	}
}
