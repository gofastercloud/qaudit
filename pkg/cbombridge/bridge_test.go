package cbombridge

import (
	"encoding/json"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/model"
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

func TestScanResultToCBOM172_CSIPAUSRoundTrip(t *testing.T) {
	res := model.ScanResult{
		Target: model.Target{
			FQDN:      "csip.utility.example",
			IP:        "203.0.113.10",
			Port:      443,
			Transport: model.TransportTLS,
		},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				SupportedVersions:       []string{"TLS 1.2"},
				NegotiatedVersion:       "TLS 1.2",
				NegotiatedCipher:        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
				NegotiatedCipherID:      0xC0AE,
				CSIPAUSTLSCCM8Supported: true,
				Certificates: []model.CertInfo{
					{
						Index:                0,
						SHA256:               "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
						SPKISHA256:           "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
						Subject:              "CN=csip.utility.example",
						Issuer:               "CN=csip-ca",
						SerialNumber:         "1001",
						NotBefore:            time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
						NotAfter:             time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
						KeyAlgorithm:         "ECDSA",
						KeyBits:              256,
						SignatureAlgorithm:   "ECDSA-SHA256",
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

	bom := model.BuildCycloneDX("test", res)
	if bom == nil || bom.Components == nil {
		t.Fatalf("expected non-nil BOM with components")
	}

	var foundExt, foundLFDI, foundSFDI, foundIndef, foundCCM8Prop bool
	for _, c := range *bom.Components {
		if c.Properties != nil {
			for _, p := range *c.Properties {
				switch p.Name {
				case "qaudit:ieee2030_5:lfdi":
					foundLFDI = p.Value == "3E4F45AB31EDFE5B67E343E5E4562E31984E23E5"
				case "qaudit:ieee2030_5:sfdi":
					foundSFDI = p.Value == "167261211391"
				case "qaudit:cert:indefinite_validity":
					foundIndef = p.Value == "true"
				case "qaudit:csip_aus:tls_ccm8_supported":
					foundCCM8Prop = p.Value == "true"
				}
			}
		}
		if c.CryptoProperties != nil && c.CryptoProperties.CertificateProperties != nil && c.CryptoProperties.CertificateProperties.CertificateExtensions != nil {
			for _, ext := range *c.CryptoProperties.CertificateProperties.CertificateExtensions {
				if ext.Custom != nil && ext.Custom.Name == "1.3.6.1.5.5.7.8.4" &&
					ext.Custom.Value == "hwType=1.3.6.1.4.1.55555.1.2;hwSerialNum=INV-2025-0001" {
					foundExt = true
				}
			}
		}
	}
	if !foundExt || !foundLFDI || !foundSFDI || !foundIndef || !foundCCM8Prop {
		t.Fatalf("missing expected CSIP-AUS CBOM fields: ext=%v lfdi=%v sfdi=%v indef=%v ccm8=%v",
			foundExt, foundLFDI, foundSFDI, foundIndef, foundCCM8Prop)
	}

	facts, err := DeriveCryptoPostureFacts(bom)
	if err != nil {
		t.Fatalf("DeriveCryptoPostureFacts() error = %v", err)
	}
	if facts.CSIPAUSTLSCCM8Compliant == nil || !*facts.CSIPAUSTLSCCM8Compliant {
		t.Fatalf("expected CSIPAUSTLSCCM8Compliant = true, got %v", facts.CSIPAUSTLSCCM8Compliant)
	}
	if facts.ExpiringCerts30D != 0 {
		t.Fatalf("expected ExpiringCerts30D = 0, got %d", facts.ExpiringCerts30D)
	}
}

func TestDeriveCryptoPostureFactsAt_MLKEM1024AndMLDSA87(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	t.Run("transitional ML-KEM-768 and ML-DSA-65 yield false", func(t *testing.T) {
		bom := &cdx.BOM{
			SerialNumber: "urn:uuid:55555555-5555-5555-5555-555555555501",
			Components: &[]cdx.Component{
				{
					BOMRef: "proto:tls:443",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "TLS 1.3",
					Properties: &[]cdx.Property{
						{Name: "qaudit:pqc:negotiated_group", Value: "X25519MLKEM768"},
						{Name: "qaudit:pqc:supported_groups", Value: "X25519MLKEM768, SecP256r1MLKEM768"},
						{Name: "qaudit:pqc:signature_schemes", Value: "ML-DSA-44, ML-DSA-65"},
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
			},
		}

		facts, err := DeriveCryptoPostureFactsAt(bom, now)
		if err != nil {
			t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
		}
		if facts.FIPSPQCKEMMLKEM1024Ready == nil || *facts.FIPSPQCKEMMLKEM1024Ready {
			t.Fatalf("FIPSPQCKEMMLKEM1024Ready = %v, want false", facts.FIPSPQCKEMMLKEM1024Ready)
		}
		if facts.FIPSPQCSigMLDSA87Ready == nil || *facts.FIPSPQCSigMLDSA87Ready {
			t.Fatalf("FIPSPQCSigMLDSA87Ready = %v, want false", facts.FIPSPQCSigMLDSA87Ready)
		}
		if facts.LegacyOutboundUnrestrictedProtocols == nil || *facts.LegacyOutboundUnrestrictedProtocols != 0 {
			t.Fatalf("LegacyOutboundUnrestrictedProtocols = %v, want 0", facts.LegacyOutboundUnrestrictedProtocols)
		}
	})

	t.Run("ML-KEM-1024 via algorithm component and ML-DSA-87 via cert sig alg prop", func(t *testing.T) {
		bom := &cdx.BOM{
			SerialNumber: "urn:uuid:55555555-5555-5555-5555-555555555502",
			Components: &[]cdx.Component{
				{
					BOMRef: "proto:tls:443",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "TLS 1.3",
					Properties: &[]cdx.Property{
						{Name: "qaudit:tls:signature_algorithms_cert", Value: "ecdsa_secp384r1_sha384, ML-DSA-87"},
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
			},
		}

		facts, err := DeriveCryptoPostureFactsAt(bom, now)
		if err != nil {
			t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
		}
		if facts.FIPSPQCKEMMLKEM1024Ready == nil || !*facts.FIPSPQCKEMMLKEM1024Ready {
			t.Fatalf("FIPSPQCKEMMLKEM1024Ready = %v, want true", facts.FIPSPQCKEMMLKEM1024Ready)
		}
		if facts.FIPSPQCSigMLDSA87Ready == nil || !*facts.FIPSPQCSigMLDSA87Ready {
			t.Fatalf("FIPSPQCSigMLDSA87Ready = %v, want true", facts.FIPSPQCSigMLDSA87Ready)
		}
	})

	t.Run("ML-KEM-1024 via protocol supported_groups 0x11ED and ML-DSA-87 via mtls_client_sig_algs 0x0906", func(t *testing.T) {
		bom := &cdx.BOM{
			SerialNumber: "urn:uuid:55555555-5555-5555-5555-555555555503",
			Components: &[]cdx.Component{
				{
					BOMRef: "proto:tls:443",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "TLS 1.3",
					Properties: &[]cdx.Property{
						{Name: "qaudit:pqc:supported_groups", Value: "X25519, 0x11ED"},
						{Name: "qaudit:tls:mtls_client_sig_algs", Value: "0x0906"},
					},
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type:    cdx.CryptoProtocolTypeTLS,
							Version: "1.3",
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
			t.Fatalf("FIPSPQCKEMMLKEM1024Ready = %v, want true", facts.FIPSPQCKEMMLKEM1024Ready)
		}
		if facts.FIPSPQCSigMLDSA87Ready == nil || !*facts.FIPSPQCSigMLDSA87Ready {
			t.Fatalf("FIPSPQCSigMLDSA87Ready = %v, want true", facts.FIPSPQCSigMLDSA87Ready)
		}
	})
}

func TestDeriveCryptoPostureFactsAt_LegacyOutboundUnrestrictedProtocols(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	t.Run("clean modern transports yield 0", func(t *testing.T) {
		bom := &cdx.BOM{
			SerialNumber: "urn:uuid:66666666-6666-6666-6666-666666666601",
			Components: &[]cdx.Component{
				{
					BOMRef: "proto:tls:example.com:443",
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
					BOMRef: "proto:tls:smpp-tls.example.com:2775",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "SMPP over TLS 1.2",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type:    cdx.CryptoProtocolTypeTLS,
							Version: "1.2",
						},
					},
				},
				{
					BOMRef: "proto:quic:example.com:443",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "QUIC",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type:    cdx.CryptoProtocolType("quic"),
							Version: "1",
						},
					},
				},
				{
					BOMRef: "proto:ssh:bastion.example.com:22",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "SSH 2.0",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type:    cdx.CryptoProtocolType("ssh"),
							Version: "SSH-2.0",
						},
					},
				},
				{
					BOMRef: "proto:ikev2:vpn.example.com:500",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "IKEv2",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type:    cdx.CryptoProtocolType("ikev2"),
							Version: "2.0",
						},
					},
				},
			},
		}

		facts, err := DeriveCryptoPostureFactsAt(bom, now)
		if err != nil {
			t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
		}
		if facts.LegacyOutboundUnrestrictedProtocols == nil || *facts.LegacyOutboundUnrestrictedProtocols != 0 {
			t.Fatalf("LegacyOutboundUnrestrictedProtocols = %v, want 0", facts.LegacyOutboundUnrestrictedProtocols)
		}
	})

	t.Run("deprecated and cleartext listeners are counted once per component", func(t *testing.T) {
		bom := &cdx.BOM{
			SerialNumber: "urn:uuid:66666666-6666-6666-6666-666666666602",
			Components: &[]cdx.Component{
				{
					// 1. TLS 1.0/1.1
					BOMRef: "proto:tls:legacy.example.com:443",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "TLS 1.0",
					Properties: &[]cdx.Property{
						{Name: "qaudit:tls:supported_versions", Value: "TLS 1.0, TLS 1.1, TLS 1.2"},
					},
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type:    cdx.CryptoProtocolTypeTLS,
							Version: "1.0",
						},
					},
				},
				{
					// 2. SSL 3.0
					BOMRef: "proto:tls:ssl3.example.com:443",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "SSL 3.0",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type:    cdx.CryptoProtocolTypeTLS,
							Version: "SSL 3.0",
						},
					},
				},
				{
					// 3. SSHv1
					BOMRef: "proto:ssh:old.example.com:22",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "SSH-1.99",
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
					// 4. Unencrypted SMPP:2775 (empty TLS version on legacy port)
					BOMRef: "proto:tls:smpp.example.com:2775",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "SMPP",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type: cdx.CryptoProtocolTypeTLS,
						},
					},
				},
				{
					// 5. Modbus:502
					BOMRef: "proto:other:plc.example.com:502",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "Modbus TCP",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type: cdx.CryptoProtocolTypeOther,
						},
					},
				},
				{
					// 6. DNP3:20000
					BOMRef: "proto:other:scada.example.com:20000",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "DNP3",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type: cdx.CryptoProtocolTypeOther,
						},
					},
				},
				{
					// 7. Cleartext B2B via property
					BOMRef: "proto:other:b2b.example.com:8080",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "AEMO B2B",
					Properties: &[]cdx.Property{
						{Name: "qaudit:protocol:cleartext", Value: "true"},
					},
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
		if facts.LegacyOutboundUnrestrictedProtocols == nil || *facts.LegacyOutboundUnrestrictedProtocols != 7 {
			t.Fatalf("LegacyOutboundUnrestrictedProtocols = %v, want 7", facts.LegacyOutboundUnrestrictedProtocols)
		}
	})
}

func TestDeriveCryptoPostureFactsAt_MTLSClientAuthEndpoints(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	v, err := validate.New()
	if err != nil {
		t.Fatalf("validate.New() error = %v", err)
	}

	t.Run("zero_when_no_mtls_properties", func(t *testing.T) {
		bom := &cdx.BOM{
			SerialNumber: "urn:uuid:22222222-2222-2222-2222-222222222201",
			Components: &[]cdx.Component{
				{
					BOMRef: "proto:tls:plain.example.com:443",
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
			},
		}

		facts, err := DeriveCryptoPostureFactsAt(bom, now)
		if err != nil {
			t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
		}
		if facts.MTLSClientAuthEndpoints == nil {
			t.Fatalf("MTLSClientAuthEndpoints = nil, want non-nil pointer to 0")
		}
		if *facts.MTLSClientAuthEndpoints != 0 {
			t.Fatalf("MTLSClientAuthEndpoints = %d, want 0", *facts.MTLSClientAuthEndpoints)
		}
	})

	t.Run("counts_distinct_endpoints_without_double_counting", func(t *testing.T) {
		bom := &cdx.BOM{
			SerialNumber: "urn:uuid:22222222-2222-2222-2222-222222222202",
			Components: &[]cdx.Component{
				{
					// TLS 1.2 CertificateRequest with multiple mTLS properties -> counts once.
					BOMRef: "proto:tls:tls12-mtls.example.com:443",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "TLS 1.2 mTLS",
					Properties: &[]cdx.Property{
						{Name: "qaudit:tls:mtls_client_cert_requested", Value: "true"},
						{Name: "qaudit:tls:mtls_client_cert_required", Value: "true"},
						{Name: "qaudit:tls:mtls_acceptable_ca_dns", Value: "CN=Sector Root CA"},
					},
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type:    cdx.CryptoProtocolTypeTLS,
							Version: "1.2",
						},
					},
				},
				{
					// TLS 1.3 handshake CertificateRequest -> counts once.
					BOMRef: "proto:tls:tls13-mtls.example.com:443",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "TLS 1.3 mTLS",
					Properties: &[]cdx.Property{
						{Name: "qaudit:tls:mtls_client_cert_requested", Value: "true"},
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
					// TLS 1.3 post-handshake auth -> counts once.
					BOMRef: "proto:tls:tls13-pha.example.com:443",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "TLS 1.3 PHA",
					Properties: &[]cdx.Property{
						{Name: "qaudit:tls:mtls_post_handshake_auth", Value: "true"},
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
					// TLS 1.3 without mTLS (blank acceptable_ca_dns must not count).
					BOMRef: "proto:tls:no-mtls.example.com:443",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "TLS 1.3 No mTLS",
					Properties: &[]cdx.Property{
						{Name: "qaudit:tls:mtls_acceptable_ca_dns", Value: "   "},
					},
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							Type:    cdx.CryptoProtocolTypeTLS,
							Version: "1.3",
						},
					},
				},
			},
		}

		facts, err := DeriveCryptoPostureFactsAt(bom, now)
		if err != nil {
			t.Fatalf("DeriveCryptoPostureFactsAt() error = %v", err)
		}
		if facts.MTLSClientAuthEndpoints == nil || *facts.MTLSClientAuthEndpoints != 3 {
			t.Fatalf("MTLSClientAuthEndpoints = %v, want 3", facts.MTLSClientAuthEndpoints)
		}

		bundle, err := BuildFactBundleAt(testEntityProfile(), bom, "22222222-2222-2222-2222-222222222202", now)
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
		if _, err := v.ValidateFactBundle(raw); err != nil {
			t.Fatalf("ValidateFactBundle() error = %v", err)
		}
	})
}
