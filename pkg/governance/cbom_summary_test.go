package governance

import (
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

func TestSummarizeCBOM_Validation(t *testing.T) {
	if _, err := SummarizeCBOM(nil); err == nil {
		t.Fatal("expected error for nil BOM")
	}
	if _, err := SummarizeCBOM(&cdx.BOM{}); err == nil {
		t.Fatal("expected error for BOM without serialNumber")
	}
}

func TestSummarizeCBOMAt_FullMetrics(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	nist3 := 3
	nist5 := 5

	bom := &cdx.BOM{
		SerialNumber: "urn:uuid:11111111-1111-1111-1111-111111111111",
		Components: &[]cdx.Component{
			{
				BOMRef: "alg-hybrid-kem",
				Name:   "X25519MLKEM768",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveCombiner,
						NistQuantumSecurityLevel: &nist3,
					},
				},
			},
			{
				BOMRef: "alg-x25519",
				Name:   "X25519",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive: cdx.CryptoPrimitiveKeyAgree,
					},
				},
			},
			{
				BOMRef: "alg-mlkem1024",
				Name:   "SecP384r1MLKEM1024",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveCombiner,
						ParameterSetIdentifier:   "SecP384r1MLKEM1024",
						NistQuantumSecurityLevel: &nist5,
					},
				},
			},
			{
				BOMRef: "alg-ecdsa",
				Name:   "ECDSA-P256",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive: cdx.CryptoPrimitiveSignature,
					},
				},
			},
			{
				BOMRef: "alg-mldsa87",
				Name:   "ML-DSA-87",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:                cdx.CryptoPrimitiveSignature,
						ParameterSetIdentifier:   "ML-DSA-87",
						NistQuantumSecurityLevel: &nist5,
					},
				},
			},
			{
				BOMRef: "proto-tls-13",
				Name:   "TLS 1.3",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.3",
					},
				},
				Properties: &[]cdx.Property{
					{Name: "qaudit:tls:supported_versions", Value: "TLS 1.2, TLS 1.3"},
					{Name: "qaudit:tls:mtls_client_cert_requested", Value: "true"},
				},
			},
			{
				BOMRef: "proto-legacy-http",
				Name:   "http://example.com:80",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type: "http",
					},
				},
			},
			{
				BOMRef: "cert-expiring",
				Name:   "expiring.example.com",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeCertificate,
					CertificateProperties: &cdx.CertificateProperties{
						NotValidAfter: "2026-06-15T00:00:00Z",
					},
				},
			},
			{
				BOMRef: "cert-indefinite",
				Name:   "indefinite.example.com",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeCertificate,
					CertificateProperties: &cdx.CertificateProperties{
						NotValidAfter: "9999-12-31T23:59:59Z",
					},
				},
			},
		},
		Dependencies: &[]cdx.Dependency{
			{
				Ref:          "alg-hybrid-kem",
				Dependencies: &[]string{"alg-x25519"},
			},
		},
	}

	got, err := SummarizeCBOMAt(bom, now)
	if err != nil {
		t.Fatalf("SummarizeCBOMAt() error = %v", err)
	}

	if got.CBOMSerialNumber != bom.SerialNumber {
		t.Errorf("CBOMSerialNumber = %q, want %q", got.CBOMSerialNumber, bom.SerialNumber)
	}
	if got.MinTLSVersion != "1.2" {
		t.Errorf("MinTLSVersion = %q, want %q", got.MinTLSVersion, "1.2")
	}
	if !got.PQCKeyExchangeHybrid {
		t.Error("expected PQCKeyExchangeHybrid = true")
	}
	if got.QuantumVulnerableKEXCount != 0 {
		t.Errorf("QuantumVulnerableKEXCount = %d, want 0 (child of safe combiner)", got.QuantumVulnerableKEXCount)
	}
	if got.QuantumVulnerableSigCount != 1 {
		t.Errorf("QuantumVulnerableSigCount = %d, want 1", got.QuantumVulnerableSigCount)
	}
	if got.ExpiringCerts30D != 1 {
		t.Errorf("ExpiringCerts30D = %d, want 1", got.ExpiringCerts30D)
	}
	if !got.MLKEM1024Ready {
		t.Error("expected MLKEM1024Ready = true")
	}
	if !got.MLDSA87Ready {
		t.Error("expected MLDSA87Ready = true")
	}
	if got.LegacyProtocols != 1 {
		t.Errorf("LegacyProtocols = %d, want 1", got.LegacyProtocols)
	}
	if got.MTLSClientAuthEndpoints != 1 {
		t.Errorf("MTLSClientAuthEndpoints = %d, want 1", got.MTLSClientAuthEndpoints)
	}
}
