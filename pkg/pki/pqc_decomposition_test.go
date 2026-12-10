package pki

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func TestCompositeDecomposition_AllRFC10073OIDs(t *testing.T) {
	if len(compositeOIDRegistry) != 17 {
		t.Fatalf("expected 17 RFC 10073 composite OIDs, got %d", len(compositeOIDRegistry))
	}
	for oid, spec := range compositeOIDRegistry {
		decomp, ok := DecomposeCompositeOID(oid)
		if !ok || decomp == nil {
			t.Fatalf("DecomposeCompositeOID(%s) failed", oid)
		}
		if decomp.CombinerName != spec.Name || decomp.CombinerOID != oid {
			t.Fatalf("unexpected combiner identity: %+v", decomp)
		}
		if decomp.PQCAlgorithm != "ML-DSA" || decomp.PQCParameterSet != spec.MLDSAVariant {
			t.Fatalf("unexpected PQC fields: %+v", decomp)
		}
		if decomp.ClassicalAlgorithm != spec.TradAlg {
			t.Fatalf("unexpected classical alg: %+v", decomp)
		}
		if len(decomp.DependsOnAlgorithms) != 2 || decomp.DependsOnAlgorithms[0] != spec.MLDSAVariant || decomp.DependsOnAlgorithms[1] != spec.TradAlg {
			t.Fatalf("unexpected DependsOnAlgorithms: %+v", decomp.DependsOnAlgorithms)
		}
	}

	if _, ok := DecomposeCompositeOID("1.2.3.4.5.999"); ok {
		t.Fatalf("expected unknown OID to return false")
	}
}

func TestInspectPQCCertificate_CompositeDecompositionAndRFC9881SigParams(t *testing.T) {
	buildCert := func(spkiOID asn1.ObjectIdentifier, keyBytes []byte, sigOID asn1.ObjectIdentifier, sigParams asn1.RawValue) []byte {
		tbs, _ := asn1.Marshal(struct {
			V   int `asn1:"optional,explicit,tag:0,default:0"`
			Ser *big.Int
			Sig pkix.AlgorithmIdentifier
			Iss pkix.RDNSequence
			Val struct {
				NotBefore, NotAfter time.Time
			}
			Sub pkix.RDNSequence
			Key asn1SPKI
		}{
			V:   2,
			Ser: big.NewInt(7),
			Sig: pkix.AlgorithmIdentifier{Algorithm: sigOID, Parameters: sigParams},
			Iss: pkix.RDNSequence{{pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "CA"}}},
			Val: struct{ NotBefore, NotAfter time.Time }{time.Now().Add(-time.Hour), time.Now().Add(time.Hour)},
			Sub: pkix.RDNSequence{{pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Leaf"}}},
			Key: asn1SPKI{
				Algorithm: pkix.AlgorithmIdentifier{Algorithm: spkiOID},
				PublicKey: asn1.BitString{Bytes: keyBytes, BitLength: len(keyBytes) * 8},
			},
		})
		der, _ := asn1.Marshal(struct {
			TBS asn1.RawValue
			Sig pkix.AlgorithmIdentifier
			Val asn1.BitString
		}{
			TBS: asn1.RawValue{FullBytes: tbs},
			Sig: pkix.AlgorithmIdentifier{Algorithm: sigOID, Parameters: sigParams},
			Val: asn1.BitString{Bytes: []byte{1, 2}, BitLength: 16},
		})
		return der
	}

	// 1. RFC 10073 Composite MLDSA44-ECDSA-P256-SHA256
	compKey, _ := asn1.Marshal([]asn1.BitString{
		{Bytes: []byte{0x01, 0x02, 0x03}, BitLength: 24},
		{Bytes: []byte{0x04, 0x05, 0x06}, BitLength: 24},
	})
	compOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 40}
	compDER := buildCert(compOID, compKey, compOID, asn1.RawValue{})

	insp, err := InspectPQCCertificate(compDER)
	if err != nil {
		t.Fatalf("InspectPQCCertificate composite: %v", err)
	}
	if !insp.IsComposite || insp.Standard != "RFC10073" || insp.Decomposition == nil {
		t.Fatalf("expected RFC10073 decomposition, got %+v", insp)
	}
	if insp.Decomposition.CombinerName != "MLDSA44-ECDSA-P256-SHA256" || insp.Decomposition.PQCParameterSet != "ML-DSA-44" || insp.Decomposition.ClassicalAlgorithm != "ECDSA-P256" {
		t.Fatalf("unexpected decomposition: %+v", insp.Decomposition)
	}
	decomp, err := DecomposeCompositeDER(compDER)
	if err != nil || decomp.CombinerOID != "1.3.6.1.5.5.7.6.40" {
		t.Fatalf("DecomposeCompositeDER: %v %+v", err, decomp)
	}

	// 2. RFC 9881 Pure ML-DSA-65 with non-absent signature parameters -> violation
	mldsa65OID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	nullParams := asn1.RawValue{Tag: asn1.TagNull, FullBytes: []byte{0x05, 0x00}}
	badSigParamsDER := buildCert(mldsa65OID, []byte{0x01, 0x02}, mldsa65OID, nullParams)
	inspBad, err := InspectPQCCertificate(badSigParamsDER)
	if err != nil || len(inspBad.Violations) == 0 {
		t.Fatalf("expected RFC9881_SIG_PARAMETERS_MUST_BE_ABSENT violation, got %+v err=%v", inspBad, err)
	}
}
