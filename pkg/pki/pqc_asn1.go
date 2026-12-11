// Package pki implements RFC 10073 Composite ML-DSA, RFC 9881/9909/9935 pure PQC X.509
// profiles, 4-store WebPKI trust/revocation simulation, Chrome v1.8 EKU rules,
// RFC 9608 noRevAvail / Must-Staple checks, and RFC 9773 ACME ARI auditing.
package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/sha3"
)

const compositeDomainPrefix = "CompositeAlgorithmSignatures2025"

// CompositeSpec describes an RFC 10073 Composite ML-DSA signature/key algorithm OID.
type CompositeSpec struct {
	OID          string
	Name         string
	Label        string
	MLDSAVariant string // "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"
	TradAlg      string // "RSA-PSS", "RSA-PKCS15", "ECDSA-P256", "ECDSA-P384", "Ed25519", "Ed448"
	TradMinBits  int
	PreHash      string // "SHA256", "SHA512", "SHAKE256"
	Experimental bool
}

var compositeOIDRegistry = map[string]CompositeSpec{
	// RFC 10073 Composite ML-DSA (1.3.6.1.5.5.7.6.37 .. 53)
	"1.3.6.1.5.5.7.6.37": {OID: "1.3.6.1.5.5.7.6.37", Name: "MLDSA44-RSA2048-PSS-SHA256", Label: "COMPSIG-MLDSA44-RSA2048-PSS-SHA256", MLDSAVariant: "ML-DSA-44", TradAlg: "RSA-PSS", TradMinBits: 2048, PreHash: "SHA256"},
	"1.3.6.1.5.5.7.6.38": {OID: "1.3.6.1.5.5.7.6.38", Name: "MLDSA44-RSA2048-PKCS15-SHA256", Label: "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", MLDSAVariant: "ML-DSA-44", TradAlg: "RSA-PKCS15", TradMinBits: 2048, PreHash: "SHA256"},
	"1.3.6.1.5.5.7.6.39": {OID: "1.3.6.1.5.5.7.6.39", Name: "MLDSA44-Ed25519-SHA512", Label: "COMPSIG-MLDSA44-Ed25519-SHA512", MLDSAVariant: "ML-DSA-44", TradAlg: "Ed25519", TradMinBits: 256, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.40": {OID: "1.3.6.1.5.5.7.6.40", Name: "MLDSA44-ECDSA-P256-SHA256", Label: "COMPSIG-MLDSA44-ECDSA-P256-SHA256", MLDSAVariant: "ML-DSA-44", TradAlg: "ECDSA-P256", TradMinBits: 256, PreHash: "SHA256"},
	"1.3.6.1.5.5.7.6.41": {OID: "1.3.6.1.5.5.7.6.41", Name: "MLDSA65-RSA3072-PSS-SHA512", Label: "COMPSIG-MLDSA65-RSA3072-PSS-SHA512", MLDSAVariant: "ML-DSA-65", TradAlg: "RSA-PSS", TradMinBits: 3072, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.42": {OID: "1.3.6.1.5.5.7.6.42", Name: "MLDSA65-RSA3072-PKCS15-SHA512", Label: "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", MLDSAVariant: "ML-DSA-65", TradAlg: "RSA-PKCS15", TradMinBits: 3072, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.43": {OID: "1.3.6.1.5.5.7.6.43", Name: "MLDSA65-RSA4096-PSS-SHA512", Label: "COMPSIG-MLDSA65-RSA4096-PSS-SHA512", MLDSAVariant: "ML-DSA-65", TradAlg: "RSA-PSS", TradMinBits: 4096, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.44": {OID: "1.3.6.1.5.5.7.6.44", Name: "MLDSA65-RSA4096-PKCS15-SHA512", Label: "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", MLDSAVariant: "ML-DSA-65", TradAlg: "RSA-PKCS15", TradMinBits: 4096, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.45": {OID: "1.3.6.1.5.5.7.6.45", Name: "MLDSA65-ECDSA-P256-SHA512", Label: "COMPSIG-MLDSA65-ECDSA-P256-SHA512", MLDSAVariant: "ML-DSA-65", TradAlg: "ECDSA-P256", TradMinBits: 256, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.46": {OID: "1.3.6.1.5.5.7.6.46", Name: "MLDSA65-ECDSA-P384-SHA512", Label: "COMPSIG-MLDSA65-ECDSA-P384-SHA512", MLDSAVariant: "ML-DSA-65", TradAlg: "ECDSA-P384", TradMinBits: 384, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.47": {OID: "1.3.6.1.5.5.7.6.47", Name: "MLDSA65-ECDSA-brainpoolP256r1-SHA512", Label: "COMPSIG-MLDSA65-ECDSA-BP256-SHA512", MLDSAVariant: "ML-DSA-65", TradAlg: "ECDSA-BP256", TradMinBits: 256, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.48": {OID: "1.3.6.1.5.5.7.6.48", Name: "MLDSA65-Ed25519-SHA512", Label: "COMPSIG-MLDSA65-Ed25519-SHA512", MLDSAVariant: "ML-DSA-65", TradAlg: "Ed25519", TradMinBits: 256, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.49": {OID: "1.3.6.1.5.5.7.6.49", Name: "MLDSA87-ECDSA-P384-SHA512", Label: "COMPSIG-MLDSA87-ECDSA-P384-SHA512", MLDSAVariant: "ML-DSA-87", TradAlg: "ECDSA-P384", TradMinBits: 384, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.50": {OID: "1.3.6.1.5.5.7.6.50", Name: "MLDSA87-ECDSA-brainpoolP384r1-SHA512", Label: "COMPSIG-MLDSA87-ECDSA-BP384-SHA512", MLDSAVariant: "ML-DSA-87", TradAlg: "ECDSA-BP384", TradMinBits: 384, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.51": {OID: "1.3.6.1.5.5.7.6.51", Name: "MLDSA87-Ed448-SHAKE256", Label: "COMPSIG-MLDSA87-Ed448-SHAKE256", MLDSAVariant: "ML-DSA-87", TradAlg: "Ed448", TradMinBits: 448, PreHash: "SHAKE256"},
	"1.3.6.1.5.5.7.6.52": {OID: "1.3.6.1.5.5.7.6.52", Name: "MLDSA87-RSA3072-PSS-SHA512", Label: "COMPSIG-MLDSA87-RSA3072-PSS-SHA512", MLDSAVariant: "ML-DSA-87", TradAlg: "RSA-PSS", TradMinBits: 3072, PreHash: "SHA512"},
	"1.3.6.1.5.5.7.6.53": {OID: "1.3.6.1.5.5.7.6.53", Name: "MLDSA87-RSA4096-PSS-SHA512", Label: "COMPSIG-MLDSA87-RSA4096-PSS-SHA512", MLDSAVariant: "ML-DSA-87", TradAlg: "RSA-PSS", TradMinBits: 4096, PreHash: "SHA512"},
}

// Pure PQC X.509 OID registries per RFC 9881, RFC 9909, RFC 9935.
var (
	PureMLDSAOIDs = map[string]string{
		"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	}
	ForbiddenHashMLDSAOIDs = map[string]string{
		"2.16.840.1.101.3.4.3.32": "HashML-DSA-44-with-SHA512",
		"2.16.840.1.101.3.4.3.33": "HashML-DSA-65-with-SHA512",
		"2.16.840.1.101.3.4.3.34": "HashML-DSA-87-with-SHA512",
	}
	SLHDSAOIDs = map[string]string{
		"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
		"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
		"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
		"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
		"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
		"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
		"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
		"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
		"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
		"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
		"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
		"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
		// RFC 9909 permits HashSLH-DSA OIDs in X.509
		"2.16.840.1.101.3.4.3.35": "HashSLH-DSA-SHA2-128s-with-SHA256",
		"2.16.840.1.101.3.4.3.36": "HashSLH-DSA-SHA2-128f-with-SHA256",
		"2.16.840.1.101.3.4.3.37": "HashSLH-DSA-SHA2-192s-with-SHA512",
		"2.16.840.1.101.3.4.3.38": "HashSLH-DSA-SHA2-192f-with-SHA512",
		"2.16.840.1.101.3.4.3.39": "HashSLH-DSA-SHA2-256s-with-SHA512",
		"2.16.840.1.101.3.4.3.40": "HashSLH-DSA-SHA2-256f-with-SHA512",
		"2.16.840.1.101.3.4.3.41": "HashSLH-DSA-SHAKE-128s-with-SHAKE128",
		"2.16.840.1.101.3.4.3.42": "HashSLH-DSA-SHAKE-128f-with-SHAKE128",
		"2.16.840.1.101.3.4.3.43": "HashSLH-DSA-SHAKE-192s-with-SHAKE256",
		"2.16.840.1.101.3.4.3.44": "HashSLH-DSA-SHAKE-192f-with-SHAKE256",
		"2.16.840.1.101.3.4.3.45": "HashSLH-DSA-SHAKE-256s-with-SHAKE256",
		"2.16.840.1.101.3.4.3.46": "HashSLH-DSA-SHAKE-256f-with-SHAKE256",
	}
	MLKEMSPKIOIDs = map[string]string{
		"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
		"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
		"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
	}
	CompositeKEMOIDS = map[string]string{
		"1.3.6.1.5.5.7.6.56": "MLKEM768-RSA2048",
		"1.3.6.1.5.5.7.6.57": "MLKEM768-RSA3072",
		"1.3.6.1.5.5.7.6.58": "MLKEM768-RSA4096",
		"1.3.6.1.5.5.7.6.59": "MLKEM768-X25519",
		"1.3.6.1.5.5.7.6.60": "MLKEM768-ECDH-P256",
		"1.3.6.1.5.5.7.6.61": "MLKEM768-ECDH-P384",
		"1.3.6.1.5.5.7.6.63": "MLKEM1024-ECDH-P384",
		"1.3.6.1.5.5.7.6.65": "MLKEM1024-X448",
		"1.3.6.1.5.5.7.6.66": "MLKEM1024-ECDH-P521",
	}
)

// ComponentKeyInfo describes an individual half of a composite X.509 key.
type ComponentKeyInfo struct {
	Algorithm  string
	KeyBits    int
	SPKISHA256 string
	RawKey     []byte
}

// CompositeDecomposition provides structured component metadata for an RFC 10073
// Composite ML-DSA algorithm, enabling CycloneDX 1.7.2 CBOM combiner emission
// with dependsOn links to both the PQC and classical component algorithms.
type CompositeDecomposition struct {
	CombinerName        string   `json:"combiner_name"`
	CombinerOID         string   `json:"combiner_oid"`
	PQCAlgorithm        string   `json:"pqc_algorithm"`
	PQCParameterSet     string   `json:"pqc_parameter_set"`
	ClassicalAlgorithm  string   `json:"classical_algorithm"`
	ClassicalMinBits    int      `json:"classical_min_bits,omitempty"`
	PreHash             string   `json:"pre_hash,omitempty"`
	DependsOnAlgorithms []string `json:"depends_on_algorithms"`
}

// LookupCompositeSpec returns the RFC 10073 CompositeSpec for an OID, if known.
func LookupCompositeSpec(oid string) (CompositeSpec, bool) {
	spec, ok := compositeOIDRegistry[oid]
	return spec, ok
}

// DecomposeCompositeOID returns a structured CompositeDecomposition for an
// RFC 10073 Composite ML-DSA OID.
func DecomposeCompositeOID(oid string) (*CompositeDecomposition, bool) {
	spec, ok := compositeOIDRegistry[oid]
	if !ok {
		return nil, false
	}
	return &CompositeDecomposition{
		CombinerName:        spec.Name,
		CombinerOID:         spec.OID,
		PQCAlgorithm:        "ML-DSA",
		PQCParameterSet:     spec.MLDSAVariant,
		ClassicalAlgorithm:  spec.TradAlg,
		ClassicalMinBits:    spec.TradMinBits,
		PreHash:             spec.PreHash,
		DependsOnAlgorithms: []string{spec.MLDSAVariant, spec.TradAlg},
	}, true
}

// DecomposeCompositeDER inspects raw X.509 DER and returns the RFC 10073
// CompositeDecomposition if the certificate uses a Composite ML-DSA SPKI OID.
func DecomposeCompositeDER(certDER []byte) (*CompositeDecomposition, error) {
	insp, err := InspectPQCCertificate(certDER)
	if err != nil {
		return nil, err
	}
	if insp.Decomposition == nil {
		return nil, fmt.Errorf("rfc10073: certificate OID %s is not a known composite ML-DSA algorithm", insp.OID)
	}
	return insp.Decomposition, nil
}

// PQCCertInspection captures RFC 10073 / 9881 / 9909 / 9935 dissection results.
type PQCCertInspection struct {
	Standard        string // "RFC10073" | "RFC9881" | "RFC9909" | "RFC9935" | "Experimental-CompositeKEM"
	AlgorithmName   string
	OID             string
	IsComposite     bool
	IsExperimental  bool
	Violations      []string
	Components      []ComponentKeyInfo
	Decomposition   *CompositeDecomposition
	SignatureValid  bool
	VerificationErr string
}

type asn1CertMinimal struct {
	TBSCertificate asn1.RawValue
	SigAlg         pkix.AlgorithmIdentifier
	Signature      asn1.BitString
}

type asn1SPKI struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// InspectPQCCertificate dissects raw X.509 DER for RFC 10073 composite ML-DSA,
// RFC 9881 pure ML-DSA (forbidding HashML-DSA and non-absent parameters),
// RFC 9909 SLH-DSA, and RFC 9935 ML-KEM key-only SPKIs.
func InspectPQCCertificate(certDER []byte) (*PQCCertInspection, error) {
	var parsed asn1CertMinimal
	if _, err := asn1.Unmarshal(certDER, &parsed); err != nil {
		return nil, err
	}

	// Extract SubjectPublicKeyInfo from TBS
	spkiBytes, err := extractSPKIFromTBS(parsed.TBSCertificate.FullBytes)
	if err != nil {
		return nil, err
	}
	var spki asn1SPKI
	if _, err := asn1.Unmarshal(spkiBytes, &spki); err != nil {
		return nil, err
	}

	spkiOID := spki.Algorithm.Algorithm.String()
	sigOID := parsed.SigAlg.Algorithm.String()

	out := &PQCCertInspection{OID: spkiOID}

	// 1. Forbidden HashML-DSA check (RFC 9881) & signature parameter absence
	if name, bad := ForbiddenHashMLDSAOIDs[sigOID]; bad {
		out.Standard = "RFC9881"
		out.AlgorithmName = name
		out.Violations = append(out.Violations, "RFC9881_FORBIDDEN_HASH_MLDSA_SIG:"+name)
	}
	if name, bad := ForbiddenHashMLDSAOIDs[spkiOID]; bad {
		out.Standard = "RFC9881"
		out.AlgorithmName = name
		out.Violations = append(out.Violations, "RFC9881_FORBIDDEN_HASH_MLDSA_SPKI:"+name)
	}
	if _, ok := PureMLDSAOIDs[sigOID]; ok && len(parsed.SigAlg.Parameters.FullBytes) > 0 {
		out.Violations = append(out.Violations, "RFC9881_SIG_PARAMETERS_MUST_BE_ABSENT")
	}

	// 2. Pure ML-DSA (RFC 9881)
	if name, ok := PureMLDSAOIDs[spkiOID]; ok {
		out.Standard = "RFC9881"
		out.AlgorithmName = name
		if len(spki.Algorithm.Parameters.FullBytes) > 0 {
			out.Violations = append(out.Violations, "RFC9881_PARAMETERS_MUST_BE_ABSENT")
		}
		h := sha256.Sum256(spki.PublicKey.Bytes)
		out.Components = append(out.Components, ComponentKeyInfo{
			Algorithm:  name,
			SPKISHA256: hex.EncodeToString(h[:]),
			RawKey:     spki.PublicKey.Bytes,
		})
		return out, nil
	}

	// 3. SLH-DSA / HashSLH-DSA (RFC 9909)
	if name, ok := SLHDSAOIDs[spkiOID]; ok {
		out.Standard = "RFC9909"
		out.AlgorithmName = name
		if len(spki.Algorithm.Parameters.FullBytes) > 0 {
			out.Violations = append(out.Violations, "RFC9909_PARAMETERS_MUST_BE_ABSENT")
		}
		h := sha256.Sum256(spki.PublicKey.Bytes)
		out.Components = append(out.Components, ComponentKeyInfo{
			Algorithm:  name,
			SPKISHA256: hex.EncodeToString(h[:]),
			RawKey:     spki.PublicKey.Bytes,
		})
		return out, nil
	}

	// 4. Key-only ML-KEM SPKI (RFC 9935)
	if name, ok := MLKEMSPKIOIDs[spkiOID]; ok {
		out.Standard = "RFC9935"
		out.AlgorithmName = name
		if len(spki.Algorithm.Parameters.FullBytes) > 0 {
			out.Violations = append(out.Violations, "RFC9935_PARAMETERS_MUST_BE_ABSENT")
		}
		if sigOID == spkiOID {
			out.Violations = append(out.Violations, "RFC9935_KEM_CANNOT_SIGN_CERT")
		}
		h := sha256.Sum256(spki.PublicKey.Bytes)
		out.Components = append(out.Components, ComponentKeyInfo{
			Algorithm:  name,
			SPKISHA256: hex.EncodeToString(h[:]),
			RawKey:     spki.PublicKey.Bytes,
		})
		return out, nil
	}

	// 5. Experimental Composite ML-KEM (draft-ietf-lamps-pq-composite-kem-24)
	if name, ok := CompositeKEMOIDS[spkiOID]; ok {
		out.Standard = "Experimental-CompositeKEM"
		out.AlgorithmName = name
		out.IsComposite = true
		out.IsExperimental = true
		return out, nil
	}

	// 6. RFC 10073 Composite ML-DSA
	if spec, ok := compositeOIDRegistry[spkiOID]; ok {
		out.Standard = "RFC10073"
		out.AlgorithmName = spec.Name
		out.IsComposite = true
		decomp, _ := DecomposeCompositeOID(spkiOID)
		out.Decomposition = decomp
		comps, err := ParseCompositeKeyComponents(spec, spki.PublicKey.Bytes)
		if err != nil {
			out.Violations = append(out.Violations, "RFC10073_MALFORMED_COMPOSITE_SPKI:"+err.Error())
		} else {
			out.Components = comps
		}
		return out, nil
	}

	return out, nil
}

// ParseCompositeKeyComponents unpacks RFC 10073 CompositeSignaturePublicKey (SEQUENCE OF 2 BIT STRINGs).
func ParseCompositeKeyComponents(spec CompositeSpec, keyBytes []byte) ([]ComponentKeyInfo, error) {
	var bits [2]asn1.BitString
	var seq []asn1.BitString
	if _, err := asn1.Unmarshal(keyBytes, &seq); err != nil || len(seq) != 2 {
		return nil, errors.New("expected SEQUENCE OF 2 BIT STRINGs")
	}
	bits[0], bits[1] = seq[0], seq[1]

	h0 := sha256.Sum256(bits[0].Bytes)
	h1 := sha256.Sum256(bits[1].Bytes)
	return []ComponentKeyInfo{
		{
			Algorithm:  spec.MLDSAVariant,
			SPKISHA256: hex.EncodeToString(h0[:]),
			RawKey:     bits[0].Bytes,
		},
		{
			Algorithm:  spec.TradAlg,
			KeyBits:    spec.TradMinBits,
			SPKISHA256: hex.EncodeToString(h1[:]),
			RawKey:     bits[1].Bytes,
		},
	}, nil
}

// VerifyCompositeSignature independently verifies both the ML-DSA and traditional
// halves of an RFC 10073 composite signature over M' = Prefix || Label || len(ctx) || ctx || PH(M).
func VerifyCompositeSignature(oid string, compositeSPKIBytes, msg, compositeSigBytes, ctx []byte) error {
	spec, ok := compositeOIDRegistry[oid]
	if !ok {
		return fmt.Errorf("rfc10073: unknown composite OID %s", oid)
	}
	if len(ctx) > 255 {
		return errors.New("rfc10073: context > 255 bytes")
	}

	comps, err := ParseCompositeKeyComponents(spec, compositeSPKIBytes)
	if err != nil {
		return err
	}

	var sigSeq []asn1.BitString
	if _, err := asn1.Unmarshal(compositeSigBytes, &sigSeq); err != nil || len(sigSeq) != 2 {
		return errors.New("rfc10073: malformed composite signature SEQUENCE")
	}
	mldsaSig := sigSeq[0].Bytes
	tradSig := sigSeq[1].Bytes

	// Build M' = Prefix || Label || byte(len(ctx)) || ctx || PH(M)
	ph := prehash(spec.PreHash, msg)
	mPrime := make([]byte, 0, len(compositeDomainPrefix)+len(spec.Label)+1+len(ctx)+len(ph))
	mPrime = append(mPrime, compositeDomainPrefix...)
	mPrime = append(mPrime, spec.Label...)
	mPrime = append(mPrime, byte(len(ctx)))
	mPrime = append(mPrime, ctx...)
	mPrime = append(mPrime, ph...)

	// 1. Verify ML-DSA half
	if !verifyMLDSARaw(spec.MLDSAVariant, comps[0].RawKey, mPrime, mldsaSig) {
		return fmt.Errorf("rfc10073: %s half verification failed", spec.MLDSAVariant)
	}

	// 2. Verify Traditional half over M'
	if err := verifyTraditionalHalf(spec, comps[1].RawKey, mPrime, tradSig); err != nil {
		return fmt.Errorf("rfc10073: traditional %s half verification failed: %w", spec.TradAlg, err)
	}

	return nil
}

// DetectStandaloneComponentReuse flags if any component SPKI SHA-256 from a composite
// cert also appears standalone anywhere in the scanned certificate estate.
func DetectStandaloneComponentReuse(compositeSPKIs, standaloneSPKIs []string) []string {
	set := make(map[string]bool, len(standaloneSPKIs))
	for _, s := range standaloneSPKIs {
		set[s] = true
	}
	var reused []string
	for _, c := range compositeSPKIs {
		if set[c] {
			reused = append(reused, c)
		}
	}
	return reused
}

func prehash(alg string, msg []byte) []byte {
	switch alg {
	case "SHA256":
		s := sha256.Sum256(msg)
		return s[:]
	case "SHA512":
		s := sha512.Sum512(msg)
		return s[:]
	case "SHAKE256":
		var out [64]byte
		sha3.ShakeSum256(out[:], msg)
		return out[:]
	default:
		return msg
	}
}

func verifyMLDSARaw(variant string, pkBytes, msg, sig []byte) bool {
	var params mldsa.Parameters
	switch variant {
	case "ML-DSA-44":
		params = mldsa.MLDSA44()
	case "ML-DSA-65":
		params = mldsa.MLDSA65()
	case "ML-DSA-87":
		params = mldsa.MLDSA87()
	default:
		return false
	}
	// Prefer Go 1.27.5 stdlib crypto/mldsa; fall back to circl inside WithoutEnforcement
	// when running under FIPS 140-3 v1.0.0 module where stdlib ML-DSA is unavailable.
	if pk, err := mldsa.NewPublicKey(params, pkBytes); err == nil {
		if err := mldsa.Verify(pk, msg, sig, nil); err == nil {
			return true
		}
		// Only fall through if stdlib returned an operational/module error, otherwise check circl as well in case of FIPS module restriction.
		if !fips140.Enforced() {
			return false
		}
	}
	var ok bool
	fips140.WithoutEnforcement(func() {
		switch variant {
		case "ML-DSA-44":
			var pk mldsa44.PublicKey
			if pk.UnmarshalBinary(pkBytes) == nil {
				ok = mldsa44.Verify(&pk, msg, nil, sig)
			}
		case "ML-DSA-65":
			var pk mldsa65.PublicKey
			if pk.UnmarshalBinary(pkBytes) == nil {
				ok = mldsa65.Verify(&pk, msg, nil, sig)
			}
		case "ML-DSA-87":
			var pk mldsa87.PublicKey
			if pk.UnmarshalBinary(pkBytes) == nil {
				ok = mldsa87.Verify(&pk, msg, nil, sig)
			}
		}
	})
	return ok
}

func verifyTraditionalHalf(spec CompositeSpec, tradPubBytes, mPrime, sig []byte) error {
	switch {
	case spec.TradAlg == "Ed25519":
		if len(tradPubBytes) != ed25519.PublicKeySize {
			return errors.New("invalid Ed25519 key size")
		}
		if !ed25519.Verify(ed25519.PublicKey(tradPubBytes), mPrime, sig) {
			return errors.New("invalid Ed25519 signature")
		}
		return nil
	case spec.TradAlg == "Ed448":
		if len(tradPubBytes) != ed448.PublicKeySize {
			return errors.New("invalid Ed448 key size")
		}
		if !ed448.Verify(ed448.PublicKey(tradPubBytes), mPrime, sig, "") {
			return errors.New("invalid Ed448 signature")
		}
		return nil
	case strings.HasPrefix(spec.TradAlg, "ECDSA"):
		pubAny, err := x509.ParsePKIXPublicKey(tradPubBytes)
		if err != nil {
			return err
		}
		epk, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("not ECDSA public key")
		}
		digest := digestForPreHash(spec.PreHash, mPrime)
		if !ecdsa.VerifyASN1(epk, digest, sig) {
			return errors.New("invalid ECDSA signature")
		}
		return nil
	case strings.HasPrefix(spec.TradAlg, "RSA"):
		pubAny, err := x509.ParsePKCS1PublicKey(tradPubBytes)
		if err != nil {
			p2, err2 := x509.ParsePKIXPublicKey(tradPubBytes)
			if err2 != nil {
				return err
			}
			var ok bool
			pubAny, ok = p2.(*rsa.PublicKey)
			if !ok {
				return errors.New("not RSA public key")
			}
		}
		hAlg := crypto.SHA256
		if spec.PreHash == "SHA512" {
			hAlg = crypto.SHA512
		}
		digest := digestForPreHash(spec.PreHash, mPrime)
		if spec.TradAlg == "RSA-PSS" {
			return rsa.VerifyPSS(pubAny, hAlg, digest, sig, nil)
		}
		return rsa.VerifyPKCS1v15(pubAny, hAlg, digest, sig)
	default:
		return fmt.Errorf("unsupported traditional alg %s", spec.TradAlg)
	}
}

func digestForPreHash(alg string, data []byte) []byte {
	var h hash.Hash
	switch alg {
	case "SHA512":
		h = sha512.New()
	default:
		h = sha256.New()
	}
	h.Write(data)
	return h.Sum(nil)
}

func extractSPKIFromTBS(tbsFull []byte) ([]byte, error) {
	var seq struct {
		Raw asn1.RawContent
		V   asn1.RawValue `asn1:"optional,explicit,tag:0"`
		Ser asn1.RawValue
		Sig asn1.RawValue
		Iss asn1.RawValue
		Val asn1.RawValue
		Sub asn1.RawValue
		Key asn1.RawValue
	}
	if _, err := asn1.Unmarshal(tbsFull, &seq); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(seq.Key.FullBytes, []byte{0x30}) {
		return nil, errors.New("malformed SPKI in TBS")
	}
	return seq.Key.FullBytes, nil
}
