package tlsraw

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"strings"
)

// OIDDelegationUsage is RFC 9345 Extension id-ce-delegationUsage (1.3.6.1.4.1.44363.44).
var OIDDelegationUsage = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 44363, 44}

// MaxDelegatedCredentialValidSeconds is 7 days (604800 seconds) per RFC 9345.
const MaxDelegatedCredentialValidSeconds uint32 = 7 * 24 * 60 * 60

// DelegatedCredentialInfo captures parsed RFC 9345 delegated_credential metadata.
type DelegatedCredentialInfo struct {
	ValidTimeSeconds      uint32 `json:"valid_time_seconds"`
	ExpectedCertVerifyAlg uint16 `json:"expected_cert_verify_alg"`
	ExpectedAlgName       string `json:"expected_alg_name"`
	SPKIDer               []byte `json:"spki_der,omitempty"`
	LeafHasDelegationOID  bool   `json:"leaf_has_delegation_oid"`
	LeafHasDigitalSigKU   bool   `json:"leaf_has_digital_sig_ku"`
	ValidLifetimeBoundOK  bool   `json:"valid_lifetime_bound_ok"`
	ClassicalUnderPQCLeaf bool   `json:"classical_under_pqc_leaf"`
}

// ParseDelegatedCredential parses RFC 9345 Credential struct:
//
//	struct {
//	    uint32 valid_time;
//	    SignatureScheme expected_cert_verify_algorithm;
//	    opaque ASN1_subjectPublicKeyInfo<1..2^24-1>;
//	} Credential;
//
// Followed optionally by DelegatedCredential algorithm + signature.
func ParseDelegatedCredential(raw []byte, leaf *x509.Certificate) (*DelegatedCredentialInfo, error) {
	if len(raw) < 9 {
		return nil, errors.New("rfc9345: delegated credential payload truncated")
	}
	validTime := binary.BigEndian.Uint32(raw[0:4])
	sigAlg := binary.BigEndian.Uint16(raw[4:6])
	spkiLen := int(raw[6])<<16 | int(raw[7])<<8 | int(raw[8])
	if spkiLen <= 0 || 9+spkiLen > len(raw) {
		return nil, errors.New("rfc9345: invalid ASN1_subjectPublicKeyInfo length")
	}
	spki := make([]byte, spkiLen)
	copy(spki, raw[9:9+spkiLen])

	info := &DelegatedCredentialInfo{
		ValidTimeSeconds:      validTime,
		ExpectedCertVerifyAlg: sigAlg,
		ExpectedAlgName:       signatureSchemeName(sigAlg),
		SPKIDer:               spki,
		ValidLifetimeBoundOK:  validTime > 0 && validTime <= MaxDelegatedCredentialValidSeconds,
	}

	if leaf != nil {
		info.LeafHasDigitalSigKU = (leaf.KeyUsage & x509.KeyUsageDigitalSignature) != 0
		for _, ext := range leaf.Extensions {
			if ext.Id.Equal(OIDDelegationUsage) {
				info.LeafHasDelegationOID = true
				break
			}
		}
		leafSigUpper := strings.ToUpper(leaf.SignatureAlgorithm.String())
		leafPQ := strings.Contains(leafSigUpper, "ML-DSA") || strings.Contains(leafSigUpper, "SLH-DSA")
		if !leafPQ && len(leaf.RawSubjectPublicKeyInfo) > 0 {
			var spki struct {
				Alg struct {
					OID asn1.ObjectIdentifier
				}
				BitString asn1.BitString
			}
			if _, err := asn1.Unmarshal(leaf.RawSubjectPublicKeyInfo, &spki); err == nil {
				oidStr := spki.Alg.OID.String()
				if strings.HasPrefix(oidStr, "1.3.6.1.5.5.7.6.") || strings.HasPrefix(oidStr, "2.16.840.1.101.3.4.3.") || strings.HasPrefix(oidStr, "2.16.840.1.101.3.4.4.") {
					leafPQ = true
				}
			}
		}
		if !leafPQ && strings.HasPrefix(leaf.PublicKeyAlgorithm.String(), "Unknown") {
			leafPQ = true
		}
		info.ClassicalUnderPQCLeaf = leafPQ && isClassicalSigScheme(sigAlg)
	}

	return info, nil
}

func isClassicalSigScheme(alg uint16) bool {
	return alg != SigMLDSA44 && alg != SigMLDSA65 && alg != SigMLDSA87
}

func signatureSchemeName(alg uint16) string {
	switch alg {
	case SigECDSASecp256r1SHA256:
		return "ecdsa_secp256r1_sha256"
	case SigECDSASecp384r1SHA384:
		return "ecdsa_secp384r1_sha384"
	case SigECDSASecp521r1SHA512:
		return "ecdsa_secp521r1_sha512"
	case SigRSAPSSSHA256:
		return "rsa_pss_rsae_sha256"
	case SigRSAPSSSHA384:
		return "rsa_pss_rsae_sha384"
	case SigRSAPSSSHA512:
		return "rsa_pss_rsae_sha512"
	case SigEd25519:
		return "ed25519"
	case SigMLDSA44:
		return "mldsa44"
	case SigMLDSA65:
		return "mldsa65"
	case SigMLDSA87:
		return "mldsa87"
	default:
		return "unknown"
	}
}
