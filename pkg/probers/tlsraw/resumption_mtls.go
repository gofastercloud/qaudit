package tlsraw

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	ExtServerCertificateType uint16 = 0x0014 // RFC 7250 (RawPublicKey = 2)
	CertTypeX509             uint8  = 0
	CertTypeRawPublicKey     uint8  = 2

	PSKModeKE    uint8 = 0 // psk_ke (no forward secrecy / PQC)
	PSKModeDHEKE uint8 = 1 // psk_dhe_ke
)

// STEKAudit summarizes RFC 5077 TLS 1.2 session ticket encryption key hygiene.
type STEKAudit struct {
	KeyNameHex string
	AllZero    bool
	LowEntropy bool
}

// InspectTLS12TicketKeyName inspects the 16-byte key_name prefix of an RFC 5077 NewSessionTicket.
func InspectTLS12TicketKeyName(ticket []byte) (STEKAudit, error) {
	if len(ticket) < 16 {
		return STEKAudit{}, errors.New("stek: ticket shorter than 16 bytes")
	}
	kn := ticket[:16]
	allZero := true
	first := kn[0]
	allSame := true
	for _, b := range kn {
		if b != 0 {
			allZero = false
		}
		if b != first {
			allSame = false
		}
	}
	return STEKAudit{
		KeyNameHex: hex.EncodeToString(kn),
		AllZero:    allZero,
		LowEntropy: allZero || allSame,
	}, nil
}

// CertificateRequestAudit summarizes mTLS CertificateRequest parameters.
type CertificateRequestAudit struct {
	SignatureSchemes    []uint16
	WeakSigAccepted     bool
	PQCSigAccepted      bool
	AuthorityDNs        []string
	InternalCADisclosed bool
	PostHandshakeAuth   bool
}

func recordCertReqSigScheme(aud *CertificateRequestAudit, sig uint16) {
	aud.SignatureSchemes = append(aud.SignatureSchemes, sig)
	if sig == 0x0201 || sig == 0x0203 || sig == 0x0401 { // SHA-1 / PKCS1v15
		aud.WeakSigAccepted = true
	}
	if sig == SigMLDSA44 || sig == SigMLDSA65 || sig == SigMLDSA87 {
		aud.PQCSigAccepted = true
	}
}

func recordCertReqAuthorityDN(aud *CertificateRequestAudit, der []byte) {
	var rdn pkix.RDNSequence
	if _, err := asn1.Unmarshal(der, &rdn); err != nil {
		return
	}
	var name pkix.Name
	name.FillFromRDNSequence(&rdn)
	s := name.String()
	aud.AuthorityDNs = append(aud.AuthorityDNs, s)
	low := strings.ToLower(s)
	if strings.Contains(low, ".local") || strings.Contains(low, ".internal") || strings.Contains(low, "corp") || strings.Contains(low, "adcs") {
		aud.InternalCADisclosed = true
	}
}

// ParseCertificateRequest inspects a TLS 1.3 CertificateRequest body for weak client
// signature schemes, PQC mTLS readiness, and internal CA DN disclosure.
func ParseCertificateRequest(body []byte) (CertificateRequestAudit, error) {
	var aud CertificateRequestAudit
	if len(body) < 4 {
		return aud, errors.New("mtls: truncated CertificateRequest")
	}
	ctxLen := int(body[0])
	if ctxLen > 0 {
		aud.PostHandshakeAuth = true
	}
	off := 1 + ctxLen
	if off+2 > len(body) {
		return aud, errors.New("mtls: truncated extensions length")
	}
	extLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	end := min(len(body), off+extLen)

	for off+4 <= end {
		et := binary.BigEndian.Uint16(body[off : off+2])
		el := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+el > end {
			break
		}
		ed := body[off : off+el]
		off += el

		switch et {
		case ExtSignatureAlgorithms, ExtSignatureAlgorithmsCert:
			if len(ed) >= 2 {
				sl := int(binary.BigEndian.Uint16(ed[0:2]))
				for i := 2; i+1 < min(len(ed), 2+sl); i += 2 {
					sig := binary.BigEndian.Uint16(ed[i : i+2])
					recordCertReqSigScheme(&aud, sig)
				}
			}
		case ExtCertificateAuthorities:
			if len(ed) >= 2 {
				al := int(binary.BigEndian.Uint16(ed[0:2]))
				pos := 2
				aEnd := min(len(ed), 2+al)
				for pos+2 <= aEnd {
					dnLen := int(binary.BigEndian.Uint16(ed[pos : pos+2]))
					pos += 2
					if pos+dnLen > aEnd {
						break
					}
					recordCertReqAuthorityDN(&aud, ed[pos:pos+dnLen])
					pos += dnLen
				}
			}
		}
	}
	return aud, nil
}

// ParseTLS12CertificateRequest inspects a TLS 1.2 RFC 5246 §7.4.4 CertificateRequest body.
func ParseTLS12CertificateRequest(body []byte) (CertificateRequestAudit, error) {
	var aud CertificateRequestAudit
	if len(body) < 1 {
		return aud, errors.New("mtls: truncated TLS 1.2 CertificateRequest")
	}
	certTypesLen := int(body[0])
	off := 1 + certTypesLen
	if off+2 > len(body) {
		return aud, errors.New("mtls: truncated TLS 1.2 signature_algorithms length")
	}
	sigAlgsLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+sigAlgsLen > len(body) {
		return aud, errors.New("mtls: truncated TLS 1.2 signature_algorithms")
	}
	for i := off; i+1 < off+sigAlgsLen; i += 2 {
		sig := binary.BigEndian.Uint16(body[i : i+2])
		recordCertReqSigScheme(&aud, sig)
	}
	off += sigAlgsLen

	if off+2 > len(body) {
		return aud, errors.New("mtls: truncated TLS 1.2 certificate_authorities length")
	}
	caLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	aEnd := min(len(body), off+caLen)
	for off+2 <= aEnd {
		dnLen := int(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
		if off+dnLen > aEnd {
			break
		}
		recordCertReqAuthorityDN(&aud, body[off:off+dnLen])
		off += dnLen
	}
	return aud, nil
}

// AuditClientCertRequestInfo builds a CertificateRequestAudit from crypto/tls.CertificateRequestInfo fields.
func AuditClientCertRequestInfo(acceptableCAs [][]byte, sigSchemes []uint16, postHandshake bool) CertificateRequestAudit {
	aud := CertificateRequestAudit{
		PostHandshakeAuth: postHandshake,
	}
	for _, sig := range sigSchemes {
		recordCertReqSigScheme(&aud, sig)
	}
	for _, dn := range acceptableCAs {
		recordCertReqAuthorityDN(&aud, dn)
	}
	return aud
}

// IsUnsolicitedRawPublicKey returns true if a ServerHello returned server_certificate_type=2
// when the client did not offer RawPublicKey (CVE-2026-89136 trigger condition).
func IsUnsolicitedRawPublicKey(clientOfferedRPK bool, resp *ServerResponse) bool {
	if clientOfferedRPK || resp == nil {
		return false
	}
	if ed, ok := resp.ExtensionData[ExtServerCertificateType]; ok && len(ed) >= 1 {
		return ed[0] == CertTypeRawPublicKey
	}
	return false
}
