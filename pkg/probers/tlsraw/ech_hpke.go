package tlsraw

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// IANA HPKE KEM IDs including draft-ietf-hpke-pq-05.
const (
	HPKEKEMDHKEMP256           uint16 = 0x0010
	HPKEKEMDHKEMP384           uint16 = 0x0011
	HPKEKEMDHKEMX25519          uint16 = 0x0020
	HPKEKEMX25519Kyber768Draft uint16 = 0x0030 // Obsolete draft
	HPKEKEMMLKEM512            uint16 = 0x0040
	HPKEKEMMLKEM768            uint16 = 0x0041
	HPKEKEMMLKEM1024           uint16 = 0x0042
	HPKEKEMMLKEM768P256        uint16 = 0x0050
	HPKEKEMMLKEM1024P384       uint16 = 0x0051
	HPKEKEMXWing               uint16 = 0x647A
)

// ECHConfigAudit summarizes RFC 9849 / draft-ietf-hpke-pq ECH configuration hygiene.
type ECHConfigAudit struct {
	ConfigID            uint8
	KEMID               uint16
	KEMName             string
	IsPQC               bool
	IsObsoleteDraft     bool
	ClassicalHNDLGap    bool
	MixedRRsetStripping bool
	Findings            []string
}

// ParseAndAuditECHConfigList parses an RFC 9849 ECHConfigList binary blob and
// checks HPKE KEM PQ readiness when the endpoint negotiates PQC TLS key agreement.
func ParseAndAuditECHConfigList(raw []byte, tlsNegotiatesPQC bool) ([]ECHConfigAudit, error) {
	if len(raw) < 4 {
		return nil, errors.New("ech: truncated ECHConfigList")
	}
	listLen := int(binary.BigEndian.Uint16(raw[0:2]))
	off := 2
	if off+listLen > len(raw) {
		listLen = len(raw) - off
	}
	end := off + listLen
	var out []ECHConfigAudit

	for off+4 <= end {
		ver := binary.BigEndian.Uint16(raw[off : off+2])
		cfgLen := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
		off += 4
		if off+cfgLen > end || cfgLen < 6 {
			break
		}
		cfg := raw[off : off+cfgLen]
		off += cfgLen
		if ver != 0xfe0d { // RFC 9849 ECHConfig version
			continue
		}
		configID := cfg[0]
		kemID := binary.BigEndian.Uint16(cfg[1:3])
		name, isPQC, isDraft := describeHPKEKEM(kemID)
		aud := ECHConfigAudit{
			ConfigID:        configID,
			KEMID:           kemID,
			KEMName:         name,
			IsPQC:           isPQC,
			IsObsoleteDraft: isDraft,
		}
		if tlsNegotiatesPQC && !isPQC {
			aud.ClassicalHNDLGap = true
			aud.Findings = append(aud.Findings, "ECH_CLASSICAL_HPKE_HNDL_GAP")
		}
		if isDraft {
			aud.Findings = append(aud.Findings, "ECH_OBSOLETE_DRAFT_KYBER_HPKE")
		}
		out = append(out, aud)
	}
	return out, nil
}

// VerifyECHAcceptance checks RFC 9849 Section 6.1.4 ServerHello.random[24:32]
// confirmation signal against a client transcript hash.
func VerifyECHAcceptance(serverRandom [32]byte, transcriptSecret []byte) bool {
	mac := hmac.New(sha256.New, transcriptSecret)
	mac.Write([]byte("ech accept confirmation"))
	sum := mac.Sum(nil)
	var acc byte
	for i := 0; i < 8; i++ {
		acc |= serverRandom[24+i] ^ sum[i]
	}
	return acc == 0
}

func describeHPKEKEM(id uint16) (name string, isPQC bool, isDraft bool) {
	switch id {
	case HPKEKEMMLKEM512:
		return "ML-KEM-512", true, false
	case HPKEKEMMLKEM768:
		return "ML-KEM-768", true, false
	case HPKEKEMMLKEM1024:
		return "ML-KEM-1024", true, false
	case HPKEKEMMLKEM768P256:
		return "MLKEM768-P256", true, false
	case HPKEKEMMLKEM1024P384:
		return "MLKEM1024-P384", true, false
	case HPKEKEMXWing:
		return "X-Wing", true, false
	case HPKEKEMX25519Kyber768Draft:
		return "X25519Kyber768Draft00", false, true
	case HPKEKEMDHKEMX25519:
		return "DHKEM(X25519)", false, false
	case HPKEKEMDHKEMP256:
		return "DHKEM(P-256)", false, false
	case HPKEKEMDHKEMP384:
		return "DHKEM(P-384)", false, false
	default:
		return "UNKNOWN", false, false
	}
}
