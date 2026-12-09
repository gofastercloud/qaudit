package pki

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	// OIDSubjectAltName is the X.509 Subject Alternative Name extension OID (2.5.29.17).
	OIDSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

	// OIDHardwareModuleName is RFC 4108 id-on-hardwareModuleName (1.3.6.1.5.5.7.8.4),
	// used in CSIP-AUS v1.2 / IEEE 2030.5 device certificates.
	OIDHardwareModuleName = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 4}

	// IndefiniteNotAfter is the RFC 5280 §4.1.2.5 sentinel for certificates with no
	// well-defined expiration date (99991231235959Z).
	IndefiniteNotAfter = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
)

// CSIPAUSCertInfo holds CSIP-AUS v1.2 / IEEE 2030.5 certificate attributes.
type CSIPAUSCertInfo struct {
	HasHardwareModuleName bool
	HardwareModuleType    string
	HardwareModuleSerial  string
	IndefiniteValidity    bool
	LFDI                  string
	SFDI                  string
}

type hardwareModuleNameASN1 struct {
	HWType      asn1.ObjectIdentifier
	HWSerialNum []byte
}

// ComputeLFDI computes the IEEE 2030.5 §6.3.2 Long-Form Device Identifier (LFDI):
// the leftmost 160 bits (20 bytes) of the SHA-256 hash of rawDER as a 40-char uppercase hex string.
func ComputeLFDI(rawDER []byte) string {
	if len(rawDER) == 0 {
		return ""
	}
	sum := sha256.Sum256(rawDER)
	return strings.ToUpper(hex.EncodeToString(sum[:20]))
}

// ComputeSFDI computes the IEEE 2030.5 §6.3.2 Short-Form Device Identifier (SFDI):
// the leftmost 36 bits of the SHA-256 hash of rawDER as an 11-digit zero-padded
// unsigned decimal integer followed by a base-10 check digit.
func ComputeSFDI(rawDER []byte) string {
	if len(rawDER) == 0 {
		return ""
	}
	sum := sha256.Sum256(rawDER)
	return sfdiFromSHA256(sum)
}

func sfdiFromSHA256(sum [32]byte) string {
	val := (uint64(sum[0]) << 28) |
		(uint64(sum[1]) << 20) |
		(uint64(sum[2]) << 12) |
		(uint64(sum[3]) << 4) |
		(uint64(sum[4]) >> 4)

	digits := fmt.Sprintf("%011d", val)
	digitSum := 0
	for i := 0; i < len(digits); i++ {
		digitSum += int(digits[i] - '0')
	}
	checkDigit := (10 - (digitSum % 10)) % 10
	return fmt.Sprintf("%s%d", digits, checkDigit)
}

// ParseCSIPAUSCert inspects an X.509 certificate for CSIP-AUS / IEEE 2030.5 attributes
// without aborting on critical SubjectAltName extensions containing id-on-hardwareModuleName.
// When id-on-hardwareModuleName is parsed, OID 2.5.29.17 is stripped from
// cert.UnhandledCriticalExtensions and LFDI/SFDI are computed from cert.Raw.
func ParseCSIPAUSCert(cert *x509.Certificate) (CSIPAUSCertInfo, error) {
	if cert == nil {
		return CSIPAUSCertInfo{}, errors.New("pki: nil certificate")
	}

	var info CSIPAUSCertInfo
	if cert.NotAfter.UTC().Equal(IndefiniteNotAfter) {
		info.IndefiniteValidity = true
	}

	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(OIDSubjectAltName) {
			continue
		}
		hwType, hwSerial, found := parseSANHardwareModuleName(ext.Value)
		if found {
			info.HasHardwareModuleName = true
			info.HardwareModuleType = hwType
			info.HardwareModuleSerial = hwSerial
			break
		}
	}

	if info.HasHardwareModuleName {
		stripUnhandledCriticalOID(cert, OIDSubjectAltName)
		if len(cert.Raw) > 0 {
			info.LFDI = ComputeLFDI(cert.Raw)
			info.SFDI = ComputeSFDI(cert.Raw)
		}
	}

	return info, nil
}

func parseSANHardwareModuleName(sanDER []byte) (string, string, bool) {
	var generalNames []asn1.RawValue
	if _, err := asn1.Unmarshal(sanDER, &generalNames); err != nil {
		return "", "", false
	}

	for _, gn := range generalNames {
		if gn.Class != asn1.ClassContextSpecific || gn.Tag != 0 {
			continue
		}
		var typeID asn1.ObjectIdentifier
		rest, err := asn1.Unmarshal(gn.Bytes, &typeID)
		if err != nil || !typeID.Equal(OIDHardwareModuleName) {
			continue
		}
		var valueWrap asn1.RawValue
		if _, err := asn1.Unmarshal(rest, &valueWrap); err != nil {
			continue
		}
		if valueWrap.Class != asn1.ClassContextSpecific || valueWrap.Tag != 0 {
			continue
		}
		var hw hardwareModuleNameASN1
		if _, err := asn1.Unmarshal(valueWrap.Bytes, &hw); err != nil {
			continue
		}
		return hw.HWType.String(), formatHardwareSerial(hw.HWSerialNum), true
	}
	return "", "", false
}

func formatHardwareSerial(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if utf8.Valid(b) {
		s := string(b)
		printable := true
		for _, r := range s {
			if !unicode.IsPrint(r) {
				printable = false
				break
			}
		}
		if printable {
			return s
		}
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func stripUnhandledCriticalOID(cert *x509.Certificate, target asn1.ObjectIdentifier) {
	if len(cert.UnhandledCriticalExtensions) == 0 {
		return
	}
	filtered := cert.UnhandledCriticalExtensions[:0]
	for _, oid := range cert.UnhandledCriticalExtensions {
		if !oid.Equal(target) {
			filtered = append(filtered, oid)
		}
	}
	cert.UnhandledCriticalExtensions = filtered
}
