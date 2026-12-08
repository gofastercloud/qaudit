package pki

import (
	"crypto/x509"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// PKIScopeSPIFFESVID identifies workload SPIFFE X.509-SVID certificates (FR-DELTA-07).
const PKIScopeSPIFFESVID = "PKIScopeSPIFFESVID"

var idna2008Lookup = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.CheckJoiners(true),
	idna.Transitional(false),
	idna.VerifyDNSLength(true),
)

// NormalizeIDNA2008 normalizes internationalized domains using strict UTS #46 / IDNA2008
// non-transitional lookup rules (preserving Eszett ß, final sigma ς, and ZWJ/ZWNJ behavior
// and preventing IDNA2003 vs IDNA2008 SNI/SAN mismatch false positives).
func NormalizeIDNA2008(domain string) (string, error) {
	d := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if d == "" {
		return "", nil
	}
	return idna2008Lookup.ToASCII(d)
}

// CompareDomainIDNA2008 checks case-insensitive / Punycode-normalized domain equality
// (supporting wildcard leaf DNS SANs).
func CompareDomainIDNA2008(sanPattern, hostname string) bool {
	hNorm, err := NormalizeIDNA2008(hostname)
	if err != nil {
		return false
	}
	if strings.HasPrefix(sanPattern, "*.") {
		baseNorm, err := NormalizeIDNA2008(sanPattern[2:])
		if err != nil {
			return false
		}
		dot := strings.IndexByte(hNorm, '.')
		if dot <= 0 {
			return false
		}
		return strings.EqualFold(hNorm[dot+1:], baseNorm)
	}
	sNorm, err := NormalizeIDNA2008(sanPattern)
	if err != nil {
		return false
	}
	return strings.EqualFold(sNorm, hNorm)
}

// IsSPIFFESVID reports true if cert matches the SPIFFE X.509-SVID identity profile:
// zero dNSName/iPAddress SANs and exactly one URI SAN with scheme "spiffe://".
func IsSPIFFESVID(cert *x509.Certificate) (bool, string) {
	if cert == nil {
		return false, ""
	}
	if len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 || len(cert.URIs) != 1 {
		return false, ""
	}
	u := cert.URIs[0]
	if u == nil || !strings.EqualFold(u.Scheme, "spiffe") || u.Host == "" {
		return false, ""
	}
	return true, u.String()
}

// ValidateSPIFFESVIDLeaf enforces SPIFFE X.509-SVID structural requirements without
// triggering WebPKI/CA-B Forum missing-dNSName false positives.
func ValidateSPIFFESVIDLeaf(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	var violations []string
	if cert.IsCA {
		violations = append(violations, "SPIFFE_SVID_LEAF_HAS_CA_TRUE")
	}
	if (cert.KeyUsage & x509.KeyUsageDigitalSignature) == 0 {
		violations = append(violations, "SPIFFE_SVID_MISSING_DIGITAL_SIGNATURE_KU")
	}
	if (cert.KeyUsage & (x509.KeyUsageCertSign | x509.KeyUsageCRLSign)) != 0 {
		violations = append(violations, "SPIFFE_SVID_FORBIDDEN_CERT_SIGN_KU")
	}
	if len(cert.URIs) == 1 && cert.URIs[0] != nil {
		if _, err := url.Parse(cert.URIs[0].String()); err != nil {
			violations = append(violations, "SPIFFE_SVID_INVALID_URI_SAN")
		}
	}
	return violations
}
