package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// PKIScope classifies the certificate chain's trust domain.
type PKIScope string

const (
	ScopeWebPKI     PKIScope = "WebPKI-Trusted"
	ScopePrivatePKI PKIScope = "Private/Internal-PKI"
	ScopeRPK        PKIScope = "RFC7250-RPK"
)

var (
	chromeSubCAEKUCutoff = time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	chromeLeafEKUCutoff  = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)

	oidNoRevAvail  = asn1.ObjectIdentifier{2, 5, 29, 56}
	oidTLSFeature  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
	oidFreshestCRL = asn1.ObjectIdentifier{2, 5, 29, 46}
)

// EvaluatePKIProfile evaluates Chrome v1.8 dedicated serverAuth EKU rules,
// RFC 9608 id-ce-noRevAvail, RFC 7633 Must-Staple, and short-lived / CRL-only exemptions.
func EvaluatePKIProfile(evalTime time.Time, targetLabel string, certs []*x509.Certificate, isWebPKI bool, subCADisclosed string, ocspStapled bool, crlOnlyCA bool) []model.Finding {
	if evalTime.IsZero() {
		evalTime = time.Now().UTC()
	}
	var findings []model.Finding
	if len(certs) == 0 {
		return findings
	}

	if isWebPKI {
		// Chrome v1.8 Dedicated Server-Auth PKI (AREF-05 / FR-ADV-06)
		for i, c := range certs {
			hasClientAuth := false
			for _, eku := range c.ExtKeyUsage {
				if eku == x509.ExtKeyUsageClientAuth {
					hasClientAuth = true
					break
				}
			}
			if !hasClientAuth {
				continue
			}

			if i > 0 || c.IsCA {
				// Sub-CA disclosed >= 2026-06-15 asserting id-kp-clientAuth -> CRITICAL
				disclosedAfterCutoff := false
				if subCADisclosed != "" {
					if dt, err := time.Parse("2006-01-02", subCADisclosed); err == nil && !dt.Before(chromeSubCAEKUCutoff) {
						disclosedAfterCutoff = true
					}
				} else if !c.NotBefore.UTC().Before(chromeSubCAEKUCutoff) {
					disclosedAfterCutoff = true
				}
				if disclosedAfterCutoff {
					findings = append(findings, model.Finding{
						RuleID:      "CHROME-V18-SUBCA-CLIENTAUTH",
						Policy:      "chrome-1.8",
						Severity:    model.SeverityCritical,
						Title:       "WebPKI Subordinate CA disclosed >= 2026-06-15 asserts id-kp-clientAuth",
						Description: "Chrome Root Program v1.8 requires dedicated TLS serverAuth-only Sub-CAs.",
						Clause:      "Chrome Root Program Policy v1.8",
						SunsetDate:  "2026-06-15",
						Remediation: "Move clientAuth issuance to a dedicated private/internal PKI or separate Sub-CA.",
						Target:      targetLabel,
						Evidence:    c.Subject.String(),
					})
				}
			} else {
				// Leaf cert
				if !c.NotBefore.UTC().Before(chromeLeafEKUCutoff) {
					findings = append(findings, model.Finding{
						RuleID:      "CHROME-V18-LEAF-CLIENTAUTH",
						Policy:      "chrome-1.8",
						Severity:    model.SeverityCritical,
						Title:       "WebPKI leaf issued >= 2027-03-15 asserts id-kp-clientAuth",
						Description: "Chrome Root Program v1.8 forbids id-kp-clientAuth on publicly trusted TLS server certificates issued >= 2027-03-15.",
						Clause:      "Chrome Root Program Policy v1.8",
						SunsetDate:  "2027-03-15",
						Remediation: "Re-issue serverAuth-only WebPKI certificate and move mTLS peer auth to Private PKI.",
						Target:      targetLabel,
						Evidence:    c.Subject.String(),
					})
				} else {
					findings = append(findings, model.Finding{
						RuleID:      "MTLS_PUBLIC_CERT_RENEWAL_BREAK",
						Policy:      "chrome-1.8",
						Severity:    model.SeverityHigh,
						Title:       "Pre-2027-03-15 WebPKI leaf carries id-kp-clientAuth (mTLS renewal break risk)",
						Description: "Public CAs strip id-kp-clientAuth prior to Chrome 2027-03-15 enforcement; upcoming renewal will break mTLS clients.",
						Clause:      "Chrome Root Program Policy v1.8",
						SunsetDate:  "2027-03-15",
						Remediation: "Migrate mTLS authentication certificates to private PKI before renewal.",
						Target:      targetLabel,
						Evidence:    c.Subject.String(),
					})
				}
			}
		}
	}

	leaf := certs[0]
	validityDays := leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24.0
	isShortLived := validityDays <= 10.0

	var hasNoRevAvail, noRevCritical, hasMustStaple, hasFreshestCRL bool
	var noRevValue []byte
	for _, ext := range leaf.Extensions {
		switch {
		case ext.Id.Equal(oidNoRevAvail):
			hasNoRevAvail = true
			noRevCritical = ext.Critical
			noRevValue = ext.Value
		case ext.Id.Equal(oidTLSFeature):
			// SEQUENCE { INTEGER 5 } -> status_request
			if bytes.Contains(ext.Value, []byte{0x02, 0x01, 0x05}) {
				hasMustStaple = true
			}
		case ext.Id.Equal(oidFreshestCRL):
			hasFreshestCRL = true
		}
	}

	if hasNoRevAvail {
		if noRevCritical || leaf.IsCA || !bytes.Equal(noRevValue, []byte{0x05, 0x00}) || len(leaf.OCSPServer) > 0 || hasFreshestCRL {
			findings = append(findings, model.Finding{
				RuleID:      "RFC9608-NOREVAVAIL-INVALID",
				Policy:      "pki-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "Invalid RFC 9608 id-ce-noRevAvail extension profile",
				Description: "id-ce-noRevAvail MUST be non-critical DER NULL (0500), leaf-only, and omit OCSP/FreshestCRL.",
				Clause:      "RFC 9608",
				Target:      targetLabel,
			})
		}
		if isWebPKI && !isShortLived {
			findings = append(findings, model.Finding{
				RuleID:      "NOREVAVAIL_EXCESSIVE_LIFETIME",
				Policy:      "pki-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "WebPKI certificate with id-ce-noRevAvail exceeds short-lived 10-day bound",
				Description: "Revocation-less WebPKI certificates are restricted to short-lived profiles (<= 10 days).",
				Clause:      "RFC 9608 / CA/B Forum BR",
				Target:      targetLabel,
			})
		}
	}

	if hasMustStaple && (!ocspStapled || crlOnlyCA) {
		findings = append(findings, model.Finding{
			RuleID:      "MUST_STAPLE_WITHOUT_OCSP",
			Policy:      "pki-hygiene",
			Severity:    model.SeverityCritical,
			Title:       "RFC 7633 TLS Must-Staple certificate lacks OCSP staple or uses CRL-only CA",
			Description: "Strict TLS clients reject connections when id-pe-tlsFeature status_request is set without a stapled OCSP response.",
			Clause:      "RFC 7633",
			Target:      targetLabel,
			Evidence:    strings.Join(leaf.OCSPServer, ","),
		})
	}

	_ = isShortLived
	return findings
}
