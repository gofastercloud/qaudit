package policy

import (
	"fmt"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
)

// ChromeP256DistrustDate is the enforcement timestamp for Chrome v164+ P-256 CA distrust.
var ChromeP256DistrustDate = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)

func evaluateChrome164(evalTime time.Time, targetLabel string, tx *model.ProtocolTranscript) []model.Finding {
	var findings []model.Finding
	if tx == nil {
		return findings
	}
	var certs []model.CertInfo
	if tx.TLS != nil {
		certs = tx.TLS.Certificates
	} else if tx.QUIC != nil {
		certs = tx.QUIC.Certificates
	}
	if len(certs) > 0 && certs[0].PKIScope == pki.PKIScopeSPIFFESVID {
		return findings
	}

	enforced := !evalTime.UTC().Before(ChromeP256DistrustDate)
	for _, c := range certs {
		// Only Root, Subordinate CA, or Cross-Certificate (index >= 1 or IsCA == true).
		// Subscriber leaf (index == 0 && !IsCA) using P-256 is permitted.
		if c.Index == 0 && !c.IsCA {
			continue
		}
		if c.KeyAlgorithm == "ECDSA" && c.Curve == "P-256" {
			sev := model.SeverityHigh
			if enforced {
				sev = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				RuleID:      "CHROME-P256-CA",
				Policy:      "chrome-164",
				Severity:    sev,
				Title:       "Certificate chain contains an ECDSA P-256 CA distrusted by Chrome Root Program",
				Description: "Chrome (v164+) distrusts any TLS server certificate chaining to a Root, Subordinate CA, or Cross-Certificate with an ECDSA P-256 key regardless of issuance date (no grandfathering).",
				Clause:      "Chrome Root Program Policy (Dec 3, 2026)",
				SunsetDate:  "2027-03-15",
				Remediation: "Re-chain subscriber certificate to an ECDSA P-384 or RSA-3072+ CA hierarchy.",
				Target:      targetLabel,
				Evidence:    fmt.Sprintf("ca_index=%d subject=%q key=%s/%s", c.Index, c.Subject, c.KeyAlgorithm, c.Curve),
			})
		}
	}
	return findings
}

// EvaluateACMEARI checks whether a certificate is inside or past an ACME ARI
// (RFC 9773) suggested renewal window.
func EvaluateACMEARI(now, windowStart, windowEnd time.Time) (shouldRenew bool, urgency string) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !windowEnd.IsZero() && !now.Before(windowEnd) {
		return true, "PAST_WINDOW"
	}
	if !windowStart.IsZero() && !now.Before(windowStart) {
		return true, "IN_WINDOW"
	}
	return false, "OK"
}
