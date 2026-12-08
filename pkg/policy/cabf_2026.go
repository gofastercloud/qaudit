package policy

import (
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
)

var (
	sc081Phase200d = time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)
	sc081Phase100d = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	sc081Phase47d  = time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC)
)

// SC081MaxValidityDays returns the CA/B Forum Ballot SC-081v3 maximum subscriber
// certificate validity (and SAN DCV reuse window) for a given notBefore UTC timestamp.
func SC081MaxValidityDays(notBefore time.Time) (maxDays int, dcvMaxDays int, phaseDate string) {
	nb := notBefore.UTC()
	switch {
	case !nb.Before(sc081Phase47d):
		return 47, 10, "2029-03-15"
	case !nb.Before(sc081Phase100d):
		return 100, 100, "2027-03-15"
	case !nb.Before(sc081Phase200d):
		return 200, 200, "2026-03-15"
	default:
		return 398, 398, "pre-2026-03-15"
	}
}

func evaluateCABF2026(evalTime time.Time, targetLabel string, tx *model.ProtocolTranscript, memo *CertMemoCache) []model.Finding {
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

	if len(certs) > 0 {
		leaf := certs[0]
		if leaf.PKIScope == pki.PKIScopeSPIFFESVID {
			if len(leaf.RawDER) > 0 {
				if parsed, perr := x509.ParseCertificate(leaf.RawDER); perr == nil {
					for _, v := range pki.ValidateSPIFFESVIDLeaf(parsed) {
						findings = append(findings, model.Finding{
							RuleID:      v,
							Policy:      "spiffe-svid",
							Severity:    model.SeverityMedium,
							Title:       "SPIFFE X.509-SVID constraint violation",
							Description: fmt.Sprintf("SPIFFE workload certificate violated constraint %s (WebPKI CA/B BR lints suppressed).", v),
							Clause:      "SPIFFE X.509-SVID Specification",
							Target:      targetLabel,
						})
					}
				}
			}
			return findings
		}
		maxDays, dcvDays, phase := SC081MaxValidityDays(leaf.NotBefore)
		// Exact second-level comparison: notAfter - notBefore <= maxDays * 24h
		maxDur := time.Duration(maxDays) * 24 * time.Hour
		actualDur := leaf.NotAfter.Sub(leaf.NotBefore)
		if actualDur > maxDur {
			findings = append(findings, model.Finding{
				RuleID:      "CABF-SC081-VALIDITY",
				Policy:      "cabf-2026",
				Severity:    model.SeverityHigh,
				Title:       "Subscriber certificate exceeds Ballot SC-081v3 maximum validity",
				Description: fmt.Sprintf("Certificate validity %.2fd exceeds the %dd cap (SAN DCV reuse cap %dd) for notBefore epoch %s.", actualDur.Hours()/24.0, maxDays, dcvDays, phase),
				Clause:      "CA/B Forum Ballot SC-081v3",
				SunsetDate:  phase,
				Remediation: fmt.Sprintf("Re-issue leaf certificate with validity <= %d days and automate ACME renewal.", maxDays),
				Target:      targetLabel,
				Evidence:    fmt.Sprintf("notBefore=%s actual=%.2fd max=%dd", leaf.NotBefore.UTC().Format(time.RFC3339), actualDur.Hours()/24.0, maxDays),
			})
		}

		if memo != nil && len(leaf.RawDER) > 0 {
			if lintRes, err := memo.LintDER(leaf.RawDER); err == nil && lintRes != nil {
				if len(lintRes.Fatals) > 0 || len(lintRes.Errors) > 0 {
					all := append(append([]string(nil), lintRes.Fatals...), lintRes.Errors...)
					findings = append(findings, model.Finding{
						RuleID:      "CABF-ZLINT-ERRORS",
						Policy:      "cabf-2026",
						Severity:    model.SeverityMedium,
						Title:       "X.509 certificate failed ZLint v3 baseline requirement checks",
						Description: "One or more RFC 5280 / CA/B Forum BR lints reported Error or Fatal.",
						Clause:      "CA/B Forum TLS Baseline Requirements",
						Remediation: "Inspect CA profile templates and re-issue a compliant certificate.",
						Target:      targetLabel,
						Evidence:    strings.Join(all, ", "),
					})
				}
			}
		}
	}

	// SC-098v2: CAA accounturi binding readiness (2027-03-15)
	if tx.DNS != nil && len(tx.DNS.CAA) > 0 && !tx.DNS.CAAHasAccountURI {
		sev := model.SeverityInfo
		if !evalTime.UTC().Before(sc081Phase100d) {
			sev = model.SeverityLow
		}
		findings = append(findings, model.Finding{
			RuleID:      "CABF-SC098-CAA-ACCOUNTURI",
			Policy:      "cabf-2026",
			Severity:    sev,
			Title:       "DNS CAA record lacks RFC 8659 accounturi binding",
			Description: "CA/B Forum Ballot SC-098v2 mandates CA support for CAA accounturi binding by 2027-03-15.",
			Clause:      "CA/B Forum Ballot SC-098v2 / RFC 8659",
			SunsetDate:  "2027-03-15",
			Remediation: "Append '; accounturi=<acme-account-url>' to DNS CAA issue/issuewild records.",
			Target:      targetLabel,
		})
	}

	return findings
}
