package pki

import (
	"crypto/x509"
	"fmt"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// CA/B Forum Ballot SC-081v3 certificate validity thresholds (in days).
const (
	SC081ActiveLimitDays       = 200.0
	SC081AdvisoryThresholdDays = 100.0
	SC081HorizonThresholdDays  = 47.0
)

// Rule IDs emitted by EvaluateCABSC081v3 for Wave 3 findings integration.
const (
	RuleSC081ActiveLimit200D = "CAB-SC081V3-LIFETIME-GT-200D"
	RuleSC081Advisory100D    = "CAB-SC081V3-LIFETIME-GT-100D"
	RuleSC081Horizon47D      = "CAB-SC081V3-LIFETIME-GT-47D"
)

// SC081Tier classifies a certificate's validity period against CA/B Forum SC-081v3.
type SC081Tier string

const (
	SC081TierCompliant SC081Tier = "compliant"
	SC081TierHorizon   SC081Tier = "horizon"
	SC081TierAdvisory  SC081Tier = "advisory"
	SC081TierViolation SC081Tier = "violation"
	SC081TierExempt    SC081Tier = "exempt"
)

// SC081Result captures the outcome of CA/B Forum SC-081v3 lifetime evaluation.
type SC081Result struct {
	LifetimeDays float64        `json:"lifetime_days"`
	Tier         SC081Tier      `json:"tier"`
	RuleID       string         `json:"rule_id,omitempty"`
	Severity     model.Severity `json:"severity,omitempty"`
	Exempt       bool           `json:"exempt"`
	ExemptReason string         `json:"exempt_reason,omitempty"`
	Title        string         `json:"title,omitempty"`
	Description  string         `json:"description,omitempty"`
}

// ToFinding converts a non-compliant/advisory/horizon SC081Result into a model.Finding.
// Returns false for compliant or exempt certificates.
func (r SC081Result) ToFinding(targetLabel string) (model.Finding, bool) {
	if r.Exempt || r.RuleID == "" {
		return model.Finding{}, false
	}
	return model.Finding{
		RuleID:      r.RuleID,
		Policy:      "cabf-sc081v3",
		Severity:    r.Severity,
		Title:       r.Title,
		Description: r.Description,
		Clause:      "CA/B Forum Ballot SC-081v3",
		Remediation: "Automate certificate renewal (e.g. ACME) to target <= 47-day lifetimes for publicly trusted TLS certificates.",
		Target:      targetLabel,
		Evidence:    fmt.Sprintf("lifetime=%.1fd", r.LifetimeDays),
	}, true
}

// EvaluateCABSC081v3WithScope evaluates a certificate's validity period using a PKIScope
// classification from pki_scope.go, exempting non-WebPKI scopes such as ScopePrivatePKI.
func EvaluateCABSC081v3WithScope(cert *x509.Certificate, scope PKIScope) SC081Result {
	return EvaluateCABSC081v3(cert, scope == ScopePrivatePKI || scope == ScopeRPK)
}

// EvaluateCABSC081v3 evaluates a certificate's validity period against CA/B Forum
// Ballot SC-081v3 thresholds:
//   - > 200 days: active limit violation
//   - > 100 days && <= 200 days: advisory finding
//   - > 47 days && <= 100 days: horizon readiness notice
//   - <= 47 days: compliant
//
// Private/internal PKI certificates (isPrivatePKI == true) and IEEE 2030.5 / RFC 5280
// indefinite-validity certificates (NotAfter == 99991231235959Z) are always exempted.
func EvaluateCABSC081v3(cert *x509.Certificate, isPrivatePKI bool) SC081Result {
	if cert == nil {
		return SC081Result{
			Tier:         SC081TierExempt,
			Exempt:       true,
			ExemptReason: "nil certificate",
		}
	}
	if isPrivatePKI {
		return SC081Result{
			Tier:         SC081TierExempt,
			Exempt:       true,
			ExemptReason: "private or internal PKI certificate",
		}
	}
	if cert.NotAfter.UTC().Equal(IndefiniteNotAfter) {
		return SC081Result{
			Tier:         SC081TierExempt,
			Exempt:       true,
			ExemptReason: "IEEE 2030.5 / RFC 5280 indefinite validity (99991231235959Z)",
		}
	}

	days := cert.NotAfter.Sub(cert.NotBefore).Hours() / 24.0

	switch {
	case days > SC081ActiveLimitDays:
		return SC081Result{
			LifetimeDays: days,
			Tier:         SC081TierViolation,
			RuleID:       RuleSC081ActiveLimit200D,
			Severity:     model.SeverityHigh,
			Title:        "WebPKI certificate validity exceeds 200-day CA/B SC-081v3 active limit",
			Description:  fmt.Sprintf("Certificate validity is %.1f days, exceeding the 200-day maximum under CA/B Forum Ballot SC-081v3.", days),
		}
	case days > SC081AdvisoryThresholdDays:
		return SC081Result{
			LifetimeDays: days,
			Tier:         SC081TierAdvisory,
			RuleID:       RuleSC081Advisory100D,
			Severity:     model.SeverityMedium,
			Title:        "WebPKI certificate validity exceeds 100-day CA/B SC-081v3 advisory threshold",
			Description:  fmt.Sprintf("Certificate validity is %.1f days (> 100 days); prepare automated renewal ahead of the 100-day phase.", days),
		}
	case days > SC081HorizonThresholdDays:
		return SC081Result{
			LifetimeDays: days,
			Tier:         SC081TierHorizon,
			RuleID:       RuleSC081Horizon47D,
			Severity:     model.SeverityInfo,
			Title:        "WebPKI certificate validity exceeds 47-day CA/B SC-081v3 horizon threshold",
			Description:  fmt.Sprintf("Certificate validity is %.1f days (> 47 days); meets current limits but exceeds the 47-day target horizon.", days),
		}
	default:
		return SC081Result{
			LifetimeDays: days,
			Tier:         SC081TierCompliant,
		}
	}
}
