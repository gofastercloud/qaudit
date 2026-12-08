// Package sla implements binding regulatory vulnerability remediation clocks
// for US CISA BOD 26-04 (2026-06-10) and Australia ASD ISM Dec 2026 (ISM-2185).
package sla

import (
	"net/netip"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

const (
	// ForensicHoldBanner is prepended to CLI/Web/SARIF/CBOM details when BOD 26-04 forensicTriage == "Yes".
	ForensicHoldBanner = "[BOD-26-04 FORENSIC HOLD]: Capture volatile artifacts within 2–24h BEFORE patching"
	// HighExploitEPSSThreshold is the EPSS v5 threshold (95th+ percentile) for HIGH_EXPLOIT_PROBABILITY.
	HighExploitEPSSThreshold = 0.10
)

// IsPubliclyExposed returns true if addr is valid, non-private, non-loopback,
// and non-link-local/CGNAT.
func IsPubliclyExposed(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	return true
}

// EvaluateSLAs computes applicable CISA BOD 26-04 and ASD ISM-2185 remediation
// clocks and updates HighExploitProb / VEXDetail forensic directives on f.
func EvaluateSLAs(targetIP netip.Addr, f *model.VulnFinding) {
	if f == nil {
		return
	}
	// Suppressed backport-patched or environment-mismatched findings do not trigger SLAs.
	if f.Suppressed || f.VEXState == "resolved_with_pedigree" || f.VEXState == "not_affected" {
		return
	}

	if f.EPSS != nil && f.EPSS.Score >= HighExploitEPSSThreshold {
		f.HighExploitProb = true
	}

	exposed := IsPubliclyExposed(targetIP)
	isKEV := f.KEV != nil

	// 1. US CISA BOD 26-04 (us-cisa-bod-26-04):
	// (Publicly Exposed && KEV && Automatable == "yes" && Technical Impact == "total") -> 72h SLA.
	// Per CISA fallback rules, unassessed SSVC Automatable/Impact on a KEV defaults to eligible if unset.
	if isKEV && exposed {
		autoYes := f.SSVC == nil || f.SSVC.Automatable == "" || strings.EqualFold(f.SSVC.Automatable, "yes")
		totalImpact := f.SSVC == nil || f.SSVC.TechnicalImpact == "" || strings.EqualFold(f.SSVC.TechnicalImpact, "total")
		if autoYes && totalImpact {
			f.ApplicableSLAs = append(f.ApplicableSLAs, model.RemediationSLA{
				Framework:            "CISA-BOD-26-04",
				ControlID:            "BOD-26-04",
				PermanentFixWindow:   72 * time.Hour,
				ForensicHoldPrePatch: f.KEV.ForensicTriageRequired,
			})
		}
		if f.KEV.ForensicTriageRequired && !strings.Contains(f.VEXDetail, ForensicHoldBanner) {
			if f.VEXDetail == "" {
				f.VEXDetail = ForensicHoldBanner
			} else {
				f.VEXDetail = ForensicHoldBanner + "; " + f.VEXDetail
			}
		}
	}

	// 2. Australia ASD ISM Dec 2026 (asd-ism-vuln-2026 / ISM-2185):
	// Known working exploit (KEV or SSVC Exploitation in {"active", "poc"}):
	// - Internet-facing: 4h temporary mitigation / 24h permanent fix (ISM-2185)
	// - Non-internet-facing: 24h temporary mitigation / 48h permanent fix
	knownExploit := isKEV || (f.SSVC != nil && (strings.EqualFold(f.SSVC.Exploitation, "active") || strings.EqualFold(f.SSVC.Exploitation, "poc")))
	if knownExploit {
		if exposed {
			f.ApplicableSLAs = append(f.ApplicableSLAs, model.RemediationSLA{
				Framework:          "ASD-ISM-2026-12",
				ControlID:          "ISM-2185",
				MitigationWindow:   4 * time.Hour,
				PermanentFixWindow: 24 * time.Hour,
			})
		} else {
			f.ApplicableSLAs = append(f.ApplicableSLAs, model.RemediationSLA{
				Framework:          "ASD-ISM-2026-12",
				ControlID:          "ISM-2185",
				MitigationWindow:   24 * time.Hour,
				PermanentFixWindow: 48 * time.Hour,
			})
		}
	} else {
		// No known working exploit: 7d for critical (CVSS >= 9.0), 14d otherwise
		maxCVSS := f.CVSSv4
		if f.CVSSv3 > maxCVSS {
			maxCVSS = f.CVSSv3
		}
		win := 14 * 24 * time.Hour
		if maxCVSS >= 9.0 {
			win = 7 * 24 * time.Hour
		}
		f.ApplicableSLAs = append(f.ApplicableSLAs, model.RemediationSLA{
			Framework:          "ASD-ISM-2026-12",
			ControlID:          "ISM-2186",
			PermanentFixWindow: win,
		})
	}
}
