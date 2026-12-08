package governance

import (
	"fmt"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki/truststore"
)

// MITMDetectionResult describes outbound TLS-terminating SWG/SASE proxy detection.
type MITMDetectionResult struct {
	Intercepted bool     `json:"intercepted"`
	Reasons     []string `json:"reasons,omitempty"`
	IssuerDN    string   `json:"issuer_dn,omitempty"`
	Suppressed  bool     `json:"suppressed_origin_attribution"`
}

// DetectTLSProxyInterception detects transparent TLS-terminating SWG/SASE proxies
// (FR-ADV-16) and suppresses origin library/CVE misattribution unless trustInterceptProxy is true.
func DetectTLSProxyInterception(res *model.ScanResult, verdict *truststore.TrustVerdict, publicCTMatch bool, tlsaMismatch bool, sameIssuerAcrossASNs bool, trustInterceptProxy bool) MITMDetectionResult {
	var out MITMDetectionResult
	if res == nil || res.Transcript.TLS == nil || len(res.Transcript.TLS.Certificates) == 0 {
		return out
	}

	leaf := res.Transcript.TLS.Certificates[0]
	out.IssuerDN = leaf.Issuer

	// Heuristic 1: Public FQDN chaining to non-CCADB local/enterprise Root CA
	if res.Target.FQDN != "" && verdict != nil && !verdict.IsWebPKI {
		out.Intercepted = true
		out.Reasons = append(out.Reasons, "non_ccadb_enterprise_root")
	}

	// Heuristic 2: Leaf SPKI absent from public CT & DNS TLSA mismatch
	if !publicCTMatch && tlsaMismatch {
		out.Intercepted = true
		out.Reasons = append(out.Reasons, "ct_absent_and_tlsa_mismatch")
	}

	// Heuristic 3: Identical non-WebPKI Issuer DN observed across unrelated ASNs
	if sameIssuerAcrossASNs && (verdict == nil || !verdict.IsWebPKI) {
		out.Intercepted = true
		out.Reasons = append(out.Reasons, "identical_issuer_across_unrelated_asns")
	}

	if out.Intercepted {
		targetLabel := fmt.Sprintf("%s:%d", res.Target.FQDN, res.Target.Port)
		if res.Target.FQDN == "" {
			targetLabel = fmt.Sprintf("%s:%d", res.Target.IP, res.Target.Port)
		}
		res.Findings = append(res.Findings, model.Finding{
			RuleID:      "INTERCEPTED_BY_TLS_PROXY",
			Policy:      "governance",
			Severity:    model.SeverityInfo,
			Title:       "Outbound scan intercepted by TLS-terminating proxy (SWG/SASE)",
			Description: "Observed certificate chain appears to originate from an intermediate TLS inspection proxy rather than the external origin.",
			Remediation: "Run qaudit from an uninspected vantage point or pass --trust-intercept-proxy to audit the proxy itself.",
			Target:      targetLabel,
			Evidence:    strings.Join(out.Reasons, ",") + "; issuer=" + leaf.Issuer,
		})

		if !trustInterceptProxy {
			out.Suppressed = true
			res.Fingerprint.Attribution = nil
			// Keep only Tier1WireConfirmed findings if any, suppress version-inferred origin CVEs
			var kept []model.VulnFinding
			for _, v := range res.Vulnerabilities {
				if v.Tier == model.Tier1WireConfirmed {
					kept = append(kept, v)
				}
			}
			res.Vulnerabilities = kept
		}
	}

	return out
}
