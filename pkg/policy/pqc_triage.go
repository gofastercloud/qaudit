package policy

import (
	"fmt"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// EvaluatePQCDowngradeAndAgility performs a pure, zero-I/O evaluation of a
// protocol transcript to compute:
//   - PQC downgrade surface and 47-day crypto-agility findings
//   - A deterministic Mosca/HNDL urgency score, priority tier, and rationale
//   - A crypto-agility readiness score and tier
func EvaluatePQCDowngradeAndAgility(targetLabel string, tx *model.ProtocolTranscript, netCtx model.NetworkContext) ([]model.Finding, *model.PQCReadinessSummary) {
	if tx == nil {
		return nil, nil
	}
	if tx.TLS == nil && tx.QUIC == nil && tx.DTLS == nil && tx.SSH == nil && tx.IKEv2 == nil && tx.DNS == nil {
		return nil, nil
	}

	var findings []model.Finding
	var downgradeSurface []string
	var rationale []string
	hndlScore := 0
	agilityScore := 0

	// 1. Evaluate TLS PQC downgrade surface & HNDL exposure
	if t := tx.TLS; t != nil {
		hasPQC := len(t.PQCSupportedGroups) > 0 || len(t.PureMLKEMGroups) > 0
		legacyVers := legacyTLSVersions(t.SupportedVersions)
		hasLegacyTLS := len(legacyVers) > 0

		if hasPQC {
			agilityScore += 25
			if !hasLegacyTLS && strings.EqualFold(t.NegotiatedVersion, "TLS 1.3") {
				agilityScore += 15
			}

			if hasLegacyTLS || len(t.WeakSuites) > 0 {
				downgradeSurface = appendUnique(downgradeSurface, "tls12_classical_fallback")
			}
			if t.DraftKyberSupported || t.ObsoleteDraftKyberOnly {
				downgradeSurface = appendUnique(downgradeSurface, "draft_kyber_fallback")
			}
			if t.HRRPQCDowngrade {
				downgradeSurface = appendUnique(downgradeSurface, "hrr_pqc_downgrade")
			}
			if t.MiddleboxPQCClientDrop || t.MLDSAExt50MiddleboxDrop {
				downgradeSurface = appendUnique(downgradeSurface, "middlebox_pqc_drop")
			}
			if t.DelegatedCredentialClassic {
				downgradeSurface = appendUnique(downgradeSurface, "delegated_credential_classical")
			}

			if len(downgradeSurface) > 0 {
				sev := model.SeverityMedium
				if hasSevereTLSDowngrade(legacyVers, t) {
					sev = model.SeverityHigh
				}
				findings = append(findings, model.Finding{
					RuleID:      "PQC_CLASSICAL_FALLBACK_SURFACE",
					Policy:      "pqc-hygiene",
					Severity:    sev,
					Title:       "PQC-capable TLS endpoint exposes classical or obsolete downgrade surface",
					Description: fmt.Sprintf("Endpoint advertises PQC key exchange (%s) but retains classical/obsolete fallback vectors (%s).", strings.Join(append(append([]string(nil), t.PQCSupportedGroups...), t.PureMLKEMGroups...), ", "), strings.Join(downgradeSurface, ", ")),
					Clause:      "IETF RFC 10024 / NIST IR 8547",
					Remediation: "Disable TLS 1.0/1.1/1.2 fallback where possible, remove weak cipher suites and obsolete Draft Kyber (0x6399), and ensure middleboxes/HRR preserve ML-KEM key shares.",
					Target:      targetLabel,
					Evidence:    strings.Join(downgradeSurface, ", "),
				})
			}

			if hasLegacyTLS {
				pts := 25
				if containsPreTLS12(legacyVers) {
					pts = 30
				}
				hndlScore += pts
				rationale = append(rationale, fmt.Sprintf("TLS %s classical fallback accepted alongside PQC", strings.Join(legacyVers, "/")))
			}
			if t.DraftKyberSupported || t.ObsoleteDraftKyberOnly {
				hndlScore += 10
				rationale = append(rationale, "Obsolete draft-Kyber (0x6399) fallback advertised alongside ML-KEM")
			}
			if t.HRRPQCDowngrade {
				hndlScore += 20
				rationale = append(rationale, "HelloRetryRequest downgrades PQC key share to classical ECDHE")
			}
			if t.MiddleboxPQCClientDrop || t.MLDSAExt50MiddleboxDrop {
				hndlScore += 20
				rationale = append(rationale, "Middlebox drops jumbo PQC ClientHello or ML-DSA extension")
			}
			if t.DelegatedCredentialClassic {
				hndlScore += 10
				rationale = append(rationale, "Classical delegated credential used under PQC handshake")
			}
			if len(t.WeakSuites) > 0 {
				hndlScore += 15
				rationale = append(rationale, "Weak or legacy TLS cipher suites accepted")
			}
		} else {
			hndlScore += 55
			rationale = append(rationale, "Classical-only TLS key exchange (no ML-KEM hybrid or pure ML-KEM observed)")
			if t.MiddleboxPQCClientDrop {
				hndlScore += 15
				downgradeSurface = appendUnique(downgradeSurface, "middlebox_pqc_drop")
				rationale = append(rationale, "Middlebox drops jumbo PQC ClientHello packets")
			}
			if t.ObsoleteDraftKyberOnly {
				hndlScore += 10
				downgradeSurface = appendUnique(downgradeSurface, "draft_kyber_fallback")
				rationale = append(rationale, "Obsolete Draft Kyber (0x6399) only without RFC 10024 ML-KEM")
			}
			if containsPreTLS12(legacyVers) || len(t.WeakSuites) > 0 || t.ActiveTLS13Downgrade {
				hndlScore += 15
				rationale = append(rationale, "Legacy TLS versions or weak cipher suites increase downgrade exposure")
			}
		}
	}

	// 2. Evaluate QUIC PQC readiness (when TLS transcript is absent or complementary)
	if q := tx.QUIC; q != nil && tx.TLS == nil {
		if len(q.PQCSupportedGroups) > 0 {
			agilityScore += 40
			if q.ChaosProbeDropped {
				hndlScore += 15
				downgradeSurface = appendUnique(downgradeSurface, "middlebox_pqc_drop")
				rationale = append(rationale, "QUIC middlebox/chaos probe dropped PQC Initial packet")
			}
		} else {
			agilityScore += 15
			hndlScore += 55
			rationale = append(rationale, "Classical-only QUIC key exchange (no ML-KEM observed)")
		}
	}

	// 3. Evaluate SSH PQC readiness
	if s := tx.SSH; s != nil {
		if len(s.PQCKex) > 0 {
			agilityScore += 30
			if s.StrictKexSupported && len(s.DeprecatedAlgorithms) == 0 {
				agilityScore += 10
			}
		} else {
			hndlScore += 55
			rationale = append(rationale, "Classical-only SSH key exchange (no sntrup761 or ML-KEM)")
		}
		if s.SSH1Supported || len(s.DeprecatedAlgorithms) > 0 {
			hndlScore += 20
			rationale = append(rationale, "Deprecated SSH algorithms or SSHv1 supported")
		}
		if s.Terrapin == model.TerrapinVulnerable {
			hndlScore += 15
			rationale = append(rationale, "SSH Terrapin prefix-truncation vulnerability (missing strict KEX)")
		}
		if len(s.PQCHostKeys) > 0 || len(s.ExtInfoPQCUserAuth) > 0 {
			agilityScore += 20
		} else if len(s.HostKeyAlgorithms) > 0 && len(s.DeprecatedAlgorithms) == 0 {
			agilityScore += 15
		}
	}

	// 4. Evaluate IKEv2 PQC readiness (RFC 9370 ADDKE)
	if ik := tx.IKEv2; ik != nil {
		if len(ik.ADDKEMLKEMSupported) > 0 {
			agilityScore += 30
			if ik.IntermediateSupported && len(ik.WeakAlgorithms) == 0 {
				agilityScore += 10
			}
		} else {
			hndlScore += 55
			rationale = append(rationale, "Classical-only IKEv2 key exchange (no RFC 9370 ADDKE ML-KEM)")
		}
		if ik.IKEv1AggressiveMode {
			hndlScore += 20
			rationale = append(rationale, "IKEv1 Aggressive Mode enabled")
		}
		if len(ik.WeakAlgorithms) > 0 {
			hndlScore += 15
			rationale = append(rationale, "Weak IKEv2 cryptographic proposals accepted")
		}
		if ik.FragmentationSupported && !ik.IKEv1AggressiveMode {
			agilityScore += 20
		}
	}

	// 5. Evaluate WebPKI leaf certificate 47-day rotation & crypto-agility readiness
	hasCAAAccountURI := tx.DNS != nil && tx.DNS.CAAHasAccountURI
	if leaf, ok := findLeafCert(tx); ok {
		vDays := certValidityDays(leaf)
		switch {
		case vDays > 0 && vDays <= 47:
			agilityScore += 30
		case vDays > 47 && vDays <= 90:
			agilityScore += 15
		case vDays > 90 && vDays <= 200:
			agilityScore += 5
		}

		if vDays > 47 {
			if vDays > 200 {
				hndlScore += 20
			} else {
				hndlScore += 15
			}
			rationale = append(rationale, fmt.Sprintf("Leaf certificate validity %.0fd (>47d) slows PQC/CA rotation", vDays))

			if !hasCAAAccountURI {
				sev := model.SeverityLow
				if vDays > 90 {
					sev = model.SeverityMedium
				}
				findings = append(findings, model.Finding{
					RuleID:      "CRYPTO_AGILITY_47D_NOT_READY",
					Policy:      "crypto-agility",
					Severity:    sev,
					Title:       "Leaf certificate lifecycle not ready for CA/B Forum 47-day automated rotation",
					Description: fmt.Sprintf("WebPKI leaf certificate validity is %.0f days (>47d) and DNS CAA accounturi automation binding is absent.", vDays),
					Clause:      "CA/B Forum SC-081 / SC-098v2",
					SunsetDate:  "2029-03-15",
					Remediation: "Automate ACME certificate renewal to <=47-day lifetimes and publish DNS CAA accounturi bindings.",
					Target:      targetLabel,
					Evidence:    fmt.Sprintf("validity_days=%.0f, caa_accounturi=%t", vDays, hasCAAAccountURI),
				})
			}
		}
	}

	// 6. Evaluate DNS/ACME/DNSSEC agility hygiene
	if tx.DNS != nil {
		if tx.DNS.CAAHasAccountURI {
			agilityScore += 15
		} else if len(tx.DNS.CAA) > 0 {
			agilityScore += 5
		}
		if len(tx.DNS.DNSSECAlgorithms) > 0 && len(tx.DNS.DNSSECWeakAlgorithms) == 0 {
			agilityScore += 10
		}
		if len(tx.DNS.HTTPS) > 0 {
			agilityScore += 5
		}
	}

	// Small boost if behind an edge/CDN anycast PoP that supports rapid TLS config rollout
	if netCtx.IsAnycast && agilityScore > 0 {
		agilityScore += 5
	}

	hndlScore = clampScore(hndlScore)
	agilityScore = clampScore(agilityScore)

	if len(rationale) == 0 {
		rationale = append(rationale, "Post-quantum key exchange and short-lived automated certificate lifecycle observed")
	}

	summary := &model.PQCReadinessSummary{
		HNDLPriority:       hndlPriorityFromScore(hndlScore),
		HNDLScore:          hndlScore,
		HNDLRationale:      rationale,
		DowngradeSurface:   downgradeSurface,
		CryptoAgilityScore: agilityScore,
		CryptoAgilityTier:  agilityTierFromScore(agilityScore),
	}
	return findings, summary
}

func legacyTLSVersions(versions []string) []string {
	var out []string
	for _, v := range versions {
		switch v {
		case "SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2":
			out = append(out, v)
		}
	}
	return out
}

func containsPreTLS12(versions []string) bool {
	for _, v := range versions {
		switch v {
		case "SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1":
			return true
		}
	}
	return false
}

func hasSevereTLSDowngrade(legacyVers []string, t *model.TLSTranscript) bool {
	return containsPreTLS12(legacyVers) ||
		len(t.WeakSuites) > 0 ||
		t.HRRPQCDowngrade ||
		t.MiddleboxPQCClientDrop ||
		t.MLDSAExt50MiddleboxDrop ||
		t.ActiveTLS13Downgrade
}

func findLeafCert(tx *model.ProtocolTranscript) (model.CertInfo, bool) {
	var certs []model.CertInfo
	switch {
	case tx.TLS != nil && len(tx.TLS.Certificates) > 0:
		certs = tx.TLS.Certificates
	case tx.QUIC != nil && len(tx.QUIC.Certificates) > 0:
		certs = tx.QUIC.Certificates
	case tx.DTLS != nil && len(tx.DTLS.Certificates) > 0:
		certs = tx.DTLS.Certificates
	default:
		return model.CertInfo{}, false
	}
	for _, c := range certs {
		if !c.IsCA {
			return c, true
		}
	}
	return certs[0], true
}

func certValidityDays(c model.CertInfo) float64 {
	if c.ValidityDays > 0 {
		return c.ValidityDays
	}
	if !c.NotAfter.IsZero() && !c.NotBefore.IsZero() {
		return c.NotAfter.Sub(c.NotBefore).Hours() / 24.0
	}
	return 0
}

func appendUnique(slice []string, val string) []string {
	for _, item := range slice {
		if item == val {
			return slice
		}
	}
	return append(slice, val)
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func hndlPriorityFromScore(score int) string {
	switch {
	case score >= 75:
		return "P0-CRITICAL"
	case score >= 50:
		return "P1-HIGH"
	case score >= 25:
		return "P2-MEDIUM"
	default:
		return "P3-LOW"
	}
}

func agilityTierFromScore(score int) string {
	switch {
	case score >= 75:
		return "READY"
	case score >= 40:
		return "TRANSITIONAL"
	default:
		return "LEGACY"
	}
}
