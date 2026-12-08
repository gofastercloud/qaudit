package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

var (
	cnsa2AcqGate    = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	cnsa2Sunset2030 = time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC)
	nistDep2030     = time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC)
	nistDis2035     = time.Date(2035, 12, 31, 23, 59, 59, 0, time.UTC)
	asdSunset2030   = time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC)
)

func evaluateFiveEyes(policyName string, evalTime time.Time, targetLabel string, tx *model.ProtocolTranscript) []model.Finding {
	if tx == nil {
		return nil
	}
	switch policyName {
	case "nist-ir-8547":
		return evalNISTIR8547(evalTime, targetLabel, tx)
	case "nsa-cnsa-2.0":
		return evalCNSA20(evalTime, targetLabel, tx)
	case "asd-ism-2030":
		return evalASDISM2030(evalTime, targetLabel, tx)
	case "uk-ncsc-2035":
		return evalGenericPQC(policyName, "UK NCSC PQC Timelines (2028/2031/2035)", "2035-12-31", model.SeverityMedium, targetLabel, tx)
	case "canada-itsm-40-001":
		return evalGenericPQC(policyName, "CCCS ITSM.40.001 & TBS SPIN (2026/2031/2035)", "2035-12-31", model.SeverityMedium, targetLabel, tx)
	case "nzism-pqc":
		return evalGenericPQC(policyName, "NZ NCSC NZISM PQC Readiness", "2030-12-31", model.SeverityMedium, targetLabel, tx)
	default:
		return nil
	}
}

func evalNISTIR8547(evalTime time.Time, targetLabel string, tx *model.ProtocolTranscript) []model.Finding {
	var findings []model.Finding
	now := evalTime.UTC()

	// PQ/T hybrids (X25519MLKEM768) remain allowed post-2035; flag only if NO PQC/hybrid KEM is negotiated/supported.
	if tx.TLS != nil && len(tx.TLS.PQCSupportedGroups) == 0 && len(tx.TLS.PureMLKEMGroups) == 0 {
		sev := model.SeverityMedium
		if now.After(nistDis2035) {
			sev = model.SeverityCritical
		} else if now.After(nistDep2030) {
			sev = model.SeverityHigh
		}
		findings = append(findings, model.Finding{
			RuleID:      "NIST-IR8547-KEM",
			Policy:      "nist-ir-8547",
			Severity:    sev,
			Title:       "TLS endpoint lacks quantum-resistant KEM / PQ-T hybrid key agreement",
			Description: "NIST IR 8547 deprecates quantum-vulnerable asymmetric primitives after 2030 and disallows them after 2035 (HVA KEM deadline 2030-12-31). PQ/T hybrids such as X25519MLKEM768 remain allowed post-2035.",
			Clause:      "NIST IR 8547 / EO 14412 / OMB M-26-15",
			SunsetDate:  "2030-12-31",
			Remediation: "Enable RFC 10024 X25519MLKEM768 (0x11EC) or pure ML-KEM.",
			Target:      targetLabel,
			Evidence:    "negotiated_group=" + tx.TLS.NegotiatedGroup,
		})
	}
	if tx.TLS != nil && len(tx.TLS.Certificates) > 0 {
		leaf := tx.TLS.Certificates[0]
		if isClassicalSigAlg(leaf.KeyAlgorithm) && len(tx.TLS.MLDSASignatureSchemes) == 0 {
			sev := model.SeverityLow
			if now.After(nistDis2035) {
				sev = model.SeverityCritical
			} else if now.After(nistDep2030) {
				sev = model.SeverityHigh
			}
			findings = append(findings, model.Finding{
				RuleID:      "NIST-IR8547-SIG",
				Policy:      "nist-ir-8547",
				Severity:    sev,
				Title:       "Endpoint relies on classical quantum-vulnerable certificate signature",
				Description: "Classical RSA/ECDSA/Ed25519 signatures are deprecated after 2030 and disallowed after 2035 (HVA signature deadline 2031-12-31).",
				Clause:      "NIST IR 8547 / OMB M-26-15",
				SunsetDate:  "2031-12-31",
				Remediation: "Plan migration to FIPS 204 ML-DSA / composite signatures.",
				Target:      targetLabel,
				Evidence:    fmt.Sprintf("%s-%d", leaf.KeyAlgorithm, leaf.KeyBits),
			})
		}
	}
	return findings
}

func evalCNSA20(evalTime time.Time, targetLabel string, tx *model.ProtocolTranscript) []model.Finding {
	var findings []model.Finding
	now := evalTime.UTC()

	if tx.TLS != nil {
		has1024 := containsAnyFold(tx.TLS.PQCSupportedGroups, "1024") || containsAnyFold(tx.TLS.PureMLKEMGroups, "1024")
		if !has1024 {
			sev := model.SeverityHigh
			if now.After(cnsa2Sunset2030) {
				sev = model.SeverityCritical
			} else if now.Before(cnsa2AcqGate) {
				sev = model.SeverityMedium
			}
			findings = append(findings, model.Finding{
				RuleID:      "CNSA2-MLKEM-1024",
				Policy:      "nsa-cnsa-2.0",
				Severity:    sev,
				Title:       "Endpoint does not negotiate CNSA 2.0 ML-KEM-1024",
				Description: "NSA CNSA 2.0 mandates ML-KEM-1024 for NSS key establishment (default acquisition gate 2027-01-01; phaseout 2030-12-31; full transition 2031).",
				Clause:      "NSA CNSA 2.0 FAQ v2.2 / CSA PP-26-4956",
				SunsetDate:  "2030-12-31",
				Remediation: "Enable ML-KEM-1024 / SecP384r1MLKEM1024 (0x11ED).",
				Target:      targetLabel,
				Evidence:    "pqc_groups=" + strings.Join(tx.TLS.PQCSupportedGroups, ","),
			})
		}
		if strings.Contains(tx.TLS.NegotiatedCipher, "AES_128") || strings.Contains(tx.TLS.NegotiatedCipher, "SHA256") {
			findings = append(findings, model.Finding{
				RuleID:      "CNSA2-SYMMETRIC-STRENGTH",
				Policy:      "nsa-cnsa-2.0",
				Severity:    model.SeverityHigh,
				Title:       "Negotiated cipher uses AES-128 or SHA-256 below CNSA 2.0 AES-256/SHA-384 floor",
				Description: "CNSA 2.0 mandates AES-256 and SHA-384/SHA-512.",
				Clause:      "NSA CNSA 2.0",
				SunsetDate:  "2030-12-31",
				Remediation: "Prefer TLS_AES_256_GCM_SHA384 (0x1302) / ECDHE-*-AES256-GCM-SHA384.",
				Target:      targetLabel,
				Evidence:    tx.TLS.NegotiatedCipher,
			})
		}
	}
	return findings
}

func evalASDISM2030(evalTime time.Time, targetLabel string, tx *model.ProtocolTranscript) []model.Finding {
	var findings []model.Finding
	now := evalTime.UTC()
	post2030 := now.After(asdSunset2030)

	// Check TLS groups, ciphers, signatures, and certificates
	if tx.TLS != nil {
		// Strictly unapproved PQC schemes under ASD ISM: SLH-DSA, LMS, XMSS
		for _, sig := range tx.TLS.MLDSASignatureSchemes {
			u := strings.ToUpper(sig)
			if strings.Contains(u, "SLH") || strings.Contains(u, "LMS") || strings.Contains(u, "XMSS") {
				findings = append(findings, asdUnapprovedFinding(targetLabel, sig))
			}
		}

		// Check if ML-KEM-768 is used without ML-KEM-1024
		has1024 := containsAnyFold(tx.TLS.PQCSupportedGroups, "1024") || containsAnyFold(tx.TLS.PureMLKEMGroups, "1024")
		has768 := containsAnyFold(tx.TLS.PQCSupportedGroups, "768") || containsAnyFold(tx.TLS.PureMLKEMGroups, "768")
		if has768 && !has1024 {
			sev := model.SeverityHigh
			if post2030 {
				sev = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				RuleID:      "ASD-ISM-1917-KEM768",
				Policy:      "asd-ism-2030",
				Severity:    sev,
				Title:       "ML-KEM-768 is disallowed after end-2030 under ASD ISM-1917",
				Description: "ASD ISM (Sep 2026) disallows ML-KEM-768 after end 2030; only ML-KEM-1024 is valid post-2030. Hybrids are valid until 2030 if >=1 component is AACA (ISM-1996).",
				Clause:      "ASD ISM-1917 / ISM-1996",
				SunsetDate:  "2030-12-31",
				Remediation: "Upgrade key agreement to ML-KEM-1024 (SecP384r1MLKEM1024 until 2030, pure ML-KEM-1024 post-2030).",
				Target:      targetLabel,
				Evidence:    "pqc_groups=" + strings.Join(tx.TLS.PQCSupportedGroups, ","),
			})
		} else if !has1024 && !has768 {
			sev := model.SeverityHigh
			if post2030 {
				sev = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				RuleID:      "ASD-ISM-1917-CLASSICAL-KEX",
				Policy:      "asd-ism-2030",
				Severity:    sev,
				Title:       "Classical ECDH/DH key exchange disallowed post-2030 under ASD ISM-1917",
				Description: "RSA, DH, ECDH, and ECDSA are completely disallowed at end 2030 (ISM-2073 plan by end 2026).",
				Clause:      "ASD ISM-2073 / ISM-1917",
				SunsetDate:  "2030-12-31",
				Remediation: "Deploy ML-KEM-1024.",
				Target:      targetLabel,
				Evidence:    tx.TLS.NegotiatedGroup,
			})
		}

		// Cipher AES-128 / SHA-256 check
		if strings.Contains(tx.TLS.NegotiatedCipher, "AES_128") || strings.Contains(tx.TLS.NegotiatedCipher, "AES_192") || strings.Contains(tx.TLS.NegotiatedCipher, "SHA256") {
			sev := model.SeverityHigh
			if post2030 {
				sev = model.SeverityCritical
			}
			findings = append(findings, model.Finding{
				RuleID:      "ASD-ISM-1917-SYM",
				Policy:      "asd-ism-2030",
				Severity:    sev,
				Title:       "AES-128/192 or SHA-224/256 disallowed post-2030 under ASD ISM-1917",
				Description: "Only AES-256 and SHA-384/SHA-512 are valid post-2030 under ASD ISM-1917.",
				Clause:      "ASD ISM-1917",
				SunsetDate:  "2030-12-31",
				Remediation: "Enforce AES-256-GCM with SHA-384/512.",
				Target:      targetLabel,
				Evidence:    tx.TLS.NegotiatedCipher,
			})
		}

		// Check certificates & signature algorithms (reject SLH-DSA/LMS/XMSS and ML-DSA-65 / classical post-2030)
		for _, c := range tx.TLS.Certificates {
			upperSig := strings.ToUpper(c.SignatureAlgorithm)
			upperKey := strings.ToUpper(c.KeyAlgorithm)
			if strings.Contains(upperSig, "SLH") || strings.Contains(upperSig, "LMS") || strings.Contains(upperSig, "XMSS") ||
				strings.Contains(upperKey, "SLH") || strings.Contains(upperKey, "LMS") || strings.Contains(upperKey, "XMSS") {
				findings = append(findings, asdUnapprovedFinding(targetLabel, c.SignatureAlgorithm+"/"+c.KeyAlgorithm))
			} else if strings.Contains(upperSig, "MLDSA65") || strings.Contains(upperSig, "ML-DSA-65") || strings.Contains(upperSig, "MLDSA44") || strings.Contains(upperSig, "ML-DSA-44") {
				sev := model.SeverityHigh
				if post2030 {
					sev = model.SeverityCritical
				}
				findings = append(findings, model.Finding{
					RuleID:      "ASD-ISM-1917-DSA65",
					Policy:      "asd-ism-2030",
					Severity:    sev,
					Title:       "ML-DSA-44/65 disallowed post-2030 under ASD ISM-1917",
					Description: "Only ML-DSA-87 is approved post-2030 under ASD ISM-1917.",
					Clause:      "ASD ISM-1917",
					SunsetDate:  "2030-12-31",
					Remediation: "Migrate signatures to ML-DSA-87.",
					Target:      targetLabel,
					Evidence:    c.SignatureAlgorithm,
				})
			} else if isClassicalSigAlg(c.KeyAlgorithm) {
				sev := model.SeverityMedium
				if post2030 {
					sev = model.SeverityCritical
				}
				findings = append(findings, model.Finding{
					RuleID:      "ASD-ISM-1917-CLASSICAL-SIG",
					Policy:      "asd-ism-2030",
					Severity:    sev,
					Title:       "Classical RSA/ECDSA/Ed25519 signature disallowed post-2030 under ASD ISM-1917",
					Description: "ASD ISM disallows RSA/ECDSA/Ed25519 at 2030-12-31; migrate to ML-DSA-87.",
					Clause:      "ASD ISM-1917",
					SunsetDate:  "2030-12-31",
					Remediation: "Transition to ML-DSA-87.",
					Target:      targetLabel,
					Evidence:    c.SignatureAlgorithm,
				})
			}
		}
	}
	return findings
}

func asdUnapprovedFinding(targetLabel, alg string) model.Finding {
	return model.Finding{
		RuleID:      "ASD-ISM-UNAPPROVED-PQC",
		Policy:      "asd-ism-2030",
		Severity:    model.SeverityCritical,
		Title:       "Unapproved PQC algorithm (SLH-DSA/LMS/XMSS) rejected by ASD ISM",
		Description: "ASD ISM approves ONLY ML-KEM and ML-DSA for PQC; SLH-DSA, LMS, and XMSS are unapproved.",
		Clause:      "ASD ISM-1991 / ISM-1995 / ISM-1769",
		SunsetDate:  "2026-12-03",
		Remediation: "Replace SLH-DSA/LMS/XMSS with ML-KEM-1024 and ML-DSA-87.",
		Target:      targetLabel,
		Evidence:    alg,
	}
}

func evalGenericPQC(policyName, clause, sunset string, sev model.Severity, targetLabel string, tx *model.ProtocolTranscript) []model.Finding {
	if tx.TLS != nil && len(tx.TLS.PQCSupportedGroups) == 0 && len(tx.TLS.PureMLKEMGroups) == 0 {
		return []model.Finding{
			{
				RuleID:      strings.ToUpper(strings.ReplaceAll(policyName, "-", "_")) + "-PQC-GAP",
				Policy:      policyName,
				Severity:    sev,
				Title:       "Endpoint lacks PQC hybrid/pure key agreement for national migration timeline",
				Description: "Cryptographic inventory indicates no post-quantum key agreement support.",
				Clause:      clause,
				SunsetDate:  sunset,
				Remediation: "Plan staged PQC hybrid deployment (e.g. X25519MLKEM768 or ML-KEM-1024).",
				Target:      targetLabel,
				Evidence:    "negotiated_group=" + tx.TLS.NegotiatedGroup,
			},
		}
	}
	return nil
}

func containsAnyFold(list []string, substr string) bool {
	for _, s := range list {
		if strings.Contains(strings.ToUpper(s), strings.ToUpper(substr)) {
			return true
		}
	}
	return false
}

func isClassicalSigAlg(alg string) bool {
	switch strings.ToUpper(alg) {
	case "RSA", "ECDSA", "ED25519", "DSA":
		return true
	default:
		return false
	}
}
