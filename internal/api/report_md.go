package api

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/policy"
)

// WriteMarkdownReport writes a structured, prioritized Markdown report for res to w.
func WriteMarkdownReport(w io.Writer, version string, res model.ScanResult) error {
	var b strings.Builder

	label := targetDisplayName(res.Target)
	fmt.Fprintf(&b, "# qaudit Cryptographic Audit Report: %s\n\n", label)

	// Metadata table
	fmt.Fprintf(&b, "| Field | Value |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| Target | `%s` |\n", label)
	if res.Target.FQDN != "" && res.Target.IP != "" {
		fmt.Fprintf(&b, "| Resolved IP | `%s` |\n", res.Target.IP)
	}
	fmt.Fprintf(&b, "| Transport | `%s` (port %d) |\n", res.Target.Transport, res.Target.Port)
	if res.Service != nil {
		svcDesc := fmt.Sprintf("`%s`", res.Service.Role)
		if res.Service.Product != "" {
			svcDesc += fmt.Sprintf(" (%s, %.0f%% confidence)", mdEscape(res.Service.Product), res.Service.Confidence*100)
		} else if res.Service.Confidence > 0 {
			svcDesc += fmt.Sprintf(" (%.0f%% confidence)", res.Service.Confidence*100)
		}
		fmt.Fprintf(&b, "| Detected Service | %s |\n", svcDesc)
		if len(res.Service.Signals) > 0 {
			fmt.Fprintf(&b, "| Detection Signals | `%s` |\n", mdEscape(strings.Join(res.Service.Signals, "`, `")))
		}
	}
	if len(res.EvaluatedPolicies) > 0 {
		fmt.Fprintf(&b, "| Evaluated Policies | `%s` |\n", mdEscape(strings.Join(res.EvaluatedPolicies, "`, `")))
	}
	fmt.Fprintf(&b, "| Scan ID | `%s` |\n", res.ScanID)
	if !res.CompletedAt.IsZero() {
		fmt.Fprintf(&b, "| Completed | %s |\n", res.CompletedAt.UTC().Format(time.RFC3339))
	} else if !res.StartedAt.IsZero() {
		fmt.Fprintf(&b, "| Started | %s |\n", res.StartedAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "| Duration | %d ms |\n", res.Summary.DurationMs)
	if version != "" {
		fmt.Fprintf(&b, "| Scanner Version | `%s` |\n", version)
	}
	b.WriteString("\n")

	// Executive summary
	activeKEV := 0
	for _, v := range res.Vulnerabilities {
		if v.KEV != nil && !v.Suppressed {
			activeKEV++
		}
	}
	maxSev := res.Summary.MaxSeverity
	if maxSev == "" {
		maxSev = model.SeverityInfo
	}

	b.WriteString("## Executive Summary\n\n")
	fmt.Fprintf(&b, "- **Highest Severity:** %s\n", maxSev)
	fmt.Fprintf(&b, "- **Policy Findings:** %d", res.Summary.TotalFindings)
	if len(res.Summary.BySeverity) > 0 {
		parts := []string{}
		for _, sev := range []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo} {
			if c := res.Summary.BySeverity[sev]; c > 0 {
				parts = append(parts, fmt.Sprintf("%s: %d", sev, c))
			}
		}
		if len(parts) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(parts, ", "))
		}
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "- **Correlated Vulnerabilities:** %d (%d active CISA KEV)\n", len(res.Vulnerabilities), activeKEV)
	fmt.Fprintf(&b, "- **Post-Quantum Readiness:** %s\n", pqcReadinessSummary(res.Transcript))
	if pr := res.Summary.PQCReadiness; pr != nil {
		fmt.Fprintf(&b, "- **HNDL Migration Priority:** %s (score: %d/100)\n", pr.HNDLPriority, pr.HNDLScore)
		fmt.Fprintf(&b, "- **Crypto-Agility Readiness:** %s (score: %d/100)\n", pr.CryptoAgilityTier, pr.CryptoAgilityScore)
		if len(pr.DowngradeSurface) > 0 {
			fmt.Fprintf(&b, "- **PQC Downgrade Surface:** `%s`\n", strings.Join(pr.DowngradeSurface, "`, `"))
		}
	}
	if res.VulnDBWarning != "" {
		fmt.Fprintf(&b, "- **Vulnerability DB Notice:** %s\n", res.VulnDBWarning)
	}
	b.WriteString("\n")

	// Key Facts
	writeKeyFactsMarkdown(&b, res, maxSev, activeKEV)

	// Vulnerabilities
	if len(res.Vulnerabilities) > 0 {
		b.WriteString("## Correlated Vulnerabilities\n\n")
		vulns := append([]model.VulnFinding(nil), res.Vulnerabilities...)
		sort.SliceStable(vulns, func(i, j int) bool {
			ki := vulns[i].KEV != nil && !vulns[i].Suppressed
			kj := vulns[j].KEV != nil && !vulns[j].Suppressed
			if ki != kj {
				return ki
			}
			if vulns[i].Suppressed != vulns[j].Suppressed {
				return !vulns[i].Suppressed
			}
			ci := maxCVSS(vulns[i])
			cj := maxCVSS(vulns[j])
			if ci != cj {
				return ci > cj
			}
			return vulns[i].CVEID < vulns[j].CVEID
		})

		b.WriteString("| CVE | Status | CVSS | EPSS | KEV | Component |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, v := range vulns {
			status := v.VEXState
			if status == "" {
				status = "affected"
			}
			if v.Suppressed {
				status += " (suppressed)"
			}
			cvss := "-"
			if c := maxCVSS(v); c > 0 {
				cvss = fmt.Sprintf("%.1f", c)
			}
			epss := "-"
			if v.EPSS != nil {
				epss = fmt.Sprintf("%.1f%% (p%.0f)", v.EPSS.Score*100, v.EPSS.Percentile*100)
			}
			kev := "No"
			if v.KEV != nil {
				kev = fmt.Sprintf("Active (due %s)", mdEscape(v.KEV.DueDate))
			}
			comp := v.ComponentName
			if comp == "" {
				comp = v.MatchedCPE
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s |\n",
				mdEscape(v.CVEID), mdEscape(status), cvss, epss, kev, mdEscape(comp))
		}
		b.WriteString("\n")

		for _, v := range vulns {
			if v.KEV != nil || len(v.ApplicableSLAs) > 0 || v.VEXDetail != "" {
				fmt.Fprintf(&b, "### %s\n\n", v.CVEID)
				if v.KEV != nil {
					fmt.Fprintf(&b, "- **CISA KEV Required Action:** %s (Due: %s, Ransomware: %s)\n",
						v.KEV.RequiredAction, v.KEV.DueDate, v.KEV.KnownRansomwareCampaignUse)
				}
				if v.VEXDetail != "" {
					fmt.Fprintf(&b, "- **VEX Detail:** %s\n", v.VEXDetail)
				}
				for _, sla := range v.ApplicableSLAs {
					fmt.Fprintf(&b, "- **SLA (%s %s):** Mitigation %s, Permanent Fix %s\n",
						sla.Framework, sla.ControlID, formatDurationShort(sla.MitigationWindow), formatDurationShort(sla.PermanentFixWindow))
				}
				b.WriteString("\n")
			}
		}
	}

	// Policy Findings
	b.WriteString("## Compliance & Policy Findings\n\n")
	if len(res.Findings) == 0 {
		b.WriteString("No policy violations recorded.\n\n")
	} else {
		findings := append([]model.Finding(nil), res.Findings...)
		sort.SliceStable(findings, func(i, j int) bool {
			ri := model.SeverityRank(findings[i].Severity)
			rj := model.SeverityRank(findings[j].Severity)
			if ri != rj {
				return ri > rj
			}
			return findings[i].RuleID < findings[j].RuleID
		})
		for _, f := range findings {
			fmt.Fprintf(&b, "### [%s] %s\n\n", f.Severity, f.Title)
			fmt.Fprintf(&b, "- **Rule:** `%s` | **Policy:** `%s`", f.RuleID, f.Policy)
			if f.Clause != "" {
				fmt.Fprintf(&b, " | **Clause:** %s", f.Clause)
			}
			if f.SunsetDate != "" {
				fmt.Fprintf(&b, " | **Sunset:** %s", f.SunsetDate)
			}
			b.WriteString("\n")
			if f.Description != "" {
				fmt.Fprintf(&b, "- **Description:** %s\n", f.Description)
			}
			if f.Evidence != "" {
				fmt.Fprintf(&b, "- **Evidence:** `%s`\n", f.Evidence)
			}
			if f.Remediation != "" {
				fmt.Fprintf(&b, "- **Remediation:** %s\n", f.Remediation)
			}
			b.WriteString("\n")
		}
	}

	// Protocol Transcript
	writeTranscriptMarkdown(&b, res.Transcript)

	// Certificates
	certs := collectCerts(res.Transcript)
	if len(certs) > 0 {
		b.WriteString("## X.509 Certificate Chain\n\n")
		for _, c := range certs {
			role := "Leaf"
			if c.IsSelfSigned {
				role = "Self-Signed"
			} else if c.IsCA {
				role = "CA"
			}
			fmt.Fprintf(&b, "### [%d] %s (%s)\n\n", c.Index, c.Subject, role)
			fmt.Fprintf(&b, "- **Issuer:** %s\n", c.Issuer)
			fmt.Fprintf(&b, "- **Key:** %s", c.KeyAlgorithm)
			if c.KeyBits > 0 {
				fmt.Fprintf(&b, " (%d-bit)", c.KeyBits)
			}
			if c.Curve != "" {
				fmt.Fprintf(&b, " %s", c.Curve)
			}
			fmt.Fprintf(&b, " | **Signature:** %s\n", c.SignatureAlgorithm)
			fmt.Fprintf(&b, "- **Validity:** %s to %s (%.1f days)\n",
				c.NotBefore.UTC().Format("2006-01-02"), c.NotAfter.UTC().Format("2006-01-02"), c.ValidityDays)
			fmt.Fprintf(&b, "- **SHA-256:** `%s`\n", c.SHA256)
			if len(c.SANs) > 0 {
				fmt.Fprintf(&b, "- **SANs (%d):** %s\n", len(c.SANs), strings.Join(c.SANs, ", "))
			}
			b.WriteString("\n")
		}
	}

	// Fingerprints & Attribution
	if hasFingerprint(res.Fingerprint) {
		b.WriteString("## Fingerprints & Library Attribution\n\n")
		if a := res.Fingerprint.Attribution; a != nil {
			fmt.Fprintf(&b, "- **Attributed Stack:** %s %s (confidence %.0f%%)\n",
				a.Product, a.VersionRange, a.Confidence*100)
			if len(a.Evidence) > 0 {
				fmt.Fprintf(&b, "- **Evidence:** %s\n", strings.Join(a.Evidence, "; "))
			}
		}
		if res.Fingerprint.JARM != "" {
			fmt.Fprintf(&b, "- **JARM:** `%s`\n", res.Fingerprint.JARM)
		}
		if res.Fingerprint.PQJARM != "" {
			fmt.Fprintf(&b, "- **PQ-JARM:** `%s`\n", res.Fingerprint.PQJARM)
		}
		if res.Fingerprint.HASSH != "" {
			fmt.Fprintf(&b, "- **HASSH:** `%s`\n", res.Fingerprint.HASSH)
		}
		if res.Fingerprint.ServerHelloHash != "" {
			fmt.Fprintf(&b, "- **ServerHello Hash:** `%s`\n", res.Fingerprint.ServerHelloHash)
		}
		if len(res.Fingerprint.JA4Plus) > 0 {
			keys := make([]string, 0, len(res.Fingerprint.JA4Plus))
			for k := range res.Fingerprint.JA4Plus {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(&b, "- **JA4+ (%s):** `%s`\n", mdEscape(k), mdEscape(res.Fingerprint.JA4Plus[k]))
			}
		}
		b.WriteString("\n")
		if len(res.Fingerprint.AlertVectors) > 0 {
			b.WriteString("### TLS Alert Vectors\n\n")
			b.WriteString("| Probe | Level | Description | Alert | TCP Close |\n")
			b.WriteString("| --- | --- | --- | --- | --- |\n")
			for _, av := range res.Fingerprint.AlertVectors {
				fmt.Fprintf(&b, "| `%s` | %d | %d | %s | %s |\n",
					mdEscape(av.ProbeName), av.AlertLevel, av.AlertDesc, emptyDash(mdEscape(av.AlertName)), emptyDash(mdEscape(av.TCPCloseMode)))
			}
			b.WriteString("\n")
		}
	}

	// Network Context
	if hasNetworkContext(res.Network) {
		b.WriteString("## Network & Routing Context\n\n")
		if res.Network.ASN > 0 {
			fmt.Fprintf(&b, "- **ASN:** AS%d (%s)\n", res.Network.ASN, res.Network.ASName)
		}
		if res.Network.Vendor != "" {
			fmt.Fprintf(&b, "- **Cloud / Edge:** %s %s %s\n", res.Network.Vendor, res.Network.Service, res.Network.Region)
		}
		if res.Network.IsAnycast || res.Network.EdgePoP != "" {
			var parts []string
			if res.Network.IsAnycast {
				parts = append(parts, "Anycast")
			}
			if res.Network.EdgePoP != "" {
				parts = append(parts, fmt.Sprintf("PoP `%s`", res.Network.EdgePoP))
			}
			fmt.Fprintf(&b, "- **Edge Routing:** %s\n", strings.Join(parts, " | "))
		}
		if res.Network.CountryCode != "" {
			fmt.Fprintf(&b, "- **Location:** %s (%s)\n", res.Network.CountryCode, res.Network.ContinentCode)
		}
		if res.Network.RPKIState != "" {
			if res.Network.RPKIMaxLengthLoose {
				fmt.Fprintf(&b, "- **RPKI ROA State:** %s (maxLength loose)\n", res.Network.RPKIState)
			} else {
				fmt.Fprintf(&b, "- **RPKI ROA State:** %s\n", res.Network.RPKIState)
			}
		} else if res.Network.RPKIMaxLengthLoose {
			b.WriteString("- **RPKI ROA:** maxLength loose\n")
		}
		b.WriteString("\n")
	}

	// Authoritative Standards & Profile References
	writeReferencesMarkdown(&b, res, activeKEV)

	_, err := io.WriteString(w, b.String())
	return err
}

func writeTranscriptMarkdown(b *strings.Builder, tx model.ProtocolTranscript) {
	if t := tx.TLS; t != nil {
		b.WriteString("## TLS Handshake Transcript\n\n")
		fmt.Fprintf(b, "- **Negotiated Version:** %s\n", emptyDash(t.NegotiatedVersion))
		fmt.Fprintf(b, "- **Negotiated Cipher:** `%s`\n", emptyDash(t.NegotiatedCipher))
		fmt.Fprintf(b, "- **Negotiated Group:** `%s`\n", emptyDash(t.NegotiatedGroup))
		if len(t.SupportedVersions) > 0 {
			fmt.Fprintf(b, "- **Supported Versions:** %s\n", strings.Join(t.SupportedVersions, ", "))
		}
		if len(t.PQCSupportedGroups) > 0 {
			fmt.Fprintf(b, "- **PQC Groups:** %s\n", strings.Join(t.PQCSupportedGroups, ", "))
		}
		if len(t.PureMLKEMGroups) > 0 {
			fmt.Fprintf(b, "- **Pure ML-KEM Groups:** %s\n", strings.Join(t.PureMLKEMGroups, ", "))
		}
		if len(t.MLDSASignatureSchemes) > 0 {
			fmt.Fprintf(b, "- **ML-DSA Signature Schemes:** %s\n", strings.Join(t.MLDSASignatureSchemes, ", "))
		}
		if t.MTCSupported {
			b.WriteString("- **Merkle Tree Certificates (MTC):** Supported\n")
		}
		if t.ALPN != "" {
			fmt.Fprintf(b, "- **ALPN:** `%s`\n", t.ALPN)
		}
		if t.StartTLSProtocol != "" {
			fmt.Fprintf(b, "- **STARTTLS:** `%s` (succeeded: %v)\n", t.StartTLSProtocol, t.StartTLSSucceeded)
		}
		if t.DelegatedCredentialAlg != "" {
			if t.DelegatedCredentialValidS > 0 {
				fmt.Fprintf(b, "- **Delegated Credential:** `%s` (valid %ds)\n", t.DelegatedCredentialAlg, t.DelegatedCredentialValidS)
			} else {
				fmt.Fprintf(b, "- **Delegated Credential:** `%s`\n", t.DelegatedCredentialAlg)
			}
		}
		fmt.Fprintf(b, "- **OCSP Stapling:** %v (%s)\n", t.OCSPStapling, emptyDash(t.OCSPStatus))
		if len(t.WeakSuites) > 0 {
			fmt.Fprintf(b, "- **Weak Cipher Suites:** %s\n", strings.Join(t.WeakSuites, ", "))
		}
		if t.MiddleboxPQCClientDrop {
			b.WriteString("- **Middlebox Warning:** PQC ClientHello dropped in transit\n")
		}
		if t.HRRPQCDowngrade {
			b.WriteString("- **HRR PQC Downgrade:** Detected\n")
		}
		if t.MiddleboxProbe350BOK || t.MiddleboxProbe1450BOK || t.MiddleboxProbe1850BOK {
			fmt.Fprintf(b, "- **Middlebox Size Probes:** 350B=%v, 1450B=%v, 1850B=%v\n",
				t.MiddleboxProbe350BOK, t.MiddleboxProbe1450BOK, t.MiddleboxProbe1850BOK)
		}
		if len(t.Errors) > 0 {
			fmt.Fprintf(b, "- **Probe Errors:** %s\n", strings.Join(t.Errors, "; "))
		}
		b.WriteString("\n")
	}
	if dtls := tx.DTLS; dtls != nil {
		b.WriteString("## DTLS Transcript\n\n")
		fmt.Fprintf(b, "- **Negotiated Version:** %s\n", emptyDash(dtls.NegotiatedVersion))
		fmt.Fprintf(b, "- **Negotiated Cipher:** `%s`\n", emptyDash(dtls.NegotiatedCipher))
		fmt.Fprintf(b, "- **Cookie Exchange:** %v\n", dtls.CookieExchange)
		if dtls.AlertDesc != "" {
			fmt.Fprintf(b, "- **Alert:** `%s`\n", dtls.AlertDesc)
		}
		if len(dtls.Errors) > 0 {
			fmt.Fprintf(b, "- **Probe Errors:** %s\n", strings.Join(dtls.Errors, "; "))
		}
		b.WriteString("\n")
	}
	if q := tx.QUIC; q != nil {
		b.WriteString("## QUIC Transcript\n\n")
		fmt.Fprintf(b, "- **Version:** %s | **Cipher:** `%s` | **Group:** `%s`\n",
			emptyDash(q.Version), emptyDash(q.NegotiatedCipher), emptyDash(q.NegotiatedGroup))
		if len(q.PQCSupportedGroups) > 0 {
			fmt.Fprintf(b, "- **PQC Groups:** %s\n", strings.Join(q.PQCSupportedGroups, ", "))
		}
		b.WriteString("\n")
	}
	if s := tx.SSH; s != nil {
		b.WriteString("## SSH Transcript\n\n")
		fmt.Fprintf(b, "- **Banner:** `%s`\n", emptyDash(s.Banner))
		fmt.Fprintf(b, "- **Terrapin (CVE-2023-48795):** %s (Strict KEX: %v)\n", emptyDash(string(s.Terrapin)), s.StrictKexSupported)
		if len(s.PQCKex) > 0 {
			fmt.Fprintf(b, "- **PQC KEX:** %s\n", strings.Join(s.PQCKex, ", "))
		}
		if len(s.DeprecatedAlgorithms) > 0 {
			fmt.Fprintf(b, "- **Deprecated Algorithms:** %s\n", strings.Join(s.DeprecatedAlgorithms, ", "))
		}
		b.WriteString("\n")
	}
	if ike := tx.IKEv2; ike != nil {
		b.WriteString("## IKEv2 Transcript\n\n")
		fmt.Fprintf(b, "- **Selected Proposal:** `%s`\n", emptyDash(ike.SelectedProposal))
		if len(ike.ADDKEMLKEMSupported) > 0 {
			fmt.Fprintf(b, "- **RFC 9370 ADDKE ML-KEM:** %s\n", strings.Join(ike.ADDKEMLKEMSupported, ", "))
		}
		b.WriteString("\n")
	}
	if d := tx.DNS; d != nil {
		b.WriteString("## DNS Cryptographic Posture\n\n")
		if len(d.ARecords) > 0 {
			fmt.Fprintf(b, "- **A Records:** %s\n", strings.Join(d.ARecords, ", "))
		}
		if len(d.AAAARecords) > 0 {
			fmt.Fprintf(b, "- **AAAA Records:** %s\n", strings.Join(d.AAAARecords, ", "))
		}
		if len(d.CNAMEChain) > 0 {
			fmt.Fprintf(b, "- **CNAME Chain:** %s\n", strings.Join(d.CNAMEChain, " -> "))
		}
		if len(d.DNSSECAlgorithms) > 0 {
			fmt.Fprintf(b, "- **DNSSEC Algorithms:** %s\n", strings.Join(d.DNSSECAlgorithms, ", "))
		}
		if len(d.DNSSECWeakAlgorithms) > 0 {
			fmt.Fprintf(b, "- **DNSSEC Weak Algorithms:** %s\n", strings.Join(d.DNSSECWeakAlgorithms, ", "))
		}
		if d.MTASTS != "" {
			fmt.Fprintf(b, "- **MTA-STS:** `%s`\n", d.MTASTS)
		}
		if d.TLSRPT != "" {
			fmt.Fprintf(b, "- **TLS-RPT:** `%s`\n", d.TLSRPT)
		}
		fmt.Fprintf(b, "- **CAA Records:** %d | **TLSA/DANE:** %d | **HTTPS/SVCB:** %d\n\n",
			len(d.CAA), len(d.TLSA), len(d.HTTPS))

		if len(d.CAA) > 0 {
			b.WriteString("### DNS CAA Records\n\n")
			b.WriteString("| Flag | Tag | Value | Account URI |\n")
			b.WriteString("| --- | --- | --- | --- |\n")
			for _, rec := range d.CAA {
				fmt.Fprintf(b, "| %d | `%s` | `%s` | %s |\n",
					rec.Flag, mdEscape(rec.Tag), mdEscape(rec.Value), emptyDash(mdEscape(rec.AccountURI)))
			}
			b.WriteString("\n")
		}
		if len(d.TLSA) > 0 {
			b.WriteString("### DNS TLSA / DANE Records\n\n")
			b.WriteString("| Usage | Selector | Matching Type | Certificate Data |\n")
			b.WriteString("| --- | --- | --- | --- |\n")
			for _, rec := range d.TLSA {
				fmt.Fprintf(b, "| %d | %d | %d | `%s` |\n",
					rec.Usage, rec.Selector, rec.MatchingType, mdEscape(rec.CertDataHex))
			}
			b.WriteString("\n")
		}
		if len(d.HTTPS) > 0 {
			b.WriteString("### DNS HTTPS / SVCB Records\n\n")
			b.WriteString("| Priority | Target | ALPN | ECH | Hints |\n")
			b.WriteString("| --- | --- | --- | --- | --- |\n")
			for _, rec := range d.HTTPS {
				alpn := "-"
				if len(rec.ALPN) > 0 {
					alpn = strings.Join(rec.ALPN, ", ")
				}
				ech := "No"
				if rec.HasECH {
					ech = "Yes"
				}
				var hints []string
				hints = append(hints, rec.IPv4Hints...)
				hints = append(hints, rec.IPv6Hints...)
				hintsStr := "-"
				if len(hints) > 0 {
					hintsStr = strings.Join(hints, ", ")
				}
				fmt.Fprintf(b, "| %d | `%s` | %s | %s | %s |\n",
					rec.Priority, emptyDash(mdEscape(rec.Target)), mdEscape(alpn), ech, mdEscape(hintsStr))
			}
			b.WriteString("\n")
		}
	}
}

func targetDisplayName(t model.Target) string {
	host := t.FQDN
	if host == "" {
		host = t.IP
	}
	if t.Port > 0 {
		return fmt.Sprintf("%s:%d", host, t.Port)
	}
	return host
}

func pqcReadinessSummary(tx model.ProtocolTranscript) string {
	if t := tx.TLS; t != nil {
		if len(t.PQCSupportedGroups) > 0 {
			return "Supported (" + strings.Join(t.PQCSupportedGroups, ", ") + ")"
		}
		if t.MiddleboxPQCClientDrop {
			return "Blocked by middlebox (PQC ClientHello dropped)"
		}
		if t.ObsoleteDraftKyberOnly {
			return "Obsolete Draft Kyber only"
		}
		return "Classical only (no ML-KEM observed)"
	}
	if s := tx.SSH; s != nil {
		if len(s.PQCKex) > 0 {
			return "Supported (" + strings.Join(s.PQCKex, ", ") + ")"
		}
		return "Classical only"
	}
	if q := tx.QUIC; q != nil {
		if len(q.PQCSupportedGroups) > 0 {
			return "Supported (" + strings.Join(q.PQCSupportedGroups, ", ") + ")"
		}
		return "Classical only"
	}
	return "Not observed"
}

func collectCerts(tx model.ProtocolTranscript) []model.CertInfo {
	if tx.TLS != nil && len(tx.TLS.Certificates) > 0 {
		return tx.TLS.Certificates
	}
	if tx.QUIC != nil && len(tx.QUIC.Certificates) > 0 {
		return tx.QUIC.Certificates
	}
	if tx.DTLS != nil && len(tx.DTLS.Certificates) > 0 {
		return tx.DTLS.Certificates
	}
	return nil
}

func hasFingerprint(fp model.FingerprintResult) bool {
	return fp.JARM != "" || fp.PQJARM != "" || fp.HASSH != "" || fp.ServerHelloHash != "" || fp.Attribution != nil || len(fp.AlertVectors) > 0 || len(fp.JA4Plus) > 0
}

func hasNetworkContext(n model.NetworkContext) bool {
	return n.ASN > 0 || n.Vendor != "" || n.CountryCode != "" || n.RPKIState != "" || n.IsAnycast || n.EdgePoP != "" || n.RPKIMaxLengthLoose
}

func formatDurationShort(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	if d >= 7*24*time.Hour && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", d/time.Second)
	}
	return d.String()
}

func maxCVSS(v model.VulnFinding) float32 {
	if v.CVSSv4 > v.CVSSv3 {
		return v.CVSSv4
	}
	return v.CVSSv3
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func mdEscape(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "|", "\\|")
}

func writeKeyFactsMarkdown(b *strings.Builder, res model.ScanResult, maxSev model.Severity, activeKEV int) {
	b.WriteString("## Key Facts\n\n")
	b.WriteString("| Key Fact | Observed Value |\n")
	b.WriteString("| --- | --- |\n")

	verdict := string(maxSev)
	if res.Summary.TotalFindings == 0 && len(res.Vulnerabilities) == 0 {
		verdict = "PASS (" + string(maxSev) + ")"
	}
	fmt.Fprintf(b, "| Overall Verdict / Max Severity | **%s** |\n", mdEscape(verdict))

	sevCounts := fmt.Sprintf("Total %d (Critical: %d, High: %d, Medium: %d, Low: %d, Info: %d)",
		res.Summary.TotalFindings,
		res.Summary.BySeverity[model.SeverityCritical],
		res.Summary.BySeverity[model.SeverityHigh],
		res.Summary.BySeverity[model.SeverityMedium],
		res.Summary.BySeverity[model.SeverityLow],
		res.Summary.BySeverity[model.SeverityInfo],
	)
	fmt.Fprintf(b, "| Findings Breakdown | %s |\n", sevCounts)
	fmt.Fprintf(b, "| PQC Key Exchange Posture | %s |\n", mdEscape(pqcReadinessSummary(res.Transcript)))

	hndlAgility := "-"
	if pr := res.Summary.PQCReadiness; pr != nil {
		hndlAgility = fmt.Sprintf("HNDL: %s (%d/100) / Agility: %s (%d/100)",
			emptyDash(string(pr.HNDLPriority)), pr.HNDLScore,
			emptyDash(string(pr.CryptoAgilityTier)), pr.CryptoAgilityScore)
	}
	fmt.Fprintf(b, "| HNDL / Mosca Priority & Crypto-Agility Tier | %s |\n", mdEscape(hndlAgility))

	fmt.Fprintf(b, "| Negotiated Protocol & Cipher | %s |\n", mdEscape(negotiatedProtocolSummary(res.Transcript)))

	leafCertSummary := "-"
	if certs := collectCerts(res.Transcript); len(certs) > 0 {
		leaf := certs[0]
		leafCertSummary = fmt.Sprintf("%s (%.1f days, expires %s)",
			emptyDash(leaf.Issuer), leaf.ValidityDays, leaf.NotAfter.UTC().Format("2006-01-02"))
	}
	fmt.Fprintf(b, "| Leaf Certificate Issuer & Validity Days | %s |\n", mdEscape(leafCertSummary))

	var topCVSS float32
	for _, v := range res.Vulnerabilities {
		if c := maxCVSS(v); c > topCVSS {
			topCVSS = c
		}
	}
	cveSummary := fmt.Sprintf("%d correlated (%d active CISA KEV)", len(res.Vulnerabilities), activeKEV)
	if topCVSS > 0 {
		cveSummary += fmt.Sprintf(", max CVSS %.1f", topCVSS)
	}
	fmt.Fprintf(b, "| Correlated CVEs & Active CISA KEV | %s |\n", mdEscape(cveSummary))

	fmt.Fprintf(b, "| Domain Age & Threat Intel | %s |\n", mdEscape(domainThreatSummary(res.Network)))

	svcAndProfiles := "-"
	var svcParts []string
	if res.Service != nil && res.Service.Role != "" {
		s := string(res.Service.Role)
		if res.Service.Product != "" {
			s += " (" + res.Service.Product + ")"
		}
		svcParts = append(svcParts, s)
	}
	if len(res.EvaluatedPolicies) > 0 {
		var pLinks []string
		for _, pid := range res.EvaluatedPolicies {
			if ref, ok := policy.LookupProfileReference(pid); ok {
				pLinks = append(pLinks, fmt.Sprintf("[%s](%s)", mdEscape(pid), ref.URL))
			} else {
				pLinks = append(pLinks, fmt.Sprintf("`%s`", mdEscape(pid)))
			}
		}
		svcParts = append(svcParts, "Profiles: "+strings.Join(pLinks, ", "))
	}
	if len(svcParts) > 0 {
		svcAndProfiles = strings.Join(svcParts, "; ")
	}
	fmt.Fprintf(b, "| Detected Service & Evaluated Profiles | %s |\n\n", svcAndProfiles)
}

func negotiatedProtocolSummary(tx model.ProtocolTranscript) string {
	if t := tx.TLS; t != nil {
		parts := []string{emptyDash(t.NegotiatedVersion), emptyDash(t.NegotiatedCipher)}
		if t.NegotiatedGroup != "" {
			parts = append(parts, t.NegotiatedGroup)
		}
		if t.ALPN != "" {
			parts = append(parts, "ALPN "+t.ALPN)
		}
		return strings.Join(parts, " / ")
	}
	if q := tx.QUIC; q != nil {
		return fmt.Sprintf("QUIC %s / %s / %s", emptyDash(q.Version), emptyDash(q.NegotiatedCipher), emptyDash(q.NegotiatedGroup))
	}
	if d := tx.DTLS; d != nil {
		return fmt.Sprintf("%s / %s", emptyDash(d.NegotiatedVersion), emptyDash(d.NegotiatedCipher))
	}
	if s := tx.SSH; s != nil {
		return fmt.Sprintf("SSH (%s)", emptyDash(s.Banner))
	}
	if ike := tx.IKEv2; ike != nil {
		return fmt.Sprintf("IKEv2 (%s)", emptyDash(ike.SelectedProposal))
	}
	return "-"
}

func domainThreatSummary(n model.NetworkContext) string {
	var parts []string
	if n.DomainAgeDays > 0 || n.DomainNewlyReg {
		age := fmt.Sprintf("RDAP age %dd", n.DomainAgeDays)
		if n.DomainNewlyReg {
			age += " (newly registered)"
		}
		parts = append(parts, age)
	}
	if n.RPKIState != "" {
		rpki := "RPKI ROA " + n.RPKIState
		if n.RPKIMaxLengthLoose {
			rpki += " (maxLength loose)"
		}
		parts = append(parts, rpki)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, "; ")
}

func writeReferencesMarkdown(b *strings.Builder, res model.ScanResult, activeKEV int) {
	b.WriteString("## Authoritative Standards & Profile References\n\n")
	b.WriteString("| ID | Authority | Reference | Scope / Key Milestones |\n")
	b.WriteString("| --- | --- | --- | --- |\n")

	evaluated := make(map[string]bool, len(res.EvaluatedPolicies))
	for _, pid := range res.EvaluatedPolicies {
		if ref, ok := policy.LookupProfileReference(pid); ok {
			evaluated[ref.ID] = true
		}
	}

	for _, ref := range policy.ProfileReferences() {
		badge := ""
		if evaluated[ref.ID] {
			badge = " **(Evaluated)**"
		} else if ref.ID == "cisa-kev" && (activeKEV > 0 || len(res.Vulnerabilities) > 0) {
			badge = " *(Applicable)*"
		} else if ref.ID == "ietf-tls13" && (res.Transcript.TLS != nil || res.Transcript.QUIC != nil || res.Transcript.DTLS != nil) {
			badge = " *(Applicable)*"
		}
		fmt.Fprintf(b, "| `%s`%s | %s | [%s](%s) | %s |\n",
			mdEscape(ref.ID), badge, mdEscape(ref.Authority), mdEscape(ref.Title), ref.URL, mdEscape(ref.Summary))
	}
	b.WriteString("\n")
}
