package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
)

// DefaultPolicies lists the built-in compliance profiles shipped with qaudit.
var DefaultPolicies = []string{
	"cabf-2026",
	"chrome-164",
	"nist-ir-8547",
	"nsa-cnsa-2.0",
	"asd-ism-2030",
	"uk-ncsc-2035",
	"canada-itsm-40-001",
	"nzism-pqc",
}

// Evaluator evaluates ProtocolTranscripts against selected compliance policy packs.
type Evaluator struct {
	memo *CertMemoCache
}

// NewEvaluator creates a policy Evaluator with a shared DER SHA-256 memoization cache.
func NewEvaluator(memo *CertMemoCache) *Evaluator {
	if memo == nil {
		memo = NewCertMemoCache()
	}
	return &Evaluator{memo: memo}
}

// defaultBaselinePolicies preserves the default non-auto policy set.
var defaultBaselinePolicies = []string{"cabf-2026", "chrome-164", "nist-ir-8547"}

// pqcJurisdictionPacks lists supported Five Eyes / NIST post-quantum jurisdiction profiles.
var pqcJurisdictionPacks = map[string]bool{
	"nist-ir-8547":       true,
	"nsa-cnsa-2.0":       true,
	"asd-ism-2030":       true,
	"uk-ncsc-2035":       true,
	"canada-itsm-40-001": true,
	"nzism-pqc":          true,
}

// ResolvePolicies resolves a requested policy list (supporting "auto" and
// comma-separated entries) into a deterministic, deduplicated slice of policy IDs.
// When "auto" is absent, existing default behaviour is preserved verbatim.
func ResolvePolicies(requested []string, svc *model.DetectedService) []string {
	var tokens []string
	seen := make(map[string]bool)
	hasAuto := false

	for _, raw := range requested {
		for _, part := range strings.Split(raw, ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			if p == "" {
				continue
			}
			if p == "auto" {
				hasAuto = true
				continue
			}
			if !seen[p] {
				seen[p] = true
				tokens = append(tokens, p)
			}
		}
	}

	if !hasAuto {
		if len(tokens) == 0 {
			out := make([]string, len(defaultBaselinePolicies))
			copy(out, defaultBaselinePolicies)
			return out
		}
		return tokens
	}

	// "auto" mode: never guess regulatory jurisdiction. Preserve any explicitly
	// listed PQC jurisdiction packs, or default to nist-ir-8547 if none were given.
	var pqcPacks []string
	for _, p := range tokens {
		if pqcJurisdictionPacks[p] {
			pqcPacks = append(pqcPacks, p)
		}
	}
	if len(pqcPacks) == 0 {
		pqcPacks = []string{"nist-ir-8547"}
	}

	// Only web-public endpoints receive WebPKI browser packs (cabf-2026, chrome-164).
	if svc != nil && svc.Role == model.ServiceRoleWebPublic {
		out := make([]string, 0, 2+len(pqcPacks))
		out = append(out, "cabf-2026", "chrome-164")
		out = append(out, pqcPacks...)
		return out
	}

	return pqcPacks
}

// Evaluate evaluates target + transcript against policies at evalTime (defaults to time.Now().UTC()).
func (e *Evaluator) Evaluate(evalTime time.Time, target model.Target, tx *model.ProtocolTranscript, policies []string) []model.Finding {
	if evalTime.IsZero() {
		evalTime = time.Now().UTC()
	}
	policies = ResolvePolicies(policies, nil)
	targetLabel := target.FQDN
	if targetLabel == "" {
		targetLabel = target.IP
	}
	targetLabel = fmt.Sprintf("%s:%d", targetLabel, target.Port)

	var findings []model.Finding
	findings = append(findings, evaluateProtocolHygiene(targetLabel, tx)...)

	for _, pol := range policies {
		switch strings.ToLower(strings.TrimSpace(pol)) {
		case "cabf-2026":
			findings = append(findings, evaluateCABF2026(evalTime, targetLabel, tx, e.memo)...)
		case "chrome-164":
			findings = append(findings, evaluateChrome164(evalTime, targetLabel, tx)...)
		case "nist-ir-8547", "nsa-cnsa-2.0", "asd-ism-2030", "uk-ncsc-2035", "canada-itsm-40-001", "nzism-pqc":
			findings = append(findings, evaluateFiveEyes(strings.ToLower(strings.TrimSpace(pol)), evalTime, targetLabel, tx)...)
		}
	}

	return findings
}

func evaluateProtocolHygiene(targetLabel string, tx *model.ProtocolTranscript) []model.Finding {
	if tx == nil {
		return nil
	}
	var findings []model.Finding

	if t := tx.TLS; t != nil {
		if t.ObsoleteDraftKyberOnly {
			findings = append(findings, model.Finding{
				RuleID:      "OBSOLETE_DRAFT_KYBER_ONLY",
				Policy:      "pqc-hygiene",
				Severity:    model.SeverityMedium,
				Title:       "Server supports obsolete Draft Kyber (0x6399) without RFC 10024 (0x11EC)",
				Description: "Server negotiated X25519Kyber768Draft00 (0x6399) but fell back to classical ECDHE on RFC 10024 X25519MLKEM768 (0x11EC).",
				Clause:      "IETF RFC 10024",
				Remediation: "Upgrade TLS library (OpenSSL 3.5+ / BoringSSL / Go 1.24+) to RFC 10024 X25519MLKEM768 (0x11EC).",
				Target:      targetLabel,
			})
		}
		if t.MiddleboxPQCClientDrop {
			findings = append(findings, model.Finding{
				RuleID:      "MIDDLEBOX_PQC_CLIENTHELLO_DROP",
				Policy:      "pqc-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "Middlebox drops or resets jumbo PQC ClientHello packets",
				Description: "350B classical ClientHello succeeded while ~1,450B/1,850B PQC ClientHello timed out or suffered mid-flight TCP RST.",
				Clause:      "IETF RFC 10024 Deployment",
				Remediation: "Inspect firewall/DPI/TLS-proxy MTU and ClientHello reassembly limits.",
				Target:      targetLabel,
			})
		}
		for _, v := range t.SupportedVersions {
			if v == "SSL 2.0" || v == "SSL 3.0" || v == "TLS 1.0" || v == "TLS 1.1" {
				sev := model.SeverityHigh
				if v == "SSL 2.0" || v == "SSL 3.0" {
					sev = model.SeverityCritical
				}
				findings = append(findings, model.Finding{
					RuleID:      "TLS-DEPRECATED-PROTOCOL-" + strings.ReplaceAll(strings.ReplaceAll(v, " ", ""), ".", ""),
					Policy:      "tls-hygiene",
					Severity:    sev,
					Title:       fmt.Sprintf("Deprecated protocol %s enabled", v),
					Description: fmt.Sprintf("Endpoint accepts legacy %s handshakes.", v),
					Clause:      "RFC 8996",
					Remediation: "Disable SSLv2/SSLv3/TLS 1.0/TLS 1.1 and enforce TLS 1.2+ / TLS 1.3.",
					Target:      targetLabel,
					Evidence:    v,
				})
			}
		}
		if len(t.WeakSuites) > 0 {
			findings = append(findings, model.Finding{
				RuleID:      "TLS-WEAK-CIPHER-SUITES",
				Policy:      "tls-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "Weak or non-forward-secret TLS cipher suites accepted",
				Description: "Endpoint negotiated one or more weak suites (NULL/EXPORT/ANON/RC4/3DES/CBC/static RSA).",
				Remediation: "Restrict cipher configuration to AEAD ECDHE/TLS 1.3 suites.",
				Target:      targetLabel,
				Evidence:    strings.Join(t.WeakSuites, ", "),
			})
		}
		if t.FFDHEMinBits > 0 && t.FFDHEMinBits < 2048 {
			findings = append(findings, model.Finding{
				RuleID:      "TLS-LOGJAM-WEAK-DH",
				Policy:      "tls-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "Weak <2048-bit FFDHE parameter (Logjam / CVE-2015-4000)",
				Description: fmt.Sprintf("Server sent a %d-bit DH prime.", t.FFDHEMinBits),
				Remediation: "Use >= 2048-bit DH parameters or prefer ECDHE/ML-KEM.",
				Target:      targetLabel,
				Evidence:    fmt.Sprintf("dh_bits=%d", t.FFDHEMinBits),
			})
		}
		if t.DefaultVhostLeak {
			findings = append(findings, model.Finding{
				RuleID:      "TLS-NO-SNI-VHOST-LEAK",
				Policy:      "tls-hygiene",
				Severity:    model.SeverityLow,
				Title:       "Default virtual host serves a different certificate when SNI is omitted",
				Description: "Probing without server_name returned a different leaf certificate than with SNI.",
				Remediation: "Configure strict SNI matching or a neutral fallback certificate.",
				Target:      targetLabel,
				Evidence:    fmt.Sprintf("sni=%s no_sni=%s", t.SNILeafSHA256, t.NoSNILeafSHA256),
			})
		}
		if t.HRRPQCDowngrade {
			findings = append(findings, model.Finding{
				RuleID:      "TLS13_HRR_PQC_TUPLE_DOWNGRADE",
				Policy:      "pqc-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "Server silently bypassed HelloRetryRequest to classical x25519 (CVE-2026-2673)",
				Description: "Server negotiated X25519MLKEM768 when offered directly in key_share, but silently fell back to classical x25519 instead of sending HelloRetryRequest when 0x11EC was deferred.",
				Clause:      "OpenSSL CVE-2026-2673 / RFC 8446 §4.1.2",
				Remediation: "Patch OpenSSL (3.5.6+ / 3.6.2+) or remove flattened DEFAULT group tuple ordering.",
				Target:      targetLabel,
			})
		}
		if t.MLDSAExt50MiddleboxDrop {
			findings = append(findings, model.Finding{
				RuleID:      "MIDDLEBOX_MLDSA_SIGALGS_CERT_DROP",
				Policy:      "pqc-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "Middlebox resets TLS 1.3 ClientHello carrying ML-DSA codes in signature_algorithms_cert (0x0032)",
				Description: "Baseline classical ClientHello succeeded while compact ClientHello carrying mldsa44/65/87 (0x0904..0x0906) in ext 0x0032 suffered RST/timeout.",
				Clause:      "go#82536 / RFC 8446 §4.2.3",
				Remediation: "Update inline DPI/firewall TLS parser rules or omit ML-DSA from signature_algorithms_cert.",
				Target:      targetLabel,
			})
		}
		if t.MissingDowngradeSentinel {
			findings = append(findings, model.Finding{
				RuleID:      "TLS13_MISSING_DOWNGRADE_SENTINEL",
				Policy:      "tls-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "TLS 1.3 server omitted RFC 8446 DOWNGRD sentinel in ServerHello.random[24:32]",
				Description: "Endpoint negotiates TLS 1.3 yet omitted DOWNGRD\\x01/\\x00 protection when negotiating TLS 1.2 or <=1.1.",
				Clause:      "IETF RFC 8446 §4.1.3",
				Remediation: "Upgrade TLS implementation to emit mandatory RFC 8446 anti-downgrade sentinels.",
				Target:      targetLabel,
			})
		}
		if t.ActiveTLS13Downgrade {
			findings = append(findings, model.Finding{
				RuleID:      "ACTIVE_TLS13_TO_TLS12_MIDDLEBOX_DOWNGRADE",
				Policy:      "tls-hygiene",
				Severity:    model.SeverityCritical,
				Title:       "Active middlebox downgrade stripping TLS 1.3 to TLS 1.2 detected via DOWNGRD\\x01",
				Description: "TLS 1.3 probes failed while TLS 1.2 returned the upstream RFC 8446 DOWNGRD\\x01 sentinel proving TLS 1.3 capability was stripped in transit.",
				Clause:      "IETF RFC 8446 §4.1.3",
				Remediation: "Inspect transparent proxies/firewalls blocking TLS 1.3 ClientHello extensions.",
				Target:      targetLabel,
			})
		}
		if t.DelegatedCredentialClassic {
			findings = append(findings, model.Finding{
				RuleID:      "DC_CLASSICAL_DOWNGRADE_UNDER_PQC_CERT",
				Policy:      "pqc-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "PQC/Composite X.509 leaf delegates TLS handshake signing to classical RFC 9345 credential",
				Description: fmt.Sprintf("Leaf certificate uses PQC/composite key while RFC 9345 delegated_credential uses classical algorithm %s.", t.DelegatedCredentialAlg),
				Clause:      "IETF RFC 9345 / PQC Transition",
				Remediation: "Issue ML-DSA Delegated Credentials matching the PQC security level of the parent certificate.",
				Target:      targetLabel,
			})
		}
		if t.IncompleteCertChainWire && (len(t.Certificates) == 0 || t.Certificates[0].PKIScope != "PKIScopeSPIFFESVID") {
			findings = append(findings, model.Finding{
				RuleID:      "TLS_INCOMPLETE_CERT_CHAIN_WIRE",
				Policy:      "cabf-2026",
				Severity:    model.SeverityMedium,
				Title:       "TLS server sent an incomplete single-certificate chain on the wire",
				Description: "Server omitted intermediate CA certificates (len(wireChain)==1 and leaf is not self-signed).",
				Clause:      "RFC 8446 §4.4.2 / WebPKI Availability",
				Remediation: "Configure server fullchain bundle so intermediate CAs are served directly without AIA fetching.",
				Target:      targetLabel,
			})
		}
		for _, cert := range t.Certificates {
			if len(cert.RawDER) > 0 && pki.IsROCAWeakDER(cert.RawDER) {
				findings = append(findings, model.Finding{
					RuleID:      "PKI_ROCA_WEAK_RSA_KEY",
					Policy:      "pki-hygiene",
					Severity:    model.SeverityCritical,
					Title:       "Certificate uses ROCA-vulnerable Infineon RSA key (CVE-2017-15361)",
					Description: fmt.Sprintf("Certificate %q exhibits the Infineon RSALib primorial modulus structure allowing practical private-key factorization.", cert.Subject),
					Clause:      "CVE-2017-15361 / Nemec et al. (ROCA)",
					Remediation: "Revoke the certificate immediately and regenerate keys using a patched cryptographic library or migrate to ECDSA P-384 / ML-DSA.",
					Target:      targetLabel,
					Evidence:    fmt.Sprintf("cert_index=%d sha256=%s", cert.Index, cert.SHA256),
				})
			}
		}
	}

	if q := tx.QUIC; q != nil && q.ChaosProbeDropped {
		findings = append(findings, model.Finding{
			RuleID:      "QUIC_CHAOS_OSSIFICATION_DROP",
			Policy:      "pqc-hygiene",
			Severity:    model.SeverityMedium,
			Title:       "Endpoint/middlebox dropped out-of-order QUIC Initial CRYPTO ChaosProbe frames",
			Description: "Target accepted ordered QUIC Initial yet dropped ClientHello split across out-of-order CRYPTO frames with PING/PADDING.",
			Clause:      "IETF RFC 9000 / QUIC Ossification Defense",
			Remediation: "Check UDP firewall stateful inspection and QUIC server CRYPTO interval reassembly.",
			Target:      targetLabel,
		})
	}

	if s := tx.SSH; s != nil {
		if s.Terrapin == model.TerrapinVulnerable {
			findings = append(findings, model.Finding{
				RuleID:      "TERRAPIN-CVE-2023-48795",
				Policy:      "ssh-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "SSH server vulnerable to Terrapin prefix truncation (CVE-2023-48795)",
				Description: "Server lacks kex-strict-s-v00@openssh.com and offers ChaCha20-Poly1305 or CBC-EtM.",
				Clause:      "CVE-2023-48795",
				Remediation: "Upgrade OpenSSH / SSH daemon to support strict KEX (kex-strict-s-v00@openssh.com).",
				Target:      targetLabel,
				Evidence:    s.Banner,
			})
		}
		if s.VendorNonIntersection {
			findings = append(findings, model.Finding{
				RuleID:      "SSH-PQC-NON-INTERSECTION",
				Policy:      "ssh-hygiene",
				Severity:    model.SeverityMedium,
				Title:       "SSH PQC KEX non-intersection risk (mlkem1024nistp384-sha384 only)",
				Description: s.NonIntersectionDetail,
				Remediation: "Offer mlkem768x25519-sha256 alongside mlkem1024nistp384-sha384 for OpenSSH 10.x interoperability.",
				Target:      targetLabel,
			})
		}
		if len(s.DeprecatedAlgorithms) > 0 {
			findings = append(findings, model.Finding{
				RuleID:      "SSH-DEPRECATED-ALGORITHMS",
				Policy:      "ssh-hygiene",
				Severity:    model.SeverityMedium,
				Title:       "SSH server offers deprecated cryptographic algorithms",
				Description: "Deprecated SHA-1 / CBC / RC4 / ssh-rsa / ssh-dss algorithms present in SSH_MSG_KEXINIT.",
				Remediation: "Remove deprecated algorithms from sshd_config KexAlgorithms/HostKeyAlgorithms/Ciphers/MACs.",
				Target:      targetLabel,
				Evidence:    strings.Join(s.DeprecatedAlgorithms, ", "),
			})
		}
		if len(s.ExtInfoWeakUserAuth) > 0 {
			findings = append(findings, model.Finding{
				RuleID:      "SSH_EXT_INFO_WEAK_USER_AUTH",
				Policy:      "ssh-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "SSH server accepts weak SHA-1/DSA user-auth algorithms in pre-auth SSH_MSG_EXT_INFO server-sig-algs",
				Description: "Server advertised weak PubkeyAcceptedAlgorithms (" + strings.Join(s.ExtInfoWeakUserAuth, ", ") + ") via RFC 8308 EXT_INFO.",
				Clause:      "RFC 8308 / RFC 8332",
				Remediation: "Disable ssh-rsa and ssh-dss in sshd_config PubkeyAcceptedAlgorithms.",
				Target:      targetLabel,
				Evidence:    strings.Join(s.ExtInfoWeakUserAuth, ", "),
			})
		}
	}

	if ike := tx.IKEv2; ike != nil {
		if ike.IKEv1AggressiveMode {
			findings = append(findings, model.Finding{
				RuleID:      "IKEV1-AGGRESSIVE-MODE",
				Policy:      "ike-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "IKEv1 Aggressive Mode enabled",
				Description: "Responder answered an IKEv1 Aggressive Mode initiation, exposing PSK hashes to offline cracking.",
				Remediation: "Disable IKEv1 Aggressive Mode and enforce IKEv2.",
				Target:      targetLabel,
			})
		}
		if len(ike.WeakAlgorithms) > 0 {
			findings = append(findings, model.Finding{
				RuleID:      "IKEV2-WEAK-PROPOSALS",
				Policy:      "ike-hygiene",
				Severity:    model.SeverityHigh,
				Title:       "IKEv2 responder accepted weak DH/encryption/hash proposals",
				Description: "Legacy DH Groups 1/2/5/14, 3DES, MD5, or SHA-1 accepted.",
				Remediation: "Enforce DH Group 19/20/31 + RFC 9370 ML-KEM ADDKE + AES-GCM-256.",
				Target:      targetLabel,
				Evidence:    strings.Join(ike.WeakAlgorithms, ", "),
			})
		}
	}

	return findings
}

// EvaluateNetworkPolicy emits RPKI ROV / maxLength sub-prefix hijack risks and SC-085v2 DNSSEC checks.
func EvaluateNetworkPolicy(targetLabel string, netCtx model.NetworkContext, dnsRes *model.DNSCryptoResult) []model.Finding {
	var findings []model.Finding
	switch netCtx.RPKIState {
	case "Invalid":
		findings = append(findings, model.Finding{
			RuleID:      "RPKI_ROV_INVALID",
			Policy:      "rpki-routing",
			Severity:    model.SeverityHigh,
			Title:       "Target IP route is RPKI Route Origin Validation (ROV) INVALID",
			Description: fmt.Sprintf("Origin AS%d does not match covering ROA VRP.", netCtx.ASN),
			Clause:      "IETF RFC 6811 / ACME DCV Security",
			Remediation: "Publish/correct RPKI ROA in your RIR portal matching announcing ASN and prefix.",
			Target:      targetLabel,
		})
	case "Valid":
		if netCtx.RPKIMaxLengthLoose {
			findings = append(findings, model.Finding{
				RuleID:      "RPKI_LOOSE_MAXLENGTH_HIJACK_SURFACE",
				Policy:      "rpki-routing",
				Severity:    model.SeverityMedium,
				Title:       "Covering RPKI ROA has loose maxLength exposing sub-prefix ACME DCV hijack surface",
				Description: "Covering ROA maxLength permits more-specific announcements than the announced BGP prefix (RFC 9582 forged-origin sub-prefix hijack vector).",
				Clause:      "IETF RFC 9582 / draft-ietf-sidrops-rpkimaxlen",
				Remediation: "Tighten ROA maxLength to match exact announced BGP prefix length.",
				Target:      targetLabel,
			})
		}
	case "NotFound":
		findings = append(findings, model.Finding{
			RuleID:      "RPKI_NOT_FOUND_MPIC_RELIANT",
			Policy:      "rpki-routing",
			Severity:    model.SeverityInfo,
			Title:       "Target IP prefix has no RPKI ROA (NotFound); ACME DCV security relies on SC-067v3 MPIC",
			Description: "Without RPKI ROV coverage, CAs rely on multi-perspective issuance corroboration (CA/B SC-067v3 mandatory Dec 15, 2026) to detect BGP hijacks.",
			Clause:      "CA/B Forum SC-067v3 (2026-12-15)",
			SunsetDate:  "2026-12-15",
			Remediation: "Create an RPKI ROA with minimal maxLength for the prefix.",
			Target:      targetLabel,
		})
	}
	if dnsRes != nil && len(dnsRes.DNSSECWeakAlgorithms) > 0 {
		findings = append(findings, model.Finding{
			RuleID:      "CABF_SC085V2_DNSSEC_RENEWAL_BLOCKER",
			Policy:      "cabf-2026",
			Severity:    model.SeverityHigh,
			Title:       "Weak or broken DNSSEC algorithm risks mandatory CA issuance block (CA/B SC-085v2)",
			Description: "CA/B Forum Ballot SC-085v2 (effective 2026-03-15) mandates CAs refuse certificate issuance/renewal when DNSSEC validation fails.",
			Clause:      "CA/B Forum Ballot SC-085v2",
			SunsetDate:  "2026-03-15",
			Remediation: "Migrate DNSSEC signing keys to ECDSA P-256 (alg 13) / Ed25519 (alg 15) with valid DS/RRSIG.",
			Target:      targetLabel,
			Evidence:    strings.Join(dnsRes.DNSSECWeakAlgorithms, ", "),
		})
	}
	if netCtx.DomainNewlyReg {
		sev := model.SeverityMedium
		detail := fmt.Sprintf("Registrable domain %s was registered %d days ago (< 30 days).", netCtx.RegistrableDomain, netCtx.DomainAgeDays)
		if dnsRes != nil && len(dnsRes.CAA) == 0 && len(dnsRes.DNSSECAlgorithms) == 0 {
			sev = model.SeverityHigh
			detail += " Domain also lacks DNSSEC signing algorithms and CAA issuance constraints."
		}
		ev := fmt.Sprintf("domain=%s age_days=%d", netCtx.RegistrableDomain, netCtx.DomainAgeDays)
		if netCtx.DomainRegisteredAt != nil {
			ev += " registered_at=" + netCtx.DomainRegisteredAt.UTC().Format(time.RFC3339)
		}
		findings = append(findings, model.Finding{
			RuleID:      "DOMAIN_NEWLY_REGISTERED_30D",
			Policy:      "domain-intel",
			Severity:    sev,
			Title:       "Newly registered domain (< 30 days) serving TLS/cryptographic endpoint",
			Description: detail,
			Clause:      "RDAP Domain Age / WebPKI Shadow-IT & Lookalike Risk",
			Remediation: "Verify domain ownership, authorize issuance via DNS CAA + DNSSEC, and confirm this endpoint is an approved cryptographic asset.",
			Target:      targetLabel,
			Evidence:    ev,
		})
	}
	return findings
}
