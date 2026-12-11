package engine

import (
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
	"github.com/gofastercloud/qaudit/pkg/probers/httpdowngrade"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
)

const cryptoPosturePolicy = "crypto-posture"

// EvaluateCryptoFindings inspects a completed ProtocolTranscript and emits pure,
// deterministic, zero-I/O cryptographic posture findings (protocol, cipher,
// certificate, and PQC-readiness weaknesses) without regulatory/compliance grading.
func EvaluateCryptoFindings(target model.Target, tx *model.ProtocolTranscript, now time.Time) []model.Finding {
	if tx == nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	targetLabel := formatTargetLabel(target)
	var findings []model.Finding
	seen := make(map[string]bool)

	addFinding := func(f model.Finding) {
		if seen[f.RuleID] {
			return
		}
		seen[f.RuleID] = true
		f.Policy = cryptoPosturePolicy
		f.Target = targetLabel
		findings = append(findings, f)
	}

	if tx.TLS != nil {
		evalTLSFindings(tx.TLS, now, addFinding)
	}
	if tx.QUIC != nil {
		evalQUICFindings(tx.QUIC, addFinding)
	}
	if tx.DTLS != nil {
		evalDTLSFindings(tx.DTLS, addFinding)
	}
	if tx.SSH != nil {
		evalSSHFindings(tx.SSH, addFinding)
	}
	if tx.IKEv2 != nil {
		evalIKEv2Findings(tx.IKEv2, addFinding)
	}

	return findings
}

func formatTargetLabel(target model.Target) string {
	host := target.FQDN
	if host == "" {
		host = target.IP
	}
	if target.Port > 0 {
		return fmt.Sprintf("%s:%d", host, target.Port)
	}
	return host
}

func evalTLSFindings(tlsTx *model.TLSTranscript, now time.Time, add func(model.Finding)) {
	if tlsTx.ProbeStatus == model.ProbeStatusEgressBlocked {
		return
	}
	// 1. Deprecated protocol versions (SSL 2.0/3.0 -> CRITICAL; TLS 1.0/1.1 -> HIGH).
	var critVers, highVers []string
	checkVer := func(v string) {
		switch strings.TrimSpace(v) {
		case "SSL 2.0", "SSL 3.0":
			critVers = appendUnique(critVers, v)
		case "TLS 1.0", "TLS 1.1":
			highVers = appendUnique(highVers, v)
		}
	}
	if tlsTx.NegotiatedVersion != "" {
		checkVer(tlsTx.NegotiatedVersion)
	}
	for _, v := range tlsTx.SupportedVersions {
		checkVer(v)
	}
	if len(critVers) > 0 {
		add(model.Finding{
			RuleID:      "TLS-DEPRECATED-PROTOCOL",
			Severity:    model.SeverityCritical,
			Title:       "Obsolete SSL protocol version supported",
			Description: "Endpoint supports obsolete SSL 2.0 or SSL 3.0 protocol versions with broken confidentiality and integrity guarantees.",
			Remediation: "Disable SSL 2.0 and SSL 3.0 and enforce TLS 1.2 or TLS 1.3.",
			Evidence:    strings.Join(critVers, ", "),
		})
	} else if len(highVers) > 0 {
		add(model.Finding{
			RuleID:      "TLS-DEPRECATED-PROTOCOL",
			Severity:    model.SeverityHigh,
			Title:       "Deprecated TLS 1.0/1.1 protocol version supported",
			Description: "Endpoint negotiates or supports deprecated TLS 1.0 or TLS 1.1 protocol versions.",
			Remediation: "Disable TLS 1.0 and TLS 1.1 and enforce TLS 1.2 (AEAD) or TLS 1.3.",
			Evidence:    strings.Join(highVers, ", "),
		})
	}

	// 2. Weak cipher suites (NegotiatedCipher + WeakSuites).
	var weakCrit, weakHigh []string
	checkCipher := func(c string) {
		if c == "" {
			return
		}
		sev, ok := classifyWeakCipher(c)
		if !ok {
			return
		}
		if sev == model.SeverityCritical {
			weakCrit = appendUnique(weakCrit, c)
		} else {
			weakHigh = appendUnique(weakHigh, c)
		}
	}
	checkCipher(tlsTx.NegotiatedCipher)
	for _, c := range tlsTx.WeakSuites {
		checkCipher(c)
	}
	if len(weakCrit) > 0 {
		add(model.Finding{
			RuleID:      "TLS-WEAK-CIPHER",
			Severity:    model.SeverityCritical,
			Title:       "Broken TLS cipher suite offered or negotiated",
			Description: "Endpoint supports broken TLS cipher suites (NULL, EXPORT, RC4, or anonymous key exchange).",
			Remediation: "Remove broken cipher suites and restrict configuration to AEAD suites with ephemeral key exchange.",
			Evidence:    strings.Join(append(weakCrit, weakHigh...), ", "),
		})
	} else if len(weakHigh) > 0 {
		add(model.Finding{
			RuleID:      "TLS-WEAK-CIPHER",
			Severity:    model.SeverityHigh,
			Title:       "Weak TLS cipher suite offered or negotiated",
			Description: "Endpoint supports weak TLS cipher suites (3DES, CBC-mode, or static RSA key exchange without forward secrecy).",
			Remediation: "Disable static RSA, CBC, and 3DES suites; prefer TLS 1.3 or ECDHE AEAD suites.",
			Evidence:    strings.Join(weakHigh, ", "),
		})
	}

	// 3. TLS compression (CRIME).
	if tlsTx.CompressionEnabled {
		add(model.Finding{
			RuleID:      "TLS-COMPRESSION-ENABLED",
			Severity:    model.SeverityHigh,
			Title:       "TLS record compression enabled",
			Description: "Endpoint enables TLS compression, exposing plaintext secrets to CRIME chosen-plaintext attacks.",
			Remediation: "Disable TLS-level compression on the server.",
			Evidence:    "compression_enabled=true",
		})
	}

	// 4. Active TLS 1.3 downgrade.
	if tlsTx.ActiveTLS13Downgrade {
		add(model.Finding{
			RuleID:      "TLS-ACTIVE-DOWNGRADE",
			Severity:    model.SeverityHigh,
			Title:       "Active TLS 1.3 downgrade detected",
			Description: "Server negotiated a lower TLS version despite TLS 1.3 capability or downgrade sentinel signals.",
			Remediation: "Inspect TLS termination middleboxes and enforce TLS 1.3 without silent downgrade.",
			Evidence:    "active_tls13_downgrade=true",
		})
	}

	// 5. Middlebox PQC ClientHello drop.
	if tlsTx.MiddleboxPQCClientDrop {
		add(model.Finding{
			RuleID:      "MIDDLEBOX_PQC_CLIENTHELLO_DROP",
			Severity:    model.SeverityMedium,
			Title:       "Middlebox drops oversized post-quantum ClientHello",
			Description: "Network path or middlebox dropped or reset an oversized PQC ClientHello while permitting smaller classical ClientHellos.",
			Remediation: "Update or reconfigure inline TLS inspection/firewall appliances to permit multi-KB TLS 1.3 ClientHellos.",
			Evidence:    "middlebox_pqc_clienthello_drop=true",
		})
	}

	// 6. Obsolete Draft Kyber only.
	if tlsTx.ObsoleteDraftKyberOnly {
		add(model.Finding{
			RuleID:      "OBSOLETE_DRAFT_KYBER_ONLY",
			Severity:    model.SeverityMedium,
			Title:       "Only obsolete Draft Kyber key exchange supported",
			Description: "Endpoint negotiates legacy X25519Kyber768Draft00 (0x6399) but not standardised X25519MLKEM768 (0x11EC).",
			Remediation: "Upgrade TLS stack to support standardised X25519MLKEM768 (0x11EC).",
			Evidence:    "obsolete_draft_kyber_only=true",
		})
	}

	// 7. HRR PQC downgrade.
	if tlsTx.HRRPQCDowngrade {
		add(model.Finding{
			RuleID:      "TLS-HRR-PQC-DOWNGRADE",
			Severity:    model.SeverityHigh,
			Title:       "HelloRetryRequest PQC group downgrade",
			Description: "Server supports X25519MLKEM768 directly but silently downgraded to classical key exchange instead of issuing HelloRetryRequest.",
			Remediation: "Upgrade OpenSSL/TLS stack to a patched release that preserves PQC group preference across HelloRetryRequest.",
			Evidence:    "hrr_pqc_downgrade=true",
		})
	}

	// 8. Leaf certificate checks.
	if len(tlsTx.Certificates) > 0 {
		cert := tlsTx.Certificates[0]
		if !cert.IndefiniteValidity && !cert.NotAfter.IsZero() {
			if cert.NotAfter.Before(now) {
				add(model.Finding{
					RuleID:      "CERT-EXPIRED",
					Severity:    model.SeverityCritical,
					Title:       "Leaf TLS certificate has expired",
					Description: "The presented leaf X.509 certificate is past its NotAfter timestamp.",
					Remediation: "Renew and deploy a valid leaf certificate immediately.",
					Evidence:    fmt.Sprintf("not_after=%s", cert.NotAfter.UTC().Format(time.RFC3339)),
				})
			} else {
				rem := cert.NotAfter.Sub(now)
				if rem <= 7*24*time.Hour {
					add(model.Finding{
						RuleID:      "CERT-EXPIRING-SOON",
						Severity:    model.SeverityHigh,
						Title:       "Leaf TLS certificate expires within 7 days",
						Description: "The presented leaf X.509 certificate is within 7 days of expiry.",
						Remediation: "Renew and rotate the leaf certificate via automated ACME or PKI issuance.",
						Evidence:    fmt.Sprintf("not_after=%s (remaining=%s)", cert.NotAfter.UTC().Format(time.RFC3339), rem.Round(time.Hour)),
					})
				} else if rem <= 14*24*time.Hour {
					add(model.Finding{
						RuleID:      "CERT-EXPIRING-SOON",
						Severity:    model.SeverityMedium,
						Title:       "Leaf TLS certificate expires within 14 days",
						Description: "The presented leaf X.509 certificate is within 14 days of expiry.",
						Remediation: "Schedule certificate renewal and rotation.",
						Evidence:    fmt.Sprintf("not_after=%s (remaining=%s)", cert.NotAfter.UTC().Format(time.RFC3339), rem.Round(time.Hour)),
					})
				}
			}
		}

		if strings.EqualFold(cert.KeyAlgorithm, "RSA") && cert.KeyBits > 0 && cert.KeyBits < 2048 {
			add(model.Finding{
				RuleID:      "CERT-WEAK-KEY",
				Severity:    model.SeverityHigh,
				Title:       "Leaf certificate uses weak RSA key size",
				Description: "The leaf X.509 certificate uses an RSA key smaller than 2048 bits.",
				Remediation: "Re-issue the certificate with RSA >= 2048 bits or ECDSA P-256/P-384.",
				Evidence:    fmt.Sprintf("key_algorithm=%s key_bits=%d", cert.KeyAlgorithm, cert.KeyBits),
			})
		}

		sigUpper := strings.ToUpper(cert.SignatureAlgorithm)
		if strings.Contains(sigUpper, "SHA1") || strings.Contains(sigUpper, "SHA-1") || strings.Contains(sigUpper, "MD5") {
			add(model.Finding{
				RuleID:      "CERT-WEAK-SIGNATURE",
				Severity:    model.SeverityHigh,
				Title:       "Leaf certificate signed with deprecated hash algorithm",
				Description: "The leaf X.509 certificate uses a SHA-1 or MD5 signature algorithm vulnerable to collision attacks.",
				Remediation: "Re-issue the certificate with SHA-256 or stronger signature hash.",
				Evidence:    fmt.Sprintf("signature_algorithm=%s", cert.SignatureAlgorithm),
			})
		}
	}

	// 9. PQC readiness (classical key exchange only).
	if tlsTx.NegotiatedVersion != "" &&
		len(tlsTx.PQCSupportedGroups) == 0 &&
		len(tlsTx.PureMLKEMGroups) == 0 &&
		!isPQCGroupName(tlsTx.NegotiatedGroup) {
		add(model.Finding{
			RuleID:      "PQC-CLASSICAL-KEY-EXCHANGE",
			Severity:    model.SeverityLow,
			Title:       "Classical-only TLS key exchange without post-quantum hybrid KEM",
			Description: "Endpoint negotiated classical key exchange without hybrid or pure post-quantum key agreement.",
			Remediation: "Enable X25519MLKEM768 (0x11EC) or SecP256r1MLKEM768 (0x11EB) on TLS 1.3.",
			Evidence:    fmt.Sprintf("version=%s group=%s", tlsTx.NegotiatedVersion, tlsTx.NegotiatedGroup),
		})
	}

	// 10. QUIC blackhole via Alt-Svc h3.
	if tlsTx.QUICBlackholeDetected {
		add(model.Finding{
			RuleID:      httpdowngrade.RuleQUICBlackhole,
			Severity:    model.SeverityMedium,
			Title:       "Alt-Svc h3 advertised but UDP QUIC is blackholed",
			Description: "HTTPS response advertises HTTP/3 via Alt-Svc, but UDP QUIC probing received no response.",
			Remediation: "Permit UDP/443 (or configured h3 port) through firewalls and load balancers, or remove Alt-Svc h3.",
			Evidence:    fmt.Sprintf("alt_svc_h3_port=%d", tlsTx.AltSvcH3Port),
		})
	}

	// 11. Logjam (< 2048-bit FFDHE) and 0-RTT early data.
	if tlsTx.FFDHEMinBits > 0 && tlsTx.FFDHEMinBits < 2048 {
		add(model.Finding{
			RuleID:      tlsraw.RuleLogjam,
			Severity:    model.SeverityMedium,
			Title:       "Weak <2048-bit FFDHE parameters (Logjam, CVE-2015-4000)",
			Description: "Server offered finite-field Diffie-Hellman parameters smaller than 2048 bits.",
			Remediation: "Use >= 2048-bit FFDHE groups or prefer ECDHE / X25519MLKEM768.",
			Evidence:    fmt.Sprintf("ffdhe_min_bits=%d", tlsTx.FFDHEMinBits),
		})
	}
	if tlsTx.EarlyDataAccepted {
		add(model.Finding{
			RuleID:      tlsraw.RuleEarlyData,
			Severity:    model.SeverityLow,
			Title:       "TLS 1.3 0-RTT early data accepted",
			Description: "Server accepted TLS 1.3 0-RTT early data, which lacks forward-replay protection.",
			Remediation: "Ensure 0-RTT is restricted to idempotent requests or disable early data.",
			Evidence:    "early_data_accepted=true",
		})
	}
}

func evalQUICFindings(qtx *model.QUICTranscript, add func(model.Finding)) {
	if (qtx.NegotiatedGroup != "" || qtx.NegotiatedCipher != "") &&
		len(qtx.PQCSupportedGroups) == 0 &&
		!isPQCGroupName(qtx.NegotiatedGroup) {
		add(model.Finding{
			RuleID:      "PQC-CLASSICAL-KEY-EXCHANGE",
			Severity:    model.SeverityLow,
			Title:       "Classical-only QUIC key exchange without post-quantum hybrid KEM",
			Description: "Endpoint negotiated classical QUIC key exchange without hybrid or pure post-quantum key agreement.",
			Remediation: "Enable X25519MLKEM768 (0x11EC) in QUIC TLS 1.3 key_share groups.",
			Evidence:    fmt.Sprintf("group=%s cipher=%s", qtx.NegotiatedGroup, qtx.NegotiatedCipher),
		})
	}
	if qtx.ChaosProbeDropped {
		add(model.Finding{
			RuleID:      "QUIC-CHAOS-PROBE-DROPPED",
			Severity:    model.SeverityLow,
			Title:       "QUIC Initial CRYPTO chaos probe dropped",
			Description: "Endpoint dropped or failed to answer a fragmented/out-of-order QUIC Initial CRYPTO probe.",
			Remediation: "Verify QUIC stack and UDP path MTU handling for multi-frame Initial packets.",
			Evidence:    "chaos_probe_dropped=true",
		})
	}
}

func evalDTLSFindings(dtx *model.DTLSTranscript, add func(model.Finding)) {
	if strings.EqualFold(strings.TrimSpace(dtx.NegotiatedVersion), "DTLS 1.0") {
		add(model.Finding{
			RuleID:      "DTLS-DEPRECATED-PROTOCOL",
			Severity:    model.SeverityHigh,
			Title:       "Deprecated DTLS 1.0 protocol negotiated",
			Description: "Endpoint negotiated deprecated DTLS 1.0, which lacks modern AEAD protections.",
			Remediation: "Disable DTLS 1.0 and require DTLS 1.2 (AEAD) or DTLS 1.3.",
			Evidence:    fmt.Sprintf("negotiated_version=%s", dtx.NegotiatedVersion),
		})
	}
	if sev, ok := classifyWeakCipher(dtx.NegotiatedCipher); ok {
		add(model.Finding{
			RuleID:      "DTLS-WEAK-CIPHER",
			Severity:    sev,
			Title:       "Weak DTLS cipher suite negotiated",
			Description: "Endpoint negotiated a weak DTLS cipher suite (CBC, RC4, 3DES, or static RSA).",
			Remediation: "Restrict DTLS cipher suites to ECDHE AEAD suites.",
			Evidence:    fmt.Sprintf("negotiated_cipher=%s", dtx.NegotiatedCipher),
		})
	}
	if dtx.NegotiatedVersion != "" {
		add(model.Finding{
			RuleID:      "PQC-CLASSICAL-KEY-EXCHANGE",
			Severity:    model.SeverityLow,
			Title:       "Classical-only DTLS key exchange without post-quantum hybrid KEM",
			Description: "Endpoint negotiated classical DTLS key exchange without post-quantum hybrid key agreement.",
			Remediation: "Plan migration to DTLS 1.3 with hybrid ML-KEM key exchange.",
			Evidence:    fmt.Sprintf("negotiated_version=%s", dtx.NegotiatedVersion),
		})
	}
}

func evalSSHFindings(stx *model.SSHTranscript, add func(model.Finding)) {
	if stx.SSH1Supported {
		add(model.Finding{
			RuleID:      "SSH-DEPRECATED-PROTOCOL-V1",
			Severity:    model.SeverityCritical,
			Title:       "Obsolete SSH-1 protocol supported",
			Description: "Endpoint advertises or accepts obsolete SSH-1 protocol connections.",
			Remediation: "Disable SSH-1 and enforce SSH-2 exclusively.",
			Evidence:    fmt.Sprintf("banner=%s", stx.Banner),
		})
	}
	if stx.Terrapin == model.TerrapinVulnerable {
		add(model.Finding{
			RuleID:      "TERRAPIN-CVE-2023-48795",
			Severity:    model.SeverityMedium,
			Title:       "SSH Terrapin prefix truncation vulnerability (CVE-2023-48795)",
			Description: "SSH_MSG_KEXINIT lacks strict-kex countermeasure while offering ChaCha20-Poly1305 or CBC-EtM.",
			Remediation: "Upgrade OpenSSH/SSH daemon to enable kex-strict-s-v00@openssh.com.",
			Evidence:    fmt.Sprintf("terrapin=%s banner=%s", stx.Terrapin, stx.Banner),
		})
	}
	if len(stx.DeprecatedAlgorithms) > 0 {
		add(model.Finding{
			RuleID:      "SSH-DEPRECATED-ALGORITHMS",
			Severity:    model.SeverityHigh,
			Title:       "Deprecated SSH cryptographic algorithms offered",
			Description: "SSH server offers deprecated key exchange, host key, cipher, or MAC algorithms (e.g. SHA-1, CBC, 3DES, ssh-rsa).",
			Remediation: "Remove deprecated algorithms from sshd_config KexAlgorithms, HostKeyAlgorithms, Ciphers, and MACs.",
			Evidence:    strings.Join(stx.DeprecatedAlgorithms, ", "),
		})
	}
	if stx.VendorNonIntersection {
		add(model.Finding{
			RuleID:      "SSH-PQC-NON-INTERSECTION",
			Severity:    model.SeverityLow,
			Title:       "SSH post-quantum KEX non-intersection",
			Description: "SSH server offers PQC key exchange that does not intersect with standard IETF/OpenSSH ML-KEM KEX identifiers.",
			Remediation: "Enable mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com alongside standard curves.",
			Evidence:    stx.NonIntersectionDetail,
		})
	}
	if len(stx.ObsoleteOpenSSHAlgorithms) > 0 && !hasStandardSSHMLKEM(stx.KexAlgorithms) {
		add(model.Finding{
			RuleID:      "SSH-OBSOLETE-OPENSSH-PQ",
			Severity:    model.SeverityMedium,
			Title:       "Obsolete OpenSSH post-quantum draft algorithm offered",
			Description: "SSH server offers obsolete pre-standard OpenSSH post-quantum draft algorithms without standardised ML-KEM KEX.",
			Remediation: "Migrate to standardised mlkem768x25519-sha256.",
			Evidence:    strings.Join(stx.ObsoleteOpenSSHAlgorithms, ", "),
		})
	}
	if len(stx.KexAlgorithms) > 0 && len(stx.PQCKex) == 0 {
		add(model.Finding{
			RuleID:      "PQC-CLASSICAL-KEY-EXCHANGE",
			Severity:    model.SeverityLow,
			Title:       "Classical-only SSH key exchange without post-quantum hybrid KEX",
			Description: "SSH server offers only classical key exchange algorithms without hybrid post-quantum KEX.",
			Remediation: "Enable mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com.",
			Evidence:    strings.Join(stx.KexAlgorithms, ", "),
		})
	}
}

func evalIKEv2Findings(itx *model.IKEv2Transcript, add func(model.Finding)) {
	if itx.IKEv1AggressiveMode {
		add(model.Finding{
			RuleID:      "IKE-AGGRESSIVE-MODE",
			Severity:    model.SeverityHigh,
			Title:       "IKEv1 Aggressive Mode responder enabled",
			Description: "Endpoint responds to IKEv1 Aggressive Mode requests, exposing PSK hashes to offline dictionary attacks.",
			Remediation: "Disable IKEv1 Aggressive Mode and migrate VPN peers to IKEv2.",
			Evidence:    "ikev1_aggressive_mode=true",
		})
	}
	if len(itx.WeakAlgorithms) > 0 {
		add(model.Finding{
			RuleID:      "IKEV2-WEAK-ALGORITHMS",
			Severity:    model.SeverityHigh,
			Title:       "Weak IKEv2 cryptographic algorithms accepted",
			Description: "IKEv2 responder accepted weak or deprecated encryption, integrity, or Diffie-Hellman group proposals.",
			Remediation: "Disable 3DES, SHA-1, and MODP-768/1024/1536; require AES-GCM/ChaCha20-Poly1305 with ECP-384/Curve25519.",
			Evidence:    strings.Join(itx.WeakAlgorithms, ", "),
		})
	}
	if (itx.ResponderSPI != "" || len(itx.ClassicalAcceptedGroups) > 0) && len(itx.ADDKEMLKEMSupported) == 0 {
		add(model.Finding{
			RuleID:      "PQC-CLASSICAL-KEY-EXCHANGE",
			Severity:    model.SeverityLow,
			Title:       "Classical-only IKEv2 key exchange without RFC 9370 ADDKE ML-KEM",
			Description: "IKEv2 responder completed classical IKE_SA_INIT without advertising RFC 9370 ML-KEM additional key exchange.",
			Remediation: "Enable RFC 9370 IKE_INTERMEDIATE with ADDKE ML-KEM-768/1024.",
			Evidence:    fmt.Sprintf("classical_groups=%s", strings.Join(itx.ClassicalAcceptedGroups, ",")),
		})
	}
}

func classifyWeakCipher(cipher string) (model.Severity, bool) {
	if cipher == "" {
		return "", false
	}
	upper := strings.ToUpper(cipher)
	switch {
	case strings.Contains(upper, "NULL"),
		strings.Contains(upper, "EXPORT"),
		strings.Contains(upper, "RC4"),
		strings.Contains(upper, "_ADH_"),
		strings.Contains(upper, "_AECDH_"),
		strings.Contains(upper, "_ANON_"),
		strings.HasPrefix(upper, "ADH-"),
		strings.HasPrefix(upper, "AECDH-"):
		return model.SeverityCritical, true
	case strings.Contains(upper, "3DES"),
		strings.Contains(upper, "DES_CBC"),
		strings.Contains(upper, "_DES_"),
		strings.Contains(upper, "_CBC_"),
		strings.Contains(upper, "TLS_RSA_WITH_"):
		return model.SeverityHigh, true
	default:
		return "", false
	}
}

func isPQCGroupName(group string) bool {
	if group == "" {
		return false
	}
	upper := strings.ToUpper(group)
	for _, tok := range []string{"MLKEM", "ML-KEM", "KYBER", "SNTRUP", "FRODO", "BIKE", "HQC"} {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

func hasStandardSSHMLKEM(kexAlgs []string) bool {
	for _, k := range kexAlgs {
		switch k {
		case "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384":
			return true
		}
	}
	return false
}

func appendUnique(dst []string, val string) []string {
	for _, existing := range dst {
		if existing == val {
			return dst
		}
	}
	return append(dst, val)
}

type tlsRuleMeta struct {
	Severity    model.Severity
	Title       string
	Description string
	Remediation string
}

var tlsExtendedRuleTable = map[string]tlsRuleMeta{
	tlsraw.RuleDeprecatedDraftPQC: {
		Severity:    model.SeverityMedium,
		Title:       "Deprecated draft post-quantum group supported",
		Description: "Server supports legacy X25519Kyber768Draft00 (0x6399) or SecP256r1Kyber768Draft00 (0x639A).",
		Remediation: "Migrate to standardised X25519MLKEM768 (0x11EC) and remove draft Kyber groups.",
	},
	tlsraw.RulePQCMTU: {
		Severity:    model.SeverityMedium,
		Title:       "Middlebox drops oversized post-quantum ClientHello",
		Description: "Network path or middlebox dropped an oversized PQC ClientHello while permitting classical ClientHellos.",
		Remediation: "Update inline TLS inspection or firewall appliances to permit multi-KB TLS 1.3 ClientHellos.",
	},
	tlsraw.RuleHeartbleed: {
		Severity:    model.SeverityCritical,
		Title:       "TLS Heartbleed vulnerability (CVE-2014-0160)",
		Description: "Server returned an oversized TLS Heartbeat (0x18) payload.",
		Remediation: "Upgrade OpenSSL immediately and rotate private keys and certificates.",
	},
	tlsraw.RuleCCSInjection: {
		Severity:    model.SeverityHigh,
		Title:       "TLS CCS Injection vulnerability (CVE-2014-0224)",
		Description: "Server accepted an early ChangeCipherSpec before ClientKeyExchange.",
		Remediation: "Upgrade OpenSSL/TLS stack to reject premature ChangeCipherSpec records.",
	},
	tlsraw.RuleROBOT: {
		Severity:    model.SeverityHigh,
		Title:       "ROBOT PKCS#1 v1.5 padding oracle (CVE-2017-13099)",
		Description: "Static RSA endpoint exhibited distinguishable PKCS#1 v1.5 oracle responses.",
		Remediation: "Disable static TLS_RSA_* cipher suites and enforce ephemeral ECDHE/ML-KEM.",
	},
	tlsraw.RuleTicketbleed: {
		Severity:    model.SeverityMedium,
		Title:       "Ticketbleed session ID memory disclosure (CVE-2016-9244)",
		Description: "Server echoed a 32-byte SessionID with uninitialised trailing bytes.",
		Remediation: "Patch the TLS terminator firmware or disable vulnerable session ticket handling.",
	},
	tlsraw.RuleDROWN: {
		Severity:    model.SeverityCritical,
		Title:       "SSLv2 DROWN vulnerability (CVE-2016-0800)",
		Description: "Server completed an obsolete SSLv2 SERVER-HELLO.",
		Remediation: "Disable SSLv2 across all endpoints sharing the RSA key.",
	},
	tlsraw.RulePOODLE: {
		Severity:    model.SeverityHigh,
		Title:       "SSLv3 POODLE vulnerability (CVE-2014-3566)",
		Description: "Server completed an SSLv3 handshake.",
		Remediation: "Disable SSLv3 completely.",
	},
	tlsraw.RuleCRIME: {
		Severity:    model.SeverityMedium,
		Title:       "TLS CRIME compression vulnerability (CVE-2012-4929)",
		Description: "Server negotiated non-zero TLS compression.",
		Remediation: "Disable TLS-level compression.",
	},
	tlsraw.RuleLUCKY13: {
		Severity:    model.SeverityMedium,
		Title:       "TLS LUCKY13 CBC padding oracle exposure (CVE-2013-0169)",
		Description: "Server supports CBC cipher suites with MAC-then-Encrypt without Encrypt-then-MAC.",
		Remediation: "Disable CBC cipher suites and enforce AEAD suites.",
	},
	tlsraw.RuleLogjam: {
		Severity:    model.SeverityMedium,
		Title:       "Weak <2048-bit FFDHE parameters (Logjam, CVE-2015-4000)",
		Description: "Server offered finite-field Diffie-Hellman parameters smaller than 2048 bits.",
		Remediation: "Use >= 2048-bit FFDHE groups or prefer ECDHE / X25519MLKEM768.",
	},
	tlsraw.RuleDHEat: {
		Severity:    model.SeverityMedium,
		Title:       "D(HE)at oversized FFDHE DoS exposure (CVE-2002-20001)",
		Description: "Server offered >= 4096-bit FFDHE parameters exposing CPU DoS.",
		Remediation: "Limit FFDHE group sizes or prefer ECDHE / X25519MLKEM768.",
	},
	tlsraw.RuleSweet32: {
		Severity:    model.SeverityMedium,
		Title:       "Sweet32 64-bit block cipher exposure (CVE-2016-2183)",
		Description: "Server supports 64-bit block 3DES cipher suites.",
		Remediation: "Remove 3DES cipher suites.",
	},
	tlsraw.RuleMissingEMS: {
		Severity:    model.SeverityMedium,
		Title:       "TLS <= 1.2 Extended Master Secret (RFC 7627) missing",
		Description: "Server negotiated TLS <= 1.2 without Extended Master Secret (RFC 7627).",
		Remediation: "Enable RFC 7627 Extended Master Secret or upgrade to TLS 1.3.",
	},
	tlsraw.RuleMissingFallbackSCSV: {
		Severity:    model.SeverityMedium,
		Title:       "TLS_FALLBACK_SCSV (RFC 7507) not enforced",
		Description: "TLS 1.3-capable server did not reject a downgraded TLS 1.2 ClientHello carrying TLS_FALLBACK_SCSV with inappropriate_fallback.",
		Remediation: "Enable RFC 7507 TLS_FALLBACK_SCSV enforcement.",
	},
	tlsraw.RuleEarlyData: {
		Severity:    model.SeverityLow,
		Title:       "TLS 1.3 0-RTT early data accepted",
		Description: "Server accepted TLS 1.3 0-RTT early data, which lacks forward-replay protection.",
		Remediation: "Ensure 0-RTT is restricted to idempotent requests or disable early data.",
	},
}

// EvaluateTLSExtendedFindings converts Wave 2A tlsraw ExtendedResult rule IDs into
// deterministic model.Finding entries, skipping rules already present in existing.
func EvaluateTLSExtendedFindings(target model.Target, ext *tlsraw.ExtendedResult, existing []model.Finding) []model.Finding {
	if ext == nil || len(ext.Vulns.RuleIDs) == 0 {
		return nil
	}
	if ext.Transcript != nil && ext.Transcript.ProbeStatus == model.ProbeStatusEgressBlocked {
		return nil
	}
	seen := make(map[string]bool, len(existing))
	for _, f := range existing {
		seen[f.RuleID] = true
	}
	targetLabel := formatTargetLabel(target)
	var out []model.Finding
	for _, ruleID := range ext.Vulns.RuleIDs {
		if seen[ruleID] {
			continue
		}
		meta, ok := tlsExtendedRuleTable[ruleID]
		if !ok {
			continue
		}
		seen[ruleID] = true
		out = append(out, model.Finding{
			RuleID:      ruleID,
			Policy:      cryptoPosturePolicy,
			Severity:    meta.Severity,
			Title:       meta.Title,
			Description: meta.Description,
			Remediation: meta.Remediation,
			Target:      targetLabel,
			Evidence:    fmt.Sprintf("rule=%s", ruleID),
		})
	}
	return out
}

// enrichAndEvaluatePKI enriches certificates with RFC 10073 composite decomposition,
// OCSP Must-Staple, embedded SCTs, AIA metadata, and CA/B SC-081v3 findings.
func enrichAndEvaluatePKI(target model.Target, tlsTx *model.TLSTranscript) []model.Finding {
	if tlsTx == nil || len(tlsTx.Certificates) == 0 {
		return nil
	}
	targetLabel := formatTargetLabel(target)
	var findings []model.Finding

	for i := range tlsTx.Certificates {
		cert := &tlsTx.Certificates[i]
		if len(cert.RawDER) == 0 {
			continue
		}
		if decomp, err := pki.DecomposeCompositeDER(cert.RawDER); err == nil && decomp != nil {
			cert.Composite = &model.CompositeAlgorithmInfo{
				CombinerName:       decomp.CombinerName,
				CombinerOID:        decomp.CombinerOID,
				PQCAlgorithm:       decomp.PQCAlgorithm,
				PQCParameterSet:    decomp.PQCParameterSet,
				ClassicalAlgorithm: decomp.ClassicalAlgorithm,
			}
		}
		x509Cert, err := x509.ParseCertificate(cert.RawDER)
		if err != nil {
			continue
		}
		ocspStapled := i == 0 && tlsTx.OCSPStapling
		if report, err := pki.InspectCertificateExtensions(x509Cert, ocspStapled, cert.SCTCount); err == nil && report != nil {
			if cert.SPKISHA256 == "" {
				cert.SPKISHA256 = report.SPKISHA256
			}
			cert.MustStaple = report.MustStaple.MustStaple
			cert.AIAOCSP = report.AIA.OCSPURLs
			cert.AIACA = report.AIA.CAIssuersURLs
			if report.EmbeddedSCTs.SCTCount > 0 && cert.SCTCount == 0 {
				cert.SCTCount = report.EmbeddedSCTs.SCTCount
				cert.SCTLogIDs = report.EmbeddedSCTs.DistinctLogIDsBase64
			}
			if i == 0 && !report.MustStaple.Compliant {
				findings = append(findings, model.Finding{
					RuleID:      pki.RuleMustStapleWithoutOCSP,
					Policy:      "pki-hygiene",
					Severity:    model.SeverityHigh,
					Title:       "OCSP Must-Staple certificate served without stapled OCSP response",
					Description: report.MustStaple.Reason,
					Remediation: "Enable OCSP stapling on the TLS terminator for Must-Staple certificates.",
					Target:      targetLabel,
					Evidence:    "tls_feature=must_staple ocsp_stapled=false",
				})
			}
		}
	}

	// CA/B Forum SC-081v3 evaluation on the leaf certificate.
	leaf := tlsTx.Certificates[0]
	if len(leaf.RawDER) > 0 {
		if x509Leaf, err := x509.ParseCertificate(leaf.RawDER); err == nil {
			scope := classifyCertScope(leaf)
			sc := pki.EvaluateCABSC081v3WithScope(x509Leaf, scope)
			if f, ok := sc.ToFinding(targetLabel); ok {
				findings = append(findings, f)
			}
		}
	}
	return findings
}

func classifyCertScope(cert model.CertInfo) pki.PKIScope {
	switch cert.PKIScope {
	case string(pki.ScopePrivatePKI), pki.PKIScopeSPIFFESVID:
		return pki.ScopePrivatePKI
	case string(pki.ScopeRPK):
		return pki.ScopeRPK
	case string(pki.ScopeWebPKI):
		return pki.ScopeWebPKI
	default:
		if cert.IsSelfSigned {
			return pki.ScopePrivatePKI
		}
		return pki.ScopeWebPKI
	}
}

// applySPKIReuseFindings detects SPKI key reuse across scanned endpoints and appends
// PKI-SPKI-REUSE findings to each participating ScanResult.
func applySPKIReuseFindings(results []model.ScanResult) []model.Finding {
	var entries []pki.SPKIEntry
	byEndpoint := make(map[string]int, len(results))
	for idx, r := range results {
		var leaf *model.CertInfo
		if r.Transcript.TLS != nil && len(r.Transcript.TLS.Certificates) > 0 {
			leaf = &r.Transcript.TLS.Certificates[0]
		} else if r.Transcript.QUIC != nil && len(r.Transcript.QUIC.Certificates) > 0 {
			leaf = &r.Transcript.QUIC.Certificates[0]
		} else if r.Transcript.DTLS != nil && len(r.Transcript.DTLS.Certificates) > 0 {
			leaf = &r.Transcript.DTLS.Certificates[0]
		}
		if leaf == nil || leaf.SPKISHA256 == "" {
			continue
		}
		ep := formatTargetLabel(r.Target)
		byEndpoint[ep] = idx
		entries = append(entries, pki.SPKIEntry{
			Endpoint:   ep,
			Hostname:   r.Target.FQDN,
			SPKISHA256: leaf.SPKISHA256,
			Subject:    leaf.Subject,
		})
	}
	groups := pki.DetectSPKIReuse(entries)
	if len(groups) == 0 {
		return nil
	}
	var added []model.Finding
	for _, g := range groups {
		evidence := fmt.Sprintf("spki_sha256=%s count=%d endpoints=%s", g.SPKISHA256, g.Count, strings.Join(g.Endpoints, ","))
		for _, ep := range g.Endpoints {
			idx, ok := byEndpoint[ep]
			if !ok {
				continue
			}
			f := model.Finding{
				RuleID:      pki.RuleSPKIReuse,
				Policy:      "pki-hygiene",
				Severity:    model.SeverityMedium,
				Title:       "Public key (SPKI) reused across multiple endpoints",
				Description: "Multiple endpoints present certificates sharing the same SubjectPublicKeyInfo SHA-256 fingerprint, increasing blast radius if compromised.",
				Remediation: "Issue distinct key pairs per endpoint/service.",
				Target:      ep,
				Evidence:    evidence,
			}
			results[idx].Findings = append(results[idx].Findings, f)
			results[idx].Summary = SummarizeFindings(results[idx].Findings, results[idx].CompletedAt.Sub(results[idx].StartedAt))
			added = append(added, f)
		}
	}
	return added
}
