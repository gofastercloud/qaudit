package engine

import (
	"slices"
	"strings"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// Rule IDs exported for Wave 3 engine and CBOM wiring.
const (
	RuleDeprecatedDraftPQC = "DEPRECATED_DRAFT_PQC"
	RulePQCMTU             = "QAUDIT-PQC-MTU-001"
)

// TLSVulnSignals carries active wire-level TLS vulnerability probe outcomes
// without coupling pkg/vuln to pkg/probers/tlsraw.
type TLSVulnSignals struct {
	HeartbleedVulnerable   bool
	CCSInjectionVulnerable bool
	ROBOTVulnerable        bool
	TicketbleedVulnerable  bool
	CRIMEVulnerable        bool
	LUCKY13Vulnerable      bool
	DHEatVulnerable        bool
	Sweet32Supported       bool
	RC4Supported           bool
	POODLESupported        bool
	DROWNSupported         bool
	LogjamBits             int
}

// EvaluateTLSVulnSignals converts confirmed active/passive TLS wire signals into
// Tier1WireConfirmed VulnFindings.
func EvaluateTLSVulnSignals(sig TLSVulnSignals) []model.VulnFinding {
	var out []model.VulnFinding
	add := func(cve string, cwes []string, cvss float32, detail string) {
		out = append(out, model.VulnFinding{
			CVEID:         cve,
			CWEs:          cwes,
			ComponentName: "tls-endpoint",
			SourceName:    "qaudit-wire-prober",
			Tier:          model.Tier1WireConfirmed,
			Confidence:    0.98,
			VEXState:      "exploitable",
			VEXDetail:     detail,
			CVSSv3:        cvss,
		})
	}
	if sig.HeartbleedVulnerable {
		add("CVE-2014-0160", []string{"CWE-125"}, 7.5, "Heartbleed: Server returned oversized Heartbeat (0x18) response payload.")
	}
	if sig.CCSInjectionVulnerable {
		add("CVE-2014-0224", []string{"CWE-310"}, 7.4, "CCS Injection: Server accepted early ChangeCipherSpec before ClientKeyExchange without unexpected_message alert 10.")
	}
	if sig.ROBOTVulnerable {
		add("CVE-2017-13099", []string{"CWE-203"}, 5.9, "ROBOT: Static RSA endpoint exhibited distinguishable PKCS#1 v1.5 padding oracle responses.")
	}
	if sig.TicketbleedVulnerable {
		add("CVE-2016-9244", []string{"CWE-200"}, 5.3, "Ticketbleed: Server echoed 32-byte SessionID with uninitialised trailing bytes for a short client SessionID.")
	}
	if sig.CRIMEVulnerable {
		add("CVE-2012-4929", []string{"CWE-310"}, 4.3, "CRIME: Server negotiated non-zero TLS compression.")
	}
	if sig.LUCKY13Vulnerable {
		add("CVE-2013-0169", []string{"CWE-310"}, 5.9, "LUCKY13: Server supports CBC cipher suites with MAC-then-Encrypt (without Encrypt-then-MAC).")
	}
	if sig.DHEatVulnerable {
		add("CVE-2002-20001", []string{"CWE-400"}, 7.5, "D(HE)at: Server offers oversized (>=4096-bit) FFDHE parameters exposing CPU DoS.")
	}
	if sig.Sweet32Supported {
		add("CVE-2016-2183", []string{"CWE-327"}, 5.3, "Sweet32: Server supports 64-bit block 3DES cipher suites.")
	}
	if sig.RC4Supported {
		add("CVE-2013-2566", []string{"CWE-327"}, 5.9, "RC4: Server supports biased RC4 stream cipher suites.")
	}
	if sig.POODLESupported {
		add("CVE-2014-3566", []string{"CWE-310"}, 3.4, "POODLE: Server completed SSLv3 handshake.")
	}
	if sig.DROWNSupported {
		add("CVE-2016-0800", []string{"CWE-310"}, 5.9, "DROWN: Server completed SSLv2 SERVER-HELLO.")
	}
	if sig.LogjamBits > 0 && sig.LogjamBits < 2048 {
		add("CVE-2015-4000", []string{"CWE-326"}, 3.7, "Logjam: Server sent <2048-bit FFDHE ServerKeyExchange prime.")
	}
	return out
}

// EvaluateWireConfirmedCVEs inspects non-destructive Milestones 2-3 wire transcripts
// to emit Tier1WireConfirmed vulnerabilities (confidence 0.95–1.00, VEX "exploitable").
func EvaluateWireConfirmedCVEs(tx *model.ProtocolTranscript) []model.VulnFinding {
	if tx == nil {
		return nil
	}
	var out []model.VulnFinding

	if s := tx.SSH; s != nil && s.Terrapin == model.TerrapinVulnerable {
		out = append(out, model.VulnFinding{
			CVEID:         "CVE-2023-48795",
			CWEs:          []string{"CWE-354"},
			ComponentName: s.Banner,
			SourceName:    "qaudit-wire-prober",
			Tier:          model.Tier1WireConfirmed,
			Confidence:    0.99,
			VEXState:      "exploitable",
			VEXDetail:     "SSH_MSG_KEXINIT lacks kex-strict-s-v00@openssh.com and offers ChaCha20-Poly1305 or CBC-EtM.",
			CVSSv3:        5.9,
		})
	}

	if t := tx.TLS; t != nil {
		if slices.Contains(t.SupportedVersions, "SSL 2.0") {
			out = append(out, model.VulnFinding{
				CVEID:         "CVE-2016-0800",
				CWEs:          []string{"CWE-310"},
				ComponentName: "tls-endpoint",
				SourceName:    "qaudit-wire-prober",
				Tier:          model.Tier1WireConfirmed,
				Confidence:    0.98,
				VEXState:      "exploitable",
				VEXDetail:     "DROWN: Server completed SSLv2 SERVER-HELLO.",
				CVSSv3:        5.9,
			})
		}
		if slices.Contains(t.SupportedVersions, "SSL 3.0") {
			out = append(out, model.VulnFinding{
				CVEID:         "CVE-2014-3566",
				CWEs:          []string{"CWE-310"},
				ComponentName: "tls-endpoint",
				SourceName:    "qaudit-wire-prober",
				Tier:          model.Tier1WireConfirmed,
				Confidence:    0.98,
				VEXState:      "exploitable",
				VEXDetail:     "POODLE: Server completed SSLv3 handshake.",
				CVSSv3:        3.4,
			})
		}
		if t.CompressionEnabled {
			out = append(out, model.VulnFinding{
				CVEID:         "CVE-2012-4929",
				CWEs:          []string{"CWE-310"},
				ComponentName: "tls-endpoint",
				SourceName:    "qaudit-wire-prober",
				Tier:          model.Tier1WireConfirmed,
				Confidence:    0.97,
				VEXState:      "exploitable",
				VEXDetail:     "CRIME: Server negotiated non-zero TLS compression.",
				CVSSv3:        4.3,
			})
		}
		for _, ws := range t.WeakSuites {
			if strings.Contains(ws, "3DES") {
				out = append(out, model.VulnFinding{
					CVEID:         "CVE-2016-2183",
					CWEs:          []string{"CWE-327"},
					ComponentName: "tls-endpoint",
					SourceName:    "qaudit-wire-prober",
					Tier:          model.Tier1WireConfirmed,
					Confidence:    0.97,
					VEXState:      "exploitable",
					VEXDetail:     "Sweet32: Server supports 64-bit block 3DES cipher suite.",
					CVSSv3:        5.3,
				})
				break
			}
		}
		for _, ws := range t.WeakSuites {
			if strings.Contains(ws, "RC4") {
				out = append(out, model.VulnFinding{
					CVEID:         "CVE-2013-2566",
					CWEs:          []string{"CWE-327"},
					ComponentName: "tls-endpoint",
					SourceName:    "qaudit-wire-prober",
					Tier:          model.Tier1WireConfirmed,
					Confidence:    0.97,
					VEXState:      "exploitable",
					VEXDetail:     "RC4: Server supports biased RC4 stream cipher suite.",
					CVSSv3:        5.9,
				})
				break
			}
		}
		if t.FFDHEMinBits > 0 && t.FFDHEMinBits < 2048 {
			out = append(out, model.VulnFinding{
				CVEID:         "CVE-2015-4000",
				CWEs:          []string{"CWE-326"},
				ComponentName: "tls-endpoint",
				SourceName:    "qaudit-wire-prober",
				Tier:          model.Tier1WireConfirmed,
				Confidence:    0.97,
				VEXState:      "exploitable",
				VEXDetail:     "Logjam: Server sent <2048-bit FFDHE ServerKeyExchange prime.",
				CVSSv3:        3.7,
			})
		}
		// Insecure renegotiation (RFC 5746 absent on TLS <= 1.2)
		if t.NegotiatedVersion != "" && t.NegotiatedVersion != "TLS 1.3" && !t.SecureRenegotiation {
			out = append(out, model.VulnFinding{
				CVEID:         "CVE-2009-3555",
				CWEs:          []string{"CWE-310"},
				ComponentName: "tls-endpoint",
				SourceName:    "qaudit-wire-prober",
				Tier:          model.Tier1WireConfirmed,
				Confidence:    0.95,
				VEXState:      "exploitable",
				VEXDetail:     "TLS <= 1.2 ServerHello omitted RFC 5746 renegotiation_info extension.",
				CVSSv3:        5.8,
			})
		}
		// OpenSSL 3.5.0..3.5.5 / 3.6.0..3.6.1 CVE-2026-2673 HRR PQC tuple-flattening downgrade
		if t.HRRPQCDowngrade {
			out = append(out, model.VulnFinding{
				CVEID:         "CVE-2026-2673",
				CWEs:          []string{"CWE-757"},
				ComponentName: "openssl-tls13-groups",
				SourceName:    "qaudit-wire-prober",
				Tier:          model.Tier1WireConfirmed,
				Confidence:    0.98,
				VEXState:      "exploitable",
				VEXDetail:     "Server negotiated X25519MLKEM768 (0x11EC) directly, but silently downgraded to classical x25519 (0x001D) instead of sending HelloRetryRequest when 0x11EC was absent from key_share.",
				CVSSv3:        7.5,
			})
		}
	}

	return out
}
