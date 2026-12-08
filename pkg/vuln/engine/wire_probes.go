package engine

import (
	"slices"

	"github.com/gofastercloud/qaudit/pkg/model"
)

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
