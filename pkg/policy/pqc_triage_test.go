package policy

import (
	"slices"
	"testing"

	"github.com/gofastercloud/qaudit/pkg/model"
)

func TestEvaluatePQCDowngradeAndAgility_NilTranscript(t *testing.T) {
	findings, summary := EvaluatePQCDowngradeAndAgility("example.com:443", nil, model.NetworkContext{})
	if findings != nil || summary != nil {
		t.Fatalf("expected nil findings and summary for nil transcript, got %v, %v", findings, summary)
	}
}

func TestEvaluatePQCDowngradeAndAgility_PureClassicalTLS12(t *testing.T) {
	tx := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			SupportedVersions: []string{"TLS 1.2", "TLS 1.1"},
			NegotiatedVersion: "TLS 1.2",
			NegotiatedGroup:   "X25519",
			WeakSuites:        []string{"TLS_RSA_WITH_AES_128_CBC_SHA"},
			Certificates: []model.CertInfo{
				{
					Index:        0,
					Subject:      "CN=legacy.example.com",
					ValidityDays: 365,
					KeyAlgorithm: "RSA",
					KeyBits:      2048,
				},
			},
		},
	}

	findings, summary := EvaluatePQCDowngradeAndAgility("legacy.example.com:443", tx, model.NetworkContext{})
	if summary == nil {
		t.Fatal("expected non-nil PQCReadinessSummary")
	}
	if summary.HNDLPriority != "P0-CRITICAL" && summary.HNDLPriority != "P1-HIGH" {
		t.Errorf("expected P0-CRITICAL or P1-HIGH for classical TLS 1.2/1.1 endpoint, got %q (score=%d)", summary.HNDLPriority, summary.HNDLScore)
	}
	if summary.HNDLScore < 75 {
		t.Errorf("expected HNDLScore >= 75, got %d", summary.HNDLScore)
	}
	if summary.CryptoAgilityTier != "LEGACY" {
		t.Errorf("expected CryptoAgilityTier=LEGACY, got %q (score=%d)", summary.CryptoAgilityTier, summary.CryptoAgilityScore)
	}
	if len(summary.HNDLRationale) == 0 {
		t.Error("expected non-empty HNDLRationale")
	}

	// Should emit CRYPTO_AGILITY_47D_NOT_READY, and NOT PQC_CLASSICAL_FALLBACK_SURFACE (no PQC advertised)
	var has47d, hasFallback bool
	for _, f := range findings {
		if f.RuleID == "CRYPTO_AGILITY_47D_NOT_READY" {
			has47d = true
			if f.Severity != model.SeverityMedium {
				t.Errorf("expected MEDIUM severity for 365d cert without CAA accounturi, got %s", f.Severity)
			}
		}
		if f.RuleID == "PQC_CLASSICAL_FALLBACK_SURFACE" {
			hasFallback = true
		}
	}
	if !has47d {
		t.Error("expected CRYPTO_AGILITY_47D_NOT_READY finding")
	}
	if hasFallback {
		t.Error("did not expect PQC_CLASSICAL_FALLBACK_SURFACE when no PQC is advertised")
	}
}

func TestEvaluatePQCDowngradeAndAgility_PQCHybridWithTLS12Fallback(t *testing.T) {
	tx := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			SupportedVersions:          []string{"TLS 1.3", "TLS 1.2"},
			NegotiatedVersion:          "TLS 1.3",
			NegotiatedGroup:            "X25519MLKEM768",
			PQCSupportedGroups:         []string{"X25519MLKEM768"},
			DraftKyberSupported:        true,
			HRRPQCDowngrade:            true,
			MiddleboxPQCClientDrop:     true,
			DelegatedCredentialClassic: true,
			Certificates: []model.CertInfo{
				{
					Index:        0,
					Subject:      "CN=hybrid.example.com",
					ValidityDays: 89,
					KeyAlgorithm: "ECDSA",
					Curve:        "P-256",
				},
			},
		},
	}

	findings, summary := EvaluatePQCDowngradeAndAgility("hybrid.example.com:443", tx, model.NetworkContext{})
	if summary == nil {
		t.Fatal("expected non-nil PQCReadinessSummary")
	}
	for _, expected := range []string{
		"tls12_classical_fallback",
		"draft_kyber_fallback",
		"hrr_pqc_downgrade",
		"middlebox_pqc_drop",
		"delegated_credential_classical",
	} {
		if !slices.Contains(summary.DowngradeSurface, expected) {
			t.Errorf("expected DowngradeSurface to contain %q, got %v", expected, summary.DowngradeSurface)
		}
	}

	var fallbackFinding *model.Finding
	var agilityFinding *model.Finding
	for i := range findings {
		switch findings[i].RuleID {
		case "PQC_CLASSICAL_FALLBACK_SURFACE":
			fallbackFinding = &findings[i]
		case "CRYPTO_AGILITY_47D_NOT_READY":
			agilityFinding = &findings[i]
		}
	}
	if fallbackFinding == nil {
		t.Fatal("expected PQC_CLASSICAL_FALLBACK_SURFACE finding")
	}
	if fallbackFinding.Severity != model.SeverityHigh {
		t.Errorf("expected HIGH severity due to HRR/middlebox PQC drop, got %s", fallbackFinding.Severity)
	}
	if agilityFinding == nil {
		t.Fatal("expected CRYPTO_AGILITY_47D_NOT_READY finding for 89d cert")
	}
	if agilityFinding.Severity != model.SeverityLow {
		t.Errorf("expected LOW severity for 89d cert (<=90d), got %s", agilityFinding.Severity)
	}
}

func TestEvaluatePQCDowngradeAndAgility_CleanMLKEMReady(t *testing.T) {
	tx := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			SupportedVersions:  []string{"TLS 1.3"},
			NegotiatedVersion:  "TLS 1.3",
			NegotiatedGroup:    "X25519MLKEM768",
			PQCSupportedGroups: []string{"X25519MLKEM768"},
			PureMLKEMGroups:    []string{"MLKEM1024"},
			Certificates: []model.CertInfo{
				{
					Index:        0,
					Subject:      "CN=ready.example.com",
					ValidityDays: 45,
					KeyAlgorithm: "ECDSA",
					Curve:        "P-256",
				},
			},
		},
		DNS: &model.DNSCryptoResult{
			FQDN:             "ready.example.com",
			CAAHasAccountURI: true,
			DNSSECAlgorithms: []string{"ECDSAP256SHA256"},
		},
	}

	findings, summary := EvaluatePQCDowngradeAndAgility("ready.example.com:443", tx, model.NetworkContext{})
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for clean ML-KEM + TLS 1.3 + 45d cert + CAA accounturi, got %+v", findings)
	}
	if summary == nil {
		t.Fatal("expected non-nil summary")
	}
	if summary.HNDLPriority != "P3-LOW" {
		t.Errorf("expected P3-LOW, got %q (score=%d)", summary.HNDLPriority, summary.HNDLScore)
	}
	if summary.HNDLScore != 0 {
		t.Errorf("expected HNDLScore=0, got %d", summary.HNDLScore)
	}
	if summary.CryptoAgilityTier != "READY" {
		t.Errorf("expected CryptoAgilityTier=READY, got %q (score=%d)", summary.CryptoAgilityTier, summary.CryptoAgilityScore)
	}
	if summary.CryptoAgilityScore < 75 {
		t.Errorf("expected CryptoAgilityScore >= 75, got %d", summary.CryptoAgilityScore)
	}
	if len(summary.DowngradeSurface) != 0 {
		t.Errorf("expected empty DowngradeSurface, got %v", summary.DowngradeSurface)
	}
}

func TestEvaluatePQCDowngradeAndAgility_SSHAndIKEv2(t *testing.T) {
	t.Run("ssh_pqc_ready", func(t *testing.T) {
		tx := &model.ProtocolTranscript{
			SSH: &model.SSHTranscript{
				PQCKex:             []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"},
				HostKeyAlgorithms:  []string{"ssh-ed25519"},
				StrictKexSupported: true,
				Terrapin:           model.TerrapinMitigated,
			},
		}
		_, summary := EvaluatePQCDowngradeAndAgility("ssh-pqc.example.com:22", tx, model.NetworkContext{})
		if summary.HNDLPriority != "P3-LOW" {
			t.Errorf("expected P3-LOW for PQC SSH, got %q (score=%d)", summary.HNDLPriority, summary.HNDLScore)
		}
		if summary.CryptoAgilityScore < 50 {
			t.Errorf("expected higher agility score for PQC SSH, got %d", summary.CryptoAgilityScore)
		}
	})

	t.Run("ssh_classical_terrapin", func(t *testing.T) {
		tx := &model.ProtocolTranscript{
			SSH: &model.SSHTranscript{
				KexAlgorithms:        []string{"curve25519-sha256", "diffie-hellman-group14-sha1"},
				DeprecatedAlgorithms: []string{"diffie-hellman-group14-sha1"},
				Terrapin:             model.TerrapinVulnerable,
			},
		}
		_, summary := EvaluatePQCDowngradeAndAgility("ssh-old.example.com:22", tx, model.NetworkContext{})
		if summary.HNDLPriority != "P0-CRITICAL" {
			t.Errorf("expected P0-CRITICAL for classical SSH with deprecated alg + Terrapin, got %q (score=%d)", summary.HNDLPriority, summary.HNDLScore)
		}
		if summary.CryptoAgilityTier != "LEGACY" {
			t.Errorf("expected LEGACY tier, got %q", summary.CryptoAgilityTier)
		}
	})

	t.Run("ikev2_pqc_vs_classical", func(t *testing.T) {
		pqcTX := &model.ProtocolTranscript{
			IKEv2: &model.IKEv2Transcript{
				ADDKEMLKEMSupported:    []string{"ML-KEM-768"},
				IntermediateSupported:  true,
				FragmentationSupported: true,
			},
		}
		_, pqcSum := EvaluatePQCDowngradeAndAgility("vpn-pqc.example.com:500", pqcTX, model.NetworkContext{})
		if pqcSum.HNDLPriority != "P3-LOW" {
			t.Errorf("expected P3-LOW for PQC IKEv2, got %q", pqcSum.HNDLPriority)
		}

		classTX := &model.ProtocolTranscript{
			IKEv2: &model.IKEv2Transcript{
				ClassicalAcceptedGroups: []string{"ECP-256", "MODP-2048"},
				IKEv1AggressiveMode:     true,
				WeakAlgorithms:          []string{"3DES-CBC"},
			},
		}
		_, classSum := EvaluatePQCDowngradeAndAgility("vpn-old.example.com:500", classTX, model.NetworkContext{})
		if classSum.HNDLPriority != "P0-CRITICAL" {
			t.Errorf("expected P0-CRITICAL for classical IKEv2 + IKEv1 aggressive, got %q (score=%d)", classSum.HNDLPriority, classSum.HNDLScore)
		}
	})
}
