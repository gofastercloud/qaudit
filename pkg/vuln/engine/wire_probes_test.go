package engine

import (
	"testing"

	"github.com/gofastercloud/qaudit/pkg/model"
)

func TestEvaluateWireConfirmedCVEsAndTLSVulnSignals(t *testing.T) {
	t.Parallel()

	if RuleDeprecatedDraftPQC != "DEPRECATED_DRAFT_PQC" {
		t.Fatalf("unexpected RuleDeprecatedDraftPQC: %q", RuleDeprecatedDraftPQC)
	}
	if RulePQCMTU != "QAUDIT-PQC-MTU-001" {
		t.Fatalf("unexpected RulePQCMTU: %q", RulePQCMTU)
	}

	tx := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			SupportedVersions:  []string{"SSL 2.0", "SSL 3.0", "TLS 1.2"},
			NegotiatedVersion:  "TLS 1.2",
			CompressionEnabled: true,
			WeakSuites:         []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_RC4_128_SHA"},
			FFDHEMinBits:       1024,
			HRRPQCDowngrade:    true,
		},
	}

	findings := EvaluateWireConfirmedCVEs(tx)
	wantCVEs := map[string]bool{
		"CVE-2016-0800": false, // DROWN
		"CVE-2014-3566": false, // POODLE
		"CVE-2012-4929": false, // CRIME
		"CVE-2016-2183": false, // Sweet32
		"CVE-2013-2566": false, // RC4
		"CVE-2015-4000": false, // Logjam
		"CVE-2009-3555": false, // Renegotiation
		"CVE-2026-2673": false, // HRR PQC downgrade
	}
	for _, f := range findings {
		if _, ok := wantCVEs[f.CVEID]; ok {
			wantCVEs[f.CVEID] = true
		}
	}
	for cve, seen := range wantCVEs {
		if !seen {
			t.Fatalf("expected %s in EvaluateWireConfirmedCVEs output", cve)
		}
	}

	sigFindings := EvaluateTLSVulnSignals(TLSVulnSignals{
		HeartbleedVulnerable:   true,
		CCSInjectionVulnerable: true,
		ROBOTVulnerable:        true,
		TicketbleedVulnerable:  true,
		CRIMEVulnerable:        true,
		LUCKY13Vulnerable:      true,
		DHEatVulnerable:        true,
		Sweet32Supported:       true,
		RC4Supported:           true,
		POODLESupported:        true,
		DROWNSupported:         true,
		LogjamBits:             1024,
	})
	if len(sigFindings) != 12 {
		t.Fatalf("expected 12 findings from EvaluateTLSVulnSignals, got %d", len(sigFindings))
	}
}
