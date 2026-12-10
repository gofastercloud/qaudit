package engine

import (
	"slices"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

func hasRule(findings []model.Finding, ruleID string, wantSev model.Severity) bool {
	for _, f := range findings {
		if f.RuleID == ruleID && (wantSev == "" || f.Severity == wantSev) {
			return true
		}
	}
	return false
}

func TestEvaluateCryptoFindings_NilAndCleanPQC(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	if got := EvaluateCryptoFindings(model.Target{IP: "127.0.0.1", Port: 443}, nil, now); len(got) != 0 {
		t.Fatalf("expected 0 findings for nil transcript, got %d", len(got))
	}

	// Clean TLS 1.3 + X25519MLKEM768 + 30-day leaf cert -> 0 findings
	cleanTLS := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			NegotiatedVersion:  "TLS 1.3",
			NegotiatedCipher:   "TLS_AES_256_GCM_SHA384",
			NegotiatedGroup:    "X25519MLKEM768",
			PQCSupportedGroups: []string{"X25519MLKEM768"},
			Certificates: []model.CertInfo{
				{
					NotAfter:           now.Add(30 * 24 * time.Hour),
					KeyAlgorithm:       "ECDSA",
					KeyBits:            384,
					SignatureAlgorithm: "ECDSA-SHA384",
				},
			},
		},
	}
	if got := EvaluateCryptoFindings(model.Target{IP: "127.0.0.1", Port: 443}, cleanTLS, now); len(got) != 0 {
		t.Fatalf("expected 0 findings for clean PQC TLS, got %+v", got)
	}

	// Clean QUIC PQC -> 0 findings
	cleanQUIC := &model.ProtocolTranscript{
		QUIC: &model.QUICTranscript{
			NegotiatedCipher:   "TLS_AES_128_GCM_SHA256",
			NegotiatedGroup:    "X25519MLKEM768",
			PQCSupportedGroups: []string{"X25519MLKEM768"},
		},
	}
	if got := EvaluateCryptoFindings(model.Target{IP: "127.0.0.1", Port: 443, Transport: model.TransportQUIC}, cleanQUIC, now); len(got) != 0 {
		t.Fatalf("expected 0 findings for clean PQC QUIC, got %+v", got)
	}

	// Clean SSH PQC -> 0 findings
	cleanSSH := &model.ProtocolTranscript{
		SSH: &model.SSHTranscript{
			KexAlgorithms:      []string{"mlkem768x25519-sha256"},
			PQCKex:             []string{"mlkem768x25519-sha256"},
			StrictKexSupported: true,
			Terrapin:           model.TerrapinMitigated,
		},
	}
	if got := EvaluateCryptoFindings(model.Target{IP: "127.0.0.1", Port: 22, Transport: model.TransportSSH}, cleanSSH, now); len(got) != 0 {
		t.Fatalf("expected 0 findings for clean PQC SSH, got %+v", got)
	}

	// Clean IKEv2 PQC -> 0 findings
	cleanIKE := &model.ProtocolTranscript{
		IKEv2: &model.IKEv2Transcript{
			ResponderSPI:            "1020304050607080",
			ClassicalAcceptedGroups: []string{"ECP-384"},
			ADDKEMLKEMSupported:     []string{"ML-KEM-1024"},
		},
	}
	if got := EvaluateCryptoFindings(model.Target{IP: "127.0.0.1", Port: 500, Transport: model.TransportIKEv2}, cleanIKE, now); len(got) != 0 {
		t.Fatalf("expected 0 findings for clean PQC IKEv2, got %+v", got)
	}
}

func TestEvaluateCryptoFindings_TLSVulnerabilitiesAndCerts(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	tgt := model.Target{IP: "10.0.0.5", Port: 443, FQDN: "legacy.example.local"}

	tx := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			NegotiatedVersion:      "TLS 1.0",
			SupportedVersions:      []string{"SSL 3.0", "TLS 1.0"},
			NegotiatedCipher:       "TLS_RSA_WITH_AES_128_CBC_SHA",
			WeakSuites:             []string{"TLS_RSA_WITH_RC4_128_SHA"},
			CompressionEnabled:     true,
			ActiveTLS13Downgrade:   true,
			MiddleboxPQCClientDrop: true,
			ObsoleteDraftKyberOnly: true,
			HRRPQCDowngrade:        true,
			Certificates: []model.CertInfo{
				{
					NotAfter:           now.Add(5 * 24 * time.Hour),
					KeyAlgorithm:       "RSA",
					KeyBits:            1024,
					SignatureAlgorithm: "SHA1WithRSA",
				},
			},
		},
	}

	got := EvaluateCryptoFindings(tgt, tx, now)
	for _, f := range got {
		if f.Policy != "crypto-posture" {
			t.Fatalf("expected Policy=crypto-posture, got %q", f.Policy)
		}
	}

	wantRules := []struct {
		id  string
		sev model.Severity
	}{
		{"TLS-DEPRECATED-PROTOCOL", model.SeverityCritical},
		{"TLS-WEAK-CIPHER", model.SeverityCritical},
		{"TLS-COMPRESSION-ENABLED", model.SeverityHigh},
		{"TLS-ACTIVE-DOWNGRADE", model.SeverityHigh},
		{"MIDDLEBOX_PQC_CLIENTHELLO_DROP", model.SeverityMedium},
		{"OBSOLETE_DRAFT_KYBER_ONLY", model.SeverityMedium},
		{"TLS-HRR-PQC-DOWNGRADE", model.SeverityHigh},
		{"CERT-EXPIRING-SOON", model.SeverityHigh},
		{"CERT-WEAK-KEY", model.SeverityHigh},
		{"CERT-WEAK-SIGNATURE", model.SeverityHigh},
		{"PQC-CLASSICAL-KEY-EXCHANGE", model.SeverityLow},
	}
	for _, w := range wantRules {
		if !hasRule(got, w.id, w.sev) {
			t.Fatalf("expected rule %s (%s), got %+v", w.id, w.sev, got)
		}
	}

	// Expired cert + indefinite validity check
	txExpired := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			NegotiatedVersion:  "TLS 1.3",
			NegotiatedGroup:    "X25519MLKEM768",
			PQCSupportedGroups: []string{"X25519MLKEM768"},
			Certificates: []model.CertInfo{
				{NotAfter: now.Add(-time.Hour)},
			},
		},
	}
	if gotExp := EvaluateCryptoFindings(tgt, txExpired, now); !hasRule(gotExp, "CERT-EXPIRED", model.SeverityCritical) {
		t.Fatalf("expected CERT-EXPIRED CRITICAL, got %+v", gotExp)
	}

	txIndef := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			NegotiatedVersion:  "TLS 1.3",
			NegotiatedGroup:    "X25519MLKEM768",
			PQCSupportedGroups: []string{"X25519MLKEM768"},
			Certificates: []model.CertInfo{
				{IndefiniteValidity: true, NotAfter: now.Add(-time.Hour)},
			},
		},
	}
	if gotIndef := EvaluateCryptoFindings(tgt, txIndef, now); len(gotIndef) != 0 {
		t.Fatalf("expected 0 findings for IndefiniteValidity cert, got %+v", gotIndef)
	}

	// 10-day expiring cert -> MEDIUM
	tx10d := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			NegotiatedVersion:  "TLS 1.3",
			NegotiatedGroup:    "X25519MLKEM768",
			PQCSupportedGroups: []string{"X25519MLKEM768"},
			Certificates: []model.CertInfo{
				{NotAfter: now.Add(10 * 24 * time.Hour)},
			},
		},
	}
	if got10d := EvaluateCryptoFindings(tgt, tx10d, now); !hasRule(got10d, "CERT-EXPIRING-SOON", model.SeverityMedium) {
		t.Fatalf("expected CERT-EXPIRING-SOON MEDIUM for 10d cert, got %+v", got10d)
	}
}

func TestEvaluateCryptoFindings_QUIC_DTLS_SSH_IKEv2(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	// QUIC classical + chaos drop
	quicTx := &model.ProtocolTranscript{
		QUIC: &model.QUICTranscript{
			NegotiatedGroup:   "X25519",
			ChaosProbeDropped: true,
		},
	}
	qFindings := EvaluateCryptoFindings(model.Target{IP: "127.0.0.1", Port: 443, Transport: model.TransportQUIC}, quicTx, now)
	if !hasRule(qFindings, "PQC-CLASSICAL-KEY-EXCHANGE", model.SeverityLow) || !hasRule(qFindings, "QUIC-CHAOS-PROBE-DROPPED", model.SeverityLow) {
		t.Fatalf("unexpected QUIC findings: %+v", qFindings)
	}

	// DTLS 1.0 + CBC
	dtlsTx := &model.ProtocolTranscript{
		DTLS: &model.DTLSTranscript{
			NegotiatedVersion: "DTLS 1.0",
			NegotiatedCipher:  "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		},
	}
	dFindings := EvaluateCryptoFindings(model.Target{IP: "127.0.0.1", Port: 4433, Transport: model.TransportDTLS}, dtlsTx, now)
	if !hasRule(dFindings, "DTLS-DEPRECATED-PROTOCOL", model.SeverityHigh) ||
		!hasRule(dFindings, "DTLS-WEAK-CIPHER", model.SeverityHigh) ||
		!hasRule(dFindings, "PQC-CLASSICAL-KEY-EXCHANGE", model.SeverityLow) {
		t.Fatalf("unexpected DTLS findings: %+v", dFindings)
	}

	// SSH v1 + Terrapin + deprecated algs + vendor non-intersection + classical
	sshTx := &model.ProtocolTranscript{
		SSH: &model.SSHTranscript{
			Banner:                "SSH-1.99-OpenSSH_7.4",
			SSH1Supported:         true,
			KexAlgorithms:         []string{"diffie-hellman-group14-sha1"},
			DeprecatedAlgorithms:  []string{"diffie-hellman-group14-sha1"},
			Terrapin:              model.TerrapinVulnerable,
			VendorNonIntersection: true,
			NonIntersectionDetail: "custom vendor kex",
		},
	}
	sFindings := EvaluateCryptoFindings(model.Target{IP: "127.0.0.1", Port: 22, Transport: model.TransportSSH}, sshTx, now)
	for _, rule := range []struct {
		id  string
		sev model.Severity
	}{
		{"SSH-DEPRECATED-PROTOCOL-V1", model.SeverityCritical},
		{"TERRAPIN-CVE-2023-48795", model.SeverityMedium},
		{"SSH-DEPRECATED-ALGORITHMS", model.SeverityHigh},
		{"SSH-PQC-NON-INTERSECTION", model.SeverityLow},
		{"PQC-CLASSICAL-KEY-EXCHANGE", model.SeverityLow},
	} {
		if !hasRule(sFindings, rule.id, rule.sev) {
			t.Fatalf("missing SSH rule %s (%s) in %+v", rule.id, rule.sev, sFindings)
		}
	}

	// IKEv2 aggressive + weak algs + classical
	ikeTx := &model.ProtocolTranscript{
		IKEv2: &model.IKEv2Transcript{
			ResponderSPI:            "2131415161718191",
			IKEv1AggressiveMode:     true,
			WeakAlgorithms:          []string{"3DES-CBC", "MODP-1024"},
			ClassicalAcceptedGroups: []string{"MODP-1024"},
		},
	}
	iFindings := EvaluateCryptoFindings(model.Target{IP: "127.0.0.1", Port: 500, Transport: model.TransportIKEv2}, ikeTx, now)
	if !hasRule(iFindings, "IKE-AGGRESSIVE-MODE", model.SeverityHigh) ||
		!hasRule(iFindings, "IKEV2-WEAK-ALGORITHMS", model.SeverityHigh) ||
		!hasRule(iFindings, "PQC-CLASSICAL-KEY-EXCHANGE", model.SeverityLow) {
		t.Fatalf("unexpected IKEv2 findings: %+v", iFindings)
	}

	// Deduplication check: ensure no duplicate RuleIDs
	var ids []string
	for _, f := range sFindings {
		if slices.Contains(ids, f.RuleID) {
			t.Fatalf("duplicate RuleID %s", f.RuleID)
		}
		ids = append(ids, f.RuleID)
	}
}
