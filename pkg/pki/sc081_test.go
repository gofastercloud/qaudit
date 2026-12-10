package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func buildValidityTestCert(t *testing.T, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "sc081-test.example"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func TestEvaluateCABSC081v3_BoundariesAndExclusions(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name         string
		notAfter     time.Time
		isPrivatePKI bool
		wantTier     SC081Tier
		wantRuleID   string
		wantExempt   bool
	}{
		{
			name:       "47d_compliant",
			notAfter:   base.Add(47 * 24 * time.Hour),
			wantTier:   SC081TierCompliant,
			wantRuleID: "",
		},
		{
			name:       "48d_horizon",
			notAfter:   base.Add(48 * 24 * time.Hour),
			wantTier:   SC081TierHorizon,
			wantRuleID: RuleSC081Horizon47D,
		},
		{
			name:       "100d_horizon_upper_bound",
			notAfter:   base.Add(100 * 24 * time.Hour),
			wantTier:   SC081TierHorizon,
			wantRuleID: RuleSC081Horizon47D,
		},
		{
			name:       "101d_advisory",
			notAfter:   base.Add(101 * 24 * time.Hour),
			wantTier:   SC081TierAdvisory,
			wantRuleID: RuleSC081Advisory100D,
		},
		{
			name:       "200d_advisory_upper_bound",
			notAfter:   base.Add(200 * 24 * time.Hour),
			wantTier:   SC081TierAdvisory,
			wantRuleID: RuleSC081Advisory100D,
		},
		{
			name:       "201d_violation",
			notAfter:   base.Add(201 * 24 * time.Hour),
			wantTier:   SC081TierViolation,
			wantRuleID: RuleSC081ActiveLimit200D,
		},
		{
			name:         "private_pki_3650d_exempt",
			notAfter:     base.Add(3650 * 24 * time.Hour),
			isPrivatePKI: true,
			wantTier:     SC081TierExempt,
			wantExempt:   true,
		},
		{
			name:       "ieee_2030_5_indefinite_validity_exempt",
			notAfter:   IndefiniteNotAfter,
			wantTier:   SC081TierExempt,
			wantExempt: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cert := buildValidityTestCert(t, base, tc.notAfter)
			res := EvaluateCABSC081v3(cert, tc.isPrivatePKI)
			if res.Tier != tc.wantTier {
				t.Fatalf("Tier = %q, want %q (res=%+v)", res.Tier, tc.wantTier, res)
			}
			if res.RuleID != tc.wantRuleID {
				t.Fatalf("RuleID = %q, want %q", res.RuleID, tc.wantRuleID)
			}
			if res.Exempt != tc.wantExempt {
				t.Fatalf("Exempt = %v, want %v", res.Exempt, tc.wantExempt)
			}
			_, hasFinding := res.ToFinding("sc081-test.example:443")
			wantFinding := !tc.wantExempt && tc.wantRuleID != ""
			if hasFinding != wantFinding {
				t.Fatalf("ToFinding() ok = %v, want %v", hasFinding, wantFinding)
			}
		})
	}

	// Scope helper: ScopePrivatePKI must exempt, ScopeWebPKI must evaluate.
	longCert := buildValidityTestCert(t, base, base.Add(365*24*time.Hour))
	if res := EvaluateCABSC081v3WithScope(longCert, ScopePrivatePKI); !res.Exempt || res.Tier != SC081TierExempt {
		t.Fatalf("expected ScopePrivatePKI exemption, got %+v", res)
	}
	if res := EvaluateCABSC081v3WithScope(longCert, ScopeWebPKI); res.Exempt || res.Tier != SC081TierViolation {
		t.Fatalf("expected ScopeWebPKI violation, got %+v", res)
	}
	if res := EvaluateCABSC081v3(nil, false); !res.Exempt {
		t.Fatalf("expected nil cert to be exempt, got %+v", res)
	}
}
