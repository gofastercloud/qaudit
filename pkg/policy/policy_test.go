package policy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

func hasRule(findings []model.Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestSC081v3ExactSecondBoundaries(t *testing.T) {
	ev := NewEvaluator(nil)
	target := model.Target{FQDN: "sc081.example.com", Port: 443}

	cases := []struct {
		name      string
		notBefore time.Time
		dur       time.Duration
		wantFail  bool
	}{
		{"pre_2026_398d_valid", time.Date(2026, 3, 14, 23, 59, 59, 0, time.UTC), 398 * 24 * time.Hour, false},
		{"pre_2026_399d_fail", time.Date(2026, 3, 14, 23, 59, 59, 0, time.UTC), 398*24*time.Hour + time.Second, true},
		{"phase200_exact_valid", time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), 200 * 24 * time.Hour, false},
		{"phase200_1s_over_fail", time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), 200*24*time.Hour + time.Second, true},
		{"phase100_exact_valid", time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), 100 * 24 * time.Hour, false},
		{"phase100_1s_over_fail", time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), 100*24*time.Hour + time.Second, true},
		{"phase47_exact_valid", time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC), 47 * 24 * time.Hour, false},
		{"phase47_1s_over_fail", time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC), 47*24*time.Hour + time.Second, true},
	}

	for _, tc := range cases {
		tx := &model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				Certificates: []model.CertInfo{
					{
						Index:     0,
						NotBefore: tc.notBefore,
						NotAfter:  tc.notBefore.Add(tc.dur),
					},
				},
			},
		}
		f := ev.Evaluate(tc.notBefore, target, tx, []string{"cabf-2026"})
		gotFail := hasRule(f, "CABF-SC081-VALIDITY")
		if gotFail != tc.wantFail {
			t.Errorf("%s: gotFail=%v, wantFail=%v", tc.name, gotFail, tc.wantFail)
		}
	}
}

func TestChromeP256CADistrustPositiveAndNegative(t *testing.T) {
	ev := NewEvaluator(nil)
	target := model.Target{FQDN: "chrome.example.com", Port: 443}
	enforcedTime := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)

	// 1. Positive: P-384 leaf + X25519MLKEM768 under an ECDSA P-256 Intermediate CA -> MUST trigger CHROME-P256-CA
	txPos := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			NegotiatedGroup:    "X25519MLKEM768",
			PQCSupportedGroups: []string{"X25519MLKEM768"},
			Certificates: []model.CertInfo{
				{Index: 0, Subject: "CN=leaf", KeyAlgorithm: "ECDSA", Curve: "P-384", IsCA: false},
				{Index: 1, Subject: "CN=SubCA", KeyAlgorithm: "ECDSA", Curve: "P-256", IsCA: true},
			},
		},
	}
	fPos := ev.Evaluate(enforcedTime, target, txPos, []string{"chrome-164"})
	if !hasRule(fPos, "CHROME-P256-CA") {
		t.Fatalf("expected CHROME-P256-CA when Intermediate CA uses P-256")
	}

	// 2. Negative: P-256 leaf under a P-384 Intermediate & Root CA -> MUST NOT trigger
	txNeg := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			Certificates: []model.CertInfo{
				{Index: 0, Subject: "CN=leaf", KeyAlgorithm: "ECDSA", Curve: "P-256", IsCA: false},
				{Index: 1, Subject: "CN=SubCA", KeyAlgorithm: "ECDSA", Curve: "P-384", IsCA: true},
				{Index: 2, Subject: "CN=RootCA", KeyAlgorithm: "RSA", KeyBits: 4096, IsCA: true},
			},
		},
	}
	fNeg := ev.Evaluate(enforcedTime, target, txNeg, []string{"chrome-164"})
	if hasRule(fNeg, "CHROME-P256-CA") {
		t.Fatalf("unexpected CHROME-P256-CA false positive when only subscriber leaf uses P-256")
	}
}

func TestASDISM2030AndFiveEyesBoundary(t *testing.T) {
	ev := NewEvaluator(nil)
	target := model.Target{FQDN: "gov.au.example", Port: 443}
	post2030 := time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)

	// 1. SLH-DSA rejected + ML-KEM-768 rejected
	txBad := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			NegotiatedCipher:      "TLS_AES_128_GCM_SHA256",
			PQCSupportedGroups:    []string{"X25519MLKEM768"},
			MLDSASignatureSchemes: []string{"SLH-DSA-SHA2-128s"},
			Certificates: []model.CertInfo{
				{Index: 0, KeyAlgorithm: "SLH-DSA", SignatureAlgorithm: "SLH-DSA-SHA2-128s"},
			},
		},
	}
	fBad := ev.Evaluate(post2030, target, txBad, []string{"asd-ism-2030"})
	if !hasRule(fBad, "ASD-ISM-UNAPPROVED-PQC") || !hasRule(fBad, "ASD-ISM-1917-KEM768") || !hasRule(fBad, "ASD-ISM-1917-SYM") {
		t.Fatalf("expected ASD ISM rejection of SLH-DSA, ML-KEM-768, AES-128: got %+v", fBad)
	}

	// 2. ML-KEM-1024 + ML-DSA-87 + AES-256-GCM-SHA384 passes cleanly
	txGood := &model.ProtocolTranscript{
		TLS: &model.TLSTranscript{
			NegotiatedCipher:      "TLS_AES_256_GCM_SHA384",
			PureMLKEMGroups:       []string{"MLKEM1024"},
			MLDSASignatureSchemes: []string{"mldsa87"},
			Certificates: []model.CertInfo{
				{Index: 0, KeyAlgorithm: "ML-DSA-87", SignatureAlgorithm: "ML-DSA-87"},
			},
		},
	}
	fGood := ev.Evaluate(post2030, target, txGood, []string{"asd-ism-2030", "nsa-cnsa-2.0", "nist-ir-8547"})
	if len(fGood) != 0 {
		t.Fatalf("expected ML-KEM-1024 + ML-DSA-87 + AES-256 to pass all Five Eyes packs, got %+v", fGood)
	}
}

func TestEvaluateNetworkPolicyNewlyRegisteredDomain(t *testing.T) {
	reg := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	netCtx := model.NetworkContext{
		RegistrableDomain:  "fresh-pqc.org",
		DomainRegisteredAt: &reg,
		DomainAgeDays:      8,
		DomainNewlyReg:     true,
	}
	findings := EvaluateNetworkPolicy("www.fresh-pqc.org:443", netCtx, &model.DNSCryptoResult{})
	if !hasRule(findings, "DOMAIN_NEWLY_REGISTERED_30D") {
		t.Fatalf("expected DOMAIN_NEWLY_REGISTERED_30D finding, got %+v", findings)
	}
	if findings[0].Severity != model.SeverityHigh {
		t.Fatalf("expected HIGH severity when missing DNSSEC and CAA, got %s", findings[0].Severity)
	}
}

func TestResolvePolicies(t *testing.T) {
	nonWebRoles := []model.ServiceRole{
		model.ServiceRoleVPNSSL,
		model.ServiceRoleVPNIKEv2,
		model.ServiceRoleSSH,
		model.ServiceRoleDatabase,
		model.ServiceRoleMail,
		model.ServiceRoleInternalTLS,
		model.ServiceRoleUnknown,
	}

	// Non-auto regression: empty slice and explicit default slice must return exact baseline.
	if got := ResolvePolicies(nil, &model.DetectedService{Role: model.ServiceRoleSSH}); !reflect.DeepEqual(got, []string{"cabf-2026", "chrome-164", "nist-ir-8547"}) {
		t.Fatalf("empty requested without auto: got %v", got)
	}
	if got := ResolvePolicies([]string{"cabf-2026", "chrome-164", "nist-ir-8547"}, &model.DetectedService{Role: model.ServiceRoleSSH}); !reflect.DeepEqual(got, []string{"cabf-2026", "chrome-164", "nist-ir-8547"}) {
		t.Fatalf("explicit non-auto baseline: got %v", got)
	}

	// "auto" with web-public includes cabf-2026 + chrome-164 + nist-ir-8547.
	webSvc := &model.DetectedService{Role: model.ServiceRoleWebPublic}
	if got := ResolvePolicies([]string{"auto"}, webSvc); !reflect.DeepEqual(got, []string{"cabf-2026", "chrome-164", "nist-ir-8547"}) {
		t.Fatalf("auto web-public: got %v", got)
	}

	// "auto" with non-web roles omits cabf-2026 & chrome-164 and defaults to nist-ir-8547.
	for _, role := range nonWebRoles {
		got := ResolvePolicies([]string{"auto"}, &model.DetectedService{Role: role})
		if !reflect.DeepEqual(got, []string{"nist-ir-8547"}) {
			t.Errorf("auto %s: got %v, want [nist-ir-8547]", role, got)
		}
	}
	if got := ResolvePolicies([]string{"auto"}, nil); !reflect.DeepEqual(got, []string{"nist-ir-8547"}) {
		t.Errorf("auto nil service: got %v, want [nist-ir-8547]", got)
	}

	// Composable jurisdiction: auto,asd-ism-2030
	if got := ResolvePolicies([]string{"auto,asd-ism-2030"}, webSvc); !reflect.DeepEqual(got, []string{"cabf-2026", "chrome-164", "asd-ism-2030"}) {
		t.Fatalf("auto,asd-ism-2030 web-public: got %v", got)
	}
	if got := ResolvePolicies([]string{"auto", "asd-ism-2030"}, &model.DetectedService{Role: model.ServiceRoleVPNSSL}); !reflect.DeepEqual(got, []string{"asd-ism-2030"}) {
		t.Fatalf("auto,asd-ism-2030 vpn-ssl: got %v", got)
	}

	// Multiple jurisdictions: auto,uk-ncsc-2035,nsa-cnsa-2.0
	if got := ResolvePolicies([]string{"auto,uk-ncsc-2035,nsa-cnsa-2.0"}, webSvc); !reflect.DeepEqual(got, []string{"cabf-2026", "chrome-164", "uk-ncsc-2035", "nsa-cnsa-2.0"}) {
		t.Fatalf("auto,uk-ncsc-2035,nsa-cnsa-2.0 web-public: got %v", got)
	}
	if got := ResolvePolicies([]string{"auto", "uk-ncsc-2035", "nsa-cnsa-2.0"}, &model.DetectedService{Role: model.ServiceRoleSSH}); !reflect.DeepEqual(got, []string{"uk-ncsc-2035", "nsa-cnsa-2.0"}) {
		t.Fatalf("auto,uk-ncsc-2035,nsa-cnsa-2.0 ssh: got %v", got)
	}
}

func BenchmarkCertMemoCacheHit(b *testing.B) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "memo.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"memo.example.com"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	sum := sha256.Sum256(der)

	memo := NewCertMemoCache()
	if _, err := memo.LintByHash(sum, der); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, err := memo.LintByHash(sum, der)
		if err != nil {
			b.Fatal(err)
		}
		runtime.KeepAlive(res)
	}
}
