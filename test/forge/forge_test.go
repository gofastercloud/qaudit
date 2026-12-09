package forge_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/internal/forge/oracle"
	"github.com/gofastercloud/qaudit/internal/forge/personas"
	fcruntime "github.com/gofastercloud/qaudit/internal/forge/runtime"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/intel"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/policy"
	vulnengine "github.com/gofastercloud/qaudit/pkg/vuln/engine"
)

type wireOnlyCorrelator struct{}

func (wireOnlyCorrelator) CorrelateResult(_ netip.Addr, _ uint16, _ string, tx *model.ProtocolTranscript, _ *model.FingerprintResult) ([]model.VulnFinding, string, error) {
	return vulnengine.EvaluateWireConfirmedCVEs(tx), "", nil
}

func TestForgeGroundTruthRecallAndZeroFalsePositives(t *testing.T) {
	ctx := context.Background()
	core, err := personas.StartCorePersonas(ctx, "127.0.0.1", 4)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()

	delta, err := personas.StartDeltaPersonas(ctx, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer delta.Close()

	var allBound []personas.BoundPersona
	allBound = append(allBound, core.Bound...)
	allBound = append(allBound, delta.Bound...)

	specs := make([]oracle.PersonaSpec, len(allBound))
	for i, bp := range allBound {
		specs[i] = bp.Spec
	}
	manifest, _, err := oracle.SignManifest("2026.12.0-delta", specs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.VerifySignature(); err != nil {
		t.Fatalf("Ed25519 manifest signature failed: %v", err)
	}

	// Verify tamper detection on Ed25519 manifest
	tampered := *manifest
	tampered.Version = "tampered"
	if err := tampered.VerifySignature(); err == nil {
		t.Fatal("expected tampered manifest signature rejection")
	}

	sc, err := engine.NewScanner(engine.Config{
		Timeout:         1500 * time.Millisecond,
		Offline:         true,
		SkipFingerprint: true,
		Concurrency:     16,
		Policies:        policy.DefaultPolicies,
		VRPTable:        delta.VRPTable,
		VulnCorrelator:  wireOnlyCorrelator{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()

	resultsByName := make(map[string]model.ScanResult, len(allBound))
	for _, bp := range allBound {
		resultsByName[bp.Spec.Name] = sc.ScanTarget(ctx, bp.Target)
	}

	rep := oracle.EvaluateRecallAndFP(manifest, resultsByName)
	if !rep.Passed || rep.RecallPct != 100.0 || rep.FalsePositivePct != 0.0 {
		t.Fatalf("Forge evaluation failed: %+v", rep)
	}

	// Assert QUIC v2 persona 66 decoded shuffled frames cleanly
	qRes := resultsByName["delta-quicv2"]
	if qRes.Transcript.QUIC == nil || !qRes.Transcript.QUIC.QUICv2Supported {
		t.Fatalf("expected QUIC v2 support detected on delta-quicv2, got %+v", qRes.Transcript.QUIC)
	}

	// Assert persona 67 never sent SSH_MSG_SERVICE_REQUEST
	if delta.SSHUserAuthSeen.Load() {
		t.Fatal("SSH pre-auth EXT_INFO prober sent forbidden SSH_MSG_SERVICE_REQUEST")
	}
	// Assert persona 68 observed outbound PROXY v2 header
	if !delta.ProxyV2HeaderSeen.Load() {
		t.Fatal("PROXY v2 persona did not receive binary PROXY v2 preamble")
	}
	// Assert persona 69 upgraded SMTP via STARTTLS
	smtpRes := resultsByName["ext-starttls-smtp"]
	if smtpRes.Transcript.TLS == nil || !smtpRes.Transcript.TLS.StartTLSSucceeded {
		t.Fatalf("expected StartTLSSucceeded on ext-starttls-smtp, got %+v", smtpRes.Transcript.TLS)
	}
	// Assert persona 70 completed DTLS 1.2 HelloVerifyRequest cookie exchange
	dtlsRes := resultsByName["ext-dtls12-cookie"]
	if dtlsRes.Transcript.DTLS == nil || !dtlsRes.Transcript.DTLS.CookieExchange || dtlsRes.Transcript.DTLS.NegotiatedVersion != "DTLS 1.2" {
		t.Fatalf("expected DTLS 1.2 + CookieExchange on ext-dtls12-cookie, got %+v", dtlsRes.Transcript.DTLS)
	}
	// Assert mock VRP RPKI loose maxLength finding emits cleanly when ASN is populated
	rov := delta.VRPTable.EvaluateROV(netip.MustParsePrefix("10.254.0.0/20"), 64512)
	if rov.State != "Valid" || !rov.LooseMaxLength {
		t.Fatalf("expected Valid + LooseMaxLength=true on mock VRP, got %+v", rov)
	}
	rpkiFindings := policy.EvaluateNetworkPolicy("10.254.0.68:443", model.NetworkContext{
		ASN:                64512,
		RPKIState:          rov.State,
		RPKIMaxLengthLoose: rov.LooseMaxLength,
	}, nil)
	if len(rpkiFindings) == 0 || rpkiFindings[0].RuleID != "RPKI_LOOSE_MAXLENGTH_HIJACK_SURFACE" {
		t.Fatalf("expected RPKI_LOOSE_MAXLENGTH_HIJACK_SURFACE finding, got %+v", rpkiFindings)
	}
	_ = intel.NewVRPTable
	_ = fcruntime.DetectCapabilities()
}
