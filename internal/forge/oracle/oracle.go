package oracle

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gofastercloud/qaudit/pkg/model"
)

// PersonaSpec defines ground-truth expectations for one synthetic cyber-range endpoint.
type PersonaSpec struct {
	Index            int               `json:"index"`
	Name             string            `json:"name"`
	IP               string            `json:"ip"`
	ListenAddr       string            `json:"listen_addr,omitempty"`
	Transport        model.TransportKind `json:"transport"`
	Port             uint16            `json:"port"`
	ProxyProto       string            `json:"proxy_proto,omitempty"`
	SNI              string            `json:"sni,omitempty"`
	Tags             map[string]string `json:"tags,omitempty"`
	ExpectedRules    []string          `json:"expected_rules,omitempty"`
	ExpectedCVEs     []string          `json:"expected_cves,omitempty"`
	ForbiddenRules   []string          `json:"forbidden_rules,omitempty"`
	ExpectNoPanic    bool              `json:"expect_no_panic,omitempty"`
}

// TruthManifest is the Ed25519-signed ground-truth oracle manifest (manifest.truth.json).
type TruthManifest struct {
	Version      string        `json:"version"`
	GeneratedAt  time.Time     `json:"generated_at"`
	Personas     []PersonaSpec `json:"personas"`
	PublicKeyB64 string        `json:"public_key_b64"`
	SignatureB64 string        `json:"signature_b64"`
}

type manifestPayload struct {
	Version     string        `json:"version"`
	GeneratedAt time.Time     `json:"generated_at"`
	Personas    []PersonaSpec `json:"personas"`
}

// SignManifest creates a signed TruthManifest using priv (or an ephemeral Ed25519 key when nil).
func SignManifest(version string, personas []PersonaSpec, priv ed25519.PrivateKey) (*TruthManifest, ed25519.PrivateKey, error) {
	if len(priv) == 0 {
		var err error
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
	}
	pub := priv.Public().(ed25519.PublicKey)
	now := time.Now().UTC().Truncate(time.Second)
	raw, err := json.Marshal(manifestPayload{
		Version:     version,
		GeneratedAt: now,
		Personas:    personas,
	})
	if err != nil {
		return nil, nil, err
	}
	sig := ed25519.Sign(priv, raw)
	return &TruthManifest{
		Version:      version,
		GeneratedAt:  now,
		Personas:     personas,
		PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}, priv, nil
}

// VerifySignature checks the Ed25519 oracle signature over canonical manifest payload.
func (m *TruthManifest) VerifySignature() error {
	if m == nil {
		return errors.New("oracle: nil manifest")
	}
	pub, err := base64.StdEncoding.DecodeString(m.PublicKeyB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("oracle: invalid Ed25519 public key")
	}
	sig, err := base64.StdEncoding.DecodeString(m.SignatureB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("oracle: invalid Ed25519 signature")
	}
	raw, err := json.Marshal(manifestPayload{
		Version:     m.Version,
		GeneratedAt: m.GeneratedAt,
		Personas:    m.Personas,
	})
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), raw, sig) {
		return errors.New("oracle: Ed25519 signature verification failed")
	}
	return nil
}

// EvalReport summarizes ground-truth recall and false-positive accuracy across personas.
type EvalReport struct {
	SignatureValid   bool     `json:"signature_valid"`
	PersonaCount     int      `json:"persona_count"`
	ExpectedChecks   int      `json:"expected_checks"`
	MatchedChecks    int      `json:"matched_checks"`
	FalsePositives   int      `json:"false_positives"`
	RecallPct        float64  `json:"recall_pct"`
	FalsePositivePct float64  `json:"false_positive_pct"`
	Failures         []string `json:"failures,omitempty"`
	Passed           bool     `json:"passed"`
}

// EvaluateRecallAndFP compares actual ScanResults keyed by persona name against manifest expectations.
func EvaluateRecallAndFP(manifest *TruthManifest, resultsByName map[string]model.ScanResult) EvalReport {
	rep := EvalReport{
		PersonaCount: len(manifest.Personas),
	}
	if err := manifest.VerifySignature(); err != nil {
		rep.Failures = append(rep.Failures, "signature verification failed: "+err.Error())
		return rep
	}
	rep.SignatureValid = true

	for _, p := range manifest.Personas {
		res, ok := resultsByName[p.Name]
		if !ok {
			rep.ExpectedChecks += len(p.ExpectedRules) + len(p.ExpectedCVEs)
			rep.Failures = append(rep.Failures, fmt.Sprintf("%s: missing scan result", p.Name))
			continue
		}
		var seenRules []string
		for _, f := range res.Findings {
			seenRules = append(seenRules, f.RuleID)
		}
		var seenCVEs []string
		for _, v := range res.Vulnerabilities {
			if !v.Suppressed {
				seenCVEs = append(seenCVEs, v.CVEID)
			}
		}

		for _, exp := range p.ExpectedRules {
			rep.ExpectedChecks++
			if slices.Contains(seenRules, exp) {
				rep.MatchedChecks++
			} else {
				rep.Failures = append(rep.Failures, fmt.Sprintf("%s: missed expected rule %s (saw=%v)", p.Name, exp, seenRules))
			}
		}
		for _, expCVE := range p.ExpectedCVEs {
			rep.ExpectedChecks++
			if slices.Contains(seenCVEs, expCVE) {
				rep.MatchedChecks++
			} else {
				rep.Failures = append(rep.Failures, fmt.Sprintf("%s: missed expected CVE %s (saw=%v)", p.Name, expCVE, seenCVEs))
			}
		}
		for _, forb := range p.ForbiddenRules {
			if slices.Contains(seenRules, forb) {
				rep.FalsePositives++
				rep.Failures = append(rep.Failures, fmt.Sprintf("%s: false-positive rule %s emitted", p.Name, forb))
			}
		}
	}

	if rep.ExpectedChecks == 0 {
		rep.RecallPct = 100
	} else {
		rep.RecallPct = 100.0 * float64(rep.MatchedChecks) / float64(rep.ExpectedChecks)
	}
	if len(manifest.Personas) > 0 {
		rep.FalsePositivePct = 100.0 * float64(rep.FalsePositives) / float64(len(manifest.Personas))
	}
	rep.Passed = rep.SignatureValid && len(rep.Failures) == 0 && rep.FalsePositives == 0 && rep.MatchedChecks == rep.ExpectedChecks
	return rep
}
