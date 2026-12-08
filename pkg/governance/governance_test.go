package governance

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki/truststore"
)

func TestCycloneDX17_MITMDetect_And_CBOMDiff(t *testing.T) {
	now := time.Now().UTC()
	baseRes := model.ScanResult{
		Target: model.Target{IP: "203.0.113.10", FQDN: "api.example.com", Port: 443},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				NegotiatedVersion:  "TLS 1.3",
				NegotiatedCipher:   "TLS_AES_256_GCM_SHA384",
				NegotiatedCipherID: 0x1302,
				NegotiatedGroup:    "X25519MLKEM768",
				PQCSupportedGroups: []string{"X25519MLKEM768"},
				Certificates: []model.CertInfo{
					{Index: 0, Subject: "CN=api.example.com", Issuer: "CN=Public CA", KeyAlgorithm: "ECDSA", Curve: "P-384", NotBefore: now, NotAfter: now.Add(30 * 24 * time.Hour)},
				},
			},
		},
	}

	var baseBuf bytes.Buffer
	if err := WriteCycloneDX17(&baseBuf, CBOMOptions{SpecVersion: "1.7", ToolVersion: "1.0.0", TLP: cdx.TLPClassificationGreen}, baseRes); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(baseBuf.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["specVersion"] != "1.7" {
		t.Fatalf("expected CycloneDX specVersion 1.7, got %v", parsed["specVersion"])
	}
	if !strings.Contains(baseBuf.String(), `"algorithmFamily"`) || !strings.Contains(baseBuf.String(), `"citations"`) {
		t.Fatalf("expected CycloneDX 1.7 algorithmFamily and citations")
	}

	// Regression snapshot: PQC regressed to X25519 + new KEV added
	curRes := baseRes
	curRes.Transcript.TLS = &model.TLSTranscript{
		NegotiatedVersion:  "TLS 1.2",
		NegotiatedCipher:   "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		NegotiatedCipherID: 0xC013,
		NegotiatedGroup:    "X25519",
	}
	curRes.Vulnerabilities = []model.VulnFinding{
		{
			CVEID:    "CVE-2026-123158",
			VEXState: "exploitable",
			KEV:      &model.KEVMetadata{DateAdded: "2026-11-09", DueDate: "2026-11-12"},
		},
	}
	var curBuf bytes.Buffer
	if err := WriteCycloneDX17(&curBuf, CBOMOptions{SpecVersion: "1.7"}, curRes); err != nil {
		t.Fatal(err)
	}

	diffRep, err := DiffCBOMs(baseBuf.Bytes(), curBuf.Bytes(), 10.0)
	if err != nil {
		t.Fatal(err)
	}
	if !diffRep.MoscaAtRisk || diffRep.HNDLPriorityScore < 70 || len(diffRep.Regressions) < 3 {
		t.Fatalf("expected MoscaAtRisk + PQC/CBC/KEV regressions, got %+v", diffRep)
	}

	// MITM SWG proxy detection
	proxyRes := baseRes
	proxyRes.Fingerprint.Attribution = &model.LibraryAttribution{Product: "Squid"}
	det := DetectTLSProxyInterception(&proxyRes, &truststore.TrustVerdict{IsWebPKI: false}, false, false, false, false)
	if !det.Intercepted || !det.Suppressed || proxyRes.Fingerprint.Attribution != nil {
		t.Fatalf("expected MITM proxy detection and attribution suppression, got %+v", det)
	}
	_ = netip.Addr{}
}
