package model

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func sampleScanResult(ipInfo bool) ScanResult {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	return ScanResult{
		ScanID:      "scan-1",
		StartedAt:   now,
		CompletedAt: now.Add(120 * time.Millisecond),
		Target: Target{
			IP:        "203.0.113.10",
			FQDN:      "api.example.com",
			Port:      443,
			Transport: TransportTLS,
			SNI:       "api.example.com",
		},
		Network: NetworkContext{
			Vendor:       "Cloudflare",
			Category:     "cdn",
			Region:       "GLOBAL",
			IsAnycast:    true,
			EdgePoP:      "SYD",
			ASN:          13335,
			CountryCode:  "AU",
			IPInfoLoaded: ipInfo,
		},
		Transcript: ProtocolTranscript{
			TLS: &TLSTranscript{
				NegotiatedVersion:  "TLS 1.3",
				NegotiatedCipher:   "TLS_AES_256_GCM_SHA384",
				NegotiatedCipherID: 0x1302,
				NegotiatedGroup:    "X25519MLKEM768",
				NegotiatedGroupID:  0x11EC,
				PQCSupportedGroups: []string{"X25519MLKEM768"},
				Certificates: []CertInfo{
					{
						Index:              0,
						SHA256:             "abcd1234",
						SPKISHA256:         "spki5678",
						Subject:            "CN=api.example.com",
						Issuer:             "CN=Example P-384 CA",
						NotBefore:          now.Add(-24 * time.Hour),
						NotAfter:           now.Add(90 * 24 * time.Hour),
						KeyAlgorithm:       "ECDSA",
						KeyBits:            384,
						Curve:              "P-384",
						SignatureAlgorithm: "ECDSA-SHA384",
					},
				},
			},
		},
		Findings: []Finding{
			{
				RuleID:      "CABF-SC081-VALIDITY",
				Policy:      "cabf-2026",
				Severity:    SeverityHigh,
				Title:       "Certificate exceeds SC-081v3 maximum validity",
				Description: "Subscriber certificate validity exceeds 200 days.",
				Clause:      "SC-081v3",
				SunsetDate:  "2026-03-15",
				Remediation: "Re-issue with <= 200 day validity.",
				Target:      "api.example.com:443",
				Evidence:    "validity=210d",
			},
		},
	}
}

func TestCycloneDX17CBOM(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCycloneDX(&buf, "1.0.0", sampleScanResult(true)); err != nil {
		t.Fatalf("WriteCycloneDX failed: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if parsed["bomFormat"] != "CycloneDX" {
		t.Fatalf("unexpected bomFormat: %v", parsed["bomFormat"])
	}
	if parsed["specVersion"] != "1.7" {
		t.Fatalf("unexpected specVersion: %v", parsed["specVersion"])
	}
	if !strings.HasPrefix(parsed["serialNumber"].(string), "urn:uuid:") {
		t.Fatalf("unexpected serialNumber: %v", parsed["serialNumber"])
	}
	if !strings.Contains(buf.String(), IPInfoAttribution) {
		t.Fatalf("expected IPinfo attribution when IPInfoLoaded=true")
	}

	comps, ok := parsed["components"].([]any)
	if !ok || len(comps) < 4 {
		t.Fatalf("expected >=4 cryptographic-asset components, got %d", len(comps))
	}
	assetTypes := make(map[string]bool)
	for _, raw := range comps {
		c := raw.(map[string]any)
		if c["type"] != "cryptographic-asset" {
			t.Fatalf("expected cryptographic-asset type, got %v", c["type"])
		}
		cp := c["cryptoProperties"].(map[string]any)
		assetTypes[cp["assetType"].(string)] = true
	}
	for _, want := range []string{"protocol", "algorithm", "certificate", "related-crypto-material"} {
		if !assetTypes[want] {
			t.Fatalf("missing CycloneDX cryptoProperties.assetType %q", want)
		}
	}

	var noIPInfo bytes.Buffer
	if err := WriteCycloneDX(&noIPInfo, "1.0.0", sampleScanResult(false)); err != nil {
		t.Fatalf("WriteCycloneDX without IPInfo failed: %v", err)
	}
	if strings.Contains(noIPInfo.String(), IPInfoAttribution) {
		t.Fatalf("unexpected IPinfo attribution when IPInfoLoaded=false")
	}
}

func TestSARIF210AndNDJSON(t *testing.T) {
	var sarifBuf bytes.Buffer
	if err := WriteSARIF(&sarifBuf, "1.0.0", sampleScanResult(false)); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}

	var doc SARIFLog
	if err := json.Unmarshal(sarifBuf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("unexpected SARIF version/runs: %+v", doc)
	}
	if len(doc.Runs[0].Results) != 1 || doc.Runs[0].Results[0].Level != "error" {
		t.Fatalf("unexpected SARIF results: %+v", doc.Runs[0].Results)
	}

	var ndjsonBuf bytes.Buffer
	nw := NewNDJSONWriter(&ndjsonBuf)
	if err := nw.Write(sampleScanResult(false)); err != nil {
		t.Fatalf("NDJSON write: %v", err)
	}
	if lines := strings.Split(strings.TrimSpace(ndjsonBuf.String()), "\n"); len(lines) != 1 {
		t.Fatalf("expected 1 NDJSON line, got %d", len(lines))
	}
}
