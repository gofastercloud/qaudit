package model

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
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

func TestBuildCycloneDX_MTLSAndServiceRole(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	resTLS := ScanResult{
		Target: Target{
			IP:        "203.0.113.50",
			FQDN:      "b2b.aemo.example.au",
			Port:      443,
			Transport: TransportTLS,
			Tags:      map[string]string{"service_role": "AEMO_MARKET_B2B_GATEWAY"},
		},
		Transcript: ProtocolTranscript{
			TLS: &TLSTranscript{
				NegotiatedVersion:       "TLS 1.3",
				NegotiatedCipher:        "TLS_AES_256_GCM_SHA384",
				NegotiatedCipherID:      0x1302,
				NegotiatedGroup:         "X25519",
				MTLSClientCertRequested: true,
				MTLSClientCertRequired:  true,
				MTLSPostHandshakeAuth:   true,
				MTLSAcceptableCADNs:     []string{"CN=AEMO B2B Root CA,O=AEMO,C=AU", "CN=corp.local CA"},
				MTLSClientSigAlgs:       []string{"ecdsa_secp256r1_sha256", "rsa_pkcs1_sha1"},
				MTLSInternalCADisclosed: true,
				Certificates: []CertInfo{
					{
						Index:              0,
						SHA256:             "aaaa",
						SPKISHA256:         "bbbb",
						Subject:            "CN=b2b.aemo.example.au",
						Issuer:             "CN=AEMO B2B Root CA,O=AEMO,C=AU",
						NotBefore:          now.Add(-time.Hour),
						NotAfter:           now.Add(24 * time.Hour),
						KeyAlgorithm:       "ECDSA",
						KeyBits:            256,
						Curve:              "P-256",
						SignatureAlgorithm: "ECDSA-SHA256",
					},
				},
			},
		},
	}

	resSSH := ScanResult{
		Target: Target{
			IP:        "203.0.113.51",
			FQDN:      "bastion.example.au",
			Port:      22,
			Transport: TransportSSH,
			Tags:      map[string]string{"service_role": "OT_JUMP_HOST"},
		},
		Transcript: ProtocolTranscript{
			SSH: &SSHTranscript{
				Banner:        "SSH-1.99-OpenSSH_7.4",
				SSH1Supported: true,
				Terrapin:      TerrapinNotAffected,
			},
		},
	}

	resDTLS := ScanResult{
		Target: Target{
			IP:        "203.0.113.52",
			FQDN:      "dtls.example.au",
			Port:      4433,
			Transport: TransportDTLS,
			Tags:      map[string]string{"service_role": "SCADA_TELEMETRY"},
		},
		Transcript: ProtocolTranscript{
			DTLS: &DTLSTranscript{
				NegotiatedVersion: "DTLS 1.2",
			},
		},
	}

	bom := BuildCycloneDX("0.2.1-test", resTLS, resSSH, resDTLS)
	if bom.Components == nil {
		t.Fatalf("expected non-nil BOM components")
	}

	var foundTLSProto, foundSSHProto, foundDTLSProto, foundLeafCert bool
	for _, c := range *bom.Components {
		if c.CryptoProperties == nil {
			continue
		}
		// Ensure classical MTLSClientSigAlgs are NOT emitted as standalone algorithm components.
		if c.CryptoProperties.AssetType == cdx.CryptoAssetTypeAlgorithm {
			if c.Name == "ecdsa_secp256r1_sha256" || c.Name == "rsa_pkcs1_sha1" {
				t.Fatalf("unexpected standalone algorithm component for client sig alg %q", c.Name)
			}
		}
		switch c.BOMRef {
		case "protocol:tls:b2b.aemo.example.au:443":
			foundTLSProto = true
			pm := propMap(c.Properties)
			wantProps := map[string]string{
				"qaudit:endpoint:service_role":          "AEMO_MARKET_B2B_GATEWAY",
				"qaudit:mtls:client_cert_requested":     "true",
				"qaudit:mtls:client_cert_required":      "true",
				"qaudit:tls:mtls_post_handshake_auth":   "true",
				"qaudit:mtls:acceptable_ca_dns":         "CN=AEMO B2B Root CA,O=AEMO,C=AU | CN=corp.local CA",
				"qaudit:mtls:client_sig_algs":           "ecdsa_secp256r1_sha256,rsa_pkcs1_sha1",
				"qaudit:tls:mtls_internal_ca_disclosed": "true",
			}
			for k, want := range wantProps {
				if pm[k] != want {
					t.Errorf("TLS property %q = %q, want %q", k, pm[k], want)
				}
			}
		case "protocol:ssh:bastion.example.au:22":
			foundSSHProto = true
			pm := propMap(c.Properties)
			if pm["qaudit:endpoint:service_role"] != "OT_JUMP_HOST" {
				t.Errorf("SSH service_role = %q, want OT_JUMP_HOST", pm["qaudit:endpoint:service_role"])
			}
			if pm["qaudit:ssh:ssh1_supported"] != "true" {
				t.Errorf("SSH ssh1_supported = %q, want true", pm["qaudit:ssh:ssh1_supported"])
			}
		case "protocol:dtls:dtls.example.au:4433":
			foundDTLSProto = true
			pm := propMap(c.Properties)
			if pm["qaudit:endpoint:service_role"] != "SCADA_TELEMETRY" {
				t.Errorf("DTLS service_role = %q, want SCADA_TELEMETRY", pm["qaudit:endpoint:service_role"])
			}
		}
		if c.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate && c.CryptoProperties.CertificateProperties != nil {
			foundLeafCert = true
			exts := c.CryptoProperties.CertificateProperties.CertificateExtensions
			if exts == nil {
				t.Fatalf("expected non-nil CertificateExtensions on TLS leaf cert")
			}
			custom := make(map[string]string)
			for _, ext := range *exts {
				if ext.Custom != nil {
					custom[ext.Custom.Name] = ext.Custom.Value
				}
			}
			if custom["qaudit:tls:certificate_authorities"] != "CN=AEMO B2B Root CA,O=AEMO,C=AU | CN=corp.local CA" {
				t.Errorf("unexpected custom cert ext certificate_authorities: %q", custom["qaudit:tls:certificate_authorities"])
			}
			if custom["qaudit:tls:client_signature_algorithms"] != "ecdsa_secp256r1_sha256,rsa_pkcs1_sha1" {
				t.Errorf("unexpected custom cert ext client_signature_algorithms: %q", custom["qaudit:tls:client_signature_algorithms"])
			}
		}
	}

	if !foundTLSProto || !foundSSHProto || !foundDTLSProto || !foundLeafCert {
		t.Fatalf("missing expected components: tls=%v ssh=%v dtls=%v leafCert=%v", foundTLSProto, foundSSHProto, foundDTLSProto, foundLeafCert)
	}
}

func TestBuildCycloneDX_2030ReadinessLegacyTelemetryAndCoalesce(t *testing.T) {
	resPQC := ScanResult{
		Target:        Target{IP: "192.0.2.10", FQDN: "pqc.example.com", Port: 443, Transport: TransportTLS},
		CoalescedFrom: "anchor.example.com:443",
		Transcript: ProtocolTranscript{
			TLS: &TLSTranscript{
				NegotiatedVersion:     "TLS 1.3",
				NegotiatedCipher:      "TLS_AES_256_GCM_SHA384",
				NegotiatedGroup:       "X25519MLKEM768",
				PQCSupportedGroups:    []string{"X25519MLKEM768", "SecP384r1MLKEM1024"},
				MLDSASignatureSchemes: []string{"ML-DSA-87"},
			},
		},
		Summary: ScanSummary{
			Telemetry: &ScanTelemetry{
				ResolveDurationMs:  5,
				CoalesceDurationMs: 12,
				ProbeDurationMs:    40,
				CBOMEmitDurationMs: 3,
				TotalDurationMs:    60,
				P50HandshakeMs:     8,
				P95HandshakeMs:     15,
				CoalescedHits:      2,
			},
		},
	}
	resLegacy := ScanResult{
		Target: Target{IP: "192.0.2.11", FQDN: "smtp.example.com", Port: 25, Transport: TransportTLS, StartTLS: "smtp"},
		Transcript: ProtocolTranscript{
			TLS: &TLSTranscript{
				NegotiatedVersion: "TLS 1.0",
				StartTLSProtocol:  "smtp",
				StartTLSSucceeded: false,
			},
		},
	}

	bom := BuildCycloneDX("0.4.0-test", resPQC, resLegacy)
	metaMap := propMap(bom.Metadata.Properties)
	if metaMap["qaudit:telemetry:coalesced_hits"] != "2" || metaMap["qaudit:telemetry:p95_handshake_ms"] != "15" {
		t.Fatalf("unexpected telemetry metadata properties: %+v", metaMap)
	}

	var pqcProps, legacyProps map[string]string
	for _, c := range *bom.Components {
		switch c.BOMRef {
		case "protocol:tls:pqc.example.com:443":
			pqcProps = propMap(c.Properties)
		case "protocol:tls:smtp.example.com:25":
			legacyProps = propMap(c.Properties)
		}
	}
	if pqcProps["qaudit:pqc:mlkem1024_ready"] != "true" ||
		pqcProps["qaudit:pqc:mldsa87_ready"] != "true" ||
		pqcProps["qaudit:pqc:hybrid_kex_negotiated"] != "true" ||
		pqcProps["qaudit:scan:coalesced_from"] != "anchor.example.com:443" {
		t.Fatalf("unexpected PQC/coalesce properties: %+v", pqcProps)
	}
	if legacyProps["qaudit:transport:legacy_or_cleartext"] != "true" {
		t.Fatalf("expected legacy_or_cleartext=true, got %+v", legacyProps)
	}

	var foundDep bool
	for _, d := range *bom.Dependencies {
		if d.Ref == "protocol:tls:pqc.example.com:443" {
			foundDep = true
			if d.Dependencies == nil || !slicesContains(*d.Dependencies, "alg:X25519MLKEM768") {
				t.Fatalf("expected negotiated hybrid in dependsOn, got %v", d.Dependencies)
			}
			if d.Provides == nil || !slicesContains(*d.Provides, "alg:SecP384r1MLKEM1024") || !slicesContains(*d.Provides, "alg:ML-DSA-87") {
				t.Fatalf("expected Level-5 KEM and ML-DSA-87 in provides, got %v", d.Provides)
			}
		}
	}
	if !foundDep {
		t.Fatalf("missing dependency entry for protocol:tls:pqc.example.com:443")
	}
}

func slicesContains(s []string, v string) bool {
	for _, item := range s {
		if item == v {
			return true
		}
	}
	return false
}

func propMap(props *[]cdx.Property) map[string]string {
	m := make(map[string]string)
	if props == nil {
		return m
	}
	for _, p := range *props {
		m[p.Name] = p.Value
	}
	return m
}
