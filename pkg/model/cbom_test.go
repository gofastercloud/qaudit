package model_test

import (
	"bytes"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/model"
)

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

func findComponent(bom *cdx.BOM, ref string) (cdx.Component, bool) {
	if bom == nil || bom.Components == nil {
		return cdx.Component{}, false
	}
	for _, c := range *bom.Components {
		if c.BOMRef == ref {
			return c, true
		}
	}
	return cdx.Component{}, false
}

func findDependency(bom *cdx.BOM, ref string) (cdx.Dependency, bool) {
	if bom == nil || bom.Dependencies == nil {
		return cdx.Dependency{}, false
	}
	for _, d := range *bom.Dependencies {
		if d.Ref == ref {
			return d, true
		}
	}
	return cdx.Dependency{}, false
}

func TestBuildCycloneDX_SSHNonWebAlgorithmsAndDeduplication(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	res := model.ScanResult{
		CompletedAt: now,
		Target: model.Target{
			FQDN:      "ssh.example.com",
			IP:        "198.51.100.10",
			Port:      22,
			Transport: model.TransportSSH,
		},
		Transcript: model.ProtocolTranscript{
			SSH: &model.SSHTranscript{
				Banner: "SSH-2.0-OpenSSH_9.9",
				KexAlgorithms: []string{
					"mlkem768x25519-sha256",
					"sntrup761x25519-sha512",
					"curve25519-sha256",
					"ext-info-s",
					"kex-strict-s-v00@openssh.com",
				},
				PQCKex:               []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"},
				HostKeyAlgorithms:    []string{"ssh-ed25519", "rsa-sha2-512"},
				PQCHostKeys:          []string{"ssh-mldsa65"},
				CompositePQCHostKeys: []string{"ssh-mldsa65"},
				EncryptionC2S:        []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
				MACC2S:               []string{"hmac-sha2-256-etm@openssh.com"},
				NegotiatedKex:        "mlkem768x25519-sha256",
				NegotiatedHostKey:    "ssh-ed25519",
				StrictKexSupported:   true,
				Terrapin:             model.TerrapinMitigated,
			},
		},
	}

	bom := model.BuildCycloneDX("0.4.2-test", res)

	// Verify no duplicate BOMRefs across all components.
	seen := make(map[string]int)
	for _, c := range *bom.Components {
		seen[c.BOMRef]++
		if seen[c.BOMRef] > 1 {
			t.Fatalf("duplicate BOMRef %q emitted", c.BOMRef)
		}
	}

	// Verify pseudo-algorithms were skipped.
	for _, forbidden := range []string{"alg:ext-info-s", "alg:kex-strict-s-v00@openssh.com"} {
		if _, ok := findComponent(bom, forbidden); ok {
			t.Errorf("pseudo-algorithm %q should not be emitted as a component", forbidden)
		}
	}

	// Verify expected algorithm components exist.
	for _, wantRef := range []string{
		"alg:mlkem768x25519-sha256",
		"alg:sntrup761x25519-sha512",
		"alg:curve25519-sha256",
		"alg:ssh-ed25519",
		"alg:rsa-sha2-512",
		"alg:ssh-mldsa65",
		"alg:chacha20-poly1305@openssh.com",
		"alg:aes256-gcm@openssh.com",
		"alg:hmac-sha2-256-etm@openssh.com",
	} {
		if _, ok := findComponent(bom, wantRef); !ok {
			t.Errorf("expected algorithm component %q missing", wantRef)
		}
	}

	protoRef := "protocol:ssh:ssh.example.com:22"
	protoComp, ok := findComponent(bom, protoRef)
	if !ok {
		t.Fatalf("missing SSH protocol component %q", protoRef)
	}
	pm := propMap(protoComp.Properties)
	if pm["qaudit:ssh:negotiated_kex"] != "mlkem768x25519-sha256" {
		t.Errorf("qaudit:ssh:negotiated_kex = %q, want mlkem768x25519-sha256", pm["qaudit:ssh:negotiated_kex"])
	}
	if pm["qaudit:ssh:negotiated_host_key"] != "ssh-ed25519" {
		t.Errorf("qaudit:ssh:negotiated_host_key = %q, want ssh-ed25519", pm["qaudit:ssh:negotiated_host_key"])
	}

	pp := protoComp.CryptoProperties.ProtocolProperties
	if pp.RelatedCryptographicAssets == nil || len(*pp.RelatedCryptographicAssets) == 0 {
		t.Fatalf("expected non-empty RelatedCryptographicAssets on SSH protocol component")
	}
	assetRefs := make(map[string]int)
	for _, a := range *pp.RelatedCryptographicAssets {
		assetRefs[a.Ref]++
		if assetRefs[a.Ref] > 1 {
			t.Errorf("duplicate RelatedCryptographicAsset ref %q", a.Ref)
		}
	}
	if assetRefs["alg:mlkem768x25519-sha256"] != 1 || assetRefs["alg:hmac-sha2-256-etm@openssh.com"] != 1 {
		t.Errorf("expected KEX and MAC refs in RelatedCryptographicAssets, got %v", assetRefs)
	}

	dep, ok := findDependency(bom, protoRef)
	if !ok {
		t.Fatalf("missing dependency entry for %q", protoRef)
	}
	if dep.Dependencies == nil || len(*dep.Dependencies) != 2 {
		t.Fatalf("expected 2 negotiated dependsOn entries (kex + host key), got %v", dep.Dependencies)
	}
}

func TestBuildCycloneDX_SMTPEgressBlockedNotLegacyOrCleartext(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		res  model.ScanResult
	}{
		{
			name: "result_level_egress_blocked",
			res: model.ScanResult{
				CompletedAt: now,
				ProbeStatus: model.ProbeStatusEgressBlocked,
				Target: model.Target{
					FQDN:      "mx1.example.com",
					IP:        "198.51.100.25",
					Port:      25,
					Transport: model.TransportTLS,
				},
				Transcript: model.ProtocolTranscript{
					TLS: &model.TLSTranscript{
						StartTLSProtocol:  "smtp",
						StartTLSSucceeded: false,
					},
				},
			},
		},
		{
			name: "transcript_level_egress_blocked",
			res: model.ScanResult{
				CompletedAt: now,
				Target: model.Target{
					FQDN:      "mx2.example.com",
					IP:        "198.51.100.26",
					Port:      25,
					Transport: model.TransportTLS,
				},
				Transcript: model.ProtocolTranscript{
					TLS: &model.TLSTranscript{
						ProbeStatus:       model.ProbeStatusEgressBlocked,
						StartTLSProtocol:  "smtp",
						StartTLSSucceeded: false,
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bom := model.BuildCycloneDX("0.4.2-test", tc.res)
			protoRef := "protocol:tls:" + tc.res.Target.FQDN + ":25"
			comp, ok := findComponent(bom, protoRef)
			if !ok {
				t.Fatalf("missing TLS protocol component %q", protoRef)
			}
			pm := propMap(comp.Properties)
			if pm["qaudit:probe:status"] != "egress_blocked" {
				t.Errorf("qaudit:probe:status = %q, want egress_blocked", pm["qaudit:probe:status"])
			}
			if _, hasLegacy := pm["qaudit:transport:legacy_or_cleartext"]; hasLegacy {
				t.Errorf("egress_blocked port 25 must NOT emit qaudit:transport:legacy_or_cleartext")
			}
			if pm["qaudit:service:protocol"] != "smtp" {
				t.Errorf("qaudit:service:protocol = %q, want smtp", pm["qaudit:service:protocol"])
			}
		})
	}
}

func TestBuildCycloneDX_IKEv2AlgorithmsAndProperties(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	res := model.ScanResult{
		CompletedAt: now,
		Target: model.Target{
			FQDN:      "vpn.example.com",
			IP:        "198.51.100.60",
			Port:      4500,
			Transport: model.TransportIKEv2,
		},
		Transcript: model.ProtocolTranscript{
			IKEv2: &model.IKEv2Transcript{
				NATTDPort4500:           true,
				SelectedProposal:        "ENCR_AES_GCM_16_256/PRF_HMAC_SHA2_256/MODP_2048",
				DHGroups:                []string{"MODP_2048", "ECP_256"},
				ClassicalAcceptedGroups: []string{"ECP_256", "MODP_2048"},
				ADDKEMLKEMSupported:     []string{"ML-KEM-768"},
				EncryptionAlgorithms:    []string{"ENCR_AES_GCM_16_256"},
				PRFAlgorithms:           []string{"PRF_HMAC_SHA2_256"},
				IntegrityAlgorithms:     []string{"AUTH_HMAC_SHA2_256_128"},
			},
		},
	}

	bom := model.BuildCycloneDX("0.4.2-test", res)
	protoRef := "protocol:ikev2:vpn.example.com:4500"
	comp, ok := findComponent(bom, protoRef)
	if !ok {
		t.Fatalf("missing IKEv2 protocol component %q", protoRef)
	}
	pm := propMap(comp.Properties)
	if pm["qaudit:ikev2:natt_4500"] != "true" {
		t.Errorf("qaudit:ikev2:natt_4500 = %q, want true", pm["qaudit:ikev2:natt_4500"])
	}
	if pm["qaudit:ikev2:selected_proposal"] == "" {
		t.Errorf("expected qaudit:ikev2:selected_proposal property")
	}

	for _, wantRef := range []string{
		"alg:MODP_2048",
		"alg:ECP_256",
		"alg:ML-KEM-768",
		"alg:ENCR_AES_GCM_16_256",
		"alg:PRF_HMAC_SHA2_256",
		"alg:AUTH_HMAC_SHA2_256_128",
	} {
		if _, ok := findComponent(bom, wantRef); !ok {
			t.Errorf("expected IKEv2 algorithm component %q missing", wantRef)
		}
	}

	dep, ok := findDependency(bom, protoRef)
	if !ok || dep.Provides == nil || len(*dep.Provides) != 6 {
		t.Fatalf("expected 6 deduplicated provides entries for IKEv2, got %+v", dep)
	}
}

func TestWriteCycloneDX_DeterministicJSON(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	res := model.ScanResult{
		CompletedAt: now,
		Target: model.Target{
			FQDN:      "ssh.example.com",
			IP:        "198.51.100.10",
			Port:      22,
			Transport: model.TransportSSH,
		},
		Transcript: model.ProtocolTranscript{
			SSH: &model.SSHTranscript{
				Banner:            "SSH-2.0-OpenSSH_9.9",
				KexAlgorithms:     []string{"mlkem768x25519-sha256", "curve25519-sha256"},
				HostKeyAlgorithms: []string{"ssh-ed25519"},
				NegotiatedKex:     "mlkem768x25519-sha256",
				NegotiatedHostKey: "ssh-ed25519",
			},
		},
	}

	var buf1, buf2 bytes.Buffer
	if err := model.WriteCycloneDX(&buf1, "0.4.2-test", res); err != nil {
		t.Fatalf("WriteCycloneDX 1 error = %v", err)
	}
	if err := model.WriteCycloneDX(&buf2, "0.4.2-test", res); err != nil {
		t.Fatalf("WriteCycloneDX 2 error = %v", err)
	}
	if !bytes.Equal(buf1.Bytes(), buf2.Bytes()) {
		t.Fatalf("WriteCycloneDX output is not deterministic across two calls")
	}
}
