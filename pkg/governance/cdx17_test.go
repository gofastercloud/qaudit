package governance_test

import (
	"bytes"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
)

func buildNonWebPerimeterResults(now time.Time) []model.ScanResult {
	sshRes := model.ScanResult{
		CompletedAt: now,
		ProbeStatus: model.ProbeStatusOK,
		Target: model.Target{
			FQDN:      "bastion.example.com",
			IP:        "198.51.100.22",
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
				PQCKex:             []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512"},
				HostKeyAlgorithms:  []string{"ssh-ed25519"},
				EncryptionC2S:      []string{"chacha20-poly1305@openssh.com"},
				MACC2S:             []string{"hmac-sha2-256-etm@openssh.com"},
				NegotiatedKex:      "mlkem768x25519-sha256",
				NegotiatedHostKey:  "ssh-ed25519",
				StrictKexSupported: true,
				Terrapin:           model.TerrapinMitigated,
			},
		},
	}

	smtpStartTLS := model.ScanResult{
		CompletedAt: now,
		ProbeStatus: model.ProbeStatusOK,
		Target: model.Target{
			FQDN:      "smtp.example.com",
			IP:        "198.51.100.25",
			Port:      587,
			Transport: model.TransportTLS,
		},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				ProbeStatus:       model.ProbeStatusOK,
				StartTLSProtocol:  "smtp",
				StartTLSSucceeded: true,
				NegotiatedVersion: "TLS 1.3",
				SupportedVersions: []string{"TLS 1.3"},
				NegotiatedCipher:  "TLS_AES_256_GCM_SHA384",
				NegotiatedGroup:   "X25519MLKEM768",
				Certificates: []model.CertInfo{
					{
						Index:              0,
						SHA256:             "1111111111111111111111111111111111111111111111111111111111111111",
						SPKISHA256:         "2222222222222222222222222222222222222222222222222222222222222222",
						Subject:            "CN=smtp.example.com",
						Issuer:             "CN=Example Mail CA",
						SerialNumber:       "101",
						KeyAlgorithm:       "ECDSA",
						Curve:              "P-256",
						KeyBits:            256,
						SignatureAlgorithm: "ECDSA-SHA256",
						NotBefore:          now.Add(-24 * time.Hour),
						NotAfter:           now.Add(90 * 24 * time.Hour),
					},
					{
						Index:              1,
						SHA256:             "3333333333333333333333333333333333333333333333333333333333333333",
						SPKISHA256:         "4444444444444444444444444444444444444444444444444444444444444444",
						Subject:            "CN=Example Mail CA",
						Issuer:             "CN=Example Root CA",
						SerialNumber:       "100",
						KeyAlgorithm:       "ECDSA",
						Curve:              "P-384",
						KeyBits:            384,
						SignatureAlgorithm: "ECDSA-SHA384",
						IsCA:               true,
						NotBefore:          now.Add(-48 * time.Hour),
						NotAfter:           now.Add(365 * 24 * time.Hour),
					},
				},
			},
		},
	}

	smtpsRes := model.ScanResult{
		CompletedAt: now,
		ProbeStatus: model.ProbeStatusOK,
		Target: model.Target{
			FQDN:      "smtps.example.com",
			IP:        "198.51.100.26",
			Port:      465,
			Transport: model.TransportTLS,
		},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				ProbeStatus:       model.ProbeStatusOK,
				NegotiatedVersion: "TLS 1.3",
				SupportedVersions: []string{"TLS 1.3"},
				NegotiatedCipher:  "TLS_AES_128_GCM_SHA256",
				NegotiatedGroup:   "X25519",
				Certificates: []model.CertInfo{
					{
						Index:              0,
						SHA256:             "5555555555555555555555555555555555555555555555555555555555555555",
						SPKISHA256:         "6666666666666666666666666666666666666666666666666666666666666666",
						Subject:            "CN=smtps.example.com",
						Issuer:             "CN=Example Mail CA",
						SerialNumber:       "201",
						KeyAlgorithm:       "ECDSA",
						Curve:              "P-256",
						KeyBits:            256,
						SignatureAlgorithm: "ECDSA-SHA256",
						NotBefore:          now.Add(-24 * time.Hour),
						NotAfter:           now.Add(90 * 24 * time.Hour),
					},
				},
			},
		},
	}

	blockedPort25 := model.ScanResult{
		CompletedAt: now,
		ProbeStatus: model.ProbeStatusEgressBlocked,
		Target: model.Target{
			FQDN:      "mx.example.com",
			IP:        "198.51.100.27",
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
	}

	ikeRes := model.ScanResult{
		CompletedAt: now,
		ProbeStatus: model.ProbeStatusOK,
		Target: model.Target{
			FQDN:      "vpn.example.com",
			IP:        "198.51.100.60",
			Port:      4500,
			Transport: model.TransportIKEv2,
		},
		Transcript: model.ProtocolTranscript{
			IKEv2: &model.IKEv2Transcript{
				NATTDPort4500:        true,
				SelectedProposal:     "ENCR_AES_GCM_16_256/PRF_HMAC_SHA2_256/MODP_2048",
				DHGroups:             []string{"MODP_2048"},
				ADDKEMLKEMSupported:  []string{"ML-KEM-768"},
				EncryptionAlgorithms: []string{"ENCR_AES_GCM_16_256"},
				PRFAlgorithms:        []string{"PRF_HMAC_SHA2_256"},
				IntegrityAlgorithms:  []string{"AUTH_HMAC_SHA2_256_128"},
			},
		},
	}

	return []model.ScanResult{sshRes, smtpStartTLS, smtpsRes, blockedPort25, ikeRes}
}

func TestBuildCycloneDX17_NonWebPerimeterProtocols_ValidAndDeterministic(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	results := buildNonWebPerimeterResults(now)
	opts := governance.CBOMOptions{
		ToolVersion: "0.4.2-test",
		TLP:         cdx.TLPClassificationClear,
	}

	var buf1, buf2 bytes.Buffer
	if err := governance.WriteCycloneDX17(&buf1, opts, results...); err != nil {
		t.Fatalf("WriteCycloneDX17 call 1 error = %v", err)
	}
	if err := governance.WriteCycloneDX17(&buf2, opts, results...); err != nil {
		t.Fatalf("WriteCycloneDX17 call 2 error = %v", err)
	}

	if !bytes.Equal(buf1.Bytes(), buf2.Bytes()) {
		t.Fatalf("WriteCycloneDX17 produced non-deterministic JSON across two calls")
	}

	if err := governance.ValidateCycloneDX17JSON(buf1.Bytes()); err != nil {
		t.Fatalf("ValidateCycloneDX17JSON failed:\n%v", err)
	}

	bom := governance.BuildCycloneDX17(opts, results...)
	if bom.Components == nil {
		t.Fatal("expected non-nil BOM Components")
	}

	compsByRef := make(map[string]cdx.Component)
	for _, c := range *bom.Components {
		compsByRef[c.BOMRef] = c
	}

	// Verify SMTP STARTTLS (587)
	smtpComp, ok := compsByRef["protocol:tls:smtp.example.com:587"]
	if !ok {
		t.Fatal("missing SMTP STARTTLS component")
	}
	smtpProps := propsToMap(smtpComp.Properties)
	if smtpProps["qaudit:tls:starttls_protocol"] != "smtp" ||
		smtpProps["qaudit:tls:starttls_succeeded"] != "true" ||
		smtpProps["qaudit:probe:status"] != "ok" ||
		smtpProps["qaudit:service:protocol"] != "smtp" {
		t.Errorf("unexpected SMTP STARTTLS properties: %+v", smtpProps)
	}
	if _, ok := compsByRef["cert:smtp.example.com:587:1111111111111111111111111111111111111111111111111111111111111111:0"]; !ok {
		t.Errorf("missing SMTP leaf certificate component")
	}
	if _, ok := compsByRef["cert:smtp.example.com:587:3333333333333333333333333333333333333333333333333333333333333333:1"]; !ok {
		t.Errorf("missing SMTP intermediate certificate component")
	}

	// Verify implicit SMTPS (465)
	smtpsComp, ok := compsByRef["protocol:tls:smtps.example.com:465"]
	if !ok {
		t.Fatal("missing SMTPS component")
	}
	smtpsProps := propsToMap(smtpsComp.Properties)
	if smtpsProps["qaudit:service:protocol"] != "smtps" {
		t.Errorf("qaudit:service:protocol = %q, want smtps", smtpsProps["qaudit:service:protocol"])
	}

	// Verify blocked port 25
	blockedComp, ok := compsByRef["protocol:tls:mx.example.com:25"]
	if !ok {
		t.Fatal("missing blocked port 25 component")
	}
	blockedProps := propsToMap(blockedComp.Properties)
	if blockedProps["qaudit:probe:status"] != "egress_blocked" {
		t.Errorf("qaudit:probe:status = %q, want egress_blocked", blockedProps["qaudit:probe:status"])
	}
	if _, hasLegacy := blockedProps["qaudit:transport:legacy_or_cleartext"]; hasLegacy {
		t.Errorf("blocked port 25 must not be flagged as legacy_or_cleartext")
	}

	// Verify SSH & IKEv2
	sshComp, ok := compsByRef["protocol:ssh:bastion.example.com:22"]
	if !ok {
		t.Fatal("missing SSH component")
	}
	sshProps := propsToMap(sshComp.Properties)
	if sshProps["qaudit:ssh:negotiated_kex"] != "mlkem768x25519-sha256" || sshProps["qaudit:ssh:negotiated_host_key"] != "ssh-ed25519" {
		t.Errorf("unexpected SSH negotiated properties: %+v", sshProps)
	}

	ikeComp, ok := compsByRef["protocol:ikev2:vpn.example.com:4500"]
	if !ok {
		t.Fatal("missing IKEv2 component")
	}
	ikeProps := propsToMap(ikeComp.Properties)
	if ikeProps["qaudit:ikev2:natt_4500"] != "true" || ikeProps["qaudit:ikev2:selected_proposal"] == "" {
		t.Errorf("unexpected IKEv2 properties: %+v", ikeProps)
	}
}

func TestBuildCycloneDX17_PQCCompleteness(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	res := model.ScanResult{
		Target:      model.Target{IP: "203.0.113.20", FQDN: "pqc.example.com", Port: 443, Transport: model.TransportTLS},
		ProbeStatus: model.ProbeStatusOK,
		CompletedAt: now,
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				ProbeStatus:           model.ProbeStatusOK,
				NegotiatedVersion:     "TLS 1.3",
				NegotiatedCipher:      "TLS_AES_256_GCM_SHA384",
				NegotiatedGroup:       "X25519MLKEM768",
				PQCSupportedGroups:    []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"},
				PureMLKEMGroups:       []string{"MLKEM512", "MLKEM768", "MLKEM1024"},
				MLDSASignatureSchemes: []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"},
				Certificates: []model.CertInfo{
					{
						Index:              0,
						Subject:            "CN=slh.example.com",
						Issuer:             "CN=slh-ca.example.com",
						KeyAlgorithm:       "SLH-DSA-SHA2-128s",
						SignatureAlgorithm: "SLH-DSA-SHA2-256f",
						SPKISHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
						SHA256:             "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
						NotBefore:          now.Add(-time.Hour),
						NotAfter:           now.Add(24 * time.Hour),
					},
					{
						Index:              1,
						Subject:            "CN=slh-ca.example.com",
						Issuer:             "CN=slh-ca.example.com",
						KeyAlgorithm:       "SLH-DSA-SHAKE-192f",
						SignatureAlgorithm: "HashSLH-DSA-SHA2-128s-with-SHA256",
						SPKISHA256:         "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
						SHA256:             "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
						NotBefore:          now.Add(-time.Hour),
						NotAfter:           now.Add(24 * time.Hour),
					},
				},
			},
		},
	}

	var buf bytes.Buffer
	opts := governance.CBOMOptions{ToolVersion: "0.4.3-test", TLP: cdx.TLPClassificationClear}
	if err := governance.WriteCycloneDX17(&buf, opts, res); err != nil {
		t.Fatalf("WriteCycloneDX17 error = %v", err)
	}
	if err := governance.ValidateCycloneDX17JSON(buf.Bytes()); err != nil {
		t.Fatalf("ValidateCycloneDX17JSON failed:\n%v", err)
	}

	bom := governance.BuildCycloneDX17(opts, res)
	compsByRef := make(map[string]cdx.Component)
	for _, c := range *bom.Components {
		compsByRef[c.BOMRef] = c
	}

	wantLevels := map[string]struct {
		family string
		level  int
	}{
		"alg:MLKEM512":                          {"ML-KEM", 1},
		"alg:MLKEM768":                          {"ML-KEM", 3},
		"alg:MLKEM1024":                         {"ML-KEM", 5},
		"alg:ML-DSA-44":                         {"ML-DSA", 1},
		"alg:ML-DSA-65":                         {"ML-DSA", 3},
		"alg:ML-DSA-87":                         {"ML-DSA", 5},
		"alg:SLH-DSA-SHA2-128s":                 {"SLH-DSA", 1},
		"alg:SLH-DSA-SHAKE-192f":                {"SLH-DSA", 3},
		"alg:SLH-DSA-SHA2-256f":                 {"SLH-DSA", 5},
		"alg:HashSLH-DSA-SHA2-128s-with-SHA256": {"SLH-DSA", 1},
	}
	for ref, want := range wantLevels {
		c, ok := compsByRef[ref]
		if !ok {
			t.Fatalf("missing CBOM component %s", ref)
		}
		ap := c.CryptoProperties.AlgorithmProperties
		if ap.AlgorithmFamily != want.family {
			t.Errorf("%s AlgorithmFamily = %q, want %q", ref, ap.AlgorithmFamily, want.family)
		}
		if ap.NistQuantumSecurityLevel == nil || *ap.NistQuantumSecurityLevel != want.level {
			t.Errorf("%s NistQuantumSecurityLevel = %v, want %d", ref, ap.NistQuantumSecurityLevel, want.level)
		}
	}
}

func propsToMap(props *[]cdx.Property) map[string]string {
	m := make(map[string]string)
	if props == nil {
		return m
	}
	for _, p := range *props {
		m[p.Name] = p.Value
	}
	return m
}
