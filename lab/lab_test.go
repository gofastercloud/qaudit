package lab_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gofastercloud/qaudit/lab"
	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/ikev2"
	"github.com/gofastercloud/qaudit/pkg/probers/quicdtls"
)

func TestLabBootAndShutdown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	started := time.Now()
	harness, err := lab.Start(ctx, lab.Config{})
	if err != nil {
		t.Fatalf("lab.Start: %v", err)
	}
	elapsed := time.Since(started)
	if elapsed >= 2*time.Second {
		t.Fatalf("lab boot took %s, expected < 2s", elapsed)
	}

	eps := harness.Endpoints()
	if len(eps) != 12 {
		t.Fatalf("expected 12 endpoints, got %d", len(eps))
	}
	if uris := harness.TargetURIs(); len(uris) != 11 {
		t.Fatalf("expected 11 scannable URIs, got %d", len(uris))
	}

	if err := harness.Close(); err != nil {
		t.Fatalf("harness.Close: %v", err)
	}
}

func TestLabEndToEndScanAndCBOM(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	harness, err := lab.Start(ctx, lab.Config{})
	if err != nil {
		t.Fatalf("lab.Start: %v", err)
	}
	defer harness.Close()

	targets, err := engine.ExpandTargets(ctx, harness.TargetURIs(), nil, nil)
	if err != nil {
		t.Fatalf("ExpandTargets: %v", err)
	}
	if len(targets) != 11 {
		t.Fatalf("expected 11 expanded targets, got %d", len(targets))
	}

	scanner, err := engine.NewScanner(engine.Config{
		Timeout: 2 * time.Second,
		Offline: true,
	})
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}
	defer scanner.Close()

	results := make([]model.ScanResult, 0, len(targets))
	byPort := make(map[uint16]model.ScanResult, len(targets))
	for _, tgt := range targets {
		res := scanner.ScanTarget(ctx, tgt)
		results = append(results, res)
		byPort[tgt.Port] = res
	}

	mustResult := func(name string) model.ScanResult {
		t.Helper()
		ep, ok := harness.Endpoint(name)
		if !ok {
			t.Fatalf("missing endpoint %s", name)
		}
		res, ok := byPort[ep.Port]
		if !ok {
			t.Fatalf("missing scan result for %s (port %d)", name, ep.Port)
		}
		return res
	}

	// 1. ipsec-ikev2-pqc
	if r := mustResult("ipsec-ikev2-pqc"); r.Transcript.IKEv2 == nil {
		t.Fatalf("ipsec-ikev2-pqc: nil IKEv2 transcript")
	} else {
		tx := r.Transcript.IKEv2
		if !slices.ContainsFunc(tx.ADDKEMLKEMSupported, func(s string) bool { return strings.Contains(s, "ML-KEM") }) {
			t.Fatalf("ipsec-ikev2-pqc: expected ML-KEM in ADDKEMLKEMSupported, got %v", tx.ADDKEMLKEMSupported)
		}
		if !tx.FragmentationSupported || !tx.IntermediateSupported || tx.IKEv1AggressiveMode {
			t.Fatalf("ipsec-ikev2-pqc: unexpected flags frag=%v inter=%v aggr=%v", tx.FragmentationSupported, tx.IntermediateSupported, tx.IKEv1AggressiveMode)
		}
	}

	// 2. ipsec-ikev2-classical
	if r := mustResult("ipsec-ikev2-classical"); r.Transcript.IKEv2 == nil {
		t.Fatalf("ipsec-ikev2-classical: nil IKEv2 transcript")
	} else {
		tx := r.Transcript.IKEv2
		if len(tx.ADDKEMLKEMSupported) != 0 {
			t.Fatalf("ipsec-ikev2-classical: expected empty ADDKEMLKEMSupported, got %v", tx.ADDKEMLKEMSupported)
		}
		if len(tx.WeakAlgorithms) == 0 || !tx.IKEv1AggressiveMode {
			t.Fatalf("ipsec-ikev2-classical: expected weak algs and IKEv1 aggressive mode, got %+v", tx)
		}
	}

	// 3. vpn-dtls
	if r := mustResult("vpn-dtls"); r.Transcript.DTLS == nil {
		t.Fatalf("vpn-dtls: nil DTLS transcript")
	} else {
		tx := r.Transcript.DTLS
		if tx.NegotiatedVersion != "DTLS 1.2" || !tx.CookieExchange {
			t.Fatalf("vpn-dtls: unexpected transcript %+v", tx)
		}
	}

	// 4. wireguard-stealth
	wgEP, ok := harness.Endpoint("wireguard-stealth")
	if !ok {
		t.Fatal("missing wireguard-stealth endpoint")
	}
	verifyWireGuardStealth(t, wgEP.Address, harness)

	// 5. ieee20305-der-mtls
	if r := mustResult("ieee20305-der-mtls"); r.Transcript.TLS == nil {
		t.Fatalf("ieee20305-der-mtls: nil TLS transcript")
	} else {
		tx := r.Transcript.TLS
		if !tx.MTLSClientCertRequested || !tx.MTLSClientCertRequired || len(tx.MTLSAcceptableCADNs) == 0 {
			t.Fatalf("ieee20305-der-mtls: expected mTLS client cert request/require/CAs, got %+v", tx)
		}
		if len(tx.Certificates) == 0 || tx.Certificates[0].LFDI == "" || tx.Certificates[0].SFDI == "" || tx.Certificates[0].KeyAlgorithm != "ECDSA" {
			t.Fatalf("ieee20305-der-mtls: expected ECDSA leaf with LFDI/SFDI, got %+v", tx.Certificates)
		}
	}

	// 6. gateway-pqc-tls13
	if r := mustResult("gateway-pqc-tls13"); r.Transcript.TLS == nil {
		t.Fatalf("gateway-pqc-tls13: nil TLS transcript")
	} else {
		tx := r.Transcript.TLS
		if tx.NegotiatedVersion != "TLS 1.3" || tx.NegotiatedGroup != "X25519MLKEM768" {
			t.Fatalf("gateway-pqc-tls13: expected TLS 1.3 + X25519MLKEM768, got ver=%q grp=%q", tx.NegotiatedVersion, tx.NegotiatedGroup)
		}
	}

	// 7. ssh-bastion-pqc
	if r := mustResult("ssh-bastion-pqc"); r.Transcript.SSH == nil {
		t.Fatalf("ssh-bastion-pqc: nil SSH transcript")
	} else {
		tx := r.Transcript.SSH
		if !slices.Contains(tx.PQCKex, "mlkem768x25519-sha256") || !tx.StrictKexSupported || tx.Terrapin != model.TerrapinMitigated {
			t.Fatalf("ssh-bastion-pqc: unexpected transcript %+v", tx)
		}
	}

	// 8. ssh-bastion-classical
	if r := mustResult("ssh-bastion-classical"); r.Transcript.SSH == nil {
		t.Fatalf("ssh-bastion-classical: nil SSH transcript")
	} else {
		tx := r.Transcript.SSH
		if len(tx.PQCKex) != 0 || !slices.Contains(tx.DeprecatedAlgorithms, "diffie-hellman-group14-sha1") || tx.Terrapin != model.TerrapinVulnerable {
			t.Fatalf("ssh-bastion-classical: unexpected transcript %+v", tx)
		}
	}

	// 9. edge-quic-pqc
	if r := mustResult("edge-quic-pqc"); r.Transcript.QUIC == nil {
		t.Fatalf("edge-quic-pqc: nil QUIC transcript")
	} else {
		tx := r.Transcript.QUIC
		if tx.NegotiatedGroup != "X25519MLKEM768" || len(tx.PQCSupportedGroups) == 0 {
			t.Fatalf("edge-quic-pqc: expected X25519MLKEM768 + PQCSupportedGroups, got %+v", tx)
		}
	}

	// 10. mail-starttls-smtp
	if r := mustResult("mail-starttls-smtp"); r.Transcript.TLS == nil {
		t.Fatalf("mail-starttls-smtp: nil TLS transcript")
	} else {
		tx := r.Transcript.TLS
		if tx.StartTLSProtocol != "smtp" || !tx.StartTLSSucceeded || tx.NegotiatedGroup != "X25519MLKEM768" {
			t.Fatalf("mail-starttls-smtp: unexpected transcript %+v", tx)
		}
	}

	// 11. dir-starttls-ldap
	if r := mustResult("dir-starttls-ldap"); r.Transcript.TLS == nil {
		t.Fatalf("dir-starttls-ldap: nil TLS transcript")
	} else {
		tx := r.Transcript.TLS
		if tx.StartTLSProtocol != "ldap" || !tx.StartTLSSucceeded || tx.NegotiatedVersion != "TLS 1.2" {
			t.Fatalf("dir-starttls-ldap: unexpected transcript %+v", tx)
		}
	}

	// 12. legacy-tls10-expiring
	if r := mustResult("legacy-tls10-expiring"); r.Transcript.TLS == nil {
		t.Fatalf("legacy-tls10-expiring: nil TLS transcript")
	} else {
		tx := r.Transcript.TLS
		if tx.NegotiatedVersion != "TLS 1.0" || tx.NegotiatedCipher != "TLS_RSA_WITH_AES_128_CBC_SHA" {
			t.Fatalf("legacy-tls10-expiring: expected TLS 1.0 + TLS_RSA_WITH_AES_128_CBC_SHA, got ver=%q cipher=%q", tx.NegotiatedVersion, tx.NegotiatedCipher)
		}
		if len(tx.WeakSuites) == 0 {
			t.Fatalf("legacy-tls10-expiring: expected WeakSuites to be populated")
		}
		if len(tx.Certificates) == 0 || time.Until(tx.Certificates[0].NotAfter) > 7*24*time.Hour {
			t.Fatalf("legacy-tls10-expiring: expected expiring cert within 7 days, got %+v", tx.Certificates)
		}
	}

	// E2E regression assertions for pure cryptographic findings & default wire-confirmed CVEs
	assertHasRule := func(name string, res model.ScanResult, ruleID string) {
		t.Helper()
		for _, f := range res.Findings {
			if f.RuleID == ruleID {
				return
			}
		}
		t.Fatalf("%s: expected finding %s, got %+v", name, ruleID, res.Findings)
	}
	assertHasCVE := func(name string, res model.ScanResult, cveID string) {
		t.Helper()
		for _, v := range res.Vulnerabilities {
			if v.CVEID == cveID {
				return
			}
		}
		t.Fatalf("%s: expected CVE %s, got %+v", name, cveID, res.Vulnerabilities)
	}

	// Vulnerable / legacy endpoints
	legTLS := mustResult("legacy-tls10-expiring")
	if len(legTLS.Findings) < 3 || model.SeverityRank(legTLS.Summary.MaxSeverity) < model.SeverityRank(model.SeverityHigh) {
		t.Fatalf("legacy-tls10-expiring: expected >= 3 findings and MaxSeverity >= HIGH, got %d (%s)", len(legTLS.Findings), legTLS.Summary.MaxSeverity)
	}
	assertHasRule("legacy-tls10-expiring", legTLS, "TLS-DEPRECATED-PROTOCOL")
	assertHasRule("legacy-tls10-expiring", legTLS, "TLS-WEAK-CIPHER")
	assertHasRule("legacy-tls10-expiring", legTLS, "CERT-EXPIRING-SOON")
	assertHasCVE("legacy-tls10-expiring", legTLS, "CVE-2009-3555")

	ikeClass := mustResult("ipsec-ikev2-classical")
	if len(ikeClass.Findings) < 2 || model.SeverityRank(ikeClass.Summary.MaxSeverity) < model.SeverityRank(model.SeverityHigh) {
		t.Fatalf("ipsec-ikev2-classical: expected >= 2 findings and MaxSeverity >= HIGH, got %d (%s)", len(ikeClass.Findings), ikeClass.Summary.MaxSeverity)
	}
	assertHasRule("ipsec-ikev2-classical", ikeClass, "IKE-AGGRESSIVE-MODE")
	assertHasRule("ipsec-ikev2-classical", ikeClass, "IKEV2-WEAK-ALGORITHMS")

	sshClass := mustResult("ssh-bastion-classical")
	if len(sshClass.Findings) < 2 || model.SeverityRank(sshClass.Summary.MaxSeverity) < model.SeverityRank(model.SeverityHigh) {
		t.Fatalf("ssh-bastion-classical: expected >= 2 findings and MaxSeverity >= HIGH, got %d (%s)", len(sshClass.Findings), sshClass.Summary.MaxSeverity)
	}
	assertHasRule("ssh-bastion-classical", sshClass, "SSH-DEPRECATED-ALGORITHMS")
	assertHasRule("ssh-bastion-classical", sshClass, "TERRAPIN-CVE-2023-48795")
	assertHasCVE("ssh-bastion-classical", sshClass, "CVE-2023-48795")

	// Clean PQC endpoints (zero false positives)
	for _, name := range []string{"gateway-pqc-tls13", "edge-quic-pqc", "ssh-bastion-pqc", "ipsec-ikev2-pqc", "mail-starttls-smtp"} {
		res := mustResult(name)
		if len(res.Findings) != 0 || len(res.Vulnerabilities) != 0 || res.Summary.MaxSeverity != model.SeverityInfo {
			t.Fatalf("%s: expected 0 findings, 0 vulns, INFO; got findings=%+v vulns=%+v maxSev=%s", name, res.Findings, res.Vulnerabilities, res.Summary.MaxSeverity)
		}
	}

	// Classical modern endpoints
	for _, name := range []string{"ieee20305-der-mtls", "dir-starttls-ldap", "vpn-dtls"} {
		res := mustResult(name)
		assertHasRule(name, res, "PQC-CLASSICAL-KEY-EXCHANGE")
		if len(res.Vulnerabilities) != 0 {
			t.Fatalf("%s: expected 0 vulns, got %+v", name, res.Vulnerabilities)
		}
	}

	// CycloneDX 1.7 CBOM verification
	var cbomBuf bytes.Buffer
	if err := governance.WriteCycloneDX17(&cbomBuf, governance.CBOMOptions{}, results...); err != nil {
		t.Fatalf("WriteCycloneDX17: %v", err)
	}
	var bom struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Name             string `json:"name"`
			Type             string `json:"type"`
			CryptoProperties *struct {
				AssetType string `json:"assetType"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(cbomBuf.Bytes(), &bom); err != nil {
		t.Fatalf("unmarshal CBOM: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.7" {
		t.Fatalf("unexpected BOM header: format=%q spec=%q", bom.BOMFormat, bom.SpecVersion)
	}

	rawCBOM := cbomBuf.String()
	for _, proto := range []string{"tls", "quic", "dtls", "ssh", "ikev2"} {
		if !strings.Contains(strings.ToLower(rawCBOM), proto) {
			t.Fatalf("expected %s cryptographic assets in CycloneDX 1.7 CBOM", proto)
		}
	}
}

func verifyWireGuardStealth(t *testing.T, addr string, harness *lab.Lab) {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial wireguard-stealth: %v", err)
	}
	defer conn.Close()

	probes := [][]byte{
		ikev2.BuildIKESAInitPacket(false, true),
		quicdtls.BuildDTLSClientHello(nil),
		[]byte("unauthenticated-wireguard-probe"),
	}
	buf := make([]byte, 512)
	for _, p := range probes {
		if _, err := conn.Write(p); err != nil {
			t.Fatalf("write to wireguard-stealth: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
		if n, err := conn.Read(buf); err == nil {
			t.Fatalf("wireguard-stealth replied with %d bytes; expected silent drop", n)
		}
	}

	// Allow brief scheduling window for UDP read loop to increment atomic counter.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if harness.DroppedPackets() >= uint64(len(probes)) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected DroppedPackets >= %d, got %d", len(probes), harness.DroppedPackets())
}
