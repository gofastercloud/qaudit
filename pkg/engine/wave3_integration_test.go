package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
)

// buildSyntheticCompositeDER creates a minimal valid X.509 DER certificate whose
// SubjectPublicKeyInfo carries the given RFC 10073 Composite ML-DSA OID.
func buildSyntheticCompositeDER(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	type algID struct {
		Algorithm asn1.ObjectIdentifier
	}
	type spki struct {
		Algorithm algID
		PublicKey asn1.BitString
	}
	type tbs struct {
		Version      int `asn1:"explicit,tag:0,default:0"`
		SerialNumber *big.Int
		Signature    algID
		Issuer       pkix.Name
		Validity     struct {
			NotBefore, NotAfter time.Time
		}
		Subject pkix.Name
		SPKI    spki
	}
	type cert struct {
		TBS       tbs
		SigAlg    algID
		Signature asn1.BitString
	}

	now := time.Now().UTC().Truncate(time.Second)
	c := cert{
		TBS: tbs{
			Version:      2,
			SerialNumber: big.NewInt(42),
			Signature:    algID{Algorithm: oid},
			Issuer:       pkix.Name{CommonName: "composite-ca.example"},
			Validity: struct {
				NotBefore, NotAfter time.Time
			}{
				NotBefore: now.Add(-24 * time.Hour),
				NotAfter:  now.Add(30 * 24 * time.Hour),
			},
			Subject: pkix.Name{CommonName: "composite.example"},
			SPKI: spki{
				Algorithm: algID{Algorithm: oid},
				PublicKey: asn1.BitString{Bytes: make([]byte, 64), BitLength: 64 * 8},
			},
		},
		SigAlg:    algID{Algorithm: oid},
		Signature: asn1.BitString{Bytes: []byte{0x01, 0x02}, BitLength: 16},
	}
	der, err := asn1.Marshal(c)
	if err != nil {
		t.Fatalf("asn1.Marshal synthetic composite cert: %v", err)
	}
	return der
}

func TestWave3_CompositeMLDSACBOMAndDependsOn(t *testing.T) {
	// OID 1.3.6.1.5.5.7.6.45 = MLDSA65-ECDSA-P256-SHA512
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 45}
	der := buildSyntheticCompositeDER(t, oid)

	tgt := model.Target{IP: "127.0.0.1", Port: 443, FQDN: "composite.example", Transport: model.TransportTLS}
	tlsTx := &model.TLSTranscript{
		NegotiatedVersion: "TLS 1.3",
		NegotiatedCipher:  "TLS_AES_256_GCM_SHA384",
		NegotiatedGroup:   "X25519MLKEM768",
		Certificates: []model.CertInfo{
			{
				Index:        0,
				SHA256:       "deadbeef",
				SPKISHA256:   "cafebabe",
				Subject:      "CN=composite.example",
				Issuer:       "CN=composite-ca.example",
				PKIScope:     string(pki.ScopePrivatePKI),
				KeyAlgorithm: "MLDSA65-ECDSA-P256-SHA512",
				RawDER:       der,
			},
		},
	}

	_ = enrichAndEvaluatePKI(tgt, tlsTx)
	if tlsTx.Certificates[0].Composite == nil {
		t.Fatal("expected CompositeAlgorithmInfo to be populated by enrichAndEvaluatePKI")
	}
	if tlsTx.Certificates[0].Composite.CombinerName != "MLDSA65-ECDSA-P256-SHA512" {
		t.Fatalf("unexpected CombinerName: %q", tlsTx.Certificates[0].Composite.CombinerName)
	}

	res := model.ScanResult{
		Target: tgt,
		Transcript: model.ProtocolTranscript{
			TLS: tlsTx,
		},
	}
	bom := model.BuildCycloneDX("0.4.0", res)
	if bom.SpecVersion != cdx.SpecVersion1_7 {
		t.Fatalf("expected CycloneDX 1.7, got %v", bom.SpecVersion)
	}

	var foundCombiner bool
	compRefs := make(map[string]bool)
	for _, c := range *bom.Components {
		compRefs[c.BOMRef] = true
		if c.BOMRef == "alg:MLDSA65-ECDSA-P256-SHA512" &&
			c.CryptoProperties != nil &&
			c.CryptoProperties.AlgorithmProperties != nil &&
			c.CryptoProperties.AlgorithmProperties.Primitive == cdx.CryptoPrimitiveCombiner {
			foundCombiner = true
		}
	}
	if !foundCombiner {
		t.Fatal("expected CycloneDX combiner component alg:MLDSA65-ECDSA-P256-SHA512")
	}

	var foundDep bool
	for _, d := range *bom.Dependencies {
		if d.Ref == "alg:MLDSA65-ECDSA-P256-SHA512" && d.Dependencies != nil {
			deps := *d.Dependencies
			if slices.Contains(deps, "alg:ML-DSA-65") && slices.Contains(deps, "alg:ECDSA-P256") {
				foundDep = true
			}
		}
		if d.Dependencies != nil {
			for _, depRef := range *d.Dependencies {
				if !compRefs[depRef] {
					t.Fatalf("dangling dependency ref %q in CBOM", depRef)
				}
			}
		}
	}
	if !foundDep {
		t.Fatal("expected dependsOn from combiner to alg:ML-DSA-65 and alg:ECDSA-P256")
	}

	// Ensure valid JSON round-trip.
	raw, err := json.Marshal(bom)
	if err != nil {
		t.Fatalf("json.Marshal CBOM: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("empty CBOM JSON")
	}
}

func TestWave3_SC081v3FindingsAndExemptions(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	makeDER := func(notAfter time.Time) []byte {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "sc081.example"},
			NotBefore:    now,
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		return der
	}

	tgt := model.Target{IP: "127.0.0.1", Port: 443, FQDN: "sc081.example", Transport: model.TransportTLS}

	// 1. 250-day WebPKI cert -> active violation
	f250 := enrichAndEvaluatePKI(tgt, &model.TLSTranscript{
		Certificates: []model.CertInfo{{PKIScope: string(pki.ScopeWebPKI), RawDER: makeDER(now.Add(250 * 24 * time.Hour))}},
	})
	if !hasRule(f250, pki.RuleSC081ActiveLimit200D, model.SeverityHigh) {
		t.Fatalf("expected %s for 250d WebPKI cert, got %+v", pki.RuleSC081ActiveLimit200D, f250)
	}

	// 2. 150-day WebPKI cert -> advisory
	f150 := enrichAndEvaluatePKI(tgt, &model.TLSTranscript{
		Certificates: []model.CertInfo{{PKIScope: string(pki.ScopeWebPKI), RawDER: makeDER(now.Add(150 * 24 * time.Hour))}},
	})
	if !hasRule(f150, pki.RuleSC081Advisory100D, model.SeverityMedium) {
		t.Fatalf("expected %s for 150d WebPKI cert, got %+v", pki.RuleSC081Advisory100D, f150)
	}

	// 3. 60-day WebPKI cert -> horizon
	f60 := enrichAndEvaluatePKI(tgt, &model.TLSTranscript{
		Certificates: []model.CertInfo{{PKIScope: string(pki.ScopeWebPKI), RawDER: makeDER(now.Add(60 * 24 * time.Hour))}},
	})
	if !hasRule(f60, pki.RuleSC081Horizon47D, model.SeverityInfo) {
		t.Fatalf("expected %s for 60d WebPKI cert, got %+v", pki.RuleSC081Horizon47D, f60)
	}

	// 4. 365-day Private PKI cert -> exempt
	fPriv := enrichAndEvaluatePKI(tgt, &model.TLSTranscript{
		Certificates: []model.CertInfo{{PKIScope: string(pki.ScopePrivatePKI), RawDER: makeDER(now.Add(365 * 24 * time.Hour))}},
	})
	if len(fPriv) != 0 {
		t.Fatalf("expected 0 SC-081v3 findings for Private PKI, got %+v", fPriv)
	}

	// 5. IEEE 2030.5 99991231235959Z indefinite validity -> exempt
	fIndef := enrichAndEvaluatePKI(tgt, &model.TLSTranscript{
		Certificates: []model.CertInfo{{PKIScope: string(pki.ScopeWebPKI), RawDER: makeDER(pki.IndefiniteNotAfter)}},
	})
	if len(fIndef) != 0 {
		t.Fatalf("expected 0 SC-081v3 findings for 99991231235959Z, got %+v", fIndef)
	}
}

func TestWave3_SPKIReuseAcrossTwoLocalTargets(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "shared-spki.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}

	ln1, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen 1: %v", err)
	}
	defer ln1.Close()
	ln2, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen 2: %v", err)
	}
	defer ln2.Close()

	serve := func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}
	go serve(ln1)
	go serve(ln2)

	_, p1s, _ := net.SplitHostPort(ln1.Addr().String())
	_, p2s, _ := net.SplitHostPort(ln2.Addr().String())
	p1, _ := strconv.Atoi(p1s)
	p2, _ := strconv.Atoi(p2s)

	scanner, err := NewScanner(Config{
		Timeout:         2 * time.Second,
		SkipFingerprint: true,
		SkipVulns:       true,
	})
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}
	defer scanner.Close()

	targets := []model.Target{
		{IP: "127.0.0.1", Port: uint16(p1), Transport: model.TransportTLS},
		{IP: "127.0.0.1", Port: uint16(p2), Transport: model.TransportTLS},
	}
	summary, results := scanner.RunScan(context.Background(), targets)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if summary.BySeverity[model.SeverityMedium] < 2 {
		t.Fatalf("expected SPKI reuse medium findings in summary, got %+v", summary.BySeverity)
	}
	for i, r := range results {
		if !hasRule(r.Findings, pki.RuleSPKIReuse, model.SeverityMedium) {
			t.Fatalf("result %d missing %s finding: %+v", i, pki.RuleSPKIReuse, r.Findings)
		}
	}
}

func TestWave3_SSHAuditAndLegacyCleartextCBOM(t *testing.T) {
	// Loopback SSH server advertising SSH-2.0 banner + obsolete OpenSSH PQ algorithm
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
				// Build minimal SSH_MSG_KEXINIT (msg 20)
				var payload []byte
				payload = append(payload, 20)
				payload = append(payload, make([]byte, 16)...) // cookie
				writeNameList := func(s string) {
					var lenBuf [4]byte
					binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
					payload = append(payload, lenBuf[:]...)
					payload = append(payload, s...)
				}
				writeNameList("sntrup761x25519-sha512@openssh.com,curve25519-sha256")
				writeNameList("ssh-ed25519")
				writeNameList("chacha20-poly1305@openssh.com")
				writeNameList("chacha20-poly1305@openssh.com")
				writeNameList("hmac-sha2-256")
				writeNameList("hmac-sha2-256")
				writeNameList("none")
				writeNameList("none")
				writeNameList("")
				writeNameList("")
				payload = append(payload, 0)          // first_kex_packet_follows
				payload = append(payload, 0, 0, 0, 0) // reserved

				padLen := 8 - ((len(payload) + 5) % 8)
				if padLen < 4 {
					padLen += 8
				}
				pktLen := uint32(1 + len(payload) + padLen)
				pkt := make([]byte, 4+1+len(payload)+padLen)
				binary.BigEndian.PutUint32(pkt[:4], pktLen)
				pkt[4] = byte(padLen)
				copy(pkt[5:], payload)
				_, _ = conn.Write(pkt)
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				drain := make([]byte, 4096)
				_, _ = conn.Read(drain)
			}(c)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	scanner, err := NewScanner(Config{
		Timeout:         2 * time.Second,
		SkipFingerprint: true,
		SkipVulns:       true,
	})
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}
	defer scanner.Close()

	res := scanner.ScanTarget(context.Background(), model.Target{
		IP:        "127.0.0.1",
		Port:      uint16(port),
		Transport: model.TransportSSH,
	})
	if res.Transcript.SSH == nil {
		t.Fatal("expected SSH transcript")
	}
	if res.Transcript.SSH.KEXPosture != "HybridPermissive" {
		t.Fatalf("expected KEXPosture=HybridPermissive, got %q", res.Transcript.SSH.KEXPosture)
	}
	if !hasRule(res.Findings, "SSH-OBSOLETE-OPENSSH-PQ", model.SeverityMedium) {
		t.Fatalf("expected SSH-OBSOLETE-OPENSSH-PQ finding, got %+v", res.Findings)
	}

	// Verify legacy_or_cleartext CBOM property for STARTTLS rejection & TLS 1.0
	legacyRes := model.ScanResult{
		Target: model.Target{IP: "127.0.0.1", Port: 587, Transport: model.TransportTLS, StartTLS: "smtp"},
		Transcript: model.ProtocolTranscript{
			TLS: &model.TLSTranscript{
				StartTLSProtocol:  "smtp",
				StartTLSSucceeded: false,
			},
		},
	}
	bom := model.BuildCycloneDX("0.4.0", legacyRes)
	var foundLegacy bool
	for _, c := range *bom.Components {
		if c.Properties != nil {
			for _, p := range *c.Properties {
				if p.Name == "qaudit:transport:legacy_or_cleartext" && p.Value == "true" {
					foundLegacy = true
				}
			}
		}
	}
	if !foundLegacy {
		t.Fatal("expected qaudit:transport:legacy_or_cleartext=true for rejected STARTTLS")
	}
}

func TestWave3_TLSExtendedFindingsAndSignals(t *testing.T) {
	tgt := model.Target{IP: "127.0.0.1", Port: 443, Transport: model.TransportTLS}
	ext := &tlsraw.ExtendedResult{
		Transcript: &model.TLSTranscript{
			NegotiatedVersion: "TLS 1.2",
			FFDHEMinBits:      1024,
		},
		Vulns: tlsraw.VulnProbeResults{
			HeartbleedVulnerable: true,
			RuleIDs: []string{
				tlsraw.RuleHeartbleed,
				tlsraw.RuleMissingEMS,
				tlsraw.RuleMissingFallbackSCSV,
				tlsraw.RuleDeprecatedDraftPQC,
				tlsraw.RulePQCMTU,
			},
		},
	}

	vulns := evalTLSExtVulns(ext)
	if len(vulns) == 0 || vulns[0].CVEID != "CVE-2014-0160" || vulns[0].Tier != model.Tier1WireConfirmed {
		t.Fatalf("expected CVE-2014-0160 Tier1WireConfirmed from evalTLSExtVulns, got %+v", vulns)
	}

	findings := EvaluateTLSExtendedFindings(tgt, ext, nil)
	for _, rule := range []string{
		tlsraw.RuleHeartbleed,
		tlsraw.RuleMissingEMS,
		tlsraw.RuleMissingFallbackSCSV,
		tlsraw.RuleDeprecatedDraftPQC,
		tlsraw.RulePQCMTU,
	} {
		if !hasRule(findings, rule, "") {
			t.Fatalf("expected %s in EvaluateTLSExtendedFindings, got %+v", rule, findings)
		}
	}
}
