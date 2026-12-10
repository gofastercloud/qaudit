package lab

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/governance"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/pki"
	"github.com/gofastercloud/qaudit/pkg/probers/ikev2"
	"github.com/gofastercloud/qaudit/pkg/probers/quicdtls"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
)

type challengeCerts struct {
	p384Gateway    tls.Certificate
	p256Leaf       tls.Certificate
	clientCAPool   *x509.CertPool
	ieeeLeaf       tls.Certificate
	ieeeClientCAs  *x509.CertPool
	expiringRSADER []byte
	sc081Over200D  tls.Certificate
	compositeDER   []byte
	rsaKey         *rsa.PrivateKey
	rsaCertDER     []byte
}

func generateChallengeCerts() (*challengeCerts, error) {
	var out *challengeCerts
	var genErr error

	fips140.WithoutEnforcement(func() {
		now := time.Now().UTC()

		p384GW, err := generateECDSAChain(elliptic.P384(), "gateway.challenge.local", "Challenge PQC Root CA", now, 30)
		if err != nil {
			genErr = err
			return
		}
		p256Leaf, err := generateECDSAChain(elliptic.P256(), "tls.challenge.local", "Challenge TLS Root CA", now, 30)
		if err != nil {
			genErr = err
			return
		}
		sc081Cert, err := generateECDSAChain(elliptic.P256(), "sc081.challenge.local", "Challenge WebPKI Root CA", now, 250)
		if err != nil {
			genErr = err
			return
		}

		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			genErr = err
			return
		}
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(50),
			Subject:               pkix.Name{CommonName: "Challenge Client Root CA", Organization: []string{"qaudit Challenge"}},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
		if err != nil {
			genErr = err
			return
		}
		caCert, err := x509.ParseCertificate(caDER)
		if err != nil {
			genErr = err
			return
		}
		clientPool := x509.NewCertPool()
		clientPool.AddCert(caCert)

		ieeeLeaf, ieeePool, err := generateIEEE20305Certs(now)
		if err != nil {
			genErr = err
			return
		}
		expDER, err := generateExpiringRSACertDER("legacy.challenge.local", now, 5)
		if err != nil {
			genErr = err
			return
		}
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			genErr = err
			return
		}
		rsaTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(77),
			Subject:      pkix.Name{CommonName: "rsa.challenge.local"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(30 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		rsaDER, err := x509.CreateCertificate(rand.Reader, rsaTmpl, rsaTmpl, &rsaKey.PublicKey, rsaKey)
		if err != nil {
			genErr = err
			return
		}

		compDER, err := buildRFC10073CompositeCertDER(now)
		if err != nil {
			genErr = err
			return
		}

		out = &challengeCerts{
			p384Gateway:    p384GW,
			p256Leaf:       p256Leaf,
			clientCAPool:   clientPool,
			ieeeLeaf:       ieeeLeaf,
			ieeeClientCAs:  ieeePool,
			expiringRSADER: expDER,
			sc081Over200D:  sc081Cert,
			compositeDER:   compDER,
			rsaKey:         rsaKey,
			rsaCertDER:     rsaDER,
		}
	})

	return out, genErr
}

func buildRFC10073CompositeCertDER(now time.Time) ([]byte, error) {
	compOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 40} // MLDSA44-ECDSA-P256-SHA256
	compKey, err := asn1.Marshal([]asn1.BitString{
		{Bytes: []byte{0x01, 0x02, 0x03, 0x04}, BitLength: 32},
		{Bytes: []byte{0x05, 0x06, 0x07, 0x08}, BitLength: 32},
	})
	if err != nil {
		return nil, err
	}
	type asn1SPKI struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	tbs, err := asn1.Marshal(struct {
		V   int `asn1:"optional,explicit,tag:0,default:0"`
		Ser *big.Int
		Sig pkix.AlgorithmIdentifier
		Iss pkix.RDNSequence
		Val struct {
			NotBefore, NotAfter time.Time
		}
		Sub pkix.RDNSequence
		Key asn1SPKI
	}{
		V:   2,
		Ser: big.NewInt(10073),
		Sig: pkix.AlgorithmIdentifier{Algorithm: compOID},
		Iss: pkix.RDNSequence{{pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Challenge Composite CA"}}},
		Val: struct{ NotBefore, NotAfter time.Time }{now.Add(-time.Hour), now.Add(30 * 24 * time.Hour)},
		Sub: pkix.RDNSequence{{pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "composite.challenge.local"}}},
		Key: asn1SPKI{
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: compOID},
			PublicKey: asn1.BitString{Bytes: compKey, BitLength: len(compKey) * 8},
		},
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		TBS asn1.RawValue
		Sig pkix.AlgorithmIdentifier
		Val asn1.BitString
	}{
		TBS: asn1.RawValue{FullBytes: tbs},
		Sig: pkix.AlgorithmIdentifier{Algorithm: compOID},
		Val: asn1.BitString{Bytes: []byte{0x30, 0x00}, BitLength: 16},
	})
}

type personaSpec struct {
	Name           string
	Category       string
	Protocol       string
	Target         model.Target
	ExpectedRules  []string
	ForbiddenRules []string
	ExtraCheck     func(model.ScanResult) error
}

// RunAccuracyChallenge boots 27 adversarial ground-truth wire personas in-process,
// scans every persona using qaudit's real wire probers, evaluators, and CycloneDX
// 1.7.2 CBOM builder, and asserts 100% precision and 100% recall (FP=0, FN=0).
func RunAccuracyChallenge(ctx context.Context, cfg ChallengeConfig) (AccuracyScorecard, error) {
	started := time.Now()
	norm, err := cfg.normalized()
	if err != nil {
		return AccuracyScorecard{}, err
	}

	norm.emit("accuracy_boot", "starting adversarial ground-truth personas", 0, 27, started)

	srv, sctx := newChallengeServer(ctx)
	defer srv.close()

	certs, err := generateChallengeCerts()
	if err != nil {
		return AccuracyScorecard{}, fmt.Errorf("generate certs: %w", err)
	}

	personas, err := buildAccuracyPersonas(sctx, srv, norm.BindIP, certs)
	if err != nil {
		return AccuracyScorecard{}, fmt.Errorf("start personas: %w", err)
	}

	scanner, err := engine.NewScanner(engine.Config{
		Timeout:         max(norm.Timeout, 800*time.Millisecond),
		Concurrency:     norm.Concurrency,
		MaxConnsPerIP:   norm.MaxConnsPerIP,
		Offline:         false,
		SkipFingerprint: true,
	})
	if err != nil {
		return AccuracyScorecard{}, fmt.Errorf("NewScanner: %w", err)
	}
	defer scanner.Close()

	scanResults := make([]model.ScanResult, len(personas))
	personaResults := make([]PersonaResult, len(personas))

	var wg sync.WaitGroup
	sem := make(chan struct{}, min(norm.Concurrency, len(personas)))
	for i, p := range personas {
		wg.Add(1)
		go func(idx int, spec personaSpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			pStart := time.Now()
			res := scanner.ScanTarget(ctx, spec.Target)
			scanResults[idx] = res
			personaResults[idx] = evaluatePersonaResult(spec, res, time.Since(pStart).Milliseconds())
			norm.emit("accuracy_scan", spec.Name, idx+1, len(personas), started)
		}(i, p)
	}
	wg.Wait()

	var totalTP, totalFP, totalFN, passed int
	for _, pr := range personaResults {
		totalTP += pr.TruePositives
		totalFP += pr.FalsePositives
		totalFN += pr.FalseNegatives
		if pr.Passed {
			passed++
		}
	}

	precision := 1.0
	if totalTP+totalFP > 0 {
		precision = float64(totalTP) / float64(totalTP+totalFP)
	}
	recall := 1.0
	if totalTP+totalFN > 0 {
		recall = float64(totalTP) / float64(totalTP+totalFN)
	}

	norm.emit("accuracy_cbom", "emitting and validating CycloneDX 1.7.2 CBOM", 0, 1, started)
	var cbomBuf bytes.Buffer
	if err := governance.WriteCycloneDX17(&cbomBuf, governance.CBOMOptions{}, scanResults...); err != nil {
		return AccuracyScorecard{}, fmt.Errorf("WriteCycloneDX17: %w", err)
	}
	cbomBytes := cbomBuf.Bytes()
	cbomValid := governance.ValidateCycloneDX17JSON(cbomBytes) == nil

	cbomStr := string(cbomBytes)
	cbomComposite := strings.Contains(cbomStr, `"combiner"`) && strings.Contains(cbomStr, `"dependsOn"`)
	cbomComponents := strings.Count(cbomStr, `"assetType"`)

	return AccuracyScorecard{
		TotalPersonas:         len(personaResults),
		PassedPersonas:        passed,
		TruePositives:         totalTP,
		FalsePositives:        totalFP,
		FalseNegatives:        totalFN,
		Precision:             precision,
		Recall:                recall,
		CBOMValid:             cbomValid,
		CBOMComponents:        cbomComponents,
		CBOMCompositeVerified: cbomComposite,
		CBOMBytes:             cbomBytes,
		Personas:              personaResults,
	}, nil
}

func evaluatePersonaResult(spec personaSpec, res model.ScanResult, durMs int64) PersonaResult {
	obsRules := make([]string, 0, len(res.Findings))
	obsSet := make(map[string]bool, len(res.Findings)+len(res.Vulnerabilities))
	for _, f := range res.Findings {
		obsRules = append(obsRules, f.RuleID)
		obsSet[f.RuleID] = true
	}
	obsCVEs := make([]string, 0, len(res.Vulnerabilities))
	for _, v := range res.Vulnerabilities {
		obsCVEs = append(obsCVEs, v.CVEID)
		obsSet[v.CVEID] = true
	}

	var tp, fp, fn int
	var reasons []string

	for _, exp := range spec.ExpectedRules {
		if obsSet[exp] {
			tp++
		} else {
			fn++
			reasons = append(reasons, fmt.Sprintf("missing expected %s", exp))
		}
	}
	for _, forb := range spec.ForbiddenRules {
		if obsSet[forb] {
			fp++
			reasons = append(reasons, fmt.Sprintf("unexpected forbidden %s", forb))
		}
	}
	if len(spec.ExpectedRules) == 0 && len(reasons) == 0 {
		// Negative/baseline control passed cleanly.
		tp = 1
	}

	if spec.ExtraCheck != nil {
		if err := spec.ExtraCheck(res); err != nil {
			fn++
			reasons = append(reasons, err.Error())
		}
	}

	return PersonaResult{
		Name:           spec.Name,
		Category:       spec.Category,
		Protocol:       spec.Protocol,
		TargetURI:      fmt.Sprintf("%s://%s:%d", spec.Target.Transport, spec.Target.IP, spec.Target.Port),
		ExpectedRules:  spec.ExpectedRules,
		ForbiddenRules: spec.ForbiddenRules,
		ObservedRules:  obsRules,
		ObservedCVEs:   obsCVEs,
		TruePositives:  tp,
		FalsePositives: fp,
		FalseNegatives: fn,
		Passed:         fp == 0 && fn == 0,
		FailureReason:  strings.Join(reasons, "; "),
		DurationMs:     durMs,
	}
}

func buildAccuracyPersonas(ctx context.Context, srv *challengeServer, bindIP string, certs *challengeCerts) ([]personaSpec, error) {
	var list []personaSpec
	add := func(name, cat, proto string, port uint16, tr model.TransportKind, startTLS string, tags map[string]string, exp, forb []string, extra func(model.ScanResult) error) {
		list = append(list, personaSpec{
			Name:     name,
			Category: cat,
			Protocol: proto,
			Target: model.Target{
				IP:        bindIP,
				FQDN:      name + ".challenge.local",
				SNI:       name + ".challenge.local",
				Port:      port,
				Transport: tr,
				StartTLS:  startTLS,
				Tags:      tags,
			},
			ExpectedRules:  exp,
			ForbiddenRules: forb,
			ExtraCheck:     extra,
		})
	}

	// 1. RFC 10024/9954 PQC Hybrid
	p1, err := srv.serveTLSConfig(ctx, bindIP, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates:     []tls.Certificate{certs.p384Gateway},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},
	})
	if err != nil {
		return nil, err
	}
	add("pqc-hybrid-rfc10024", "PQC", "tls", p1, model.TransportTLS, "", nil,
		nil,
		[]string{"OBSOLETE_DRAFT_KYBER_ONLY", "PQC-CLASSICAL-KEY-EXCHANGE", "TLS-DEPRECATED-PROTOCOL", "CVE-2026-2673"},
		func(r model.ScanResult) error {
			if r.Transcript.TLS == nil || len(r.Transcript.TLS.PQCSupportedGroups) == 0 {
				return fmt.Errorf("expected PQCSupportedGroups non-empty")
			}
			return nil
		})

	// 2. Pure ML-KEM
	p2, err := srv.serveRawTLS13Group(ctx, bindIP, tlsraw.GroupMLKEM768, certs.p384Gateway.Certificate[0])
	if err != nil {
		return nil, err
	}
	add("pqc-pure-mlkem", "PQC", "tls", p2, model.TransportTLS, "", nil,
		nil,
		[]string{"PQC-CLASSICAL-KEY-EXCHANGE", "OBSOLETE_DRAFT_KYBER_ONLY"},
		func(r model.ScanResult) error {
			if r.Transcript.TLS == nil || len(r.Transcript.TLS.PureMLKEMGroups) == 0 {
				return fmt.Errorf("expected PureMLKEMGroups non-empty")
			}
			return nil
		})

	// 3. Deprecated PQC Draft (0x6399)
	p3, err := srv.serveRawTLS13Group(ctx, bindIP, tlsraw.GroupX25519Kyber768Draft00, certs.p384Gateway.Certificate[0])
	if err != nil {
		return nil, err
	}
	add("pqc-deprecated-draft", "PQC", "tls", p3, model.TransportTLS, "", nil,
		[]string{"OBSOLETE_DRAFT_KYBER_ONLY"},
		[]string{"QAUDIT-PQC-MTU-001"},
		nil)

	// 4. Simulated PQC MTU middlebox drop
	p4, err := srv.servePQCMTUDropper(ctx, bindIP, certs.p256Leaf.Certificate[0])
	if err != nil {
		return nil, err
	}
	add("pqc-mtu-dropper", "Middlebox", "tls", p4, model.TransportTLS, "", nil,
		[]string{"MIDDLEBOX_PQC_CLIENTHELLO_DROP", "QAUDIT-PQC-MTU-001"},
		nil, nil)

	// 5. CVE-2026-2673 HRR PQC downgrade
	p5, err := srv.serveHRRCVE20262673(ctx, bindIP, certs.p256Leaf.Certificate[0])
	if err != nil {
		return nil, err
	}
	add("tls13-hrr-cve2026-2673", "PQC", "tls", p5, model.TransportTLS, "", nil,
		[]string{"TLS-HRR-PQC-DOWNGRADE", "CVE-2026-2673"},
		nil, nil)

	// 6. TLS 1.3 post_handshake_auth mTLS
	p6, err := srv.serveTLS13PostHandshakeAuth(ctx, bindIP, certs.p256Leaf, certs.clientCAPool)
	if err != nil {
		return nil, err
	}
	add("mtls-post-handshake-auth", "mTLS", "tls", p6, model.TransportTLS, "", nil,
		nil,
		[]string{"TLS-DEPRECATED-PROTOCOL", "CVE-2014-0160", "CVE-2014-0224"},
		func(r model.ScanResult) error {
			tx := r.Transcript.TLS
			if tx == nil || !tx.MTLSClientCertRequested || !tx.MTLSPostHandshakeAuth {
				return fmt.Errorf("expected MTLSClientCertRequested=true and MTLSPostHandshakeAuth=true, got %+v", tx)
			}
			return nil
		})

	// 7. Mandatory CertificateRequest mTLS
	p7, err := srv.serveTLSConfig(ctx, bindIP, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        certs.clientCAPool,
		Certificates:     []tls.Certificate{certs.p256Leaf},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},
	})
	if err != nil {
		return nil, err
	}
	add("mtls-mandatory-cr", "mTLS", "tls", p7, model.TransportTLS, "", nil,
		nil,
		[]string{"TLS-DEPRECATED-PROTOCOL"},
		func(r model.ScanResult) error {
			tx := r.Transcript.TLS
			if tx == nil || !tx.MTLSClientCertRequested || !tx.MTLSClientCertRequired || tx.MTLSPostHandshakeAuth {
				return fmt.Errorf("expected mandatory CR mTLS (PHA=false), got req=%v reqd=%v pha=%v", tx.MTLSClientCertRequested, tx.MTLSClientCertRequired, tx.MTLSPostHandshakeAuth)
			}
			return nil
		})

	// 8. Non-mTLS modern TLS 1.3 clean baseline
	p8, err := srv.serveTLSConfig(ctx, bindIP, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		ClientAuth:       tls.NoClientCert,
		Certificates:     []tls.Certificate{certs.p384Gateway},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		return nil, err
	}
	add("tls13-modern-clean", "Baseline", "tls", p8, model.TransportTLS, "", nil,
		nil,
		[]string{"TLS-DEPRECATED-PROTOCOL", "TLS-WEAK-CIPHER", "PQC-CLASSICAL-KEY-EXCHANGE", "CVE-2014-0160", "CVE-2014-0224"},
		func(r model.ScanResult) error {
			tx := r.Transcript.TLS
			if tx == nil || tx.MTLSClientCertRequested || tx.MTLSClientCertRequired || tx.MTLSPostHandshakeAuth {
				return fmt.Errorf("expected non-mTLS clean baseline, got req=%v reqd=%v pha=%v", tx.MTLSClientCertRequested, tx.MTLSClientCertRequired, tx.MTLSPostHandshakeAuth)
			}
			return nil
		})

	// 9. SSLv2 DROWN
	p9, err := srv.serveSSLv2DROWN(ctx, bindIP, certs.rsaCertDER)
	if err != nil {
		return nil, err
	}
	add("sslv2-drown", "Legacy", "tls", p9, model.TransportTLS, "", nil,
		[]string{"TLS-DEPRECATED-PROTOCOL", "CVE-2016-0800"},
		nil, nil)

	// 10. SSLv3 POODLE
	p10, err := srv.serveLegacyTLS(ctx, bindIP, tlsraw.VersionSSLv3, 0x002F, certs.expiringRSADER)
	if err != nil {
		return nil, err
	}
	add("sslv3-poodle", "Legacy", "tls", p10, model.TransportTLS, "", nil,
		[]string{"TLS-DEPRECATED-PROTOCOL", "CVE-2014-3566"},
		[]string{"CVE-2016-0800"}, nil)

	// 11. TLS 1.0 / TLS 1.1 deprecated
	p11, err := srv.serveLegacyTLS(ctx, bindIP, tlsraw.VersionTLS10, 0x002F, certs.expiringRSADER)
	if err != nil {
		return nil, err
	}
	add("tls10-tls11-deprecated", "Legacy", "tls", p11, model.TransportTLS, "", nil,
		[]string{"TLS-DEPRECATED-PROTOCOL", "TLS-WEAK-CIPHER"},
		[]string{"CVE-2016-0800", "CVE-2014-3566"}, nil)

	// 12. Safe CCS Injection vulnerable
	p12, err := srv.serveCCSInjection(ctx, bindIP, true)
	if err != nil {
		return nil, err
	}
	add("tls12-ccs-injection-vuln", "Vulnerability", "tls", p12, model.TransportTLS, "", nil,
		[]string{"CVE-2014-0224"},
		[]string{"CVE-2014-0160"}, nil)

	// 13. Safe Heartbleed vulnerable
	p13, err := srv.serveHeartbleed(ctx, bindIP, true)
	if err != nil {
		return nil, err
	}
	add("tls12-heartbleed-vuln", "Vulnerability", "tls", p13, model.TransportTLS, "", nil,
		[]string{"CVE-2014-0160"},
		[]string{"CVE-2014-0224"}, nil)

	// 14. TLS 1.2 clean negative (rejects CCS & Heartbleed with alert 10)
	p14, err := srv.serveTLSConfig(ctx, bindIP, &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{certs.p256Leaf},
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	})
	if err != nil {
		return nil, err
	}
	add("tls12-clean-negative", "Baseline", "tls", p14, model.TransportTLS, "", nil,
		nil,
		[]string{"CVE-2014-0224", "CVE-2014-0160", "CVE-2016-2183", "CVE-2013-2566", "TLS-DEPRECATED-PROTOCOL"},
		nil)

	// 15. RC4 cipher suite
	p15, err := srv.serveLegacyTLS(ctx, bindIP, tlsraw.VersionTLS12, 0xC011, certs.p256Leaf.Certificate[0])
	if err != nil {
		return nil, err
	}
	add("tls12-rc4-cipher", "Cipher", "tls", p15, model.TransportTLS, "", nil,
		[]string{"TLS-WEAK-CIPHER", "CVE-2013-2566"},
		[]string{"CVE-2016-2183"}, nil)

	// 16. Sweet32 (3DES)
	p16, err := srv.serveLegacyTLS(ctx, bindIP, tlsraw.VersionTLS12, 0xC012, certs.p256Leaf.Certificate[0])
	if err != nil {
		return nil, err
	}
	add("tls12-sweet32-3des", "Cipher", "tls", p16, model.TransportTLS, "", nil,
		[]string{"TLS-WEAK-CIPHER", "CVE-2016-2183"},
		[]string{"CVE-2013-2566"}, nil)

	// 17. Logjam (weak DHE <= 1024-bit)
	p17, err := srv.serveLogjamDHE1024(ctx, bindIP, certs.rsaCertDER)
	if err != nil {
		return nil, err
	}
	add("tls12-logjam-dhe1024", "Cipher", "tls", p17, model.TransportTLS, "", nil,
		[]string{tlsraw.RuleLogjam, "CVE-2015-4000"},
		nil, nil)

	// 18. RFC 10073 Composite ML-DSA certificate decomposition
	p18, err := srv.serveLegacyTLS(ctx, bindIP, tlsraw.VersionTLS12, 0xC02F, certs.compositeDER)
	if err != nil {
		return nil, err
	}
	add("rfc10073-composite-mldsa", "PKI", "tls", p18, model.TransportTLS, "", nil,
		nil,
		[]string{"CERT-EXPIRED"},
		func(r model.ScanResult) error {
			if r.Transcript.TLS == nil || len(r.Transcript.TLS.Certificates) == 0 {
				return fmt.Errorf("expected composite certificate captured")
			}
			c := r.Transcript.TLS.Certificates[0]
			if c.Composite == nil || c.Composite.CombinerOID != "1.3.6.1.5.5.7.6.40" {
				return fmt.Errorf("expected RFC 10073 composite decomposition, got Composite=%+v", c.Composite)
			}
			return nil
		})

	// 19. CA/B SC-081v3 (>200d WebPKI cert flagged)
	p19, err := srv.serveTLSConfig(ctx, bindIP, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates:     []tls.Certificate{certs.sc081Over200D},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		return nil, err
	}
	add("cab-sc081-violation", "PKI", "tls", p19, model.TransportTLS, "", nil,
		[]string{pki.RuleSC081ActiveLimit200D},
		nil, nil)

	// 20. IEEE 2030.5 (99991231235959Z indefinite validity exempted)
	p20, err := srv.serveTLSConfig(ctx, bindIP, &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    certs.ieeeClientCAs,
		Certificates: []tls.Certificate{certs.ieeeLeaf},
	})
	if err != nil {
		return nil, err
	}
	add("ieee20305-indefinite-exempt", "PKI", "tls", p20, model.TransportTLS, "", nil,
		nil,
		[]string{pki.RuleSC081ActiveLimit200D, pki.RuleSC081Advisory100D, pki.RuleSC081Horizon47D, "CERT-EXPIRED", "CERT-EXPIRING-SOON"},
		nil)

	// 21. QUIC Alt-Svc UDP blackhole
	bhUDP, err := srv.listenUDP(ctx, bindIP, func(net.PacketConn, net.Addr, []byte) {
		// Silent drop blackhole
	})
	if err != nil {
		return nil, err
	}
	p21, err := srv.serveHTTPSAltSvc(ctx, bindIP, certs.p384Gateway, bhUDP)
	if err != nil {
		return nil, err
	}
	add("quic-altsvc-blackhole", "QUIC", "tls", p21, model.TransportTLS, "", map[string]string{"http_probe": "true"},
		[]string{"QAUDIT-QUIC-BLACKHOLE-001"},
		nil, nil)

	// 22. SSH Hybrid-Permissive
	p22, err := srv.serveSSHBannerKEX(ctx, bindIP, "SSH-2.0-OpenSSH_9.9p1\r\n",
		"mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com",
		"ssh-ed25519", "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com")
	if err != nil {
		return nil, err
	}
	add("ssh-hybrid-permissive", "SSH", "ssh", p22, model.TransportSSH, "", nil,
		nil,
		[]string{"TERRAPIN-CVE-2023-48795", "CVE-2023-48795", "PQC-CLASSICAL-KEY-EXCHANGE", "SSH-DEPRECATED-ALGORITHMS"},
		func(r model.ScanResult) error {
			if r.Transcript.SSH == nil || len(r.Transcript.SSH.PQCKex) == 0 {
				return fmt.Errorf("expected PQCKex populated")
			}
			return nil
		})

	// 23. SSH PQ-Strict
	p23, err := srv.serveSSHBannerKEX(ctx, bindIP, "SSH-2.0-OpenSSH_9.9p1\r\n",
		"mlkem768x25519-sha256,kex-strict-s-v00@openssh.com",
		"ssh-ed25519", "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com")
	if err != nil {
		return nil, err
	}
	add("ssh-pq-strict", "SSH", "ssh", p23, model.TransportSSH, "", nil,
		nil,
		[]string{"TERRAPIN-CVE-2023-48795", "CVE-2023-48795", "PQC-CLASSICAL-KEY-EXCHANGE", "SSH-DEPRECATED-ALGORITHMS"},
		nil)

	// 24. SSH Composite Host Key + Terrapin CVE-2023-48795
	p24, err := srv.serveSSHBannerKEX(ctx, bindIP, "SSH-2.0-OpenSSH_8.9p1\r\n",
		"diffie-hellman-group14-sha256",
		"ssh-mldsa44-ed25519,ssh-ed25519", "chacha20-poly1305@openssh.com", "hmac-sha2-256")
	if err != nil {
		return nil, err
	}
	add("ssh-composite-terrapin", "SSH", "ssh", p24, model.TransportSSH, "", nil,
		[]string{"TERRAPIN-CVE-2023-48795", "CVE-2023-48795", "PQC-CLASSICAL-KEY-EXCHANGE"},
		nil,
		func(r model.ScanResult) error {
			if r.Transcript.SSH == nil || !slices.Contains(r.Transcript.SSH.CompositePQCHostKeys, "ssh-mldsa44-ed25519") {
				return fmt.Errorf("expected ssh-mldsa44-ed25519 in CompositePQCHostKeys, got %+v", r.Transcript.SSH)
			}
			return nil
		})

	// 25. IKEv2 ADDKE ML-KEM 35/36/37 + TCP/4500
	p25, err := srv.serveIKEv2TCP(ctx, bindIP)
	if err != nil {
		return nil, err
	}
	add("ikev2-addke-tcp4500", "IKEv2", "ikev2", p25, model.TransportIKEv2, "", map[string]string{"ike_tcp": "true"},
		nil,
		[]string{"IKE-AGGRESSIVE-MODE", "IKEV2-WEAK-ALGORITHMS", "PQC-CLASSICAL-KEY-EXCHANGE"},
		func(r model.ScanResult) error {
			tx := r.Transcript.IKEv2
			if tx == nil || !tx.TCP4500Used || len(tx.ADDKEMLKEMSupported) < 3 {
				return fmt.Errorf("expected TCP4500Used=true and 3 ADDKE ML-KEM transforms, got %+v", tx)
			}
			return nil
		})

	// 26. IKEv2 classical + IKEv1 Aggressive Mode
	p26, err := srv.serveIKEv2Classical(ctx, bindIP)
	if err != nil {
		return nil, err
	}
	add("ikev2-classical-aggressive", "IKEv2", "ikev2", p26, model.TransportIKEv2, "", nil,
		[]string{"IKE-AGGRESSIVE-MODE", "IKEV2-WEAK-ALGORITHMS", "PQC-CLASSICAL-KEY-EXCHANGE"},
		nil, nil)

	// 27. Cleartext HTTP service
	p27, err := srv.serveCleartextHTTP(ctx, bindIP)
	if err != nil {
		return nil, err
	}
	add("cleartext-http", "Cleartext", "tls", p27, model.TransportTLS, "", nil,
		nil,
		[]string{"CVE-2014-0160", "CVE-2014-0224", "CVE-2016-0800", "CVE-2014-3566", "TLS-DEPRECATED-PROTOCOL"},
		nil)

	// 28. Rejected STARTTLS SMTP
	p28, err := srv.serveSMTPStartTLS(ctx, bindIP, nil, true)
	if err != nil {
		return nil, err
	}
	add("rejected-starttls-smtp", "STARTTLS", "smtp", p28, model.TransportTLS, "smtp", nil,
		nil,
		[]string{"CVE-2014-0160", "CVE-2014-0224", "CVE-2016-0800", "CVE-2014-3566", "TLS-DEPRECATED-PROTOCOL"},
		nil)

	return list, nil
}

// --- Shared wire responder helpers ---

func (s *challengeServer) serveTLSConfig(ctx context.Context, bindIP string, cfg *tls.Config) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		hsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		fips140.WithoutEnforcement(func() {
			tc := tls.Server(c, cfg)
			_ = tc.HandshakeContext(hsCtx)
			_ = tc.Close()
		})
	})
}

func (s *challengeServer) serveRawTLS13Group(ctx context.Context, bindIP string, group uint16, certDER []byte) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		hdr, body, err := readTLSHandshakeRecord(c)
		if err != nil || hdr != 0x16 || len(body) < 42 || body[0] != 0x01 {
			return
		}
		if !clientHelloHasGroup(body, group) {
			_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
			return
		}
		sh := buildTLS13ServerHelloRecord(0x1301, group, make([]byte, 32))
		_, _ = c.Write(sh)
		_ = certDER
	})
}

func (s *challengeServer) serveLegacyTLS(ctx context.Context, bindIP string, ver, cipherSuite uint16, certDER []byte) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		recType, body, err := readTLSHandshakeRecord(c)
		if err != nil || recType != 0x16 || len(body) < 42 || body[0] != 0x01 {
			return
		}
		maxVer := clientHelloMaxVersion(body)
		offered := parseClientHelloSuites(body)
		if ver == tlsraw.VersionSSLv3 && maxVer != tlsraw.VersionSSLv3 {
			_, _ = c.Write([]byte{0x15, 0x03, 0x00, 0x00, 0x02, 0x02, 0x46})
			return
		}
		if ver == tlsraw.VersionTLS10 && maxVer == tlsraw.VersionSSLv3 {
			_, _ = c.Write([]byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46})
			return
		}
		if ver == tlsraw.VersionTLS12 && !slices.Contains(offered, cipherSuite) {
			_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
			return
		}
		_, _ = c.Write(buildLegacyServerFlight(ver, cipherSuite, certDER))
	})
}

func (s *challengeServer) serveSSLv2DROWN(ctx context.Context, bindIP string, certDER []byte) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		if hdr[0]&0x80 == 0 {
			return
		}
		recLen := int(hdr[0]&0x7f)<<8 | int(hdr[1])
		if recLen < 9 || recLen > 4096 {
			return
		}
		body := make([]byte, recLen)
		if _, err := io.ReadFull(c, body); err != nil || body[0] != 0x01 {
			return
		}
		// Build minimal SSLv2 SERVER-HELLO (msgType=4)
		var sh []byte
		sh = append(sh, 0x04, 0x00, 0x01)              // SERVER-HELLO, session_hit=0, cert_type=1
		sh = binary.BigEndian.AppendUint16(sh, 0x0002) // SSLv2
		sh = binary.BigEndian.AppendUint16(sh, uint16(len(certDER)))
		sh = binary.BigEndian.AppendUint16(sh, 3)  // 1 cipher spec (3 bytes)
		sh = binary.BigEndian.AppendUint16(sh, 16) // conn_id len
		sh = append(sh, certDER...)
		sh = append(sh, 0x01, 0x00, 0x80) // SSL_CK_RC4_128_WITH_MD5
		sh = append(sh, make([]byte, 16)...)
		out := make([]byte, 2+len(sh))
		out[0] = 0x80 | byte(len(sh)>>8)
		out[1] = byte(len(sh))
		copy(out[2:], sh)
		_, _ = c.Write(out)
	})
}

func (s *challengeServer) servePQCMTUDropper(ctx context.Context, bindIP string, certDER []byte) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		recType, body, err := readTLSHandshakeRecord(c)
		if err != nil || recType != 0x16 {
			return
		}
		if len(body)+5 > 1200 {
			// Simulate middlebox drop/reset on oversized PQC ClientHello.
			return
		}
		_, _ = c.Write(buildLegacyServerFlight(tlsraw.VersionTLS12, 0xC02F, certDER))
	})
}

func (s *challengeServer) serveHRRCVE20262673(ctx context.Context, bindIP string, certDER []byte) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		recType, body, err := readTLSHandshakeRecord(c)
		if err != nil || recType != 0x16 || len(body) < 42 || body[0] != 0x01 {
			return
		}
		ksGroups := parseClientHelloKeyShareGroups(body)
		if slices.Contains(ksGroups, tlsraw.GroupX25519MLKEM768) {
			_, _ = c.Write(buildTLS13ServerHelloRecord(0x1301, tlsraw.GroupX25519MLKEM768, make([]byte, 1120)))
			return
		}
		if slices.Contains(ksGroups, tlsraw.GroupX25519) && clientHelloHasGroup(body, tlsraw.GroupX25519MLKEM768) {
			// Vulnerable OpenSSL CVE-2026-2673 behaviour: silently downgrade to X25519 instead of HRR.
			_, _ = c.Write(buildTLS13ServerHelloRecord(0x1301, tlsraw.GroupX25519, make([]byte, 32)))
			return
		}
		_, _ = c.Write(buildLegacyServerFlight(tlsraw.VersionTLS12, 0xC02F, certDER))
	})
}

func (s *challengeServer) serveCCSInjection(ctx context.Context, bindIP string, vuln bool) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		recType, _, err := readTLSHandshakeRecord(c)
		if err != nil || recType != 0x16 {
			return
		}
		_, _ = c.Write(buildLegacyServerFlight(tlsraw.VersionTLS12, 0xC02F, nil))
		var ccs [6]byte
		if _, err := io.ReadFull(c, ccs[:]); err != nil {
			return
		}
		if vuln {
			time.Sleep(800 * time.Millisecond)
			return
		}
		_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a})
	})
}

func (s *challengeServer) serveHeartbleed(ctx context.Context, bindIP string, vuln bool) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		recType, _, err := readTLSHandshakeRecord(c)
		if err != nil || recType != 0x16 {
			return
		}
		_, _ = c.Write(buildLegacyServerFlight(tlsraw.VersionTLS12, 0xC02F, nil))
		var hbHdr [5]byte
		if _, err := io.ReadFull(c, hbHdr[:]); err != nil {
			return
		}
		hbLen := int(binary.BigEndian.Uint16(hbHdr[3:5]))
		if hbLen > 0 && hbLen <= 4096 {
			_, _ = io.ReadFull(c, make([]byte, hbLen))
		}
		if hbHdr[0] == 0x14 {
			// Not vulnerable to CCS Injection: reject early CCS with unexpected_message alert 10.
			_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a})
			return
		}
		if vuln {
			resp := make([]byte, 5+64)
			resp[0], resp[1], resp[2] = 0x18, 0x03, 0x03
			binary.BigEndian.PutUint16(resp[3:5], 64)
			resp[5] = 0x02
			_, _ = c.Write(resp)
			return
		}
		_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a})
	})
}

func (s *challengeServer) serveLogjamDHE1024(ctx context.Context, bindIP string, certDER []byte) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		recType, body, err := readTLSHandshakeRecord(c)
		if err != nil || recType != 0x16 || len(body) < 42 || body[0] != 0x01 {
			return
		}
		offered := parseClientHelloSuites(body)
		if !slices.Contains(offered, 0x009E) && !slices.Contains(offered, 0x0033) {
			_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
			return
		}
		suite := uint16(0x009E)
		if !slices.Contains(offered, 0x009E) {
			suite = 0x0033
		}
		// Build ServerHello + Certificate + ServerKeyExchange(128-byte/1024-bit p) + ServerHelloDone
		p := make([]byte, 128) // 1024-bit
		p[0] = 0xff
		p[127] = 0x01
		g := []byte{0x02}
		ys := make([]byte, 128)
		ys[0] = 0x03
		var ske []byte
		ske = binary.BigEndian.AppendUint16(ske, uint16(len(p)))
		ske = append(ske, p...)
		ske = binary.BigEndian.AppendUint16(ske, uint16(len(g)))
		ske = append(ske, g...)
		ske = binary.BigEndian.AppendUint16(ske, uint16(len(ys)))
		ske = append(ske, ys...)
		skeMsg := make([]byte, 4+len(ske))
		skeMsg[0] = 0x0c
		skeMsg[1] = byte(len(ske) >> 16)
		skeMsg[2] = byte(len(ske) >> 8)
		skeMsg[3] = byte(len(ske))
		copy(skeMsg[4:], ske)

		base := buildLegacyServerFlight(tlsraw.VersionTLS12, suite, certDER)
		// Insert SKE before trailing ServerHelloDone (4 bytes)
		hdrPlusBody := base[5 : len(base)-4]
		flight := append(append([]byte(nil), hdrPlusBody...), skeMsg...)
		flight = append(flight, 0x0e, 0x00, 0x00, 0x00)
		rec := make([]byte, 5+len(flight))
		rec[0], rec[1], rec[2] = 0x16, 0x03, 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(flight)))
		copy(rec[5:], flight)
		_, _ = c.Write(rec)
	})
}

func (s *challengeServer) serveTLS13PostHandshakeAuth(ctx context.Context, bindIP string, leaf tls.Certificate, caPool *x509.CertPool) (uint16, error) {
	// Real TLS 1.3 responder supporting RFC 8446 post_handshake_auth (0x0031):
	// if ClientHello carries 0x0031, complete TLS 1.3 handshake cleanly and send
	// an encrypted post-handshake CertificateRequest (non-empty context) after Finished.
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		recType, chBody, err := readTLSHandshakeRecord(c)
		if err != nil || recType != 0x16 || len(chBody) < 42 || chBody[0] != 0x01 {
			return
		}
		if !clientHelloHasExtension(chBody, tlsraw.ExtPostHandshakeAuth) {
			// Fallback to normal crypto/tls handshake so captureCertificates captures the cert.
			conn := &prefixConn{Conn: c, buf: wrapHandshakeRecord(chBody)}
			fips140.WithoutEnforcement(func() {
				tc := tls.Server(conn, &tls.Config{
					MinVersion:   tls.VersionTLS13,
					MaxVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{leaf},
				})
				_ = tc.HandshakeContext(ctx)
				_ = tc.Close()
			})
			return
		}

		// Handle PHA TLS 1.3 handshake directly using X25519 + TLS_AES_128_GCM_SHA256.
		peerShares := parseClientHelloKeyShareMap(chBody)
		peerX25519, ok := peerShares[tlsraw.GroupX25519]
		if !ok {
			return
		}
		var srvPriv *ecdh.PrivateKey
		var shared []byte
		fips140.WithoutEnforcement(func() {
			var e error
			srvPriv, e = ecdh.X25519().GenerateKey(rand.Reader)
			if e == nil {
				pub, e2 := ecdh.X25519().NewPublicKey(peerX25519)
				if e2 == nil {
					shared, e = srvPriv.ECDH(pub)
				}
			}
			err = e
		})
		if err != nil || len(shared) == 0 {
			return
		}

		shMsg := buildTLS13ServerHelloMsg(0x1301, tlsraw.GroupX25519, srvPriv.PublicKey().Bytes())
		shRec := wrapHandshakeRecord(shMsg)
		if _, err := c.Write(shRec); err != nil {
			return
		}

		th := sha256.New()
		th.Write(chBody)
		th.Write(shMsg)
		chSH := th.Sum(nil)

		zeros := make([]byte, 32)
		early, _ := hkdf.Extract(sha256.New, zeros, zeros)
		derived, _ := tls13ServerDeriveSecret(early, "derived", nil)
		hsSecret, _ := hkdf.Extract(sha256.New, shared, derived)
		sHSTraf, _ := tls13ServerHKDFExpandLabel(hsSecret, "s hs traffic", chSH, 32)
		cHSTraf, _ := tls13ServerHKDFExpandLabel(hsSecret, "c hs traffic", chSH, 32)

		sKey, sIV := tls13ServerTrafficKeys(sHSTraf)
		cKey, cIV := tls13ServerTrafficKeys(cHSTraf)
		sAEAD, _ := newChallengeAESGCM(sKey)
		cAEAD, _ := newChallengeAESGCM(cKey)

		// EncryptedExtensions (empty) + ServerFinished
		ee := []byte{0x08, 0x00, 0x00, 0x02, 0x00, 0x00}
		th.Write(ee)
		sFinKey, _ := tls13ServerHKDFExpandLabel(sHSTraf, "finished", nil, 32)
		mac := hmac.New(sha256.New, sFinKey)
		mac.Write(th.Sum(nil))
		vd := mac.Sum(nil)
		sFin := append([]byte{0x14, 0x00, 0x00, byte(len(vd))}, vd...)
		th.Write(sFin)
		sFinHash := th.Sum(nil)

		_, _ = c.Write(tls13ServerEncryptRecord(sAEAD, sIV, 0, 0x16, ee))
		_, _ = c.Write(tls13ServerEncryptRecord(sAEAD, sIV, 1, 0x16, sFin))

		// Wait for ClientFinished
		var cSeq uint64
		for {
			rt, pl, err := readChallengeTLSRecord(c)
			if err != nil {
				return
			}
			if rt == 0x14 {
				continue
			}
			if rt != 0x17 {
				return
			}
			it, plain, err := tls13ServerDecryptRecord(cAEAD, cIV, cSeq, pl)
			if err != nil {
				return
			}
			cSeq++
			if it == 0x16 && len(plain) > 0 && plain[0] == 0x14 {
				break
			}
		}

		// Derive server application traffic keys and send post-handshake CertificateRequest (ctxLen=4).
		derivedM, _ := tls13ServerDeriveSecret(hsSecret, "derived", nil)
		master, _ := hkdf.Extract(sha256.New, zeros, derivedM)
		sAppTraf, _ := tls13ServerHKDFExpandLabel(master, "s ap traffic", sFinHash, 32)
		sAppKey, sAppIV := tls13ServerTrafficKeys(sAppTraf)
		sAppAEAD, _ := newChallengeAESGCM(sAppKey)

		_ = caPool
		cr := buildPostHandshakeCertRequest([]byte{0x70, 0x68, 0x61, 0x01})
		_, _ = c.Write(tls13ServerEncryptRecord(sAppAEAD, sAppIV, 0, 0x16, cr))
	})
}

func (s *challengeServer) serveHTTPSAltSvc(ctx context.Context, bindIP string, cert tls.Certificate, h3Port uint16) (uint16, error) {
	ln, err := tls.Listen("tcp", net.JoinHostPort(bindIP, "0"), &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		return 0, err
	}
	s.addCloser(ln)

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%d"; ma=86400`, h3Port))
		w.WriteHeader(http.StatusOK)
	})
	httpSrv := &http.Server{
		Handler:  mux,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	s.addCloser(httpSrv)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_ = httpSrv.Serve(ln)
	}()
	return uint16(port), nil
}

func (s *challengeServer) serveQUICPQC(ctx context.Context, bindIP string) (uint16, error) {
	var seenMu sync.Mutex
	seen := make(map[string]bool)
	serverHello := buildQUICPQCServerHello()
	return s.listenUDP(ctx, bindIP, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		if len(pkt) < 16 || pkt[0]&0x80 == 0 {
			return
		}
		version := binary.BigEndian.Uint32(pkt[1:5])
		if version != quicdtls.QUICVersion1 && version != quicdtls.QUICVersion2 {
			return
		}
		dlen := int(pkt[5])
		if dlen == 0 || 6+dlen > len(pkt) {
			return
		}
		dcid := pkt[6 : 6+dlen]
		key := string(pkt[1:5]) + ":" + string(dcid)
		seenMu.Lock()
		if seen[key] {
			seenMu.Unlock()
			return
		}
		if len(seen) > 512 {
			clear(seen)
		}
		seen[key] = true
		seenMu.Unlock()
		scid := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02}
		dgrams, err := quicdtls.BuildVersionedServerInitialDatagrams(version, dcid, scid, serverHello, 1200, false)
		if err != nil {
			return
		}
		for _, d := range dgrams {
			_, _ = pc.WriteTo(d, addr)
		}
	})
}

func (s *challengeServer) serveDTLS12(ctx context.Context, bindIP string) (uint16, error) {
	return s.listenUDP(ctx, bindIP, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		if len(pkt) < 26 || pkt[0] != 0x16 {
			return
		}
		if len(pkt) > 60 && pkt[60] == 0 {
			cookie := []byte("qaudit-dtls")
			hvrBody := make([]byte, 3+len(cookie))
			hvrBody[0], hvrBody[1], hvrBody[2] = 0xfe, 0xfd, byte(len(cookie))
			copy(hvrBody[3:], cookie)
			rec := make([]byte, 13+12+len(hvrBody))
			rec[0], rec[1], rec[2] = 0x16, 0xfe, 0xfd
			binary.BigEndian.PutUint16(rec[11:13], uint16(12+len(hvrBody)))
			rec[13], rec[16], rec[24] = 3, byte(len(hvrBody)), byte(len(hvrBody))
			copy(rec[25:], hvrBody)
			_, _ = pc.WriteTo(rec, addr)
			return
		}
		sh := make([]byte, 13+12+38)
		sh[0], sh[1], sh[2] = 0x16, 0xfe, 0xfd
		binary.BigEndian.PutUint16(sh[11:13], 12+38)
		sh[13], sh[16], sh[24], sh[25], sh[26] = 0x02, 38, 38, 0xfe, 0xfd
		binary.BigEndian.PutUint16(sh[60:62], 0xC02F)
		_, _ = pc.WriteTo(sh, addr)
	})
}

func (s *challengeServer) serveSSHPQC(ctx context.Context, bindIP string) (uint16, error) {
	return s.serveSSHBannerKEX(ctx, bindIP, "SSH-2.0-OpenSSH_9.9p1\r\n",
		"mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,kex-strict-s-v00@openssh.com",
		"ssh-ed25519", "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com")
}

func (s *challengeServer) serveSSHBannerKEX(ctx context.Context, bindIP, banner, kex, hostKey, enc, mac string) (uint16, error) {
	kexPkt := buildSSHKexInitPacket(kex, hostKey, enc, mac, "none")
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, banner)
		br := bufio.NewReader(c)
		_, _ = br.ReadString('\n')
		_, _ = c.Write(kexPkt)
	})
}

func (s *challengeServer) serveIKEv2PQC(ctx context.Context, bindIP string) (uint16, error) {
	return s.listenUDP(ctx, bindIP, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		if resp := handleIKEv2PQCPacket(pkt); resp != nil {
			_, _ = pc.WriteTo(resp, addr)
		}
	})
}

func (s *challengeServer) serveIKEv2TCP(ctx context.Context, bindIP string) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		for {
			pkt, err := ikev2.ReadTCP4500Frame(c)
			if err != nil {
				return
			}
			if resp := handleIKEv2PQCPacket(pkt); resp != nil {
				_, _ = c.Write(ikev2.FrameTCP4500(resp))
			}
		}
	})
}

func handleIKEv2PQCPacket(pkt []byte) []byte {
	natt, raw := stripNonESP(pkt)
	if len(raw) < 28 {
		return nil
	}
	ver, exch := raw[17], raw[18]
	if ver != ikeVersion20 || exch != ikeExchangeSAInit {
		return nil
	}
	initSPI := raw[0:8]
	respSPI := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	if ikeRequestHasWeakProposal(raw) {
		nNoProp := buildIKENotifyPayload(ikePayloadNone, ikeNotifyNoProposalChosen)
		return wrapIKEPacket(natt, initSPI, respSPI, ikePayloadNotify, ikeVersion20, ikeExchangeSAInit, 0x20, 0, nNoProp)
	}
	txs := [][]byte{
		buildIKETransform(ikeTxEncr, 20, []byte{0x80, 0x0e, 0x01, 0x00}),
		buildIKETransform(ikeTxPRF, 6, nil),
		buildIKETransform(ikeTxKE, 20, nil),
		buildIKETransform(ikeTxADDKE1, 35, nil), // ML-KEM-512
		buildIKETransform(ikeTxADDKE1, 36, nil), // ML-KEM-768
		buildIKETransform(ikeTxADDKE1, 37, nil), // ML-KEM-1024
	}
	prop := buildIKEProposal(1, 1, txs)
	sa := buildIKEGenericPayload(ikePayloadNotify, prop)
	nFrag := buildIKENotifyPayload(ikePayloadNotify, ikeNotifyFragSupported)
	nInter := buildIKENotifyPayload(ikePayloadNone, ikeNotifyIntermSupported)
	body := append(append(sa, nFrag...), nInter...)
	return wrapIKEPacket(natt, initSPI, respSPI, ikePayloadSA, ikeVersion20, ikeExchangeSAInit, 0x20, 0, body)
}

func (s *challengeServer) serveIKEv2Classical(ctx context.Context, bindIP string) (uint16, error) {
	return s.listenUDP(ctx, bindIP, func(pc net.PacketConn, addr net.Addr, pkt []byte) {
		natt, raw := stripNonESP(pkt)
		if len(raw) < 28 {
			return
		}
		initSPI := raw[0:8]
		respSPI := []byte{0x21, 0x31, 0x41, 0x51, 0x61, 0x71, 0x81, 0x91}
		ver, exch := raw[17], raw[18]
		if ver == ikeVersion10 && exch == ikeExchangeV1AggrMode {
			_, _ = pc.WriteTo(wrapIKEPacket(natt, initSPI, respSPI, ikePayloadNone, ikeVersion10, ikeExchangeV1AggrMode, 0, 0, nil), addr)
			return
		}
		if ver != ikeVersion20 || exch != ikeExchangeSAInit {
			return
		}
		txs := [][]byte{
			buildIKETransform(ikeTxEncr, 3, nil),
			buildIKETransform(ikeTxPRF, 2, nil),
			buildIKETransform(ikeTxInteg, 2, nil),
			buildIKETransform(ikeTxKE, 2, nil),
		}
		prop := buildIKEProposal(1, 1, txs)
		sa := buildIKEGenericPayload(ikePayloadNone, prop)
		_, _ = pc.WriteTo(wrapIKEPacket(natt, initSPI, respSPI, ikePayloadSA, ikeVersion20, ikeExchangeSAInit, 0x20, 0, sa), addr)
	})
}

func (s *challengeServer) serveSMTPStartTLS(ctx context.Context, bindIP string, tlsCfg *tls.Config, reject bool) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, "220 challenge.local ESMTP Ready\r\n")
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				_, _ = io.WriteString(c, "250-challenge.local\r\n250 STARTTLS\r\n")
			case upper == "STARTTLS":
				if reject || tlsCfg == nil {
					_, _ = io.WriteString(c, "454 4.7.0 TLS not available\r\n")
					return
				}
				_, _ = io.WriteString(c, "220 2.0.0 Ready to start TLS\r\n")
				hsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				fips140.WithoutEnforcement(func() {
					tc := tls.Server(c, tlsCfg)
					_ = tc.HandshakeContext(hsCtx)
					_ = tc.Close()
				})
				cancel()
				return
			case upper == "QUIT":
				_, _ = io.WriteString(c, "221 Bye\r\n")
				return
			default:
				_, _ = io.WriteString(c, "502 Unrecognized\r\n")
			}
		}
	})
}

func (s *challengeServer) serveCleartextHTTP(ctx context.Context, bindIP string) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(time.Second))
		br := bufio.NewReader(c)
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})
}

func (s *challengeServer) serveTCPRST(ctx context.Context, bindIP string) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
	})
}

func (s *challengeServer) serveTarpit(ctx context.Context, bindIP string, hold time.Duration) (uint16, error) {
	return s.serveTCP(ctx, bindIP, func(c net.Conn) {
		select {
		case <-ctx.Done():
		case <-time.After(hold):
		}
	})
}

// --- Low-level wire helpers ---

func readTLSHandshakeRecord(c net.Conn) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return 0, nil, err
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 4 || recLen > 16384 {
		return hdr[0], nil, io.ErrUnexpectedEOF
	}
	body := make([]byte, recLen)
	if _, err := io.ReadFull(c, body); err != nil {
		return hdr[0], nil, err
	}
	return hdr[0], body, nil
}

func buildTLS13ServerHelloMsg(cipherSuite, group uint16, keyShare []byte) []byte {
	var ksExt []byte
	ksExt = binary.BigEndian.AppendUint16(ksExt, group)
	ksExt = binary.BigEndian.AppendUint16(ksExt, uint16(len(keyShare)))
	ksExt = append(ksExt, keyShare...)

	var exts []byte
	exts = binary.BigEndian.AppendUint16(exts, 0x002b)
	exts = binary.BigEndian.AppendUint16(exts, 2)
	exts = binary.BigEndian.AppendUint16(exts, 0x0304)
	exts = binary.BigEndian.AppendUint16(exts, 0x0033)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(ksExt)))
	exts = append(exts, ksExt...)

	var body []byte
	body = binary.BigEndian.AppendUint16(body, 0x0303)
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	body = append(body, rnd[:]...)
	body = append(body, 0x00)
	body = binary.BigEndian.AppendUint16(body, cipherSuite)
	body = append(body, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 4+len(body))
	msg[0] = 0x02
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

func buildTLS13ServerHelloRecord(cipherSuite, group uint16, keyShare []byte) []byte {
	return wrapHandshakeRecord(buildTLS13ServerHelloMsg(cipherSuite, group, keyShare))
}

func wrapHandshakeRecord(msg []byte) []byte {
	rec := make([]byte, 5+len(msg))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(msg)))
	copy(rec[5:], msg)
	return rec
}

func clientHelloExtensions(hs []byte) []byte {
	pos := 4 + 2 + 32
	if pos >= len(hs) {
		return nil
	}
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return nil
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(hs) {
		return nil
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return nil
	}
	extLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+extLen > len(hs) {
		return nil
	}
	return hs[pos : pos+extLen]
}

func clientHelloHasExtension(hs []byte, want uint16) bool {
	exts := clientHelloExtensions(hs)
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if el > len(exts) {
			return false
		}
		if et == want {
			return true
		}
		exts = exts[el:]
	}
	return false
}

func clientHelloHasGroup(hs []byte, want uint16) bool {
	exts := clientHelloExtensions(hs)
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if el > len(exts) {
			return false
		}
		if et == 0x000a && el >= 2 {
			gLen := int(binary.BigEndian.Uint16(exts[0:2]))
			for i := 2; i+1 < 2+gLen && i+1 < el; i += 2 {
				if binary.BigEndian.Uint16(exts[i:i+2]) == want {
					return true
				}
			}
		}
		exts = exts[el:]
	}
	return false
}

func parseClientHelloKeyShareGroups(hs []byte) []uint16 {
	var out []uint16
	for g := range parseClientHelloKeyShareMap(hs) {
		out = append(out, g)
	}
	return out
}

func parseClientHelloKeyShareMap(hs []byte) map[uint16][]byte {
	out := make(map[uint16][]byte)
	exts := clientHelloExtensions(hs)
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if el > len(exts) {
			return out
		}
		if et == 0x0033 && el >= 2 {
			listLen := int(binary.BigEndian.Uint16(exts[0:2]))
			pos := 2
			for pos+4 <= 2+listLen && pos+4 <= el {
				grp := binary.BigEndian.Uint16(exts[pos : pos+2])
				kLen := int(binary.BigEndian.Uint16(exts[pos+2 : pos+4]))
				pos += 4
				if pos+kLen > el {
					break
				}
				out[grp] = bytes.Clone(exts[pos : pos+kLen])
				pos += kLen
			}
		}
		exts = exts[el:]
	}
	return out
}

func buildPostHandshakeCertRequest(ctxBytes []byte) []byte {
	var exts []byte
	exts = binary.BigEndian.AppendUint16(exts, tlsraw.ExtSignatureAlgorithms)
	exts = binary.BigEndian.AppendUint16(exts, 4)
	exts = binary.BigEndian.AppendUint16(exts, 2)
	exts = binary.BigEndian.AppendUint16(exts, tlsraw.SigECDSASecp256r1SHA256)

	var body []byte
	body = append(body, byte(len(ctxBytes)))
	body = append(body, ctxBytes...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 4+len(body))
	msg[0] = tlsraw.HandshakeCertificateRequest
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

type prefixConn struct {
	net.Conn
	buf []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func readChallengeTLSRecord(c net.Conn) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return 0, nil, err
	}
	rl := int(binary.BigEndian.Uint16(hdr[3:5]))
	if rl > 18432 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	pl := make([]byte, rl)
	if _, err := io.ReadFull(c, pl); err != nil {
		return 0, nil, err
	}
	return hdr[0], pl, nil
}

func tls13ServerHKDFExpandLabel(secret []byte, label string, ctx []byte, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	var info []byte
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

func tls13ServerDeriveSecret(secret []byte, label string, msgHash []byte) ([]byte, error) {
	if msgHash == nil {
		h := sha256.New()
		msgHash = h.Sum(nil)
	}
	return tls13ServerHKDFExpandLabel(secret, label, msgHash, 32)
}

func tls13ServerTrafficKeys(secret []byte) ([]byte, []byte) {
	k, _ := tls13ServerHKDFExpandLabel(secret, "key", nil, 16)
	iv, _ := tls13ServerHKDFExpandLabel(secret, "iv", nil, 12)
	return k, iv
}

func newChallengeAESGCM(key []byte) (cipher.AEAD, error) {
	var aead cipher.AEAD
	var err error
	fips140.WithoutEnforcement(func() {
		var blk cipher.Block
		blk, err = aes.NewCipher(key)
		if err == nil {
			aead, err = cipher.NewGCM(blk)
		}
	})
	return aead, err
}

func tls13ServerNonce(iv []byte, seq uint64) []byte {
	n := make([]byte, 12)
	copy(n, iv)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	for i := range 8 {
		n[4+i] ^= sb[i]
	}
	return n
}

func tls13ServerEncryptRecord(aead cipher.AEAD, iv []byte, seq uint64, innerType byte, content []byte) []byte {
	plain := make([]byte, len(content)+1)
	copy(plain, content)
	plain[len(content)] = innerType
	var aad [5]byte
	aad[0], aad[1], aad[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(aad[3:5], uint16(len(plain)+aead.Overhead()))
	var ct []byte
	fips140.WithoutEnforcement(func() {
		ct = aead.Seal(nil, tls13ServerNonce(iv, seq), plain, aad[:])
	})
	rec := make([]byte, 5+len(ct))
	copy(rec[:5], aad[:])
	copy(rec[5:], ct)
	return rec
}

func tls13ServerDecryptRecord(aead cipher.AEAD, iv []byte, seq uint64, ct []byte) (byte, []byte, error) {
	var aad [5]byte
	aad[0], aad[1], aad[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(aad[3:5], uint16(len(ct)))
	var plain []byte
	var err error
	fips140.WithoutEnforcement(func() {
		plain, err = aead.Open(nil, tls13ServerNonce(iv, seq), ct, aad[:])
	})
	if err != nil {
		return 0, nil, err
	}
	for i := len(plain) - 1; i >= 0; i-- {
		if plain[i] != 0 {
			return plain[i], plain[:i], nil
		}
	}
	return 0, nil, io.ErrUnexpectedEOF
}
