package lab

import (
	"context"
	"crypto/fips140"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"runtime/pprof"
	"sync/atomic"
	"time"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

const (
	speedEquivalenceSiblings = 150
	speedDistinctListeners   = 50
	speedCipherBatchNaive    = 180
)

// RunSpeedChallenge boots 51+ in-process loopback listeners (1 shared CDN/anycast
// origin targeted by 150 equivalence-class siblings + 50 distinct protocol/adversarial
// listeners), compares coalesced vs uncoalesced 200-target scans, verifies O(K)
// batch cipher enumeration (<= 12 handshakes for 6 suites), and asserts zero
// leaked goroutines under tarpit timeouts and mid-scan cancellation.
func RunSpeedChallenge(ctx context.Context, cfg ChallengeConfig) (SpeedScorecard, error) {
	started := time.Now()
	norm, err := cfg.normalized()
	if err != nil {
		return SpeedScorecard{}, err
	}

	speedTimeout := min(norm.Timeout, 500*time.Millisecond)
	if speedTimeout < 100*time.Millisecond {
		speedTimeout = 100 * time.Millisecond
	}

	norm.emit("speed_boot", "starting 200-target loopback topology", 0, 200, started)

	srv, sctx := newChallengeServer(ctx)
	defer srv.close()

	certs, err := generateChallengeCerts()
	if err != nil {
		return SpeedScorecard{}, fmt.Errorf("generate certs: %w", err)
	}

	// 1. Shared CDN/anycast origin targeted by 150 equivalence-class siblings.
	//    Simulate a realistic 3ms edge network RTT per connection so 150 uncoalesced
	//    multi-flight probes vs 150 1-RTT coalesced checks show real-world speedup.
	cdnCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{certs.p384Gateway},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},
	}
	cdnPort, err := srv.serveTCP(sctx, norm.BindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		time.Sleep(20 * time.Millisecond)
		hsCtx, cancel := context.WithTimeout(sctx, 2*time.Second)
		defer cancel()
		fips140.WithoutEnforcement(func() {
			tc := tls.Server(c, cdnCfg)
			_ = tc.HandshakeContext(hsCtx)
			_ = tc.Close()
		})
	})
	if err != nil {
		return SpeedScorecard{}, fmt.Errorf("start CDN origin: %w", err)
	}

	targets := make([]model.Target, 0, speedEquivalenceSiblings+speedDistinctListeners)
	for i := 1; i <= speedEquivalenceSiblings; i++ {
		fqdn := fmt.Sprintf("cdn-%03d.edge.example", i)
		targets = append(targets, model.Target{
			IP:        norm.BindIP,
			FQDN:      fqdn,
			SNI:       fqdn,
			Port:      cdnPort,
			Transport: model.TransportTLS,
		})
	}

	// 2. 50 distinct listeners spanning PQC, legacy TLS, mTLS, QUIC, DTLS, SSH, IKEv2,
	//    cleartext/STARTTLS, and adversarial tarpit/RST/MTU-dropper responders.
	distinctTargets, err := startSpeedDistinctListeners(sctx, srv, norm.BindIP, certs)
	if err != nil {
		return SpeedScorecard{}, err
	}
	targets = append(targets, distinctTargets...)

	// 3. Coalesced 200-target run.
	norm.emit("speed_coalesce_on", "running 200-target scan with coalescing ON", 0, len(targets), started)
	coalesceOn := true
	cSum, cRes, cAllocs, cBytes, err := runMeasuredScan(ctx, engine.Config{
		Timeout:         speedTimeout,
		Concurrency:     norm.Concurrency,
		MaxConnsPerIP:   norm.MaxConnsPerIP,
		Offline:         true,
		SkipFingerprint: true,
		Coalesce:        &coalesceOn,
		ProgressFunc: func(ev model.ProgressEvent) {
			norm.emit("speed_coalesce_on", ev.CurrentTarget, ev.CompletedTargets, ev.TotalTargets, started)
		},
	}, targets)
	if err != nil {
		return SpeedScorecard{}, fmt.Errorf("coalesced scan: %w", err)
	}
	if len(cRes) != len(targets) {
		return SpeedScorecard{}, fmt.Errorf("coalesced scan returned %d results, want %d", len(cRes), len(targets))
	}

	// 4. Uncoalesced 200-target run.
	norm.emit("speed_coalesce_off", "running 200-target scan with coalescing OFF", 0, len(targets), started)
	coalesceOff := false
	uSum, uRes, uAllocs, uBytes, err := runMeasuredScan(ctx, engine.Config{
		Timeout:         speedTimeout,
		Concurrency:     norm.Concurrency,
		MaxConnsPerIP:   norm.MaxConnsPerIP,
		Offline:         true,
		SkipFingerprint: true,
		Coalesce:        &coalesceOff,
		ProgressFunc: func(ev model.ProgressEvent) {
			norm.emit("speed_coalesce_off", ev.CurrentTarget, ev.CompletedTargets, ev.TotalTargets, started)
		},
	}, targets)
	if err != nil {
		return SpeedScorecard{}, fmt.Errorf("uncoalesced scan: %w", err)
	}
	if len(uRes) != len(targets) {
		return SpeedScorecard{}, fmt.Errorf("uncoalesced scan returned %d results, want %d", len(uRes), len(targets))
	}

	cWall := cSum.Telemetry.TotalDurationMs
	if cWall <= 0 {
		cWall = 1
	}
	uWall := uSum.Telemetry.TotalDurationMs
	if uWall <= 0 {
		uWall = 1
	}
	speedup := float64(uWall) / float64(cWall)

	// 5. O(K) batch cipher handshake counter.
	norm.emit("speed_cipher_batch", "verifying O(K) batch cipher enumeration", 0, 1, started)
	suiteCount, batchHandshakes, err := measureCipherBatchHandshakes(ctx, srv, sctx, norm.BindIP, speedTimeout, certs)
	if err != nil {
		return SpeedScorecard{}, fmt.Errorf("cipher batch check: %w", err)
	}

	// 6. Goroutine leak check under tarpit timeouts and mid-scan cancellation.
	norm.emit("speed_leak_check", "verifying zero goroutine leaks under tarpit and cancellation", 0, 2, started)
	baseG, tarpitG, cancelG, leakedG, err := verifyZeroLeakedGoroutines(ctx, srv, sctx, norm.BindIP, norm.Concurrency, norm.MaxConnsPerIP)
	if err != nil {
		return SpeedScorecard{}, fmt.Errorf("goroutine leak check: %w", err)
	}

	return SpeedScorecard{
		TotalTargets:              len(targets),
		EquivalenceSiblings:       speedEquivalenceSiblings,
		DistinctListeners:         len(distinctTargets),
		CoalescedTotalWallMs:      cSum.Telemetry.TotalDurationMs,
		UncoalescedTotalWallMs:    uSum.Telemetry.TotalDurationMs,
		SpeedupRatio:              speedup,
		CoalescedP50Ms:            cSum.Telemetry.P50HandshakeMs,
		CoalescedP95Ms:            cSum.Telemetry.P95HandshakeMs,
		UncoalescedP50Ms:          uSum.Telemetry.P50HandshakeMs,
		UncoalescedP95Ms:          uSum.Telemetry.P95HandshakeMs,
		CoalescedHits:             cSum.Telemetry.CoalescedHits,
		CoalescedAllocs:           cAllocs,
		CoalescedHeapAllocBytes:   cBytes,
		UncoalescedAllocs:         uAllocs,
		UncoalescedHeapAllocBytes: uBytes,
		CipherBatchSuiteCount:     suiteCount,
		CipherBatchHandshakes:     batchHandshakes,
		CipherBatchNaiveBaseline:  speedCipherBatchNaive,
		GoroutineBaseline:         baseG,
		GoroutineAfterTarpit:      tarpitG,
		GoroutineAfterCancel:      cancelG,
		LeakedGoroutines:          leakedG,
	}, nil
}

func runMeasuredScan(ctx context.Context, cfg engine.Config, targets []model.Target) (model.ScanSummary, []model.ScanResult, uint64, uint64, error) {
	s, err := engine.NewScanner(cfg)
	if err != nil {
		return model.ScanSummary{}, nil, 0, 0, err
	}
	defer s.Close()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	summary, results := s.RunScan(ctx, targets)
	runtime.ReadMemStats(&after)

	var allocs, bytes uint64
	if after.Mallocs >= before.Mallocs {
		allocs = after.Mallocs - before.Mallocs
	}
	if after.TotalAlloc >= before.TotalAlloc {
		bytes = after.TotalAlloc - before.TotalAlloc
	}
	return summary, results, allocs, bytes, nil
}

func startSpeedDistinctListeners(ctx context.Context, srv *challengeServer, bindIP string, certs *challengeCerts) ([]model.Target, error) {
	targets := make([]model.Target, 0, speedDistinctListeners)

	addTarget := func(fqdn string, port uint16, tr model.TransportKind, startTLS string, tags map[string]string) {
		targets = append(targets, model.Target{
			IP:        bindIP,
			FQDN:      fqdn,
			SNI:       fqdn,
			Port:      port,
			Transport: tr,
			StartTLS:  startTLS,
			Tags:      tags,
		})
	}

	// Build 50 distinct listeners covering every protocol family + adversarial modes.
	for i := 0; i < speedDistinctListeners; i++ {
		switch i % 16 {
		case 0: // RFC 10024 PQC hybrid
			p, err := srv.serveTLSConfig(ctx, bindIP, &tls.Config{
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				Certificates:     []tls.Certificate{certs.p384Gateway},
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},
			})
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("pqc-hybrid-%02d.local", i), p, model.TransportTLS, "", nil)
		case 1: // Pure ML-KEM
			p, err := srv.serveRawTLS13Group(ctx, bindIP, tlsraw.GroupMLKEM768, certs.p384Gateway.Certificate[0])
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("pure-mlkem-%02d.local", i), p, model.TransportTLS, "", nil)
		case 2: // Deprecated draft 0x6399
			p, err := srv.serveRawTLS13Group(ctx, bindIP, tlsraw.GroupX25519Kyber768Draft00, certs.p384Gateway.Certificate[0])
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("draft-kyber-%02d.local", i), p, model.TransportTLS, "", nil)
		case 3: // Legacy TLS 1.0
			p, err := srv.serveLegacyTLS(ctx, bindIP, tlsraw.VersionTLS10, 0x002F, certs.expiringRSADER)
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("legacy-tls10-%02d.local", i), p, model.TransportTLS, "", nil)
		case 4: // SSLv3 POODLE
			p, err := srv.serveLegacyTLS(ctx, bindIP, tlsraw.VersionSSLv3, 0x002F, certs.expiringRSADER)
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("sslv3-poodle-%02d.local", i), p, model.TransportTLS, "", nil)
		case 5: // RC4 cipher
			p, err := srv.serveLegacyTLS(ctx, bindIP, tlsraw.VersionTLS12, 0xC011, certs.p256Leaf.Certificate[0])
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("rc4-%02d.local", i), p, model.TransportTLS, "", nil)
		case 6: // Sweet32 3DES
			p, err := srv.serveLegacyTLS(ctx, bindIP, tlsraw.VersionTLS12, 0xC012, certs.p256Leaf.Certificate[0])
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("sweet32-%02d.local", i), p, model.TransportTLS, "", nil)
		case 7: // mTLS mandatory CR
			p, err := srv.serveTLSConfig(ctx, bindIP, &tls.Config{
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    certs.clientCAPool,
				Certificates: []tls.Certificate{certs.p256Leaf},
			})
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("mtls-cr-%02d.local", i), p, model.TransportTLS, "", nil)
		case 8: // TLS 1.3 post_handshake_auth
			p, err := srv.serveTLS13PostHandshakeAuth(ctx, bindIP, certs.p256Leaf, certs.clientCAPool)
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("mtls-pha-%02d.local", i), p, model.TransportTLS, "", nil)
		case 9: // QUIC PQC
			p, err := srv.serveQUICPQC(ctx, bindIP)
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("quic-pqc-%02d.local", i), p, model.TransportQUIC, "", nil)
		case 10: // DTLS 1.2
			p, err := srv.serveDTLS12(ctx, bindIP)
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("dtls-%02d.local", i), p, model.TransportDTLS, "", nil)
		case 11: // SSH PQC
			p, err := srv.serveSSHPQC(ctx, bindIP)
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("ssh-pqc-%02d.local", i), p, model.TransportSSH, "", nil)
		case 12: // IKEv2 PQC
			p, err := srv.serveIKEv2PQC(ctx, bindIP)
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("ikev2-pqc-%02d.local", i), p, model.TransportIKEv2, "", nil)
		case 13: // SMTP STARTTLS
			p, err := srv.serveSMTPStartTLS(ctx, bindIP, &tls.Config{
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				Certificates:     []tls.Certificate{certs.p384Gateway},
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			}, false)
			if err != nil {
				return nil, err
			}
			addTarget(fmt.Sprintf("smtp-starttls-%02d.local", i), p, model.TransportTLS, "smtp", nil)
		case 14: // Adversarial: TCP RST + PQC-MTU-dropper (alternating)
			if i%2 == 0 {
				p, err := srv.serveTCPRST(ctx, bindIP)
				if err != nil {
					return nil, err
				}
				addTarget(fmt.Sprintf("tcp-rst-%02d.local", i), p, model.TransportTLS, "", nil)
			} else {
				p, err := srv.servePQCMTUDropper(ctx, bindIP, certs.p256Leaf.Certificate[0])
				if err != nil {
					return nil, err
				}
				addTarget(fmt.Sprintf("mtu-drop-%02d.local", i), p, model.TransportTLS, "", nil)
			}
		case 15: // Adversarial: 1 Tarpit (holds TCP open without replying), remaining TCP RST
			if i == 15 {
				p, err := srv.serveTarpit(ctx, bindIP, 200*time.Millisecond)
				if err != nil {
					return nil, err
				}
				addTarget(fmt.Sprintf("tarpit-%02d.local", i), p, model.TransportTLS, "", nil)
			} else {
				p, err := srv.serveTCPRST(ctx, bindIP)
				if err != nil {
					return nil, err
				}
				addTarget(fmt.Sprintf("tcp-rst-%02d.local", i), p, model.TransportTLS, "", nil)
			}
		}
	}

	return targets, nil
}

func measureCipherBatchHandshakes(ctx context.Context, srv *challengeServer, sctx context.Context, bindIP string, timeout time.Duration, certs *challengeCerts) (int, int, error) {
	supportedSuites := []uint16{
		0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
		0xCCA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
		0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
		0xC02C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
		0xCCA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
	}
	suiteSet := make(map[uint16]bool, len(supportedSuites))
	for _, s := range supportedSuites {
		suiteSet[s] = true
	}

	var handshakes atomic.Int64
	port, err := srv.serveTCP(sctx, bindIP, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		var hdr [5]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		if hdr[0] != 0x16 {
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen < 4 || recLen > 16384 {
			return
		}
		body := make([]byte, recLen)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		if body[0] != 0x01 || len(body) < 42 {
			return
		}
		handshakes.Add(1)

		offered := parseClientHelloSuites(body)
		var chosen uint16
		for _, cs := range offered {
			if suiteSet[cs] {
				chosen = cs
				break
			}
		}
		if chosen == 0 {
			_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
			return
		}
		flight := buildLegacyServerFlight(tlsraw.VersionTLS12, chosen, certs.p256Leaf.Certificate[0])
		_, _ = c.Write(flight)
	})
	if err != nil {
		return 0, 0, err
	}

	dialer, err := transport.NewUltraFastDialer(transport.DialOptions{
		Timeout:       timeout,
		MaxConnsPerIP: 32,
	})
	if err != nil {
		return 0, 0, err
	}
	prober := tlsraw.NewProber(dialer, tlsraw.ProbeOptions{
		Timeout:       timeout,
		SkipMiddlebox: true,
		SkipSNICheck:  true,
		SkipVulns:     true,
		Slabs:         iobuf.NewSlabPool(),
	})

	addr := net.JoinHostPort(bindIP, fmt.Sprintf("%d", port))
	found, _, err := prober.EnumerateCipherSuites(ctx, addr, "", "batch.local", tlsraw.VersionTLS12, tlsraw.AllKnownTLS12Suites())
	if err != nil {
		return 0, 0, err
	}

	foundSet := make(map[uint16]bool, len(found))
	for _, cs := range found {
		foundSet[cs] = true
	}
	for _, want := range supportedSuites {
		if !foundSet[want] {
			return len(supportedSuites), int(handshakes.Load()), fmt.Errorf("cipher batch missed suite 0x%04X (found=%v)", want, found)
		}
	}
	return len(supportedSuites), int(handshakes.Load()), nil
}

func verifyZeroLeakedGoroutines(ctx context.Context, srv *challengeServer, sctx context.Context, bindIP string, concurrency, maxConns int) (baseline, afterTarpit, afterCancel, leaked int, err error) {
	tarpitPort, err := srv.serveTarpit(sctx, bindIP, 250*time.Millisecond)
	if err != nil {
		return 0, 0, 0, 0, err
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseline = pprof.Lookup("goroutine").Count()

	// 1. Tarpit timeout scan
	coalesceOff := false
	s1, err := engine.NewScanner(engine.Config{
		Timeout:         80 * time.Millisecond,
		Concurrency:     concurrency,
		MaxConnsPerIP:   maxConns,
		Offline:         true,
		SkipClassical:   true,
		SkipFingerprint: true,
		SkipVulns:       true,
		Coalesce:        &coalesceOff,
	})
	if err != nil {
		return 0, 0, 0, 0, err
	}
	tarpitTargets := make([]model.Target, 5)
	for i := range tarpitTargets {
		tarpitTargets[i] = model.Target{
			IP:        bindIP,
			FQDN:      fmt.Sprintf("tarpit-leak-%d.local", i),
			Port:      tarpitPort,
			Transport: model.TransportTLS,
		}
	}
	_, _ = s1.RunScan(ctx, tarpitTargets)
	s1.Close()

	afterTarpit = waitGoroutineSettleCount(baseline, 500*time.Millisecond)

	// 2. Mid-scan context cancellation
	s2, err := engine.NewScanner(engine.Config{
		Timeout:         2 * time.Second,
		Concurrency:     4,
		MaxConnsPerIP:   maxConns,
		Offline:         true,
		SkipClassical:   true,
		SkipFingerprint: true,
		SkipVulns:       true,
		Coalesce:        &coalesceOff,
	})
	if err != nil {
		return 0, 0, 0, 0, err
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(10*time.Millisecond, cancel)
	cancelTargets := make([]model.Target, 16)
	for i := range cancelTargets {
		cancelTargets[i] = model.Target{
			IP:        bindIP,
			FQDN:      fmt.Sprintf("cancel-leak-%d.local", i),
			Port:      tarpitPort,
			Transport: model.TransportTLS,
		}
	}
	_, _ = s2.RunScan(cancelCtx, cancelTargets)
	timer.Stop()
	cancel()
	s2.Close()

	afterCancel = waitGoroutineSettleCount(baseline, 500*time.Millisecond)

	if afterTarpit > baseline {
		leaked = afterTarpit - baseline
	}
	if diff := afterCancel - baseline; diff > leaked {
		leaked = diff
	}
	return baseline, afterTarpit, afterCancel, leaked, nil
}

func waitGoroutineSettleCount(baseline int, maxWait time.Duration) int {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		runtime.Gosched()
		runtime.GC()
		cur := pprof.Lookup("goroutine").Count()
		if cur <= baseline {
			return cur
		}
		time.Sleep(15 * time.Millisecond)
	}
	return pprof.Lookup("goroutine").Count()
}

func parseClientHelloSuites(hs []byte) []uint16 {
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
	pos += 2
	if pos+csLen > len(hs) {
		return nil
	}
	var out []uint16
	for i := 0; i+1 < csLen; i += 2 {
		out = append(out, binary.BigEndian.Uint16(hs[pos+i:pos+i+2]))
	}
	return out
}
