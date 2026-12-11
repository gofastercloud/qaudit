package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofastercloud/qaudit/pkg/fingerprint"
	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/probers/dnscrypto"
	"github.com/gofastercloud/qaudit/pkg/probers/httpdowngrade"
	"github.com/gofastercloud/qaudit/pkg/probers/ikev2"
	"github.com/gofastercloud/qaudit/pkg/probers/quicdtls"
	"github.com/gofastercloud/qaudit/pkg/probers/sshraw"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
	vulnengine "github.com/gofastercloud/qaudit/pkg/vuln/engine"
)

// VulnCorrelator is the Phase 7 zero-I/O vulnerability correlation hook.
type VulnCorrelator interface {
	CorrelateResult(targetIP netip.Addr, targetPort uint16, fqdn string, tx *model.ProtocolTranscript, fp *model.FingerprintResult) ([]model.VulnFinding, string, error)
}

// PostProbeHook allows Phase 8 PKI, HTTP-downgrade, and MITM detectors to enrich ScanResults.
type PostProbeHook func(ctx context.Context, res *model.ScanResult)

// ProgressPhase, ProgressEvent, and ProgressFunc are re-exported from pkg/model for convenience.
type (
	ProgressPhase = model.ProgressPhase
	ProgressEvent = model.ProgressEvent
	ProgressFunc  = model.ProgressFunc
	ScanConfig    = Config
)

// Config configures Scanner concurrency, timeouts, and probe options.
type Config struct {
	Timeout         time.Duration
	Gentle          bool
	MaxConnsPerIP   int
	Concurrency     int
	Offline         bool
	ProxyURL        string
	SkipClassical   bool
	SkipFingerprint bool
	SkipVulns       bool
	Coalesce        *bool
	ProgressFunc    model.ProgressFunc
	DNSResolver     *dnscrypto.Resolver
	KeyRing         *iobuf.KeyRing
	Dialer          transport.Dialer
	VulnCorrelator  VulnCorrelator
	PostHooks       []PostProbeHook
}

// Scanner orchestrates the 2-Wave parallel RTT collapse audit pipeline.
type Scanner struct {
	cfg        Config
	dialer     transport.Dialer
	ownKeyRing bool
	fpMatcher  *fingerprint.Matcher
	scanSeq    atomic.Uint64
}

// NewScanner initializes a Scanner from cfg. Call Close() when done.
func NewScanner(cfg Config) (*Scanner, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 32
	}
	if cfg.MaxConnsPerIP <= 0 {
		if cfg.Gentle {
			cfg.MaxConnsPerIP = transport.GentleMaxConnsPerIP
		} else {
			cfg.MaxConnsPerIP = transport.DefaultMaxConnsPerIP
		}
	}

	var err error
	dialer := cfg.Dialer
	if dialer == nil {
		dialer, err = transport.NewUltraFastDialer(transport.DialOptions{
			Timeout:       cfg.Timeout,
			Gentle:        cfg.Gentle,
			MaxConnsPerIP: cfg.MaxConnsPerIP,
			ProxyURL:      cfg.ProxyURL,
		})
		if err != nil {
			return nil, err
		}
	}

	kr := cfg.KeyRing
	ownKR := false
	if kr == nil {
		kr, err = iobuf.NewKeyRing(256, 5*time.Second)
		if err != nil {
			return nil, err
		}
		ownKR = true
	}

	matcher, err := fingerprint.NewDefaultMatcher()
	if err != nil {
		if ownKR {
			kr.Close()
		}
		return nil, err
	}

	cfg.KeyRing = kr

	return &Scanner{
		cfg:        cfg,
		dialer:     dialer,
		ownKeyRing: ownKR,
		fpMatcher:  matcher,
	}, nil
}

// Close releases background KeyRing resources if owned by this Scanner.
func (s *Scanner) Close() {
	if s.ownKeyRing && s.cfg.KeyRing != nil {
		s.cfg.KeyRing.Close()
	}
}

func formatScanID(ms int64, seq uint64) string {
	var buf [48]byte
	b := append(buf[:0], "qaudit-"...)
	b = strconv.AppendInt(b, ms, 10)
	b = append(b, '-')
	b = strconv.AppendUint(b, seq, 10)
	return string(b)
}

// ScanTarget executes the 2-Wave audit on a single Target.
func (s *Scanner) ScanTarget(ctx context.Context, target model.Target) model.ScanResult {
	started := time.Now().UTC()
	res := model.ScanResult{
		ScanID:    formatScanID(started.UnixMilli(), s.scanSeq.Add(1)),
		StartedAt: started,
		Target:    target,
	}

	var netMu sync.Mutex
	var waveWG sync.WaitGroup
	var tlsExt *tlsraw.ExtendedResult

	addr, _ := netip.ParseAddr(target.IP)

	// Wave 0b: Pooled DNS crypto lookup when FQDN is present
	if target.FQDN != "" && s.cfg.DNSResolver != nil && !s.cfg.Offline {
		waveWG.Add(1)
		go func() {
			defer waveWG.Done()
			dnsRes := s.cfg.DNSResolver.LookupAll(ctx, target.FQDN, target.Port)
			netMu.Lock()
			res.Transcript.DNS = dnsRes
			netMu.Unlock()
		}()
	}

	// Wave 1: Protocol probes + concurrent fingerprinting
	dialer := s.dialer
	if target.ProxyProto == "v2" || target.ProxyProto == "v2-local" {
		dialer = &transport.ProxyProtoDialer{
			Base:         s.dialer,
			LocalMode:    target.ProxyProto == "v2-local",
			AuthoritySNI: target.SNI,
		}
	}
	waveWG.Add(1)
	go func() {
		defer waveWG.Done()
		switch target.Transport {
		case model.TransportQUIC:
			var share []byte
			if s.cfg.KeyRing != nil {
				share = s.cfg.KeyRing.Next().X25519MLKEM768Share[:]
			}
			qRes, _ := quicdtls.ProbeQUICWithBudget(ctx, dialer, target, share, s.cfg.Timeout)
			var qtx *model.QUICTranscript
			if qRes != nil {
				qtx = qRes.Transcript
			}
			netMu.Lock()
			res.Transcript.QUIC = qtx
			netMu.Unlock()

		case model.TransportDTLS:
			dRes, _ := quicdtls.ProbeDTLSWithMTU(ctx, dialer, target, 0, s.cfg.Timeout)
			var dtx *model.DTLSTranscript
			if dRes != nil {
				dtx = dRes.Transcript
			}
			netMu.Lock()
			res.Transcript.DTLS = dtx
			netMu.Unlock()

		case model.TransportSSH:
			sp := sshraw.NewProber(dialer, s.cfg.Timeout, s.cfg.Gentle)
			sRes, sshErr := sp.ProbeAudit(ctx, target)
			var stx *model.SSHTranscript
			if sRes != nil && sRes.Transcript != nil {
				stx = sRes.Transcript
				stx.KEXPosture = string(sRes.KEXPosture)
				stx.CompositePQCHostKeys = sRes.CompositePQCHostKeys
				stx.ObsoleteOpenSSHAlgorithms = sRes.ObsoleteOpenSSHAlgorithms
			}
			sshStatus := classifySSHProbeStatus(stx, sshErr)
			netMu.Lock()
			res.Transcript.SSH = stx
			res.ProbeStatus = sshStatus
			if stx != nil {
				res.Fingerprint.HASSH = fingerprint.ComputeHASSH(stx)
			}
			netMu.Unlock()

		case model.TransportIKEv2:
			ip := ikev2.NewProber(dialer, s.cfg.Timeout)
			var iRes *ikev2.AuditResult
			var ikeErr error
			if target.Tags["ike_tcp"] == "true" {
				iRes, ikeErr = ip.ProbeTCP(ctx, target)
			} else {
				iRes, ikeErr = ip.ProbeAudit(ctx, target)
			}
			var itx *model.IKEv2Transcript
			if iRes != nil && iRes.Transcript != nil {
				itx = iRes.Transcript
				itx.PPKSupported = iRes.PPKSupported
				itx.TCP4500Used = iRes.TCP4500Used
			}
			ikeStatus := classifyIKEv2ProbeStatus(itx, ikeErr)
			netMu.Lock()
			res.Transcript.IKEv2 = itx
			res.ProbeStatus = ikeStatus
			netMu.Unlock()

		default: // TransportTLS (with optional StartTLS)
			tp := tlsraw.NewProber(dialer, tlsraw.ProbeOptions{
				Timeout:       s.cfg.Timeout,
				Gentle:        s.cfg.Gentle,
				SkipClassical: s.cfg.SkipClassical,
				SkipVulns:     s.cfg.SkipVulns,
				KeyRing:       s.cfg.KeyRing,
			})
			var fpWG sync.WaitGroup
			var jarmStr, pqjarmStr string
			var alertVecs []model.AlertVector

			if !s.cfg.SkipFingerprint && target.StartTLS == "" {
				fpWG.Add(3)
				go func() {
					defer fpWG.Done()
					jarmStr, _ = fingerprint.ComputeJARM(ctx, dialer, target, s.cfg.Timeout)
				}()
				go func() {
					defer fpWG.Done()
					pqjarmStr = fingerprint.ComputePQJARM(ctx, dialer, target, s.cfg.KeyRing, s.cfg.Timeout)
				}()
				go func() {
					defer fpWG.Done()
					alertVecs = fingerprint.ProbeAlertVectors(ctx, dialer, target, s.cfg.Timeout)
				}()
			}

			ext, tlsErr := tp.ProbeExtended(ctx, target)
			fpWG.Wait()

			var ttx *model.TLSTranscript
			if ext != nil {
				ttx = ext.Transcript
			}
			if ttx != nil && target.StartTLS == "" && !s.cfg.Offline {
				checkAltSvcBlackhole(ctx, dialer, target, ttx, s.cfg.Timeout)
			}
			tlsStatus := classifyTLSProbeStatus(target, ttx, tlsErr)

			netMu.Lock()
			tlsExt = ext
			res.Transcript.TLS = ttx
			res.ProbeStatus = tlsStatus
			res.Fingerprint.JARM = jarmStr
			res.Fingerprint.PQJARM = pqjarmStr
			res.Fingerprint.AlertVectors = alertVecs
			if ttx != nil {
				res.Fingerprint.ServerHelloHash = fingerprint.ComputeServerHelloHash(ttx)
			}
			netMu.Unlock()
		}
	}()

	waveWG.Wait()

	// Fingerprinting attribution & optional JA4+ (only populated when built with ja4plus_noncommercial)
	res.Fingerprint.JA4Plus = fingerprint.ComputeJA4Plus(&res.Transcript)
	res.Fingerprint.Attribution = s.fpMatcher.Attribute(&res.Fingerprint, &res.Transcript)

	// Zero-extra-packet service classification
	res.Service = ClassifyService(target, &res.Transcript, &res.Fingerprint)

	// Phase 7 zero-I/O CVE/KEV correlation hook (if attached) or default wire-confirmed CVEs
	if !s.cfg.SkipVulns {
		if s.cfg.VulnCorrelator != nil {
			vulns, warn, err := s.cfg.VulnCorrelator.CorrelateResult(addr, target.Port, target.FQDN, &res.Transcript, &res.Fingerprint)
			if err == nil {
				res.Vulnerabilities = vulns
			}
			if warn != "" {
				res.VulnDBWarning = warn
			}
		} else {
			res.Vulnerabilities = vulnengine.EvaluateWireConfirmedCVEs(&res.Transcript)
			if tlsExt != nil {
				res.Vulnerabilities = mergeVulnFindings(res.Vulnerabilities, evalTLSExtVulns(tlsExt))
			}
		}
	}

	// Wave 2B PKI enrichment (RFC 10073 composite decomposition, Must-Staple, SCTs, AIA, SC-081v3)
	res.Findings = append(res.Findings, enrichAndEvaluatePKI(target, res.Transcript.TLS)...)

	// Pure cryptographic posture findings (protocol, cipher, cert, PQC-readiness)
	if res.ProbeStatus != model.ProbeStatusEgressBlocked {
		res.Findings = append(res.Findings, EvaluateCryptoFindings(target, &res.Transcript, time.Now().UTC())...)
		if tlsExt != nil {
			res.Findings = append(res.Findings, EvaluateTLSExtendedFindings(target, tlsExt, res.Findings)...)
		}
	}

	// Phase 8 post-handshake hooks
	for _, hook := range s.cfg.PostHooks {
		hook(ctx, &res)
	}

	res.CompletedAt = time.Now().UTC()
	res.Summary = SummarizeFindings(res.Findings, res.CompletedAt.Sub(started))
	return res
}

// ScanAll scans targets concurrently and streams ScanResult values as they finish.
func (s *Scanner) ScanAll(ctx context.Context, targets []model.Target) <-chan model.ScanResult {
	if len(targets) == 0 {
		out := make(chan model.ScanResult)
		close(out)
		return out
	}
	out := make(chan model.ScanResult, min(len(targets)+1, 64))
	sem := make(chan struct{}, s.cfg.Concurrency)
	var wg sync.WaitGroup

	go func() {
		defer close(out)
		for _, tgt := range targets {
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func(t model.Target) {
				defer wg.Done()
				defer func() { <-sem }()
				r := s.ScanTarget(ctx, t)
				select {
				case out <- r:
				case <-ctx.Done():
				}
			}(tgt)
		}
		wg.Wait()
	}()

	return out
}

// ScanFromCT converts newly discovered CT SANs into port-443 TLS targets and scans them.
func (s *Scanner) ScanFromCT(ctx context.Context, discovered []model.DiscoveredDomain, resolver *dnscrypto.Resolver) <-chan model.ScanResult {
	var inputs []string
	seen := make(map[string]bool)
	for _, d := range discovered {
		name := d.FQDN
		if len(name) > 2 && name[:2] == "*." {
			name = name[2:]
		}
		if !seen[name] {
			seen[name] = true
			inputs = append(inputs, name)
		}
	}
	targets, _ := ExpandTargets(ctx, inputs, []uint16{443}, resolver)
	return s.ScanAll(ctx, targets)
}

// SummarizeFindings builds ScanSummary counts and max severity.
func SummarizeFindings(findings []model.Finding, dur time.Duration) model.ScanSummary {
	bySev := map[model.Severity]int{
		model.SeverityInfo:     0,
		model.SeverityLow:      0,
		model.SeverityMedium:   0,
		model.SeverityHigh:     0,
		model.SeverityCritical: 0,
	}
	maxSev := model.SeverityInfo
	for _, f := range findings {
		bySev[f.Severity]++
		if model.SeverityRank(f.Severity) > model.SeverityRank(maxSev) {
			maxSev = f.Severity
		}
	}
	return model.ScanSummary{
		TotalFindings: len(findings),
		BySeverity:    bySev,
		MaxSeverity:   maxSev,
		DurationMs:    dur.Milliseconds(),
	}
}

// RunScan executes a full batch scan with zero-target short-circuiting, optional two-stage
// equivalence-class coalescing, live progress events, and phase/latency telemetry.
func (s *Scanner) RunScan(ctx context.Context, targets []model.Target) (model.ScanSummary, []model.ScanResult) {
	scanStart := time.Now()
	if len(targets) == 0 {
		elapsed := time.Since(scanStart)
		summary := SummarizeFindings(nil, elapsed)
		summary.Telemetry = &model.ScanTelemetry{
			TotalDurationMs: elapsed.Milliseconds(),
		}
		summary.Warnings = []model.ScanWarning{
			model.ZeroTargetsWarning{
				Code:    "ZERO_TARGETS",
				Message: "zero active targets to scan",
			},
		}
		return summary, nil
	}

	emitProgress := func(phase model.ProgressPhase, completed, hits int, cur string) {
		if s.cfg.ProgressFunc == nil {
			return
		}
		s.cfg.ProgressFunc(model.ProgressEvent{
			Phase:            phase,
			CompletedTargets: completed,
			TotalTargets:     len(targets),
			CoalescedHits:    hits,
			CurrentTarget:    cur,
			Elapsed:          time.Since(scanStart),
		})
	}

	resolveStart := time.Now()
	emitProgress(model.PhaseResolve, 0, 0, "")
	resolveDur := time.Since(resolveStart)

	coalesceEnabled := len(targets) >= 10
	if s.cfg.Coalesce != nil {
		coalesceEnabled = *s.cfg.Coalesce
	}

	var plan coalescePlan
	var coalesceDur time.Duration
	if coalesceEnabled {
		coalesceStart := time.Now()
		emitProgress(model.PhaseCoalesce, 0, 0, "")
		plan = s.buildCoalescePlan(ctx, targets)
		coalesceDur = time.Since(coalesceStart)
	} else {
		plan = coalescePlan{
			anchors:       targets,
			anchorIdxByID: make([]int, len(targets)),
			coalescedFrom: make([]int, len(targets)),
		}
		for i := range targets {
			plan.anchorIdxByID[i] = i
			plan.coalescedFrom[i] = -1
		}
	}

	probeStart := time.Now()
	anchorResults := make([]model.ScanResult, len(plan.anchors))
	conc := s.cfg.Concurrency
	if conc <= 0 {
		conc = 32
	}
	if conc > len(plan.anchors) {
		conc = len(plan.anchors)
	}

	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var completed atomic.Int64
	coalescedHits := 0
	for _, fromIdx := range plan.coalescedFrom {
		if fromIdx >= 0 {
			coalescedHits++
		}
	}
	classSizes := make([]int, len(plan.anchors))
	for _, anchorPos := range plan.anchorIdxByID {
		classSizes[anchorPos]++
	}

probeLoop:
	for i, anchor := range plan.anchors {
		if ctx.Err() != nil {
			break probeLoop
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break probeLoop
		}
		if ctx.Err() != nil {
			<-sem
			break probeLoop
		}
		wg.Add(1)
		go func(idx int, t model.Target) {
			defer wg.Done()
			defer func() { <-sem }()
			r := s.ScanTarget(ctx, t)
			anchorResults[idx] = r
			doneCount := int(completed.Add(int64(classSizes[idx])))
			lbl := t.FQDN
			if lbl == "" {
				lbl = t.IP
			}
			emitProgress(model.PhaseProbe, doneCount, coalescedHits, lbl)
		}(i, anchor)
	}
	wg.Wait()
	probeDur := time.Since(probeStart)

	results := make([]model.ScanResult, 0, len(targets))
	var allFindings []model.Finding
	var handshakeDurs []int64

	for i, tgt := range targets {
		anchorPos := plan.anchorIdxByID[i]
		anchorRes := anchorResults[anchorPos]
		if anchorRes.ScanID == "" {
			continue
		}
		var res model.ScanResult
		if plan.coalescedFrom[i] >= 0 {
			anchorTgt := targets[plan.coalescedFrom[i]]
			anchorHost := anchorTgt.FQDN
			if anchorHost == "" {
				anchorHost = anchorTgt.IP
			}
			anchorLabel := fmt.Sprintf("%s:%d", anchorHost, anchorTgt.Port)
			res = cloneCoalescedResult(anchorRes, tgt, anchorLabel, s.scanSeq.Add(1))
		} else {
			res = anchorRes
			handshakeDurs = append(handshakeDurs, res.CompletedAt.Sub(res.StartedAt).Milliseconds())
		}
		results = append(results, res)
		allFindings = append(allFindings, res.Findings...)
	}

	emitProgress(model.PhaseProbe, len(targets), coalescedHits, "")

	if spkiAdded := applySPKIReuseFindings(results); len(spkiAdded) > 0 {
		allFindings = append(allFindings, spkiAdded...)
	}

	totalDur := time.Since(scanStart)
	summary := SummarizeFindings(allFindings, totalDur)
	summary.Telemetry = &model.ScanTelemetry{
		ResolveDurationMs:  resolveDur.Milliseconds(),
		CoalesceDurationMs: coalesceDur.Milliseconds(),
		ProbeDurationMs:    probeDur.Milliseconds(),
		TotalDurationMs:    totalDur.Milliseconds(),
		P50HandshakeMs:     percentileMs(handshakeDurs, 50),
		P95HandshakeMs:     percentileMs(handshakeDurs, 95),
		CoalescedHits:      coalescedHits,
	}
	for i := range results {
		results[i].Summary.Telemetry = summary.Telemetry
	}
	return summary, results
}

func percentileMs(durs []int64, pct int) int64 {
	if len(durs) == 0 {
		return 0
	}
	cp := append([]int64(nil), durs...)
	slices.Sort(cp)
	idx := (pct*(len(cp)-1) + 50) / 100
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func checkAltSvcBlackhole(ctx context.Context, dialer transport.Dialer, target model.Target, ttx *model.TLSTranscript, timeout time.Duration) {
	if ttx == nil {
		return
	}
	host := target.IP
	if host == "" {
		host = target.FQDN
	}
	var h3Ports []uint16
	for _, hdr := range ttx.EdgeHeaders {
		lower := strings.ToLower(hdr)
		if !strings.HasPrefix(lower, "alt-svc:") {
			continue
		}
		val := strings.TrimSpace(hdr[len("alt-svc:"):])
		h3Ports = append(h3Ports, httpdowngrade.ParseAltSvcH3Ports(val)...)
	}
	if len(h3Ports) == 0 && ttx.NegotiatedVersion != "" && (ttx.ALPN == "http/1.1" || ttx.ALPN == "h2" || target.Tags["http_probe"] == "true") {
		httpsURL := fmt.Sprintf("https://%s", net.JoinHostPort(host, fmt.Sprintf("%d", target.Port)))
		if httpRes, err := httpdowngrade.ProbeHTTPS(ctx, httpsURL, "", min(timeout, time.Second)); err == nil && httpRes != nil {
			if httpRes.AltSvcHeader != "" {
				ttx.EdgeHeaders = append(ttx.EdgeHeaders, "Alt-Svc: "+httpRes.AltSvcHeader)
				h3Ports = append(h3Ports, httpRes.AltSvcH3Ports...)
			}
		}
	}
	if len(h3Ports) == 0 {
		return
	}
	auditRes := &httpdowngrade.AuditResult{
		AltSvcHasH3:   true,
		AltSvcH3Port:  h3Ports[0],
		AltSvcH3Ports: h3Ports,
	}
	_ = httpdowngrade.CheckAltSvcQUICBlackhole(ctx, dialer, host, auditRes, timeout)
	if auditRes.QUICBlackholeDetected {
		ttx.QUICBlackholeDetected = true
		ttx.AltSvcH3Port = auditRes.AltSvcH3Port
	}
}

func evalTLSExtVulns(ext *tlsraw.ExtendedResult) []model.VulnFinding {
	if ext == nil || ext.Transcript == nil {
		return nil
	}
	tx := ext.Transcript
	v := ext.Vulns
	var rc4 bool
	for _, ws := range tx.WeakSuites {
		if strings.Contains(strings.ToUpper(ws), "RC4") {
			rc4 = true
			break
		}
	}
	return vulnengine.EvaluateTLSVulnSignals(vulnengine.TLSVulnSignals{
		HeartbleedVulnerable:   v.HeartbleedVulnerable,
		CCSInjectionVulnerable: v.CCSInjectionVulnerable,
		ROBOTVulnerable:        v.ROBOTVulnerable,
		TicketbleedVulnerable:  v.TicketbleedVulnerable,
		CRIMEVulnerable:        v.CRIMEVulnerable || tx.CompressionEnabled,
		LUCKY13Vulnerable:      v.LUCKY13Vulnerable,
		DHEatVulnerable:        v.DHEatVulnerable || v.FFDHEMaxBits >= 4096,
		Sweet32Supported:       v.Sweet32Supported,
		RC4Supported:           rc4,
		POODLESupported:        v.POODLESupported,
		DROWNSupported:         v.DROWNSupported,
		LogjamBits:             tx.FFDHEMinBits,
	})
}

func mergeVulnFindings(base, extra []model.VulnFinding) []model.VulnFinding {
	if len(extra) == 0 {
		return base
	}
	seen := make(map[string]bool, len(base))
	for _, v := range base {
		seen[v.CVEID] = true
	}
	for _, v := range extra {
		if !seen[v.CVEID] {
			seen[v.CVEID] = true
			base = append(base, v)
		}
	}
	return base
}

func classifyTLSProbeStatus(target model.Target, ttx *model.TLSTranscript, tlsErr error) model.ProbeStatus {
	if ttx != nil && ttx.ProbeStatus != "" {
		return ttx.ProbeStatus
	}
	if tlsErr != nil {
		status := tlsraw.ClassifyDialError(target, tlsErr)
		if ttx != nil {
			ttx.ProbeStatus = status
		}
		return status
	}
	if ttx != nil && (ttx.NegotiatedVersion != "" || len(ttx.Certificates) > 0) {
		ttx.ProbeStatus = model.ProbeStatusOK
		return model.ProbeStatusOK
	}
	return model.ProbeStatusError
}

func classifySSHProbeStatus(stx *model.SSHTranscript, sshErr error) model.ProbeStatus {
	if stx != nil && (stx.Banner != "" || len(stx.KexAlgorithms) > 0) {
		return model.ProbeStatusOK
	}
	if sshErr != nil {
		var opErr *net.OpError
		if errors.As(sshErr, &opErr) && opErr.Op == "dial" {
			return model.ProbeStatusUnreachable
		}
		return model.ProbeStatusError
	}
	return model.ProbeStatusError
}

func classifyIKEv2ProbeStatus(itx *model.IKEv2Transcript, ikeErr error) model.ProbeStatus {
	if itx != nil && (itx.ResponderSPI != "" ||
		len(itx.DHGroups) > 0 ||
		len(itx.ClassicalAcceptedGroups) > 0 ||
		len(itx.ADDKEMLKEMSupported) > 0 ||
		len(itx.EncryptionAlgorithms) > 0 ||
		len(itx.PRFAlgorithms) > 0 ||
		len(itx.IntegrityAlgorithms) > 0 ||
		itx.SelectedProposal != "" ||
		itx.IKEv1AggressiveMode) {
		return model.ProbeStatusOK
	}
	if ikeErr != nil {
		var opErr *net.OpError
		if errors.As(ikeErr, &opErr) && opErr.Op == "dial" {
			return model.ProbeStatusUnreachable
		}
		return model.ProbeStatusError
	}
	return model.ProbeStatusUnreachable
}
