package engine

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofastercloud/qaudit/pkg/fingerprint"
	"github.com/gofastercloud/qaudit/pkg/iobuf"
	"github.com/gofastercloud/qaudit/pkg/intel"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/policy"
	"github.com/gofastercloud/qaudit/pkg/probers/dnscrypto"
	"github.com/gofastercloud/qaudit/pkg/probers/ikev2"
	"github.com/gofastercloud/qaudit/pkg/probers/quicdtls"
	"github.com/gofastercloud/qaudit/pkg/probers/sshraw"
	"github.com/gofastercloud/qaudit/pkg/probers/tlsraw"
	"github.com/gofastercloud/qaudit/pkg/transport"
)

// VulnCorrelator is the Phase 7 zero-I/O vulnerability correlation hook.
type VulnCorrelator interface {
	CorrelateResult(targetIP netip.Addr, targetPort uint16, fqdn string, tx *model.ProtocolTranscript, fp *model.FingerprintResult) ([]model.VulnFinding, string, error)
}

// PostProbeHook allows Phase 8 PKI, HTTP-downgrade, and MITM detectors to enrich ScanResults.
type PostProbeHook func(ctx context.Context, res *model.ScanResult)

// Config configures Scanner concurrency, timeouts, policies, and enrichment sources.
type Config struct {
	Timeout         time.Duration
	Gentle          bool
	MaxConnsPerIP   int
	Concurrency     int
	Offline         bool
	ProxyURL        string
	Policies        []string
	SkipClassical   bool
	SkipFingerprint bool
	CloudTrie       *intel.CloudTrie
	GeoReader       *intel.GeoReader
	DNSResolver     *dnscrypto.Resolver
	KeyRing         *iobuf.KeyRing
	VulnCorrelator   VulnCorrelator
	VRPTable         *intel.VRPTable
	DomainAgeChecker *intel.DomainAgeChecker
	SSLBL            *intel.SSLBLStore
	PostHooks        []PostProbeHook
}

// Scanner orchestrates the 2-Wave parallel RTT collapse audit pipeline.
type Scanner struct {
	cfg          Config
	dialer       transport.Dialer
	ownKeyRing   bool
	liveFallback *intel.LiveFallback
	domainAge    *intel.DomainAgeChecker
	fpMatcher    *fingerprint.Matcher
	policyEval   *policy.Evaluator
	scanSeq      atomic.Uint64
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

	dialer, err := transport.NewUltraFastDialer(transport.DialOptions{
		Timeout:       cfg.Timeout,
		Gentle:        cfg.Gentle,
		MaxConnsPerIP: cfg.MaxConnsPerIP,
		ProxyURL:      cfg.ProxyURL,
	})
	if err != nil {
		return nil, err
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

	ct := cfg.CloudTrie
	if ct == nil {
		ct = intel.NewCloudTrie(true)
	}

	matcher, err := fingerprint.NewDefaultMatcher()
	if err != nil {
		if ownKR {
			kr.Close()
		}
		return nil, err
	}

	var lf *intel.LiveFallback
	if !cfg.Offline && cfg.GeoReader == nil {
		lf = intel.NewLiveFallback(nil, cfg.Timeout)
	}
	da := cfg.DomainAgeChecker
	if !cfg.Offline && da == nil {
		da = intel.NewDomainAgeChecker(cfg.Timeout, intel.DefaultNewDomainThresholdDays)
	}

	cfg.CloudTrie = ct
	cfg.KeyRing = kr

	return &Scanner{
		cfg:          cfg,
		dialer:       dialer,
		ownKeyRing:   ownKR,
		liveFallback: lf,
		domainAge:    da,
		fpMatcher:    matcher,
		policyEval:   policy.NewEvaluator(policy.NewCertMemoCache()),
	}, nil
}

// Close releases background KeyRing resources if owned by this Scanner.
func (s *Scanner) Close() {
	if s.ownKeyRing && s.cfg.KeyRing != nil {
		s.cfg.KeyRing.Close()
	}
}

// ScanTarget executes the 2-Wave audit on a single Target using the scanner's configured policies.
func (s *Scanner) ScanTarget(ctx context.Context, target model.Target) model.ScanResult {
	return s.ScanTargetWithPolicies(ctx, target, s.cfg.Policies)
}

// ScanTargetWithPolicies executes the 2-Wave audit on a single Target using the provided
// per-request policy list (e.g. ["auto"] or ["auto", "asd-ism-2030"]) without mutating
// shared Scanner configuration. When policies is empty, s.cfg.Policies is used.
func (s *Scanner) ScanTargetWithPolicies(ctx context.Context, target model.Target, policies []string) model.ScanResult {
	started := time.Now().UTC()
	res := model.ScanResult{
		ScanID:    fmt.Sprintf("qaudit-%d-%d", started.UnixMilli(), s.scanSeq.Add(1)),
		StartedAt: started,
		Target:    target,
	}

	var netMu sync.Mutex
	var waveWG sync.WaitGroup

	// Wave 0a: Local BART + MMDB / Cymru enrichment
	addr, addrErr := netip.ParseAddr(target.IP)
	waveWG.Add(1)
	go func() {
		defer waveWG.Done()
		if addrErr != nil || !addr.IsValid() {
			return
		}
		var nc model.NetworkContext
		if info, ok := s.cfg.CloudTrie.Lookup(addr); ok {
			nc.Vendor = info.Vendor
			nc.Category = info.Category
			nc.Service = info.Service
			nc.Region = info.Region
			nc.IsAnycast = info.IsAnycast
		}
		if s.cfg.GeoReader != nil {
			_, _ = s.cfg.GeoReader.Lookup(addr, &nc)
		} else if s.liveFallback != nil && !s.cfg.Offline {
			_ = s.liveFallback.Enrich(ctx, addr, &nc)
		}
		if s.cfg.VRPTable != nil && nc.ASN != 0 {
			bits := 24
			if addr.Is6() {
				bits = 48
			}
			rov := s.cfg.VRPTable.EvaluateROV(netip.PrefixFrom(addr, bits).Masked(), nc.ASN)
			nc.RPKIState = rov.State
			nc.RPKIMaxLengthLoose = rov.LooseMaxLength
		}
		netMu.Lock()
		// Preserve any domain-age fields populated concurrently by Wave 0c.
		nc.RegistrableDomain = res.Network.RegistrableDomain
		nc.DomainRegisteredAt = res.Network.DomainRegisteredAt
		nc.DomainAgeDays = res.Network.DomainAgeDays
		nc.DomainNewlyReg = res.Network.DomainNewlyReg
		res.Network = nc
		netMu.Unlock()
	}()

	// Wave 0c: IANA-bootstrapped RDAP domain registration age check (cached per eTLD+1)
	domainHost := target.FQDN
	if domainHost == "" {
		domainHost = target.SNI
	}
	if domainHost != "" && !s.cfg.Offline && s.domainAge != nil {
		waveWG.Add(1)
		go func() {
			defer waveWG.Done()
			info, ok, err := s.domainAge.Check(ctx, domainHost, started)
			if err != nil || !ok {
				return
			}
			regAt := info.RegisteredAt
			netMu.Lock()
			res.Network.RegistrableDomain = info.RegistrableDomain
			res.Network.DomainRegisteredAt = &regAt
			res.Network.DomainAgeDays = info.AgeDays
			res.Network.DomainNewlyReg = info.NewlyRegistered
			netMu.Unlock()
		}()
	}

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
			qtx, _ := quicdtls.ProbeQUIC(ctx, dialer, target, share, s.cfg.Timeout)
			netMu.Lock()
			res.Transcript.QUIC = qtx
			netMu.Unlock()

		case model.TransportDTLS:
			dtx, _ := quicdtls.ProbeDTLS(ctx, dialer, target, s.cfg.Timeout)
			netMu.Lock()
			res.Transcript.DTLS = dtx
			netMu.Unlock()

		case model.TransportSSH:
			sp := sshraw.NewProber(dialer, s.cfg.Timeout, s.cfg.Gentle)
			stx, _ := sp.Probe(ctx, target)
			netMu.Lock()
			res.Transcript.SSH = stx
			if stx != nil {
				res.Fingerprint.HASSH = fingerprint.ComputeHASSH(stx)
			}
			netMu.Unlock()

		case model.TransportIKEv2:
			ip := ikev2.NewProber(dialer, s.cfg.Timeout)
			itx, _ := ip.Probe(ctx, target)
			netMu.Lock()
			res.Transcript.IKEv2 = itx
			netMu.Unlock()

		default: // TransportTLS (with optional StartTLS)
			tp := tlsraw.NewProber(dialer, tlsraw.ProbeOptions{
				Timeout:       s.cfg.Timeout,
				Gentle:        s.cfg.Gentle,
				SkipClassical: s.cfg.SkipClassical,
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

			ttx, _ := tp.Probe(ctx, target)
			fpWG.Wait()

			netMu.Lock()
			res.Transcript.TLS = ttx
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

	// Zero-extra-packet service classification & policy resolution
	res.Service = ClassifyService(target, &res.Transcript, &res.Fingerprint)
	effectivePolicies := policies
	if len(effectivePolicies) == 0 {
		effectivePolicies = s.cfg.Policies
	}
	resolvedPolicies := policy.ResolvePolicies(effectivePolicies, res.Service)
	res.EvaluatedPolicies = resolvedPolicies

	// Policy evaluation
	res.Findings = s.policyEval.Evaluate(started, target, &res.Transcript, resolvedPolicies)
	targetLabel := target.FQDN
	if targetLabel == "" {
		targetLabel = target.IP
	}
	formattedTarget := fmt.Sprintf("%s:%d", targetLabel, target.Port)
	res.Findings = append(res.Findings, policy.EvaluateNetworkPolicy(formattedTarget, res.Network, res.Transcript.DNS)...)
	if s.cfg.SSLBL != nil && res.Transcript.TLS != nil {
		for _, cert := range res.Transcript.TLS.Certificates {
			if entry, ok := s.cfg.SSLBL.LookupDER(cert.RawDER); ok {
				res.Findings = append(res.Findings, model.Finding{
					RuleID:      "INTEL_SSLBL_MALICIOUS_CERT",
					Policy:      "threat-intel",
					Severity:    model.SeverityCritical,
					Title:       "TLS certificate matches abuse.ch SSLBL malicious fingerprint",
					Description: fmt.Sprintf("Certificate %q (SHA-1 %s) is listed on abuse.ch SSLBL (%s).", cert.Subject, entry.SHA1, entry.Reason),
					Clause:      "abuse.ch SSLBL (CC0)",
					Remediation: "Investigate endpoint immediately for compromise or unauthorized C2/implant TLS terminator and revoke certificate.",
					Target:      formattedTarget,
					Evidence:    fmt.Sprintf("sha1=%s reason=%s listed=%s", entry.SHA1, entry.Reason, entry.ListingDate),
				})
			}
		}
	}
	pqcFindings, pqcReadiness := policy.EvaluatePQCDowngradeAndAgility(formattedTarget, &res.Transcript, res.Network)
	res.Findings = append(res.Findings, pqcFindings...)

	// Phase 7 zero-I/O CVE/KEV correlation hook (if attached)
	if s.cfg.VulnCorrelator != nil {
		vulns, warn, err := s.cfg.VulnCorrelator.CorrelateResult(addr, target.Port, target.FQDN, &res.Transcript, &res.Fingerprint)
		if err == nil {
			res.Vulnerabilities = vulns
		}
		if warn != "" {
			res.VulnDBWarning = warn
		}
	}

	// Phase 8 post-handshake hooks
	for _, hook := range s.cfg.PostHooks {
		hook(ctx, &res)
	}

	res.CompletedAt = time.Now().UTC()
	res.Summary = SummarizeFindings(res.Findings, res.CompletedAt.Sub(started))
	res.Summary.PQCReadiness = pqcReadiness
	return res
}

// ScanAll scans targets concurrently and streams ScanResult values as they finish.
func (s *Scanner) ScanAll(ctx context.Context, targets []model.Target) <-chan model.ScanResult {
	return s.ScanAllWithPolicies(ctx, targets, s.cfg.Policies)
}

// ScanAllWithPolicies scans targets concurrently using the provided per-request policies
// and streams ScanResult values as they finish.
func (s *Scanner) ScanAllWithPolicies(ctx context.Context, targets []model.Target, policies []string) <-chan model.ScanResult {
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
				r := s.ScanTargetWithPolicies(ctx, t, policies)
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
